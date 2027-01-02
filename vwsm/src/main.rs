// Printing goes through `out`, `warn` and `print_value`
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, TimeDelta, Utc};
use clap::{
    Args, Parser, Subcommand,
    error::{ContextKind, ContextValue, ErrorKind},
};
use serde_json::Value;
use uuid::Uuid;
use vwsm::{
    api::{
        Grantee, MAX_EVENTS, MachineSession, Org, SecretList, TakenOver, UserSession, Vault, create_connected_secret,
        create_secret, delete_secret, edit_secret, format_expiry, get_value, list_projects, list_secrets,
        list_versions, restore_version,
    },
    collection::{self, Field},
    names::{printable, select},
    state,
    token::AccessToken,
    transfer, value,
};

/// Secrets Manager for this Vaultwarden fork (proof of concept).
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Address of the server
    #[arg(long, env = "VWSM_SERVER", hide_env_values = true)]
    server: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Work with secrets as a machine or AI agent, with the access token in VWSM_ACCESS_TOKEN
    #[command(subcommand)]
    Secret(SecretCommand),
    /// List the projects this machine has access to
    Projects,
    /// Run a command with secrets as environment variables, so that nothing has to print them
    ///
    /// The command and everything it starts can read them. This isn't a sandbox: a program of the same user can read
    /// them and the environment of other programs of that user, which may have the access token.
    Run {
        /// Name of a secret to pass on, as a variable with that name. Can be used more than once
        #[arg(long = "env", value_name = "NAME", required_unless_present = "all")]
        names: Vec<String>,
        /// Pass on every secret this machine can read. Less safe than --env: whoever can write a secret then also
        /// chooses the name of a variable, and some variables make a command run other code. The known ones are
        /// refused, but no such list is complete
        #[arg(long, conflicts_with = "names")]
        all: bool,
        /// Only look at the secrets of this project
        #[arg(long)]
        project: Option<Uuid>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Manage projects, access, machine accounts and tokens, with the master password
    Admin(AdminArgs),
}

#[derive(Subcommand)]
enum SecretCommand {
    /// List the ids, the dates of the last change and the names, without the values
    List {
        /// Only certificates which run out in the next DAYS days or have run out already, the earliest first, with the
        /// expiry date instead of the date of the last change
        #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(0..=3650))]
        expiring: Option<u32>,
    },
    /// Print the value. An AI agent should use `run` instead, or the value ends up in its context
    Get {
        #[arg(required = true, value_name = "ID")]
        ids: Vec<Uuid>,
        /// Print one JSON object with the value of each id. Needed for more than one id
        #[arg(long)]
        json: bool,
    },
    /// Create a secret, with the value from stdin or a prompt, and print its id
    Create {
        project: Uuid,
        name: String,
        /// Use a random value, which isn't printed
        #[arg(long)]
        generate: bool,
        /// Keep a line break at the end of the value from stdin
        #[arg(long, conflicts_with = "generate")]
        exact: bool,
    },
    /// Change the name or the value of a secret. The server keeps the last old values, see `versions` and `rollback`
    Edit {
        id: Uuid,
        #[arg(long)]
        name: Option<String>,
        /// Read a new value from stdin or a prompt
        #[arg(long)]
        value: bool,
        /// Use a new random value, which isn't printed
        #[arg(long, conflicts_with = "value")]
        generate: bool,
        /// Keep a line break at the end of the value from stdin
        #[arg(long, requires = "value")]
        exact: bool,
        /// Let the new value from stdin or the prompt be empty
        #[arg(long, requires = "value")]
        allow_empty: bool,
        /// Only if nobody changed the secret since this date, which `list` shows
        #[arg(long, value_name = "DATE")]
        if_revision: Option<DateTime<Utc>>,
    },
    /// List the old values the server kept: id and date, but not the values. The server names no editor to a machine
    Versions {
        id: Uuid,
    },
    /// Make an old value the current one again
    Rollback {
        id: Uuid,
        version: Uuid,
    },
    /// Move a secret to the trash. An Owner or Admin can restore it, and a member with write access to its project if it
    /// is not connected
    Delete {
        id: Uuid,
    },
}

#[derive(Args)]
struct AdminArgs {
    /// Your email address. Most commands need an Owner or Admin. The password comes from VWSM_PASSWORD or a prompt, and the code of a
    /// two-factor login from VWSM_TOTP or a prompt
    #[arg(long, env = "VWSM_EMAIL", hide_env_values = true)]
    email: String,
    #[command(subcommand)]
    command: AdminCommand,
}

#[derive(Subcommand)]
enum AdminCommand {
    /// List your organizations
    Orgs,
    /// Switch the Secrets Manager of an organization on, which only an Owner can. A new organization is off
    Enable {
        org: Uuid,
    },
    /// Switch the Secrets Manager of an organization off, which only an Owner can. Its machine accounts can't read
    /// any more. Nothing is deleted
    Disable {
        org: Uuid,
    },
    /// Create a project and print its id
    CreateProject {
        org: Uuid,
        name: String,
    },
    /// List the projects
    ListProjects {
        org: Uuid,
    },
    /// Rename a project
    RenameProject {
        org: Uuid,
        project: Uuid,
        name: String,
    },
    /// Delete a project. Its secrets stay, but no machine account reaches them any more
    DeleteProject {
        project: Uuid,
    },
    /// Give a member or a group access to a project, or change it. Read only without --write
    GiveAccess {
        org: Uuid,
        project: Uuid,
        #[command(flatten)]
        who: Who,
        /// Allow writing too
        #[arg(long)]
        write: bool,
    },
    /// Take the access of a member or a group to a project away
    RemoveAccess {
        org: Uuid,
        project: Uuid,
        #[command(flatten)]
        who: Who,
    },
    /// List the members and groups with access to a project
    ///
    /// A name which looks like another one is printed with codes, like \u{200b}. Give --member or --group the name as
    /// it is printed.
    ListAccess {
        org: Uuid,
        project: Uuid,
    },
    /// Create a secret, with the value from stdin or a prompt, and print its id
    CreateSecret {
        org: Uuid,
        project: Uuid,
        name: String,
        /// Keep a line break at the end of the value from stdin
        #[arg(long)]
        exact: bool,
    },
    /// Create a connected secret for each value of the vault entries in a collection, after showing them and asking
    ConnectCollection {
        org: Uuid,
        /// Id or exact name
        collection: String,
        /// Id or exact name
        project: String,
        /// Also take the collections inside the collection, each into a project of its own
        #[arg(long)]
        nested: bool,
        /// Which values of the entries
        #[arg(long, value_enum, value_delimiter = ',', default_value = "password,private-key,custom")]
        values: Vec<Field>,
        /// Only show what would be created
        #[arg(long)]
        dry_run: bool,
        /// Don't ask. Needed without a terminal
        #[arg(long)]
        yes: bool,
    },
    /// Create a machine account with access to a project and print its id
    CreateMachine {
        org: Uuid,
        project: Uuid,
        name: String,
        /// Allow writing too
        #[arg(long)]
        write: bool,
        /// Also give access to the projects inside the project, and print the names of all of them
        #[arg(long)]
        nested: bool,
    },
    /// List the machine accounts
    ListMachines {
        org: Uuid,
    },
    /// Rename a machine account
    RenameMachine {
        org: Uuid,
        machine: Uuid,
        name: String,
    },
    /// Delete a machine account and all of its access tokens, which works at once
    DeleteMachine {
        machine: Uuid,
    },
    /// Create an access token and print it. It can't be shown again
    CreateToken {
        org: Uuid,
        machine: Uuid,
        name: String,
        /// The token stops working after this many days. Without it, it never expires
        #[arg(long, value_name = "DAYS", value_parser = clap::value_parser!(u32).range(1..=3650))]
        expires_days: Option<u32>,
    },
    /// List the access tokens of a machine account: id, expiry and name
    ListTokens {
        org: Uuid,
        machine: Uuid,
    },
    /// List the secrets in the trash
    Trash {
        org: Uuid,
    },
    /// Restore a secret from the trash
    Restore {
        org: Uuid,
        secret: Uuid,
    },
    /// Delete everything in the trash for good, after showing it and asking
    EmptyTrash {
        org: Uuid,
        /// Don't ask. Needed without a terminal
        #[arg(long)]
        yes: bool,
    },
    /// Write all projects and secrets as JSON, with the values in clear text
    Export {
        org: Uuid,
        /// A new file, which only you can read. Without it, stdout, which must not be a terminal
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Create the projects and secrets of such a file, after checking it and asking
    Import {
        org: Uuid,
        /// The JSON file, or - for stdin
        file: PathBuf,
        /// Don't ask. Needed without a terminal, and with - as the file
        #[arg(long)]
        yes: bool,
    },
    /// List who read or changed what, newest first
    Events {
        org: Uuid,
        /// How many days to look back
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=3650))]
        days: u32,
    },
    /// Revoke an access token, which works at once
    RevokeToken {
        machine: Uuid,
        token: Uuid,
    },
}

/// Exactly one of the two.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct Who {
    /// Email address of a member of the organization, as written or as list-access prints it
    #[arg(long, value_name = "EMAIL")]
    member: Option<String>,
    /// Exact name of a group of the organization, or as list-access prints it
    #[arg(long, value_name = "NAME")]
    group: Option<String>,
}

impl Who {
    fn grantee(&self) -> Grantee<'_> {
        match (&self.member, &self.group) {
            (Some(email), _) => Grantee::Member(email),
            (None, group) => Grantee::Group(group.as_deref().expect("clap asks for one of the two")),
        }
    }
}

/// Every line with something from the server goes through this one or [`warn`], which clean all of it: an id, a date or
/// an error of the server could otherwise fake or hide output.
#[allow(clippy::print_stdout)]
fn out(line: &str) {
    println!("{}", printable(line));
}

#[allow(clippy::print_stderr)]
fn warn(line: &str) {
    eprintln!("{}", printable(line));
}

/// Only for values, which have to stay exactly as they are, except on a terminal.
#[allow(clippy::print_stdout)]
fn print_value(value: &str) {
    let shown = std::io::stdout().is_terminal().then(|| for_terminal(value)).flatten();
    match shown {
        Some(shown) => {
            println!("{shown}");
            warn("Warning: the value has control characters, which are shown as codes. A pipe gets the exact value.");
        }
        None => println!("{value}"),
    }
}

/// The value with the characters which steer a terminal as codes, like `\u001b`, which JSON reads too. `None` if there
/// are none. Line breaks and tabs stay.
fn for_terminal(value: &str) -> Option<String> {
    let mut shown = String::with_capacity(value.len());
    let mut changed = false;
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        let harmless = !c.is_control() || matches!(c, '\n' | '\t') || c == '\r' && chars.peek() == Some(&'\n');
        if harmless {
            shown.push(c);
        } else {
            changed = true;
            shown += &format!("\\u{:04x}", u32::from(c));
        }
    }
    changed.then_some(shown)
}

/// What is wrong with the arguments, without anything which was typed: a token or a value typed in the wrong place would
/// end up in the log of a job. clap's own messages repeat it.
fn usage_error(error: &clap::Error) -> Vec<String> {
    let context = |kind| match error.get(kind) {
        Some(ContextValue::String(text)) => Some(text.clone()),
        Some(ContextValue::Strings(texts)) => Some(texts.join(", ")),
        Some(ContextValue::StyledStr(text)) => Some(text.to_string()),
        _ => None,
    };
    // Only for the kinds where these are names from the definition above, not what was typed
    let argument = || context(ContextKind::InvalidArg).unwrap_or_else(|| "an argument".to_owned());
    let message = match error.kind() {
        ErrorKind::UnknownArgument => "Unexpected argument".to_owned(),
        ErrorKind::InvalidSubcommand => "Unknown command".to_owned(),
        ErrorKind::MissingSubcommand => "A command is missing".to_owned(),
        ErrorKind::MissingRequiredArgument => format!("Missing: {}", argument()),
        ErrorKind::ArgumentConflict => match context(ContextKind::PriorArg) {
            Some(other) => format!("{} cannot be used with {other}", argument()),
            None => "Arguments which cannot be used together".to_owned(),
        },
        ErrorKind::InvalidValue | ErrorKind::ValueValidation | ErrorKind::NoEquals | ErrorKind::TooManyValues => {
            let possible = context(ContextKind::ValidValue).filter(|values| !values.is_empty());
            let possible = possible.map(|values| format!(". Possible values: {values}")).unwrap_or_default();
            format!("Invalid value for {}{possible}", argument())
        }
        _ => "Invalid arguments".to_owned(),
    };
    let mut lines = vec![format!("Error: {message}. What was typed is not repeated, it could be a secret.")];
    lines.extend(context(ContextKind::Usage));
    lines.push("For more information, try '--help'.".to_owned());
    lines
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // The help and the version, which have nothing of what was typed
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayVersion
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            error.exit()
        }
        Err(error) => {
            usage_error(&error).iter().for_each(|line| warn(line));
            return ExitCode::from(2);
        }
    };
    // In one line, since the server writes parts of it
    command(cli).unwrap_or_else(|error| {
        warn(&format!("Error: {error:#}"));
        ExitCode::FAILURE
    })
}

fn command(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Admin(args) => admin(&cli.server, &args)?,
        Command::Secret(SecretCommand::Get {
            ids,
            json: false,
        }) if ids.len() > 1 => bail!("Use --json for more than one secret"),
        Command::Secret(command) => secret(&login_machine(&cli.server)?, command)?,
        Command::Projects => {
            let session = login_machine(&cli.server)?;
            for (id, name, write) in list_projects(&session.client, &session.org)? {
                let access = if write {
                    "write"
                } else {
                    "read "
                };
                out(&format!("{id}  {access}  {name}"));
            }
        }
        Command::Run {
            names,
            all,
            project,
            command,
        } => {
            let names = (!all).then_some(names.as_slice());
            return run(&login_machine(&cli.server)?, names, project, &command);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn login_machine(server: &str) -> Result<MachineSession> {
    // Only from the environment: arguments are visible to every process
    let token = match std::env::var("VWSM_ACCESS_TOKEN") {
        Ok(token) => token,
        // Not the error itself, it has the token in it
        Err(std::env::VarError::NotUnicode(_)) => bail!("VWSM_ACCESS_TOKEN is not valid UTF-8"),
        Err(std::env::VarError::NotPresent) => bail!("VWSM_ACCESS_TOKEN is not set"),
    };
    MachineSession::resume(server, &token.parse::<AccessToken>()?, state::folder().as_deref(), warn)
}

fn secret(session: &MachineSession, command: SecretCommand) -> Result<()> {
    let (client, org) = (&session.client, &session.org);
    match command {
        SecretCommand::List {
            expiring,
        } => {
            let list = list_secrets(client, org, None)?;
            match expiring {
                Some(days) => print_expiring(&list, days),
                None => print_secrets(&list),
            }
        }
        SecretCommand::Get {
            ids,
            json,
        } => {
            // All of them before the first one is printed
            let values: Vec<_> = ids.iter().map(|id| value_of(session, id)).collect::<Result<_>>()?;
            if json {
                let values = ids.iter().map(Uuid::to_string).zip(values.into_iter().map(Value::String));
                print_value(&Value::Object(values.collect()).to_string());
            } else {
                print_value(&values.concat());
            }
        }
        SecretCommand::Create {
            project,
            name,
            generate,
            exact,
        } => {
            let value = if generate {
                random_value()
            } else {
                read_value(exact)?
            };
            out(&create_secret(client, org, Some(&project.to_string()), &name, &value)?);
        }
        SecretCommand::Edit {
            id,
            name,
            value,
            generate,
            exact,
            allow_empty,
            if_revision,
        } => {
            let value = match (value, generate) {
                (_, true) => Some(random_value()),
                (true, _) => {
                    let value = read_value(exact)?;
                    // A command which failed at the start of a pipe gives nothing, which must not replace a value
                    if value.is_empty() && !allow_empty {
                        bail!("The new value is empty, so nothing was changed. To empty the secret, add --allow-empty")
                    }
                    Some(value)
                }
                _ => None,
            };
            if name.is_none() && value.is_none() {
                bail!("Nothing to change: use --name, --value or --generate")
            }
            print_vault(&edit_secret(client, org, &id, name.as_deref(), value.as_deref(), if_revision)?);
        }
        SecretCommand::Versions {
            id,
        } => {
            for version in list_versions(client, org, &id)? {
                let editor = version.editor.as_deref().unwrap_or("unknown editor");
                out(&format!("{}  {}  {editor}", version.id, version.date));
            }
        }
        SecretCommand::Rollback {
            id,
            version,
        } => print_vault(&restore_version(client, org, &id, &version)?),
        SecretCommand::Delete {
            id,
        } => delete_secret(client, &id)?,
    }
    Ok(())
}

/// The Ansible plugin reads this warning.
fn value_of(session: &MachineSession, id: &Uuid) -> Result<String> {
    let (value, outdated) = get_value(&session.client, &session.org, id)?;
    if outdated {
        warn(&outdated_warning(&id.to_string()));
    }
    Ok(value)
}

fn outdated_warning(id: &str) -> String {
    format!("Warning: the secret {id} may be outdated. Its vault entry was changed, open the web vault to update it.")
}

fn print_vault(vault: &Vault) {
    match vault {
        Vault::NotConnected => {}
        Vault::Changed => warn("The vault entry was changed too."),
        Vault::NotChanged => warn("The vault entry was not changed. Open the web vault to choose."),
        Vault::SameValue => warn("The value is the same as before, so the vault entry was not written."),
        Vault::NothingToRestore => warn("The secret has the value of this version already. Nothing was restored."),
    }
}

fn print_secrets(list: &SecretList) {
    for secret in &list.secrets {
        let revision = secret.revision.as_deref().unwrap_or("unknown date");
        out(&format!("{}  {revision}  {}", secret.id, secret.name));
    }
    warn_unreadable(list);
}

fn print_expiring(list: &SecretList, days: u32) {
    for (date, secret) in list.expiring(Utc::now() + TimeDelta::days(days.into())) {
        out(&format!("{}  {}  {}", secret.id, format_expiry(date), secret.name));
    }
    for secret in list.secrets.iter().filter(|secret| secret.bad_expiry) {
        warn(&format!("Warning: the expiry date of the secret {} can't be read", secret.id));
    }
    warn_unreadable(list);
}

fn warn_unreadable(list: &SecretList) {
    for secret in &list.unreadable {
        warn(&format!("Warning: skipped the secret {}, it can't be decrypted", secret.id));
    }
}

/// With these secrets, or with all of them for `None`. Nothing starts unless every one of them is there.
fn run(
    session: &MachineSession,
    names: Option<&[String]>,
    project: Option<Uuid>,
    command: &[String],
) -> Result<ExitCode> {
    let list = list_secrets(&session.client, &session.org, project.as_ref())?;
    warn_unreadable(&list);

    let mut child = std::process::Command::new(&command[0]);
    child.args(&command[1..]);
    for own in ["VWSM_ACCESS_TOKEN", "VWSM_PASSWORD", "VWSM_EMAIL", "VWSM_TOTP"] {
        child.env_remove(own);
    }
    for secret in select(&list, names)? {
        if std::env::var_os(&secret.name).is_some() {
            bail!("The environment variable {} is already set", secret.name)
        }
        let id: Uuid = secret.id.parse()?;
        child.env(&secret.name, value_of(session, &id)?);
    }
    start(child).with_context(|| format!("Can't run {}", command[0]))
}

/// The command takes the place of vwsm, so that nothing with the access token and the organization key stays around, and
/// a signal to the job reaches the command itself.
#[cfg(unix)]
fn start(mut child: std::process::Command) -> std::io::Result<ExitCode> {
    // Only returns if the command can't be started
    Err(std::os::unix::process::CommandExt::exec(&mut child))
}

#[cfg(not(unix))]
fn start(mut child: std::process::Command) -> std::io::Result<ExitCode> {
    let status = child.status()?;
    Ok(status.code().and_then(|code| u8::try_from(code).ok()).map_or(ExitCode::FAILURE, ExitCode::from))
}

/// About 238 bits.
fn random_value() -> String {
    bitwarden_crypto::generate_random_alphanumeric(40)
}

fn admin(server: &str, args: &AdminArgs) -> Result<()> {
    // What is wrong without the server is said before the password is asked for
    let mut import = None;
    match &args.command {
        AdminCommand::Export {
            output,
            ..
        } => check_output(output.as_deref())?,
        AdminCommand::Import {
            file,
            yes,
            ..
        } => import = Some(read_import(file, *yes)?),
        _ => {}
    }
    let password = match std::env::var("VWSM_PASSWORD") {
        Ok(password) => password,
        Err(_) => rpassword::prompt_password("Master password: ")?,
    };
    let session = UserSession::login(server, &args.email, &password)?;
    match &args.command {
        AdminCommand::Orgs => {
            for org in &session.orgs {
                out(&format!("{}  {}", org.id, org.name));
            }
        }
        AdminCommand::Enable {
            org,
        } => session.switch_secrets_manager(session.org(&org.to_string())?, true)?,
        AdminCommand::Disable {
            org,
        } => session.switch_secrets_manager(session.org(&org.to_string())?, false)?,
        AdminCommand::CreateProject {
            org,
            name,
        } => {
            let org = session.org(&org.to_string())?;
            let id = session.create_project(org, name)?;
            let taken = take_over_access(&session, org, &id, name);
            // Also after an error, since the project exists
            out(&id);
            let taken = taken?;
            // On stderr, so that stdout stays the id alone
            if !taken.given.is_empty() {
                warn(&format!("Machine accounts with access: {}", taken.given.join(", ")));
            }
            if let Some(message) = missing_access(name, &taken) {
                bail!(message)
            }
        }
        AdminCommand::ListProjects {
            org,
        } => {
            for (id, name, _) in list_projects(&session.client, session.org(&org.to_string())?)? {
                out(&format!("{id}  {name}"));
            }
        }
        AdminCommand::RenameProject {
            org,
            project,
            name,
        } => rename_project(&session, &org.to_string(), &project.to_string(), name)?,
        AdminCommand::DeleteProject {
            project,
        } => session.delete_project(&project.to_string())?,
        AdminCommand::GiveAccess {
            org,
            project,
            who,
            write,
        } => {
            let org = session.org(&org.to_string())?;
            session.set_access(org, &project.to_string(), who.grantee(), Some(*write))?;
        }
        AdminCommand::RemoveAccess {
            org,
            project,
            who,
        } => {
            let org = session.org(&org.to_string())?;
            session.set_access(org, &project.to_string(), who.grantee(), None)?;
        }
        AdminCommand::ListAccess {
            org,
            project,
        } => {
            for entry in session.list_access(session.org(&org.to_string())?, &project.to_string())? {
                let level = if entry.write {
                    "write"
                } else {
                    "read"
                };
                out(&format!("{}  {}  {level}", entry.kind, entry.printed));
            }
        }
        AdminCommand::CreateSecret {
            org,
            project,
            name,
            exact,
        } => {
            let org = session.org(&org.to_string())?;
            let value = read_value(*exact)?;
            out(&create_secret(&session.client, org, Some(&project.to_string()), name, &value)?);
        }
        AdminCommand::ConnectCollection {
            org,
            collection,
            project,
            nested,
            values,
            dry_run,
            yes,
        } => {
            let source = (collection.as_str(), project.as_str());
            connect_collection(&session, &org.to_string(), source, *nested, values, *dry_run, *yes)?;
        }
        AdminCommand::CreateMachine {
            org,
            project,
            name,
            write,
            nested,
        } => {
            let org = session.org(&org.to_string())?;
            let project = project.to_string();
            if *nested {
                create_nested_machine(&session, org, &project, name, *write)?;
            } else {
                out(&session.create_machine(org, name, &[(&project, *write)])?);
            }
        }
        AdminCommand::ListMachines {
            org,
        } => {
            for (id, name) in session.list_machines(session.org(&org.to_string())?)? {
                out(&format!("{id}  {name}"));
            }
        }
        AdminCommand::RenameMachine {
            org,
            machine,
            name,
        } => session.rename_machine(session.org(&org.to_string())?, &machine.to_string(), name)?,
        AdminCommand::DeleteMachine {
            machine,
        } => session.delete_machine(&machine.to_string())?,
        AdminCommand::CreateToken {
            org,
            machine,
            name,
            expires_days,
        } => {
            let expires_at = expires_days.map(|days| Utc::now() + TimeDelta::days(days.into()));
            let org = session.org(&org.to_string())?;
            out(&session.create_token(org, &machine.to_string(), name, expires_at)?.to_string());
        }
        AdminCommand::ListTokens {
            org,
            machine,
        } => {
            for token in session.list_tokens(session.org(&org.to_string())?, &machine.to_string())? {
                let expires_at = token.expires_at.as_deref().unwrap_or("never expires");
                out(&format!("{}  {expires_at}  {}", token.id, token.name));
            }
        }
        AdminCommand::Trash {
            org,
        } => {
            print_secrets(&session.trash(session.org(&org.to_string())?)?);
        }
        AdminCommand::Restore {
            org,
            secret,
        } => {
            session.restore(session.org(&org.to_string())?, &secret.to_string())?;
        }
        AdminCommand::EmptyTrash {
            org,
            yes,
        } => empty_trash(&session, &org.to_string(), *yes)?,
        AdminCommand::Export {
            org,
            output,
        } => export(&session, &org.to_string(), output.as_deref())?,
        AdminCommand::Import {
            org,
            yes,
            ..
        } => {
            let file = import.expect("The file was read above");
            import_file(&session, &org.to_string(), &file, *yes)?;
        }
        AdminCommand::Events {
            org,
            days,
        } => {
            let now = Utc::now();
            // A minute more, in case the clock of the server is ahead
            let end = now + TimeDelta::minutes(1);
            let start = now - TimeDelta::days((*days).into());
            let events = session.events(session.org(&org.to_string())?, start, end)?;
            if events.is_empty() {
                warn("No events. The server may have them turned off.");
            }
            if events.len() >= MAX_EVENTS {
                warn(&format!("The server only returns the newest {MAX_EVENTS} events, there may be older ones."));
            }
            for event in events {
                let ids: Vec<String> = event.ids.iter().map(|(field, id)| format!("{field}={id}")).collect();
                out(&format!("{}  {} {}  {}", event.date, event.kind, event.description(), ids.join(" ")));
            }
        }
        AdminCommand::RevokeToken {
            machine,
            token,
        } => {
            session.revoke_token(&machine.to_string(), &token.to_string())?;
        }
    }
    Ok(())
}

/// Before the values are read: where the file can go.
fn check_output(output: Option<&Path>) -> Result<()> {
    match output {
        // Also a link which leads nowhere
        Some(path) if path.symlink_metadata().is_ok() => {
            bail!("The file {} exists already, and it is not replaced", path.display())
        }
        None if std::io::stdout().is_terminal() => bail!(
            "Nothing was exported: the file has every value in clear text, and stdout is a terminal. Use --output \
             <FILE>, or send stdout to a file or a program"
        ),
        _ => Ok(()),
    }
}

fn export(session: &UserSession, org: &str, output: Option<&Path>) -> Result<()> {
    let org = session.org(org)?;
    session.check_owner_or_admin(org)?;
    let export = session.export(org)?;
    let text = format!("{:#}\n", export.file);
    match output {
        Some(path) => write_new(path, &text).with_context(|| format!("Can't write the file {}", path.display()))?,
        None => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(text.as_bytes())?;
            stdout.flush()?;
        }
    }
    for id in &export.unreadable_projects {
        warn(&format!("Warning: skipped the project {id}, its name can't be decrypted"));
    }
    for id in &export.unreadable_secrets {
        warn(&format!("Warning: skipped the secret {id}, it can't be decrypted"));
    }
    for id in &export.outdated {
        warn(&outdated_warning(id));
    }
    for id in &export.empty {
        warn(&format!("Warning: the secret {id} has an empty value, and an import refuses a file with it"));
    }
    Ok(())
}

/// Only for this user, and never over a file which is there.
fn write_new(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    // Half a file would look like an export
    file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

fn read_import(path: &Path, yes: bool) -> Result<transfer::File> {
    let file = if path == Path::new("-") {
        // The question would be asked where the file comes from
        if !yes {
            bail!("Nothing was created: with the file from stdin, use --yes")
        }
        let mut file = Vec::new();
        std::io::stdin().lock().read_to_end(&mut file).context("Can't read the file from stdin")?;
        file
    } else {
        std::fs::read(path).with_context(|| format!("Can't read the file {}", path.display()))?
    };
    transfer::check(&file).context("Nothing was created, the file was refused")
}

fn import_file(session: &UserSession, org: &str, file: &transfer::File, yes: bool) -> Result<()> {
    let org = session.org(org)?;
    session.check_owner_or_admin(org)?;
    let plan = session.plan_import(org, file)?;
    let reused = plan.reused.iter().filter(|id| id.is_some()).count();
    let projects = file.projects.len() - reused;
    warn(&format!("This creates {projects} projects and {} secrets.", file.secrets.len()));
    warn(&format!("Projects which exist already and are reused: {reused}."));
    warn(&format!("Secrets with a name which exists already in the same project: {}.", plan.existing));
    // No question about nothing
    if !yes && (projects > 0 || !file.secrets.is_empty()) {
        confirm("create", "Nothing was created")?;
    }

    // Like `create-project`, also if the import stops later
    let mut shared = Vec::new();
    let mut unchecked = Vec::new();
    let done = session.import(org, file, &plan, |id, name| match take_over_access(session, org, id, name) {
        Ok(taken) => {
            if !taken.given.is_empty() {
                out(&format!("Machine accounts with access to {name}: {}", taken.given.join(", ")));
            }
            shared.push((name.to_owned(), taken));
        }
        Err(error) => unchecked.push(format!("{error:#}")),
    });
    let mut unshared = unchecked;
    unshared.extend(shared.iter().filter_map(|(name, taken)| missing_access(name, taken)));
    for error in unshared.iter().chain(&missing_inside(&shared)) {
        warn(&format!("Error: {error}"));
    }
    let done = done?;
    out(&format!("Projects created: {}. Secrets created: {}.", done.projects, done.secrets));
    if let Some(failure) = run_failure(0, unshared.len()) {
        bail!(failure)
    }
    Ok(())
}

/// With access to the project and to each one inside it, all at once.
fn create_nested_machine(session: &UserSession, org: &Org, project: &str, name: &str, write: bool) -> Result<()> {
    let projects = session.projects(org)?;
    let Some((_, parent)) = projects.iter().find(|(id, _)| id == project) else {
        bail!("There is no project {project} in the organization {}", org.id)
    };
    let mut all = vec![(project, parent.as_deref().unwrap_or(project))];
    if let Some(parent) = parent {
        all.extend(collection::projects_inside(parent, &projects));
    }
    let grants: Vec<_> = all.iter().map(|&(id, _)| (id, write)).collect();
    let machine = session.create_machine(org, name, &grants)?;
    for (_, name) in all {
        out(name);
    }
    out(&machine);
    Ok(())
}

/// For a project which was just created. It stays also if this fails. Says why for each account without access.
fn take_over_access(session: &UserSession, org: &Org, id: &str, name: &str) -> Result<TakenOver> {
    let taken = session
        .take_over_access(org, id, name)
        .with_context(|| format!("The project {name} was created, but access was not given"))?;
    for (account, error) in &taken.failed {
        warn(&format!("Error: {account} did not get access to {name}: {error:#}"));
    }
    for (account, error) in &taken.unchecked {
        warn(&format!("Error: {account} could not be checked for {name}: {error:#}"));
    }
    Ok(taken)
}

fn names(accounts: &[(String, anyhow::Error)]) -> String {
    accounts.iter().map(|(account, _)| account.as_str()).collect::<Vec<_>>().join(", ")
}

/// What to do about a new project, or `None` if nothing is missing. An account which could not be checked may never
/// have had the parent, so it must not be told to get the project without a look.
fn missing_access(name: &str, taken: &TakenOver) -> Option<String> {
    if taken.failed.is_empty() && taken.unchecked.is_empty() {
        return None;
    }
    let mut message = format!("The project {name} was created, but not all machine accounts were given access.");
    if !taken.failed.is_empty() {
        message += &format!(" Add it to these, which have the parent: {}.", names(&taken.failed));
    }
    if !taken.unchecked.is_empty() {
        message += &format!(
            " These could not be checked, look whether each has the parent before you add it: {}.",
            names(&taken.unchecked)
        );
    }
    Some(message)
}

/// The last line of a run of `connect-collection` in which something failed, with both kinds of it.
fn run_failure(refused: usize, unshared: usize) -> Option<String> {
    let parts = [("Secrets not created", refused), ("Projects for which not all access was given", unshared)];
    let parts: Vec<_> =
        parts.iter().filter(|(_, count)| *count > 0).map(|(what, count)| format!("{what}: {count}")).collect();
    (!parts.is_empty()).then(|| parts.join(". "))
}

/// An account without access to a new project gets none for the projects inside it which the same run creates after
/// that, without an error there. So they are named with it, once. `taken` is in the order of creation.
fn missing_inside(taken: &[(String, TakenOver)]) -> Vec<String> {
    let mut missing: BTreeMap<(&str, bool), BTreeSet<&str>> = BTreeMap::new();
    for (at, (name, parent)) in taken.iter().enumerate() {
        for (accounts, has_parent) in [(&parent.failed, true), (&parent.unchecked, false)] {
            for (account, _) in accounts {
                let inside = taken[at + 1..]
                    .iter()
                    .filter(|(other, taken)| collection::project_inside(other, name) && !taken.given.contains(account));
                for (other, _) in inside {
                    missing.entry((account, has_parent)).or_default().insert(other);
                }
            }
        }
    }
    missing
        .into_iter()
        .map(|((account, has_parent), projects)| {
            let projects = projects.into_iter().collect::<Vec<_>>().join(", ");
            let when = if has_parent {
                "also needs"
            } else {
                "could not be checked. If it has the parent, it also needs"
            };
            format!("{account} {when} these projects inside: {projects}")
        })
        .collect()
}

/// Gives no access, only says which machine accounts of a new parent are missing.
fn rename_project(session: &UserSession, org: &str, project: &str, name: &str) -> Result<()> {
    let org = session.org(org)?;
    let mut projects = session.projects(org)?;
    // It can't be its own parent
    let own = projects.iter().position(|(id, _)| id == project).map(|at| projects.remove(at));
    session.rename_project(org, project, name)?;
    let before = own.and_then(|(_, name)| name).and_then(|name| collection::parent(&name, &projects));
    let parent = collection::parent(name, &projects);
    let Some(parent) = parent.filter(|_| parent != before) else {
        return Ok(());
    };
    // The project is renamed already, so this is no reason to fail
    match session.accounts_without(org, project, parent) {
        Ok(without) => {
            if !without.missing.is_empty() {
                warn(&format!(
                    "Hint: these machine accounts of the new parent have no access to the project: {}",
                    without.missing.join(", ")
                ));
            }
            for (account, error) in &without.unchecked {
                warn(&format!("Warning: {account} could not be checked: {error:#}"));
            }
            if !without.unchecked.is_empty() {
                warn(&format!(
                    "Warning: look whether these machine accounts have the new parent: {}",
                    names(&without.unchecked)
                ));
            }
        }
        Err(error) => warn(&format!("Warning: can't check the machine accounts of the new parent: {error:#}")),
    }
    Ok(())
}

fn empty_trash(session: &UserSession, org: &str, yes: bool) -> Result<()> {
    let org = session.org(org)?;
    let trash = session.trash(org)?;
    if trash.secrets.is_empty() && trash.unreadable.is_empty() {
        warn("The trash is empty.");
        return Ok(());
    }
    warn(&format!("This deletes {} secrets for good:", trash.secrets.len() + trash.unreadable.len()));
    for secret in &trash.secrets {
        warn(&format!("{}  {}", secret.id, secret.name));
    }
    for secret in &trash.unreadable {
        warn(&format!("{}  (can't be decrypted)", secret.id));
    }
    if !yes {
        confirm("delete", "Nothing was deleted")?;
    }
    // Exactly what was shown, not what got into the trash since then
    session.empty_trash(org, &trash)
}

fn confirm(action: &str, otherwise: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("{otherwise}: without a terminal, use --yes")
    }
    write!(std::io::stderr(), "Type \"yes\" to {action} them: ")?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != "yes" {
        bail!("{otherwise}")
    }
    Ok(())
}

/// `source` is the collection and the project, as they were typed.
fn connect_collection(
    session: &UserSession,
    org: &str,
    source: (&str, &str),
    nested: bool,
    values: &[Field],
    dry_run: bool,
    yes: bool,
) -> Result<()> {
    let org = session.org(org)?;
    let client = &session.client;
    let collections = session.list_collections(org)?;
    let collection = collection::find("collection", source.0, &collections)?;
    let projects = session.projects(org)?;
    // With --nested, a project which is given by its name doesn't have to exist yet. An id has to
    let missing = nested
        && Uuid::parse_str(source.1).is_err()
        && !projects.iter().any(|(id, name)| id == source.1 || name.as_deref() == Some(source.1));
    let project = if missing {
        None
    } else {
        Some(collection::find("project", source.1, &projects)?)
    };
    let found = projects.iter().find(|(id, _)| Some(id) == project.as_ref());
    // The projects inside get their names from this one, and the id must not stand in for it
    if let Some((id, None)) = found
        && nested
    {
        bail!("The name of the project {id} can't be read, so --nested can't name the projects inside it")
    }
    let project_name = found.and_then(|(_, name)| name.as_deref()).unwrap_or(source.1);

    // Each collection of the run with the name of its project, the given one first
    let collection_name = collections.iter().find(|(id, _)| *id == collection).and_then(|(_, name)| name.as_deref());
    let mut parts = vec![(collection_name.unwrap_or(&collection).to_owned(), project_name.to_owned())];
    let mut ids = vec![collection.as_str()];
    if let Some(name) = collection_name.filter(|_| nested) {
        for (id, rest) in collection::inside(name, &collections) {
            parts.push((format!("{name}/{rest}"), format!("{project_name}/{rest}")));
            ids.push(id);
        }
    }
    let plans = collection::plan(&session.ciphers()?, &session.secrets(org)?, org, &ids, values);
    let has_secrets = |plan: &[collection::Item]| plan.iter().any(|item| item.outcome.is_ok());

    // The projects which are needed, by name: the id, or why it can't be created. `None` is one which doesn't exist yet
    let mut needed: HashMap<&str, Option<Result<String, String>>> = HashMap::new();
    if plans.iter().any(|plan| has_secrets(plan)) {
        needed.insert(project_name, project.clone().map(Ok));
    }
    for ((_, name), plan) in parts.iter().zip(&plans) {
        if has_secrets(plan) && !needed.contains_key(name.as_str()) {
            needed.insert(name, collection::named("project", name, &projects)?.map(Ok));
        }
    }
    let to_create = needed.values().filter(|id| id.is_none()).count();

    let mut new = Vec::new();
    let mut left_out = 0;
    for ((collection, project), plan) in parts.iter().zip(&plans) {
        if nested && !plan.is_empty() {
            let mark = if matches!(needed.get(project.as_str()), Some(None)) {
                " (new)"
            } else {
                ""
            };
            out(&format!("Collection {collection}, project {project}{mark}"));
        }
        for item in plan {
            match &item.outcome {
                Ok(secret) => {
                    // The name of the secret first: whoever names an entry can't fake that part of the line
                    out(&format!("create     {}  from {}", secret.name, item.source));
                    new.push((secret, &item.source, project.as_str()));
                }
                Err(reason) => {
                    out(&format!("leave out  {}: {reason}", item.source));
                    left_out += 1;
                }
            }
        }
    }
    if dry_run {
        if nested {
            out(&format!("Projects to create: {to_create}."));
        }
        out(&format!("Secrets to create: {}. Values left out: {left_out}.", new.len()));
        return Ok(());
    }
    // No question about nothing
    if !yes && !new.is_empty() {
        confirm("create", "Nothing was created")?;
    }

    // Created at the first call, and only tried once
    let mut shared = Vec::new();
    let mut unchecked = Vec::new();
    let mut project_id = |name: &str| {
        let id = needed.get_mut(name).expect("Each project with a secret is needed");
        id.get_or_insert_with(|| {
            let id = session.create_project(org, name).map_err(|error| format!("{error:#}"))?;
            // Its secrets are created all the same
            match take_over_access(session, org, &id, name) {
                Ok(taken) => {
                    if !taken.given.is_empty() {
                        out(&format!("Machine accounts with access to {name}: {}", taken.given.join(", ")));
                    }
                    shared.push((name.to_owned(), taken));
                }
                Err(error) => unchecked.push(format!("{error:#}")),
            }
            Ok(id)
        })
        .clone()
    };
    let mut refused = 0;
    for (secret, source, project) in &new {
        // The given project first, so that the web vault shows the others inside it
        let _ = project_id(project_name);
        let created = project_id(project)
            .map_err(anyhow::Error::msg)
            .and_then(|id| create_connected_secret(client, org, &id, &secret.name, &secret.value, &secret.link));
        // The others are still tried
        if let Err(error) = created {
            warn(&format!("Error: {} from {source} was not created: {error:#}", secret.name));
            refused += 1;
        }
    }
    // Without secrets of its own, no line above tells that it is missing
    if let Some(Some(Err(error))) = needed.get(project_name)
        && !has_secrets(&plans[0])
    {
        warn(&format!("Error: the project {project_name} was not created: {error}"));
    }
    if nested {
        let failed = needed.values().filter(|id| matches!(id, Some(Err(_)))).count();
        out(&format!("Projects created: {}.", to_create - failed));
    }
    out(&format!("Secrets created: {}. Values left out: {left_out}.", new.len() - refused));
    let mut unshared = unchecked;
    unshared.extend(shared.iter().filter_map(|(name, taken)| missing_access(name, taken)));
    for error in unshared.iter().chain(&missing_inside(&shared)) {
        warn(&format!("Error: {error}"));
    }
    if let Some(failure) = run_failure(refused, unshared.len()) {
        bail!(failure)
    }
    Ok(())
}

fn read_value(exact: bool) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        return value::read(std::io::stdin().lock(), exact);
    }
    value::prompt()
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;

    fn taken(given: &[&str], failed: &[&str], unchecked: &[&str]) -> TakenOver {
        let with_reason = |list: &[&str]| list.iter().map(|name| ((*name).to_owned(), anyhow!("no"))).collect();
        TakenOver {
            given: given.iter().map(|name| (*name).to_owned()).collect(),
            failed: with_reason(failed),
            unchecked: with_reason(unchecked),
        }
    }

    #[test]
    fn only_an_account_with_the_parent_is_to_get_the_project_without_a_look() {
        assert_eq!(missing_access("P/a", &taken(&["ci"], &[], &[])), None);
        assert_eq!(
            missing_access("P/a", &taken(&[], &["b"], &["c"])).unwrap(),
            "The project P/a was created, but not all machine accounts were given access. Add it to these, which \
             have the parent: b. These could not be checked, look whether each has the parent before you add it: c."
        );
        let unchecked = missing_access("P/a", &taken(&[], &[], &["c"])).unwrap();
        assert!(!unchecked.contains("Add it to"), "{unchecked}");
    }

    #[test]
    fn access_is_for_exactly_one_member_or_group() {
        let (org, project) = (Uuid::nil().to_string(), Uuid::nil().to_string());
        let parse = |command: &str, who: &[&str]| {
            let start = ["vwsm", "--server", "x", "admin", "--email", "a@b", command, &org, &project];
            Cli::try_parse_from(start.into_iter().chain(who.iter().copied()))
        };
        for command in ["give-access", "remove-access"] {
            assert!(parse(command, &["--member", "c@d"]).is_ok());
            assert!(parse(command, &["--group", "Ops"]).is_ok());
            for who in [&[][..], &["--member", "c@d", "--group", "Ops"]] {
                assert_eq!(parse(command, who).err().unwrap().exit_code(), 2);
            }
        }
    }

    #[test]
    fn a_terminal_gets_no_characters_which_steer_it() {
        for value in ["", "plain ü", "-----BEGIN\nabc\r\ndef\ttab\n"] {
            assert_eq!(for_terminal(value), None, "{value:?}");
        }
        assert_eq!(
            for_terminal("a\u{1b}]52;c;eA==\u{7}\u{9b}\u{7f}\rb\n").unwrap(),
            "a\\u001b]52;c;eA==\\u0007\\u009b\\u007f\\u000db\n"
        );
    }

    #[test]
    fn one_error_names_both_kinds_of_failure() {
        assert_eq!(run_failure(0, 0), None);
        assert_eq!(run_failure(2, 0).unwrap(), "Secrets not created: 2");
        assert_eq!(run_failure(0, 1).unwrap(), "Projects for which not all access was given: 1");
        assert_eq!(
            run_failure(2, 1).unwrap(),
            "Secrets not created: 2. Projects for which not all access was given: 1"
        );
    }

    #[test]
    fn what_is_missing_inside_a_project_without_access_is_named_once() {
        let run = [
            ("P".to_owned(), taken(&["ok"], &["b"], &["c"])),
            ("P/a".to_owned(), taken(&["ok"], &[], &[])),
            ("P/a/x".to_owned(), taken(&["ok", "c"], &[], &[])),
            ("P2".to_owned(), taken(&[], &[], &[])),
        ];
        assert_eq!(
            missing_inside(&run),
            [
                "b also needs these projects inside: P/a, P/a/x",
                "c could not be checked. If it has the parent, it also needs these projects inside: P/a",
            ]
        );
    }
}
