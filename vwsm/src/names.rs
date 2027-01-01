//! Names come from whoever can write a secret, so they aren't trusted: not on the terminal, and not as environment
//! variables.

use std::collections::HashSet;

use anyhow::{Result, bail};
use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
use icu_properties::{
    CodePointMapData, CodePointSetData,
    props::{DefaultIgnorableCodePoint, GeneralCategory, VariationSelector},
};

use crate::api::{Secret, SecretList};

/// Control characters, and the invisible ones which start a new line, change the direction or carry hidden text.
fn is_hidden(c: char) -> bool {
    let category = CodePointMapData::<GeneralCategory>::new();
    let variation_selectors = CodePointSetData::new::<VariationSelector>();
    matches!(
        category.get(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    ) || variation_selectors.contains(c)
        // They look empty although they are letters or marks. The last range also has unassigned tag characters
        || matches!(c,
            '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{3164}' | '\u{ffa0}'
                | '\u{e0000}'..='\u{e007f}')
}

/// Without control characters, and without the invisible ones. They could fake or hide output for the person or AI
/// agent who reads it, or make two names look the same. The web vault marks the same ones.
pub fn printable(name: &str) -> String {
    name.chars().filter(|c| !is_hidden(*c)).collect()
}

/// Characters which look like a space or like nothing, though they are not spaces: the hidden ones, the other ignorable
/// ones, some blank symbols and fillers, and those without a picture of their own.
fn is_blank(c: char) -> bool {
    let category = CodePointMapData::<GeneralCategory>::new();
    is_hidden(c)
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
        || matches!(category.get(c), GeneralCategory::Unassigned | GeneralCategory::PrivateUse)
        || matches!(c, '\u{2800}' | '\u{16fe4}' | '\u{1d159}')
}

/// For names which decide who gets access, where two of them must never look the same: what can't be seen is written
/// out, like `\u{200b}`, instead of being left out. Also other spaces than the plain one, and one of those at an end.
/// In a name which isn't composed (NFC), every character beyond ASCII is written out, since `ë` and `e` with two dots
/// look the same. [`unescaped`] reads it back.
pub fn visible(name: &str) -> String {
    let composed = ComposingNormalizerBorrowed::new_nfc().normalize(name) == name;
    let category = CodePointMapData::<GeneralCategory>::new();
    let last = name.chars().count().saturating_sub(1);
    name.chars()
        .enumerate()
        .map(|(i, c)| {
            let odd_space = c.is_whitespace() && (c != ' ' || i == 0 || i == last);
            // A mark at the start would sit on whatever is in front of the name
            let loose_mark = i == 0
                && matches!(
                    category.get(c),
                    GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
                );
            if c == '\\' {
                // A backslash as well, so that a name can't pass for the written out form of another one
                "\\\\".to_owned()
            } else if odd_space || loose_mark || is_blank(c) || (!composed && !c.is_ascii()) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The name which [`visible`] wrote out. `None` for a text which isn't written like that.
fn unescaped(text: &str) -> Option<String> {
    let mut name = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        name.push_str(before);
        rest = if let Some(after) = after.strip_prefix('\\') {
            name.push('\\');
            after
        } else {
            let (code, after) = after.strip_prefix("u{")?.split_once('}')?;
            if !code.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            name.push(char::from_u32(u32::from_str_radix(code, 16).ok()?)?);
            after
        };
    }
    name.push_str(rest);
    Some(name)
}

/// What is the same for two names which can look the same: composed and decomposed letters, other forms of a character
/// like wide letters, invisible characters, and any kind and number of spaces.
fn look(name: &str) -> String {
    let spaced: String = name
        .chars()
        .filter_map(|c| match c {
            // The fillers are as wide as a letter
            '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}' => Some(' '),
            c if c.is_whitespace() => Some(' '),
            c if is_blank(c) => None,
            c => Some(c),
        })
        .collect();
    let normalized = ComposingNormalizerBorrowed::new_nfkc().normalize(&spaced);
    normalized.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Which of the stored names is meant.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    /// The index of the only one
    One(usize),
    /// No stored name is it. How to name those which only look like it
    Missing(Vec<String>),
    /// More than one is or looks like it. How to name each of them
    Several(Vec<String>),
}

/// Finds the name given on the command line. Only a name which is stored like that counts, never one which only looks
/// the same. If there is such a look-alike too, the plain text isn't enough: the name has to be given with codes, like
/// [`visible`] writes it. With `any_case` upper and lower case don't matter, as for emails.
pub(crate) fn choose(stored: &[&str], wanted: &str, any_case: bool) -> Chosen {
    let fold = |name: &str| {
        if any_case {
            name.to_lowercase()
        } else {
            name.to_owned()
        }
    };
    let decoded = unescaped(wanted).filter(|name| name != wanted);
    let is_it = |name: &str| {
        let name = fold(name);
        name == fold(wanted) || decoded.as_deref().is_some_and(|decoded| name == fold(decoded))
    };
    let exact: Vec<usize> = (0..stored.len()).filter(|&i| is_it(stored[i])).collect();
    let looks = fold(&look(decoded.as_deref().unwrap_or(wanted)));
    // With codes the name is said exactly, so its look-alikes don't matter
    let alike: Vec<usize> = (0..stored.len())
        .filter(|&i| exact.contains(&i) || (decoded.is_none() || exact.is_empty()) && fold(&look(stored[i])) == looks)
        .collect();
    let spelled = || alike.iter().map(|&i| spelled(stored[i])).collect();
    match (exact.as_slice(), alike.len()) {
        ([], _) => Chosen::Missing(spelled()),
        (&[one], 1) => Chosen::One(one),
        _ => Chosen::Several(spelled()),
    }
}

/// [`visible`], with at least one code, so that it says exactly this name.
fn spelled(name: &str) -> String {
    let shown = visible(name);
    let mut chars = shown.chars();
    match chars.next() {
        Some(first) if shown == name => format!("{}{}", first.escape_unicode(), chars.as_str()),
        _ => shown,
    }
}

/// How the name at `at` is listed: what is printed can be given to [`choose`] and names exactly that one. It is written
/// with codes if another name looks the same. Only two names which are stored exactly alike can't be told apart.
pub(crate) fn listed(stored: &[&str], at: usize, any_case: bool) -> String {
    let name = stored[at];
    let says_it = |text: &String| choose(stored, text, any_case) == Chosen::One(at);
    // The last one for names where the other two can be read as another stored name, which has backslashes
    [visible(name), spelled(name)]
        .into_iter()
        .find(says_it)
        .unwrap_or_else(|| name.chars().map(|c| c.escape_unicode().to_string()).collect())
}

/// Variables which make a shell, an interpreter or a common tool run other code, trust another certificate or send its
/// traffic elsewhere. Such a list is never complete, which is why `--env` is the safer way. The web vault has the same
/// list for the names it suggests.
const DENIED: &[&str] = &[
    // Shells, and what they load or read at their start
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "BASH_LOADABLES_PATH",
    "PS0",
    "PS1",
    "PS2",
    "PS3",
    "PS4",
    "PROMPT",
    "PROMPT_COMMAND",
    "RPROMPT",
    "IFS",
    "PATH",
    "CDPATH",
    "GLOBIGNORE",
    "EXECIGNORE",
    "HOME",
    "SHELL",
    "ZDOTDIR",
    "ZSH",
    "FPATH",
    "MODULE_PATH",
    "NULLCMD",
    "READNULLCMD",
    "INPUTRC",
    "TERMINFO",
    "TERMINFO_DIRS",
    "TERMCAP",
    // The C library: code, message files and name lookup
    "GCONV_PATH",
    "GLIBC_TUNABLES",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "MALLOC_TRACE",
    // Windows
    "COMSPEC",
    "PATHEXT",
    "PSMODULEPATH",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "SYSTEMROOT",
    "WINDIR",
    // Interpreters and their package managers
    "VIRTUAL_ENV",
    "CONDARC",
    "CLASSPATH",
    "JAVA_HOME",
    "JAVA_OPTS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "MAVEN_OPTS",
    "MAVEN_ARGS",
    "MAVEN_HOME",
    "M2_HOME",
    "GRADLE_OPTS",
    "GRADLE_USER_HOME",
    "ANT_OPTS",
    "ANT_ARGS",
    "SBT_OPTS",
    "NUGET_PACKAGES",
    "NUGET_PLUGIN_PATHS",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "COMPOSER",
    "COMPOSER_HOME",
    "COMPOSER_VENDOR_DIR",
    "R_HOME",
    "R_LIBS",
    "R_LIBS_SITE",
    "R_LIBS_USER",
    "R_PROFILE",
    "R_PROFILE_USER",
    "R_ENVIRON",
    "R_ENVIRON_USER",
    "TCLLIBPATH",
    "TCL_LIBRARY",
    "TK_LIBRARY",
    "ELIXIR_ERL_OPTIONS",
    "GUILE_LOAD_PATH",
    "AWKPATH",
    "AWKLIBPATH",
    "IRBRC",
    "GEMRC",
    "NVM_DIR",
    // Compilers and build tools
    "CC",
    "CXX",
    "CPP",
    "AR",
    "AS",
    "LD",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CPATH",
    "C_INCLUDE_PATH",
    "LIBRARY_PATH",
    "COMPILER_PATH",
    "GCC_EXEC_PREFIX",
    "PKG_CONFIG",
    "PKG_CONFIG_PATH",
    "MAKE",
    "MAKEFLAGS",
    "MAKEFILES",
    "MFLAGS",
    "GNUMAKEFLAGS",
    "TAR_OPTIONS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTDOC",
    "RUSTFLAGS",
    "GOBIN",
    "GOCACHE",
    "GOENV",
    "GOEXPERIMENT",
    "GOFLAGS",
    "GOINSECURE",
    "GOMODCACHE",
    "GONOPROXY",
    "GONOSUMDB",
    "GOPATH",
    "GOPRIVATE",
    "GOPROXY",
    "GOROOT",
    "GOSUMDB",
    "GOTOOLCHAIN",
    "GOWORK",
    "CGO_CFLAGS",
    "CGO_CPPFLAGS",
    "CGO_CXXFLAGS",
    "CGO_LDFLAGS",
    // Editors, pagers, database clients and other programs which a tool starts or which start one
    "EDITOR",
    "VISUAL",
    "SUDO_EDITOR",
    "VIM",
    "VIMINIT",
    "VIMRUNTIME",
    "GVIMINIT",
    "MYVIMRC",
    "EXINIT",
    "NVIM_APPNAME",
    "EMACSLOADPATH",
    "PAGER",
    "MANPAGER",
    "SYSTEMD_PAGER",
    "LESS",
    "LESSOPEN",
    "LESSCLOSE",
    "LESSEDIT",
    "LESSKEY",
    "LESSKEYIN",
    "LESSKEY_SYSTEM",
    "BROWSER",
    "SUDO_ASKPASS",
    "PSQLRC",
    "PSQL_EDITOR",
    "PSQL_PAGER",
    "PGSYSCONFDIR",
    "PGSERVICEFILE",
    "MYSQL_HOME",
    "MYSQL_PAGER",
    "GH_BROWSER",
    "GH_CONFIG_DIR",
    "GH_EDITOR",
    "GH_HOST",
    "GH_PAGER",
    "RSYNC_RSH",
    "CVS_RSH",
    "BORG_PASSCOMMAND",
    "BORG_RSH",
    "BORG_REMOTE_PATH",
    "RESTIC_PASSWORD_COMMAND",
    "RCLONE_CONFIG",
    "RCLONE_PASSWORD_COMMAND",
    "GNUPGHOME",
    // Containers, clusters and clouds: which server is talked to and what its configuration runs
    "KUBECONFIG",
    "KUBE_CONFIG_PATH",
    "KUBE_EDITOR",
    "KUBERNETES_MASTER",
    "KUBECTL_EXTERNAL_DIFF",
    "KUSTOMIZE_PLUGIN_HOME",
    "TALOSCONFIG",
    "BUILDKIT_HOST",
    "CONTAINER_HOST",
    "CONTAINERS_CONF",
    "REGISTRY_AUTH_FILE",
    "TERRAFORM_CONFIG",
    "TF_DATA_DIR",
    "TF_PLUGIN_CACHE_DIR",
    "TF_REATTACH_PROVIDERS",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_DATA_PATH",
    "AWS_CA_BUNDLE",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CONFIG_DIR",
    "AZURE_EXTENSION_DIR",
    // TLS, certificates and logins of the system, and configuration of downloads
    "CURL_CA_BUNDLE",
    "CURL_HOME",
    "CURL_SSL_BACKEND",
    "REQUESTS_CA_BUNDLE",
    "HTTPLIB2_CA_CERTS",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
    "NIX_SSL_CERT_FILE",
    "GNUTLS_SYSTEM_PRIORITY_FILE",
    "SSLKEYLOGFILE",
    "SASL_PATH",
    "GSS_MECH_CONFIG",
    "WGETRC",
    "SYSTEM_WGETRC",
    "NETRC",
    // Plugins of graphical and media libraries
    "GIO_MODULE_DIR",
    "GTK_PATH",
    "GTK_MODULES",
    "QT_PLUGIN_PATH",
    "GST_PLUGIN_PATH",
    "MAGICK_CONFIGURE_PATH",
];
const DENIED_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PERL",
    "RUBY",
    "GEM_",
    "GIT_",
    "SSH_",
    "SSL_CERT_",
    "OPENSSL_",
    "VWSM_",
    "XDG_",
    "ANSIBLE_",
    "DOCKER_",
    "COMPOSE_",
    "BUILDX_",
    "HELM_",
    "TF_CLI_",
    "CLOUDSDK_",
    "AWS_ENDPOINT_URL",
    "AWS_CONTAINER_",
    "NODE_",
    "NPM_CONFIG_",
    "YARN_",
    "PNPM_",
    "COREPACK_",
    "BUN_",
    "DENO_",
    "PIP_",
    "PIPX_",
    "PIPENV_",
    "POETRY_",
    "PYENV_",
    "CONDA_",
    "UV_",
    "BUNDLE_",
    "LUA_",
    "JULIA_",
    "ERL_",
    "DOTNET_",
    "CORECLR_",
    "COR_",
    "CARGO_",
    "RUSTUP_",
    "CMAKE_",
    "SYSTEMD_",
    "PASSWORD_STORE_",
    "KRB5_",
    "LDAP",
];
const DENIED_SUFFIX: &str = "_PROXY";

pub fn check_variable_name(name: &str) -> Result<()> {
    let is_valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !is_valid {
        bail!("{name:?} is not a valid name for an environment variable")
    }
    // In any case, since some tools look for the lower case ones too
    let upper = name.to_ascii_uppercase();
    if DENIED.contains(&upper.as_str())
        || DENIED_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
        || upper.ends_with(DENIED_SUFFIX)
    {
        bail!("{name:?} is not allowed: this environment variable can change what a command does")
    }
    Ok(())
}

/// Of the entry and of the value. Longer names are hard to use, and the server refuses very long ones.
const MAX_PART: usize = 60;

/// "Büro-NAS 2" becomes "BURO_NAS_2". Empty when nothing of it can be in the name of an environment variable.
fn to_variable(text: &str) -> String {
    let category = CodePointMapData::<GeneralCategory>::new();
    let decomposed = DecomposingNormalizerBorrowed::new_nfkd().normalize(text);
    let is_mark = |c: char| {
        matches!(
            category.get(c),
            GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
        )
    };
    let mut name = String::new();
    for c in decomposed.chars().filter(|c| !is_mark(*c)).flat_map(char::to_uppercase) {
        if c.is_ascii_uppercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('_') {
            name.push('_');
        }
        // One more, for the `_` at the start which goes away
        if name.len() > MAX_PART {
            break;
        }
    }
    name.truncate(MAX_PART);
    let name = name.strip_prefix('_').unwrap_or(&name);
    name.strip_suffix('_').unwrap_or(name).to_owned()
}

/// Changes a name which `vwsm run` would refuse.
fn allowed(name: &str) -> String {
    let refused = DENIED.contains(&name) || DENIED_PREFIXES.iter().any(|prefix| name.starts_with(prefix));
    let mut name = if refused {
        format!("MY_{name}")
    } else {
        name.to_owned()
    };
    if name.ends_with(DENIED_SUFFIX) {
        name.push_str("_VALUE");
    }
    name
}

/// A name for a value of a vault entry, which programs can use for an environment variable. The web vault suggests the
/// same ones, see its `suggested-names.ts`. It isn't one of the `used` ones, and is added to them.
pub fn suggest(entry: &str, value: &str, used: &mut HashSet<String>) -> String {
    let parts = [to_variable(entry), to_variable(value)];
    let mut base = parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("_");
    if base.is_empty() {
        base = "SECRET".to_owned();
    }
    if base.starts_with(|c: char| c.is_ascii_digit()) {
        base.insert(0, '_');
    }
    let mut name = allowed(&base);
    // With a number at the end it can be a refused one again, like `GEM_2`
    let mut count = 1;
    while used.contains(&name) {
        count += 1;
        name = allowed(&format!("{base}_{count}"));
    }
    used.insert(name.clone());
    name
}

/// The secrets for `vwsm run`: the ones with these names, or all of them for `None`.
///
/// A secret which can't be decrypted never stands in the way of a name that was found, or everybody with write access
/// could stop the others. It is an error if a name wasn't found, since it may be that one, and if all were asked for.
pub fn select<'a>(list: &'a SecretList, names: Option<&[String]>) -> Result<Vec<&'a Secret>> {
    let unreadable = list.unreadable.iter().map(|secret| secret.id.as_str()).collect::<Vec<_>>().join(", ");
    let Some(names) = names else {
        if !unreadable.is_empty() {
            bail!("These secrets can't be decrypted: {unreadable}. Name the ones you need with --env")
        }
        let mut seen = HashSet::new();
        for secret in &list.secrets {
            if let Err(error) = check_variable_name(&secret.name) {
                bail!("{}: {error}", secret.id)
            }
            if !seen.insert(&secret.name) {
                bail!("The name {} exists more than once, use --project", secret.name)
            }
        }
        return Ok(list.secrets.iter().collect());
    };

    let mut selected = Vec::new();
    let mut seen = HashSet::new();
    for name in names {
        check_variable_name(name)?;
        if !seen.insert(name) {
            continue;
        }
        let mut matches = list.secrets.iter().filter(|secret| secret.name == *name);
        match (matches.next(), matches.next()) {
            (Some(secret), None) => selected.push(secret),
            (Some(_), Some(_)) => bail!("The name {name} exists more than once, use --project"),
            (None, _) if unreadable.is_empty() => bail!("There is no secret {name} you can read"),
            (None, _) => bail!("There is no secret {name}, or it is one that can't be decrypted: {unreadable}"),
        }
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::Unreadable;

    #[test]
    fn what_loads_code_or_trusts_something_is_refused() {
        for name in [
            // From the review
            "ANSIBLE_CONFIG",
            "ANSIBLE_LIBRARY",
            "KUBECONFIG",
            "AWS_CONFIG_FILE",
            "XDG_CONFIG_HOME",
            "VIMINIT",
            "LUA_INIT",
            "FPATH",
            "MODULE_PATH",
            "CURL_HOME",
            "CLASSPATH",
            "NODE_EXTRA_CA_CERTS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "OPENSSL_ENGINES",
            "DOCKER_HOST",
            "GOPROXY",
            "PIP_INDEX_URL",
            "UV_INDEX_URL",
            // One or two of each family
            "NULLCMD",
            "INPUTRC",
            "TERMINFO",
            "HOSTALIASES",
            "LOCPATH",
            "CONDARC",
            "VIRTUAL_ENV",
            "COREPACK_HOME",
            "DENO_CERT",
            "JAVA_HOME",
            "MAVEN_OPTS",
            "DOTNET_STARTUP_HOOKS",
            "CORECLR_PROFILER",
            "PHPRC",
            "PHP_INI_SCAN_DIR",
            "R_PROFILE_USER",
            "TCLLIBPATH",
            "ERL_AFLAGS",
            "AWKPATH",
            "GOTOOLCHAIN",
            "CC",
            "RUSTC_WRAPPER",
            "CARGO_HOME",
            "LDFLAGS",
            "CMAKE_TOOLCHAIN_FILE",
            "VIMRUNTIME",
            "EMACSLOADPATH",
            "LESSKEY",
            "PSQLRC",
            "MYSQL_HOME",
            "GH_HOST",
            "WGETRC",
            "NETRC",
            "SSLKEYLOGFILE",
            "KRB5_CONFIG",
            "LDAPRC",
            "SASL_PATH",
            "GNUPGHOME",
            "COMPOSE_FILE",
            "CONTAINERS_CONF",
            "HELM_PLUGINS",
            "TF_CLI_ARGS",
            "KUBECTL_EXTERNAL_DIFF",
            "AWS_ENDPOINT_URL_S3",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CA_BUNDLE",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "AZURE_CONFIG_DIR",
            "BORG_PASSCOMMAND",
            "RESTIC_PASSWORD_COMMAND",
            "RCLONE_CONFIG",
            "QT_PLUGIN_PATH",
            "PSModulePath",
            "COMSPEC",
            "APPDATA",
            "USERPROFILE",
        ] {
            assert!(check_variable_name(name).is_err(), "{name}");
            assert!(check_variable_name(&name.to_ascii_lowercase()).is_err(), "{name}");
        }
        // What a job most likely needs as a secret stays possible
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
            "TF_VAR_password",
            "DB_PASSWORD",
            "PGPASSWORD",
            "DATABASE_URL",
            "API_KEY",
            "RESTIC_PASSWORD",
            "BORG_PASSPHRASE",
            "COMPOSER_AUTH",
            "NUGET_API_KEY",
        ] {
            assert!(check_variable_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn names_which_decide_about_access_never_look_the_same() {
        assert_eq!(visible("O\u{200b}ps"), "O\\u{200b}ps");
        assert_eq!(visible(r"O\u{200b}ps"), r"O\\u{200b}ps");
        assert_eq!(visible(" Ops Team "), r"\u{20}Ops Team\u{20}");
        assert_eq!(visible("Ops\u{a0}Team\u{1b}"), r"Ops\u{a0}Team\u{1b}");
        assert_eq!(visible("Zoë@example.com"), "Zoë@example.com");
    }

    /// Composed and decomposed letters, spaces at the end, and blank or invisible characters.
    const ALIKE: [(&str, &str); 9] = [
        ("Zo\u{eb}", "Zoe\u{308}"),
        ("Ops", "Ops "),
        ("Ops", "Ops\u{2800}"),
        ("Ops", "Ops\u{200b}"),
        ("Ops", "Ops\u{3164}"),
        ("Ops", "O\u{34f}ps"),
        ("Ops Team", "Ops\u{a0}Team"),
        ("Ops Team", "Ops\u{2800}Team"),
        ("\u{c5}ke", "\u{212b}ke"),
    ];

    #[test]
    fn names_which_look_the_same_are_printed_differently_and_read_back() {
        for (a, b) in ALIKE {
            assert_ne!(visible(a), visible(b), "{a:?} {b:?}");
            assert_eq!(look(a), look(b), "{a:?} {b:?}");
        }
        assert_eq!(visible("Zoe\u{308}"), r"Zoe\u{308}");
        assert_eq!(visible("Ops\u{2800}"), r"Ops\u{2800}");
        assert_eq!(visible("\u{301}a"), r"\u{301}a");
        for name in ALIKE.iter().flat_map(|&(a, b)| [a, b]).chain([r"A\B", r"A\u{41}", "", " "]) {
            assert_eq!(unescaped(&visible(name)).as_deref(), Some(name), "{name:?}");
            assert_eq!(unescaped(&spelled(name)).as_deref(), Some(name), "{name:?}");
        }
        for not_written_so in [r"A\B", r"\u{}", r"\u{110000}", r"\u{+41}", r"\u41", "\\"] {
            assert_eq!(unescaped(not_written_so), None, "{not_written_so}");
        }
    }

    #[test]
    fn a_name_which_only_looks_the_same_is_never_chosen() {
        for (a, b) in ALIKE {
            for (wanted, other) in [(a, b), (b, a)] {
                // Alone, the other one is not it
                assert!(matches!(choose(&[other], wanted, false), Chosen::Missing(found) if found.len() == 1));
                // With both, the plain name is refused, and each printed form says exactly one
                let stored = [wanted, other, "Else"];
                if unescaped(wanted).as_deref() == Some(wanted) {
                    assert!(matches!(choose(&stored, wanted, false), Chosen::Several(found) if found.len() == 2));
                }
                assert_eq!(choose(&stored, &spelled(wanted), false), Chosen::One(0), "{wanted:?}");
                assert_eq!(choose(&stored, &spelled(other), false), Chosen::One(1), "{other:?}");
            }
        }
    }

    #[test]
    fn a_listed_name_says_exactly_one() {
        let look_alikes: [&[&str]; 4] = [
            &["Developers", "Developers\u{2800}", "Else"],
            &["finance", "\u{fb01}nance"],
            &[r"A\B", r"A\B ", r"A\\B"],
            &["", " "],
        ];
        for stored in look_alikes {
            for (at, name) in stored.iter().enumerate().filter(|(_, name)| !name.is_empty()) {
                let listed = listed(stored, at, false);
                assert_eq!(choose(stored, &listed, false), Chosen::One(at), "{name:?} as {listed}");
            }
        }
        // Both of two which look the same have codes, one without a look-alike is printed as it is
        let stored = ["Developers", "Developers\u{2800}", "Else"];
        assert!(listed(&stored, 0, false).contains(r"\u{"));
        assert!(listed(&stored, 1, false).contains(r"\u{"));
        assert_eq!(listed(&stored, 2, false), "Else");
    }

    #[test]
    fn a_name_is_chosen_as_it_is_stored() {
        assert_eq!(choose(&["Ops", "ops"], "Ops", false), Chosen::One(0));
        assert_eq!(choose(&["Ops"], "ops", false), Chosen::Missing(Vec::new()));
        assert_eq!(choose(&["Ben@example.com"], "ben@EXAMPLE.com", true), Chosen::One(0));
        assert!(matches!(choose(&["a@x.de", "A@x.de"], "a@x.de", true), Chosen::Several(_)));
        // A backslash which is part of the name, as typed and as printed
        assert_eq!(choose(&[r"A\B"], r"A\B", false), Chosen::One(0));
        assert_eq!(choose(&[r"A\B"], r"A\\B", false), Chosen::One(0));
        // Both readings are there
        assert!(matches!(choose(&[r"A\\B", r"A\B"], r"A\\B", false), Chosen::Several(_)));
        assert_eq!(choose(&[r"A\\B", r"A\B"], r"A\\\\B", false), Chosen::One(0));
    }

    #[test]
    fn names_that_can_run_code_are_refused() {
        let denied = "LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES BASH_ENV ENV SHELLOPTS BASHOPTS PS4 IFS PATH HOME \
             ZDOTDIR NODE_OPTIONS NODE_PATH PYTHONPATH PYTHONSTARTUP PERL5OPT PERL5LIB RUBYOPT RUBYLIB GEM_HOME \
             JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS GIT_SSH_COMMAND GIT_CONFIG_COUNT SSH_ASKPASS \
             HTTPS_PROXY https_proxy All_Proxy SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE REQUESTS_CA_BUNDLE EDITOR \
             VISUAL PAGER VWSM_SERVER VWSM_ACCESS_TOKEN path ld_preload PS0 PS1 PS2 PROMPT_COMMAND SHELL OPENSSL_CONF \
             OPENSSL_MODULES SUDO_EDITOR MANPAGER SYSTEMD_PAGER LESSOPEN LESSCLOSE BROWSER SUDO_ASKPASS RSYNC_RSH CVS_RSH \
             MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS GOFLAGS TAR_OPTIONS GCONV_PATH GLIBC_TUNABLES NPM_CONFIG_PREFIX \
             npm_config_script_shell prompt_command";
        for name in denied.split_whitespace() {
            assert!(check_variable_name(name).is_err(), "{name}");
        }
        for name in ["", "1PASSWORD", "WITH SPACE", "WITH-DASH", "A=B", "NEW\nLINE", "ÜMLAUT", "NUL\0"] {
            assert!(check_variable_name(name).is_err(), "{name:?}");
        }
        for name in "DB_PASSWORD API_KEY GITHUB_TOKEN GITLAB_TOKEN _X HOMEPAGE_KEY ENVIRONMENT x".split_whitespace() {
            check_variable_name(name).unwrap();
        }
    }

    #[test]
    fn printable_names_have_no_hidden_characters() {
        assert_eq!(printable("a\x1b[2J\x1b]0;x\x07b"), "a[2J]0;xb");
        assert_eq!(printable("one\r\nid  two\t"), "oneid  two");
        assert_eq!(printable("\u{202e}rtl\u{2066}\u{2028}\u{85}\u{9b}31m\u{7f}\u{e0041}"), "rtl31m");
        // A zero width space, a soft hyphen, a word joiner, the Arabic letter mark, variation selectors and fillers
        let invisible = "\u{200b}\u{200c}\u{200d}\u{ad}\u{2060}\u{61c}\u{feff}\u{180e}\u{180b}\u{fe00}\u{fe0f}\
             \u{e0100}\u{34f}\u{115f}\u{1160}\u{17b4}\u{17b5}\u{3164}\u{ffa0}\u{fff9}\u{1d173}\u{e0000}";
        assert_eq!(printable(&format!("a{invisible}b")), "ab");
        assert_eq!(printable("Zugang für Übung ✓ 日本 ❤\u{fe0f} e\u{301}"), "Zugang für Übung ✓ 日本 ❤ e\u{301}");
    }

    /// The names for these values of one entry, like `suggestNames` of the web vault.
    fn suggested(entry: &str, values: &[&str]) -> Vec<String> {
        let mut used = HashSet::new();
        values.iter().map(|value| suggest(entry, value, &mut used)).collect()
    }

    /// The cases of `suggested-names.spec.ts` of the web vault.
    #[test]
    fn suggested_names_are_those_of_the_web_vault() {
        let joined = suggested("Shop database", &["username", "password", "API token"]);
        assert_eq!(joined, ["SHOP_DATABASE_USERNAME", "SHOP_DATABASE_PASSWORD", "SHOP_DATABASE_API_TOKEN"]);
        let long = format!("{} {}", "a".repeat(59), "b".repeat(1000));
        let shortened = format!("{}_PASSWORD", "A".repeat(59));
        for (entry, value, name) in [
            ("  Fritz!Box (Büro) ", "password", "FRITZ_BOX_BURO_PASSWORD"),
            ("Straße", "password", "STRASSE_PASSWORD"),
            ("3D printer", "password", "_3D_PRINTER_PASSWORD"),
            ("密码", "password", "PASSWORD"),
            ("", "password", "PASSWORD"),
            ("Git", "password", "MY_GIT_PASSWORD"),
            ("ssh nas", "password", "MY_SSH_NAS_PASSWORD"),
            ("Python", "password", "MY_PYTHON_PASSWORD"),
            ("GitLab", "password", "GITLAB_PASSWORD"),
            ("NAS", "private_key", "NAS_PRIVATE_KEY"),
            ("SSH", "private_key", "MY_SSH_PRIVATE_KEY"),
            ("Node", "options", "MY_NODE_OPTIONS"),
            ("", "Path", "MY_PATH"),
            ("npm config", "token", "MY_NPM_CONFIG_TOKEN"),
            ("NAS", "proxy", "NAS_PROXY_VALUE"),
            ("ssh", "proxy", "MY_SSH_PROXY_VALUE"),
            (&long, "password", &shortened),
        ] {
            assert_eq!(suggested(entry, &[value]), [name], "{entry:?} {value:?}");
            check_variable_name(name).unwrap();
        }
        assert_eq!(suggested("密码", &["gem", "Gem"]), ["GEM", "MY_GEM_2"]);
        let twice = suggested("NAS", &["password", "Password", "pass-word"]);
        assert_eq!(twice, ["NAS_PASSWORD", "NAS_PASSWORD_2", "NAS_PASS_WORD"]);
        assert_eq!(suggested("密码", &["密码", ""]), ["SECRET", "SECRET_2"]);
    }

    #[test]
    fn a_name_which_is_taken_gets_a_number() {
        let mut used = HashSet::from(["NAS_PASSWORD".to_owned(), "NAS_PASSWORD_2".to_owned()]);
        assert_eq!(suggest("NAS", "password", &mut used), "NAS_PASSWORD_3");
        assert_eq!(suggest("NAS", "password", &mut used), "NAS_PASSWORD_4");
    }

    fn list(names: &[&str], unreadable: &[&str]) -> SecretList {
        let secret = |(id, name): (usize, &&str)| Secret {
            id: id.to_string(),
            name: (*name).to_owned(),
            value: None,
            outdated: false,
            note: None,
            project: None,
            revision: None,
            expiry: None,
            bad_expiry: false,
        };
        SecretList {
            secrets: names.iter().enumerate().map(secret).collect(),
            unreadable: unreadable
                .iter()
                .map(|id| Unreadable {
                    id: (*id).to_owned(),
                    revision: None,
                })
                .collect(),
        }
    }

    fn selected(list: &SecretList, names: Option<&[&str]>) -> Result<Vec<String>> {
        let names: Option<Vec<String>> = names.map(|names| names.iter().map(|n| (*n).to_owned()).collect());
        Ok(select(list, names.as_deref())?.into_iter().map(|secret| secret.name.clone()).collect())
    }

    #[test]
    fn only_the_named_secrets_are_selected() {
        let secrets = list(&["A", "B", "TWICE", "TWICE", "BASH_ENV"], &[]);
        assert_eq!(selected(&secrets, Some(&["B", "A", "B"])).unwrap(), ["B", "A"]);
        for refused in ["MISSING", "TWICE", "BASH_ENV", "a"] {
            assert!(selected(&secrets, Some(&["A", refused])).is_err(), "{refused}");
        }
    }

    #[test]
    fn all_secrets_need_safe_and_unique_names() {
        assert_eq!(selected(&list(&["A", "B"], &[]), None).unwrap(), ["A", "B"]);
        for refused in ["BASH_ENV", "A", "not a name"] {
            assert!(selected(&list(&["A", refused], &[]), None).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_unreadable_secret_only_matters_if_it_may_be_the_wanted_one() {
        let secrets = list(&["A"], &["broken"]);
        assert_eq!(selected(&secrets, Some(&["A"])).unwrap(), ["A"]);
        assert!(selected(&secrets, Some(&["B"])).unwrap_err().to_string().contains("broken"));
        assert!(selected(&secrets, None).unwrap_err().to_string().contains("broken"));
    }
}
