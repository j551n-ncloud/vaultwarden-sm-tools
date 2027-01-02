# vwsm

`vwsm` is a command line tool for the Secrets Manager API of [this Vaultwarden fork](https://github.com/j551n-ncloud/vaultwarden-sm/tree/secrets-manager).
It encrypts and decrypts all names and values on your computer. The server only stores encrypted data.

Status: proof of concept. Do not store real secrets with it.

## Terms

| Term | Meaning |
|---|---|
| Project | A group of secrets |
| Machine account | An identity for a program, with read or write access to projects |
| Access token | The credential of a machine account |
| Organization key | The key that encrypts all data of an organization |
| Vault entry | A login or another item in the password vault |
| Member | A person in an organization who is not an Owner or Admin |
| Group | A set of members |
| Access entry | Read access, or read and write access, to one project |
| Connected secret | A secret that is connected to one value of a vault entry |

## Limits

- The tool does not support accounts with V2 encryption.
- An encrypted text does not say which field or which secret it belongs to. This is part of the Bitwarden format.
- Thus a server that an attacker controls can show a value as a name, or give one secret the value of another.
- Two-factor login supports an authenticator app and email codes. It does not support security keys, Duo or YubiKey.
- For a machine account, the tool gives access only when it creates the account or a project.
- The tool never removes or changes the access of a machine account.
- The tool cannot read secrets with the login of a person.
- The server needs `ORG_EVENTS_ENABLED=true` to record events.
- The tool shows a maximum of 200 events.
- A value can have a maximum of 26,191 bytes.
- Each login counts against the login rate limit of the server.
- The default limit is 10 logins in sequence, and then one login each minute.
- Each `admin` command does a new login. The other commands use a [saved session](#saved-session).
- With two-factor login, each `admin` command counts as two logins. An email code counts as one more.

## Setup

1. Install Rust.
2. Clone [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools) and open its folder `vwsm`.
3. Run `cargo build --release`.
4. Copy `target/release/vwsm` to a folder in your `PATH`.
5. Set the address of the server: `export VWSM_SERVER=https://vault.example.com`.

The server address must use `https`. The tool accepts `http` only for `localhost`, `127.0.0.1` and `[::1]`.

### A server with a private certificate authority

A certificate authority (CA) signs the certificate of a server. The tool trusts the public CAs that are built into it.
It does not use the certificate store of the system, or `SSL_CERT_FILE`.

1. Get the certificate of your CA as a PEM file, for example `homelab-ca.pem`.
2. Set the path of the file: `export VWSM_CA_FILE=/etc/ssl/homelab-ca.pem`.
3. Run `vwsm projects` to test the connection.

The tool then trusts the CAs in this file and the public CAs. The file can contain more than one certificate.
If the tool cannot read or use the file, it stops before it sends a request.
No setting turns the certificate check off.

CAUTION: The owner of a CA in this file can pretend to be your server. Protect the file against changes.

### Time limits

Each request has a time limit, so that a job without a person never hangs.

| Limit | Time |
|---|---|
| Connection, with TLS | 15 seconds |
| Whole request, with the answer | 60 seconds |

To change the limit for a whole request, set `VWSM_REQUEST_TIMEOUT` to a number of seconds from 1 to 3600.
A command can send more than one request, and the limit applies to each one.
If the time runs out, the tool prints an error that starts with `Error: timeout` and exits with code 1.
A change that the tool sent can still be done on the server. Read the secret again before you repeat the change.

The [Ansible plugin](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) has its own limit, `VWSM_TIMEOUT`, for the whole lookup.

### Wrong arguments

For wrong arguments, the tool exits with code 2. The error does not repeat what you typed, because it can be a secret.

## Use as a person

You must be an Owner or Admin of the organization.
A member can only use some commands. See [Use as a member](#use-as-a-member).

1. Set your email address: `export VWSM_EMAIL=you@example.com`.
2. Show your organizations: `vwsm admin orgs`.
3. If the Secrets Manager of the organization is off, switch it on: `vwsm admin enable <org>`. You must be an Owner.
4. Create a project: `vwsm admin create-project <org> infra`.
5. Create a secret: `vwsm admin create-secret <org> <project> DB_PASSWORD`.
6. Create a machine account: `vwsm admin create-machine <org> <project> ci`.
7. Create an access token: `vwsm admin create-token <org> <machine> ci --expires-days 90`.
8. Store the token in a safe location. The tool cannot show it again.

The tool asks for the master password and for the value of the secret.
At the prompt for a value, type or paste one line only.
The tool refuses several lines, and also a line that starts with `-----BEGIN`. It discards the rest of the input.
For a value with several lines, for example a private key, use stdin: `vwsm admin create-secret <org> <project> KEY < file`.

The tool refuses a machine account or a project that is not in the organization `<org>`.

CAUTION: `vwsm admin disable <org>` stops all machine accounts of the organization. They cannot read any more.

An Owner switches the Secrets Manager of an organization off with `vwsm admin disable <org>`.
A new organization is off. The tool deletes nothing. After `vwsm admin enable <org>`, all data is there again.
While it is off, a machine account gets the message of a refused login.

WARNING: The tokens of a machine account still work after an Owner or Admin leaves or loses the role.
A token belongs to the machine account, not to the person.
Do these steps for each machine account that the person could manage:

1. Revoke all access tokens.
2. Create new access tokens.
3. Change the values that the person knew.

| Task | Command |
|---|---|
| See who read or changed a secret | `vwsm admin events <org>` |
| See the tokens of a machine account | `vwsm admin list-tokens <org> <machine>` |
| Stop a token immediately | `vwsm admin revoke-token <machine> <token>` |
| Get a secret back from the trash | `vwsm admin restore <org> <secret>` |

CAUTION: `vwsm admin empty-trash` deletes the secrets in the trash permanently. You cannot restore them.

The command deletes only the secrets that it shows. If a person changes one of these secrets before you confirm, the server refuses the request.
The tool sends 500 secrets in each request.
If a later request fails, the error shows how many secrets are deleted already.

### Export and import

The export file has the format that Bitwarden documents for its Secrets Manager.
It contains the projects and the secrets that are not in the trash.
It does not contain machine accounts, access tokens, access entries, old versions or connections to vault entries.
Only an Owner or Admin can use these commands.

#### Export

WARNING: The file contains every value in clear text. Anyone who reads the file has all secrets.

1. Run `vwsm admin export <org> --output secrets.json`.
2. Read the warnings.
3. Delete the file when you do not need it.

The tool creates the file so that only your user can read it. It never replaces a file.
Without `--output`, the tool writes to stdout. It refuses this if stdout is a terminal.
Each read of a value is an event in the event log.

| Warning | Meaning |
|---|---|
| `skipped the project` or `skipped the secret` | The tool cannot decrypt it. It is not in the file. |
| `may be outdated` | The vault entry was changed. The file has the value that the secret stores. |
| `has an empty value` | The file contains the secret, but an import refuses the file. |

#### Import

1. Run `vwsm admin import <org> secrets.json`.
2. Read the numbers that the tool shows.
3. Type `yes`.

The tool checks the whole file before it writes anything.
A project with the name of an existing project is not created again. Its secrets go into the existing project.
The tool always creates new secrets, also if a secret with the same name exists.
A new project inside another project takes over its machine accounts. See [Projects inside projects](#projects-inside-projects).

To read the file from stdin, use `-` as the file and add `--yes`.
Without a terminal, add `--yes`.

The tool accepts these lengths, in bytes: 687 for a name, 26,191 for a value and 7,439 for a note.
These are the limits of a server with default settings.

CAUTION: If a write fails, the import stops. The tool does not remove what it created.
The error shows the entry that failed and how many projects and secrets the tool created.
A second import creates these secrets again. Move the first ones to the trash before you repeat the import.

### Access for members and groups

An Owner or Admin gives a member or a group access to one project.
An Owner or Admin always has access to all projects. They do not need an access entry.
The level of a member is the highest level of their own entry and the entries of their groups.
Only confirmed members get access. A revoked member has no access.
Group entries count only while the server has groups on (`ORG_GROUPS_ENABLED=true`).
An access entry on `Apps` gives nothing on `Apps/grafana`. See [Projects inside projects](#projects-inside-projects).

WARNING: Access to a project gives all values of its secrets.
This includes values from vault entries that the person cannot see in the password vault.

1. Find the ID of the project: `vwsm admin list-projects <org>`.
2. Give read access to a member: `vwsm admin give-access <org> <project> --member ben@example.com`.
3. Give read and write access to a group: `vwsm admin give-access <org> <project> --group Developers --write`.
4. Show the entries of the project: `vwsm admin list-access <org> <project>`.

Use exactly one of `--member` and `--group`.
For `<org>` and `<project>`, use the ID.
The tool ignores upper and lower case in an email address. It compares a group name exactly.
For names that look the same, see [Names that look the same](#names-that-look-the-same).

`give-access` adds an entry or changes its level. Without `--write`, the level is read.
Thus `give-access` without `--write` changes a write entry to read.
`give-access` and `remove-access` print nothing.

`list-access` prints one line for each entry. The members come first. Each part is in the order of the names.

```text
member  ben@example.com  read
group  Developers  write
```

To take access away, do these steps:

1. Run `vwsm admin remove-access <org> <project> --member ben@example.com`.
2. Run `vwsm admin list-access <org> <project>`.
3. Make sure that no group of the member has an entry.

The command also succeeds if there is no such entry.

CAUTION: A person who had access knows the values. Change the values that the person could read.

CAUTION: A member with a Custom role that allows "Manage groups" or "Manage users" can join a group that has entries.
Give entries to members, not to groups, if this is not acceptable.

The commands fail with exit code 1 in these cases:

| Condition |
|---|
| The member or the group does not exist. |
| Two groups have the name, or names that look the same. |
| Two members have the email, or emails that look the same. |
| You use `--group` and the server has groups off. |
| The server refuses the request. |

Wrong arguments give exit code 2.
`give-access` and `remove-access` also send the email or the group name to the server.
The server changes nothing if the member or group has a different one at that moment.
A server from an older version of this fork ignores these names, thus it does not refuse such a change.

If a second person changes the entries at the same time, the tool reads them again and tries one more time.
The tool does this also if the server refuses the name.
The tool reads the name again. The command stops if the name now means a different member or group, or none.

#### Names that look the same

Two names can be different and still look the same on your screen. Examples are:

- a name with a space or an invisible character at the end
- a letter such as `ë` that is stored as one character, or as `e` and two dots

`list-access` shows characters that you cannot see as a code, for example `\u{200b}`. It shows `\` as `\\`.
If a name stores letters and marks separately, `list-access` shows each character beyond ASCII as a code.
If another member or group of the organization has a name that looks the same, `list-access` also writes codes.
Each name that `list-access` prints is accepted as an argument and names exactly one.

The tool never chooses a name that only looks like your argument.
If two or more names look the same, the command stops and shows each name with codes.

1. Copy the name with codes that you want, from the error message or from `list-access`.
2. Put it in single quotes: `--group 'Ops\u{200b}'`.

The error message writes at least one character as a code, for example `'\u{4f}ps'` for `Ops`.
If two groups have exactly the same name, rename one of them.

CAUTION: The tool does not find letters from different alphabets that look the same, for example a Latin and a Cyrillic `a`.

### Use as a member

A member has access to the projects of their access entries only.
A member cannot create, rename or delete projects.
A member cannot give access. A member cannot connect secrets. A member cannot export or import.

| Command | What a member needs |
|---|---|
| `vwsm admin orgs` | Nothing |
| `vwsm admin list-projects <org>` | The command shows only projects with access |
| `vwsm admin create-secret <org> <project> <name>` | Write access to the project |
| `vwsm admin trash <org>` | Access to one project or more. The command shows only secrets that the member can restore |
| `vwsm admin restore <org> <secret>` | Write access to the project of the secret |

A connected secret is read-only for a member, also with write access.

### Projects inside projects

Project `Apps/grafana` is inside project `Apps`, because its name is `Apps`, a `/` and more text.
This also applies to deeper levels: `Apps/a/b` is inside `Apps` and inside `Apps/a`.
Upper and lower case count. The tool ignores a `/` at the start and at the end of a name.
The parent of a project is the project with the longest name that the project is inside.
If two or more projects have that name, the project has no parent. It takes over no machine account.
A project with a name that the tool cannot decrypt is not inside another project and has no project inside it.

The server checks each access entry separately. Thus the tool adds one entry for each project.
It only adds access. A machine account that already has a project keeps its permission for it.

#### Give a new machine account the projects inside a project

WARNING: The machine account can read all secrets of these projects.
With `--write`, it can also change them.

1. Run `vwsm admin create-machine <org> <project> ci --nested`.
2. Read the output. It shows the name of each project, one per line, and then the ID of the machine account.

Without `--nested`, the machine account gets `<project>` only.

#### Create a project inside another project

WARNING: The machine accounts of the parent can read all secrets that you add to the new project.

1. Run `vwsm admin create-project <org> Apps/grafana`.

Each machine account with access to the parent gets the same permission for the new project.
The tool prints `Machine accounts with access: <names>` on stderr. The output on stdout is the ID only.
`connect-collection --nested` does the same for each project that it creates.
It prints `Machine accounts with access to <project>: <names>` on stdout.

If the tool cannot give access to all machine accounts, the project stays and the command fails.
The error can show two groups of machine accounts.

For the machine accounts that have the parent:

1. Open the web vault.
2. Add the new project to each of these machine accounts.

For the machine accounts that the tool could not check:

CAUTION: Some of these machine accounts possibly have no access to the parent. Do not give them access without a check.

1. Open the web vault.
2. Open each of these machine accounts.
3. Make sure that it has the parent.
4. Only then add the new project, with the same permission as the parent.

`connect-collection --nested` can create projects inside a project that has missing access.
The error then also shows these projects. Do the same check and add them.

If the tool cannot load the list of projects, it cannot know the parent.
Look in the web vault for a parent of the new project, and for its machine accounts.

#### Rename a project

`vwsm admin rename-project` gives no access.
A new name can give the project another parent.
Then the tool shows the machine accounts of the new parent that do not have the project.

1. Read the hint.
2. Add the project to these machine accounts in the web vault, if they need it.

The tool can also show machine accounts that it could not check. The rename stays done.

1. Open each of these machine accounts in the web vault.
2. Look if it has the new parent.

### Two-factor login

The tool asks for the code if the account uses two-factor login.
If the account has both methods, the tool uses the authenticator app.
If the account has only the email method, the tool requests an email with the code.

If there is no terminal, do these steps:

1. Set the master password in the environment as `VWSM_PASSWORD`.
2. Set the current code in the environment as `VWSM_TOTP`.

The server accepts each code only once. Use a new code for each `admin` command.
The tool does not request an email if `VWSM_TOTP` is set.

### Device ID

The server shows each device in the device list of the account.
The tool stores one device ID, so that all `admin` commands use the same device.
The file is `~/.config/vwsm/device-id`. If `XDG_CONFIG_HOME` is set, the file is `$XDG_CONFIG_HOME/vwsm/device-id`.
If the tool cannot store the file, it shows a warning and uses a new device ID.

## Use for an AI agent

WARNING: An access token contains the organization key.
The key can decrypt all data of the organization. Only the server limits which data the agent gets.
Create a separate organization for agents. Do not keep passwords of persons in it.

CAUTION: A machine account with write access can also read the values. There is no access that only permits writing.

CAUTION: `vwsm secret get` prints the value.
The value then becomes part of the context of the agent and goes to the model provider.
Use `vwsm run` instead.

1. Create a machine account for each agent. Add `--write` if the agent must change secrets.
2. Create an access token with an expiry date.
3. Set the token in the environment of the agent as `VWSM_ACCESS_TOKEN`.

| Task | Command |
|---|---|
| Show the names and the dates of the last change, not the values | `vwsm secret list` |
| Show the certificates that expire in the next 14 days or are expired | `vwsm secret list --expiring 14` |
| Create a random secret, and do not print it | `vwsm secret create <project> API_KEY --generate` |
| Replace a value with a random value | `vwsm secret edit <secret> --generate` |
| Use a secret in a command | `vwsm run --env DB_PASSWORD -- docker compose config --quiet` |
| Show the old versions, not the values | `vwsm secret versions <secret>` |
| Go back to an old version | `vwsm secret rollback <secret> <version>` |
| Move a secret to the trash | `vwsm secret delete <secret>` |

### Change a secret

1. Run `vwsm secret edit <secret> --value`. The tool asks for the new value.
2. In a script, send the value through stdin: `<command> | vwsm secret edit <secret> --value`.
   For a value with several lines, send a file: `vwsm secret edit <secret> --value < file`.
3. The tool refuses an empty new value, for example if `<command>` fails. To empty a secret, add `--allow-empty`.
4. Add `--exact` to keep the line break at the end of the value. The tool removes one line break without this option.
   This also applies to a Windows line break.
5. Add `--if-revision <date>` to prevent an overwrite. Use the date that `vwsm secret list` shows.

The server refuses the change with error 409 if somebody changed the secret after that date.
The tool only sends the parts that change. A new name does not change the value.

## Saved session

The server limits how often one address can log in.
Thus `vwsm` saves the login of a machine account and uses it again until it expires, at most one hour later.
`admin` commands save no login.

Each access token has its own file. The name of the file is the ID of the token.

| Condition | Folder of the file |
|---|---|
| `VWSM_STATE_DIR` is set. | `$VWSM_STATE_DIR` |
| `XDG_STATE_HOME` is set. | `$XDG_STATE_HOME/vwsm` |
| Other cases | `$HOME/.local/state/vwsm` |

The file contains the bearer token of the server, its expiry time, the encrypted organization key and the server address.
The tool encrypts the file with the key of the access token. The file is of no use without the access token.
The file never contains the access token, a value or a name.

The tool uses the file only if your user owns it and no other user can read it.
If the tool cannot save the file, it prints a warning. The command succeeds, and the next command logs in again.

To turn off the saved session, set `VWSM_STATE_DIR=none`.

To end a saved session, revoke the access token: `vwsm admin revoke-token <machine> <token>`.
The server then refuses the session, and the tool deletes the file.

If the server answers that something does not exist, the tool requests the list of projects.
If the server says that this list does not exist too, the tool logs in again.
An organization which is switched off refuses this login.
A secret that does not exist costs no login.

WARNING: A person who has your access token and your file can use the saved session.
On a shared computer, do these steps:

1. Use a separate user account for each person and each agent.
2. Do not set `VWSM_STATE_DIR` to a folder that other users can write.
3. If other people use your user account, set `VWSM_STATE_DIR=none`.

## Certificate expiry dates

A secret has an expiry date if its value contains a PEM certificate.
A PEM certificate starts with `-----BEGIN CERTIFICATE-----`.
The date is the earliest end date of all certificates in the value.
The tool ignores a certificate that it cannot read.
`vwsm secret list --expiring` shows a warning for each stored date that it cannot read.
The tool encrypts the date and stores it each time it writes a value.

`vwsm secret list --expiring <DAYS>` shows the certificates that expire in the next `<DAYS>` days.
It also shows the expired certificates. The earliest date is first.
Each line shows the ID, the expiry date and the name. The maximum value of `<DAYS>` is 3650.

The command prints nothing and succeeds if it finds no certificate.
You can use it in a scheduled job that sends a message.

The command uses only stored dates.
A value that was written without a date gets one when you write it again.

## Connected secrets

A connected secret and its vault entry stay in sync.
An Owner or Admin connects them in the web vault, or with [`vwsm`](#connect-a-whole-collection).
The vault entry is in the organization of the secret, or in the personal vault of an Owner or Admin.
A connection to a personal entry only counts while that person is an Owner or Admin.
A secret can be connected to one of these values of a vault entry:

- the password, the username or the notes
- a custom field
- the private key of an SSH key entry

### Connect a whole collection

`vwsm admin connect-collection` creates one connected secret for each value of the vault entries in one collection.
You must be an Owner or Admin of the organization.
The project must exist. With `--nested`, the project can be new.

1. Set your email address: `export VWSM_EMAIL=you@example.com`.
2. Show what the command would create: `vwsm admin connect-collection <org> <collection> <project> --dry-run`.
3. Read the list. It shows names of entries, fields and secrets. It never shows a value.

WARNING: The machine accounts of the project can read all the new secrets.
Make sure that each entry of the collection is for these machines.

4. Run `vwsm admin connect-collection <org> <collection> <project>`.
5. Type `yes`.

For `<org>`, use the ID. For `<collection>` and `<project>`, use the ID or the exact name.
Add `--yes` to skip the question. You need it if there is no terminal.

Use `--values` to select the values. Separate them with commas. The default is `password,private-key,custom`.

| Value | Vault entries that have it |
|---|---|
| `password` | Logins |
| `username` | Logins |
| `notes` | All entries |
| `private-key` | SSH key entries |
| `custom` | All entries, each text field and hidden field |

The command uses only entries of the organization that are in the collection.
It does not list entries in the trash.
It leaves out a value in these cases, and it shows the reason:

| Condition |
|---|
| The value is empty. |
| The value is longer than 26,191 bytes. |
| A custom field has no name, or its name is not unique in the entry. |
| The value already has a connected secret in the organization. |
| You may not see the passwords of the entry. |
| The tool cannot decrypt the entry or the value. |

You can run the command again. It creates only the secrets for new values.
A secret in the trash does not count as connected. The command creates a new secret for its value.
Restore the secret first if you want to keep it.

The name of a secret is the name of the entry and of the value, for example `SHOP_DATABASE_PASSWORD`.
The web vault suggests the same names.
A name that `vwsm run` refuses gets a change, for example `MY_SSH_PRIVATE_KEY`.
A name that is already in use gets a number at the end.

If the server refuses a secret, the command still creates the others.
It shows each refused secret and then fails.

A new value of a custom field reaches the machine only after an Owner or Admin opened the web vault.

#### Include the collections inside a collection

With `--nested`, the command also uses each collection inside `<collection>`.
A collection is inside if its name starts with the name of `<collection>` and a `/`.
One login is then sufficient for all these collections.
Each collection gets its own project. The web vault shows these projects as a tree.

The name of each project is the name of `<project>`, a `/` and the rest of the collection name.
For example, you connect the collection `Apps` to the project `Homelab`.
Then the collection `Apps/grafana` goes to the project `Homelab/grafana`.

1. Show what the command would create: `vwsm admin connect-collection <org> Apps Homelab --nested --dry-run`.
2. Read the list. The mark `(new)` shows a project that the command creates.

WARNING: The machine accounts of an existing project can read all the new secrets in that project.
The machine accounts of a parent project can read the new secrets in each new project inside it.
Make sure that each entry of its collection is for these machines.

3. Run `vwsm admin connect-collection <org> Apps Homelab --nested`.
4. Type `yes`.

The command finds a project by its exact name. It creates a missing project only in these cases:

| Project | The command creates it if |
|---|---|
| The project of a collection inside `<collection>` | At least one secret goes into it. |
| `<project>` | At least one secret goes into any project of the run. |

If you give `<project>` as an ID, the project must exist.
If two projects have a name that the command needs, the command creates nothing and fails.

An entry can be in more than one of these collections.
Its values go to the project of the first collection only. For the others, they count as connected.
The first collection is `<collection>`. The others follow in the order of their names.
A secret name is used only one time in the run.

A new project gets the machine accounts of its parent. See [Projects inside projects](#projects-inside-projects).

If the command cannot create a project, it does not create the secrets of that project.
It continues with the other collections and then fails.

### Read a connected secret

`vwsm secret get` and `vwsm run` give the new value of a changed vault entry to the machine immediately.
This applies to the password, the username, the notes and the private key.
This applies if the vault entry is in the organization of the secret and is not in the trash.
The web vault can update the stored value of the secret later.

A new value of a custom field reaches the machine only after an Owner or Admin opened the web vault.
The server cannot read the names of custom fields. Thus it never sends the value of a custom field of the entry.

In these cases, the machine does not get the new value:

| Condition | Applies to |
|---|---|
| The secret and the vault entry both changed. | All values |
| The new value is empty. | All values |
| A person selected "Keep the vault as it is" for this secret. | All values except the password |
| The vault entry is in a personal vault. | All values |

The tool prints this warning on stderr if it cannot get the change of the vault entry:

```text
Warning: the secret <id> may be outdated. Its vault entry was changed, open the web vault to update it.
```

The tool then gives the stored value of the secret. The output on stdout stays the same.

1. Open the web vault.
2. Update the secret or the vault entry.

### Change a connected secret

Each machine account has the switch "May also change the connected vault entry".
An Owner or Admin sets the switch in the web vault. It is off by default.

WARNING: With the switch on, the machine account can replace the password of a connected vault entry.
Persons then get the new password from the vault.

A machine account can change only the password of a vault entry. It cannot change the other values.
`vwsm secret edit --value`, `--generate` and `vwsm secret rollback` change the secret.
They change the vault entry too only if all of these conditions apply:

| Condition for a change of the vault entry |
|---|
| The switch is on. |
| The secret is connected to the password of an entry in the organization of the secret. |
| The vault entry does not have a newer change than the secret. |
| Nobody selected "Keep the vault as it is" for this secret in the web vault. |
| The new value is not empty and has one line. |
| The machine account can write every other secret that is connected to the same password. |

The server cannot read the values, so `vwsm` compares them.
If the new value is the stored value, `vwsm secret edit` does not write the value or the vault entry.
It still changes the name. For a connected secret, it prints this text on stderr:

```text
The value is the same as before, so the vault entry was not written.
```

If the version has the current value, `vwsm secret rollback` changes nothing and prints this text:

```text
The secret has the value of this version already. Nothing was restored.
```

A server without support for `valueChanged` ignores this mark from `secret edit` and writes the value again.

CAUTION: The vault entry keeps only the last 5 old passwords.
A machine that changes a password many times removes the older ones.

After a change of the vault entry, the tool prints `The vault entry was changed too.` on stderr.
The vault entry keeps the old password in its password history.
The web vault then compares the secret and the vault entry once.

If only the secret changes and it is connected, the tool prints this text on stderr:

```text
The vault entry was not changed. Open the web vault to choose.
```

A new name does not change the vault entry.
If `--if-revision` refuses the change, the secret and the vault entry stay unchanged.

To change a value, the tool reads the secret first. The server records this as an event "secret read".

### Read secrets in a script

1. Read one secret: `vwsm secret get <secret>`.
2. Read more than one secret with one login: `vwsm secret get --json <secret> <secret>`.

The second command prints one JSON object. Each key is the ID of a secret.
If the tool cannot read one of the secrets, it prints no values.

On a terminal, `get` shows control characters as codes, for example `\u001b`, and prints a warning.
Line breaks and tabs stay. A pipe or a file gets the exact value.

For Ansible, use the [lookup plugin](https://github.com/j551n-ncloud/vaultwarden-sm-ansible).

### Run a command with secrets

`vwsm run` puts a secret into an environment variable with the name of the secret.

1. Use `--env NAME` for each secret that the command needs.
2. Add `--project <project>` if the same name occurs in more than one project.

On Linux and macOS, the command takes the place of `vwsm`. Thus no `vwsm` process keeps the access token.
A signal to the job reaches the command directly, and the exit code is the exit code of the command.

The command does not start if a secret is missing or if a name occurs more than once.

CAUTION: `--all` is less safe than `--env`. It gives the command every secret that the machine account can read.
With `--all`, whoever can write in the project can choose which variables the command gets.
Some variables, for example `BASH_ENV`, can make a command run other code.
The tool refuses the known names, but the list is not complete.
This can mean that a person with write access can run commands in the job that uses `--all`.

The tool also refuses these names with `--env`. Examples are `PATH`, `GIT_*`, `SSH_*`, `PYTHON*`, `NPM_CONFIG_*` and `*_PROXY`.
Give the secret a different name if the tool refuses it.
The full list is in [`src/names.rs`](src/names.rs).

The list is small on purpose. It stops the well-known names that make a program run code.
GitHub Actions does this for `NODE_OPTIONS`.
The guide of Doppler warns about `LD_PRELOAD`, `PROMPT_COMMAND` and `DYLD_INSERT_LIBRARIES`.

WARNING: The list is not complete and cannot be complete.
You must trust each person who can write a secret that a job runs with.
Give write access to a project only to people who are permitted to change that job.

A secret that the tool cannot decrypt causes a warning.
The command starts if the tool finds all the names from `--env`. It does not start with `--all`.

WARNING: `vwsm run` does not isolate the agent.
The command can print the values.
A process of the same user can read the environment of the agent, which contains the access token.

## Tests

1. Run the tests that need no server: `cargo test`. They need `python3` and `openssl`.
2. Set these environment variables for an empty test server:

   ```text
   SIGNUPS_ALLOWED=true
   ORG_EVENTS_ENABLED=true
   ORG_GROUPS_ENABLED=true
   LOGIN_RATELIMIT_MAX_BURST=1000
   LOGIN_RATELIMIT_SECONDS=1
   UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000
   UNAUTHENTICATED_RATELIMIT_SECONDS=1
   ```

3. Do not configure SMTP on the test server.
4. Start the test server.

CAUTION: The end-to-end tests create accounts on the server. Do not use a production server.

5. Run `VWSM_TEST_SERVER=http://127.0.0.1:8000 cargo test --test e2e -- --ignored`.

Use the server of this version. Every test switches its organization on, and older servers cannot do that.

The tests store their device ID and their saved sessions in the `target` folder.

## License

GPL-3.0-only, because the tool uses the GPL crates of Bitwarden's `sdk-internal`.
