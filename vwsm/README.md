# vwsm

`vwsm` is a command line tool for the Secrets Manager API of this Vaultwarden fork.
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
| Connected secret | A secret that is connected to one value of a vault entry |

## Limits

- The server supports SQLite only.
- The tool does not support accounts with V2 encryption.
- Two-factor login supports an authenticator app and email codes. It does not support security keys, Duo or YubiKey.
- The tool sets access to a project only when it creates the machine account.
- The server needs `ORG_EVENTS_ENABLED=true` to record events.
- The tool shows a maximum of 200 events.
- A value can have a maximum of 26,191 bytes.
- Each command does a new login. Each login counts against the login rate limit of the server.
- The default limit is 10 logins in sequence, and then one login each minute.
- With two-factor login, each `admin` command counts as two logins. An email code counts as one more.

## Setup

1. Install Rust.
2. Open the folder `tools/vwsm`.
3. Run `cargo build --release`.
4. Copy `target/release/vwsm` to a folder in your `PATH`.
5. Set the address of the server: `export VWSM_SERVER=https://vault.example.com`.

The server address must use `https`. The tool accepts `http` only for `localhost`, `127.0.0.1` and `[::1]`.

## Use as a person

You must be an Owner or Admin of the organization.

1. Set your email address: `export VWSM_EMAIL=you@example.com`.
2. Show your organizations: `vwsm admin orgs`.
3. Create a project: `vwsm admin create-project <org> infra`.
4. Create a secret: `vwsm admin create-secret <org> <project> DB_PASSWORD`.
5. Create a machine account: `vwsm admin create-machine <org> <project> ci`.
6. Create an access token: `vwsm admin create-token <org> <machine> ci --expires-days 90`.
7. Store the token in a safe location. The tool cannot show it again.

The tool asks for the master password and for the value of the secret.

| Task | Command |
|---|---|
| See who read or changed a secret | `vwsm admin events <org>` |
| See the tokens of a machine account | `vwsm admin list-tokens <org> <machine>` |
| Stop a token immediately | `vwsm admin revoke-token <machine> <token>` |
| Get a secret back from the trash | `vwsm admin restore <org> <secret>` |

CAUTION: `vwsm admin empty-trash` deletes the secrets in the trash permanently. You cannot restore them.

The command deletes only the secrets that it shows. If a person changes one of these secrets before you confirm, the server refuses the request.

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
| Create a random secret, and do not print it | `vwsm secret create <project> API_KEY --generate` |
| Replace a value with a random value | `vwsm secret edit <secret> --generate` |
| Use a secret in a command | `vwsm run --env DB_PASSWORD -- docker compose config --quiet` |
| Show the old versions, not the values | `vwsm secret versions <secret>` |
| Go back to an old version | `vwsm secret rollback <secret> <version>` |
| Move a secret to the trash | `vwsm secret delete <secret>` |

### Change a secret

1. Run `vwsm secret edit <secret> --value`. The tool asks for the new value.
2. In a script, send the value through stdin: `<command> | vwsm secret edit <secret> --value`.
3. Add `--exact` to keep the line break at the end of the value. The tool removes one line break without this option.
4. Add `--if-revision <date>` to prevent an overwrite. Use the date that `vwsm secret list` shows.

The server refuses the change with error 409 if somebody changed the secret after that date.
The tool only sends the parts that change. A new name does not change the value.

## Connected secrets

A connected secret and its vault entry stay in sync.
An Owner or Admin connects them in the web vault.
This section is about the connection to the password of a vault entry.

### Read a connected secret

`vwsm secret get` and `vwsm run` give the new password of a changed vault entry to the machine immediately.
This applies if the vault entry is in the same organization as the secret and is not in the trash.
The web vault can update the stored value of the secret later.

The tool prints this warning on stderr if it cannot get the change of the vault entry:

```text
Warning: the secret <id> may be outdated. Its vault entry was changed, open the web vault to update it.
```

The tool then gives the stored value of the secret. The output on stdout stays the same.
This occurs, for example, if the secret and the vault entry both changed.

1. Open the web vault.
2. Update the secret or the vault entry.

### Change a connected secret

Each machine account has the switch "May also change the connected vault entry".
An Owner or Admin sets the switch in the web vault. It is off by default.

WARNING: With the switch on, the machine account can replace the password of a connected vault entry.
Persons then get the new password from the vault.

With the switch on, `vwsm secret edit --value`, `--generate` and `vwsm secret rollback` change both.
The tool then prints `The vault entry was changed too.` on stderr.
The vault entry keeps the old password in its password history.

In these cases, only the secret changes:

- The switch is off.
- The vault entry has a newer change than the secret.
- A person selected "Keep the vault as it is" for this secret in the web vault.
- The new value is empty or has more than one line.

The tool then prints this text on stderr:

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

For Ansible, use the [lookup plugin](../ansible/README.md).

### Run a command with secrets

`vwsm run` puts a secret into an environment variable with the name of the secret.

1. Use `--env NAME` for each secret that the command needs.
2. Add `--project <project>` if the same name occurs in more than one project.

The command does not start if a secret is missing or if a name occurs more than once.

CAUTION: `--all` is less safe than `--env`. It gives the command every secret that the machine account can read.
Each person or agent with write access then selects the names of the environment variables.
Some variables, for example `BASH_ENV`, can make a command run other code.
The tool refuses the known names, but the list is not complete.

The tool also refuses these names with `--env`. Examples are `PATH`, `GIT_*`, `SSH_*`, `PYTHON*` and `*_PROXY`.
Give the secret a different name if the tool refuses it.

A secret that the tool cannot decrypt causes a warning.
The command starts if the tool finds all the names from `--env`. It does not start with `--all`.

WARNING: `vwsm run` does not isolate the agent.
The command can print the values.
A process of the same user can read the environment of the agent, which contains the access token.

## Tests

1. Run the unit tests: `cargo test --lib`.
2. Set these environment variables for an empty test server:

   ```text
   SIGNUPS_ALLOWED=true
   ORG_EVENTS_ENABLED=true
   LOGIN_RATELIMIT_MAX_BURST=1000
   LOGIN_RATELIMIT_SECONDS=1
   UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000
   UNAUTHENTICATED_RATELIMIT_SECONDS=1
   ```

3. Do not configure SMTP on the test server.
4. Start the test server.

CAUTION: The end-to-end tests create accounts on the server. Do not use a production server.

5. Run `VWSM_TEST_SERVER=http://127.0.0.1:8000 cargo test --test e2e -- --ignored`.

The tests store their device ID in the `target` folder.

## License

GPL-3.0-only, because the tool uses the GPL crates of Bitwarden's `sdk-internal`.
