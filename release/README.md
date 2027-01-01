# Test, build, install and update

This guide tells you how to use this fork on a server.
You build one Docker image that contains this Vaultwarden and the web vault with the Secrets Manager.

WARNING: This is a hobby project and a proof of concept. No independent expert has examined the security of the code.
Do not use it for real passwords or real secrets.
This guide also tells you how to install it on a server that has data.
Follow that part only if you decided to run this fork at your own risk.
An error in the code can give an attacker access to your passwords, or can damage your data.

The Secrets Manager operates only with SQLite. With MySQL, MariaDB or PostgreSQL, it is off.

## Terms

| Term | Meaning |
|---|---|
| Official image | The image `vaultwarden/server` from Docker Hub |
| Our image | The image that `build.sh` makes |
| Data folder | The folder that the container uses as `/data`. It contains the keys of the server. With SQLite, it usually also contains the database |
| Database backup | A backup that you make with the tool of your database. You need it with MySQL, MariaDB and PostgreSQL, and if `DATABASE_URL` points out of the data folder |
| Migration | A change to the structure of the database. Vaultwarden does it when it starts |
| Event log | The list that shows who read or changed a secret |
| Tag | The name of a version in Git, for example `1.38.0` |

## Repositories

| Repository | Contents |
|---|---|
| [vaultwarden-sm](https://github.com/j551n-ncloud/vaultwarden-sm/tree/secrets-manager) | The server, branch `secrets-manager` |
| [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web/tree/secrets-manager) | The web vault, branch `secrets-manager` |
| [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools) | These scripts, `vwsm` and the browser tests |
| [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) | The Ansible lookup plugin |

The scripts expect the four folders next to each other in one folder.
If a repository is in a different folder, set its variable to the path of this folder:

| Variable | Repository | Used by |
|---|---|---|
| `SERVER_REPO` | `vaultwarden-sm` | All scripts and tests in this guide |
| `WEB_VAULT_REPO` | `vaultwarden-web` | `check.sh`, `build.sh`, `update.sh` |
| `ANSIBLE_REPO` | `vaultwarden-sm-ansible` | `check.sh` |

A relative path starts at the folder `vaultwarden-sm-tools`.
For `there-and-back.mjs` and `databases.mjs`, use a full path.

## Files

All files are in the folder `release`.

| File | Task |
|---|---|
| `check.sh` | Runs the tests of the server, `vwsm`, the Ansible plugin and the web vault. It does not run `there-and-back.mjs` or `databases.mjs` |
| `build.sh` | Builds our image |
| `image-repo.sh` | Makes a folder with the server, the built web vault and one `Dockerfile`, for a pipeline that builds the image |
| `there-and-back.mjs` | Tests the change from the official image to our image, and back |
| `databases.mjs` | Tests our image with MySQL, MariaDB and PostgreSQL |
| `compose.example.yml` | Shows the settings for Docker Compose |
| `update.sh` | Moves our commits to a new official version |

## Prepare your computer

1. Install Docker, Rust, Ansible and Node.js. The file `.nvmrc` of the web vault contains the version of Node.js.
2. Put the four repositories into the same folder.
3. Set the default Rust version to the version in the file `rust-toolchain.toml` of `vaultwarden-sm`.
   `vwsm` uses the default version.
4. Open the folder `vaultwarden-web`.
5. Run `npm ci`.
6. Install the browser for the tests. The [guide of the browser tests](../web-vault-tests/README.md) tells you how.

## Test

1. Open the folder `vaultwarden-sm-tools`.
2. Run `release/check.sh`.

The script writes one line for each test. The last line must be `All checks passed`.
If a test fails, the line shows the file with the details.

To run only some of the tests, add their names: `server`, `vwsm`, `ansible`, `web` or `browser`.

## Build our image

1. Commit your changes in `vaultwarden-sm` and `vaultwarden-web`. The script stops if there are changes without a commit.
2. In the folder `vaultwarden-sm-tools`, run `release/build.sh`.

The last line is the name of the image, for example `vaultwarden-sm:1.38.0-1a2b3c4d-5e6f7a8b`.
The name contains the official version and the commits of the server and the web vault.

The image is for servers with an Intel or AMD processor.
For an ARM server, set `PLATFORM=linux/arm64` before you run the script.

### Build the image in a pipeline

Some pipelines build the file `Dockerfile` of a repository as it is, without options.
The script `release/image-repo.sh` makes a folder for such a pipeline.
The folder contains the server, the web vault as your computer builds it, and one `Dockerfile` for the two.
The pipeline builds only the server. The build of the web vault needs more memory than a pipeline usually has.
The image is the same as the image of `build.sh`.

CAUTION: The script deletes all files in the folder before it writes the new files. It keeps only the folder `.git`.

1. Commit your changes in `vaultwarden-sm` and `vaultwarden-web`.
2. In the folder `vaultwarden-sm-tools`, run `release/image-repo.sh <folder>`. Use an empty folder, or the folder of an earlier run.
3. Commit the contents of the folder to a repository of its own. The last line of the script tells you the two commits.
4. Push this repository. The pipeline then builds the image.

The script removes all other files with the name `Dockerfile` from the folder. Such a pipeline builds each of them.

### Test our image

1. Build `vwsm`: run `cargo build` in the folder `vwsm`.
2. In the folder `vaultwarden-sm-tools`, set the image names and the path of `vwsm`:

   ```sh
   export IMAGE=vaultwarden-sm:1.38.0-1a2b3c4d-5e6f7a8b
   export OFFICIAL=vaultwarden/server:1.38.0
   export VWSM=$PWD/vwsm/target/debug/vwsm
   ```

3. Run `node --test release/there-and-back.mjs`.
4. If you use MySQL, MariaDB or PostgreSQL, get the database images:

   ```sh
   docker pull mysql:8.4
   docker pull mariadb:11.8
   docker pull postgres:17
   ```

5. Run `node --test release/databases.mjs`. This test uses the ports 8361 to 8363 of your computer.

These tests make their own data. They do not use the data of your server.

## Install our image

CAUTION: The first start of our image changes the database. Back up before you start it.
With MySQL, MariaDB or PostgreSQL, a copy of the data folder does not contain the database.
Make a database backup too.

1. Copy the image to your server:

   ```sh
   docker save vaultwarden-sm:1.38.0-1a2b3c4d-5e6f7a8b | gzip | ssh <server> docker load
   ```

2. Stop Vaultwarden on the server: `docker compose stop`.
3. Copy the data folder. The name of the copy contains the date and the time:

   ```sh
   cp -a data "data-$(date +%F-%H%M)"
   ```

4. If your database is not in the data folder, make a database backup.
   Use the tool of your database, for example `pg_dump`, `mysqldump` or `mariadb-dump`.
5. Write down the names of your backups and the name of the image that you used until now.
6. Change `image` in the Compose file to the name of our image.
7. Add `ORG_EVENTS_ENABLED: "true"` to `environment`. The file `compose.example.yml` shows an example.
8. Start Vaultwarden: `docker compose up -d`.
9. Read the log: `docker compose logs`. It must not contain `ERROR` or `panicked`.
10. Log in to the web vault and open one of your entries.
11. With SQLite, create a secret and open it. Make sure that the event log shows this.
12. Keep your backups until you are sure that you do not go back.

If the data folder contains the file `config.json`, a person saved settings on the admin page.
These settings replace the settings in the Compose file. Change them on the admin page.

The Secrets Manager operates only with SQLite. With MySQL or PostgreSQL, it is off.
The test `databases.mjs` checks the password vault of our image with MySQL 8.4, MariaDB 11.8 and PostgreSQL 17.
It also checks the change from the official image to our image, and back.
No test used a browser or a large quantity of data with these databases.

CAUTION: With MySQL or PostgreSQL, two servers that start at the same time after an update can stop with an error.
Start one server first. The official image has the same limit.

WARNING: An access token of a machine account contains the key of the organization.
Create a separate organization for machines and AI agents.
Do not keep passwords of persons in this organization.

WARNING: The tokens of a machine account still work after an Owner or Admin leaves or loses the role.
A token belongs to the machine account, not to the person. The key of the organization does not change.
When an Owner or Admin leaves or loses the role, do these steps:

1. Revoke all access tokens of all machine accounts.
2. Create new access tokens.
3. Examine which machine accounts have the switch "May also change the connected vault entry".
4. Change the values of the secrets and the connected passwords that the person knew.

A database that an older test build of this fork made does not operate with this version. Start with a new database.

## Event log

The server records events only if `ORG_EVENTS_ENABLED` is `true`.
It cannot show events from the time before this setting.

| Question | Where to look |
|---|---|
| Who read or changed a secret? | **Secrets Manager** > **Event logs** in the web vault, or `vwsm admin events <org>` |
| Who changed an entry of the vault? | **Admin Console** > **Reporting** > **Event logs** in the web vault |

If a machine account changes the password of a connected entry, the server records two events.
The event log of the Admin Console shows the change of the entry.
The event log of the Secrets Manager shows the change of the secret.

Each time a machine account reads a secret, the server records one event.
If the server cannot record this event, it does not send the value. The request fails with the status 503.
Set `EVENTS_DAYS_RETAIN` to the number of days that the server keeps the events.
Without this setting, the server keeps all events.

## Go back to the official image

You can go back at any time. There are two ways.

| | Way A: change only the image | Way B: restore the backup |
|---|---|---|
| Passwords and entries | You keep all changes | You lose all changes since the backup |
| Secrets, projects and machine accounts | They stay in the database, but you cannot open them | You lose them |
| Programs that use `vwsm` | They get no secrets | They get no secrets |
| If you use our image again later | The secrets are there again | You start again without secrets |

Use way A if the vault operates correctly. Use way B if the database is damaged.

CAUTION: Do not start a version that is older than the last version that used the database.
An old version does not know the new structure of the database.

### Way A: change only the image

1. Give your programs the values that they need in a different way. They cannot use `vwsm` after the next steps.
2. Stop Vaultwarden: `docker compose stop`.
3. Copy the data folder: `cp -a data "data-$(date +%F-%H%M)"`.
4. If your database is not in the data folder, make a database backup.
5. Change `image` in the Compose file to the official image. Use the same version or a newer version.
6. Start Vaultwarden: `docker compose up -d`.
7. Log in to the web vault and open one of your entries.

With MySQL, MariaDB or PostgreSQL, there are no tables of the Secrets Manager.
Our image only added three columns to the event table. The official image ignores them.

With SQLite, the official image ignores the tables of the Secrets Manager. You can remove them.

CAUTION: These steps delete all secrets permanently.

1. Stop Vaultwarden: `docker compose stop`.
2. Copy the data folder: `cp -a data "data-$(date +%F-%H%M)"`.
3. Copy the file `migrations/sqlite/2026-12-31-120000_add_secrets_manager/down.sql` of `vaultwarden-sm` to the server.
4. Run this command on the server. If one part fails, the database does not change.

   ```sh
   (echo "BEGIN;"; cat down.sql; echo "DELETE FROM __diesel_schema_migrations WHERE version = '20261231120000'; COMMIT;") |
     sqlite3 -bail data/db.sqlite3
   ```

5. Start Vaultwarden: `docker compose up -d`.

### Way B: restore the backup

CAUTION: You lose all passwords that a person saved after the backup. Export your vault before you do these steps.

1. Stop Vaultwarden: `docker compose stop`.
2. Move the data folder: `mv data "data-$(date +%F-%H%M)"`.
3. Copy the backup from before the installation: `cp -a data-<date> data`.
4. If your database is not in the data folder, restore the database backup from the same time.
   Restore it into an empty database. The data folder alone does not restore this database.
5. Change `image` in the Compose file to the image that you used at the time of the backup.
6. Start Vaultwarden: `docker compose up -d`.
7. Log in to the web vault and open one of your entries.

## Update to a new official version

Do this each time Vaultwarden publishes a new version. A new version can contain a correction of a security problem.
Until you do this, your server uses the old code.

`update.sh` gets the new version from the remote `origin` of `vaultwarden-sm` and `vaultwarden-web`.
In a clone of the forks, `origin` is the fork. The forks do not get new official versions from this script.
Before the first update, set `origin` to the official repositories.
In the folder `vaultwarden-sm-tools`, run these commands one time:

```sh
git -C ../vaultwarden-sm remote rename origin fork
git -C ../vaultwarden-sm remote add origin https://github.com/dani-garcia/vaultwarden.git
git -C ../vaultwarden-web remote rename origin fork
git -C ../vaultwarden-web remote add origin https://github.com/vaultwarden/vw_web_builds.git
```

Then do these steps:

1. Subscribe to the releases of Vaultwarden on GitHub. You then get a message for each new version.
2. Commit your changes in `vaultwarden-sm` and `vaultwarden-web`.
3. In the folder `vaultwarden-sm-tools`, run `release/update.sh 1.39.0`. Use the number of the new version.
4. If the script finds a conflict, solve it, run `git rebase --continue` and start the script again.
   The two forks have their own `README.md` and `SECURITY.md`. If the conflict is in one of these files, keep our file:
   run `git checkout --theirs <file>` and `git add <file>`.
   The fork `vaultwarden-sm` removed `.github/FUNDING.yml`. If the conflict is in this file, run `git rm .github/FUNDING.yml`.
5. Run `release/check.sh`.
6. Build our image and test it.
7. Install our image. Make new backups before you start it.

To cancel the update, do these steps in `vaultwarden-sm` and in `vaultwarden-web`:

1. If a rebase is in progress, run `git rebase --abort`.
2. If the tag `before-1.39.0` exists, run `git reset --hard before-1.39.0`.

CAUTION: `git reset --hard` removes changes that are not committed.
The script stops at the first conflict. Thus the second repository can be without the tag. Then it is not changed.
