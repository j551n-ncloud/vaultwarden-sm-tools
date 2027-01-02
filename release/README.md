# Test, build, install and update

This guide tells you how to use this fork on a server.
You build one Docker image that contains this Vaultwarden and the web vault with the Secrets Manager.

WARNING: This is a hobby project. No independent expert has examined the security of the code.
An error in the code can give an attacker access to your passwords.

## Terms

| Term | Meaning |
|---|---|
| Official image | The image `vaultwarden/server` from Docker Hub |
| Our image | The image that `build.sh` makes |
| Data folder | The folder that the container uses as `/data`. It contains the database and the keys of the server |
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
| `check.sh` | Runs all tests |
| `build.sh` | Builds our image |
| `image-repo.sh` | Makes a folder with the server, the built web vault and one `Dockerfile`, for a pipeline that builds the image |
| `image-refs` | Names the commits that a tag `image-*` builds on [GitHub](#build-the-image-on-github) |
| `there-and-back.mjs` | Tests the change from the official image to our image, and back |
| `from-production.mjs` | Tests an update: data of the image in production, then our new image on it |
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

To run only some of the tests, add their names: `server`, `vwsm`, `ansible`, `web`, `browser` or `databases`.
The part `databases` runs only if you add its name.
It needs the variables of [Test our image](#test-our-image).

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
   If a step fails, read the message. It shows the unexpected lines and the path of the server log.
4. To test an update, set the name of the image that your server uses now: `export PRODUCTION=<image>`.
5. Run `node --test release/from-production.mjs`. Set `PORT` if the port 8389 is in use.
6. Get the database images:

   ```sh
   docker pull mysql:8.4
   docker pull mariadb:11.8
   docker pull postgres:17
   ```

7. Set `PLAYWRIGHT_CORE`. The [guide of the browser tests](../web-vault-tests/README.md) tells you how.
8. Run `node --test release/databases.mjs`, or run `release/check.sh databases`.

`databases.mjs` tests our image with MySQL 8.4, MariaDB 11.8 and PostgreSQL 17. It needs `IMAGE`, `OFFICIAL`, `VWSM`,
`PLAYWRIGHT_CORE` and Rust. It uses the ports 8361 to 8364 of your computer. On each database, it does these tests:

- It changes from the official image to our image and back, without and with data of the Secrets Manager.
- It examines the row of the switch of an organization.
- It locks this row and makes sure that a write gets the status 503.
- It runs the end-to-end tests of `vwsm`.
- It runs the browser tests, one database after the other. This takes a long time.
- With MySQL and MariaDB, it changes the default collation of the database before our image starts.

For a quick run, set `PARTS=api`. The browser tests then run only the files that do not use a page.
To test only some databases, set `DATABASES`, for example `DATABASES=postgres` or `DATABASES=mysql,mariadb`.

These tests make their own data. They do not use the data of your server.

## Build the image on GitHub

The workflow [`image.yml`](../.github/workflows/image.yml) builds our image on GitHub.
One person makes this image. It is not an image of the Vaultwarden project or of Bitwarden.

WARNING: This is a hobby project. No independent expert has examined the code or the image.

WARNING: A database that used this image needs documented steps before you use the official image again.
Read [Go back to the official image](#go-back-to-the-official-image).

The maintainer does not run this image. The installation of the maintainer uses an image that a private pipeline builds.

The workflow does these steps:

1. It finds the full commit ids of the server and the web vault. All later steps use these ids.
2. It builds the web vault and makes the folder with `image-repo.sh`.
3. It builds the image for `linux/amd64` and `linux/arm64`.
4. It runs `there-and-back.mjs` with the `amd64` image and the official image of the same version.
5. If the test passes, it pushes the image to `ghcr.io/j551n-ncloud/vaultwarden-sm`.
6. It records the build provenance, which shows the workflow run that built the image.

If the test fails, the workflow publishes nothing. The test does not run with the `arm64` image.

The tag of the image has this form: `1.38.0-1a2b3c4d-5e6f7a8b`.
It contains the official version and the commits of the server and the web vault.
The workflow never makes a tag such as `latest`. It does not replace a tag that exists.

Both commits must be on GitHub before you start the workflow.

To start the workflow by hand:

1. Open the repository `vaultwarden-sm-tools` on GitHub.
2. Open **Actions** > **image** > **Run workflow**.
3. Enter a branch, tag or commit of `vaultwarden-sm` and of `vaultwarden-web`.
4. Start the run. The summary of the run shows the digest of the image.

To start the workflow with a tag:

1. Write the two full commit ids into `release/image-refs`. Use only commits that you reviewed.
2. Commit this file.
3. Create a tag with a name that starts with `image-`, for example `image-1`.
4. Push the commit and the tag to GitHub.

GitHub keeps a new package private. To let other persons download it, change its visibility in the package settings.

To examine the origin of an image, run this command with its digest:

```sh
gh attestation verify oci://ghcr.io/j551n-ncloud/vaultwarden-sm@sha256:<digest> --repo j551n-ncloud/vaultwarden-sm-tools
```

## Install our image

CAUTION: The first start of our image changes the database. Make a backup before you start it.

1. Copy the image to your server:

   ```sh
   docker save vaultwarden-sm:1.38.0-1a2b3c4d-5e6f7a8b | gzip | ssh <server> docker load
   ```

2. Stop Vaultwarden on the server: `docker compose stop`.

   CAUTION: With MySQL, MariaDB or PostgreSQL, the data folder does not contain the database.
   Also make a backup of the database with its own tools, for example `mysqldump`, `mariadb-dump` or `pg_dump`.

3. Copy the data folder. The name of the copy contains the date and the time:

   ```sh
   cp -a data "data-$(date +%F-%H%M)"
   ```

4. Write down the name of the copy and the name of the image that you used until now.
5. Change `image` in the Compose file to the name of our image.
6. Add `ORG_EVENTS_ENABLED: "true"` to `environment`. The file `compose.example.yml` shows an example.
7. Start Vaultwarden: `docker compose up -d`.
8. Read the log: `docker compose logs`. It must not contain `ERROR` or `panicked`.
9. Log in to the web vault and open one of your entries.
10. To use the Secrets Manager for the first time, open **Secrets Manager** as an Owner and switch it on.
11. Create a secret and open it. Make sure that the event log shows this.
12. Keep the copy of the data folder until you are sure that you do not go back.

The released image of this fork does not know the switch of an organization, or access for members and groups.
While it runs, an organization that was switched off behaves as switched on again.
It also does not store who made a connection to a personal entry, and our new image repairs this when it starts.

The Secrets Manager is off until an Owner switches it on for an organization.
An update switches it on for each organization that already has a project, a secret or a machine account.

If the data folder contains the file `config.json`, a person saved settings on the admin page.
These settings replace the settings in the Compose file. Change them on the admin page.

The Secrets Manager operates with SQLite, MySQL, MariaDB and PostgreSQL.
The test `databases.mjs` uses MySQL 8.4, MariaDB 11.8 and PostgreSQL 17.
No test used other versions, a cluster, a read replica or a large quantity of data.
With MySQL, do not set `binlog_format` to `STATEMENT`. The Secrets Manager then cannot save anything.

CAUTION: With MySQL or PostgreSQL, two servers that start at the same time after an update can stop with an error.
Start one server first. The official image has the same limit.

WARNING: An access token of a machine account contains the key of the organization.
Create a separate organization for machines and AI agents.
Do not keep passwords of persons in this organization.

WARNING: A member who had access to a project knows its values.
When you remove a member or their access, change these values.

WARNING: The tokens of a machine account still work after an Owner or Admin leaves or loses the role.
A token belongs to the machine account, not to the person. The key of the organization does not change.
When an Owner or Admin leaves or loses the role, do these steps:

1. Revoke all access tokens of all machine accounts.
2. Create new access tokens.
3. Examine which machine accounts have the switch "May also change the connected vault entry".
4. Change the values of the secrets and the connected passwords that the person knew.

A database that an older test build of this fork made does not operate with this version. Start with a new database.

## Give the Secrets Manager to a member

An Owner or Admin always has the Secrets Manager. Each other member needs two things:

- The check box "This user can access Secrets Manager" in the dialog of the member.
- Access to a minimum of one project, directly or through a group.

The member list in the Admin Console shows the mark "Secrets Manager" for each member who has the check box.

1. Open the Admin Console and select **Members**.
2. Select the member.
3. Set the check box "This user can access Secrets Manager".
4. Select **Save**.
5. Open the Secrets Manager and edit a project.
6. Select the tab **Access**, add the member and select **Save**.

To take the Secrets Manager away from a member, clear the check box. The access to the projects stays in the list.
It has an effect again when you set the check box again.

CAUTION: The official image does not know this check box. A member who was invited while the official image ran does
not have it. After you change to our image, set the check box for each member who must use the Secrets Manager.

An update from an older image of this fork sets the check box for each member who has access to a project.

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
| Secrets, projects, machine accounts and access entries | They stay in the database, but you cannot open them | You lose them |
| Programs that use `vwsm` | They get no secrets | They get no secrets |
| If you use our image again later | The secrets are there again | You start again without secrets |

Use way A if the vault operates correctly. Use way B if the database is damaged.

CAUTION: Do not start a version that is older than the last version that used the database.
An old version does not know the new structure of the database.

### Way A: change only the image

1. Give your programs the values that they need in a different way. They cannot use `vwsm` after the next steps.
2. Stop Vaultwarden: `docker compose stop`.
3. Copy the data folder: `cp -a data "data-$(date +%F-%H%M)"`.
4. Change `image` in the Compose file to the official image. Use the same version or a newer version.
5. Start Vaultwarden: `docker compose up -d`.
6. Log in to the web vault and open one of your entries.

The official image ignores the tables of the Secrets Manager. You can remove them.
The steps depend on the database.

CAUTION: These steps delete all secrets permanently.

With SQLite:

1. Stop Vaultwarden: `docker compose stop`.
2. Copy the data folder: `cp -a data "data-$(date +%F-%H%M)"`.
3. Copy these files of `vaultwarden-sm` to the server, with these names:

   | File in `migrations/sqlite` | Name on the server |
   |---|---|
   | `2027-01-02-120000_add_secrets_manager_member_access/down.sql` | `down-member.sql` |
   | `2027-01-01-120000_add_secrets_manager_person_access/down.sql` | `down-access.sql` |
   | `2026-12-31-120000_add_secrets_manager/down.sql` | `down.sql` |

4. Run this command on the server. It runs `down-member.sql` first, then `down-access.sql`.
   The database does not change in these cases: a file is missing or empty, a statement fails, or a table of the Secrets Manager stays.
   The database also does not change if a column of the Secrets Manager stays in the table `event`.
   The last two cases show that a file is not the correct one. The message is then `CHECK constraint failed`.

   ```sh
   test -s down-member.sql && test -s down-access.sql && test -s down.sql &&
     sql="$(cat down-member.sql down-access.sql down.sql)" &&
     printf 'BEGIN;\n%s\n%s\n%s\n' "$sql" \
       "CREATE TEMP TABLE left_over(n CHECK (n = 0)); INSERT INTO left_over SELECT count(*) FROM sqlite_master WHERE name LIKE 'sm!_%' ESCAPE '!'; INSERT INTO left_over SELECT count(*) FROM pragma_table_info('event') WHERE name IN ('secret_uuid', 'project_uuid', 'service_account_uuid');" \
       "DELETE FROM __diesel_schema_migrations WHERE version IN ('20270102120000', '20270101120000', '20261231120000'); COMMIT;" |
     sqlite3 -bail data/db.sqlite3
   ```

   The command needs `sqlite3` 3.35.0 or newer. With an older version, a statement fails and the database does not change.
   If your database never ran an image with the migration `2027-01-02-120000`, the command fails at `down-member.sql`.
   The database then does not change. In this case, remove `test -s down-member.sql &&` and `down-member.sql` from the command.
   If your database also never ran an image with the migration `2027-01-01-120000`, use `down.sql` only:
   remove `test -s down-access.sql &&` and `down-access.sql` from the command too.

5. Start Vaultwarden: `docker compose up -d`.

With MySQL, MariaDB or PostgreSQL:

CAUTION: The copy of the data folder does not contain the database. Make a backup of the database before you continue.

1. Stop Vaultwarden: `docker compose stop`.
2. Make a backup of the database with its own tools.
3. Copy the three `down.sql` files to the computer that can reach the database, with the names from the table above.
   Take them from `migrations/mysql` for MySQL and MariaDB, or from `migrations/postgresql` for PostgreSQL.
4. Run the command for your database. Replace the words in angle brackets. It runs `down-member.sql` first.

   PostgreSQL:

   ```sh
   test -s down-member.sql && test -s down-access.sql && test -s down.sql &&
     { cat down-member.sql; echo; cat down-access.sql; echo; cat down.sql; echo; echo "DELETE FROM __diesel_schema_migrations WHERE version IN ('20270102120000', '20270101120000', '20261231120000');"; } |
     psql -v ON_ERROR_STOP=1 --single-transaction -h <server> -U <user> <database>
   ```

   MySQL, or MariaDB with `mariadb` in place of `mysql`:

   ```sh
   test -s down-member.sql && test -s down-access.sql && test -s down.sql &&
     { cat down-member.sql; echo; cat down-access.sql; echo; cat down.sql; echo; echo "DELETE FROM __diesel_schema_migrations WHERE version IN ('20270102120000', '20270101120000', '20261231120000');"; } |
     mysql -h <server> -u <user> -p <database>
   ```

5. If the command fails, restore the backup of the database. MySQL and MariaDB cannot undo the statements that ran.
6. Start Vaultwarden: `docker compose up -d`.

### Way B: restore the backup

CAUTION: You lose all passwords that a person saved after the backup. Export your vault before you do these steps.

With MySQL, MariaDB or PostgreSQL, also restore the backup of the database with its own tools.

1. Stop Vaultwarden: `docker compose stop`.
2. Move the data folder: `mv data "data-$(date +%F-%H%M)"`.
3. Copy the backup from before the installation: `cp -a data-<date> data`.
4. Change `image` in the Compose file to the image that you used at the time of the backup.
5. Start Vaultwarden: `docker compose up -d`.
6. Log in to the web vault and open one of your entries.

## Update to a new official version

Do this each time Vaultwarden publishes a new version. A new version can contain a correction of a security problem.
Until you do this, your server uses the old code.

1. Subscribe to the releases of Vaultwarden on GitHub. You then get a message for each new version.
2. Commit your changes in `vaultwarden-sm` and `vaultwarden-web`.
3. In the folder `vaultwarden-sm-tools`, run `release/update.sh 1.39.0`. Use the number of the new version.
4. If the script finds a conflict, solve it, run `git rebase --continue` and start the script again.
   The repository `vaultwarden-sm` has its own `README.md`. If the conflict is in this file, keep our file:
   run `git checkout --theirs README.md` and `git add README.md`.
5. Run `release/check.sh`.
6. Build our image and test it.
7. Install our image. Make a new backup before you start it.

To cancel the update, do these steps in `vaultwarden-sm` and in `vaultwarden-web`:

1. If a rebase is in progress, run `git rebase --abort`.
2. If the tag `before-1.39.0` exists, run `git reset --hard before-1.39.0`.

CAUTION: `git reset --hard` removes changes that are not committed.
The script stops at the first conflict. Thus the second repository can be without the tag. Then it is not changed.
