# Browser tests for the Secrets Manager in the web vault

These tests use the web vault in a real browser, like a person.
Each run starts its own Vaultwarden with an empty data folder. The tests do not use your server or your data.

The Secrets Manager of a new organization is off. `helpers.mjs` switches it on for each organization that it makes.

The tests also run `vwsm`. They show that the web vault, the server and `vwsm` operate together.
The encryption in `helpers.mjs` does not use code of the web vault. Thus the tests find errors in the encryption of the web vault.

## Repositories

The tests use these repositories. Put them next to each other in one folder.

| Repository | Contents |
|---|---|
| [vaultwarden-sm](https://github.com/j551n-ncloud/vaultwarden-sm/tree/secrets-manager) | The server, branch `secrets-manager` |
| [vaultwarden-web](https://github.com/j551n-ncloud/vaultwarden-web/tree/secrets-manager) | The web vault, branch `secrets-manager` |
| [vaultwarden-sm-tools](https://github.com/j551n-ncloud/vaultwarden-sm-tools) | These tests and `vwsm` |
| [vaultwarden-sm-ansible](https://github.com/j551n-ncloud/vaultwarden-sm-ansible) | The Ansible lookup plugin. The browser tests do not use it |

The script `check.sh` finds them with the variables `SERVER_REPO`, `WEB_VAULT_REPO` and `ANSIBLE_REPO`.
The [release guide](../release/README.md#repositories) tells you more.

## Prepare your computer

You need Node.js 24 or newer and OpenSSL.

1. Install the program that controls the browser:

   ```sh
   npm install --prefix ~/browser-tests playwright-core
   ```

2. Install the browser:

   ```sh
   npx --prefix ~/browser-tests playwright-core install chromium-headless-shell
   ```

3. Tell the tests where the program is:

   ```sh
   export PLAYWRIGHT_CORE=$HOME/browser-tests/node_modules/playwright-core
   ```

To use a different Chromium browser, set `CHROMIUM` to the path of its program file.

## Run the tests

The script `release/check.sh browser` builds all parts and runs all tests.

To run the tests without this script, do these steps:

1. Build the server: run `cargo build --features sqlite` in the folder `vaultwarden-sm`.
2. Build `vwsm`: run `cargo build` in the folder `vwsm`.
3. Build the web vault: run `npm run dist:oss:selfhost` in the folder `vaultwarden-web/apps/web`.
4. Open the folder `vaultwarden-sm-tools`.
5. Set the paths:

   ```sh
   export VAULTWARDEN=$PWD/../vaultwarden-sm/target/debug/vaultwarden
   export VWSM=$PWD/vwsm/target/debug/vwsm
   export WEB_VAULT_FOLDER=$PWD/../vaultwarden-web/apps/web/build
   ```

6. Run all tests: `node web-vault-tests/run.mjs`.

To run only one file, add its path: `node web-vault-tests/run.mjs web-vault-tests/sync.test.mjs`.

| Setting | Meaning |
|---|---|
| `ORG_GROUPS_ENABLED` | Whether the server has groups on. The default is `true` |
| `PORT` | The port of the server. The default is 8395 |
| `WORK` | An empty folder for the data, the log and the screenshots. The default is a new temporary folder |
| `IMAGE` | The name of a Docker image. The tests then use this image, not `VAULTWARDEN` and `WEB_VAULT_FOLDER` |
| `DATABASE_URL` | Only with `IMAGE`. The database that the server of the image uses. The default is SQLite |
| `DOCKER_NETWORK` | Only with `IMAGE`. The Docker network of the container, to reach this database |

With `IMAGE`, a run of all tests leaves out `damaged.test.mjs`, `events.test.mjs` and `helpers.test.mjs`.
These files open the SQLite database.

To run the tests with MySQL, MariaDB and PostgreSQL, use [`databases.mjs`](../release/README.md#test-our-image).

The files `at-once-*.test.mjs` send requests at the same time, many times each.
Each loop fails if one of the possible orders of the requests never happened.

The file `without-groups.mjs` tests a server with groups off. A run of all tests does not include it.
It writes a group into the database of the server, because the server cannot make one with groups off.
The script `release/check.sh browser` runs it. To run it without the script, do this step:

- Run `ORG_GROUPS_ENABLED=false node web-vault-tests/run.mjs web-vault-tests/without-groups.mjs`.

You can start two runs at the same time. Use a different `PORT` and `WORK` for each run.

## Find the cause of a failed test

1. Read the message of the test. It contains the path of a screenshot.
2. Open the screenshot. It shows the page at the time of the failure.
3. Read `server.log` in the `WORK` folder.

A test also fails if the page writes an error to its console, if it breaks the security policy of the page, or if a request fails without a known reason.
