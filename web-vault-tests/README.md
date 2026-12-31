# Browser tests for the Secrets Manager in the web vault

These tests use the web vault in a real browser, like a person.
Each run starts its own Vaultwarden with an empty data folder. The tests do not use your server or your data.

The tests also run `vwsm`. They show that the web vault, the server and `vwsm` operate together.
The encryption in `helpers.mjs` does not use code of the web vault. Thus the tests find errors in the encryption of the web vault.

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

The script `tools/release/check.sh browser` builds all parts and runs all tests.

To run the tests without this script, do these steps:

1. Build the server: run `cargo build --features sqlite` in the folder `vaultwarden-sm`.
2. Build `vwsm`: run `cargo build` in the folder `tools/vwsm`.
3. Build the web vault: run `npm run dist:oss:selfhost` in the folder `vaultwarden-web/apps/web`.
4. Open the folder `vaultwarden-sm`.
5. Set the paths:

   ```sh
   export VAULTWARDEN=$PWD/target/debug/vaultwarden
   export VWSM=$PWD/tools/vwsm/target/debug/vwsm
   export WEB_VAULT_FOLDER=$PWD/../vaultwarden-web/apps/web/build
   ```

6. Run all tests: `node tools/web-vault-tests/run.mjs`.

To run only one file, add its path: `node tools/web-vault-tests/run.mjs tools/web-vault-tests/sync.test.mjs`.

| Setting | Meaning |
|---|---|
| `PORT` | The port of the server. The default is 8395 |
| `WORK` | An empty folder for the data, the log and the screenshots. The default is a new temporary folder |
| `IMAGE` | The name of a Docker image. The tests then use this image, not `VAULTWARDEN` and `WEB_VAULT_FOLDER` |

You can start two runs at the same time. Use a different `PORT` and `WORK` for each run.

## Find the cause of a failed test

1. Read the message of the test. It contains the path of a screenshot.
2. Open the screenshot. It shows the page at the time of the failure.
3. Read `server.log` in the `WORK` folder.

A test also fails if the page writes an error to its console, if it breaks the security policy of the page, or if a request fails without a known reason.
