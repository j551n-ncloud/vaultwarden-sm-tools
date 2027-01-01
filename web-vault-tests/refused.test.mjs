// A proxy in front of the server which refuses the paths of the Secrets Manager: the password manager must stay
// logged in. The web vault asks the Secrets Manager after each login, for the connected secrets.

import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { signUp } from "./helpers.mjs";
import { login, newPage } from "./page.mjs";

/** The paths of the Secrets Manager, as a proxy would name them in its rules. */
const REFUSED = /\/api\/(secrets|projects|service-accounts)(\/|$)|\/api\/organizations\/[^/]+\/(secrets|projects|service-accounts|sm-events)(\/|\?|$)/;

/** Answers like a proxy does: not in the format of the server, and with the status which the web vault takes for a lost session. */
async function refuse(page, status) {
  const refused = [];
  await page.route(
    (url) => REFUSED.test(url.pathname),
    async (route) => {
      refused.push(new URL(route.request().url()).pathname);
      await route.fulfill({ status, contentType: "text/plain", body: status === 401 ? "Unauthorized" : "Forbidden" });
    },
  );
  return refused;
}

const loggedIn = (page) => !/#\/(login|lock)/.test(new URL(page.url()).hash);

for (const status of [401, 403]) {
  test(`The Secrets Manager answers ${status}: the user stays logged in`, { timeout: 120_000 }, async (context) => {
    const nora = await signUp("Nora", { orgs: ["Homelab"] });
    const [org] = nora.orgs;
    const project = await org.createProject("Project");
    await org.createSecret(project, "SECRET", "value", "");
    // The sync of the connected secrets only starts for a vault which has an entry
    await nora.createEntry("Router", { password: "x" });
    const page = await newPage();
    context.after(() => page.context().close());
    const refused = await refuse(page, status);

    await login(page, nora);
    // A new account gets the page about the browser extension first
    if (page.url().includes("setup-extension")) {
      await page.getByRole("button", { name: "Add it later" }).click();
      await page.getByRole("link", { name: "Skip to web app" }).click();
    }
    await page.waitForURL((url) => url.hash.startsWith("#/vault"));
    // It starts a second after the vault has its entries
    for (let i = 0; refused.length === 0 && i < 200; i++) await sleep(50);
    assert.ok(refused.length > 0, "the web vault did not ask the Secrets Manager");
    // A logout reloads the page and goes to the login. The vault is still there
    await sleep(3_000);
    assert.ok(loggedIn(page), `logged out after the login, now at ${page.url()}`);
    await page.getByText("All vaults", { exact: true }).first().waitFor();

    // The pages of the Secrets Manager have nothing to show, but they are no way out of the session either
    const before = refused.length;
    await page.evaluate((hash) => (location.hash = hash), `#/sm/${org.id}/secrets`);
    for (let i = 0; refused.length === before && i < 200; i++) await sleep(50);
    assert.ok(refused.length > before, "the page of the Secrets Manager did not ask the server");
    await sleep(3_000);
    assert.ok(loggedIn(page), `logged out on the page of the Secrets Manager, now at ${page.url()}`);

    // And the password manager still works
    await page.evaluate(() => (location.hash = "#/vault"));
    await page.getByText("All vaults", { exact: true }).first().waitFor();
    assert.ok(loggedIn(page));
  });
}
