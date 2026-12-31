// Locking and logging out with a dialog open: nothing of the values is left in the page, and unlocking brings it back.

import assert from "node:assert/strict";
import test from "node:test";
import { PASSWORD, SERVER, signUp, vwsm } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, field, login, main, menu, names, newPage, open, openEntry, save, tick } from "./page.mjs";

/** The vault locks by itself after 15 minutes without anything happening, this lets them pass at once. */
async function lock(page) {
  await page.clock.fastForward("16:00");
  await page.waitForURL((url) => url.hash.startsWith("#/lock"));
  await field(page, "Master password").waitFor();
}

async function enterPassword(page) {
  await field(page, "Master password").fill(PASSWORD);
  await button(page, "Unlock").click();
  await page.waitForURL((url) => !url.hash.startsWith("#/lock"));
}

async function unlock(page, org) {
  await enterPassword(page);
  await open(page, org, "secrets");
}

/** Also what `content()` doesn't have: the texts in input fields. */
async function assertGone(page, texts) {
  await eventually(() => page.getByRole("dialog").count(), 0);
  const read = async () => {
    const fields = await page.locator("input, textarea").evaluateAll((all) => all.map((field) => field.value));
    return [await page.content(), await page.locator("body").innerText(), ...fields].join("\n");
  };
  // After a logout the web vault reloads the page, which can interrupt the first read
  const left = await read().catch(read);
  for (const text of texts) assert.ok(!left.includes(text), `still in the page: ${text}`);
}

/**
 * What the web vault logs without a fault of the Secrets Manager: the skipped minutes look like a lost connection to it,
 * and its lock reloads the page while something may still be loading.
 */
const NOISE = /^console: (\[SignalR\] Connection disconnected|Can't sync the connected secrets of an organization TypeError: Failed to fetch)/;

/** An account and a window of its own for each test, and what a dialog can show. */
const lockTest = (name, run) =>
  test(name, { timeout: 120_000 }, async (context) => {
    const nora = await signUp("Nora", { orgs: ["Homelab"] });
    const [org] = nora.orgs;
    const project = await org.createProject("PROJECT_NAME_7f3");
    const id = await org.createSecret(project, "SECRET_NAME_7f3", "OLD_VALUE_7f3", "NOTE_7f3");
    await nora.put(`api/secrets/${id}`, { value: org.seal("VALUE_7f3") });
    const page = await newPage();
    context.after(() => page.context().close());
    await page.clock.install();
    await login(page, nora);
    await open(page, org, "secrets");
    const texts = ["SECRET_NAME_7f3", "VALUE_7f3", "NOTE_7f3", "PROJECT_NAME_7f3"];
    await run({ nora, org, page, id, project, texts });
    assert.deepEqual(page.problems.filter((problem) => !NOISE.test(problem)), []);
  });

lockTest("locking with a changed secret open", async ({ org, page, id, texts }) => {
  const title = "Edit secret SECRET_NAME_7f3";
  let edit = await openEntry(page, "SECRET_NAME_7f3", title);
  await button(edit, "Toggle visibility").click();
  await field(edit, "Value").fill("TYPED_VALUE_7f3");
  await lock(page);
  await assertGone(page, [...texts, "TYPED_VALUE_7f3"]);
  await unlock(page, org);
  // What wasn't saved is gone, and the dialog works again
  edit = await openEntry(page, "SECRET_NAME_7f3", title);
  assert.equal(await field(edit, "Value").inputValue(), "VALUE_7f3");
  await field(edit, "Value").fill("after unlocking");
  await save(edit);
  assert.equal((await org.secret(id)).value, "after unlocking");
});

lockTest("locking with the version history open and values shown", async ({ org, page, texts }) => {
  await menu(page, main(page), "SECRET_NAME_7f3", "Version history");
  const history = dialog(page, "Version history SECRET_NAME_7f3");
  for (const index of [0, 1]) {
    await button(history.locator("tbody tr").nth(index), "Options").click();
    await page.getByRole("menuitem", { name: "Toggle visibility" }).click();
  }
  await history.getByText("OLD_VALUE_7f3").waitFor();
  await lock(page);
  await assertGone(page, texts);
  await unlock(page, org);
  await menu(page, main(page), "SECRET_NAME_7f3", "Version history");
  await history.locator("tbody tr").nth(1).waitFor();
});

lockTest("locking with a new access token shown", async ({ org, page, texts }) => {
  await org.createMachine("MACHINE_7f3");
  await open(page, org, "machine-accounts");
  const edit = await openEntry(page, "MACHINE_7f3", "Edit machine account MACHINE_7f3");
  await edit.getByRole("tab", { name: "Access tokens" }).click();
  await button(edit, "Create access token").click();
  const created = page.getByRole("dialog").last();
  await field(created, "Name").fill("TOKEN_NAME_7f3");
  await button(created, "Create access token").click();
  const token = await created.locator("textarea[readonly]").inputValue();
  assert.match(token, /^0\./);
  await lock(page);
  await assertGone(page, [...texts, "MACHINE_7f3", "TOKEN_NAME_7f3", token, token.split(".")[2]]);
  await unlock(page, org);
  await open(page, org, "machine-accounts");
  await eventually(() => names(page), ["MACHINE_7f3"]);
});

lockTest("locking while the question about hidden characters is open", async ({ nora, org, page, id, texts }) => {
  await nora.put(`api/secrets/${id}`, { value: org.seal("HIDDEN_7f3\u001b") });
  await page.evaluate(() => navigator.clipboard.writeText("before"));
  await menu(page, main(page), "SECRET_NAME_7f3", "Copy secret value");
  await dialog(page, "Hidden characters").waitFor();
  await lock(page);
  await assertGone(page, [...texts, "HIDDEN_7f3"]);
  assert.equal(await clipboard(page), "before");
  await unlock(page, org);
  await menu(page, main(page), "SECRET_NAME_7f3", "Copy secret value");
  await button(dialog(page, "Hidden characters"), "Copy").click();
  await eventually(() => clipboard(page), "HIDDEN_7f3\u001b");
});

lockTest("locking with the vault picker and a new secret open", async ({ nora, org, page, texts }) => {
  await nora.createEntry("ENTRY_7f3", { org, username: "USER_7f3", password: "PASSWORD_7f3" });
  // A new start of the web vault knows the entry
  await page.reload();
  await unlock(page, org);
  await button(main(page), "New secret").click();
  const created = dialog(page, "New secret");
  await field(created, "Name").fill("TYPED_NAME_7f3");
  await button(created, "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await picker.getByRole("button", { name: "ENTRY_7f3" }).click();
  await picker.getByRole("checkbox", { name: "Password", exact: true }).check();
  await lock(page);
  await assertGone(page, [...texts, "ENTRY_7f3", "USER_7f3", "PASSWORD_7f3", "TYPED_NAME_7f3"]);
  await unlock(page, org);
  await eventually(() => names(page), ["SECRET_NAME_7f3"]);
});

lockTest("locking with the names for several new secrets open", async ({ nora, org, page, texts }) => {
  await nora.createEntry("ENTRY_7f3", { org, username: "USER_7f3", password: "PASSWORD_7f3" });
  await page.reload();
  await unlock(page, org);
  await button(main(page), "New secret").click();
  await button(dialog(page, "New secret"), "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await picker.getByRole("button", { name: "ENTRY_7f3" }).click();
  await tick(picker, "Username", "Password");
  await field(dialog(page, /^New secrets/), "Password").fill("TYPED_NAME_7f3");
  await lock(page);
  await assertGone(page, [...texts, "ENTRY_7f3", "USER_7f3", "PASSWORD_7f3", "TYPED_NAME_7f3"]);
  await unlock(page, org);
  await eventually(() => names(page), ["SECRET_NAME_7f3"]);
});

lockTest("locking while the sync question shows both values", async ({ nora, org, page, id, project, texts }) => {
  const entry = await nora.createEntry("ENTRY_7f3", { org, password: "VAULT_7f3" });
  await org.connect(id, entry);
  const machine = await org.createMachine("MACHINE_7f3", { [project]: "write" });
  await vwsm(await org.createToken(machine, "t"), ["secret", "edit", id, "--value"], "MACHINE_VALUE_7f3");
  await page.reload();
  await enterPassword(page);
  const question = dialog(page, "Use the new value in your vault too?");
  await button(question, "Toggle visibility").click();
  await question.getByText("MACHINE_VALUE_7f3").waitFor();
  await lock(page);
  await assertGone(page, [...texts, "VAULT_7f3", "MACHINE_VALUE_7f3", "ENTRY_7f3"]);
  await enterPassword(page);
  // It is asked again
  await button(question, "Use in the vault").click();
  await eventually(async () => (await entry.read()).password, "MACHINE_VALUE_7f3");
});

lockTest("being logged out with a secret open", async ({ nora, org, page, texts }) => {
  const edit = await openEntry(page, "SECRET_NAME_7f3", "Edit secret SECRET_NAME_7f3");
  await button(edit, "Toggle visibility").click();
  // Ends all sessions, the server tells this one at once
  await nora.post("api/accounts/security-stamp", { masterPasswordHash: nora.passwordHash });
  await page.waitForURL((url) => /^#\/(login)?$/.test(url.hash));
  await assertGone(page, texts);
  await nora.login();
  await login(page, nora);
  await open(page, org, "secrets");
  await eventually(() => names(page), ["SECRET_NAME_7f3"]);
  // Every page of the web vault logs these when the session ends, also the vault itself
  page.problems = page.problems.filter((problem) => !/^401 |^console: Unhandled error in angular Error: Null or undefined account/.test(problem));
});
