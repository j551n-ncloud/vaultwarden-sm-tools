// Secrets which are connected to entries of the vault: what is copied by itself, and what is asked.

import assert from "node:assert/strict";
import { badge, nothingAsked, worldTest } from "./connected.mjs";
import { PASSWORD, vwsm, vwsmResult } from "./helpers.mjs";
import { button, dialog, eventually, field, main, menu, open, openEntry, save, toast } from "./page.mjs";

const USE_IN_VAULT = "Use the new value in your vault too?";
const WHICH = "Which value is right?";

worldTest("a password changed on the phone gets into the secret by itself", async ({ page, openVault, org, token, connected }) => {
  const [own, old] = [await connected("OWN_KEY", { password: "first" }), await connected("OLD_ENTRY", { password: "first" }, "password", { ownKey: false })];
  const personal = await connected("PERSONAL", { password: "first" }, "password", { org: undefined });
  for (const { entry } of [own, old, personal]) await entry.edit({ password: "second" });

  // Machines get it at once, but the server can't give them a personal one
  assert.equal(await vwsm(token, ["secret", "get", own.id]), "second\n");
  assert.equal(await vwsm(token, ["secret", "get", old.id]), "second\n");
  const { code, stdout, stderr } = await vwsmResult(token, ["secret", "get", personal.id]);
  assert.deepEqual([code, stdout], [0, "first\n"]);
  assert.match(stderr, new RegExp(`^Warning: the secret ${personal.id} may be outdated\\.`));
  for (const { value } of [own, old, personal]) assert.equal(await value(), "first");

  await openVault();
  for (const { id, value } of [own, old, personal]) {
    await eventually(value, "second");
    assert.equal(await org.linkState(id), "synced");
    assert.deepEqual(await org.history(id), ["first", "nothing yet"]);
  }
  await page.locator("bit-toast").getByText(/Updated from your vault: /).waitFor();
  await eventually(() => badge(page, "OWN_KEY"), "");
  await nothingAsked(page);
  assert.equal(await vwsm(token, ["secret", "get", personal.id]), "second\n");
});

worldTest("also while the web vault is open", async ({ page, openVault, org, trusted, connected }) => {
  const [first, second] = [await connected("FIRST", { password: "a" }), await connected("SECOND", { password: "a" })];
  await openVault();
  await nothingAsked(page);
  await first.entry.edit({ password: "b" });
  await eventually(first.value, "b");
  // The same entry for two secrets: when a machine changes one of them, the other one follows
  await org.connect(second.id, first.entry);
  await vwsm(trusted, ["secret", "edit", first.id, "--value"], "c");
  await eventually(second.value, "c");
  assert.equal((await first.entry.read()).password, "c");
  for (const { id } of [first, second]) await eventually(() => org.linkState(id), "synced");
  await nothingAsked(page);
});

worldTest("other fields are synced too", async ({ page, openVault, nora, connected }) => {
  const content = { username: "admin", password: "p", notes: "line 1\nline 2", fields: { "API key": "key 1", other: "x" } };
  const all = [];
  for (const field of ["username", "notes", "API key"]) all.push(await connected(`FIELD ${field}`, content, field));
  // Only confirming that nothing changed is no change of the secret
  const untouched = await connected("FIELD unchanged", content, "API key");
  const { revisionDate } = await nora.get(`api/secrets/${untouched.id}`);
  await untouched.entry.edit({ notes: "something else" });
  await all[0].entry.edit({ username: "root" });
  await all[1].entry.edit({ notes: "new\n" });
  await all[2].entry.edit({ fields: { other: "x", "API key": "key 2" } });
  await openVault();
  await eventually(all[0].value, "root");
  await eventually(all[1].value, "new\n");
  await eventually(all[2].value, "key 2");
  await nothingAsked(page);
  const secret = await nora.get(`api/secrets/${untouched.id}`);
  assert.deepEqual([secret.revisionDate, secret.link.entryTouched, secret.link.state], [revisionDate, false, "synced"]);
});

worldTest("a change by a machine is asked, and can be used in the vault", async ({ page, openVault, org, token, connected }) => {
  const content = { username: "admin", password: "before", notes: "stays", fields: { pin: "1234" } };
  const { entry, id } = await connected("PIHOLE_PASSWORD", content);
  const { stderr } = await vwsmResult(token, ["secret", "edit", id, "--value"], "rotated");
  assert.equal(stderr, "The vault entry was not changed. Open the web vault to choose.\n");
  assert.equal((await entry.read()).password, "before");

  await openVault();
  const question = dialog(page, USE_IN_VAULT);
  await question.waitFor();
  const text = await question.innerText();
  for (const part of ["PIHOLE_PASSWORD", "Ansible", "infra"]) assert.ok(text.includes(part), part);
  assert.ok(!text.includes("rotated") && !text.includes("before"), "The values are hidden at first");
  await button(question, "Toggle visibility").click();
  await question.getByText("rotated", { exact: true }).waitFor();
  await question.getByText("before", { exact: true }).waitFor();
  assert.equal(await badge(page, "PIHOLE_PASSWORD"), "Not in vault");

  await button(question, "Use in the vault").click();
  await question.waitFor({ state: "detached" });
  const { password, history, ...rest } = await entry.read();
  assert.equal(password, "rotated");
  assert.deepEqual(history.map(({ password }) => password), ["before"]);
  assert.deepEqual([rest.username, rest.notes, rest.fields], ["admin", "stays", { pin: "1234" }]);
  await eventually(() => org.linkState(id), "synced");
  await eventually(() => badge(page, "PIHOLE_PASSWORD"), "");
  await nothingAsked(page);
});

worldTest("the vault can stay as it is, and that decision holds", async ({ page, openVault, nora, org, token, connected }) => {
  const { entry, id, value } = await connected("KEPT", { password: "mine", notes: "a" });
  await vwsm(token, ["secret", "edit", id, "--value"], "machine's");
  await openVault();
  const question = dialog(page, USE_IN_VAULT);
  await button(question, "Keep the vault as it is").click();
  await question.waitFor({ state: "detached" });
  assert.equal((await entry.read()).password, "mine");
  assert.equal(await value(), "machine's");
  assert.equal(await org.linkState(id), "synced");

  // Something else in the entry is no reason to ask again, or to bring the old password back
  await entry.edit({ notes: "b" });
  await openVault();
  await nothingAsked(page);
  assert.equal(await value(), "machine's");
  assert.equal(await vwsm(token, ["secret", "get", id]), "machine's\n");

  // But a new password is one
  await entry.edit({ password: "brand new" });
  assert.equal(await vwsm(token, ["secret", "get", id]), "brand new\n");
  await openVault();
  await eventually(value, "brand new");
  await nothingAsked(page);
});

worldTest("both changed: nothing is overwritten before the user chooses", async ({ page, openVault, org, token, connected }) => {
  const [first, second] = [await connected("BOTH_1", { password: "start" }), await connected("BOTH_2", { password: "start" })];
  for (const { entry, id } of [first, second]) {
    await vwsm(token, ["secret", "edit", id, "--value"], "from the machine");
    await entry.edit({ password: "from the phone" });
    const { stdout, stderr } = await vwsmResult(token, ["secret", "get", id]);
    assert.equal(stdout, "from the machine\n");
    assert.match(stderr, /may be outdated/);
  }
  await openVault();
  const question = dialog(page, WHICH);
  await question.getByText("BOTH_1").first().waitFor();
  assert.equal(await badge(page, "BOTH_1"), "Outdated");
  assert.equal(await first.value(), "from the machine");
  assert.equal((await first.entry.read()).password, "from the phone");

  await button(question, "Use the value of the vault").click();
  await question.getByText("BOTH_2").first().waitFor();
  assert.equal(await first.value(), "from the phone");
  assert.equal((await org.history(first.id))[0], "from the machine");
  await button(question, "Use the value of the secret").click();
  await question.waitFor({ state: "detached" });
  const { password, history } = await second.entry.read();
  assert.deepEqual([password, history[0].password], ["from the machine", "from the phone"]);
  assert.equal(await second.value(), "from the machine");
  for (const { id } of [first, second]) await eventually(() => org.linkState(id), "synced");
});

worldTest("both can stay different", async ({ page, openVault, org, token, trusted, connected }) => {
  const password = await connected("PASSWORD", { password: "one" });
  const username = await connected("USERNAME", { username: "admin" }, "username");
  await vwsm(token, ["secret", "edit", password.id, "--value"], "machine");
  await password.entry.edit({ password: "phone" });
  await vwsm(token, ["secret", "edit", username.id, "--value"], "machine");
  await username.entry.edit({ username: "root" });
  await openVault();
  for (let i = 0; i < 2; i++) await button(dialog(page, WHICH), "Keep both as they are").click();
  await nothingAsked(page);
  const values = async () => [await password.value(), (await password.entry.read()).password, await username.value(), (await username.entry.read()).username];
  assert.deepEqual(await values(), ["machine", "phone", "machine", "root"]);
  for (const { id } of [password, username]) assert.equal(await org.linkState(id), "synced");

  // Also a machine with the switch doesn't overwrite the entry then, the user is asked
  const { stderr } = await vwsmResult(trusted, ["secret", "edit", password.id, "--value"], "machine 2");
  assert.equal(stderr, "The vault entry was not changed. Open the web vault to choose.\n");
  assert.equal((await password.entry.read()).password, "phone");
  await openVault();
  await button(dialog(page, "Use the new value in your vault too?"), "Use in the vault").click();
  await eventually(async () => (await password.entry.read()).password, "machine 2");
  await nothingAsked(page);
});

worldTest("later means later", async ({ page, openVault, org, token, connected }) => {
  const { entry, id } = await connected("LATER", { password: "a" });
  await vwsm(token, ["secret", "edit", id, "--value"], "b");
  await openVault();
  await button(dialog(page, USE_IN_VAULT), "Later").click();
  await nothingAsked(page);
  assert.equal(await org.linkState(id), "secretChanged");
  await menu(page, main(page), "LATER", "Sync with the vault");
  await button(dialog(page, USE_IN_VAULT), "Use in the vault").click();
  await eventually(async () => (await entry.read()).password, "b");
  await eventually(() => org.linkState(id), "synced");
});

worldTest("a change in the last moment isn't overwritten", async ({ page, openVault, token, connected }) => {
  const { id, entry, value } = await connected("KEY", { password: "one" });
  await vwsm(token, ["secret", "edit", id, "--value"], "machine");
  await openVault();
  // After the click, and before this browser knows about it
  await dialog(page, USE_IN_VAULT).waitFor();
  await page.route(`**/api/secrets/${id}`, async (route) => {
    await entry.edit({ password: "phone" });
    await route.continue();
  }, { times: 1 });
  await button(dialog(page, USE_IN_VAULT), "Use in the vault").click();
  await dialog(page, WHICH).waitFor();
  assert.deepEqual([(await entry.read()).password, await value()], ["phone", "machine"]);

  // The same with the secret
  await page.route(`**/api/secrets/${id}`, async (route) => {
    await vwsm(token, ["secret", "edit", id, "--value"], "machine 2");
    await route.continue();
  }, { times: 1 });
  const question = await dialog(page, WHICH).elementHandle();
  await button(dialog(page, WHICH), "Use the value of the secret").click();
  await question.waitForElementState("hidden");
  await dialog(page, WHICH).waitFor();
  assert.deepEqual([(await entry.read()).password, await value()], ["phone", "machine 2"]);
  await button(dialog(page, WHICH), "Use the value of the secret").click();
  await eventually(async () => (await entry.read()).password, "machine 2");
  await nothingAsked(page);
});

worldTest("hidden characters of a machine are pointed out", async ({ page, openVault, token, connected }) => {
  const { id } = await connected("KEY", { password: "one" });
  const warning = dialog(page, USE_IN_VAULT).getByText("contains characters which you can't see");
  await vwsm(token, ["secret", "edit", id, "--value"], "harmless");
  await openVault();
  await dialog(page, USE_IN_VAULT).waitFor();
  assert.equal(await warning.count(), 0);
  // "Later" starts the next sync at once. A reload in the middle of it would break off its request, which is logged
  const again = page.waitForResponse((response) => response.request().method() === "GET" && response.url().endsWith(`/api/secrets/${id}`));
  await button(dialog(page, USE_IN_VAULT), "Later").click();
  await (await again).finished();
  await vwsm(token, ["secret", "edit", id, "--value"], "pass\u202eword");
  await openVault();
  await warning.waitFor();
});

worldTest("an entry which asks for the master password also asks here", async ({ page, openVault, token, connected }) => {
  const { entry, id } = await connected("PROTECTED", { password: "a", reprompt: true });
  await vwsm(token, ["secret", "edit", id, "--value"], "b");
  await openVault();
  const question = dialog(page, USE_IN_VAULT);
  await button(question, "Toggle visibility").click();
  const prompt = page.getByRole("dialog").filter({ has: page.getByLabel(/^Master password/) });
  await button(prompt, "Cancel").click();
  await prompt.waitFor({ state: "detached" });
  assert.equal(await question.getByText("b", { exact: true }).count(), 0);
  await button(question, "Use in the vault").click();
  await field(prompt, "Master password").fill(PASSWORD);
  await prompt.getByRole("button", { name: "Ok", exact: true }).click();
  await eventually(async () => (await entry.read()).password, "b");
});

worldTest("with the switch a machine changes both, and nobody is asked", async ({ page, openVault, org, trusted, connected }) => {
  const content = { username: "admin", password: "0", notes: "stays", fields: { pin: "1234" } };
  const { entry, id, value } = await connected("ROTATED", content);
  const old = await connected("ROTATED_OLD", { password: "0" }, "password", { ownKey: false });
  for (let i = 1; i <= 7; i++) {
    const { code, stderr } = await vwsmResult(trusted, ["secret", "edit", id, "--value"], `${i}`);
    assert.deepEqual([code, stderr], [0, "The vault entry was changed too.\n"]);
  }
  await vwsm(trusted, ["secret", "edit", old.id, "--value"], "1");
  assert.equal((await old.entry.read()).password, "1");
  const { password, history, passwordDate, ...rest } = await entry.read();
  assert.equal(password, "7");
  assert.deepEqual(history.map(({ password }) => password), ["6", "5", "4", "3", "2"]);
  assert.ok(Date.now() - new Date(passwordDate) < 60_000);
  assert.deepEqual([rest.name, rest.username, rest.notes, rest.fields], ["ROTATED", "admin", "stays", { pin: "1234" }]);
  assert.equal(await value(), "7");
  assert.equal(await org.linkState(id), "synced");

  // The vault was changed meanwhile, so the machine may not overwrite it
  await entry.edit({ password: "phone" });
  const { stderr } = await vwsmResult(trusted, ["secret", "edit", id, "--value"], "8");
  assert.equal(stderr, "The vault entry was not changed. Open the web vault to choose.\n");
  assert.equal((await entry.read()).password, "phone");
  assert.equal(await org.linkState(id), "bothChanged");
  await openVault();
  await button(dialog(page, WHICH), "Use the value of the vault").click();
  await eventually(value, "phone");
  await nothingAsked(page);
});

worldTest("the trash and deleting the entry", async ({ page, openVault, org, token, connected }) => {
  const { entry, id, value } = await connected("GONE", { password: "a" });
  await entry.edit({ password: "b" });
  await entry.trash();
  assert.equal(await vwsm(token, ["secret", "get", id]), "a\n");
  await openVault();
  await nothingAsked(page);
  assert.equal(await value(), "a");
  await entry.restore();
  assert.equal(await vwsm(token, ["secret", "get", id]), "b\n");
  await entry.delete();
  assert.equal(await org.linkState(id), null);
  assert.equal(await vwsm(token, ["secret", "get", id]), "a\n");
});

worldTest("the switch of a machine account", async ({ page, openVault, nora, org, project, connected }) => {
  await openVault();
  await open(page, org, "machine-accounts");
  await org.createMachine("Switched", { [project]: "write" });
  await open(page, org, "machine-accounts");
  const list = async () => (await nora.get(`api/organizations/${org.id}/service-accounts`)).data;
  const isOn = async () => (await list()).find(({ name }) => org.open(name) === "Switched").mayChangeVault;
  for (const [before, after] of [[false, true], [true, false]]) {
    assert.equal(await isOn(), before);
    const opened = await openEntry(page, "Switched", "Edit machine account");
    await opened.getByRole("tab", { name: "Projects" }).click();
    const toggle = opened.getByRole("switch", { name: "May also change the connected vault entry" });
    assert.equal(await toggle.isChecked(), before);
    await opened.getByText("May also change the connected vault entry").click();
    await save(opened);
    await toast(page, "Machine account updated");
    await eventually(isOn, after);
  }
});
