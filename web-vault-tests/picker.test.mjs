// "Choose from vault", the connection of a secret in its dialog, the growing value field and the version history.

import assert from "node:assert/strict";
import { nothingAsked, worldTest } from "./connected.mjs";
import { PASSWORD, vwsm } from "./helpers.mjs";
import { button, dialog, eventually, field, main, menu, openEntry, row, rows, save, tick, toast } from "./page.mjs";

const PICKER = "Choose from vault";
const COPY_HINT =
  "This entry belongs to another organization, so the value is only copied and doesn't stay in sync. " +
  "Secrets can only be connected to entries of their own organization or of your own vault.";

async function newSecret(page, name) {
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, "New secret");
  await field(opened, "Name").fill(name);
  return opened;
}

/** Chooses values in the picker, which stays open without one. */
async function pick(page, opened, entry, ...values) {
  await button(opened, PICKER).click();
  const picker = dialog(page, PICKER);
  await picker.getByPlaceholder("Search vault").fill(entry);
  await picker.getByRole("button", { name: entry }).click();
  if (values.length === 0) return picker;
  await button(picker, "Back").waitFor();
  if (await picker.getByRole("checkbox").count()) {
    await tick(picker, ...values);
  } else {
    // An existing secret only takes one
    await button(picker, values[0]).click();
    await picker.waitFor({ state: "detached" });
  }
  return picker;
}

const LOGIN = { username: "admin", password: "vault password", notes: "line 1\r\nline 2\n", fields: { "API key": "key 1" } };

worldTest("each value of an entry can be chosen", async ({ page, openVault, nora, org }) => {
  await nora.createEntry("Pi-hole", { org, ...LOGIN });
  await nora.createEntry("My router", { password: "personal" });
  await openVault();
  for (const [label, name, value] of [
    ["Password", "password", LOGIN.password], ["Username", "username", LOGIN.username], ["Notes", "notes", LOGIN.notes], ["API key", "custom", "key 1"],
  ]) {
    const opened = await newSecret(page, `FROM ${label}`);
    await pick(page, opened, "Pi-hole", label);
    await opened.getByText(`Connected with Pi-hole (${label})`).waitFor();
    // Only the value is filled in
    assert.equal(await field(opened, "Name").inputValue(), `FROM ${label}`);
    assert.equal(await field(opened, "Notes").inputValue(), "");
    await save(opened);
    const id = await org.secretId(`FROM ${label}`);
    assert.equal((await org.secret(id)).value, value);
    assert.equal(await org.linkState(id), "synced");
    assert.equal((await org.link(id)).field, name);
  }
  const opened = await newSecret(page, "PERSONAL");
  const picker = await pick(page, opened, "My router");
  await picker.getByText("Machines get a new value after the web vault was opened the next time.").waitFor();
  await tick(picker, "Password");
  await save(opened);
  assert.equal((await org.secret(await org.secretId("PERSONAL"))).value, "personal");
  await nothingAsked(page);
});

worldTest("a value of an entry of another organization is only copied", async ({ page, openVault, nora, org }) => {
  const family = await nora.createOrg("Family");
  await nora.createEntry("NAS", { org: family, password: "theirs" });
  await openVault();
  const opened = await newSecret(page, "COPIED");
  const picker = await pick(page, opened, "NAS");
  await picker.getByText(COPY_HINT, { exact: true }).waitFor();
  await tick(picker, "Password");
  assert.equal(await opened.getByText(/^Connected with/).count(), 0);
  await save(opened);
  const id = await org.secretId("COPIED");
  assert.equal((await org.secret(id)).value, "theirs");
  assert.equal(await org.link(id), null);
  await nothingAsked(page);
});

worldTest("an entry which asks for the master password also asks in the picker", async ({ page, openVault, nora, org }) => {
  await nora.createEntry("Bank", { org, password: "guarded", reprompt: true });
  await openVault();
  const opened = await newSecret(page, "BANK");
  const picker = await pick(page, opened, "Bank");
  const prompt = page.getByRole("dialog").filter({ has: page.getByLabel(/^Master password/) });
  await button(prompt, "Cancel").click();
  await prompt.waitFor({ state: "detached" });
  assert.equal(await picker.getByRole("checkbox").count(), 0);
  await picker.getByRole("button", { name: "Bank" }).click();
  await field(prompt, "Master password").fill(PASSWORD);
  await prompt.getByRole("button", { name: /Confirm|Ok|Submit|Continue/ }).click();
  await tick(picker, "Password");
  await save(opened);
  assert.equal((await org.secret(await org.secretId("BANK"))).value, "guarded");
});

worldTest("typing another value, and disconnecting", async ({ page, openVault, nora, org, connected }) => {
  await nora.createEntry("Pi-hole", { org, ...LOGIN });
  const { entry, id, value } = await connected("CONNECTED", { password: "same" });
  await openVault();

  // What is typed after choosing isn't the value of the entry, so it isn't connected
  let opened = await newSecret(page, "TYPED");
  await pick(page, opened, "Pi-hole", "Password");
  await field(opened, "Value").press("End");
  await field(opened, "Value").pressSequentially("!");
  await opened.getByText(/^Connected with/).waitFor({ state: "detached" });
  await save(opened);
  assert.equal((await org.secret(await org.secretId("TYPED"))).value, "vault password!");
  assert.equal(await org.link(await org.secretId("TYPED")), null);

  opened = await openEntry(page, "CONNECTED", "Edit secret CONNECTED");
  await button(opened, "Disconnect").click();
  await save(opened);
  assert.equal(await org.link(id), null);
  await entry.edit({ password: "later" });
  await nothingAsked(page);
  assert.equal(await value(), "same");

  // Connecting it again takes over the value
  opened = await openEntry(page, "CONNECTED", "Edit secret CONNECTED");
  await pick(page, opened, "CONNECTED", "Password");
  await save(opened);
  assert.deepEqual([await value(), await org.linkState(id)], ["later", "synced"]);
});

worldTest("changing a connected secret in the web vault asks at once", async ({ page, openVault, org, connected }) => {
  const { entry, id } = await connected("PIHOLE", { password: "before" });
  await openVault();
  const opened = await openEntry(page, "PIHOLE", "Edit secret PIHOLE");
  await field(opened, "Value").fill("typed here");
  await save(opened);
  await button(dialog(page, "Use the new value in your vault too?"), "Use in the vault").click();
  await eventually(async () => (await entry.read()).password, "typed here");
  await eventually(() => org.linkState(id), "synced");
  await nothingAsked(page);
});

worldTest("the value field is as small as the name, and grows with the text", async ({ page, openVault, org, project }) => {
  const id = await org.createSecret(project, "LONG", Array.from({ length: 40 }, (_, line) => `line ${line}`).join("\n"));
  await openVault();
  const opened = await newSecret(page, "SMALL");
  const height = async (scope, label) => (await field(scope, label).boundingBox()).height;
  const box = async (scope, label) => (await field(scope, label).locator("xpath=ancestor::bit-form-field").boundingBox()).height;
  await eventually(async () => Math.abs((await box(opened, "Value")) - (await box(opened, "Name"))) < 2, true);
  const small = await height(opened, "Value");
  await field(opened, "Value").fill("one\ntwo\nthree");
  await eventually(async () => (await height(opened, "Value")) > small * 2, true);
  await field(opened, "Value").fill("one");
  await eventually(async () => (await height(opened, "Value")) === small, true);
  await button(opened, "Cancel").click();
  await button(dialog(page, "Discard edits"), "Discard edits").click();

  const long = await openEntry(page, "LONG", "Edit secret LONG");
  await eventually(async () => (await height(long, "Value")) > small * 5 && (await height(long, "Value")) < 400, true);
  await button(long, "Toggle visibility").click();
  await save(long);
  assert.deepEqual(await org.history(id), []);
});

worldTest("the version history shows where a value is from", async ({ page, openVault, org, token, connected }) => {
  const { entry, id, value } = await connected("PIHOLE", { password: "one" });
  await vwsm(token, ["secret", "edit", id, "--value"], "from the machine");
  await entry.edit({ password: "two" });
  await openVault();
  // Both were changed: the user looks at the history before the answer
  await button(dialog(page, "Which value is right?"), "Later").click();
  await menu(page, main(page), "PIHOLE", "Version history");
  const history = dialog(page, "Version history PIHOLE");
  await eventually(async () => (await rows(history)).map(([since, by]) => [since.split("\n")[0].replace(/^\w+ \d.*/, "<date>"), by]), [
    ["New in the vault", "-"], ["Current", "Ansible"], ["<date>", "Copied from the vault"], ["<date>", "-"],
  ]);
  const newest = history.locator("tbody tr").first();
  await button(newest, "Options").click();
  await page.getByRole("menuitem", { name: "Toggle visibility" }).click();
  await newest.getByText("two", { exact: true }).waitFor();
  await button(newest, "Options").click();
  await page.getByRole("menuitem", { name: "Use this version" }).click();
  await toast(page, "Secret edited");
  assert.deepEqual([await value(), await org.linkState(id)], ["two", "synced"]);
  assert.deepEqual(await org.history(id), ["from the machine", "one", "nothing yet"]);

  // An older version is a new value of the secret, so the vault is asked about it
  await menu(page, main(page), "PIHOLE", "Version history");
  await button(row(history, "Ansible"), "Options").click();
  await page.getByRole("menuitem", { name: "Restore this version" }).click();
  await button(page.getByRole("dialog").last(), "Restore").click();
  await button(dialog(page, "Use the new value in your vault too?"), "Keep the vault as it is").click();
  await eventually(() => org.linkState(id), "synced");
  assert.deepEqual([await value(), (await entry.read()).password], ["from the machine", "two"]);
  await nothingAsked(page);
});
