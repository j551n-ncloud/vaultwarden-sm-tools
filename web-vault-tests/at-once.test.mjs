// Which values of an entry reach machines without the web vault, and which only after it was opened.

import assert from "node:assert/strict";
import { badge, nothingAsked, worldTest } from "./connected.mjs";
import { vwsmResult } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, save, tick } from "./page.mjs";

const PICKER = "Choose from vault";
const AT_ONCE = "Everybody who can edit this entry can also change this secret. Machines get a new value at once.";
const LATER = "Machines get a new value after the web vault was opened the next time.";

/** A new secret with one value of an entry, connected like a user does it. */
async function connectInBrowser(page, name, entry, label) {
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, "New secret");
  await field(opened, "Name").fill(name);
  // Otherwise the machine has no access
  await choose(page, opened.getByRole("combobox"), "infra");
  await button(opened, PICKER).click();
  const picker = dialog(page, PICKER);
  await picker.getByRole("button", { name: entry }).click();
  await tick(picker, label);
  await opened.getByText(`Connected with ${entry} (${label})`).waitFor();
  await save(opened);
}

/** What a machine gets, and whether it is warned. */
async function get(token, id) {
  const { code, stdout, stderr } = await vwsmResult(token, ["secret", "get", id]);
  const warning = `Warning: the secret ${id} may be outdated. Its vault entry was changed, open the web vault to update it.\n`;
  assert.equal(code, 0, stderr);
  assert.ok(stderr === "" || stderr === warning, stderr);
  return [stdout.replace(/\n$/, ""), stderr === "" ? "" : "outdated"];
}

const FIELDS = { host: "pi", port: "80", user: "admin", "the address of the API": "https://pi", "API token": "token 1" };

worldTest("a custom field connected in the browser reaches machines at once", async ({ page, openVault, closeVault, nora, org, token }) => {
  const entry = await nora.createEntry("Pi-hole", { org, password: "p", fields: FIELDS });
  await openVault();
  await connectInBrowser(page, "API_TOKEN", "Pi-hole", "API token");
  const id = await org.secretId("API_TOKEN");
  const value = async () => (await org.secret(id)).value;
  await closeVault();

  await entry.edit({ fields: { ...FIELDS, "API token": "token 2" } });
  assert.deepEqual(await get(token, id), ["token 2", ""]);
  assert.equal(await value(), "token 1", "It came from the entry, not from the secret");
  await openVault();
  await eventually(value, "token 2");
  await nothingAsked(page);
});

worldTest("after the fields of an entry were moved a machine gets no other field", async ({ page, openVault, closeVault, nora, org, token }) => {
  const entry = await nora.createEntry("Pi-hole", { org, password: "p", fields: FIELDS });
  await openVault();
  await connectInBrowser(page, "API_TOKEN", "Pi-hole", "API token");
  const id = await org.secretId("API_TOKEN");
  const value = async () => (await org.secret(id)).value;
  await closeVault();

  // With a name of a similar length, so that the server can't see the swap, and with a much longer one
  const { host, port, user, "the address of the API": address } = FIELDS;
  for (const fields of [
    { host, port, "API token": "token 2", "the address of the API": address, user },
    { host, port, user, "API token": "token 2", "the address of the API": address },
  ]) {
    await entry.edit({ fields });
    assert.deepEqual(await get(token, id), ["token 1", "outdated"]);
  }
  await openVault();
  await eventually(value, "token 2");
  await nothingAsked(page);
  await closeVault();

  // The new place is known now
  await entry.edit({ fields: { host, port, user, "API token": "token 3", "the address of the API": address } });
  assert.deepEqual(await get(token, id), ["token 3", ""]);
  assert.equal(await value(), "token 2");
});

worldTest("a custom field which is gone leaves machines the value of the secret", async ({ page, openVault, closeVault, org, token, connected }) => {
  // Of the same type and with names of a similar length, so that the server can't tell them apart
  const fields = { "API token": "token 1", "API other": "other" };
  const { entry, id, value } = await connected("API_TOKEN", { fields }, "API token");
  await entry.edit({ fields: { "API other": "other" } });
  const told = page.waitForResponse((response) => response.request().method() === "PUT" && response.url().endsWith(`/api/secrets/${id}`));
  await openVault();
  await told;
  await eventually(() => badge(page, "API_TOKEN"), "Outdated");
  await closeVault();
  assert.deepEqual(await get(token, id), ["token 1", "outdated"]);
  assert.deepEqual([await value(), await org.linkState(id)], ["token 1", "vaultChanged"]);

  // The entry looks like before again, but the server has forgotten where the field was
  await entry.edit({ fields: { ...fields, "API token": "token 3" } });
  assert.deepEqual(await get(token, id), ["token 1", "outdated"]);
});

worldTest("username and notes reach machines at once, those of the personal vault don't", async ({ page, openVault, closeVault, nora, org, token }) => {
  const content = { username: "admin", password: "p", notes: "first\nnote" };
  const shared = await nora.createEntry("Pi-hole", { org, ...content });
  const own = await nora.createEntry("My router", content);
  await openVault();
  for (const [entry, hint] of [["Pi-hole", AT_ONCE], ["My router", LATER]]) {
    await button(main(page), "New secret").first().click();
    const opened = dialog(page, "New secret");
    await button(opened, PICKER).click();
    const picker = dialog(page, PICKER);
    await picker.getByRole("button", { name: entry }).click();
    await picker.getByText(hint, { exact: true }).waitFor();
    await button(picker, "Cancel").click();
    await button(opened, "Cancel").click();
    await opened.waitFor({ state: "detached" });
  }
  const ids = {};
  for (const [name, entry, label] of [["USER", "Pi-hole", "Username"], ["NOTES", "Pi-hole", "Notes"], ["OWN_USER", "My router", "Username"], ["OWN_NOTES", "My router", "Notes"]]) {
    await connectInBrowser(page, name, entry, label);
    ids[name] = await org.secretId(name);
  }
  await closeVault();

  for (const entry of [shared, own]) await entry.edit({ username: "root", notes: "second\nnote" });
  assert.deepEqual(await get(token, ids.USER), ["root", ""]);
  assert.deepEqual(await get(token, ids.NOTES), ["second\nnote", ""]);
  assert.deepEqual(await get(token, ids.OWN_USER), ["admin", "outdated"]);
  assert.deepEqual(await get(token, ids.OWN_NOTES), ["first\nnote", "outdated"]);
  await openVault();
  for (const [name, value] of [["USER", "root"], ["NOTES", "second\nnote"], ["OWN_USER", "root"], ["OWN_NOTES", "second\nnote"]]) {
    await eventually(async () => (await org.secret(ids[name])).value, value);
  }
  await nothingAsked(page);
});
