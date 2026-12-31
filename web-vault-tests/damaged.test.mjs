// A name, value or note which can't be decrypted: the rest still works, and the damaged part stays as it is.

import assert from "node:assert/strict";
import test from "node:test";
import { damage, signUp } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, field, login, main, menu, names, newPage, open, openEntry, rows, save, toast, vaultTests } from "./page.mjs";

const BROKEN = "Error: Cannot decrypt";

const alice = await signUp("Alice", { orgs: ["List", "Edit", "History", "Trash", "Others"] });
const [listing, editing, versions, trashing, others] = alice.orgs;
const sharedWindow = vaultTests(alice);
/** The encryption library also logs each text which it can't decrypt. */
const vaultTest = (name, options, run) =>
  sharedWindow(name, options, async (page) => {
    await run(page);
    page.problems = page.problems.filter((problem) => !problem.startsWith("console: ERROR PureCrypto::"));
  });

/** A secret with these parts damaged, and what is stored of it. */
async function damaged(org, name, parts, project = null) {
  const id = await org.createSecret(project, name, `value of ${name}`, `note of ${name}`);
  for (const part of parts) damage("sm_secrets", id, part);
  return { id, stored: await org.stored(id) };
}

vaultTest("one damaged part doesn't hide the list, and copying it says why it fails", {}, async (page) => {
  const project = await listing.createProject("broken project");
  damage("sm_projects", project, "name");
  const { id } = await damaged(listing, "A_NAME", ["key"]);
  await damaged(listing, "B_VALUE", ["value"]);
  await damaged(listing, "C_NOTE", ["note"], project);
  await open(page, listing, "secrets");
  await eventually(async () => (await rows(main(page))).map((cells) => cells.slice(0, 2).join(" ")).map((text) => text.replace(/ [A-Z][a-z]{2} \d.*/, "")).sort(), [
    "B_VALUE", `C_NOTE ${BROKEN}`, BROKEN,
  ].sort());

  await page.evaluate(() => navigator.clipboard.writeText("before"));
  await menu(page, main(page), "B_VALUE", "Copy secret value");
  await toast(page, BROKEN);
  // By its id, since the project of another one has the same text as its name
  await main(page).getByRole("textbox", { name: "Search" }).fill(id);
  await eventually(() => names(page), [BROKEN]);
  await menu(page, main(page), BROKEN, "Copy secret name");
  await eventually(() => page.locator("bit-toast").getByText(BROKEN, { exact: true }).count(), 2);
  assert.equal(await clipboard(page), "before");
  // What isn't damaged can be copied
  await menu(page, main(page), BROKEN, "Copy secret value");
  await eventually(() => clipboard(page), "value of A_NAME");
  await open(page, listing, "projects");
  await eventually(() => names(page), [BROKEN]);
});

vaultTest("editing another part leaves the damaged one as it is", {}, async (page) => {
  const parts = {
    key: await damaged(editing, "NAME", ["key"]),
    value: await damaged(editing, "VALUE", ["value"]),
    note: await damaged(editing, "NOTE", ["note"]),
  };
  const labels = { key: "Name", value: "Value", note: "Notes" };
  const titles = { key: BROKEN, value: "VALUE", note: "NOTE" };
  await open(page, editing, "secrets");
  for (const [part, { id, stored }] of Object.entries(parts)) {
    const title = `Edit secret ${titles[part]}`;
    let edit = await openEntry(page, titles[part], title);
    await edit.getByText("A part of this secret can't be decrypted.").waitFor();
    assert.equal(await field(edit, labels[part]).inputValue(), "");
    // Saving without a change doesn't need the damaged part either
    await save(edit);
    assert.deepEqual(await editing.stored(id), stored);
    edit = await openEntry(page, titles[part], title);
    const other = part === "note" ? "value" : "note";
    await field(edit, labels[other]).fill(`new ${other}`);
    await save(edit);
    const after = await editing.stored(id);
    assert.deepEqual(Object.keys(after).filter((name) => after[name] !== stored[name]), [other]);
    assert.equal(editing.open(after[other]), `new ${other}`);
  }
  // Filling it in repairs it
  const edit = await openEntry(page, BROKEN, `Edit secret ${BROKEN}`);
  await field(edit, "Name").fill("REPAIRED");
  await save(edit);
  assert.equal((await editing.secret(parts.key.id)).name, "REPAIRED");
  await eventually(async () => (await names(page)).includes("REPAIRED"), true);
});

vaultTest("a damaged earlier value can't be restored, the others can", {}, async (page) => {
  const id = await versions.createSecret(null, "TOKEN", "one");
  for (const value of ["two", "three"]) await alice.put(`api/secrets/${id}`, { value: versions.seal(value) });
  const { data } = await alice.get(`api/secrets/${id}/versions`);
  damage("sm_secret_versions", data.find(({ value }) => versions.open(value) === "two").id, "value");
  await open(page, versions, "secrets");
  await menu(page, main(page), "TOKEN", "Version history");
  const history = dialog(page, "Version history TOKEN");
  const values = async () => (await rows(history)).map((cells) => cells[2]);
  await eventually(values, ["••••••••", BROKEN, "••••••••"]);
  assert.equal(await button(history.locator("tbody tr").nth(1), "Options").isDisabled(), true);
  await button(history.locator("tbody tr").nth(2), "Options").click();
  await page.getByRole("menuitem", { name: "Restore this version" }).click();
  await button(page.getByRole("dialog").last(), "Restore").click();
  await history.waitFor({ state: "detached" });
  assert.equal((await versions.secret(id)).value, "one");
});

vaultTest("a damaged secret in the trash can be restored and deleted for good", {}, async (page) => {
  const first = await damaged(trashing, "FIRST", ["key", "value", "note"]);
  const second = await damaged(trashing, "SECOND", ["key"]);
  await alice.post("api/secrets/delete", [first.id, second.id]);
  await open(page, trashing, "trash");
  await eventually(() => names(page), [BROKEN, BROKEN]);
  // Without a name, the question tells them apart by their id
  await button(main(page).locator("thead"), "Options").waitFor();
  await main(page).getByRole("checkbox", { name: "Select all" }).check();
  await menu(page, main(page), null, "Permanently delete");
  const question = dialog(page, "Permanently delete secrets");
  for (const { id } of [first, second]) await question.getByText(id).waitFor();
  await button(question, "Cancel").click();
  await main(page).getByRole("checkbox", { name: "Select all" }).uncheck();

  await main(page).getByRole("textbox", { name: "Search" }).fill(first.id);
  await eventually(() => names(page), [BROKEN]);
  await menu(page, main(page), BROKEN, "Restore secret");
  await toast(page, "Secret restored");
  await main(page).getByRole("textbox", { name: "Search" }).fill("");
  await eventually(() => names(page), [BROKEN]);
  await menu(page, main(page), BROKEN, "Permanently delete secret");
  await button(dialog(page, "Permanently delete secret"), "Permanently delete").click();
  await toast(page, "Secret permanently deleted");
  await eventually(() => names(page), []);
  assert.deepEqual(await trashing.stored(first.id), first.stored);
  await assert.rejects(trashing.stored(second.id), /404/);
});

vaultTest("a damaged token or project name in the machine account dialog", {}, async (page) => {
  const project = await others.createProject("broken project");
  const machine = await others.createMachine("Ansible", { [project]: "read" });
  await others.createToken(machine, "laptop");
  const { data } = await alice.get(`api/service-accounts/${machine}/access-tokens`);
  damage("sm_access_tokens", data[0].id, "name");
  damage("sm_projects", project, "name");
  await open(page, others, "machine-accounts");
  const edit = await openEntry(page, "Ansible", "Edit machine account Ansible");
  await edit.getByRole("tab", { name: "Projects" }).click();
  await edit.locator("tbody").getByText(BROKEN).waitFor();
  await edit.getByRole("tab", { name: "Access tokens" }).click();
  await button(edit, `Revoke access token ${BROKEN}`).click();
  await button(page.getByRole("dialog").last(), "Revoke access token").click();
  await edit.getByText(/no access tokens/i).waitFor();
  await button(edit, "Cancel").click();
});

test("copying a damaged value in its dialog doesn't claim to have copied it", async (context) => {
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, alice);
  await damaged(others, "EMPTY_COPY", ["value"]);
  await open(page, others, "secrets");
  const edit = await openEntry(page, "EMPTY_COPY", "Edit secret EMPTY_COPY");
  await page.evaluate(() => navigator.clipboard.writeText("before"));
  await button(edit, "Copy secret value").click();
  await page.locator("bit-toast").first().waitFor();
  assert.equal(await clipboard(page), "before");
});

test("the access of a machine account with a damaged name can be changed without renaming it", async (context) => {
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, alice);
  const machine = await others.createMachine("DAMAGED_MACHINE");
  damage("sm_service_accounts", machine, "name");
  await open(page, others, "machine-accounts");
  const edit = await openEntry(page, BROKEN, `Edit machine account ${BROKEN}`);
  await edit.getByRole("tab", { name: "Projects" }).click();
  await edit.getByText("May also change the connected vault entry").click();
  await button(edit, "Save").click();
  // Either it is saved, or the dialog says what is missing
  const required = page.getByText("Input is required.").first();
  await Promise.race([edit.waitFor({ state: "detached" }), required.waitFor({ state: "attached" })]);
  assert.equal(await required.count(), 0, "Saving asks for a new name");
  await edit.waitFor({ state: "detached" });
});
