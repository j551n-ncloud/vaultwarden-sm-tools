// A list which is loaded again while a row menu is open: the menu stays with its row, and selected rows stay selected.

import assert from "node:assert/strict";
import { worldTest } from "./connected.mjs";
import { signUp } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, main, menu, names, open, row, select, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Secrets", "Projects", "Machines", "Trash"] });
const [secrets, projects, machines, trash] = alice.orgs;
const vaultTest = vaultTests(alice);

const checked = (page) => main(page).locator("tbody tr").evaluateAll((all) => all.filter((row) => row.querySelector("input").checked).map((row) => row.cells[1].innerText.trim()));

/**
 * Starts `action` on the row "b", whose request is held back. While it is, the menu of the row "d" is opened and more
 * entries appear above it. Then the list is loaded again.
 */
async function reloadUnderMenu(page, { create, action, request, items }) {
  await select(page, "e");
  let release;
  const released = new Promise((resolve) => (release = resolve));
  let held = 0;
  await page.route(request, async (route) => {
    held++;
    await released;
    await route.continue();
  });
  await action();
  await eventually(() => held, 1);
  await create("a1");
  await create("a2");
  await button(row(main(page), "d"), "Options").click();
  for (const name of items) await page.getByRole("menuitem", { name, exact: true }).waitFor();
  release();
  await eventually(() => names(page), ["a1", "a2", "c", "d", "e"]);
  await page.unrouteAll({ behavior: "wait" });
  for (const name of items) assert.equal(await page.getByRole("menuitem", { name, exact: true }).isVisible(), true);
  assert.deepEqual(await checked(page), ["e"]);
}

const deleteRow = (page, item, title) => async () => {
  await menu(page, main(page), "b", item);
  await button(dialog(page, title), "Delete").click();
};

async function copiesIdOfD(page, id) {
  await page.getByRole("menuitem", { name: "Copy UUID" }).click();
  await eventually(() => clipboard(page), id);
}

for (const [kind, org, path, create, item, title, request] of [
  ["secrets", secrets, "secrets", (name) => secrets.createSecret(null, name, "value"), "Delete secret", "Delete secret", /\/api\/secrets\/delete$/],
  ["projects", projects, "projects", (name) => projects.createProject(name), "Delete project", "Delete project", /\/api\/projects\/delete$/],
  ["machine accounts", machines, "machine-accounts", (name) => machines.createMachine(name), "Delete machine account", "Delete machine account", /\/api\/service-accounts\/delete$/],
]) {
  vaultTest(`${kind}: the menu and the selection stay with their rows`, {}, async (page) => {
    const ids = {};
    for (const name of ["b", "c", "d", "e"]) ids[name] = await create(name);
    await open(page, org, path);
    await eventually(() => names(page), ["b", "c", "d", "e"]);
    await reloadUnderMenu(page, { create, request, items: ["Copy UUID"], action: deleteRow(page, item, title) });
    await copiesIdOfD(page, ids.d);
  });
}

vaultTest("trash: the menu and the selection stay with their rows", {}, async (page) => {
  const create = async (name) => {
    const id = await trash.createSecret(null, name, "value");
    await alice.post("api/secrets/delete", [id]);
  };
  for (const name of ["b", "c", "d", "e"]) await create(name);
  await open(page, trash, "trash");
  await eventually(() => names(page), ["b", "c", "d", "e"]);
  await reloadUnderMenu(page, { create, request: /\/trash\/restore$/, items: ["Restore secret"], action: () => menu(page, main(page), "b", "Restore secret") });
  await page.getByRole("menuitem", { name: "Restore secret" }).click();
  await eventually(() => names(page), ["a1", "a2", "c", "e"]);
  assert.deepEqual(await trash.trash(), ["a1", "a2", "c", "e"]);
  assert.deepEqual(await checked(page), ["e"]);
});

worldTest("also when the sync with the vault loads the list again", async ({ page, openVault, org, project, connected }) => {
  const { entry, value } = await connected("FIRST", { password: "a" });
  await org.createSecret(project, "SECOND", "value of SECOND");
  await org.createSecret(project, "THIRD", "value of THIRD");
  await openVault();
  // Sorted by the last change, the oldest first: the sync moves "FIRST" to the end
  await main(page).getByRole("columnheader", { name: "Last edited" }).getByRole("button").click();
  await eventually(() => names(page), ["FIRST", "SECOND", "THIRD"]);
  await select(page, "THIRD");
  await button(row(main(page), "SECOND"), "Options").click();
  await page.getByRole("menuitem", { name: "Copy secret value" }).waitFor();
  await entry.edit({ password: "b" });
  await eventually(value, "b");
  await eventually(() => names(page), ["SECOND", "THIRD", "FIRST"]);
  await page.getByRole("menuitem", { name: "Copy secret value" }).click();
  await eventually(() => clipboard(page), "value of SECOND");
  assert.deepEqual(await checked(page), ["THIRD"]);
});
