// The trash, and the earlier values of a secret.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, main, menu, names, open, rows, select, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Trash", "Versions"] });
const [trashing, versions] = alice.orgs;
const vaultTest = vaultTests(alice);
const HIDDEN = "••••••••";

vaultTest("trash: delete, restore and delete for good", {}, async (page) => {
  const infra = await trashing.createProject("infra");
  const ids = {};
  for (const name of ["X1", "X2", "X3", "Y1", "Y2"]) ids[name] = await trashing.createSecret(infra, name, `value ${name}`, "note");
  const confirm = async (title, listed, choice) => {
    const question = dialog(page, title);
    for (const name of listed) await question.getByText(name, { exact: true }).waitFor();
    await button(question, choice).click();
    await question.waitFor({ state: "detached" });
  };
  await open(page, trashing, "secrets");
  await menu(page, main(page), "X1", "Delete secret");
  await confirm("Delete secret", ["X1"], "Cancel");
  assert.deepEqual(await trashing.trash(), []);
  await menu(page, main(page), "X1", "Delete secret");
  await confirm("Delete secret", ["X1"], "Delete");
  await eventually(() => names(page), ["X2", "X3", "Y1", "Y2"]);
  assert.deepEqual(await trashing.trash(), ["X1"]);

  // Several, and what the search hides isn't deleted even if it was selected
  await select(page, "Y1");
  await main(page).getByRole("textbox", { name: "Search" }).fill("x");
  await eventually(() => names(page), ["X2", "X3"]);
  await select(page, "Select all");
  await menu(page, main(page), null, "Delete");
  await confirm("Delete secrets", ["X2", "X3"], "Delete");
  await eventually(() => trashing.trash(), ["X1", "X2", "X3"]);
  await main(page).getByRole("textbox", { name: "Search" }).fill("");
  await eventually(() => names(page), ["Y1", "Y2"]);

  await open(page, trashing, "trash");
  await eventually(() => names(page), ["X1", "X2", "X3"]);
  await menu(page, main(page), "X1", "Restore secret");
  await eventually(() => names(page), ["X2", "X3"]);
  assert.deepEqual(await trashing.secret(ids.X1), { name: "X1", value: "value X1", note: "note", project: "infra" });

  await menu(page, main(page), "X2", "Permanently delete secret");
  await confirm("Permanently delete secret", ["X2"], "Cancel");
  assert.deepEqual(await trashing.trash(), ["X2", "X3"]);
  await menu(page, main(page), "X2", "Permanently delete secret");
  await confirm("Permanently delete secret", ["X2"], "Permanently delete");
  await eventually(() => names(page), ["X3"]);
  assert.deepEqual(await trashing.trash(), ["X3"]);

  await open(page, trashing, "secrets");
  await eventually(() => names(page), ["X1", "Y1", "Y2"]);
  for (const name of ["Y1", "Y2"]) await select(page, name);
  await menu(page, main(page), null, "Delete");
  await confirm("Delete secrets", ["Y1", "Y2"], "Delete");
  await eventually(() => trashing.trash(), ["X3", "Y1", "Y2"]);
  await open(page, trashing, "trash");
  for (const name of ["X3", "Y1"]) await select(page, name);
  await menu(page, main(page), null, "Restore");
  await eventually(() => trashing.trash(), ["Y2"]);
  await eventually(() => names(page), ["Y2"]);
  await select(page, "Select all");
  await menu(page, main(page), null, "Permanently delete");
  await confirm("Permanently delete secret", ["Y2"], "Permanently delete");
  await eventually(() => trashing.trash(), []);
  await eventually(() => names(page), []);
  assert.equal(await trashing.secretId("Y2"), undefined);
  assert.equal(await trashing.secretId("X3"), ids.X3);
});

vaultTest("the trash shows the project of a secret", {}, async (page) => {
  const project = await trashing.createProject("web");
  await alice.post("api/secrets/delete", [await trashing.createSecret(project, "IN_WEB", "value")]);
  await open(page, trashing, "trash");
  await eventually(() => rows(main(page)), [["IN_WEB", "web"]]);
});

vaultTest("the earlier values of a secret", {}, async (page) => {
  const id = await versions.createSecret(null, "TOKEN", "one", "note");
  const put = (value) => alice.put(`api/secrets/${id}`, { value: versions.seal(value) });
  await open(page, versions, "secrets");
  await menu(page, main(page), "TOKEN", "Version history");
  let history = dialog(page, "Version history TOKEN");
  // Nobody knows any more who created it
  await eventually(async () => (await rows(history)).map((cells) => cells.slice(1)), [["-", HIDDEN]]);
  await button(history, "Close").last().click();

  await put("two\r\nlines");
  await put("three");
  await menu(page, main(page), "TOKEN", "Version history");
  history = dialog(page, "Version history TOKEN");
  const columns = async () => (await rows(history)).map((cells) => cells.slice(1));
  // A member is shown with the email too, since everybody chooses their name themselves
  const ALICE = `Alice (${alice.email})`;
  await eventually(columns, [[ALICE, HIDDEN], [ALICE, HIDDEN], ["-", HIDDEN]]);
  const pick = async (index, item) => {
    await button(history.locator("tbody tr").nth(index), "Options").click();
    await page.getByRole("menuitem", { name: item, exact: true }).click();
  };
  await pick(1, "Toggle visibility");
  await eventually(columns, [[ALICE, HIDDEN], [ALICE, "two\r\nlines"], ["-", HIDDEN]]);
  await pick(1, "Toggle visibility");
  await pick(2, "Toggle visibility");
  await eventually(columns, [[ALICE, HIDDEN], [ALICE, HIDDEN], ["-", "one"]]);
  await pick(1, "Copy secret value");
  await eventually(() => clipboard(page), "two\r\nlines");

  const question = page.getByRole("dialog").last();
  await pick(2, "Restore this version");
  await button(question, "Cancel").click();
  await eventually(() => page.getByRole("dialog").count(), 1);
  assert.equal((await versions.secret(id)).value, "three");
  await pick(2, "Restore this version");
  await button(question, "Restore").click();
  await history.waitFor({ state: "detached" });
  assert.deepEqual(await versions.secret(id), { name: "TOKEN", value: "one", note: "note", project: null });
  // The value it replaced is an earlier one now
  assert.deepEqual(await versions.history(id), ["three", "two\r\nlines", "one"]);
});
