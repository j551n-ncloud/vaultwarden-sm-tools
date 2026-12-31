// "Permanently delete" on a list of the trash which is outdated: it must not delete what somebody else brought back or changed.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { button, dialog, eventually, login, main, menu, names, newPage, open, select, toast, vaultTests } from "./page.mjs";

const CHANGED = "Somebody else changed something in the meantime, so nothing was deleted. The list is up to date again.";

const alice = await signUp("Alice", { orgs: ["Restored", "Again", "Many", "Question", "Window"] });
const [restored, again, many, question, windowOrg] = alice.orgs;
const vaultTest = vaultTests(alice);

/** Secrets in the trash. */
async function trashed(org, ...names) {
  const ids = [];
  for (const name of names) ids.push(await org.createSecret(null, name, `value of ${name}`));
  await alice.post("api/secrets/delete", ids);
  return ids;
}

/** What somebody else does, for example in another window. */
const restore = (org, id) => alice.post(`api/secrets/${org.id}/trash/restore`, [id]);
const trash = (id) => alice.post("api/secrets/delete", [id]);
async function changeAndTrashAgain(org, id) {
  await restore(org, id);
  await alice.put(`api/secrets/${id}`, { value: org.seal("new value") });
  await trash(id);
}

const ask = async (page, name, title = "Permanently delete secret") => {
  await menu(page, main(page), name, "Permanently delete secret");
  return dialog(page, title);
};
const confirm = (opened) => button(opened, "Permanently delete").click();

vaultTest("a restored secret isn't deleted", {}, async (page) => {
  const [id] = await trashed(restored, "BACK");
  await open(page, restored, "trash");
  await eventually(() => names(page), ["BACK"]);
  await restore(restored, id);
  await confirm(await ask(page, "BACK"));
  await toast(page, CHANGED);
  await eventually(() => names(page), []);
  assert.equal((await restored.secret(id)).value, "value of BACK");
  assert.equal(await page.locator("bit-toast").getByText("Secret permanently deleted").count(), 0);
});

vaultTest("a secret which was changed and deleted again isn't deleted with the old list", {}, async (page) => {
  const [id] = await trashed(again, "CHANGED");
  await open(page, again, "trash");
  await eventually(() => names(page), ["CHANGED"]);
  await changeAndTrashAgain(again, id);
  await confirm(await ask(page, "CHANGED"));
  await toast(page, CHANGED);
  assert.deepEqual(await again.trash(), ["CHANGED"]);
  // The server only tells about it outside of the trash
  await restore(again, id);
  assert.equal((await again.secret(id)).value, "new value");
  assert.deepEqual(await again.history(id), ["value of CHANGED"]);
  await trash(id);
  // With a new list it is meant
  await open(page, again, "trash");
  await eventually(() => names(page), ["CHANGED"]);
  await confirm(await ask(page, "CHANGED"));
  await eventually(() => again.trash(), []);
  await eventually(() => names(page), []);
});

vaultTest("one outdated secret of several keeps all of them", {}, async (page) => {
  const [first] = await trashed(many, "M1", "M2", "M3");
  await open(page, many, "trash");
  await eventually(() => names(page), ["M1", "M2", "M3"]);
  await select(page, "Select all");
  await restore(many, first);
  await menu(page, main(page), null, "Permanently delete");
  await confirm(dialog(page, "Permanently delete secrets"));
  await toast(page, CHANGED);
  assert.deepEqual(await many.trash(), ["M2", "M3"]);
  assert.equal((await many.secret(first)).value, "value of M1");
  await eventually(() => names(page), ["M2", "M3"]);
});

vaultTest("also what changes while the question is open", {}, async (page) => {
  const [id] = await trashed(question, "LATE");
  await open(page, question, "trash");
  const opened = await ask(page, "LATE");
  await opened.getByText("LATE", { exact: true }).waitFor();
  await changeAndTrashAgain(question, id);
  await confirm(opened);
  await toast(page, CHANGED);
  assert.deepEqual(await question.trash(), ["LATE"]);
  await restore(question, id);
  assert.equal((await question.secret(id)).value, "new value");
});

// The check of the web vault and the deleting are two requests, so the server checks it again
test("also what changes between the check and the deleting", { timeout: 90_000 }, async (context) => {
  const [id] = await trashed(windowOrg, "WINDOW");
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, alice);
  await open(page, windowOrg, "trash");
  await page.route(/\/trash\/empty$/, async (route) => {
    await changeAndTrashAgain(windowOrg, id);
    await route.continue();
  });
  await confirm(await ask(page, "WINDOW"));
  await toast(page, CHANGED);
  assert.deepEqual(await windowOrg.trash(), ["WINDOW"]);
  await restore(windowOrg, id);
  assert.equal((await windowOrg.secret(id)).value, "new value");
});
