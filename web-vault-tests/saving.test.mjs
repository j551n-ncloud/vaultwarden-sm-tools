// Saving: once also with a double click, the dialog stays until it is done, and a failure keeps what was typed.

import assert from "node:assert/strict";
import { nothingAsked, worldTest } from "./connected.mjs";
import { signUp, vwsm } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, menu, names, open, openEntry, rows, toast, vaultTests } from "./page.mjs";

const BROKEN = "Broken on purpose";
const SUBMIT_FAILED = "console: Async submit exception: [object Object]";

const alice = await signUp("Alice", { orgs: ["Secrets", "Projects", "Machines", "Versions"] });
const [secrets, projects, machines, versions] = alice.orgs;
const vaultTest = vaultTests(alice);

/**
 * Keeps the requests of this kind back until `answer()`, which lets them through or lets them fail. `sent` has all of
 * them, also those which come later.
 */
async function hold(page, method, path) {
  const sent = [];
  let answer;
  let answered = new Promise((resolve) => (answer = resolve));
  await page.route((url) => path.test(url.pathname), async (route) => {
    if (route.request().method() !== method) return route.fallback();
    sent.push(route.request());
    if (await answered) return route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ object: "error", message: BROKEN }) });
    await route.fallback();
  });
  return { sent, succeed: () => answer(false), fail: () => answer(true), end: () => page.unrouteAll({ behavior: "wait" }) };
}

/** Everything which closes a dialog otherwise. */
async function tryToClose(page, opened) {
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 5);
  for (const close of [button(opened, "Cancel"), opened.getByRole("button", { name: "Close" }).first()]) {
    if (await close.count()) await close.click({ force: true });
  }
  await page.keyboard.press("Escape");
}

/** A form logs its failure too, sometimes only after the toast. Wait for it before the problems are cleared. */
const submitLogged = (page) => eventually(() => page.problems.includes(SUBMIT_FAILED), true);

/** A failure is logged, and nothing else may go wrong. */
async function expectFailure(page, request) {
  const failed = `500 ${request}`;
  // Playwright can tell about the answer after the page has shown it
  await eventually(() => page.problems.includes(failed), true);
  page.problems = page.problems.filter((problem) => problem !== failed && !problem.includes(BROKEN) && problem !== SUBMIT_FAILED);
}

/** Fails at first, then saves with a double click while the answer takes long. */
async function failThenSave(page, { opened, method, path, typed, logged, submit = "Save" }) {
  const values = () => Promise.all(typed.map((label) => field(opened, label).inputValue()));
  const before = await values();

  let held = await hold(page, method, path);
  await button(opened, submit).dblclick();
  await eventually(() => held.sent.length, 1);
  await tryToClose(page, opened);
  assert.equal(await opened.count(), 1, "closed while saving");
  assert.equal(await page.getByRole("dialog", { name: "Discard edits" }).count(), 0);
  held.fail();
  await toast(page, BROKEN);
  assert.deepEqual(await values(), before);
  assert.equal(held.sent.length, 1);
  await held.end();
  await submitLogged(page);
  await expectFailure(page, logged);

  held = await hold(page, method, path);
  await button(opened, submit).dblclick();
  await eventually(() => held.sent.length, 1);
  await page.keyboard.press("Enter");
  await tryToClose(page, opened);
  assert.equal(await opened.count(), 1, "closed while saving");
  held.succeed();
  return held;
}

vaultTest("a new and a changed secret", {}, async (page) => {
  await secrets.createProject("infra");
  await open(page, secrets, "secrets");
  await button(main(page), "New secret").first().click();
  let opened = dialog(page, "New secret");
  await field(opened, "Name").fill("ONCE");
  await field(opened, "Value").fill("typed value");
  await field(opened, "Notes").fill("typed note");
  await choose(page, field(opened, "Project"), "infra");
  let held = await failThenSave(page, { opened, method: "POST", path: /\/secrets$/, typed: ["Name", "Value", "Notes"], logged: "POST /api/organizations/<id>/secrets" });
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["ONCE"]);
  assert.equal(held.sent.length, 1);
  await held.end();
  const id = await secrets.secretId("ONCE");
  assert.deepEqual(await secrets.secret(id), { name: "ONCE", value: "typed value", note: "typed note", project: "infra" });

  opened = await openEntry(page, "ONCE", "Edit secret ONCE");
  await field(opened, "Value").fill("changed value");
  held = await failThenSave(page, { opened, method: "PUT", path: /\/secrets\/[^/]+$/, typed: ["Name", "Value", "Notes"], logged: "PUT /api/secrets/<id>" });
  await opened.waitFor({ state: "detached" });
  assert.equal(held.sent.length, 1);
  await held.end();
  assert.equal((await secrets.secret(id)).value, "changed value");
  assert.deepEqual(await secrets.history(id), ["typed value"]);
});

vaultTest("a new and a renamed project", {}, async (page) => {
  await open(page, projects, "projects");
  await button(main(page), "New project").first().click();
  let opened = dialog(page, "New project");
  await field(opened, "Project name").fill("web");
  let held = await failThenSave(page, { opened, method: "POST", path: /\/projects$/, typed: ["Project name"], logged: "POST /api/organizations/<id>/projects" });
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["web"]);
  assert.equal(held.sent.length, 1);
  await held.end();
  assert.deepEqual(await projects.projects(), ["web"]);

  await menu(page, main(page), "web", "Edit project");
  opened = dialog(page, "Edit project");
  await field(opened, "Project name").fill("shop");
  held = await failThenSave(page, { opened, method: "PUT", path: /\/projects\/[^/]+$/, typed: ["Project name"], logged: "PUT /api/projects/<id>" });
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["shop"]);
  assert.equal(held.sent.length, 1);
  await held.end();
});

vaultTest("a machine account, also when only a part of the change was saved", {}, async (page) => {
  await machines.createProject("infra");
  await open(page, machines, "machine-accounts");
  await button(main(page), "Add machine account").first().click();
  let opened = dialog(page, "Add machine account");
  await field(opened, "Machine account name").fill("agent");
  let held = await failThenSave(page, { opened, method: "POST", path: /\/service-accounts$/, typed: ["Machine account name"], logged: "POST /api/organizations/<id>/service-accounts" });
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["agent"]);
  assert.equal(held.sent.length, 1);
  await held.end();

  opened = await openEntry(page, "agent", "Edit machine account agent");
  await field(opened, "Machine account name").fill("renamed");
  await opened.getByRole("tab", { name: "Projects" }).click();
  await opened.getByText("May also change the connected vault entry").click();
  await opened.getByRole("tab", { name: "General" }).click();
  const accessSaves = [];
  const count = (request) => request.method() === "PUT" && request.url().endsWith("/granted-policies") && accessSaves.push(request);
  page.on("request", count);
  // The access is saved first, then the name fails
  const rename = await hold(page, "PUT", /\/service-accounts\/[^/]+$/);
  await button(opened, "Save").click();
  await eventually(() => rename.sent.length, 1);
  await tryToClose(page, opened);
  assert.equal(await opened.count(), 1);
  rename.fail();
  await toast(page, BROKEN);
  assert.equal(await field(opened, "Machine account name").inputValue(), "renamed");
  await submitLogged(page);
  await expectFailure(page, "PUT /api/service-accounts/<id>");
  await rename.end();
  await button(opened, "Save").click();
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["renamed"]);
  page.off("request", count);
  assert.equal(accessSaves.length, 1);
  const [{ mayChangeVault }] = (await alice.get(`api/organizations/${machines.id}/service-accounts`)).data;
  assert.equal(mayChangeVault, true);
});

vaultTest("a new access token", {}, async (page) => {
  await machines.createMachine("tokens");
  await open(page, machines, "machine-accounts");
  const edit = await openEntry(page, "tokens", "Edit machine account tokens");
  await edit.getByRole("tab", { name: "Access tokens" }).click();
  await button(edit, "Create access token").click();
  const opened = page.getByRole("dialog", { name: /^(Create access token|Access token) tokens$/ });
  await field(opened, "Name").fill("laptop");
  const held = await failThenSave(page, { opened, method: "POST", path: /\/access-tokens$/, typed: ["Name"], logged: "POST /api/service-accounts/<id>/access-tokens", submit: "Create access token" });
  const token = opened.locator("textarea[readonly]");
  await token.waitFor();
  // The token can't be shown again, so only its own button closes the dialog
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 5);
  assert.match(await token.inputValue(), /^0\./);
  assert.equal(held.sent.length, 1);
  await held.end();
  await button(opened, "Close").last().click();
  await eventually(async () => (await rows(edit)).map(([name]) => name), ["laptop"]);
  await button(edit, "Cancel").click();
});

vaultTest("restoring an earlier version", {}, async (page) => {
  const id = await versions.createSecret(null, "TOKEN", "one");
  await alice.put(`api/secrets/${id}`, { value: versions.seal("two") });
  await open(page, versions, "secrets");
  await menu(page, main(page), "TOKEN", "Version history");
  const history = dialog(page, "Version history TOKEN");
  const restore = async () => {
    await button(history.locator("tbody tr").nth(1), "Options").click();
    await page.getByRole("menuitem", { name: "Restore this version" }).click();
    await button(page.getByRole("dialog").last(), "Restore").dblclick();
  };
  let held = await hold(page, "PUT", /\/versions\/restore$/);
  await restore();
  await eventually(() => held.sent.length, 1);
  await tryToClose(page, history);
  assert.equal(await history.count(), 1);
  held.fail();
  await toast(page, BROKEN);
  await held.end();
  await expectFailure(page, "PUT /api/secrets/<id>/versions/restore");
  assert.equal((await versions.secret(id)).value, "two");

  held = await hold(page, "PUT", /\/versions\/restore$/);
  await restore();
  await eventually(() => held.sent.length, 1);
  held.succeed();
  await history.waitFor({ state: "detached" });
  assert.equal(held.sent.length, 1);
  await held.end();
  assert.equal((await versions.secret(id)).value, "one");
});

worldTest("the answer to a sync question is saved once, and asked again after a failure", async ({ page, openVault, org, token, connected }) => {
  const { id } = await connected("PIHOLE", { password: "old" });
  await vwsm(token, ["secret", "edit", id, "--value"], "new");
  await openVault();
  const question = dialog(page, "Use the new value in your vault too?");
  const keep = button(question, "Keep the vault as it is");
  await keep.waitFor();
  let held = await hold(page, "PUT", /\/secrets\/[^/]+$/);
  await keep.dblclick();
  await eventually(() => held.sent.length, 1);
  await tryToClose(page, question);
  await keep.click({ force: true });
  assert.equal(await question.count(), 1);
  held.fail();
  await toast(page, BROKEN);
  await keep.waitFor();
  assert.equal(held.sent.length, 1);
  await held.end();
  await expectFailure(page, "PUT /api/secrets/<id>");
  assert.equal(await org.linkState(id), "secretChanged");
  await keep.click();
  await eventually(() => org.linkState(id), "synced");
  await nothingAsked(page);
});
