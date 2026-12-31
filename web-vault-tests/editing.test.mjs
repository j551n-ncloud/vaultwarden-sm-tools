// Two people edit the same thing, and dialogs with changes which aren't saved.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, dialog, eventually, field, login, main, menu, names, newPage, open, openEntry, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Conflict", "Discard"] });
const [conflict, discard] = alice.orgs;
const vaultTest = vaultTests(alice);
const CHANGED = "The secret was changed in the meantime. Get it again and repeat the change.";

const REFUSED = ["409 PUT /api/secrets/<id>", "console: Async submit exception: [object Object]"];

vaultTest("two edit the same secret", { problems: [...REFUSED, ...REFUSED] }, async (page) => {
  const id = await conflict.createSecret(null, "SHARED", "old", "old note");
  const other = await newPage();
  await login(other, alice);
  await Promise.all([page, other].map((each) => open(each, conflict, "secrets")));
  const [first, second] = await Promise.all([page, other].map((each) => openEntry(each, "SHARED", "Edit secret")));
  // `page` is the slower one here, since its problems are checked
  await field(second, "Value").fill("theirs");
  await save(second);

  // The same field, and one which the other person didn't touch
  for (const [label, text] of [["Value", "mine"], ["Notes", "my note"]]) {
    await field(first, label).fill(text);
    await button(first, "Save").click();
    await page.getByText(CHANGED).first().waitFor();
    assert.equal(await field(first, label).inputValue(), text);
    assert.deepEqual(await conflict.secret(id), { name: "SHARED", value: "theirs", note: "old note", project: null });
    // So that the next one is a new message. While a dialog is open, the message has no role
    await page.locator("bit-toast button").first().click();
    await page.getByText(CHANGED).waitFor({ state: "detached" });
  }
  assert.deepEqual(await conflict.history(id), ["old"]);

  await button(first, "Cancel").click();
  await button(dialog(page, "Discard edits"), "Discard edits").click();
  await first.waitFor({ state: "detached" });
  const again = await openEntry(page, "SHARED", "Edit secret");
  assert.equal(await field(again, "Value").inputValue(), "theirs");
  await field(again, "Value").fill("mine");
  await save(again);
  assert.deepEqual(await conflict.history(id), ["theirs", "old"]);
  assert.deepEqual(other.problems, []);
  await other.context().close();
});

/** Each way to leave a dialog, except "Save". */
const LEAVE = {
  Escape: (page) => page.keyboard.press("Escape"),
  "a click beside it": (page) => page.mouse.click(5, 400),
  "the X": (page, opened) => button(opened, "Close").click(),
  Cancel: (page, opened) => button(opened, "Cancel").click(),
};

/** `show` opens the dialog, `change` changes something in it and `kept` returns that. */
async function checkDiscarding(page, title, show, change, kept) {
  const opened = dialog(page, title);
  const question = dialog(page, "Discard edits");
  const ready = async () => {
    await show();
    await button(opened, "Save").waitFor();
    await opened.getByLabel("Loading").waitFor({ state: "detached" });
  };
  for (const [name, leave] of Object.entries(LEAVE)) {
    await ready();
    await leave(page, opened);
    await opened.waitFor({ state: "detached" }).catch(() => assert.fail(`${title}, ${name}: doesn't close without changes`));
    assert.equal(await question.count(), 0);

    await ready();
    await change(opened);
    const before = await kept(opened);
    await leave(page, opened);
    await question.waitFor().catch(() => assert.fail(`${title}, ${name}: doesn't ask`));
    await button(question, "Back to editing").click();
    await question.waitFor({ state: "detached" });
    assert.deepEqual(await kept(opened), before);
    await leave(page, opened);
    // Escape in the question is a no
    await question.waitFor();
    await page.keyboard.press("Escape");
    await question.waitFor({ state: "detached" });
    assert.deepEqual(await kept(opened), before);
    await leave(page, opened);
    await button(question, "Discard edits").click();
    await opened.waitFor({ state: "detached" });
  }
}

vaultTest("a secret asks before it discards changes", {}, async (page) => {
  const project = await discard.createProject("web");
  const id = await discard.createSecret(project, "KEEP", "value", "note");
  await open(page, discard, "secrets");
  for (const label of ["Name", "Value", "Notes"]) {
    const kept = (opened) => field(opened, label).inputValue();
    await checkDiscarding(page, "Edit secret", () => button(main(page), "KEEP").click(), (opened) => field(opened, label).fill("changed"), kept);
  }
  const kept = (opened) => field(opened, "Value").inputValue();
  await checkDiscarding(page, "New secret", () => button(main(page), "New secret").click(), (opened) => field(opened, "Value").fill("new"), kept);
  assert.deepEqual(await names(page), ["KEEP"]);
  assert.deepEqual(await discard.secret(id), { name: "KEEP", value: "value", note: "note", project: "web" });
  assert.deepEqual(await discard.history(id), []);
});

vaultTest("a project asks before it discards changes", {}, async (page) => {
  await discard.createProject("KEEP_PROJECT");
  await open(page, discard, "projects");
  const kept = (opened) => field(opened, "Project name").inputValue();
  const change = (opened) => field(opened, "Project name").fill("changed");
  await checkDiscarding(page, "Edit project", () => menu(page, main(page), "KEEP_PROJECT", "Edit project"), change, kept);
  await checkDiscarding(page, "New project", () => button(main(page), "New project").click(), change, kept);
  assert.ok((await discard.projects()).includes("KEEP_PROJECT"));
  assert.ok(!(await discard.projects()).includes("changed"));
});

vaultTest("a machine account asks before it discards changes", {}, async (page) => {
  const project = await discard.createProject("MACHINE_PROJECT");
  await discard.createMachine("KEEP_MACHINE", { [project]: "read" });
  await open(page, discard, "machine-accounts");
  const show = () => button(main(page), "KEEP_MACHINE").click();
  const name = (opened) => field(opened, "Machine account name").inputValue();
  const rename = (opened) => field(opened, "Machine account name").fill("changed");
  await checkDiscarding(page, "Edit machine account", show, rename, name);
  await checkDiscarding(page, "Add machine account", () => button(main(page), "Add machine account").click(), rename, name);

  // Without another name, only with other access
  const removeAccess = async (opened) => {
    await opened.getByRole("tab", { name: "Projects" }).click();
    await button(opened, "Remove MACHINE_PROJECT").click();
  };
  const projects = (opened) => opened.getByRole("button", { name: /^Remove / }).count();
  await checkDiscarding(page, "Edit machine account", show, removeAccess, projects);
  await eventually(async () => (await discard.machines()).KEEP_MACHINE, { access: { MACHINE_PROJECT: "read" }, tokens: {} });
});
