// Very long names of one word, in lists, menus and dialogs, also on a phone.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { button, dialog, field, login, main, menu, newPage, open, openEntry, tick, toast } from "./page.mjs";

/** The server takes encrypted names up to 1000 characters, which is this many of a text. Of a token it takes less. */
const long = (letter, length = 687) => letter.repeat(length);
const PHONE = { width: 390, height: 800 };
const DESKTOP = { width: 1280, height: 800 };

async function world() {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  const project = await org.createProject(long("p"));
  const id = await org.createSecret(project, long("s"), long("v", 2000), long("n", 2000));
  await nora.post("api/secrets/delete", [await org.createSecret(project, long("t"), "value")]);
  const machine = await org.createMachine(long("m"), { [project]: "read" });
  await org.createToken(machine, long("k", 95));
  // A vault entry can have longer ones than a secret
  await nora.createEntry(long("e", 1000), { org, username: long("u", 1000), password: "pw", fields: { [long("f", 1000)]: "x" } });
  return { nora, org, project, id };
}

async function windowOf(context, account, viewport) {
  const page = await newPage({ viewport });
  context.after(() => page.context().close());
  await login(page, account);
  return page;
}

/** Nothing scrolls sideways, and the buttons of `scope` are inside of the window. */
async function fits(page, scope, label) {
  await page.getByLabel("Loading").waitFor({ state: "detached" });
  // Dialogs and menus move in
  await scope.first().evaluate((element) => Promise.all(element.getAnimations({ subtree: true }).map((animation) => animation.finished.catch(() => {}))));
  const wide = await scope.first().evaluate((root) => [root, ...root.querySelectorAll("*")]
    .filter((element) => !["INPUT", "TEXTAREA"].includes(element.tagName) && element.scrollWidth > element.clientWidth + 1)
    .filter((element) => ["auto", "scroll"].includes(getComputedStyle(element).overflowX))
    .map((element) => `${element.tagName} ${element.scrollWidth} > ${element.clientWidth}`));
  assert.deepEqual(wide, [], `${label} scrolls sideways`);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `${label}: the page scrolls sideways`);
  // All at once: one after the other, a button can be drawn anew in between
  const buttons = await scope.first().locator("button:visible").evaluateAll((all) =>
    all.map((button) => button.getBoundingClientRect()).map(({ x, width }) => ({ x, width })));
  for (const { x, width } of buttons) {
    assert.ok(x >= -1 && x + width <= page.viewportSize().width + 1, `${label}: a button is at ${x} to ${x + width}`);
  }
}

/** Also nothing lies on top of it. */
const reachable = (locator) => locator.click({ trial: true, timeout: 3_000 });

async function closeDialog(page, opened, name = "Cancel") {
  await button(opened, name).last().click();
  await opened.waitFor({ state: "detached" });
}

test("1000 characters are more than the server takes, and what was typed stays", { timeout: 90_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  const page = await windowOf(context, nora, DESKTOP);
  // What the server calls the field which it finds too long
  for (const [path, add, title, label, refused, more] of [
    ["secrets", "New secret", "New secret", "Name", "Key", "Value"],
    ["projects", "New project", "New project", "Name", "Name"],
    ["machine-accounts", "Add machine account", "Add machine account", "Machine account name", "Name"],
  ]) {
    await open(page, org, path);
    await button(main(page), add).first().click();
    const opened = dialog(page, title);
    await field(opened, label).fill(long("x", 1000));
    if (more) await field(opened, more).fill("value");
    await button(opened, "Save").click();
    await toast(page, `The field ${refused} is too long. The server allows 1000 encrypted characters (SM_MAX_NAME_LENGTH)`);
    // Otherwise this message would also count for the next dialog
    await page.getByTestId("bit-toast-close").dispatchEvent("click");
    await page.locator("bit-toast").waitFor({ state: "detached" });
    assert.equal(await field(opened, label).inputValue(), long("x", 1000));
    await fits(page, opened, title);
    await button(opened, "Cancel").click();
    await button(dialog(page, "Discard edits"), "Discard edits").click();
    await opened.waitFor({ state: "detached" });
  }
  assert.deepEqual(await org.projects(), []);
  assert.deepEqual(await org.machines(), {});
});

test("lists, menus and dialogs with very long names fit into the window", { timeout: 90_000 }, async (context) => {
  const { nora, org, project } = await world();
  const page = await windowOf(context, nora, DESKTOP);
  const firstRow = () => main(page).locator("tbody tr").first();

  for (const path of ["projects", `projects/${project}`, "machine-accounts", "trash", "events", "secrets"]) {
    await open(page, org, path);
    await fits(page, main(page), path.split("/")[0]);
    await fits(page, page.locator("app-header"), `header of ${path.split("/")[0]}`);
  }
  for (const path of ["projects", "machine-accounts", "trash"]) {
    await open(page, org, path);
    await reachable(button(firstRow(), "Options"));
    await button(firstRow(), "Options").click();
    await fits(page, page.getByRole("menu"), `menu in ${path}`);
    await page.keyboard.press("Escape");
  }

  await open(page, org, "trash");
  await menu(page, main(page), long("t"), "Permanently delete secret");
  let opened = dialog(page, "Permanently delete secret");
  await fits(page, opened, "question of the trash");
  await closeDialog(page, opened);

  await open(page, org, "projects");
  await menu(page, main(page), long("p"), "Edit project");
  opened = dialog(page, "Edit project");
  await fits(page, opened, "project dialog");
  await closeDialog(page, opened);

  await open(page, org, "machine-accounts");
  opened = await openEntry(page, long("m"), `Edit machine account ${long("m")}`);
  for (const tab of ["General", "Projects", "Access tokens"]) {
    await opened.getByRole("tab", { name: tab }).click();
    await fits(page, opened, `tab ${tab}`);
    await reachable(button(opened, "Save"));
  }
  await button(opened, `Revoke access token ${long("k", 95)}`).click();
  const question = dialog(page, "Revoke access token");
  await fits(page, question, "question about the token");
  await closeDialog(page, question);
  await closeDialog(page, opened);

  await open(page, org, "secrets");
  opened = await openEntry(page, long("s"), `Edit secret ${long("s")}`);
  await fits(page, opened, "secret dialog");
  await reachable(button(opened, "Save"));
  await button(opened, "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await picker.getByRole("button", { name: /eee/ }).waitFor();
  await fits(page, picker, "picker");
  await picker.getByRole("button", { name: /eee/ }).click();
  await fits(page, picker, "values of the entry");
  await picker.getByRole("button", { name: long("f", 1000) }).click();
  await picker.waitFor({ state: "detached" });
  await fits(page, opened, "connected with a long name");
  await button(opened, "Cancel").click();
  await button(dialog(page, "Discard edits"), "Discard edits").click();
  await opened.waitFor({ state: "detached" });
  assert.deepEqual(page.problems, []);
});

test("on a phone the dialogs and questions about very long names fit", { timeout: 90_000 }, async (context) => {
  const { nora, org } = await world();
  const page = await windowOf(context, nora, PHONE);
  await open(page, org, "secrets");
  // The list itself is too wide there, whatever the names are, so the menu is opened with the keyboard
  const choose = async (item) => {
    await button(main(page).locator("tbody tr").first(), "Options").press("Enter");
    await fits(page, page.getByRole("menu"), "menu");
    await page.getByRole("menuitem", { name: item, exact: true }).click();
  };
  await choose("Edit secret");
  let opened = dialog(page, `Edit secret ${long("s")}`);
  await opened.getByRole("button", { name: "Save" }).waitFor();
  await fits(page, opened, "secret dialog");
  await reachable(button(opened, "Save"));
  await reachable(button(opened, "Cancel"));
  await closeDialog(page, opened);
  await choose("Delete secret");
  opened = dialog(page, "Delete secret");
  await fits(page, opened, "question");
  await reachable(button(opened, "Delete"));
  await closeDialog(page, opened);
  assert.deepEqual(page.problems, []);
});

test("a long project name doesn't cover the menu of its secret", { timeout: 90_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  await org.createSecret(await org.createProject(long("p", 100)), "SECRET", "value");
  const page = await windowOf(context, nora, DESKTOP);
  await open(page, org, "secrets");
  const [badge, cell] = [main(page).getByRole("link", { name: long("p", 100) }), main(page).locator("tbody tr td").nth(2)];
  const right = async (locator) => { const { x, width } = await locator.boundingBox(); return x + width; };
  assert.ok((await right(badge)) <= (await right(cell)) + 1, `the name ends at ${await right(badge)}, its column at ${await right(cell)}`);
  await reachable(button(main(page).locator("tbody tr"), "Options"));
});

test("on a phone the names in the lists can be seen", { timeout: 90_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  await org.createSecret(await org.createProject("infra"), "SECRET", "value");
  await org.createMachine("Ansible");
  const page = await windowOf(context, nora, PHONE);
  const tooNarrow = [];
  for (const [path, name] of [["secrets", "SECRET"], ["projects", "infra"], ["machine-accounts", "Ansible"]]) {
    await open(page, org, path);
    const { width } = await main(page).locator("tbody tr td").nth(1).boundingBox();
    if (width < 80) tooNarrow.push(`${path}: the column of ${name} is ${width}px wide`);
  }
  assert.deepEqual(tooNarrow, []);
});

test("on a phone the names for several new secrets fit", { timeout: 90_000 }, async (context) => {
  const { nora, org } = await world();
  const page = await windowOf(context, nora, PHONE);
  await open(page, org, "secrets");
  await button(main(page), "New secret").first().click();
  await button(dialog(page, /^New secret$/), "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await picker.getByRole("button", { name: /eee/ }).click();
  await picker.getByRole("checkbox").first().waitFor();
  await fits(page, picker, "values to tick");
  await tick(picker, "Password", "Username", long("f", 1000));
  const opened = dialog(page, /^New secrets/);
  await field(opened, long("f", 1000)).waitFor();
  await fits(page, opened, "names with a long field");
  await closeDialog(page, opened);

  // The server doesn't connect a secret with a field which has such a long name
  await button(dialog(page, /^New secret$/), "Choose from vault").click();
  await picker.getByRole("button", { name: /eee/ }).click();
  await tick(picker, "Password", "Username");
  await field(opened, "Password").waitFor();
  await fits(page, opened, "names of the secrets");
  // The suggested names are short enough for the server
  await reachable(button(opened, "Save"));
  await button(opened, "Save").click();
  await toast(page, "2 secrets created");
  assert.deepEqual(page.problems, []);
});

test("on a phone the version history and the date filter fit", { timeout: 90_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  await org.createSecret(null, "SECRET", "value");
  const page = await windowOf(context, nora, PHONE);
  await open(page, org, "events");
  const { x, width } = await button(main(page), "Update").boundingBox();
  assert.ok(x + width <= PHONE.width, `"Update" ends at ${x + width}px`);
  await open(page, org, "secrets");
  await button(main(page).locator("tbody tr"), "Options").press("Enter");
  await page.getByRole("menuitem", { name: "Version history" }).click();
  const history = dialog(page, "Version history SECRET");
  await history.locator("tbody tr").waitFor();
  await fits(page, history, "version history");
});

test("every row is as high as the scrolling expects", { timeout: 90_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  const project = await org.createProject("infra");
  const ids = [];
  for (const [name, where] of [["A", project], ["B", null], ["C", project], ["D", null]]) ids.push(await org.createSecret(where, name, "value"));
  await org.createMachine("Ansible");
  const page = await windowOf(context, nora, DESKTOP);
  const heights = async () => new Set(await main(page).locator("tbody tr").evaluateAll((rows) => rows.map((row) => Math.round(row.getBoundingClientRect().height))));
  const expected = 50;
  for (const path of ["secrets", "projects", "machine-accounts", "trash"]) {
    if (path === "trash") await nora.post("api/secrets/delete", ids);
    await open(page, org, path);
    await main(page).locator("tbody tr").first().waitFor();
    assert.deepEqual([...(await heights())], [expected], path);
  }
});
