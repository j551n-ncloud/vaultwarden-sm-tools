// Access of members and groups, and projects inside projects, as far as only a browser can show it: the project dialog
// of an Owner, and what a member gets to see. The server needs ORG_GROUPS_ENABLED.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, choose, connected as online, dialog, eventually, field, main, menu, names, nestSelect, nestedUnder, open, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Dialog", "Access", "Read", "Write", "Lost", "Some", "Less"] });
const [nesting, giving, reading, writing, losing, some, less] = alice.orgs;
const adminTest = vaultTests(alice);

const editProject = async (page, name) => {
  await menu(page, main(page), name, "Edit project");
  const opened = dialog(page, "Edit project");
  // The fields are filled after the other projects are loaded
  await eventually(async () => (await field(opened, "Name").inputValue()) !== "", true);
  return opened;
};

const accessTab = async (opened) => {
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.getByRole("columnheader", { name: "Permission" }).waitFor();
};

/** The members and groups in the dialog with their permission. */
const shownAccess = (opened) =>
  opened.locator("tbody tr").evaluateAll((all) =>
    all.map((row) => [...row.cells].slice(0, 2).map((cell) => cell.innerText.replaceAll(/[\ue000-\uf8ff]/g, "").trim())),
  );

const accessRow = (opened, name) => opened.locator("tbody tr").filter({ hasText: name });

async function add(page, opened, name, permission) {
  await choose(page, field(opened, "Permission").first(), permission);
  await opened.getByRole("combobox", { name: /Select groups and members/ }).click();
  await page.getByRole("option", { name, exact: true }).click();
  // Leaving the field takes the choice over
  await opened.getByText(/Access gives all values of the project/).click();
  await accessRow(opened, name).waitFor();
}

const discard = async (page, opened) => {
  await button(opened, "Cancel").click();
  await button(dialog(page, "Discard edits"), "Discard edits").click();
  await opened.waitFor({ state: "detached" });
};

/** What the select for the parent offers. */
const parentsOffered = async (page, opened) => {
  await nestSelect(opened).click();
  await page.getByRole("option").first().waitFor();
  const offered = (await page.getByRole("option").allInnerTexts()).map((text) => text.replaceAll(/[\ue000-\uf8ff]/g, "").trim());
  await page.keyboard.press("Escape");
  await page.getByRole("option").first().waitFor({ state: "detached" });
  return offered;
};

adminTest("the project dialog nests under the picked project", {}, async (page) => {
  const apps = await nesting.createProject("Apps");
  await nesting.createProject("Other");
  await nesting.createMachine("ci", { [apps]: "write" });

  await open(page, nesting, "projects");
  await button(main(page), "New project").first().click();
  let opened = dialog(page, "New project");
  await choose(page, nestSelect(opened), "Apps");
  await field(opened, "Name").fill("web");
  await opened.getByText("Machine accounts which get access:").waitFor();
  await opened.getByRole("listitem").filter({ hasText: "ci" }).filter({ hasText: "Can read, write" }).waitFor();
  await save(opened);
  await eventually(() => nesting.projects(), ["Apps", "Apps/web", "Other"]);
  await eventually(async () => (await nesting.machines()).ci.access, { Apps: "write", "Apps/web": "write" });

  await nesting.createProject("Apps/web/db");
  await open(page, nesting, "projects");
  opened = await editProject(page, "Apps/web");
  await eventually(() => field(opened, "Name").inputValue(), "web");
  assert.equal(await nestedUnder(opened), "Apps");
  // Not itself, and nothing inside of it
  assert.deepEqual(await parentsOffered(page, opened), ["No project", "Apps", "Other"]);
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });

  opened = await editProject(page, "Apps");
  assert.deepEqual(await parentsOffered(page, opened), ["No project", "Other"]);
  // Typed instead of picked, it would be inside itself
  await field(opened, "Name").fill("Apps/deeper");
  await button(opened, "Save").click();
  await opened.getByText("A project can't be inside itself, so nothing was saved.").waitFor();
  assert.deepEqual(await nesting.projects(), ["Apps", "Apps/web", "Apps/web/db", "Other"]);
  await discard(page, opened);
});

adminTest("access of a member and a group: give, change, remove", {}, async (page) => {
  const project = await giving.createProject("web");
  const ben = await giving.addMember("Ben");
  const group = await giving.createGroup("Developers");
  const name = `Ben (${ben.account.email})`;
  const stored = async () => {
    const { members, groups } = await giving.access(project);
    return { members, groups };
  };

  await open(page, giving, "projects");
  let opened = await editProject(page, "web");
  await accessTab(opened);
  await opened.getByText("No members or groups have access yet.").waitFor();
  await add(page, opened, name, "Can read");
  await add(page, opened, "Developers", "Can read, write");
  await save(opened);
  await eventually(stored, { members: { [ben.id]: "read" }, groups: { [group]: "write" } });

  opened = await editProject(page, "web");
  await accessTab(opened);
  await eventually(async () => (await shownAccess(opened)).sort(), [[name, "Can read"], ["Developers", "Can read, write"]]);
  await choose(page, accessRow(opened, name).getByRole("combobox"), "Can read, write");
  await save(opened);
  await eventually(stored, { members: { [ben.id]: "write" }, groups: { [group]: "write" } });

  opened = await editProject(page, "web");
  await accessTab(opened);
  await button(opened, `Remove ${name}`).click();
  await button(opened, "Remove Developers").click();
  await opened.getByText("No members or groups have access yet.").waitFor();
  await save(opened);
  await eventually(stored, { members: {}, groups: {} });
});

const CHANGED = "The access to this project was changed meanwhile, so nothing was saved. Check it and save again.";

// A group which gets another name meanwhile may be meant for something else now. The version of the access stays then,
// so only the names which the dialog sends show it. The name changes after the dialog has read the names again, on the
// way of its request, so that only the server can tell
for (const [what, before, change] of [
  ["added", null, async (page, opened, name) => add(page, opened, name, "Can read")],
  ["changed", "read", async (page, opened, name) => choose(page, accessRow(opened, name).getByRole("combobox"), "Can read, write")],
  ["removed", "read", async (page, opened, name) => button(opened, `Remove ${name}`).click()],
]) {
  adminTest(`a group which was renamed meanwhile is not ${what}`, { problems: ["409 PUT /api/projects/<id>/granted-policies"] }, async (page) => {
    const project = await giving.createProject(`renamed ${what}`);
    const name = `Crew ${what}`;
    const group = await giving.createGroup(name);
    if (before) await giving.giveAccess(project, { group }, before);
    const stored = await giving.access(project);

    await open(page, giving, "projects");
    const opened = await editProject(page, `renamed ${what}`);
    await accessTab(opened);
    await change(page, opened, name);
    const path = "**/api/projects/*/granted-policies";
    await page.route(path, async (route) => {
      if (route.request().method() === "PUT") await giving.editGroup(group, { name: `Guests ${what}` });
      await route.continue();
    });
    await button(opened, "Save").click();
    await opened.getByText(CHANGED).waitFor();
    await page.unroute(path);
    assert.deepEqual(await giving.access(project), stored);
    // It asks first if something is left to discard
    await button(opened, "Cancel").click();
    const ask = button(dialog(page, "Discard edits"), "Discard edits");
    await Promise.race([ask.waitFor().then(() => ask.click()), opened.waitFor({ state: "detached" })]);
    await opened.waitFor({ state: "detached" });
  });
}

adminTest("access which somebody else changed is shown, and not overwritten", { problems: ["409 PUT /api/projects/<id>/granted-policies"] }, async (page) => {
  const project = await giving.createProject("shared");
  const cara = await giving.addMember("Cara");
  const dan = await giving.addMember("Dan");
  const [caraName, danName] = [`Cara (${cara.account.email})`, `Dan (${dan.account.email})`];
  const stored = async () => (await giving.access(project)).members;

  await open(page, giving, "projects");
  const opened = await editProject(page, "shared");
  await accessTab(opened);
  await add(page, opened, caraName, "Can read, write");

  // Changed while the dialog was open: seen when it reads again before the save
  await giving.giveAccess(project, { member: dan.id });
  await button(opened, "Save").click();
  await opened.getByText(CHANGED).waitFor();
  assert.deepEqual(await shownAccess(opened), [[danName, "Can read"]]);
  assert.deepEqual(await stored(), { [dan.id]: "read" });

  // Changed after that read: the server answers 409
  await add(page, opened, caraName, "Can read, write");
  const path = "**/api/projects/*/granted-policies";
  await page.route(path, async (route) => {
    if (route.request().method() === "PUT") await giving.giveAccess(project, { member: dan.id }, "write");
    await route.continue();
  });
  await button(opened, "Save").click();
  await opened.getByText(CHANGED).waitFor();
  await page.unroute(path);
  await eventually(() => shownAccess(opened), [[danName, "Can read, write"]]);
  assert.deepEqual(await stored(), { [dan.id]: "write" });
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });
});

// Members. All is set up before they log in, a login is what gets their rights into the page for certain

const reader = await reading.addMember("Ben");
const mine = await reading.createProject("mine");
const other = await reading.createProject("other");
await reading.createSecret(mine, "MINE", "value");
await reading.createSecret(other, "OTHER", "value");
await reading.createSecret(null, "LOOSE", "value");
await reading.giveAccess(mine, { member: reader.id });

const writer = await writing.addMember("Ben");
const web = await writing.createProject("web");
const connected = await writing.createSecret(web, "CONNECTED", "x");
await writing.connect(connected, await alice.createEntry("Database", { org: writing, password: "from the vault" }));
await writing.giveAccess(web, { member: writer.id }, "write");

/** A member with read on a project of their own, which has one secret. */
async function aboutToLose(name, project) {
  const member = await losing.addMember(name);
  const id = await losing.createProject(project);
  await losing.createSecret(id, "KEY", "value");
  await losing.giveAccess(id, { member: member.id });
  return { ...member, take: () => losing.takeAccess(id, { member: member.id }) };
}

const loser = await aboutToLose("Ben", "web");
const viewer = await aboutToLose("Cara", "api");

/** A member of `org` with this access to each new project, which has one secret named like it in capitals. */
async function memberOf(org, name, levels) {
  const member = await org.addMember(name);
  const projects = {};
  for (const [project, level] of Object.entries(levels)) {
    projects[project] = await org.createProject(project);
    await org.createSecret(projects[project], project.toUpperCase(), `the value of ${project}`);
    await org.giveAccess(projects[project], { member: member.id }, level);
  }
  return { ...member, projects };
}

const partly = await memberOf(some, "Ben", { web: "read", api: "read" });
const demoted = await memberOf(less, "Ben", { web: "write" });

/** The dialog of a secret which can't be changed. */
async function view(page, name) {
  await button(main(page), name).click();
  const opened = dialog(page, "View secret");
  await opened.getByRole("button", { name: "Close" }).first().waitFor();
  await eventually(() => field(opened, "Name").inputValue(), name);
  assert.equal(await button(opened, "Save").count(), 0);
  for (const label of ["Name", "Value", "Notes"]) assert.equal(await field(opened, label).isEditable(), false, label);
  return opened;
}

const close = async (opened) => {
  await opened.locator("button", { hasText: "Close" }).last().click();
  await opened.waitFor({ state: "detached" });
};

const navigation = (page) => page.getByRole("navigation", { name: "Side navigation" });

vaultTests(reader.account)("a member with read sees only their project and changes nothing", {}, async (page) => {
  await open(page, reading, "secrets");
  await eventually(() => names(page), ["MINE"]);
  assert.equal(await button(main(page), "New secret").count(), 0);
  assert.equal(await main(page).getByRole("checkbox").count(), 0);
  // The projects are in the navigation once they are loaded, before that "other" could not be there either
  await navigation(page).getByRole("link", { name: "mine", exact: true }).waitFor();
  // No trash for somebody who can write no project, and could restore nothing
  for (const name of ["Trash", "Machine accounts", "Event logs"]) {
    assert.equal(await navigation(page).getByRole("link", { name }).count(), 0, name);
  }
  assert.equal(await navigation(page).getByRole("link", { name: "other", exact: true }).count(), 0);

  await close(await view(page, "MINE"));

  await open(page, reading, "projects");
  await eventually(() => names(page), ["mine"]);
  assert.equal(await button(main(page), "New project").count(), 0);

  for (const path of ["machine-accounts", "events"]) {
    await page.evaluate((hash) => (location.hash = hash), `#/sm/${reading.id}/${path}`);
    await page.waitForURL((url) => url.hash === `#/sm/${reading.id}/secrets`);
    await eventually(() => names(page), ["MINE"]);
  }
});

vaultTests(writer.account)("a member with write creates, edits, trashes and restores", {}, async (page) => {
  await open(page, writing, "secrets");
  await eventually(() => names(page), ["CONNECTED"]);
  await button(main(page), "New secret").first().click();
  let opened = dialog(page, "New secret");
  await field(opened, "Name").fill("OWN");
  await field(opened, "Value").fill("first");
  await field(opened, "Project").click();
  // Only once the options are there
  await page.getByRole("option", { name: "web", exact: true }).waitFor();
  assert.equal(await page.getByRole("option", { name: "No project" }).count(), 0);
  await page.getByRole("option", { name: "web", exact: true }).click();
  await save(opened);
  await eventually(() => names(page), ["CONNECTED", "OWN"]);
  const own = await writing.secretId("OWN");
  assert.deepEqual(await writing.secret(own), { name: "OWN", value: "first", note: "", project: "web" });

  await button(main(page), "OWN").click();
  opened = dialog(page, "Edit secret");
  await eventually(() => field(opened, "Value").inputValue(), "first");
  await field(opened, "Value").fill("second");
  await save(opened);
  await eventually(async () => (await writing.secret(own)).value, "second");

  await menu(page, main(page), "OWN", "Delete secret");
  const question = dialog(page, "Delete secret");
  await button(question, "Delete").click();
  await eventually(() => names(page), ["CONNECTED"]);
  assert.deepEqual(await writing.trash(), ["OWN"]);
  await open(page, writing, "trash");
  await eventually(() => names(page), ["OWN"]);
  await menu(page, main(page), "OWN", "Restore secret");
  await eventually(() => writing.trash(), []);

  // The connected one is read only: marked, not to be selected, and without an entry to delete it
  await open(page, writing, "secrets");
  await eventually(() => names(page), ["CONNECTED", "OWN"]);
  const row = main(page).locator("tbody tr").filter({ hasText: "CONNECTED" });
  await row.getByRole("img", { name: "Connected to a vault entry" }).or(row.getByLabel("Connected to a vault entry")).first().waitFor();
  assert.equal(await row.getByRole("checkbox").count(), 0);
  await button(row, "Options").click();
  await page.getByRole("menuitem", { name: "View secret", exact: true }).waitFor();
  assert.equal(await page.getByRole("menuitem", { name: "Delete secret" }).count(), 0);
  await page.keyboard.press("Escape");
  opened = await view(page, "CONNECTED");
  await opened.getByText("This secret is connected to a vault entry, so you can only read it.").waitFor();
  assert.equal(await button(opened, "Disconnect").count(), 0);
  assert.equal(await button(opened, "Choose from the vault").count(), 0);
  await close(opened);
});

/** Out of the Secrets Manager. A new account is sent on from the vault to the page about the browser extension. */
const ledOut = (page) => page.waitForURL((url) => /^#\/(vault|setup-extension)/.test(url.hash), { timeout: 20_000 });

vaultTests(loser.account)("a member who loses the last entry is led out and stays logged in", {}, async (page) => {
  await open(page, losing, "secrets");
  await eventually(() => names(page), ["KEY"]);
  await online(page);
  await loser.take();
  await ledOut(page);
  assert.equal(await loser.account.secretsManager(losing), false);
  // Still logged in and unlocked: a page which needs both is there
  await page.evaluate(() => (location.hash = "#/settings/account"));
  await main(page).getByRole("heading", { level: 1, name: "My account" }).waitFor();
});

vaultTests(viewer.account)("a dialog which shows a value closes when the access is lost", {}, async (page) => {
  await open(page, losing, "secrets");
  await eventually(() => names(page), ["KEY"]);
  const opened = await view(page, "KEY");
  await online(page);
  await viewer.take();
  await ledOut(page);
  await opened.waitFor({ state: "detached" });
});

/** Every text and field of the page, also of what is over it. */
const everything = (page) =>
  page.evaluate(() => [document.body.innerText, ...[...document.querySelectorAll("input, textarea")].map(({ value }) => value)].join("\n"));

vaultTests(partly.account)("a dialog closes when the access to its project is lost, though not to all", {}, async (page) => {
  await open(page, some, "secrets");
  await eventually(() => names(page), ["API", "WEB"]);
  const opened = await view(page, "WEB");
  await eventually(() => field(opened, "Value").inputValue(), "the value of web");
  await online(page);
  await some.takeAccess(partly.projects.web, { member: partly.id });
  await opened.waitFor({ state: "detached" });
  await eventually(() => names(page), ["API"]);
  assert.ok(!(await everything(page)).includes("the value of web"));
});

vaultTests(demoted.account)("an edit dialog has nothing left to change when write becomes read", {}, async (page) => {
  const sent = [];
  const record = (request) => request.method() === "GET" || !request.url().includes("/api/secrets/") || sent.push(request.url());
  page.on("request", record);
  await open(page, less, "secrets");
  await eventually(() => names(page), ["WEB"]);
  await button(main(page), "WEB").click();
  await eventually(() => field(dialog(page, "Edit secret"), "Value").inputValue(), "the value of web");
  // Something to save, which a submit afterwards could send
  await field(dialog(page, "Edit secret"), "Value").fill("typed before the rights changed");
  await online(page);
  await less.giveAccess(demoted.projects.web, { member: demoted.id });

  // Whatever its title is then, there is one dialog of the secret
  const opened = page.getByRole("dialog");
  await eventually(() => button(opened, "Save").count(), 0);
  await eventually(() => field(opened, "Name").isEditable(), false);
  for (const label of ["Value", "Notes"]) assert.equal(await field(opened, label).isEditable(), false, label);
  for (const name of ["Choose from the vault", "Disconnect", "Delete", "Restore"]) assert.equal(await button(opened, name).count(), 0, name);
  assert.equal(await field(opened, "Value").inputValue(), "the value of web");
  // The form shows the saved values again, so a submit alone would have nothing to send anyway. So a new value is typed
  // into a field which the browser unlocks, as if the page had missed to lock it
  const value = field(opened, "Value");
  await value.evaluate((input) => Object.assign(input, { readOnly: false, disabled: false }));
  await value.fill("typed after the rights changed");
  // There is no button to save with, so the form is submitted directly, and with the key which does that
  await field(opened, "Name").press("Enter");
  await opened.locator("form").evaluate((form) => form.requestSubmit());
  await page.waitForTimeout(1_000);
  page.off("request", record);
  assert.deepEqual(sent, []);
  assert.equal((await less.secret(await less.secretId("WEB"))).value, "the value of web");
});
