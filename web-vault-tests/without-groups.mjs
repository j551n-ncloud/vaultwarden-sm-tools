// The web vault with a server which has groups off. Not named like the other test files, so that a run of all of them
// leaves it out. Run it with ORG_GROUPS_ENABLED=false, see README.md.
//
// No group can be made while groups are off. So that there is one which could be offered, it is written into the
// database, with an entry for the project, like it would be left from a time with groups.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setting, signUp } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, menu, open, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Without groups"] });
const [org] = alice.orgs;
const project = await org.createProject("web");
const ben = await org.addMember("Ben");
const name = `Ben (${ben.account.email})`;
// Only in the group, so that a group which counted would show
const cara = await org.addMember("Cara");

function database(use) {
  const db = new DatabaseSync(join(setting("SM_DATA"), "db.sqlite3"), { timeout: 5_000 });
  try {
    return use(db);
  } finally {
    db.close();
  }
}

const group = randomUUID();
database((db) => {
  const now = "2027-01-01 00:00:00";
  db.prepare(`INSERT INTO "groups" (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES (?, ?, 'Developers', 0, ?, ?)`)
    .run(group, org.id, now, now);
  db.prepare("INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES (?, ?)").run(group, cara.id);
  db.prepare("INSERT INTO sm_group_access_policies (group_uuid, project_uuid, can_write) VALUES (?, ?, 1)").run(group, project);
});

const storedGroups = () =>
  database((db) => db.prepare("SELECT group_uuid, can_write FROM sm_group_access_policies").all().map((row) => ({ ...row })));
const STORED = [{ group_uuid: group, can_write: 1 }];

test("without groups a stored entry of a group gives nothing and is not answered", async () => {
  await assert.rejects(org.createGroup("Other"), "Run this with ORG_GROUPS_ENABLED=false");
  assert.deepEqual((await org.access(project)).groups, {});
  assert.deepEqual(await cara.org.projects(), []);
  assert.equal(await cara.account.secretsManager(org), false);
  await org.setAccess(project);
  assert.deepEqual(storedGroups(), STORED);
});

test("without groups a group can't be named as taken away", async () => {
  await assert.rejects(org.setAccess(project, {}, undefined, {}, { groups: { [group]: "Developers" } }), { status: 400 });
  assert.deepEqual(storedGroups(), STORED);
});

vaultTests(alice)("without groups the access tab offers only members, and saves them", {}, async (page) => {
  await open(page, org, "projects");
  await menu(page, main(page), "web", "Edit project");
  const opened = dialog(page, "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "web");
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.getByRole("columnheader", { name: "Permission" }).waitFor();
  await opened.getByText("Select members", { exact: true }).waitFor();
  // The stored one is not shown
  assert.equal(await opened.locator("tbody tr").filter({ hasText: "Developers" }).count(), 0);
  assert.equal(await opened.getByText(/groups/i).filter({ hasText: "Select" }).count(), 0);

  await choose(page, field(opened, "Permission").first(), "Can read, write");
  await opened.getByRole("combobox", { name: /Select members/ }).click();
  await page.getByRole("option", { name, exact: true }).waitFor();
  for (const offered of await page.getByRole("option").allInnerTexts()) assert.match(offered, /@example\.com/);
  await page.getByRole("option", { name, exact: true }).click();
  // Leaving the field takes the choice over
  await opened.getByText(/Access gives all values of the project/).click();
  await opened.locator("tbody tr").filter({ hasText: name }).waitFor();
  await save(opened);
  await eventually(async () => (await org.access(project)).members, { [ben.id]: "write" });
  // Saving left the stored entry of the group alone
  assert.deepEqual(storedGroups(), STORED);

  // And again from what is stored
  await menu(page, main(page), "web", "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "web");
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.locator("tbody tr").filter({ hasText: name }).waitFor();
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });
});
