// What members and groups can do with the access to a project, and above all what they can't. Only the API, without a
// page. The server needs ORG_GROUPS_ENABLED and ORG_EVENTS_ENABLED.

import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as sleep } from "node:timers/promises";
import test from "node:test";
import { SERVER, machineLogin, onVwsmRequest, request, signUp, vwsm, vwsmAdmin, vwsmAdminResult } from "./helpers.mjs";

const alice = await signUp("Alice", { orgs: [] });

/** Each test has an organization of its own, with a secret in each of its projects. */
async function setUp(...names) {
  const org = await alice.createOrg("Persons");
  const projects = {};
  const secrets = {};
  for (const name of names) {
    projects[name] = await org.createProject(name);
    secrets[name] = await org.createSecret(projects[name], name.toUpperCase(), `value of ${name}`);
  }
  return { org, projects, secrets };
}

/**
 * How many entries the database has for the member, the group and the project which are named, in this order. `null` if
 * the database is not a file here: with another database, or with an image, whose file can't be opened from outside.
 */
function rowsOf({ member, group, project }) {
  const file = join(process.env.SM_DATA ?? "", "db.sqlite3");
  if (process.env.IMAGE || !existsSync(file)) return null;
  const database = new DatabaseSync(file, { timeout: 5_000 });
  const count = (table, column, id) => database.prepare(`SELECT count(*) AS n FROM ${table} WHERE ${column} = ?`).get(id).n;
  try {
    return [
      member && count("sm_user_access_policies", "member_uuid", member),
      group && count("sm_group_access_policies", "group_uuid", group),
      project && count("sm_user_access_policies", "project_uuid", project) + count("sm_group_access_policies", "project_uuid", project),
    ].filter((counted) => counted !== undefined);
  } finally {
    database.close();
  }
}

const refused = (promise, status = 404) => assert.rejects(promise, { status });

/** What a refused call could have changed, as the Owner sees it. */
async function state(org) {
  const secrets = {};
  for (const { id } of await org.listSecrets()) secrets[id] = { ...(await org.secret(id)), history: await org.history(id) };
  return { secrets, trash: await org.trash(), projects: await org.projects() };
}

/** What the server logged for this account. */
const eventsOf = async (org, account) => (await org.events()).filter(({ actingUserId }) => actingUserId === account.userId);

/** Nothing of any project, neither in lists nor alone. */
async function assertNothing(member, projects, secrets) {
  assert.deepEqual(await member.org.projects(), []);
  assert.deepEqual(await member.org.listSecrets(), []);
  for (const id of Object.values(projects)) await refused(member.account.get(`api/projects/${id}/secrets`));
  for (const id of Object.values(secrets)) {
    await refused(member.org.secretJson(id));
    await refused(member.org.versions(id));
  }
  assert.equal(await member.account.secretsManager(member.org), false);
}

test("a member without an entry reads nothing, and with one only that project", async () => {
  const { org, projects, secrets } = await setUp("mine", "other");
  const ben = await org.addMember("Ben");
  await assertNothing(ben, projects, secrets);
  await refused(ben.org.trash());

  await org.giveAccess(projects.mine, { member: ben.id });
  assert.deepEqual(await ben.org.projects(), ["mine"]);
  assert.deepEqual((await ben.org.listSecrets()).map(({ id }) => id), [secrets.mine]);
  await refused(ben.account.get(`api/projects/${projects.other}/secrets`));
  await refused(ben.org.secretJson(secrets.other));
  await refused(ben.org.versions(secrets.other));
  // A secret without a project is for Owners and Admins
  const loose = await org.createSecret(null, "LOOSE", "x");
  await refused(ben.org.secretJson(loose));
});

test("a member with read reads and changes nothing", async () => {
  const { org, projects, secrets } = await setUp("web");
  await org.editSecret(secrets.web, { value: "second" });
  const trashed = await org.createSecret(projects.web, "TRASHED", "x");
  assert.equal(await org.deleteSecret(trashed), null);
  const ben = await org.addMember("Ben");
  await org.giveAccess(projects.web, { member: ben.id });

  const secret = await ben.org.secretJson(secrets.web);
  assert.equal(ben.org.open(secret.value), "second");
  assert.deepEqual([secret.read, secret.write, secret.link, secret.connected], [true, false, null, false]);
  assert.ok(!("valueFromVault" in secret) && !("vaultEntry" in secret), "Only for others");
  const [version] = await ben.org.versions(secrets.web);
  assert.ok(!("fromVault" in version));
  assert.ok((await eventsOf(org, ben.account)).some(({ type, secretId }) => type === 2100 && secretId === secrets.web));

  const [before, events] = [await state(org), await eventsOf(org, ben.account)];
  await refused(ben.org.createSecret(projects.web, "NEW", "x"));
  for (const change of [{ value: "x" }, { name: "X" }, { note: "x" }, { project: projects.web }, { project: null }]) {
    await refused(ben.org.editSecret(secrets.web, change));
  }
  await refused(ben.org.restoreVersion(secrets.web, version.id));
  assert.equal(await ben.org.deleteSecret(secrets.web), "access denied");
  await refused(ben.org.restoreSecrets(trashed));
  assert.deepEqual(await ben.org.trash(), []);
  assert.deepEqual(await state(org), before);
  assert.deepEqual(await eventsOf(org, ben.account), events);
});

test("a member with write changes, but moves nothing to where they can't write", async () => {
  const { org, projects, secrets } = await setUp("web", "api", "readonly", "none");
  const ben = await org.addMember("Ben");
  await org.giveAccess(projects.web, { member: ben.id }, "write");
  await org.giveAccess(projects.api, { member: ben.id }, "write");
  await org.giveAccess(projects.readonly, { member: ben.id });

  const before = await state(org);
  for (const project of [projects.readonly, projects.none, null]) {
    await refused(ben.org.editSecret(secrets.web, { project }));
    await refused(ben.org.editSecret(secrets.web, { value: "moved", project }));
    await refused(ben.org.createSecret(project, "NEW", "x"));
  }
  // Two projects are a wrong request for everybody, also with write in both of them
  await refused(ben.org.createSecret(projects.web, "TWO", "x", "", { projectIds: [projects.web, projects.api] }), 400);
  await refused(ben.org.editSecret(secrets.readonly, { project: projects.web }));
  await refused(ben.org.editSecret(secrets.none, { project: projects.web }));
  assert.deepEqual(await state(org), before);

  const own = await ben.org.createSecret(projects.web, "OWN", "first");
  await ben.org.editSecret(own, { value: "second", project: projects.api });
  assert.deepEqual(await org.secret(own), { name: "OWN", value: "second", note: "", project: "api" });
  const [version] = await ben.org.versions(own);
  // Who replaced it is only for Owners and Admins
  assert.deepEqual([version.editorOrganizationUserId, version.editorServiceAccountId], [null, null]);
  assert.equal((await org.versions(own))[0].editorOrganizationUserId, ben.id);
  await ben.org.restoreVersion(own, version.id);
  assert.equal((await org.secret(own)).value, "first");
  assert.equal(await ben.org.deleteSecret(own), null);
  await ben.org.restoreSecrets(own);
  assert.equal((await org.secret(own)).project, "api");
});

test("a connected secret is read only for a member with write", async () => {
  const { org, projects, secrets } = await setUp("web", "api");
  const ben = await org.addMember("Ben");
  for (const project of Object.values(projects)) await org.giveAccess(project, { member: ben.id }, "write");
  const entry = await alice.createEntry("Database", { org, password: "from the vault" });
  await org.connect(secrets.web, entry);
  // A connection to the personal entry of an Admin who is a User now does not count, and is read only all the same
  const dora = await org.addMember("Dora", { type: 1 });
  const personal = await dora.account.createEntry("Personal", { password: "private" });
  await dora.org.connect(secrets.api, personal);
  await org.setRole(dora.id, 2);
  assert.equal(await org.link(secrets.api), null);

  const before = await state(org);
  for (const id of [secrets.web, secrets.api]) {
    const secret = await ben.org.secretJson(id);
    assert.deepEqual([secret.write, secret.link, secret.connected], [false, null, true]);
    for (const change of [{ value: "x" }, { name: "X" }, { note: "x" }, { project: projects.api }, { project: projects.web }]) {
      await refused(ben.org.editSecret(id, change));
    }
    const [version] = await ben.org.versions(id);
    await refused(ben.org.restoreVersion(id, version.id));
    assert.equal(await ben.org.deleteSecret(id), "access denied");
  }
  assert.deepEqual(await state(org), before);

  // Nor out of the trash
  assert.equal(await org.deleteSecret(secrets.web), null);
  assert.deepEqual(await ben.org.trash(), []);
  await refused(ben.org.restoreSecrets(secrets.web));
  assert.deepEqual(await org.trash(), ["WEB"]);
});

test("a member can't connect or disconnect", async () => {
  const { org, projects, secrets } = await setUp("web");
  const ben = await org.addMember("Ben");
  await org.giveAccess(projects.web, { member: ben.id }, "write");
  const entry = await ben.account.createEntry("Own", { password: "x" });
  const { revisionDate } = await ben.account.get(`api/ciphers/${entry.id}`);
  const link = { cipherId: entry.id, field: "password", fieldName: null, cipherRevisionDate: revisionDate };

  const before = await state(org);
  for (const raw of [{ link }, { link: null }]) {
    await refused(ben.org.createSecret(projects.web, "LINKED", "x", "", raw), 400);
    await refused(ben.org.editSecret(secrets.web, { value: "x", raw }), 400);
  }
  const vaultPassword = { password: ben.org.seal("x"), lastKnownRevisionDate: revisionDate };
  await refused(ben.org.editSecret(secrets.web, { value: "x", raw: { vaultPassword } }), 400);
  assert.deepEqual(await state(org), before);
});

test("revoked, accepted and removed members have nothing, directly and through a group", async () => {
  const { org, projects, secrets } = await setUp("direct", "group");
  const revoked = await org.addMember("Ben");
  const removed = await org.addMember("Cara");
  const accepted = await org.addMember("Dan", { confirm: false });
  const group = await org.createGroup("Developers", [revoked.id, removed.id, accepted.id]);
  await org.giveAccess(projects.group, { group });
  for (const member of [revoked, removed, accepted]) await org.giveAccess(projects.direct, { member: member.id }, "write");
  for (const member of [revoked, removed]) {
    assert.deepEqual(await member.org.projects(), ["direct", "group"]);
    assert.equal(await member.account.secretsManager(org), true);
  }

  await org.revokeMember(revoked.id);
  await org.removeMember(removed.id);
  const before = await state(org);
  for (const member of [revoked, removed, accepted]) {
    await assertNothing(member, projects, secrets);
    await refused(member.org.editSecret(secrets.direct, { value: "x" }));
    await refused(member.org.createSecret(projects.direct, "NEW", "x"));
  }
  assert.deepEqual(await state(org), before);
});

test("access through a group ends with the group, or when the member leaves it", async () => {
  const { org, projects, secrets } = await setUp("web", "api");
  const ben = await org.addMember("Ben");
  const deleted = await org.createGroup("Deleted", [ben.id]);
  const left = await org.createGroup("Left", [ben.id]);
  await org.giveAccess(projects.web, { group: deleted }, "write");
  await org.giveAccess(projects.api, { group: left }, "write");
  assert.deepEqual(await ben.org.projects(), ["api", "web"]);

  await org.deleteGroup(deleted);
  await refused(ben.org.secretJson(secrets.web));
  await refused(ben.org.editSecret(secrets.web, { value: "x" }));
  assert.deepEqual((await org.access(projects.web)).groups, {});

  await org.removeFromGroup(left, ben.id);
  await assertNothing(ben, projects, secrets);
  // The entry of the group stays
  assert.deepEqual((await org.access(projects.api)).groups, { [left]: "write" });
});

test("members and Admins of another organization have nothing, and can't be named", async () => {
  const { org, projects, secrets } = await setUp("web");
  const eve = await signUp("Eve", { orgs: ["Elsewhere"] });
  eve.userId = (await eve.get("api/accounts/profile")).id;
  const [elsewhere] = eve.orgs;
  const frank = await elsewhere.addMember("Frank");
  const own = await elsewhere.createProject("own");
  await elsewhere.giveAccess(own, { member: frank.id }, "write");
  const theirGroup = await elsewhere.createGroup("Theirs", [frank.id]);

  const before = await state(org);
  for (const account of [eve, frank.account]) {
    const there = org.as(account);
    assert.deepEqual(await there.projects(), []);
    assert.deepEqual(await there.listSecrets(), []);
    await refused(account.get(`api/projects/${projects.web}/secrets`));
    await refused(account.get(`api/projects/${projects.web}/granted-policies`));
    await refused(there.secretJson(secrets.web));
    await refused(there.versions(secrets.web));
    await refused(there.trash());
    await refused(there.createSecret(projects.web, "NEW", "x"));
    await refused(there.editSecret(secrets.web, { value: "x" }));
    await refused(there.setAccess(projects.web));
    assert.equal(await there.deleteSecret(secrets.web), "access denied");
    assert.equal(await account.secretsManager(org), false);
  }
  await refused(org.setAccess(projects.web, { members: { [frank.id]: "read" } }));
  await refused(org.setAccess(projects.web, { groups: { [theirGroup]: "read" } }));
  assert.deepEqual(await org.access(projects.web).then(({ members, groups }) => [members, groups]), [{}, {}]);
  assert.deepEqual(await state(org), before);
});

test("machine accounts and members reach no route for Owners and Admins", async () => {
  const { org, projects } = await setUp("web");
  const ben = await org.addMember("Ben");
  await org.giveAccess(projects.web, { member: ben.id }, "write");
  const machine = await org.createMachine("ci", { [projects.web]: "write" });
  const machineToken = await org.createToken(machine, "ci");
  const bearer = await machineLogin(machineToken);

  const access = `api/projects/${projects.web}/granted-policies`;
  const entries = { userGrantedPolicyRequests: [], groupGrantedPolicyRequests: [] };
  await refused(request("GET", access, { bearer }), 401);
  await refused(request("PUT", access, { bearer, json: entries }), 401);

  const trashed = await org.createSecret(projects.web, "TRASHED", "x");
  assert.equal(await org.deleteSecret(trashed), null);
  const before = [await state(org), await org.machines(), await org.access(projects.web)];
  const name = { name: ben.org.seal("x") };
  const sealed = ben.org.seal("x");
  const token = { name: sealed, encryptedPayload: sealed, key: sealed, expireAt: null };
  const account = `api/service-accounts/${machine}`;
  const organization = `api/organizations/${org.id}`;
  const routes = [
    ["GET", access], ["PUT", access, entries],
    ["POST", `${organization}/projects`, name], ["PUT", `api/projects/${projects.web}`, name],
    ["GET", `${organization}/service-accounts`], ["POST", `${organization}/service-accounts`, name],
    ["PUT", account, name],
    ["GET", `${account}/granted-policies`], ["PUT", `${account}/granted-policies`, { projectGrantedPolicyRequests: [] }],
    ["GET", `${account}/access-tokens`], ["POST", `${account}/access-tokens`, token],
    ["POST", `${account}/access-tokens/revoke`, { ids: [machineToken.split(".")[1]] }],
    ["GET", `${organization}/sm-events`],
    ["POST", `api/secrets/${org.id}/trash/empty`, [{ id: trashed, revisionDate: new Date().toISOString() }]],
  ];
  for (const [method, path, json] of routes) {
    await assert.rejects(ben.account.call(method, path, json), { status: 404 }, `${method} ${path}`);
  }
  for (const [path, id] of [["projects", projects.web], ["service-accounts", machine]]) {
    const { data } = await ben.account.post(`api/${path}/delete`, [id]);
    assert.deepEqual(data.map(({ error }) => error), ["access denied"], path);
  }
  assert.deepEqual([await state(org), await org.machines(), await org.access(projects.web)], before);
  await machineLogin(machineToken);
});

test("a member sees and restores in the trash only what they could change", async () => {
  const { org, projects, secrets } = await setUp("web", "readonly");
  const ben = await org.addMember("Ben");
  await org.giveAccess(projects.web, { member: ben.id }, "write");
  await org.giveAccess(projects.readonly, { member: ben.id });
  const connected = await org.createSecret(projects.web, "CONNECTED", "x");
  await org.connect(connected, await alice.createEntry("Entry", { org, password: "x" }));
  for (const id of [secrets.web, secrets.readonly, connected]) assert.equal(await org.deleteSecret(id), null);

  assert.deepEqual(await ben.org.trash(), ["WEB"]);
  // One which is not theirs restores none
  for (const other of [secrets.readonly, connected, randomUUID()]) await refused(ben.org.restoreSecrets(secrets.web, other));
  assert.deepEqual(await org.trash(), ["CONNECTED", "READONLY", "WEB"]);
  await refused(ben.account.post(`api/secrets/${org.id}/trash/empty`, [{ id: secrets.web, revisionDate: new Date().toISOString() }]));
  await ben.org.restoreSecrets(secrets.web);
  assert.deepEqual(await org.trash(), ["CONNECTED", "READONLY"]);
});

test("the level is the highest one, and entries go with their member, group or project", async () => {
  const { org, projects, secrets } = await setUp("web", "api");
  const ben = await org.addMember("Ben");
  const cara = await org.addMember("Cara");
  const readers = await org.createGroup("Readers", [ben.id]);
  const writers = await org.createGroup("Writers", [ben.id]);
  const level = async () => (await ben.org.secretJson(secrets.web)).write;

  await org.giveAccess(projects.web, { member: ben.id });
  await org.giveAccess(projects.web, { group: readers });
  assert.equal(await level(), false);
  await org.giveAccess(projects.web, { group: writers }, "write");
  assert.equal(await level(), true);
  await org.takeAccess(projects.web, { group: writers });
  await org.giveAccess(projects.web, { member: ben.id }, "write");
  assert.equal(await level(), true);

  // Editing a member or group keeps the entries, also when the role really changes
  const role = async () => (await alice.get(`api/organizations/${org.id}/users/${ben.id}`)).type;
  for (const type of [1, 2]) {
    await org.setRole(ben.id, type);
    assert.equal(await role(), type);
    assert.deepEqual((await org.access(projects.web)).members, { [ben.id]: "write" });
  }
  await org.editGroup(readers, { name: "Renamed" });
  assert.deepEqual((await org.access(projects.web)).members, { [ben.id]: "write" });
  assert.deepEqual((await org.access(projects.web)).groups, { [readers]: "read" });

  await org.giveAccess(projects.web, { member: cara.id });
  await org.giveAccess(projects.api, { member: cara.id });
  // Answers join the live members, groups and projects, so a row which was left behind shows only in the database
  const rows = rowsOf({ member: cara.id, group: readers, project: projects.web });
  if (rows) assert.deepEqual(rows.map((count) => count > 0), [true, true, true]);
  await org.removeMember(cara.id);
  await org.deleteGroup(readers);
  if (rows) assert.deepEqual(rowsOf({ member: cara.id, group: readers }), [0, 0]);
  assert.deepEqual((await org.access(projects.web)).members, { [ben.id]: "write" });
  assert.deepEqual((await org.access(projects.web)).groups, {});
  assert.deepEqual((await org.access(projects.api)).members, {});
  const { data } = await alice.post("api/projects/delete", [projects.web]);
  assert.deepEqual(data.map(({ error }) => error), [null]);
  if (rows) assert.deepEqual(rowsOf({ project: projects.web }), [0]);
  await assertNothing(ben, { api: projects.api }, secrets);
});

test("entries are replaced only as a whole and as they were read, and each change is logged", async () => {
  const { org, projects } = await setUp("web");
  const ben = await org.addMember("Ben");
  const group = await org.createGroup("Developers");
  const logged = async () => (await org.events()).filter(({ type }) => type === 2290);
  const changes = async () => (await logged()).length;
  /** Whom the events are about, which all are by Alice for this project. */
  const about = (events) =>
    events.map(({ projectId, actingUserId, organizationUserId, groupId }) => {
      assert.deepEqual([projectId, actingUserId], [projects.web, aliceId]);
      return organizationUserId ? `member ${organizationUserId}` : `group ${groupId}`;
    }).sort();
  const { id: aliceId } = await alice.get("api/accounts/profile");

  const { version: old } = await org.access(projects.web);
  await org.setAccess(projects.web, { members: { [ben.id]: "read" } }, old);
  assert.equal(await changes(), 1);
  const now = await org.access(projects.web);
  await refused(org.setAccess(projects.web, { groups: { [group]: "write" } }, old), 409);
  assert.deepEqual(await org.access(projects.web), now);

  const path = `api/projects/${projects.web}/granted-policies`;
  const entry = (grantedId, read = true) => ({ grantedId, read, write: false });
  const put = (users, groups = []) => alice.put(path, { userGrantedPolicyRequests: users, groupGrantedPolicyRequests: groups });
  await refused(put([entry(ben.id, false)]), 400);
  await refused(put([entry(ben.id), entry(ben.id)]), 400);
  await refused(put([], [entry(group), entry(group)]), 400);
  await refused(put(Array.from({ length: 501 }, () => entry(randomUUID()))), 400);
  await refused(put([entry(randomUUID())]), 404);
  await refused(put([], [entry(randomUUID())]), 404);
  assert.deepEqual(await org.access(projects.web), now);

  // Nothing changed, no event
  await org.setAccess(projects.web, { members: { [ben.id]: "read" } });
  assert.equal(await changes(), 1);
  // The events newest first, so the new ones of a change are at the start
  await org.setAccess(projects.web, { members: { [ben.id]: "write" }, groups: { [group]: "read" } });
  let events = await logged();
  assert.equal(events.length, 3);
  assert.deepEqual(about(events.slice(0, 2)), [`group ${group}`, `member ${ben.id}`]);
  assert.deepEqual(about(events.slice(2)), [`member ${ben.id}`]);
  // Taking one away is a change of that one only
  await org.setAccess(projects.web, { members: { [ben.id]: "write" } });
  events = await logged();
  assert.equal(events.length, 4);
  assert.deepEqual(about(events.slice(0, 1)), [`group ${group}`]);
});

test("the first entry gives the Secrets Manager and the last one takes it, and the account syncs again", async () => {
  const { org, projects } = await setUp("web");
  const ben = await org.addMember("Ben");
  assert.equal(await ben.account.secretsManager(org), false);
  for (const [change, has] of [
    [() => org.giveAccess(projects.web, { member: ben.id }), true],
    [() => org.takeAccess(projects.web, { member: ben.id }), false],
  ]) {
    const before = await ben.account.revisionDate();
    await change();
    assert.equal(await ben.account.secretsManager(org), has);
    assert.notDeepEqual(await ben.account.revisionDate(), before);
  }
});

// The name which a member or group was chosen by (Addition 18c). The server compares it in the write itself.

/** A project, a member and a group, with what is stored and what is logged about the access. */
async function withNames() {
  const { org, projects } = await setUp("web");
  const ben = await org.addMember("Ben");
  const group = await org.createGroup("Developers");
  const project = projects.web;
  const stored = async () => [await org.access(project), (await org.events()).filter(({ type }) => type === 2290).length];
  return { org, project, ben, group, stored };
}

test("a wrong expected name of a group or member changes nothing", async () => {
  const { org, project, ben, group, stored } = await withNames();
  const other = await org.addMember("Cara");
  const before = await stored();
  // A group name is compared exactly, and one which is wrong refuses the right ones with it
  for (const [members, groups, names] of [
    [{}, { [group]: "read" }, { [group]: "Others" }],
    [{}, { [group]: "read" }, { [group]: "developers" }],
    [{}, { [group]: "read" }, { [group]: "" }],
    [{ [ben.id]: "read" }, {}, { [ben.id]: other.account.email }],
    [{ [ben.id]: "read" }, {}, { [ben.id]: "" }],
    [{ [ben.id]: "read", [other.id]: "write" }, { [group]: "read" }, { [ben.id]: ben.account.email, [group]: "Others" }],
  ]) {
    await refused(org.setAccess(project, { members, groups }, before[0].version, names), 409);
    await refused(org.setAccess(project, { members, groups }, undefined, names), 409);
  }
  assert.deepEqual(await stored(), before);

  // Also for an entry which is there already, where only the level changes
  await org.giveAccess(project, { group });
  const given = await stored();
  await refused(org.giveAccess(project, { group }, "write", "Others"), 409);
  assert.deepEqual(await stored(), given);
});

test("the right expected name passes, an email in any case", async () => {
  const { org, project, ben, group } = await withNames();
  await org.giveAccess(project, { group }, "read", "Developers");
  await org.giveAccess(project, { member: ben.id }, "read", ben.account.email.toUpperCase());
  await org.giveAccess(project, { member: ben.id }, "write", ben.account.email);
  const { members, groups } = await org.access(project);
  assert.deepEqual([members, groups], [{ [ben.id]: "write" }, { [group]: "read" }]);
});

test("the expected name of an invited member is the email of the invitation", async () => {
  const { org, project, stored } = await withNames();
  const email = `invited-${randomUUID().slice(0, 8)}@example.com`;
  const users = `api/organizations/${org.id}/users`;
  await alice.post(`${users}/invite`, { emails: [email], type: 2 });
  const { id } = (await alice.get(users)).data.find((user) => user.email === email);
  const before = await stored();
  await refused(org.giveAccess(project, { member: id }, "read", `not-${email}`), 409);
  assert.deepEqual(await stored(), before);
  await org.giveAccess(project, { member: id }, "read", email.toUpperCase());
  assert.deepEqual((await org.access(project)).members, { [id]: "read" });
});

test("without an expected name nothing is compared", async () => {
  const { org, project, ben, group } = await withNames();
  await org.editGroup(group, { name: "Renamed" });
  await org.giveAccess(project, { group });
  await org.giveAccess(project, { member: ben.id });
  const { members, groups } = await org.access(project);
  assert.deepEqual([members, groups], [{ [ben.id]: "read" }, { [group]: "read" }]);
});

test("the expected name is not part of the version of the access", async () => {
  const { org, project, ben, group } = await withNames();
  // Addition 18: SHA-256 of the sorted lines of what is read
  const lines = [`user ${ben.id} 1\n`, `group ${group} 0\n`].sort().join("");
  const expected = createHash("sha256").update(lines).digest("hex");
  const entries = { members: { [ben.id]: "write" }, groups: { [group]: "read" } };
  await org.setAccess(project, entries, undefined, { [ben.id]: ben.account.email, [group]: "Developers" });
  assert.equal((await org.access(project)).version, expected);
  await org.editGroup(group, { name: "Renamed" });
  assert.equal((await org.access(project)).version, expected);
  await org.setAccess(project, entries, expected);
  assert.equal((await org.access(project)).version, expected);
});

test("a group which was renamed between reading and writing is refused", async () => {
  const { org, project, group, stored } = await withNames();
  const [read] = await stored();
  await org.editGroup(group, { name: "Contractors" });
  const before = await stored();
  // The version is still the same, so only the name can tell
  assert.equal(before[0].version, read.version);
  await refused(org.setAccess(project, { groups: { [group]: "write" } }, read.version, { [group]: "Developers" }), 409);
  assert.deepEqual(await stored(), before);
});

test("vwsm gives a group which is renamed before it writes nothing, and no other one either", async (context) => {
  const { org, project, group, stored } = await withNames();
  const before = await stored();
  let writes = 0;
  onVwsmRequest(async (method, path) => {
    if (method !== "PUT" || !path.endsWith("/granted-policies")) return;
    // Only before the first one, a second write would go through
    if (writes++) return;
    await org.editGroup(group, { name: "Contractors" });
    await org.createGroup("Developers");
  });
  context.after(() => onVwsmRequest(null));
  const { code, stderr } = await vwsmAdminResult(alice, ["give-access", org.id, project, "--group", "Developers", "--write"]);
  assert.equal(code, 1, stderr);
  assert.match(stderr, /The members or groups changed meanwhile, nothing was changed/);
  assert.equal(writes, 1);
  assert.deepEqual(await stored(), before);
});

/** Records the changes of access which vwsm sends. */
function recordPuts(context) {
  const bodies = [];
  onVwsmRequest((method, path, body) => {
    if (method === "PUT" && path.endsWith("/granted-policies")) bodies.push(JSON.parse(body));
  });
  context.after(() => onVwsmRequest(null));
  return bodies;
}

test("vwsm sends the name of what it gives and takes, and the server accepts it", async (context) => {
  const { org, project, ben, group } = await withNames();
  const puts = recordPuts(context);
  /** The names in the last request, by the id they are for, of one of the four arrays. */
  const names = (list) => (puts.at(-1)[list] ?? []).filter((entry) => "expectedName" in entry).map((entry) => [entry.grantedId, entry.expectedName]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--member", ben.account.email.toUpperCase()]);
  assert.deepEqual(names("userGrantedPolicyRequests"), [[ben.id, ben.account.email]]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--group", "Developers", "--write"]);
  assert.deepEqual(names("groupGrantedPolicyRequests"), [[group, "Developers"]]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--member", ben.account.email, "--write"]);
  const { members, groups } = await org.access(project);
  assert.deepEqual([members, groups], [{ [ben.id]: "write" }, { [group]: "write" }]);

  await vwsmAdmin(alice, ["remove-access", org.id, project, "--group", "Developers"]);
  assert.deepEqual(names("groupRemovedPolicyRequests"), [[group, "Developers"]]);
  assert.equal(puts.at(-1).userRemovedPolicyRequests, undefined);
  await vwsmAdmin(alice, ["remove-access", org.id, project, "--member", ben.account.email.toUpperCase()]);
  assert.deepEqual(names("userRemovedPolicyRequests"), [[ben.id, ben.account.email]]);
  const after = await org.access(project);
  assert.deepEqual([after.members, after.groups, puts.length], [{}, {}, 5]);
});

// What is taken away is named too (Addition 18d)

/** `withNames`, with an entry for the member and one for the group, and one of another member which stays. */
async function withEntries() {
  const world = await withNames();
  const { org, project, ben, group } = world;
  const cara = await org.addMember("Cara");
  await org.setAccess(project, { members: { [ben.id]: "write", [cara.id]: "read" }, groups: { [group]: "read" } });
  return { ...world, cara, kept: { members: { [cara.id]: "read" }, groups: {} } };
}

test("a group which was renamed is not taken away, also not when another one has the name now", async () => {
  const { org, project, ben, group, cara, stored } = await withEntries();
  const [read] = await stored();
  await org.editGroup(group, { name: "Contractors" });
  await org.createGroup("Developers");
  const before = await stored();
  assert.equal(before[0].version, read.version);
  const without = { members: { [ben.id]: "write", [cara.id]: "read" } };
  await refused(org.setAccess(project, without, read.version, {}, { groups: { [group]: "Developers" } }), 409);
  await refused(org.takeAccess(project, { group }, "Developers"), 409);
  // A wrong email of a member is the same, and refuses the group with its right name too
  await refused(org.takeAccess(project, { member: ben.id }, cara.account.email), 409);
  await refused(org.setAccess(project, { members: { [cara.id]: "read" } }, undefined, {}, {
    members: { [ben.id]: cara.account.email }, groups: { [group]: "Contractors" },
  }), 409);
  assert.deepEqual(await stored(), before);
});

test("the right name takes it away, an email in any case", async () => {
  const { org, project, ben, group, kept } = await withEntries();
  await org.takeAccess(project, { group }, "Developers");
  await org.takeAccess(project, { member: ben.id }, ben.account.email.toUpperCase());
  const { members, groups } = await org.access(project);
  assert.deepEqual({ members, groups }, kept);
});

test("a member or group which was deleted meanwhile is a conflict", async () => {
  const { org, project, ben, group, cara, stored } = await withEntries();
  await org.deleteGroup(group);
  await org.removeMember(ben.id);
  const before = await stored();
  const access = { members: { [cara.id]: "read" } };
  await refused(org.setAccess(project, access, undefined, {}, { groups: { [group]: "Developers" } }), 409);
  await refused(org.setAccess(project, access, undefined, {}, { members: { [ben.id]: ben.account.email } }), 409);
  assert.deepEqual(await stored(), before);
});

test("what is taken away can't also be given, named twice or be more than 500 with the others", async () => {
  const { org, project, ben, group, stored } = await withEntries();
  const before = await stored();
  const path = `api/projects/${project}/granted-policies`;
  const given = (grantedId) => ({ grantedId, read: true, write: false });
  const taken = (grantedId, expectedName = "x") => ({ grantedId, expectedName });
  const put = (body) => alice.put(path, { userGrantedPolicyRequests: [], groupGrantedPolicyRequests: [], ...body });
  const email = ben.account.email;
  await refused(put({ userGrantedPolicyRequests: [given(ben.id)], userRemovedPolicyRequests: [taken(ben.id, email)] }), 400);
  await refused(put({ groupGrantedPolicyRequests: [given(group)], groupRemovedPolicyRequests: [taken(group, "Developers")] }), 400);
  await refused(put({ userRemovedPolicyRequests: [taken(ben.id, email), taken(ben.id, email)] }), 400);
  await refused(put({ groupRemovedPolicyRequests: [taken(group, "Developers"), taken(group, "Developers")] }), 400);
  const many = (entry, count) => Array.from({ length: count }, () => entry(randomUUID()));
  await refused(put({
    userGrantedPolicyRequests: many(given, 126), groupGrantedPolicyRequests: many(given, 125),
    userRemovedPolicyRequests: many(taken, 125), groupRemovedPolicyRequests: many(taken, 125),
  }), 400);
  // The name is required, whichever way the server says that
  await assert.rejects(put({ groupRemovedPolicyRequests: [{ grantedId: group }] }), ({ status }) => status === 400 || status === 422);
  assert.deepEqual(await stored(), before);
});

test("naming one without an entry is no error, if the name fits", async () => {
  const { org, project, ben, group, cara, kept } = await withEntries();
  await org.setAccess(project, kept);
  await org.setAccess(project, kept, undefined, {}, { members: { [ben.id]: ben.account.email }, groups: { [group]: "Developers" } });
  const { members, groups } = await org.access(project);
  assert.deepEqual({ members, groups }, kept);
  // The name still has to fit, and the id to be one of the organization
  await refused(org.setAccess(project, kept, undefined, {}, { members: { [ben.id]: cara.account.email } }), 409);
  await refused(org.setAccess(project, kept, undefined, {}, { groups: { [randomUUID()]: "Developers" } }), 409);
});

test("without the removed arrays what is left out is taken away as before", async () => {
  const { org, project, group, kept } = await withEntries();
  await org.editGroup(group, { name: "Renamed" });
  await org.setAccess(project, kept);
  const { members, groups } = await org.access(project);
  assert.deepEqual({ members, groups }, kept);
});

test("vwsm does not take away a group which is renamed before it writes, and no other one either", async (context) => {
  const { org, project, group, stored } = await withEntries();
  const before = await stored();
  let writes = 0;
  onVwsmRequest(async (method, path) => {
    if (method !== "PUT" || !path.endsWith("/granted-policies")) return;
    if (writes++) return;
    await org.editGroup(group, { name: "Contractors" });
    await org.createGroup("Developers");
  });
  context.after(() => onVwsmRequest(null));
  const { code, stderr } = await vwsmAdminResult(alice, ["remove-access", org.id, project, "--group", "Developers"]);
  assert.equal(code, 1, stderr);
  assert.match(stderr, /The members or groups changed meanwhile, nothing was changed/);
  assert.equal(writes, 1);
  assert.deepEqual(await stored(), before);
});

// Names which look the same

test("vwsm refuses a name which another group only looks like, and takes each one as list-access prints it", async () => {
  const { org, project, group } = await withNames();
  const composed = await org.createGroup("Zo\u00eb");
  const decomposed = await org.createGroup("Zoe\u0308");
  const blank = await org.createGroup("Developers\u2800");
  const groups = async () => (await org.access(project)).groups;
  for (const name of ["Developers", "Zo\u00eb", "Zoe\u0308"]) {
    const { code, stderr } = await vwsmAdminResult(alice, ["give-access", org.id, project, "--group", name]);
    assert.equal(code, 1, stderr);
    assert.match(stderr, /or one which looks the same/);
  }
  assert.deepEqual(await groups(), {});

  await vwsmAdmin(alice, ["give-access", org.id, project, "--group", "Developers\\u{2800}"]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--group", "\\u{44}evelopers", "--write"]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--group", "Zoe\\u{308}"]);
  await vwsmAdmin(alice, ["give-access", org.id, project, "--group", "\\u{5a}o\u00eb", "--write"]);
  assert.deepEqual(await groups(), { [blank]: "read", [group]: "write", [decomposed]: "read", [composed]: "write" });

  const listed = await vwsmAdmin(alice, ["list-access", org.id, project]);
  const printed = listed.trim().split("\n").map((line) => line.split("  ")[1]);
  assert.equal(new Set(printed).size, 4, listed);
  // Each printed name goes back as an argument, and names exactly one group: the one which then loses its entry
  const ids = [composed, decomposed, blank, group];
  for (const name of printed) {
    const before = Object.keys(await groups());
    await vwsmAdmin(alice, ["remove-access", org.id, project, "--group", name]);
    const left = Object.keys(await groups());
    assert.equal(left.length, before.length - 1, name);
    assert.ok(before.every((id) => ids.includes(id)));
  }
  assert.deepEqual(await groups(), {});
});

test("vwsm lists a name with codes when another group looks like it, also without an entry", async () => {
  const { org, project } = await withNames();
  const developers = await org.createGroup("Finance");
  await org.createGroup("Finance\u2800");
  await org.giveAccess(project, { group: developers });
  const [, printed] = (await vwsmAdmin(alice, ["list-access", org.id, project])).trim().split("  ");
  assert.match(printed, /\\u\{/);
  await vwsmAdmin(alice, ["remove-access", org.id, project, "--group", printed]);
  assert.deepEqual((await org.access(project)).groups, {});
});

// The ordinary event log of the organization, which a Custom member may be allowed to read

/** The types of Secrets Manager events, and what they say about who and what. */
const SECRETS_MANAGER = (type) => type >= 2100 && type < 2400;
const SM_IDS = ["secretId", "projectId", "serviceAccountId"];

test("the ordinary event routes give nothing of the Secrets Manager to somebody who is not Owner or Admin", async () => {
  const { org, projects, secrets } = await setUp("web");
  const entry = await alice.createEntry("Router", { org, password: "before" });
  await org.connect(secrets.web, entry);
  const machine = await org.createMachine("Rotator", { [projects.web]: "write" }, true);
  const token = await org.createToken(machine, "ci");
  await vwsm(token, ["secret", "edit", secrets.web, "--value"], "after");
  const auditor = await org.addMember("Audrey");
  await alice.put(`api/organizations/${org.id}/users/${auditor.id}`, { type: 4, collections: [], groups: [], permissions: { accessEventLogs: true } });

  const day = 86_400_000;
  const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
  for (const path of [`api/organizations/${org.id}/events`, `api/ciphers/${entry.id}/events`]) {
    const read = async (account) => (await account.get(`${path}?${range}`)).data;
    const [all, seen] = [await read(alice), await read(auditor.account)];
    // The machine account changed the entry, which is an event of the password manager
    assert.ok(all.some(({ serviceAccountId }) => serviceAccountId === machine), path);
    assert.ok(seen.length > 0, path);
    assert.deepEqual(seen.filter(({ type }) => SECRETS_MANAGER(type)), [], path);
    for (const id of SM_IDS) assert.deepEqual(seen.filter((event) => event[id]), [], `${path} ${id}`);
  }
});

// Apps sync again when the revision date of their account changes, and the server tells the open ones

/** Counts the SyncVault messages which the server sends to this account. */
async function notifications(account) {
  const socket = new WebSocket(`${SERVER.replace(/^http/, "ws")}/notifications/hub?access_token=${account.bearer}`);
  socket.binaryType = "arraybuffer";
  // The type of a message, as MessagePack writes `"Type": 5`
  const syncVault = Buffer.from([0xa4, ...Buffer.from("Type"), 5]);
  let count = 0;
  // The server answers the choice of the protocol with `{}`, and then this window hears what changes
  const { promise: ready, resolve: isReady } = Promise.withResolvers();
  socket.addEventListener("message", ({ data }) => {
    const message = Buffer.from(data);
    if (typeof data === "string" ? data === "{}\x1e" : message.equals(Buffer.from("{}\x1e"))) isReady();
    if (message.includes(syncVault)) count += 1;
  });
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve);
    socket.addEventListener("error", () => reject(new Error("No connection to the notifications")));
  });
  socket.send('{"protocol":"messagepack","version":1}\x1e');
  await Promise.race([ready, sleep(5_000).then(() => assert.fail("The notifications do not answer"))]);
  return {
    /** Runs `change`, and returns once the account has a newer revision date and got a SyncVault after it. */
    async expect(change) {
      const [revision, before] = [await account.revisionDate(), count];
      await sleep(10);
      await change();
      for (let i = 0; count === before || (await account.revisionDate()) === revision; i++) {
        assert.ok(i < 50, `${account.name}: ${count - before} SyncVault, revision ${revision}`);
        await sleep(100);
      }
    },
    close: () => socket.close(),
  };
}

test("members sync again when an entry of their group changes, and when a project with entries is deleted", async (context) => {
  const { org, projects } = await setUp("web", "api");
  const direct = await org.addMember("Dina");
  const grouped = await org.addMember("Gus");
  const group = await org.createGroup("Developers", [grouped.id]);
  await org.giveAccess(projects.api, { member: direct.id });
  const [dina, gus] = [await notifications(direct.account), await notifications(grouped.account)];
  context.after(() => [dina, gus].forEach((each) => each.close()));

  for (const level of ["read", "write"]) await gus.expect(() => org.giveAccess(projects.web, { group }, level));
  await gus.expect(() => org.takeAccess(projects.web, { group }));
  // Waited for, so that its message can not pass for the one of the deletion
  await gus.expect(() => org.giveAccess(projects.api, { group }));
  await gus.expect(() => dina.expect(() => alice.post("api/projects/delete", [projects.api])));
});
