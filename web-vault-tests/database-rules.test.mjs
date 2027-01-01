// What a database could decide differently from SQLite: whether ids and names which differ only in case or accents are
// the same, and how precise its times are. Only the API, without a page. The server needs ORG_GROUPS_ENABLED.

import assert from "node:assert/strict";
import test from "node:test";
import { encrypt, signUp } from "./helpers.mjs";
import { asMachine, status } from "./race.mjs";

const alice = await signUp("Alice", { orgs: [] });
const upper = (id) => id.toUpperCase();
// MariaDB too. There the history of an entry is a TEXT of at most 65 535 bytes.
const isMysql = (process.env.DATABASE_URL ?? "").startsWith("mysql:");

/** 200 with no item done, or the refusal. A server error or a change fails. */
async function nothing(what, request) {
  try {
    const answer = await request();
    for (const item of answer?.data ?? []) assert.ok(item.error, `${what}: done`);
    return 200;
  } catch (error) {
    if (![400, 404, 422].includes(error.status)) throw error;
    return error.status;
  }
}

test("ids in upper case: never a server error, never a second entry, nothing changes", async () => {
  const org = await alice.createOrg("Upper case");
  const [project, other] = [await org.createProject("web"), await org.createProject("other")];
  const id = await org.createSecret(project, "KEY", "first");
  await org.editSecret(id, { value: "second" });
  const [version] = await org.versions(id);
  const trashed = await org.createSecret(project, "TRASHED", "x");
  await org.deleteSecret(trashed);
  const { secrets } = await alice.get(`api/secrets/${org.id}/trash`);
  const [{ revisionDate }] = secrets;
  const machine = await org.createMachine("ci", { [project]: "write" });
  await org.createToken(machine, "ci");
  const { data: tokens } = await alice.get(`api/service-accounts/${machine}/access-tokens`);
  const ben = await org.addMember("Ben");
  const group = await org.createGroup("Team");
  await org.setAccess(project, { members: { [ben.id]: "read" }, groups: { [group]: "read" } });
  const entry = await alice.createEntry("Database", { org, password: "p" });
  const { revisionDate: cipherRevisionDate } = await alice.get(entry.path());

  const stored = async () => ({
    projects: await org.projects(),
    secrets: (await org.listSecrets()).map(({ id, revisionDate, projects }) => [id, revisionDate, projects.map(({ id }) => id)]).sort(),
    link: await org.link(id),
    trash: await org.trash(),
    history: await org.history(id),
    machines: await org.machines(),
    access: await org.access(project),
  });
  const before = await stored();

  const grant = (grantedId) => ({ grantedId, read: true, write: true });
  const sealed = org.seal("upper");
  const link = { cipherId: upper(entry.id), field: "password", fieldName: null, cipherRevisionDate };
  const secret = (projectIds) => ({ key: sealed, value: sealed, note: sealed, projectIds });
  const requests = [
    ["GET", `api/secrets/${upper(id)}`],
    ["GET", `api/secrets/${upper(id)}/versions`],
    ["GET", `api/projects/${upper(project)}/secrets`],
    ["GET", `api/projects/${upper(project)}/granted-policies`],
    ["GET", `api/service-accounts/${upper(machine)}/granted-policies`],
    ["GET", `api/service-accounts/${upper(machine)}/access-tokens`],
    ["POST", `api/organizations/${upper(org.id)}/projects`, { name: sealed }],
    ["PUT", `api/projects/${upper(project)}`, { name: sealed }],
    ["POST", `api/organizations/${upper(org.id)}/secrets`, secret([project])],
    ["POST", `api/organizations/${org.id}/secrets`, secret([upper(project)])],
    ["PUT", `api/secrets/${upper(id)}`, { value: sealed }],
    ["PUT", `api/secrets/${id}`, { projectIds: [upper(other)] }],
    ["PUT", `api/secrets/${id}`, { value: sealed, link }],
    ["PUT", `api/secrets/${upper(id)}/versions/restore`, { versionId: version.id }],
    ["PUT", `api/secrets/${id}/versions/restore`, { versionId: upper(version.id) }],
    ["POST", `api/secrets/${org.id}/trash/restore`, [upper(trashed)]],
    ["POST", `api/secrets/${org.id}/trash/empty`, [{ id: upper(trashed), revisionDate }]],
    ["POST", "api/secrets/delete", [upper(id)]],
    ["POST", "api/projects/delete", [upper(other)]],
    ["POST", "api/service-accounts/delete", [upper(machine)]],
    ["POST", `api/organizations/${org.id}/service-accounts`, { name: sealed, projectGrantedPolicyRequests: [grant(upper(project))] }],
    ["PUT", `api/service-accounts/${upper(machine)}`, { name: sealed }],
    ["PUT", `api/service-accounts/${machine}/granted-policies`, { projectGrantedPolicyRequests: [grant(upper(other))] }],
    ["PUT", `api/service-accounts/${upper(machine)}/granted-policies`, { projectGrantedPolicyRequests: [] }],
    ["POST", `api/service-accounts/${upper(machine)}/access-tokens`, { name: sealed, encryptedPayload: sealed, key: sealed, expireAt: null }],
    ["POST", `api/service-accounts/${machine}/access-tokens/revoke`, { ids: [upper(tokens[0].id)] }],
    ["PUT", `api/projects/${upper(project)}/granted-policies`, { userGrantedPolicyRequests: [], groupGrantedPolicyRequests: [] }],
    ["PUT", `api/projects/${project}/granted-policies`, { userGrantedPolicyRequests: [grant(upper(ben.id))], groupGrantedPolicyRequests: [] }],
    ["PUT", `api/projects/${project}/granted-policies`, { userGrantedPolicyRequests: [], groupGrantedPolicyRequests: [grant(upper(group))] }],
    ["PUT", `api/projects/${project}/granted-policies`, { userGrantedPolicyRequests: [grant(ben.id), grant(upper(ben.id))], groupGrantedPolicyRequests: [] }],
  ];
  const wrong = [];
  for (const [method, path, json] of requests) {
    const what = `${method} ${path} ${JSON.stringify(json)?.slice(0, 80)}`;
    await nothing(what, () => alice.call(method, path, json)).then(
      // Nothing is read by such an id
      (answered) => method === "GET" && answered !== 404 && wrong.push(`${what}: ${answered}`),
      (error) => wrong.push(`${what}: ${error.message.slice(0, 200)}`),
    );
  }
  assert.deepEqual(wrong, []);
  assert.deepEqual(await stored(), before);
});

test("projects and groups whose names differ only in case or accents stay apart", async () => {
  const org = await alice.createOrg("Names");
  const names = ["web", "Web", "wéb"];
  const projects = [];
  for (const name of names) projects.push(await org.createProject(name));
  const groups = [];
  for (const name of names) groups.push(await org.createGroup(name));
  assert.deepEqual(await org.projects(), [...names].sort());
  const entries = { [groups[0]]: "read", [groups[1]]: "write", [groups[2]]: "read" };
  await org.setAccess(projects[0], { groups: entries });
  assert.deepEqual((await org.access(projects[0])).groups, entries);
  // The name of another one of them is not the name of this group
  for (const [n, group] of groups.entries()) {
    for (const name of names.filter((_, other) => other !== n)) {
      assert.notEqual(await status(org.takeAccess(projects[0], { group }, name), 400, 404, 409), 200, `${names[n]} taken as ${name}`);
    }
  }
  assert.deepEqual((await org.access(projects[0])).groups, entries);
  await org.takeAccess(projects[0], { group: groups[1] }, names[1]);
  assert.deepEqual((await org.access(projects[0])).groups, { [groups[0]]: "read", [groups[2]]: "read" });
});

test("two changes within one second: the second with the old revision gets 409", async () => {
  const org = await alice.createOrg("One second");
  const project = await org.createProject("web");
  const id = await org.createSecret(project, "KEY", "start");
  const ben = await org.addMember("Ben");
  for (let i = 0; i < 40; i++) {
    const { revisionDate } = await org.secretJson(id);
    const change = (value) => org.editSecret(id, { value, raw: { lastKnownRevisionDate: revisionDate } });
    await change(`first-${i}`);
    assert.equal(await status(change(`second-${i}`), 409), 409, `round ${i}`);
    assert.equal((await org.secret(id)).value, `first-${i}`, `round ${i}`);

    await org.setAccess(project);
    const { version } = await org.access(project);
    await org.setAccess(project, { members: { [ben.id]: "read" } }, version);
    assert.equal(await status(org.setAccess(project, { members: { [ben.id]: "write" } }, version), 409), 409, `round ${i}`);
  }
});

/** A secret connected to the password of an entry, and what a machine does to change both. */
async function connectedEntry(password, { history = [], bare = false } = {}) {
  const org = await alice.createOrg("History");
  const project = await org.createProject("web");
  const id = await org.createSecret(project, "KEY", "start");
  const entry = await alice.createEntry("Database", { org, password: bare ? "short" : password, history });
  if (bare) {
    // Without the other fields of a login, which the server would store as `null` next to the password
    const { organizationId, revisionDate } = await alice.get(entry.path());
    const cipher = { ...entry.seal({ name: "Database" }), login: { password: encrypt(entry.key, password) } };
    await alice.put(entry.path(), { ...cipher, organizationId, lastKnownRevisionDate: revisionDate });
  }
  const { revisionDate } = await alice.get(entry.path());
  // Not `org.connect`: the value of a secret can't be as long as these passwords
  const link = { cipherId: entry.id, field: "password", fieldName: null, cipherRevisionDate: revisionDate };
  await org.editSecret(id, { value: "start", raw: { link } });
  const machine = await org.createMachine("ci", { [project]: "write" }, true);
  const session = await asMachine(await org.createToken(machine, "ci"));
  const raw = { vaultPassword: { password: encrypt(entry.key, "new"), lastKnownRevisionDate: revisionDate } };
  const change = () => org.as(session).editSecret(id, { value: "new", raw });
  const read = async () => {
    const { password, history } = await entry.read();
    return [password, ...history.map((old) => old.password)];
  };
  return { org, id, change, read };
}

test("a history which would not fit on MySQL loses its oldest entries", async () => {
  const [password, newer, oldest] = ["a", "b", "c"].map((letter) => letter.repeat(18_000));
  const date = new Date().toISOString();
  const { change, read } = await connectedEntry(password, { history: [{ password: newer, date }, { password: oldest, date }] });
  assert.equal((await change()).vaultEntryChanged, true);
  assert.deepEqual(await read(), isMysql ? ["new", password, newer] : ["new", password, newer, oldest]);
});

test("an old password which alone would not fit into the history on MySQL: 400, and nothing changes", async () => {
  // Encrypted it still fits into the data of the entry, and no longer into the history with its date
  const password = "a".repeat(49_060);
  const { org, id, change, read } = await connectedEntry(password, { bare: true });
  if (!isMysql) {
    assert.equal((await change()).vaultEntryChanged, true);
    assert.deepEqual(await read(), ["new", password]);
    return;
  }
  await assert.rejects(change(), (error) => error.status === 400 && /does not fit into the history/.test(error.message));
  assert.deepEqual(await read(), [password]);
  assert.equal((await org.secret(id)).value, "start");
});
