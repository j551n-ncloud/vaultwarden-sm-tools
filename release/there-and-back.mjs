// Goes from the official image to ours and back again, with the same data folder. See README.md.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

for (const name of ["IMAGE", "OFFICIAL"]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
const { IMAGE: ours, OFFICIAL: official, PORT: port = "8389", PLATFORM: platform = "linux/amd64" } = process.env;
const server = `http://127.0.0.1:${port}`;
process.env.SM_SERVER = server;
// The server repository, which is next to this one without the setting
const serverRepo = process.env.SERVER_REPO || join(import.meta.dirname, "../../vaultwarden-sm");
const { signUp } = await import("../web-vault-tests/helpers.mjs");

// The migrations only ours has, the newest first, which is also the order to remove them in
const MIGRATIONS = [
  ["20270102120000", "2027-01-02-120000_add_secrets_manager_member_access"],
  ["20270101120000", "2027-01-01-120000_add_secrets_manager_person_access"],
  ["20261231120000", "2026-12-31-120000_add_secrets_manager"],
];
const folder = mkdtempSync(join(tmpdir(), "there-and-back-"));
let data = join(folder, "data");
mkdirSync(data);
const container = `smtest-there-and-back-${process.pid}`;
// The log of each run of a container, kept if something fails
const logs = mkdtempSync(join(tmpdir(), "there-and-back-logs-"));
let runs = 0;
let running;
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

async function start(image) {
  const settings = {
    DOMAIN: server, SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", ORG_GROUPS_ENABLED: "true", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
    SM_LOGIN_RATELIMIT_MAX_BURST: "1000", SM_LOGIN_RATELIMIT_SECONDS: "1",
    UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
  };
  const env = Object.entries(settings).flatMap(([name, value]) => ["-e", `${name}=${value}`]);
  // As this user, who has to read the files afterwards
  const user = `${process.getuid()}:${process.getgid()}`;
  running = image;
  docker("run", "-d", "--name", container, "--platform", platform, "--user", user, "-p", `127.0.0.1:${port}:80`, "-v", `${data}:/data`, ...env, image);
  for (let i = 0; ; i++) {
    if (await fetch(`${server}/alive`).then(({ ok }) => ok, () => false)) return;
    assert.ok(i < 300, `${image} doesn't start:\n${docker("logs", container)}`);
    await sleep(200);
  }
}

/** What the server logs when it refuses a read of a secret, as `get_secret` of the server words it. */
const DENIED = /\[ERROR\] Resource not found\.\. Secret doesn't exist, or no access to it$/;

/** What else the server logs when it refuses something for an organization which is off. */
const OFF = /\[ERROR\] (Resource not found\.\. The Secrets Manager is off for the organization|Invalid access token\. Unknown client_id\. IP: [\da-f.:]+)$/;

/**
 * `denied` is how many reads of a secret the server must have refused, which it logs as errors. `off` is how many other
 * refusals of an organization which is off.
 */
function stop({ denied = 0, off = 0 } = {}) {
  docker("stop", container);
  const log = execFileSync("sh", ["-c", `docker logs ${container} 2>&1`], { encoding: "utf8" });
  docker("rm", container);
  const file = join(logs, `${++runs}-${running.replaceAll(/[^\w.-]/g, "_")}.log`);
  writeFileSync(file, log);
  const lines = log.split("\n").map((line) => line.trimEnd());
  const errors = lines.filter((line) => /panicked|\[ERROR\]/.test(line));
  const expected = errors.filter((line) => DENIED.test(line));
  const others = errors.filter((line) => !DENIED.test(line) && !(off && OFF.test(line)));
  const where = `Log of run ${runs}, ${running}: ${file}`;
  assert.ok(others.length === 0, `The server logged errors which are not expected:\n${others.join("\n")}\n${where}`);
  const found = lines.filter((line) => DENIED.test(line) || /=> 404 /.test(line));
  assert.equal(errors.filter((line) => OFF.test(line)).length, off, `Refusals for an organization which is off. ${where}`);
  assert.ok(
    expected.length === denied,
    `The server logged ${expected.length} refused reads of a secret, expected ${denied}. Refusals and 404 answers:\n${found.join("\n") || "none"}\n${where}`,
  );
}

// Set once the last step has passed
let passed = false;

after(() => {
  execFileSync("docker", ["rm", "-f", container], { stdio: "ignore" });
  rmSync(folder, { recursive: true, force: true });
  if (passed) rmSync(logs, { recursive: true, force: true });
  else console.error(`The server logs are in ${logs}`);
});

/**
 * Works on a copy of the data folder from now on, and returns the folder. Docker Desktop and OrbStack run containers in
 * a virtual machine, and SQLite there can't open a database any more which was opened from outside.
 */
function copyOf(source) {
  data = mkdtempSync(join(folder, "data-"));
  cpSync(source, data, { recursive: true });
  return data;
}

/** All rows of the tables which only ours has. */
function ourRows() {
  copyOf(data);
  const database = new DatabaseSync(join(data, "db.sqlite3"));
  try {
    const tables = database.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'sm\\_%' ESCAPE '\\' ORDER BY name").all();
    return Object.fromEntries(tables.map(({ name }) => [name, database.prepare(`SELECT * FROM "${name}"`).all().map((row) => JSON.stringify(row)).sort()]));
  } finally {
    database.close();
  }
}

/** All rows of the tables which the official version has, without the columns which only ours has. */
function rows() {
  copyOf(data);
  const database = new DatabaseSync(join(data, "db.sqlite3"));
  try {
    assert.deepEqual(database.prepare("PRAGMA integrity_check").all().map((row) => ({ ...row })), [{ integrity_check: "ok" }]);
    assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
    const tables = database.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sm\\_%' ESCAPE '\\' ORDER BY name").all();
    return Object.fromEntries(
      tables.map(({ name }) => {
        const content = database.prepare(`SELECT * FROM "${name}"`).all().map(({ secret_uuid, project_uuid, service_account_uuid, ...row }) => JSON.stringify(row));
        return [name, content.sort()];
      }),
    );
  } finally {
    database.close();
  }
}

function withoutMigration({ __diesel_schema_migrations: migrations, ...others }) {
  const official = migrations.map((row) => JSON.parse(row).version).filter((version) => MIGRATIONS.every(([ours]) => ours !== version));
  return { ...others, migrations: official };
}

/** The tables of the official version which a foreign key of ours names: only those of the released migration. */
function officialForeignKeys() {
  const tables = query("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'sm\\_%' ESCAPE '\\'");
  assert.ok(tables.length > 0, "no tables of ours");
  return tables
    .flatMap(({ name }) => query(`PRAGMA foreign_key_list(${name})`).filter((key) => !key.table.startsWith("sm_")).map((key) => `${name}.${key.from} ${key.table}`))
    .sort();
}

/** One query on a copy of the database, see `copyOf`. */
function query(sql, ...values) {
  copyOf(data);
  const database = new DatabaseSync(join(data, "db.sqlite3"));
  try {
    return database.prepare(sql).all(...values).map((row) => ({ ...row }));
  } finally {
    database.close();
  }
}

/** How many entries of members and of groups have one of these ids. */
function entries(memberIds, groupIds) {
  const count = (table, column, ids) =>
    query(`SELECT count(*) AS n FROM ${table} WHERE ${column} IN (${ids.map(() => "?").join()})`, ...ids)[0].n;
  return [count("sm_user_access_policies", "member_uuid", memberIds), count("sm_group_access_policies", "group_uuid", groupIds)];
}

/** What a member reads: the names of the projects, and the values of these secrets or the status which refused them. */
async function sees(member, secretIds) {
  await member.account.login();
  const values = [];
  for (const id of secretIds) values.push(await member.org.secret(id).then(({ value }) => value, (error) => error.status));
  return { projects: await member.org.projects(), values, secretsManager: await member.account.secretsManager(member.org) };
}

const vwsm = (token, args, input = "") =>
  execFileSync(process.env.VWSM ?? "vwsm", args, { env: { VWSM_SERVER: server, VWSM_ACCESS_TOKEN: token }, input, encoding: "utf8" }).trim();

/** What our own version sets up in an organization, for the entry of it. */
async function useSecrets(org, entry) {
  const project = await org.createProject("web");
  const secret = await org.createSecret(project, "PASSWORD", "x");
  await org.connect(secret, entry);
  const token = await org.createToken(await org.createMachine("ci", { [project]: "write" }, true), "ci");
  return { secret, token };
}

test("To our version and back again", async (t) => {
  let backup, before, homelab, deleted, account, database, mail, trash, secrets;
  // The organization which is switched off
  let resting, restingEntry, kept;
  // Members of homelab, their groups, and for each one a project of its own with one secret
  let ben, cara, dan, erin, fred, leaves, stays, gone, goneOwner;
  // An Admin of homelab, whose own entry gets connected and then shared, and who is removed by the official version
  let carl, handedOver;
  const own = {};
  // Each step needs what the ones before it have done
  let failed = false;
  const step = (name, run) =>
    t.test(name, { skip: failed }, async () => {
      failed = true;
      await run();
      failed = false;
    });

  await step("Data of the official version, and a backup", async () => {
    await start(official);
    // The official version has no switch
    account = await signUp("Anna", { orgs: ["Homelab", "Deleted later", "Resting"], secretsManager: false });
    [homelab, deleted, resting] = account.orgs;
    restingEntry = await account.createEntry("Resting", { org: resting, username: "app", password: "resting" });
    // Confirmed Users. Fred deletes the own account later
    const members = [];
    for (const name of ["Ben", "Cara", "Dan", "Erin", "Fred"]) members.push(await homelab.addMember(name));
    [ben, cara, dan, erin, fred] = members;
    carl = await homelab.addMember("Carl", { type: 1 });
    leaves = await homelab.createGroup("Leaves", [cara.id]);
    stays = await homelab.createGroup("Stays", [erin.id]);
    database = await account.createEntry("Database", { org: homelab, username: "app", password: "first", notes: "a note", fields: { token: "one" } });
    trash = await account.createEntry("Old", { org: homelab, password: "old" });
    mail = await account.createEntry("Mail", { password: "private", reprompt: true });
    await account.createEntry("Other", { org: deleted, password: "other" });
    stop();
    backup = data;
    before = rows();
  });

  await step("Ours doesn't change anything when it starts", async () => {
    await start(ours);
    stop();
    assert.deepEqual(withoutMigration(rows()), withoutMigration(before));
    assert.deepEqual(officialForeignKeys(), [
      "sm_projects.org_uuid organizations",
      "sm_secret_links.cipher_uuid ciphers",
      "sm_secrets.org_uuid organizations",
      "sm_service_accounts.org_uuid organizations",
    ]);
  });

  await step("Ours can be used", async () => {
    await start(ours);
    await account.login();
    // The organizations of the official version are off
    for (const org of [homelab, deleted, resting]) {
      assert.deepEqual(await org.secretsManagerSwitch(), { enabled: false });
      await org.switchSecretsManager(true);
    }
    kept = await useSecrets(resting, restingEntry);
    // One of each other kind of data, which switching off has to keep: history, trash, access of a member and a group
    const restingProject = await resting.projectId("web");
    const old = await resting.createSecret(restingProject, "OLD", "first");
    await resting.editSecret(old, { value: "second" });
    assert.equal(await resting.deleteSecret(await resting.createSecret(restingProject, "TRASHED", "x")), null);
    const guest = await resting.addMember("Gina");
    await resting.giveAccess(restingProject, { member: guest.id });
    await resting.giveAccess(restingProject, { group: await resting.createGroup("Guests", [guest.id]) });
    secrets = await useSecrets(homelab, database);
    await carl.account.login();
    handedOver = await carl.account.createEntry("Router", { password: "router" });
    secrets.shared = await carl.org.createSecret(await homelab.projectId("web"), "ROUTER", "x");
    await carl.org.connect(secrets.shared, handedOver);
    await handedOver.share(homelab, account);
    assert.equal(await homelab.linkState(secrets.shared), "synced");
    // Connected to an entry of the own vault of the Owner
    own.personal = await homelab.createSecret(null, "MAIL", "x");
    await homelab.connect(own.personal, mail);
    await homelab.connect(await homelab.createSecret(null, "OLD", "x"), trash);
    await useSecrets(deleted, await account.createEntry("Another", { org: deleted, password: "another" }));
    for (const name of ["ben", "cara", "dan", "erin", "fred"]) {
      const project = await homelab.createProject(name);
      own[name] = { project, secret: await homelab.createSecret(project, name.toUpperCase(), `for ${name}`) };
    }
    // The official image knows no check box for the Secrets Manager, so who was invited there starts without it
    for (const member of [ben, cara, dan, erin, fred]) {
      assert.equal(await homelab.allowed(member.id), false, "allowed without the box");
      await homelab.allow(member.id, true);
    }
    await homelab.giveAccess(own.ben.project, { member: ben.id }, "write");
    await homelab.giveAccess(own.cara.project, { group: leaves });
    await homelab.giveAccess(own.dan.project, { member: dan.id });
    await homelab.giveAccess(own.erin.project, { group: stays }, "write");
    await homelab.giveAccess(own.fred.project, { member: fred.id });
    // Deleting the organization has to take these with it
    const [{ id: ownerId }] = (await account.get(`api/organizations/${deleted.id}/users`)).data;
    const [{ id: projectId }] = (await account.get(`api/organizations/${deleted.id}/projects`)).data;
    [goneOwner, gone] = [ownerId, await deleted.createGroup("Gone")];
    await deleted.setAccess(projectId, { members: { [goneOwner]: "read" }, groups: { [gone]: "read" } });
    // So that "nothing" afterwards means something
    for (const [member, name] of [[ben, "ben"], [cara, "cara"], [dan, "dan"], [erin, "erin"], [fred, "fred"]]) {
      assert.deepEqual(await sees(member, [own[name].secret]), { projects: [name], values: [`for ${name}`], secretsManager: true });
    }
    vwsm(secrets.token, ["secret", "edit", secrets.secret, "--value"], "second");
    assert.equal((await database.read()).password, "second");
    stop();
    rows();
    // They are there, so that "gone" after the organization is deleted means something
    assert.deepEqual(entries([goneOwner], [gone]), [1, 1]);
  });

  await step("An organization which is off keeps its data, and the password manager works", async () => {
    const read = () => vwsm(kept.token, ["secret", "get", kept.secret]);
    await start(ours);
    await account.login();
    // First on, so that the refusals afterwards mean something
    assert.equal(read(), "resting");
    assert.deepEqual([await resting.projects(), await account.secretsManager(resting)], [["web"], true]);
    const machines = await resting.machines();
    stop();
    // There is something of each kind in this organization, not only somewhere
    const secretsOfIt = `secret_uuid IN (SELECT uuid FROM sm_secrets WHERE org_uuid = '${resting.id}')`;
    const projectsOfIt = `project_uuid IN (SELECT uuid FROM sm_projects WHERE org_uuid = '${resting.id}')`;
    const machinesOfIt = `service_account_uuid IN (SELECT uuid FROM sm_service_accounts WHERE org_uuid = '${resting.id}')`;
    for (const [table, where] of [
      ["sm_projects", `org_uuid = '${resting.id}'`], ["sm_secrets", `org_uuid = '${resting.id}'`],
      ["sm_secrets", `org_uuid = '${resting.id}' AND deleted_at IS NOT NULL`], ["sm_secret_versions", secretsOfIt],
      ["sm_secret_links", secretsOfIt], ["sm_service_accounts", `org_uuid = '${resting.id}'`],
      ["sm_access_tokens", machinesOfIt], ["sm_access_policies", machinesOfIt],
      ["sm_user_access_policies", projectsOfIt], ["sm_group_access_policies", projectsOfIt],
    ]) {
      assert.ok(query(`SELECT count(*) AS n FROM ${table} WHERE ${where}`)[0].n > 0, `${table} WHERE ${where}`);
    }
    // Everything as it is right before, and right after switching off. Only the switch itself may change
    const switchedOn = ourRows();
    const { ciphers } = rows();
    await start(ours);
    await account.login();
    await resting.switchSecretsManager(false);
    stop();
    const stored = ourRows();
    const ofSwitch = (all) => all.sm_organizations.map((row) => JSON.parse(row));
    const others = (all) => ofSwitch(all).filter(({ org_uuid }) => org_uuid !== resting.id);
    assert.deepEqual({ ...stored, sm_organizations: [] }, { ...switchedOn, sm_organizations: [] }, "lost or changed by switching off");
    assert.deepEqual(others(stored), others(switchedOn));
    assert.deepEqual([switchedOn, stored].map((all) => ofSwitch(all).find(({ org_uuid }) => org_uuid === resting.id).enabled), [1, 0]);
    assert.deepEqual(rows().ciphers, ciphers);
    let password = "resting";
    for (const image of [ours, official, ours]) {
      await start(image);
      await account.login();
      if (image === ours) {
        assert.equal(await account.secretsManager(resting), false);
        for (const path of [`api/organizations/${resting.id}/projects`, `api/secrets/${kept.secret}`]) {
          await assert.rejects(account.get(path), { status: 404 }, path);
        }
        assert.throws(read, /400 Invalid access token/);
      }
      assert.equal((await restingEntry.read()).password, password);
      password = `${password}, changed`;
      await restingEntry.edit({ password });
      assert.equal((await restingEntry.read()).password, password);
      stop(image === ours ? { denied: 1, off: 2 } : {});
      assert.deepEqual(ourRows(), stored);
      rows();
    }
    await start(ours);
    await account.login();
    await resting.switchSecretsManager(true);
    assert.deepEqual([await resting.projects(), await resting.machines()], [["web"], machines]);
    assert.equal(read(), password);
    stop();
  });

  await step("Back on the official version, everything of the vault is there", async () => {
    await start(official);
    await account.login();
    await fred.account.login();
    const { username, password, notes, fields, history } = await database.read();
    assert.deepEqual({ username, password, notes, fields }, { username: "app", password: "second", notes: "a note", fields: { token: "one" } });
    assert.deepEqual(history.map((old) => old.password), ["first"]);
    assert.equal((await mail.read()).password, "private");
    // The tables of our version are still there and refer to all of these
    await trash.delete();
    await database.edit({ password: "third" });
    await account.call("DELETE", `api/organizations/${deleted.id}`, { masterPasswordHash: account.passwordHash });
    // The role of Dan changes and back, and the group which stays gets another name
    // Each change is read back, otherwise a request which is ignored would pass
    for (const type of [1, 2]) {
      await homelab.setRole(dan.id, type);
      assert.equal((await account.get(`api/organizations/${homelab.id}/users/${dan.id}`)).type, type);
    }
    await homelab.editGroup(stays, { name: "Stays renamed" });
    assert.equal((await account.get(`api/organizations/${homelab.id}/groups/${stays}/details`)).name, "Stays renamed");
    await homelab.removeMember(ben.id);
    // The entry which this Admin shared stays with the organization
    await homelab.removeMember(carl.id);
    await homelab.deleteGroup(leaves);
    await fred.account.post("api/accounts/delete", { masterPasswordHash: fred.account.passwordHash });
    const day = 86_400_000;
    const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
    assert.ok((await account.get(`api/organizations/${homelab.id}/events?${range}`)).data.length > 0);
    stop();
    rows();
    // The official version deleted all of this while rows of ours referred to it, and it knows nothing of those
    assert.deepEqual(entries([ben.id, fred.id], [leaves]), [2, 1]);
    assert.deepEqual(query("SELECT count(*) AS n FROM sm_organizations WHERE org_uuid = ?", deleted.id), [{ n: 1 }]);
  });

  await step("Ours continues where it was, with what was changed meanwhile", async () => {
    await start(ours);
    await account.login();
    assert.equal(await homelab.linkState(secrets.secret), "vaultChanged");
    assert.equal(await homelab.linkState(own.personal), "synced");
    assert.equal(vwsm(secrets.token, ["secret", "get", secrets.secret]), "third");
    assert.equal(await homelab.linkState(secrets.shared), "synced", "the entry which was shared");
    await handedOver.edit({ password: "router, new" });
    assert.equal(vwsm(secrets.token, ["secret", "get", secrets.shared]), "router, new", "the entry which was shared");
    assert.equal(await homelab.link(await homelab.secretId("OLD")), null);

    assert.deepEqual(await sees(dan, [own.dan.secret, own.ben.secret]), { projects: ["dan"], values: ["for dan", 404], secretsManager: true }, "what Dan sees");
    assert.deepEqual(await sees(erin, [own.erin.secret]), { projects: ["erin"], values: ["for erin"], secretsManager: true }, "what Erin sees");
    await erin.org.editSecret(own.erin.secret, { value: "still writes" });
    assert.equal((await homelab.secret(own.erin.secret)).value, "still writes");
    for (const [member, name] of [[ben, "ben"], [cara, "cara"]]) {
      assert.deepEqual(await sees(member, [own[name].secret]), { projects: [], values: [404], secretsManager: false }, `what ${name} sees`);
    }
    for (const name of ["ben", "cara", "fred"]) {
      const { members, groups } = await homelab.access(own[name].project);
      assert.deepEqual([members, groups], [{}, {}], name);
    }
    // Dan reads the one of Ben, and Ben and Cara their old ones
    stop({ denied: 3 });
    rows();
    assert.deepEqual(entries([ben.id, fred.id], [leaves]), [0, 0]);
    assert.deepEqual(entries([dan.id], [stays]), [1, 1]);
    // Nothing of the deleted organization
    assert.deepEqual(query("SELECT count(*) AS n FROM sm_organizations WHERE org_uuid = ?", deleted.id), [{ n: 0 }]);
    // Of Dan and of the group which stays, and one of each in the organization which was switched off
    assert.deepEqual(query("SELECT count(*) AS n FROM sm_user_access_policies"), [{ n: 2 }]);
    assert.deepEqual(query("SELECT count(*) AS n FROM sm_group_access_policies"), [{ n: 2 }]);
  });

  await step("The command of the README removes the tables of our version", async () => {
    const official = Object.entries(withoutMigration(rows()));
    // As the README says: the three files under these names next to the data folder, and then the command itself
    const work = mkdtempSync(join(folder, "remove-"));
    cpSync(data, join(work, "data"), { recursive: true });
    for (const [[, name], file] of [[MIGRATIONS[0], "down-member.sql"], [MIGRATIONS[1], "down-access.sql"], [MIGRATIONS[2], "down.sql"]]) {
      cpSync(join(serverRepo, "migrations/sqlite", name, "down.sql"), join(work, file));
    }
    const readme = readFileSync(join(import.meta.dirname, "README.md"), "utf8");
    const [, command] = readme.match(/```sh\n(\s*test -s down-member\.sql[^`]*?sqlite3[^`]*?)```/);
    execFileSync("sh", ["-c", command], { cwd: work, stdio: ["ignore", "pipe", "pipe"] });
    data = join(work, "data");
    assert.deepEqual(query("SELECT name FROM sqlite_master WHERE name LIKE 'sm\\_%' ESCAPE '\\'"), []);
    assert.deepEqual(query("SELECT name FROM pragma_table_info('event') WHERE name IN ('secret_uuid', 'project_uuid', 'service_account_uuid')"), []);
    const versions = query("SELECT version FROM __diesel_schema_migrations").map(({ version }) => version);
    assert.ok(MIGRATIONS.every(([version]) => !versions.includes(version)), versions.join());
    assert.deepEqual(Object.entries(withoutMigration(rows())), official);
  });

  await step("The official version starts without them, and ours adds them again", async () => {
    for (const image of [official, ours]) {
      await start(image);
      await account.login();
      assert.equal((await database.read()).password, "third");
      stop();
      rows();
    }
    const tables = query("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('sm_user_access_policies', 'sm_group_access_policies') ORDER BY name");
    assert.deepEqual(tables.map(({ name }) => name), ["sm_group_access_policies", "sm_user_access_policies"]);
    const versions = query("SELECT version FROM __diesel_schema_migrations").map(({ version }) => version);
    for (const [version] of MIGRATIONS) assert.ok(versions.includes(version), version);
  });

  await step("The backup brings back the state from before", async () => {
    copyOf(backup);
    assert.deepEqual(rows(), before);
    await start(official);
    await account.login();
    assert.equal((await database.read()).password, "first");
    assert.equal((await trash.read()).password, "old");
    stop();
    passed = true;
  });
});
