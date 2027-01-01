// Data made by the image which runs in production, then the new image on the same data. See README.md.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { after, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";

for (const name of ["PRODUCTION", "IMAGE", "VWSM"]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
const { PRODUCTION: production, IMAGE: ours, VWSM: program, PORT: port = "8389", PLATFORM: platform = "linux/amd64" } = process.env;
const server = `http://127.0.0.1:${port}`;
process.env.SM_SERVER = server;
const { signUp } = await import("../web-vault-tests/helpers.mjs");

const folder = mkdtempSync(join(tmpdir(), "from-production-"));
const data = join(folder, "data");
mkdirSync(data);
const container = `smtest-from-production-${process.pid}`;
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

function cleanup() {
  try {
    docker("rm", "-f", container);
  } catch {
    // There is none
  }
  rmSync(folder, { recursive: true, force: true });
}
after(cleanup);
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => {
  cleanup();
  process.exit(1);
});

async function start(image) {
  const settings = {
    DOMAIN: server, SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", ORG_GROUPS_ENABLED: "true", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
    UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
  };
  const env = Object.entries(settings).flatMap(([name, value]) => ["-e", `${name}=${value}`]);
  const user = `${process.getuid()}:${process.getgid()}`;
  docker("run", "-d", "--name", container, "--platform", platform, "--user", user, "-p", `127.0.0.1:${port}:80`, "-v", `${data}:/data`, ...env, image);
  for (let i = 0; ; i++) {
    if (await fetch(`${server}/alive`).then(({ ok }) => ok, () => false)) return;
    assert.ok(i < 600, `${image} doesn't start:\n${docker("logs", container)}`);
    await sleep(200);
  }
}

/** Returns the log, and removes the container. */
function stop() {
  docker("stop", container);
  const log = execFileSync("sh", ["-c", `docker logs ${container} 2>&1`], { encoding: "utf8", maxBuffer: 16 << 20 });
  docker("rm", container);
  return log;
}

const lines = (log, pattern) => log.split("\n").filter((line) => pattern.test(line)).join("\n");

// Not the function of the helpers, which passes on to a server with HTTPS
const vwsm = (token, ...args) => vwsmWith("", token, ...args);

const vwsmWith = (input, token, ...args) =>
  execFileSync(program, args, {
    input,
    env: { PATH: process.env.PATH, HOME: folder, VWSM_SERVER: server, VWSM_ACCESS_TOKEN: token, VWSM_STATE_DIR: "none" },
    encoding: "utf8", timeout: 60_000, stdio: ["pipe", "pipe", "pipe"],
  }).trim();

/** One query on a copy of the data folder: SQLite in the container can't open a database any more which was opened from outside. */
function query(sql) {
  const copy = mkdtempSync(join(folder, "copy-"));
  cpSync(data, copy, { recursive: true });
  const database = new DatabaseSync(join(copy, "db.sqlite3"));
  try {
    return database.prepare(sql).all().map((row) => ({ ...row }));
  } finally {
    database.close();
  }
}

/** The flags of the profile for this organization. */
async function flags(account, org) {
  const { organizations } = await account.get("api/accounts/profile");
  const { useSecretsManager, accessSecretsManager } = organizations.find(({ id }) => id === org.id);
  return [useSecretsManager, accessSecretsManager];
}

test("the new image on the data of the production image", { timeout: 900_000 }, async (t) => {
  let anna, ben, org, unused, resting, restingToken, before, token, writer, shared, personal;
  const secrets = {};
  // Each step needs what the ones before it have done
  let failed = false;
  const step = (name, run) =>
    t.test(name, { skip: failed }, async () => {
      failed = true;
      await run();
      failed = false;
    });

  const values = () => Object.fromEntries(["plain", "fromOrgEntry", "fromOwnEntry"].map((name) => [name, vwsm(token, "secret", "get", secrets[name])]));
  const state = async () => ({
    values: values(),
    links: [await org.linkState(secrets.fromOrgEntry), await org.linkState(secrets.fromOwnEntry)],
    projects: await org.projects(),
    machines: await org.machines(),
  });

  await step("The production image makes the data", async () => {
    await start(production);
    // It has no switch
    anna = await signUp("Anna", { orgs: ["Homelab", "Unused", "Resting"], secretsManager: false });
    [org, unused, resting] = anna.orgs;
    // Uses the Secrets Manager, and is switched off later
    const web = await resting.createProject("web");
    secrets.resting = await resting.createSecret(web, "RESTING", "resting value");
    restingToken = await resting.createToken(await resting.createMachine("ci", { [web]: "read" }), "ci");
    const apps = await org.createProject("Apps");
    const grafana = await org.createProject("Apps/grafana");
    secrets.plain = await org.createSecret(apps, "PLAIN", "plain value");
    // In a project which the machine account does not have
    secrets.hidden = await org.createSecret(await org.createProject("Other"), "HIDDEN", "hidden value");
    shared = await anna.createEntry("Database", { org, username: "app", password: "db pass" });
    personal = await anna.createEntry("Mail", { password: "mail pass" });
    secrets.fromOrgEntry = await org.createSecret(grafana, "FROM_ORG_ENTRY", "x");
    await org.connect(secrets.fromOrgEntry, shared);
    secrets.fromOwnEntry = await org.createSecret(grafana, "FROM_OWN_ENTRY", "x");
    await org.connect(secrets.fromOwnEntry, personal);
    const machine = await org.createMachine("gitlab-runner", { [apps]: "read", [grafana]: "read" });
    token = await org.createToken(machine, "ci");
    // May change the connected entry
    writer = await org.createToken(await org.createMachine("rotator", { [grafana]: "write" }, true), "ci");
    ben = await org.addMember("Ben");
    before = await state();
    assert.deepEqual(before.values, { plain: "plain value", fromOrgEntry: "db pass", fromOwnEntry: "mail pass" });
    assert.throws(() => vwsm(token, "secret", "get", secrets.hidden), /404/);
    assert.equal(await ben.account.secretsManager(org), false);
    const log = stop();
    assert.equal(lines(log, /panicked/), "");
  });

  await step("The new image: on where it was used, off elsewhere, without a step by hand", async () => {
    await start(ours);
    await anna.login();
    assert.deepEqual(await org.secretsManagerSwitch(), { enabled: true });
    assert.deepEqual(await unused.secretsManagerSwitch(), { enabled: false });
    assert.deepEqual([await flags(anna, org), await flags(anna, unused)], [[true, true], [false, false]]);
    assert.deepEqual(await state(), before);
    await ben.account.login();
    for (const of of [org, unused]) {
      assert.equal(await ben.account.secretsManager(of), false, `the member has ${of.name}`);
    }
    for (const project of ["Apps", "Apps/grafana", "Other"]) {
      const { members, groups } = await org.access(await org.projectId(project));
      assert.deepEqual([members, groups], [{}, {}], project);
    }
    // The connections still work, not only the stored copies
    await shared.edit({ password: "db pass, new" });
    assert.equal(vwsm(token, "secret", "get", secrets.fromOrgEntry), "db pass, new");
    await personal.edit({ password: "mail pass, new" });
    assert.equal(await org.linkState(secrets.fromOwnEntry), "vaultChanged");
    const log = stop();
    assert.equal(lines(log, /panicked|\[ERROR\]/), "");
  });

  await step("The database is sound, and nobody has new access", () => {
    assert.deepEqual(query("PRAGMA integrity_check"), [{ integrity_check: "ok" }]);
    assert.deepEqual(query("PRAGMA foreign_key_check"), []);
    assert.deepEqual(query("SELECT org_uuid FROM sm_organizations ORDER BY org_uuid"), [org.id, resting.id].sort().map((id) => ({ org_uuid: id })));
    for (const table of ["sm_user_access_policies", "sm_group_access_policies"]) {
      assert.deepEqual(query(`SELECT count(*) AS n FROM ${table}`), [{ n: 0 }], table);
    }
  });

  // The most likely emergency: an update, a problem, the image of before, and the new one again
  await step("Back to the production image and forward again, every connection counts as before", async () => {
    await start(ours);
    await anna.login();
    // Like the web vault does for the changed entries, so that both are in sync before
    await org.connect(secrets.fromOrgEntry, shared);
    await org.connect(secrets.fromOwnEntry, personal);
    const links = async () => [await org.linkState(secrets.fromOrgEntry), await org.linkState(secrets.fromOwnEntry)];
    const counted = await links();
    assert.deepEqual(counted, ["synced", "synced"]);
    await resting.switchSecretsManager(false);
    assert.equal(lines(stop(), /panicked|\[ERROR\]/), "");

    await start(production);
    await anna.login();
    vwsmWith("db pass, rotated", writer, "secret", "edit", secrets.fromOrgEntry, "--value");
    // The Owner syncs: the secrets get what the entries have, and the connections are stored again
    await personal.edit({ password: "mail pass, third" });
    await org.connect(secrets.fromOwnEntry, personal);
    await org.connect(secrets.fromOrgEntry, shared);
    // An organization which starts to use the Secrets Manager now. The production image has no switch
    await unused.createProject("started");
    // And knows nothing of the one which was switched off
    assert.equal(vwsm(restingToken, "secret", "get", secrets.resting), "resting value");
    assert.equal(lines(stop(), /panicked/), "");

    await start(ours);
    await anna.login();
    assert.deepEqual(await links(), counted);
    assert.deepEqual(await resting.secretsManagerSwitch(), { enabled: false }, "the one which was switched off");
    assert.deepEqual(await unused.secretsManagerSwitch(), { enabled: true }, "the one which started to use it");
    assert.equal(vwsm(token, "secret", "get", secrets.fromOrgEntry), "db pass, rotated");
    assert.equal(vwsm(token, "secret", "get", secrets.fromOwnEntry), "mail pass, third");
    assert.equal((await shared.read()).password, "db pass, rotated");
    await personal.edit({ password: "mail pass, fourth" });
    assert.equal(await org.linkState(secrets.fromOwnEntry), "vaultChanged");
    assert.equal(lines(stop(), /panicked|\[ERROR\]/), "");
    assert.deepEqual(query("SELECT count(*) AS n FROM sm_secret_links WHERE owner_member_uuid IS NOT NULL"), [{ n: 1 }]);
    // The connection to the personal entry, and for whom it was made
    assert.deepEqual(query("SELECT secret_uuid, member_uuid IS NOT NULL AS counts FROM sm_personal_links"), [{ secret_uuid: secrets.fromOwnEntry, counts: 1 }]);
  });

  // A run of its own, since the server logs refusals as errors
  await step("What was refused is still refused", async () => {
    await start(ours);
    await anna.login();
    await ben.account.login();
    assert.equal(vwsm(token, "secret", "get", secrets.plain), "plain value");
    assert.throws(() => vwsm(token, "secret", "get", secrets.hidden), /404/);
    await assert.rejects(ben.account.get(`api/secrets/${secrets.plain}`), { status: 404 });
    await assert.rejects(anna.get(`api/organizations/${resting.id}/projects`), { status: 404 });
    assert.throws(() => vwsm(restingToken, "secret", "get", secrets.resting), /Invalid access token/);
    const log = stop();
    assert.equal(lines(log, /panicked/), "");
  });
});
