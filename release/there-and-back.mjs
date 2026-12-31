// Goes from the official image to ours and back again, with the same data folder. See README.md.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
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

const folder = mkdtempSync(join(tmpdir(), "there-and-back-"));
let data = join(folder, "data");
mkdirSync(data);
const container = `there-and-back-${process.pid}`;
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

async function start(image) {
  const settings = {
    DOMAIN: server, SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
    UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
  };
  const env = Object.entries(settings).flatMap(([name, value]) => ["-e", `${name}=${value}`]);
  // As this user, who has to read the files afterwards
  const user = `${process.getuid()}:${process.getgid()}`;
  docker("run", "-d", "--name", container, "--platform", platform, "--user", user, "-p", `127.0.0.1:${port}:80`, "-v", `${data}:/data`, ...env, image);
  for (let i = 0; ; i++) {
    if (await fetch(`${server}/alive`).then(({ ok }) => ok, () => false)) return;
    assert.ok(i < 300, `${image} doesn't start:\n${docker("logs", container)}`);
    await sleep(200);
  }
}

function stop() {
  docker("stop", container);
  const log = execFileSync("sh", ["-c", `docker logs ${container} 2>&1`], { encoding: "utf8" });
  docker("rm", container);
  assert.doesNotMatch(log, /panicked|\[ERROR\]/, log);
}

after(() => {
  execFileSync("docker", ["rm", "-f", container], { stdio: "ignore" });
  rmSync(folder, { recursive: true, force: true });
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
  return { ...others, migrations: migrations.filter((row) => !row.includes("20261231120000")).map((row) => JSON.parse(row).version) };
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
  let backup, before, homelab, deleted, account, member, database, mail, trash, secrets;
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
    account = await signUp("Anna", { orgs: ["Homelab", "Deleted later"] });
    member = await signUp("Ben", { orgs: [] });
    [homelab, deleted] = account.orgs;
    await account.invite(homelab, member, 2);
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
  });

  await step("Ours can be used", async () => {
    await start(ours);
    await account.login();
    secrets = await useSecrets(homelab, database);
    await homelab.connect(await homelab.createSecret(null, "OLD", "x"), trash);
    await useSecrets(deleted, await account.createEntry("Another", { org: deleted, password: "another" }));
    vwsm(secrets.token, ["secret", "edit", secrets.secret, "--value"], "second");
    assert.equal((await database.read()).password, "second");
    stop();
    rows();
  });

  await step("Back on the official version, everything of the vault is there", async () => {
    await start(official);
    await account.login();
    await member.login();
    const { username, password, notes, fields, history } = await database.read();
    assert.deepEqual({ username, password, notes, fields }, { username: "app", password: "second", notes: "a note", fields: { token: "one" } });
    assert.deepEqual(history.map((old) => old.password), ["first"]);
    assert.equal((await mail.read()).password, "private");
    // The tables of our version are still there and refer to all of these
    await trash.delete();
    await database.edit({ password: "third" });
    await account.call("DELETE", `api/organizations/${deleted.id}`, { masterPasswordHash: account.passwordHash });
    await member.post("api/accounts/delete", { masterPasswordHash: member.passwordHash });
    const day = 86_400_000;
    const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
    assert.ok((await account.get(`api/organizations/${homelab.id}/events?${range}`)).data.length > 0);
    stop();
    rows();
  });

  await step("Ours continues where it was, with what was changed meanwhile", async () => {
    await start(ours);
    await account.login();
    assert.equal(await homelab.linkState(secrets.secret), "vaultChanged");
    assert.equal(vwsm(secrets.token, ["secret", "get", secrets.secret]), "third");
    assert.equal(await homelab.link(await homelab.secretId("OLD")), null);
    stop();
    rows();
  });

  await step("The tables of our version can be removed", async () => {
    const official = Object.entries(withoutMigration(rows()));
    const file = join(serverRepo, "migrations/sqlite/2026-12-31-120000_add_secrets_manager/down.sql");
    const store = new DatabaseSync(join(data, "db.sqlite3"));
    store.exec(readFileSync(file, "utf8"));
    store.exec("DELETE FROM __diesel_schema_migrations WHERE version = '20261231120000'");
    const names = store.prepare("SELECT name FROM sqlite_master WHERE name LIKE 'sm\\_%' ESCAPE '\\'").all();
    store.close();
    assert.deepEqual(names, []);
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
  });

  await step("The backup brings back the state from before", async () => {
    copyOf(backup);
    assert.deepEqual(rows(), before);
    await start(official);
    await account.login();
    assert.equal((await database.read()).password, "first");
    assert.equal((await trash.read()).password, "old");
    stop();
  });
});
