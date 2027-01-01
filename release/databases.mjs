// IMAGE=<ours> OFFICIAL=vaultwarden/server:1.38.0 node --test release/databases.mjs

import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { isDeepStrictEqual, promisify } from "node:util";

for (const name of ["IMAGE", "OFFICIAL"]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
const { IMAGE: ours, OFFICIAL: official } = process.env;
// The server repository, which is next to this one without the setting
const serverRepo = process.env.SERVER_REPO || join(import.meta.dirname, "../../vaultwarden-sm");
const source = (file) => readFileSync(join(serverRepo, file), "utf8");
const migration = "20261231120000";
const extra = ["secret_uuid", "project_uuid", "service_account_uuid"];
const network = `vw-databases-${process.pid}-${randomUUID().slice(0, 8)}`;
const folder = mkdtempSync(join(tmpdir(), network));
const containers = new Set();
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 8 << 20 });
const execute = promisify(execFile);
const env = (settings) => Object.entries(settings).flatMap(([name, value]) => ["-e", `${name}=${value}`]);

function run(name, ...args) {
  // A failed port binding can leave a created container behind. Check ownership even in that case.
  containers.add(name);
  docker("run", "-d", "--pull=never", "--name", name, "--label", `test=${network}`, "--network", network, ...args);
}

function cleanup() {
  const errors = [];
  for (const name of [...containers].reverse().concat(network)) {
    try {
      if (name === network) {
        const owner = docker("network", "inspect", "-f", '{{index .Labels "test"}}', name).trim();
        if (owner === network) docker("network", "rm", name);
      } else {
        const owner = docker("container", "inspect", "-f", '{{index .Config.Labels "test"}}', name).trim();
        if (owner === network) docker("rm", "-f", name);
      }
    } catch (error) {
      if (!/No such (object|container|network)/i.test(error.message)) errors.push(error.message);
    }
  }
  rmSync(folder, { recursive: true, force: true });
  if (errors.length) assert.fail(errors.join("\n"));
}

after(cleanup);
// With node --test the parent can close the report pipe before the child handles Ctrl+C.
process.stdout.on("error", (error) => {
  if (error.code !== "EPIPE") throw error;
  cleanup();
  process.exit(1);
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => {
  cleanup();
  process.exit(signal === "SIGINT" ? 130 : 143);
});

async function ready(name, check) {
  const deadline = Date.now() + 60_000;
  let reason;
  for (let i = 0; Date.now() < deadline; i++) {
    try {
      if (await check()) return;
    } catch (error) {
      reason = error.message;
    }
    if (i % 10 === 0 && docker("container", "inspect", "-f", "{{.State.Running}}", name).trim() !== "true") break;
    await sleep(200);
  }
  const { stdout, stderr } = await execute("docker", ["logs", "--tail", "25", name]);
  assert.fail(`${name} didn't start. ${reason ?? ""}\n${stdout}${stderr}`);
}

function database(image, port) {
  const engine = image.split(":")[0];
  const pg = engine === "postgres";
  const name = `${network}-${engine}`;
  const client = pg
    ? ["-e", "PGPASSWORD=test", name, "psql", "-XqAt", "-F", "\t", "-P", "null=NULL", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", "postgres", "-d"]
    : ["-e", "MYSQL_PWD=test", name, engine, "--protocol=TCP", "-h", "127.0.0.1", "-uroot", "-BNr"];
  function sql(db, query) {
    try {
      return docker("exec", ...client, db, pg ? "-c" : "-e", query).replace(/\r?\n$/, "");
    } catch (error) {
      throw new Error(`${engine}/${db}: ${error.stderr || error.message.slice(0, 300)}`);
    }
  }

  async function start() {
    const settings = pg ? { POSTGRES_PASSWORD: "test" } : { MYSQL_ROOT_PASSWORD: "test", MYSQL_ROOT_HOST: "%" };
    run(name, "--tmpfs", pg ? "/var/lib/postgresql/data" : "/var/lib/mysql", ...env(settings), image);
    // The temporary server in the entrypoint already answers on the socket.
    await ready(name, () => sql(pg ? "postgres" : "mysql", "SELECT 1") === "1");
  }

  async function vault(db, image, use) {
    const container = `${name}-vault`;
    const server = `http://127.0.0.1:${port}`;
    const data = join(folder, `${engine}-${db}`);
    mkdirSync(data, { recursive: true });
    const settings = {
      DATABASE_URL: `${pg ? "postgresql://postgres" : "mysql://root"}:test@${name}/${db}`,
      DOMAIN: server, SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
      UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
    };
    const user = `${process.getuid()}:${process.getgid()}`;
    run(container, "--platform", "linux/amd64", "--user", user, "-p", `127.0.0.1:${port}:80`, "-v", `${data}:/data`, ...env(settings), image);
    let failure;
    try {
      await ready(container, async () => (await fetch(`${server}/alive`, { signal: AbortSignal.timeout(2000) })).ok);
      await use();
    } catch (error) {
      failure = error;
    } finally {
      await execute("docker", ["stop", container]);
      // Rocket can print more than 1 MiB of route details on a shutdown error.
      const { stdout, stderr } = await execute("docker", ["logs", container], { maxBuffer: 8 << 20 });
      docker("rm", container);
      containers.delete(container);
      const errors = (stdout + "\n" + stderr).split("\n").filter((line) => /panicked|\[ERROR\]|\[PANIC\]|^Error:/i.test(line));
      if (errors.length) {
        const message = `${image}: ${errors.slice(0, 5).join("\n")}`;
        if (!failure) assert.fail(message);
        failure.message += "\n" + message;
      }
    }
    if (failure) throw failure;
  }

  /** Two calls for all tables, including empty ones. Hex keeps delimiters, newlines, binary fields and NULL distinct. */
  function rows(db, migrated) {
    const schema = pg ? "table_schema = 'public'" : "table_schema = DATABASE()";
    const columns = sql(db, `SELECT table_name, column_name, data_type, is_nullable, character_maximum_length
      FROM information_schema.columns WHERE ${schema} ORDER BY table_name, ordinal_position`);
    assert.ok(columns, `No tables in ${db}`);
    const tables = {};
    for (const line of columns.split("\n")) {
      const [table, column, ...type] = line.split("\t");
      assert.doesNotMatch(table, /^sm_/i);
      const { fields } = tables[table] ??= { fields: {}, rows: [] };
      fields[column] = type;
    }
    assert.ok(tables.event && tables.__diesel_schema_migrations, `Missing event or migration table in ${db}`);
    const queries = Object.entries(tables).map(([table, { fields }]) => {
      const values = Object.keys(fields).map((field) => pg
        ? `encode(convert_to("${field}"::text, 'UTF8'), 'hex')`
        : `HEX(CAST(\`${field}\` AS BINARY))`);
      return `SELECT '${table}', ${values.join(",")} FROM ${pg ? `"${table}"` : `\`${table}\``};`;
    });
    for (const line of sql(db, queries.join("\n")).split("\n")) {
      const [table, ...values] = line.split("\t");
      const { fields, rows } = tables[table];
      assert.equal(values.length, Object.keys(fields).length, `${table} column count`);
      const row = {};
      for (const [i, field] of Object.keys(fields).entries()) {
        const value = values[i];
        row[field] = value === "NULL" ? null : fields[field][0].includes("blob") ? value : Buffer.from(value, "hex").toString();
      }
      rows.push(row);
    }
    for (const column of extra) {
      const { fields, rows } = tables.event;
      assert.deepEqual(fields[column], migrated ? [pg ? "character" : "char", "YES", "36"] : undefined, `event.${column}`);
      delete fields[column];
      for (const row of rows) {
        if (migrated) assert.equal(row[column], null, `event ${row.uuid}.${column}`);
        delete row[column];
      }
    }
    const migrations = tables.__diesel_schema_migrations;
    assert.equal(migrations.rows.filter(({ version }) => version === migration).length, Number(migrated), `migration ${migration}`);
    migrations.rows = migrations.rows.filter(({ version }) => version !== migration);
    assert.ok(migrations.rows.length && tables.event.rows.length, `Missing migrations or events in ${db}`);
    return tables;
  }

  const create = (db) => sql(pg ? "postgres" : "mysql", `CREATE DATABASE ${db}`);
  function undo(db) {
    const file = `migrations/${pg ? "postgresql" : "mysql"}/2026-12-31-120000_add_secrets_manager/down.sql`;
    sql(db, source(file) + `\nDELETE FROM __diesel_schema_migrations WHERE version = '${migration}';`);
  }
  return { start, vault, rows, create, undo };
}

function unchanged(before, after) {
  assert.deepEqual(Object.keys(after), Object.keys(before), "tables");
  for (const [name, { fields, rows }] of Object.entries(before)) {
    assert.deepEqual(after[name].fields, fields, `${name} columns`);
    // Drop matching pairs, once per occurrence. Rows have no guaranteed order.
    const remaining = [...after[name].rows];
    const missing = rows.filter((old) => {
      const i = remaining.findIndex((row) => isDeepStrictEqual(row, old));
      if (i < 0) return true;
      remaining.splice(i, 1);
      return false;
    });
    const old = missing[0];
    const current = remaining.find((row) => row.uuid === old?.uuid) ?? remaining[0];
    const id = old ?? current;
    if (!id) continue;
    const where = `${name} ${id.uuid ?? id.version ?? JSON.stringify(id).slice(0, 80)}`;
    assert.equal(after[name].rows.length, rows.length, `${where} row count`);
    const column = Object.keys(old).find((key) => old[key] !== current[key]);
    assert.equal(current[column], old[column], `${where}.${column}`);
  }
}

const day = 86_400_000;
const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });

async function off(account, org, server) {
  const profile = await account.get("api/accounts/profile");
  const sync = await account.get("api/sync?excludeDomains=true");
  for (const result of [profile, sync.profile]) {
    for (const list of [result.organizations, result.organizationsNew]) {
      assert.equal(list.find(({ id }) => id === org.id)?.type, 0, "Owner");
      for (const item of list) {
        assert.equal(item.useSecretsManager, false, item.name);
        assert.equal(item.accessSecretsManager, false, item.name);
      }
    }
  }
  assert.equal((await account.get(`api/organizations/${org.id}`)).useSecretsManager, false);
  const config = await account.get("api/config");
  assert.equal(config.object, "config");
  function checkConfig(object) {
    for (const [key, value] of Object.entries(object)) {
      if (/secrets?[-_ ]?manager|api\.secrets|^sm(?:$|[-_])|^secrets$/i.test(key)) assert.ok(!value, `config.${key} = ${value}`);
      if (value && typeof value === "object") checkConfig(value);
    }
  }
  checkConfig(config);

  // The disabled handler replaces each route before Rocket parses its body.
  const routes = [...source("src/api/core/secrets_manager.rs").matchAll(/^\s*#\[(get|post|put|delete|patch)\("([^"]+)"/gm)];
  assert.equal(routes.length, 25, "Secrets Manager routes");
  const errors = [];
  async function refused(method, path, options) {
    const response = await fetch(`${server}/${path}`, { method, ...options, redirect: "manual" });
    const text = await response.text();
    let message;
    try { message = JSON.parse(text).message; } catch {}
    if (response.status !== 400 || message !== "The Secrets Manager is only available with a SQLite database") {
      errors.push(`${method} ${path}: ${response.status} ${message ?? text.slice(0, 150)}`);
    }
  }
  for (const [, method, route] of routes) {
    const path = route.replace("<org_id>", org.id).replace("?<range..>", `?${range}`).replace(/<\w+>/g, () => randomUUID());
    await refused(method.toUpperCase(), "api" + path, {
      headers: { Authorization: `Bearer ${account.bearer}`, "Content-Type": "application/json" },
      body: method === "get" ? undefined : "{}",
    });
  }
  await refused("POST", "identity/connect/token", {
    body: new URLSearchParams({ grant_type: "client_credentials", scope: "api.secrets", client_id: randomUUID(), client_secret: "test" }),
  });
  assert.equal(errors.length, 0, `Expected 400 with the SQLite-only message. ${errors.length} failures:\n${errors.slice(0, 3).join("\n")}`);
}

const login = { username: "app", password: "first", notes: "a note", fields: { token: "one", host: "two" } };
const personal = { ...login, username: "anna", password: "private" };

async function checkEntry(entry, expected, previous = []) {
  const { username, password, notes, fields, history } = await entry.read();
  assert.deepEqual({ username, password, notes, fields }, expected, entry.path());
  assert.deepEqual(history.map((old) => old.password), previous, `${entry.path()} history`);
}

async function event(org, entry, type) {
  const { data } = await org.owner.get(`api/organizations/${org.id}/events?${range}`);
  const types = data.filter(({ cipherId }) => cipherId === entry.id).map(({ type }) => type);
  assert.ok(types.includes(type), `Expected event ${type} for ${entry.id}, got [${types}]`);
}

async function seed(signUp) {
  // The official server has no switch, and nothing here uses the Secrets Manager
  const account = await signUp("Anna", { orgs: ["Homelab", "Deleted later"], secretsManager: false });
  const member = await signUp("Ben", { orgs: [] });
  const [org, deleted] = account.orgs;
  await account.invite(org, member, 2);
  await confirmed(member, org);
  const database = await account.createEntry("Database", { org, ...login });
  const mail = await account.createEntry("Mail", personal);
  const move = await account.createEntry("Move", personal);
  const trash = await account.createEntry("Old", { org, ...login });
  await trash.trash();
  const other = await account.createEntry("Other", { org: deleted, ...login });
  await event(org, trash, 1115);
  await event(deleted, other, 1100);
  return { account, member, org, deleted, database, mail, move, trash, other };
}

async function confirmed(account, org) {
  const { organizations } = await account.get("api/accounts/profile");
  assert.equal(organizations.find(({ id }) => id === org.id)?.status, 2, `${account.name} in ${org.name}`);
}

async function change(v, signUp) {
  const { account, member, org, deleted, database, mail, move, trash } = v;
  await member.login();
  await confirmed(member, org);
  await checkEntry(database, login);
  await checkEntry(mail, personal);
  assert.ok((await account.get(trash.path())).deletedDate);
  await trash.restore();
  assert.equal((await account.get(trash.path())).deletedDate, null);
  await checkEntry(trash, login);
  await database.edit({ password: "second" });
  v.created = await account.createEntry("New", { org, ...login });
  v.gone = await account.createEntry("Delete for good", { org, ...login });
  await v.gone.trash();
  assert.ok((await account.get(v.gone.path())).deletedDate);
  await v.gone.delete();

  // Only the entry key needs to be wrapped again, this time for the organization.
  const { data } = await account.get(`api/organizations/${org.id}/collections`);
  const { revisionDate } = await account.get(move.path());
  const contents = await move.read();
  move.wrappedKey = org.seal(move.key);
  const cipher = { ...move.seal(contents), organizationId: org.id, lastKnownRevisionDate: revisionDate };
  await account.put(`${move.path()}/share`, { cipher, collectionIds: [data[0].id] });
  move.outerKey = org.key;

  v.invited = await signUp("Clara", { orgs: [] });
  await account.invite(org, v.invited, 2);
  await confirmed(v.invited, org);
  await account.call("DELETE", `api/organizations/${deleted.id}`, { masterPasswordHash: account.passwordHash });
  await member.post("api/accounts/delete", { masterPasswordHash: member.passwordHash });
  await checkVault(v, false);
}

async function checkVault({ account, org, database, mail, move, trash, created, invited }, edited) {
  await confirmed(invited, org);
  await checkEntry(database, { ...login, password: "second" }, ["first"]);
  await checkEntry(mail, edited ? { ...personal, password: "back" } : personal, edited ? ["private"] : []);
  await checkEntry(created, login);
  await checkEntry(trash, login);
  assert.equal((await account.get(trash.path())).deletedDate, null);
  await checkEntry(move, personal);
  const { organizationId, collectionIds, key } = await account.get(move.path());
  assert.equal(key, move.wrappedKey, "entry key wrapped for Homelab");
  assert.equal(organizationId, org.id);
  assert.ok(collectionIds.length);
  await event(org, database, 1101);
  await event(org, move, 1105);
}

async function roundTrip(t, db, client, control, baseline) {
  const name = control ? "baseline" : "vault";
  const image = control ? official : ours;
  let v, before, edited = false, failed = false;
  const step = (title, run) => t.test(title, { skip: failed }, async (step) => {
    failed = true;
    await run(step);
    failed = false;
  });

  await step("Official makes a vault, members, trash and events", async () => {
    db.create(name);
    await db.vault(name, official, async () => { v = await seed(client.signUp); });
    before = db.rows(name, false);
  });

  await step(control ? "Official restarts and changes the vault" : "Ours upgrades and changes the vault", async (step) => {
    await db.vault(name, image, async () => {
      unchanged(before, db.rows(name, !control));
      await v.account.login();
      if (!control) await step.test("Secrets Manager is off", () => off(v.account, v.org, client.SERVER));
      await change(v, client.signUp);
    });
    before = db.rows(name, !control);
    assert.ok(!before.users.rows.some(({ email }) => email === v.member.email), "Ben still exists");
    assert.ok(!before.organizations.rows.some(({ uuid }) => uuid === v.deleted.id), "Deleted organization still exists");
    for (const entry of [v.gone, v.other]) {
      assert.ok(!before.ciphers.rows.some(({ uuid }) => uuid === entry.id), `${entry.path()} still exists`);
    }
    // Independent vaults have different IDs, keys and dates. Compare counts and the audit records left after deletion.
    const counts = Object.fromEntries(Object.entries(before).map(([table, { rows }]) => [table, rows.length]));
    const retained = before.event.rows.filter(({ org_uuid }) => org_uuid === v.deleted.id).map(({ event_type }) => event_type).sort();
    if (control) baseline.result = { counts, retained };
    else if (baseline.result) assert.deepEqual({ counts, retained }, baseline.result, "after the same changes on the official image");
    step.diagnostic(`Events left for the deleted organization: [${retained}]`);
  });

  async function reopen(image, migrated, edit = false) {
    await db.vault(name, image, async () => {
      unchanged(before, db.rows(name, migrated));
      await v.account.login();
      await v.invited.login();
      await checkVault(v, edited);
      if (edit) {
        await v.mail.edit({ password: "back" });
        edited = true;
      }
    });
    before = db.rows(name, migrated);
  }

  await step("Official sees the changes and edits Mail", () => reopen(official, !control, true));
  if (control) return;
  await step("Ours sees the official edit", () => reopen(ours, true));
  await step("down.sql and removing our migration leave everything else unchanged", () => {
    db.undo(name);
    unchanged(before, db.rows(name, false));
  });
  await step("Official without the columns", () => reopen(official, false));
  await step("Ours adds them again", () => reopen(ours, true));
}

// The helpers read SM_SERVER once, on import. Give each port its own module before starting the tests together.
const databases = [];
for (const image of ["mysql:8.4", "mariadb:11.8", "postgres:17"]) {
  const port = 8361 + databases.length;
  process.env.SM_SERVER = `http://127.0.0.1:${port}`;
  const client = await import(`../web-vault-tests/helpers.mjs?port=${port}`);
  databases.push({ image, client, db: database(image, port) });
}

test("Databases", { concurrency: true }, async (t) => {
  docker("network", "create", "--label", `test=${network}`, network);
  await Promise.all(databases.map(({ image, db, client }) => t.test(image, async (t) => {
    await db.start();
    const baseline = {};
    await t.test("Official alone", (t) => roundTrip(t, db, client, true, baseline));
    await t.test("There and back", (t) => roundTrip(t, db, client, false, baseline));
    await t.test("Ours on an empty database", async () => {
      db.create("fresh");
      await db.vault("fresh", ours, async () => {
        const { account, org, database } = await seed(client.signUp);
        await account.login();
        await checkEntry(database, login);
        await database.edit({ password: "second" });
        await checkEntry(database, { ...login, password: "second" }, ["first"]);
        await event(org, database, 1101);
        await off(account, org, client.SERVER);
      });
      db.rows("fresh", true);
    });
  })));
});
