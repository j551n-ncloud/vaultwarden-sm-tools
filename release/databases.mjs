// IMAGE=<ours> OFFICIAL=vaultwarden/server:1.38.0 node --test release/databases.mjs
// Also needs VWSM and PLAYWRIGHT_CORE. PARTS=api leaves out the tests in the browser. DATABASES=postgres (a list with
// commas) runs only these. KEEP_LOGS=1 keeps the logs of a
// run which passed. See README.md.

import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { isDeepStrictEqual, promisify } from "node:util";

for (const name of ["IMAGE", "OFFICIAL", "VWSM", "PLAYWRIGHT_CORE"]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
const { IMAGE: ours, OFFICIAL: official, VWSM: vwsmCommand, PARTS: parts = "" } = process.env;
if (parts !== "" && parts !== "api") throw new Error(`PARTS is "api" or not set, not "${parts}"`);
const tools = join(import.meta.dirname, "..");
// The server repository, which is next to this one without the setting
const serverRepo = process.env.SERVER_REPO || join(import.meta.dirname, "../../vaultwarden-sm");
const source = (file) => readFileSync(join(serverRepo, file), "utf8");
// The migrations only ours has, the newest first, which is also the order to remove them in
const MIGRATIONS = [
  ["20270102120000", "2027-01-02-120000_add_secrets_manager_member_access"],
  ["20270101120000", "2027-01-01-120000_add_secrets_manager_person_access"],
  ["20261231120000", "2026-12-31-120000_add_secrets_manager"],
];
const TABLES = [
  "sm_access_policies", "sm_access_tokens", "sm_group_access_policies", "sm_member_access", "sm_organizations", "sm_personal_links",
  "sm_projects", "sm_secret_links", "sm_secret_versions", "sm_secrets", "sm_service_accounts", "sm_user_access_policies",
];
// Each column of ours which names another row. Without foreign keys to official tables, a row may stay after an official
// delete until our cleanup or the next start. Not who switched or edited: that name stays after the member is gone.
const PARENTS = [
  ...["sm_organizations", "sm_projects", "sm_secrets", "sm_service_accounts"].map((table) => [table, "org_uuid", "organizations"]),
  ["sm_secrets", "project_uuid", "sm_projects"],
  ["sm_secret_links", "secret_uuid", "sm_secrets"],
  ["sm_secret_links", "cipher_uuid", "ciphers"],
  ["sm_secret_links", "owner_member_uuid", "users_organizations"],
  ["sm_personal_links", "secret_uuid", "sm_secrets"],
  ["sm_personal_links", "cipher_uuid", "ciphers"],
  ["sm_personal_links", "member_uuid", "users_organizations"],
  ["sm_secret_versions", "secret_uuid", "sm_secrets"],
  ["sm_access_tokens", "service_account_uuid", "sm_service_accounts"],
  ["sm_access_policies", "service_account_uuid", "sm_service_accounts"],
  ["sm_access_policies", "project_uuid", "sm_projects"],
  ["sm_member_access", "membership_uuid", "users_organizations"],
  ["sm_user_access_policies", "member_uuid", "users_organizations"],
  ["sm_user_access_policies", "project_uuid", "sm_projects"],
  ["sm_group_access_policies", "group_uuid", "groups"],
  ["sm_group_access_policies", "project_uuid", "sm_projects"],
];
// What the server logs for a request which it refuses as not there
const REFUSED = [/\[ERROR\] Resource not found\.\. /, /\[ERROR\] Invalid access token\. Unknown client_id\./];
// What the server logs for a write which waited too long for a lock
const BUSY = [/The database is busy\. Try again\./, /Lock wait timeout exceeded|canceling statement due to lock timeout|The time to wait for locks is over/];
const extra = ["secret_uuid", "project_uuid", "service_account_uuid"];
const network = `vw-databases-${process.pid}-${randomUUID().slice(0, 8)}`;
const folder = mkdtempSync(join(tmpdir(), network));
const containers = new Set();
const docker = (...args) => execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 8 << 20 });
const execute = promisify(execFile);
const platform = (image) => docker("image", "inspect", "-f", "{{.Os}}/{{.Architecture}}", image).trim();
const env = (settings) => Object.entries(settings).flatMap(([name, value]) => ["-e", `${name}=${value}`]);

function run(name, ...args) {
  // A failed port binding can leave a created container behind. Check ownership even in that case.
  containers.add(name);
  docker("run", "-d", "--pull=never", "--name", name, "--label", `test=${network}`, "--network", network, ...args);
}

function cleanup() {
  const errors = [];
  // The browser tests start a server of their own in our network
  try {
    for (const id of docker("ps", "-aq", "--filter", `network=${network}`).split("\n").filter(Boolean)) docker("rm", "-f", id);
  } catch (error) {
    if (!/No such (object|container|network)|not found/i.test(error.message)) errors.push(error.message);
  }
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
      if (!/No such (object|container|network)|network \S+ not found/i.test(error.message)) errors.push(error.message);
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
  // An image for another processor is slow
  const deadline = Date.now() + 120_000;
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

  const url = (db) => `${pg ? "postgresql://postgres" : "mysql://root"}:test@${name}/${db}`;

  /** `refused` and `busy` allow the errors of such requests in the log, `panicsOnly` all errors but a panic. */
  async function vault(db, image, use, { refused = false, busy = false, panicsOnly = false } = {}) {
    const allowed = [...(refused ? REFUSED : []), ...(busy ? BUSY : [])];
    const container = `${name}-vault`;
    const server = `http://127.0.0.1:${port}`;
    const data = join(folder, `${engine}-${db}`);
    mkdirSync(data, { recursive: true });
    const settings = {
      DATABASE_URL: url(db), ORG_GROUPS_ENABLED: "true",
      DOMAIN: server, SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
      SM_LOGIN_RATELIMIT_MAX_BURST: "1000", SM_LOGIN_RATELIMIT_SECONDS: "1",
      UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
    };
    const user = `${process.getuid()}:${process.getgid()}`;
    run(container, "--platform", platform(image), "--user", user, "-p", `127.0.0.1:${port}:80`, "-v", `${data}:/data`, ...env(settings), image);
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
      const bad = panicsOnly ? /panicked|\[PANIC\]/i : /panicked|\[ERROR\]|\[PANIC\]|^Error:/i;
      const errors = (stdout + "\n" + stderr).split("\n").filter((line) => bad.test(line) && !allowed.some((known) => known.test(line)));
      if (errors.length) {
        const message = `${image}: ${errors.slice(0, 5).join("\n")}`;
        if (!failure) assert.fail(message);
        failure.message += "\n" + message;
      }
    }
    if (failure) throw failure;
  }

  /** Two calls for all tables, including empty ones. Hex keeps delimiters, newlines, binary fields and NULL distinct. */
  /** All rows of the official tables. `used` once events of the Secrets Manager are among them. */
  function rows(db, migrated, { used = false } = {}) {
    const schema = pg ? "table_schema = 'public'" : "table_schema = DATABASE()";
    const columns = sql(db, `SELECT table_name, column_name, data_type, is_nullable, character_maximum_length
      FROM information_schema.columns WHERE ${schema} ORDER BY table_name, ordinal_position`);
    assert.ok(columns, `No tables in ${db}`);
    const tables = {};
    const own = new Set();
    for (const line of columns.split("\n")) {
      const [table, column, ...type] = line.split("\t");
      if (/^sm_/i.test(table)) {
        own.add(table);
        continue;
      }
      const { fields } = tables[table] ??= { fields: {}, rows: [] };
      fields[column] = type;
    }
    assert.deepEqual([...own].sort(), migrated ? TABLES : [], `Tables of ours in ${db}`);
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
        if (migrated && !used) assert.equal(row[column], null, `event ${row.uuid}.${column}`);
        delete row[column];
      }
    }
    const migrations = tables.__diesel_schema_migrations;
    for (const [migration] of MIGRATIONS) {
      assert.equal(migrations.rows.filter(({ version }) => version === migration).length, Number(migrated), `migration ${migration}`);
      migrations.rows = migrations.rows.filter(({ version }) => version !== migration);
    }
    assert.ok(migrations.rows.length && tables.event.rows.length, `Missing migrations or events in ${db}`);
    return tables;
  }

  const create = (db) => sql(pg ? "postgres" : "mysql", `CREATE DATABASE ${db}`);
  function undo(db) {
    for (const [version, migration] of MIGRATIONS) {
      const file = `migrations/${pg ? "postgresql" : "mysql"}/${migration}/down.sql`;
      sql(db, source(file) + `\nDELETE FROM __diesel_schema_migrations WHERE version = '${version}';`);
    }
  }

  const quoted = (table) => (pg ? `"${table}"` : `\`${table}\``);
  // Byte for byte, the columns can have different collations on MySQL
  const bytes = (column) => (pg ? column : `CAST(${column} AS BINARY)`);
  const numberOf = (db, table, where = "1 = 1") => Number(sql(db, `SELECT count(*) FROM ${quoted(table)} WHERE ${where}`));

  /** No row of ours has a missing parent. Only holds after our server has started, which removes what was left. */
  function parents(db) {
    for (const [table, column, parent] of PARENTS) {
      const missing = sql(db, `SELECT count(*) FROM ${table} c LEFT JOIN ${quoted(parent)} p ON ${bytes("p.uuid")} = ${bytes(`c.${column}`)}
        WHERE c.${column} IS NOT NULL AND p.uuid IS NULL`);
      assert.equal(missing, "0", `${db}: ${table}.${column} without its row in ${parent}`);
    }
  }

  /** Our tables may refer to each other, never to official ones, so that no official delete or migration meets ours. */
  function ownReferences(db) {
    const references = sql(db, pg
      ? "SELECT conrelid::regclass::text, confrelid::regclass::text FROM pg_constraint WHERE contype = 'f'"
      : "SELECT table_name, referenced_table_name FROM information_schema.key_column_usage WHERE table_schema = DATABASE() AND referenced_table_name IS NOT NULL");
    const wrong = references.split("\n").map((line) => line.split("\t")).filter(([from, to]) => /^sm_/.test(from) && !/^sm_/.test(to));
    assert.deepEqual(wrong, [], `${db}: foreign keys from our tables to official ones`);
  }

  /** Another default than the one the official tables were made with. Only MySQL and MariaDB. */
  const otherCollation = (db) => sql("mysql", `ALTER DATABASE ${db} CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci`);

  /** Runs `use` while another session holds the lock on the row of the switch of that organization. */
  async function locked(db, orgId, use) {
    const select = `SELECT org_uuid FROM sm_organizations WHERE org_uuid = '${orgId}' FOR UPDATE`;
    const query = `BEGIN; ${select}; SELECT ${pg ? "pg_sleep" : "SLEEP"}(15); COMMIT;`;
    let ended = false;
    const holder = execute("docker", ["exec", ...client, db, pg ? "-c" : "-e", query]).finally(() => (ended = true));
    holder.catch(() => {});
    const held = () => {
      try {
        sql(db, `${select} NOWAIT`);
        return false;
      } catch (error) {
        if (!/could not obtain lock|NOWAIT|Lock wait timeout/i.test(error.message)) throw error;
        return true;
      }
    };
    for (let i = 0; !held(); i++) {
      assert.ok(i < 50 && !ended, "The row was never locked");
      await sleep(100);
    }
    await use();
    assert.ok(!ended, "The lock was gone before the end of the test");
    await holder;
  }

  return { engine, pg, url, start, vault, locked, rows, create, undo, parents, ownReferences, numberOf, otherCollation };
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

  // Every route answers like a path which does not exist. Only the two of the switch say that it is off. The bodies are
  // ones the server can read, so that it gets to the question whether the organization is on.
  const switchPath = `api/organizations/${org.id}/secrets-manager`;
  assert.deepEqual(await account.get(switchPath), { enabled: false });
  const sealed = org.seal("x");
  const id = randomUUID();
  const bodies = {
    "post /organizations/<org_id>/projects": { name: sealed },
    "put /projects/<project_id>": { name: sealed },
    "post /projects/delete": [id],
    "post /organizations/<org_id>/secrets": { key: sealed, value: sealed, note: sealed, projectIds: [] },
    "put /secrets/<secret_id>": { value: sealed },
    "post /secrets/delete": [id],
    "post /secrets/get-by-ids": { ids: [id] },
    "post /secrets/<org_id>/trash/restore": [id],
    "post /secrets/<org_id>/trash/empty": [{ id, revisionDate: new Date().toISOString() }],
    "put /secrets/<secret_id>/versions/restore": { versionId: id },
    "post /organizations/<org_id>/service-accounts": { name: sealed },
    "put /service-accounts/<account_id>": { name: sealed },
    "post /service-accounts/delete": [id],
    "put /service-accounts/<account_id>/granted-policies": { projectGrantedPolicyRequests: [] },
    "post /service-accounts/<account_id>/access-tokens": { name: sealed, encryptedPayload: sealed, key: sealed, expireAt: null },
    "post /service-accounts/<account_id>/access-tokens/revoke": { ids: [id] },
    "put /projects/<project_id>/granted-policies": { userGrantedPolicyRequests: [], groupGrantedPolicyRequests: [] },
  };
  const routes = [...source("src/api/core/secrets_manager.rs").matchAll(/^\s*#\[(get|post|put|delete|patch)\("([^"]+)"/gm)]
    .filter(([, , route]) => !route.endsWith("/secrets-manager"));
  assert.ok(routes.length >= 27, `Secrets Manager routes: ${routes.length}`);
  const errors = [];
  for (const [, method, route] of routes) {
    const path = "api" + route.replace("<org_id>", org.id).replace("?<range..>", `?${range}`).replace(/<\w+>/g, () => id);
    const body = bodies[`${method} ${route}`];
    assert.equal(body === undefined, method === "get", `A body for ${method} ${route}`);
    const response = await fetch(`${server}/${path}`, {
      method: method.toUpperCase(), redirect: "manual", body: body && JSON.stringify(body),
      headers: { Authorization: `Bearer ${account.bearer}`, "Content-Type": "application/json" },
    });
    const text = await response.text();
    if (response.status !== 404) errors.push(`${method} ${path}: ${response.status} ${text.slice(0, 150)}`);
  }
  assert.equal(errors.length, 0, `Expected 404. ${errors.length} failures:\n${errors.slice(0, 3).join("\n")}`);
  const login = await fetch(`${server}/identity/connect/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", scope: "api.secrets", client_id: id, client_secret: "test" }),
  });
  assert.equal(login.status, 400, await login.text());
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
    }, { refused: !control });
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
  await step("down.sql and removing our migrations leave everything else unchanged", () => {
    db.undo(name);
    unchanged(before, db.rows(name, false));
  });
  await step("Official without the columns", () => reopen(official, false));
  await step("Ours adds them again", () => reopen(ours, true));
}

/** What `vwsm` prints for a machine with this token. */
const vwsm = async (server, token, ...args) =>
  (await execute(vwsmCommand, args, { env: { VWSM_SERVER: server, VWSM_ACCESS_TOKEN: token }, encoding: "utf8" })).stdout.trim();

/** What a member reads: the names of the projects, and the values of these secrets or the status which refused them. */
async function sees(member, secretIds) {
  await member.account.login();
  const values = [];
  for (const id of secretIds) values.push(await member.org.secret(id).then(({ value }) => value, (error) => error.status));
  return { projects: await member.org.projects(), values, secretsManager: await member.account.secretsManager(member.org) };
}

const MEMBERS = ["ben", "cara", "dan", "erin", "fred"];

/** There and back with our data: the official version changes and deletes what rows of ours refer to. */
async function withSecrets(t, db, client) {
  const name = "secrets";
  const server = client.SERVER;
  let account, homelab, deleted, database, doomed, mail, leaves, stays, goneGroup, token;
  const members = {};
  const own = {};
  const connected = {};
  let failed = false;
  const step = (title, run) => t.test(title, { skip: failed }, async () => {
    failed = true;
    await run();
    failed = false;
  });

  await step("The official version makes accounts, members, groups and entries", async () => {
    db.create(name);
    await db.vault(name, official, async () => {
      account = await client.signUp("Anna", { orgs: ["Homelab", "Deleted later"], secretsManager: false });
      [homelab, deleted] = account.orgs;
      for (const member of MEMBERS) members[member] = await homelab.addMember(member);
      leaves = await homelab.createGroup("Leaves", [members.cara.id]);
      stays = await homelab.createGroup("Stays", [members.erin.id]);
      database = await account.createEntry("Database", { org: homelab, ...login });
      doomed = await account.createEntry("Doomed", { org: homelab, password: "doomed" });
      mail = await account.createEntry("Mail", personal);
    });
  });

  await step("Ours switches the organizations on and fills every table of ours", async () => {
    await db.vault(name, ours, async () => {
      await account.login();
      for (const org of [homelab, deleted]) await org.switchSecretsManager(true);
      for (const member of MEMBERS) {
        const project = await homelab.createProject(member);
        own[member] = { project, secret: await homelab.createSecret(project, member.toUpperCase(), `for ${member}`) };
      }
      const { ben, cara, dan, erin, fred } = members;
      // The official image knows no check box for the Secrets Manager, so who was invited there starts without it
      for (const member of [ben, cara, dan, erin, fred]) {
        assert.equal(await homelab.allowed(member.id), false, "allowed without the box");
        await homelab.allow(member.id, true);
      }
      await homelab.giveAccess(own.ben.project, { member: ben.id }, "write");
      await homelab.giveAccess(own.cara.project, { group: leaves });
      await homelab.giveAccess(own.dan.project, { member: dan.id }, "write");
      await homelab.giveAccess(own.erin.project, { group: stays }, "write");
      await homelab.giveAccess(own.fred.project, { member: fred.id });
      const web = await homelab.createProject("web");
      for (const [key, entry] of Object.entries({ database, doomed, mail })) {
        connected[key] = await homelab.createSecret(web, key.toUpperCase(), "x");
        await homelab.connect(connected[key], entry);
      }
      token = await homelab.createToken(await homelab.createMachine("ci", { [web]: "write" }, true), "ci");
      // An organization which goes away as a whole
      const project = await deleted.createProject("gone");
      const secret = await deleted.createSecret(project, "GONE", "x");
      await deleted.editSecret(secret, { value: "y" });
      await deleted.createToken(await deleted.createMachine("gone", { [project]: "read" }), "gone");
      const [{ id: ownerId }] = (await account.get(`api/organizations/${deleted.id}/users`)).data;
      goneGroup = await deleted.createGroup("Gone");
      await deleted.setAccess(project, { members: { [ownerId]: "read" }, groups: { [goneGroup]: "read" } });
      // So that "nothing" afterwards means something
      for (const member of MEMBERS) {
        assert.deepEqual(await sees(members[member], [own[member].secret]), { projects: [member], values: [`for ${member}`], secretsManager: true });
      }
      assert.equal(await vwsm(server, token, "secret", "get", connected.database), login.password);
      for (const table of TABLES) assert.ok(db.numberOf(name, table) > 0, `${table} is empty`);
      db.parents(name);
      db.ownReferences(name);
    });
  });

  await step("The official version changes a role, edits, and deletes what ours refers to", async () => {
    await db.vault(name, official, async () => {
      await account.login();
      for (const type of [1, 2]) {
        await homelab.setRole(members.dan.id, type);
        assert.equal((await account.get(`api/organizations/${homelab.id}/users/${members.dan.id}`)).type, type);
      }
      await homelab.editGroup(stays, { name: "Stays renamed" });
      await database.edit({ password: "second" });
      await homelab.removeMember(members.ben.id);
      await homelab.deleteGroup(leaves);
      await doomed.delete();
      await account.call("DELETE", `api/organizations/${deleted.id}`, { masterPasswordHash: account.passwordHash });
      const { account: fred } = members.fred;
      await fred.login();
      await fred.post("api/accounts/delete", { masterPasswordHash: fred.passwordHash });
      await checkEntry(database, { ...login, password: "second" }, [login.password]);
      await checkEntry(mail, personal);
    });
  });

  await step("Back on ours, what stayed works and what went gives nothing", async () => {
    await db.vault(name, ours, async () => {
      await account.login();
      assert.equal(await vwsm(server, token, "secret", "get", connected.database), "second");
      assert.equal(await homelab.linkState(connected.database), "vaultChanged");
      assert.equal(await homelab.linkState(connected.mail), "synced");
      // The secret stays, its connection is gone with the entry
      assert.equal(await homelab.link(connected.doomed), null);
      assert.equal((await homelab.secret(connected.doomed)).value, "doomed");

      const { ben, cara, dan, erin } = members;
      assert.deepEqual(await sees(dan, [own.dan.secret, own.ben.secret]), { projects: ["dan"], values: ["for dan", 404], secretsManager: true }, "Dan");
      assert.deepEqual(await sees(erin, [own.erin.secret]), { projects: ["erin"], values: ["for erin"], secretsManager: true }, "Erin");
      await erin.org.editSecret(own.erin.secret, { value: "still writes" });
      assert.equal((await homelab.secret(own.erin.secret)).value, "still writes");
      for (const [member, key] of [[ben, "ben"], [cara, "cara"]]) {
        assert.deepEqual(await sees(member, [own[key].secret]), { projects: [], values: [404], secretsManager: false }, key);
      }
      for (const key of ["ben", "cara", "fred"]) {
        const { members: people, groups } = await homelab.access(own[key].project);
        assert.deepEqual([people, groups], [{}, {}], key);
      }
      // Our server has removed the rows which the deletes left
      db.parents(name);
      assert.equal(db.numberOf(name, "sm_organizations", `org_uuid = '${deleted.id}'`), 0, "switch of the deleted organization");
      assert.equal(db.numberOf(name, "sm_user_access_policies"), 1, "entries of members, only the one of Dan");
      assert.equal(db.numberOf(name, "sm_group_access_policies"), 1, "entries of groups, only the one which stays");
    }, { refused: true });
    db.rows(name, true, { used: true });
  });

  await step("Both down.sql, then the official version", async () => {
    db.undo(name);
    db.rows(name, false);
    await db.vault(name, official, async () => {
      await account.login();
      await checkEntry(database, { ...login, password: "second" }, [login.password]);
    });
  });

  await step("Ours again, everything is off and empty", async () => {
    await db.vault(name, ours, async () => {
      await account.login();
      assert.deepEqual(await homelab.secretsManagerSwitch(), { enabled: false });
      await checkEntry(database, { ...login, password: "second" }, [login.password]);
    });
    db.rows(name, true, { used: true });
    for (const table of TABLES) assert.equal(db.numberOf(name, table), 0, table);
  });
}

/** The official tables have another collation than what the database has as default when ours makes its tables. */
async function otherCollation(db, client) {
  const name = "collation";
  let account, org, entry;
  db.create(name);
  await db.vault(name, official, async () => {
    account = await client.signUp("Anna", { orgs: ["Homelab"], secretsManager: false });
    [org] = account.orgs;
    entry = await account.createEntry("Database", { org, ...login });
  });
  db.otherCollation(name);
  await db.vault(name, ours, async () => {
    await account.login();
    await org.switchSecretsManager(true);
    const project = await org.createProject("web");
    const secret = await org.createSecret(project, "PASSWORD", "x");
    await org.connect(secret, entry);
    const ben = await org.addMember("Ben");
    await org.giveAccess(project, { member: ben.id }, "read");
    const group = await org.createGroup("Readers", [ben.id]);
    await org.giveAccess(project, { group }, "write");
    assert.deepEqual(await sees(ben, [secret]), { projects: ["web"], values: [login.password], secretsManager: true });
    const token = await org.createToken(await org.createMachine("ci", { [project]: "read" }), "ci");
    assert.equal(await vwsm(client.SERVER, token, "secret", "get", secret), login.password);
    db.parents(name);
    db.ownReferences(name);
  });
  db.rows(name, true, { used: true });
}

/** The row of the switch stays when it is off, and a write which waits too long for it gets 503. */
async function switchRow(db, client) {
  const name = "locked";
  db.create(name);
  await db.vault(name, ours, async () => {
    const account = await client.signUp("Anna", { orgs: ["Homelab"], secretsManager: false });
    const [org] = account.orgs;
    const rows = (where = "1 = 1") => db.numberOf(name, "sm_organizations", `org_uuid = '${org.id}' AND ${where}`);
    const [{ id: ownerId }] = (await account.get(`api/organizations/${org.id}/users`)).data;
    const by = `changed_by_member_uuid = '${ownerId}' AND changed_at IS NOT NULL`;
    assert.equal(rows(), 0, "a new organization has no row");
    for (const [enabled, where] of [[true, "enabled"], [false, "NOT enabled"], [true, "enabled"]]) {
      await org.switchSecretsManager(enabled);
      assert.equal(rows(), 1);
      assert.equal(rows(`${where} AND ${by}`), 1, `after switching to ${enabled}`);
    }

    await org.createProject("before");
    await db.locked(name, org.id, async () => {
      const start = Date.now();
      await assert.rejects(org.createProject("meanwhile"), (error) => {
        assert.equal(error.status, 503, error.message);
        assert.match(error.message, /The database is busy\. Try again\./);
        return true;
      });
      assert.ok(Date.now() - start < 10_000, `answered after ${Date.now() - start} ms`);
    });
    assert.deepEqual(await org.projects(), ["before"]);
    await org.createProject("after");
    assert.deepEqual(await org.projects(), ["after", "before"]);
  }, { busy: true });
}

/** Runs a command with its output in a file, which a failure quotes. */
async function logged(file, command, args, options) {
  const output = openSync(file, "w");
  try {
    const code = await new Promise((resolve, reject) => {
      // Without the variable, a `node --test` inside of this one reports to it and succeeds even if tests fail
      const { NODE_TEST_CONTEXT, ...parent } = process.env;
      const child = spawn(command, args, { ...options, env: { ...parent, ...options.env }, stdio: ["ignore", output, output] });
      child.on("error", reject);
      child.on("exit", resolve);
    });
    assert.equal(code, 0, `${command} ${args.join(" ")}\n${readFileSync(file, "utf8").slice(-4000)}\nThe log: ${file}`);
  } finally {
    closeSync(output);
  }
}

// Not in `folder`, so that the logs and screenshots are still there after a failure
const logs = mkdtempSync(join(tmpdir(), `${network}-logs-`));
const apiFiles = ["person-access.test.mjs", "at-once-access.test.mjs", "at-once-writes.test.mjs", "at-once-removal.test.mjs", "database-rules.test.mjs"];
const browserPort = 8364;
let passed = true;
after(() => {
  if (process.env.KEEP_LOGS) console.log(`The logs are in ${logs}`);
  else if (passed) rmSync(logs, { recursive: true, force: true });
  else console.error(`The logs are in ${logs}`);
});

// The helpers read SM_SERVER once, on import. Give each port its own module before starting the tests together.
const databases = [];
const IMAGES = ["mysql:8.4", "mariadb:11.8", "postgres:17"];
const wanted = process.env.DATABASES?.split(",") ?? IMAGES.map((image) => image.split(":")[0]);
const unknown = wanted.filter((engine) => !IMAGES.some((image) => image.startsWith(`${engine}:`)));
if (unknown.length) throw new Error(`Unknown DATABASES: ${unknown}`);
for (const image of IMAGES.filter((image) => wanted.includes(image.split(":")[0]))) {
  const port = 8361 + databases.length;
  process.env.SM_SERVER = `http://127.0.0.1:${port}`;
  const client = await import(`../web-vault-tests/helpers.mjs?port=${port}`);
  databases.push({ image, client, port, db: database(image, port) });
}

/** A test which keeps the logs if it fails. */
const kept = (t, title, run) => t.test(title, async (t) => {
  try {
    await run(t);
  } catch (error) {
    passed = false;
    throw error;
  }
});

test("Databases", { concurrency: true }, async (t) => {
  docker("network", "create", "--label", `test=${network}`, network);
  await Promise.all(databases.map(({ image, db, client, port }) => t.test(image, async (t) => {
    await db.start();
    const baseline = {};
    await kept(t, "Official alone", (t) => roundTrip(t, db, client, true, baseline));
    await kept(t, "There and back", (t) => roundTrip(t, db, client, false, baseline));
    await kept(t, "There and back with our data", (t) => withSecrets(t, db, client));
    await kept(t, "Ours on an empty database", async () => {
      db.create("fresh");
      await db.vault("fresh", ours, async () => {
        const { account, org, database } = await seed(client.signUp);
        await account.login();
        await checkEntry(database, login);
        await database.edit({ password: "second" });
        await checkEntry(database, { ...login, password: "second" }, ["first"]);
        await event(org, database, 1101);
        await off(account, org, client.SERVER);
      }, { refused: true });
      db.rows("fresh", true);
      db.ownReferences("fresh");
    });
    await kept(t, "vwsm end to end", async () => {
      db.create("vwsm");
      await db.vault("vwsm", ours, () => logged(join(logs, `${db.engine}-vwsm.log`), "cargo", ["test", "--test", "e2e", "--", "--include-ignored"], {
        cwd: join(tools, "vwsm"), env: { VWSM_TEST_SERVER: `http://127.0.0.1:${port}` },
      }), { panicsOnly: true });
    });
    await kept(t, "The row of the switch, and a row which stays locked", () => switchRow(db, client));
    if (!db.pg) await kept(t, "Another default collation than the official tables have", () => otherCollation(db, client));
  })));
});

// One after the other, each run needs much memory
test(parts === "api" ? "The tests without a page" : "The browser tests", async (t) => {
  for (const { image, db } of databases) {
    await kept(t, image, async () => {
      db.create("browser");
      const work = join(logs, `${db.engine}-browser`);
      const files = parts === "api" ? apiFiles.map((file) => join(tools, "web-vault-tests", file)) : [];
      await logged(join(logs, `${db.engine}-browser.log`), process.execPath, [join(tools, "web-vault-tests/run.mjs"), ...files], {
        cwd: tools,
        env: {
          IMAGE: ours, PLATFORM: platform(ours), DATABASE_URL: db.url("browser"), DOCKER_NETWORK: network,
          PORT: String(browserPort), WORK: work, ORG_GROUPS_ENABLED: "true",
        },
      });
    });
  }
});
