// Older rules of the contract which had no test, or only a weak one. The numbers are those of the review of them.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import {
  SERVER, encrypt, machineLogin, onVwsmRequest, request, signUp, vwsm, vwsmAdmin, vwsmAdminResult, vwsmResult,
} from "./helpers.mjs";
import { button, dialog, eventually, field, main, menu, names, nestSelect, open, openEntry, save, tick, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: [] });
// The browser has an account of its own: the web vault looks at every connected secret which its account has. Its
// organizations exist before the login, otherwise the window doesn't know them yet and leaves their pages again
const bella = await signUp("Bella", { orgs: ["Taken away", "Renamed", "Double names", "Certificates", "Names"] });
const [takenAway, renamed, doubleNames, certificates, suggestions] = bella.orgs;
const vaultTest = vaultTests(bella);

const EDITED = 2102;
const CIPHER_UPDATED = 1101;

/** An organization of its own with a project, two machine accounts and secrets which are connected to entries. */
async function world(name) {
  const org = await alice.createOrg(name);
  const project = await org.createProject("infra");
  const access = { [project]: "write" };
  const reader = await org.createMachine("Ansible", access);
  const rotator = await org.createMachine("Rotator", access, true);
  const token = await org.createToken(reader, "test");
  const trusted = await org.createToken(rotator, "test");
  const connected = async (secretName, password = "vault password") => {
    const entry = await alice.createEntry(secretName, { org, password });
    const id = await org.createSecret(project, secretName, "nothing yet");
    await org.connect(id, entry);
    return { entry, id };
  };
  return { org, project, reader, rotator, token, trusted, connected };
}

const cipherDate = async (entry) => (await alice.get(`api/ciphers/${entry.id}`)).revisionDate;

/** A change by a machine account which also has the new password of the entry. */
const withVaultPassword = async (entry, text) => ({
  password: encrypt(entry.key, text),
  lastKnownRevisionDate: await cipherDate(entry),
});

// 2: the warning, which the Ansible plugin reads from `get --json`

const warning = (id) => `Warning: the secret ${id} may be outdated. Its vault entry was changed, open the web vault to update it.\n`;

test("2: get --json and several ids warn once for each outdated secret, and stdout stays clean", async () => {
  const { token, org, project } = await world("Warnings");
  // A custom field reaches a machine account only through the secret, so it warns and gives the stored value
  const connected = async (name) => {
    const entry = await alice.createEntry(name, { org, fields: { token: `token of ${name}` } });
    const id = await org.createSecret(project, name, "nothing yet");
    await org.connect(id, entry, "token");
    await entry.edit({ fields: { token: "changed" } });
    return id;
  };
  const [a, b] = [await connected("A"), await connected("B")];
  const plain = await org.createSecret(project, "PLAIN", "plain");

  const json = await vwsmResult(token, ["secret", "get", "--json", a, plain, b]);
  assert.deepEqual([json.code, json.stderr], [0, warning(a) + warning(b)]);
  assert.deepEqual(JSON.parse(json.stdout), { [a]: "token of A", [plain]: "plain", [b]: "token of B" });

  const one = await vwsmResult(token, ["secret", "get", "--json", a]);
  assert.deepEqual([one.code, one.stderr, JSON.parse(one.stdout)], [0, warning(a), { [a]: "token of A" }]);
});

// 3 and 6: what follows a change of the entry by a machine account

/** Listens like an app. `updates(id)` counts the messages "this entry changed" (type 0) about that entry. */
async function hub(account) {
  const socket = new WebSocket(`${SERVER.replace("https", "wss")}/notifications/hub?access_token=${account.bearer}`);
  socket.binaryType = "arraybuffer";
  const frames = [];
  await new Promise((resolve, reject) => {
    socket.onerror = reject;
    socket.onopen = () => socket.send('{"protocol":"messagepack","version":1}\x1e');
    socket.onmessage = ({ data }) => {
      frames.push(Buffer.from(data));
      resolve();
    };
  });
  const isUpdate = (frame, id) => {
    const type = frame.indexOf(Buffer.from("\xa4Type", "latin1"));
    return frame.includes(id) && type >= 0 && frame[type + 5] === 0;
  };
  return { updates: (id) => frames.filter((frame) => isUpdate(frame, id)).length, close: () => socket.close() };
}

test("3: the devices of those who see the entry hear about a machine change, and only then", async (context) => {
  const { org, trusted, token, connected } = await world("Notified");
  const outsider = await org.addMember("Olga");
  const { entry, id } = await connected("ROUTER");
  const bearer = await machineLogin(trusted);
  const change = async (value, vault) =>
    request("PUT", `api/secrets/${id}`, {
      bearer,
      json: { value: org.seal(value), ...(vault && { vaultPassword: await withVaultPassword(entry, value) }) },
    });
  const [owner, other] = [await hub(alice), await hub(outsider.account)];
  context.after(() => [owner, other].forEach((one) => one.close()));

  assert.equal((await change("with the entry", true)).vaultEntryChanged, true);
  const end = Date.now() + 5_000;
  while (owner.updates(entry.id) === 0 && Date.now() < end) await sleep(50);
  assert.equal(owner.updates(entry.id), 1);

  // A machine account without the switch: the secret changes, the entry stays, so nothing is sent
  assert.equal(await vwsm(token, ["secret", "edit", id, "--value"], "secret only"), "");
  await sleep(1_000);
  assert.equal(owner.updates(entry.id), 1);
  assert.equal(other.updates(entry.id), 0);
});

test("6: the event of a changed entry names the entry, the secret and the machine account", async () => {
  const { org, rotator, trusted, connected } = await world("Events");
  const { entry, id } = await connected("ROUTER");
  await vwsm(trusted, ["secret", "edit", id, "--value"], "after");
  assert.equal((await entry.read()).password, "after");
  const day = 86_400_000;
  const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
  const { data } = await alice.get(`api/organizations/${org.id}/events?${range}`);
  const changes = data.filter((event) => event.type === CIPHER_UPDATED && event.cipherId === entry.id && event.serviceAccountId);
  assert.deepEqual(changes.map((event) => [event.secretId, event.serviceAccountId]), [[id, rotator]]);
});

// 4: a machine account never gets to know which entry a secret is connected to

test("4: no answer to a change by a machine account has a link, a vaultEntry or the id of the entry", async () => {
  const { org, project, trusted, token, connected } = await world("Answers");
  const { entry, id } = await connected("ROUTER");
  const [may, mayNot] = [await machineLogin(trusted), await machineLogin(token)];
  const versionOf = async () => (await org.versions(id)).at(-1).id;
  const clean = (answer, of) => {
    assert.equal(answer.link, null, of);
    assert.ok(!("vaultEntry" in answer), of);
    assert.ok(!JSON.stringify(answer).includes(entry.id), of);
  };

  const put = (bearer, json) => request("PUT", `api/secrets/${id}`, { bearer, json });
  const restore = (bearer, json) => request("PUT", `api/secrets/${id}/versions/restore`, { bearer, json });
  clean(await put(may, { value: org.seal("1"), vaultPassword: await withVaultPassword(entry, "1") }), "PUT with the entry");
  clean(await put(mayNot, { value: org.seal("2") }), "PUT of the secret only");
  clean(await put(may, { note: org.seal("note") }), "PUT of the note");
  clean(await restore(may, { versionId: await versionOf(), vaultPassword: await withVaultPassword(entry, "3") }), "restore with the entry");
  clean(await restore(mayNot, { versionId: await versionOf() }), "restore of the secret only");
  const body = { key: org.seal("NEW"), value: org.seal("v"), note: org.seal(""), projectIds: [project] };
  clean(await request("POST", `api/organizations/${org.id}/secrets`, { bearer: may, json: body }), "POST");
});

// 5: a restored version is a new value of the secret

test("5: a machine account which restores a version without the switch leaves the entry and marks the secret", async () => {
  const { org, reader, token, connected } = await world("Restore");
  const { entry, id } = await connected("ROUTER", "from the vault");
  assert.equal(await org.linkState(id), "synced");
  const [{ id: versionId }] = await org.versions(id);
  const answer = await request("PUT", `api/secrets/${id}/versions/restore`, { bearer: await machineLogin(token), json: { versionId } });
  assert.equal(answer.vaultEntryChanged, false);
  assert.equal((await org.secret(id)).value, "nothing yet");
  assert.equal((await entry.read()).password, "from the vault");
  const link = await org.link(id);
  assert.deepEqual(
    [link.state, link.secretChangedByServiceAccountId, link.secretChangedByOrganizationUserId, typeof link.secretChangedDate],
    ["secretChanged", reader, null, "string"],
  );
});

// 9 and 19: changes of only the connection

const revision = async (org, id) => (await org.secretJson(id)).revisionDate;
const edits = async (org, id) => (await org.events()).filter((event) => event.type === EDITED && event.secretId === id).length;
const linkTo = async (entry, field = "password") => ({
  cipherId: entry.id,
  field,
  fieldName: null,
  cipherRevisionDate: await cipherDate(entry),
});

test("9: another field, another entry and disconnecting are edits, a confirmation is not", async () => {
  const { org, connected } = await world("Links");
  const { entry, id } = await connected("ROUTER");
  const other = await alice.createEntry("OTHER", { org, password: "vault password", username: "admin" });
  const change = async (link, isEdit) => {
    const [before, count] = [await revision(org, id), await edits(org, id)];
    await alice.put(`api/secrets/${id}`, { link });
    assert.equal(await edits(org, id), count + Number(isEdit), JSON.stringify(link));
    assert.equal((await revision(org, id)) !== before, isEdit, JSON.stringify(link));
  };
  await change(await linkTo(entry), false);
  await change(await linkTo(other), true);
  await change(await linkTo(other, "username"), true);
  await change(null, true);
  await change(await linkTo(entry), true);
});

test("19: lastKnownRevisionDate counts also when only the connection changes", async () => {
  const { org, connected } = await world("Conflicts");
  const { entry, id } = await connected("ROUTER");
  const stale = await revision(org, id);
  await org.editSecret(id, { note: "changed since then" });
  const other = await alice.createEntry("OTHER", { org, password: "other" });
  const before = await org.link(id);
  for (const link of [await linkTo(other), null, await linkTo(entry)]) {
    await assert.rejects(alice.put(`api/secrets/${id}`, { link, lastKnownRevisionDate: stale }), { status: 409 });
    assert.deepEqual(await org.link(id), before);
  }
  await alice.put(`api/secrets/${id}`, { link: null, lastKnownRevisionDate: await revision(org, id) });
  assert.equal(await org.link(id), null);
});

// 14: who changed the value of a connected secret

test("14: a change by a person is named with their membership", async () => {
  const { org, connected } = await world("Editors");
  const { id } = await connected("ROUTER");
  const admin = await org.addMember("Ada", { type: 1 });
  const editor = async () => {
    const link = await org.link(id);
    return [link.state, link.secretChangedByOrganizationUserId, link.secretChangedByServiceAccountId];
  };
  await admin.org.editSecret(id, { value: "by the admin" });
  assert.deepEqual(await editor(), ["secretChanged", admin.id, null]);
  await org.editSecret(id, { value: "by the owner" });
  const { data } = await alice.get(`api/organizations/${org.id}/users`);
  assert.deepEqual(await editor(), ["secretChanged", data.find(({ email }) => email === alice.email).id, null]);
});

// 16: nothing is said about the vault for a secret without a connection

test("16: vwsm says nothing about the vault after changing a secret which is not connected", async () => {
  const { org, project, trusted } = await world("Quiet");
  const id = await org.createSecret(project, "PLAIN", "one");
  const quiet = async (args, stdin) => {
    const { code, stderr } = await vwsmResult(trusted, args, stdin);
    assert.deepEqual([code, stderr], [0, ""], args.join(" "));
  };
  await quiet(["secret", "edit", id, "--value"], "two");
  await quiet(["secret", "edit", id, "--generate"]);
  await quiet(["secret", "edit", id, "--name", "RENAMED"]);
  await quiet(["secret", "rollback", id, (await org.versions(id))[0].id]);
  await quiet(["secret", "get", id]);
});

// 11, 12, 13 and 15: vwsm admin connect-collection --nested

/** Collections with an entry for each of their names in the list, and no project yet. */
async function tree(name, collections) {
  const org = await alice.createOrg(name);
  for (const [collection, entries] of Object.entries(collections)) {
    const body = { name: org.seal(collection), users: [], groups: [] };
    const { id } = await alice.post(`api/organizations/${org.id}/collections`, body);
    for (const entry of entries) {
      const created = await alice.createEntry(entry, { org, password: `password of ${entry}` });
      await alice.post(`api/ciphers/${created.id}/collections_v2`, { collectionIds: [id] });
    }
  }
  const connect = (...more) =>
    vwsmAdminResult(alice, ["connect-collection", org.id, "Tree", "Homelab", "--nested", ...more]);
  return { org, connect };
}

/** What vwsm creates, in this order. `refuse` is the name of a project whose creation doesn't reach the server. */
function watch(context, org, refuse) {
  const created = [];
  const projects = new Map();
  onVwsmRequest((method, url, body) => {
    if (method !== "POST") return;
    if (url === `/api/organizations/${org.id}/projects`) {
      const name = org.open(JSON.parse(body).name);
      created.push(`project ${name}`);
      if (name === refuse) throw new Error(`Refused by the test: ${name}`);
    }
    if (url === `/api/organizations/${org.id}/secrets`) created.push(`secret ${org.open(JSON.parse(body).key)}`);
  });
  context.after(() => onVwsmRequest(null));
  return created;
}

/** The names of the secrets of each project. */
async function contents(org) {
  const result = {};
  for (const name of await org.projects()) {
    const { secrets } = await org.owner.get(`api/projects/${await org.projectId(name)}/secrets`);
    result[name] = secrets.map(({ key }) => org.open(key)).sort();
  }
  return result;
}

test("11: the given project is also created when only the collections inside have values", async () => {
  const { org, connect } = await tree("Children only", { Tree: [], "Tree/a": ["alpha"] });
  const dry = await connect("--dry-run");
  assert.match(dry.stdout, /^Projects to create: 2\.$/m, dry.stderr);
  assert.deepEqual(await org.projects(), []);
  const run = await connect("--yes");
  assert.equal(run.code, 0, run.stderr);
  assert.match(run.stdout, /^Projects created: 2\.$/m);
  assert.deepEqual(await contents(org), { Homelab: [], "Homelab/a": ["ALPHA_PASSWORD"] });
});

test("13: each project is created right before its first secret, the given one first", async (context) => {
  const { org, connect } = await tree("Order", { Tree: [], "Tree/b": ["bravo"], "Tree/a": ["alpha", "avocado"] });
  const created = watch(context, org);
  const run = await connect("--yes");
  assert.equal(run.code, 0, run.stderr);
  assert.deepEqual(created, [
    "project Homelab", "project Homelab/a", "secret ALPHA_PASSWORD", "secret AVOCADO_PASSWORD", "project Homelab/b", "secret BRAVO_PASSWORD",
  ]);
});

test("12: a project which can't be created loses its secrets, and the run goes on", async (context) => {
  const { org, connect } = await tree("One fails", { Tree: ["root"], "Tree/a": ["alpha"], "Tree/b": ["bravo", "banana"], "Tree/c": ["charlie"] });
  const created = watch(context, org, "Homelab/b");
  const run = await connect("--yes");
  assert.notEqual(run.code, 0);
  assert.match(run.stdout, /^Projects created: 3\.$/m, run.stderr);
  assert.match(run.stdout, /^Secrets created: 3\. Values left out: 0\.$/m);
  assert.match(run.stderr, /Secrets not created: 2$/m);
  for (const name of ["BANANA_PASSWORD", "BRAVO_PASSWORD"]) assert.match(run.stderr, new RegExp(`Error: ${name} from .* was not created`));
  assert.equal(created.filter((line) => line === "project Homelab/b").length, 1);
  assert.deepEqual(await contents(org), {
    Homelab: ["ROOT_PASSWORD"], "Homelab/a": ["ALPHA_PASSWORD"], "Homelab/c": ["CHARLIE_PASSWORD"],
  });
});

test("15: two projects with a needed name stop the run before anything is created", async (context) => {
  const { org, connect } = await tree("Double", { Tree: ["root"], "Tree/a": ["alpha"], "Tree/b": ["bravo"] });
  await org.createProject("Homelab/b");
  await org.createProject("Homelab/b");
  const created = watch(context, org);
  const run = await connect("--yes");
  assert.notEqual(run.code, 0);
  assert.match(run.stderr, /More than one project has the name Homelab\/b/);
  assert.deepEqual(created, []);
  assert.deepEqual(await org.projects(), ["Homelab/b", "Homelab/b"]);
});

// 21: a route which is gone

test("21: the events of one machine account have no route", async () => {
  const { org, reader, token } = await world("Gone");
  assert.ok(Array.isArray(await org.events()));
  for (const bearer of [alice.bearer, await machineLogin(token)]) {
    await assert.rejects(request("GET", `api/sm/events/service-accounts/${reader}`, { bearer }), { status: 404 });
  }
});

// 7, 8 and 20: access to projects is only ever added

/** Each project of a machine account, by name. Two with the same name are both listed. */
async function accessList(org, machine) {
  const { grantedProjectPolicies } = await org.owner.get(`api/service-accounts/${machine}/granted-policies`);
  const { data } = await org.owner.get(`api/organizations/${org.id}/projects`);
  return grantedProjectPolicies
    .map(({ accessPolicy }) => {
      const { name } = data.find((project) => project.id === accessPolicy.grantedProjectId);
      return `${org.open(name)} ${accessPolicy.write ? "write" : "read"}`;
    })
    .sort();
}

async function addProject(page, opened, name) {
  await opened.locator("bit-multi-select").getByRole("combobox").click();
  await page.getByRole("option", { name, exact: true }).first().click();
  // Closing the list adds them
  await opened.getByText("Assign projects to this machine account.").click();
}

vaultTest("7: taking a project away leaves the projects inside it, as rows which are saved", {}, async (page) => {
  const org = takenAway;
  const parent = await org.createProject("Apps");
  const child = await org.createProject("Apps/a");
  const machine = await org.createMachine("ci", { [parent]: "write", [child]: "read" });

  await open(page, org, "machine-accounts");
  let opened = await openEntry(page, "ci", "Edit machine account");
  await opened.getByRole("tab", { name: "Projects" }).click();
  await button(opened, "Remove Apps").click();
  await button(opened, "Remove Apps/a").waitFor();
  await save(opened);
  assert.deepEqual(await accessList(org, machine), ["Apps/a read"]);

  // Added and taken away again before the save: what came with it stays
  await org.createProject("Web");
  await org.createProject("Web/db");
  opened = await openEntry(page, "ci", "Edit machine account");
  await opened.getByRole("tab", { name: "Projects" }).click();
  await addProject(page, opened, "Web");
  await button(opened, "Remove Web/db").waitFor();
  await button(opened, "Remove Web").click();
  await button(opened, "Remove Web/db").waitFor();
  await save(opened);
  assert.deepEqual((await accessList(org, machine)).map((line) => line.split(" ")[0]), ["Apps/a", "Web/db"]);
});

vaultTest("8: renaming a project out of its parent, and deleting the parent, take no access away", {}, async (page) => {
  const org = renamed;
  const parent = await org.createProject("Apps");
  const byCommand = await org.createProject("Apps/x");
  const byDialog = await org.createProject("Apps/y");
  const machine = await org.createMachine("ci", { [parent]: "read", [byCommand]: "write", [byDialog]: "read" });

  await vwsmAdmin(bella, ["rename-project", org.id, byCommand, "elsewhere"]);
  assert.deepEqual(await accessList(org, machine), ["Apps read", "Apps/y read", "elsewhere write"]);

  await open(page, org, "projects");
  await menu(page, main(page), "Apps/y", "Edit project");
  const opened = dialog(page, "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "y");
  await page.waitForTimeout(500);
  await nestSelect(opened).click();
  await page.getByRole("option", { name: "No project", exact: true }).click();
  await save(opened);
  await eventually(async () => (await names(page)).includes("y"), true);
  assert.deepEqual(await accessList(org, machine), ["Apps read", "elsewhere write", "y read"]);

  await bella.post("api/projects/delete", [parent]);
  assert.deepEqual(await accessList(org, machine), ["elsewhere write", "y read"]);
});

vaultTest("20: picking one of two projects with the same name still adds the ones inside", {}, async (page) => {
  const org = doubleNames;
  const first = await org.createProject("Apps");
  await org.createProject("Apps");
  await org.createProject("Apps/a");

  const output = await vwsmAdmin(bella, ["create-machine", org.id, first, "by vwsm", "--nested"]);
  const machine = output.trim().split("\n").at(-1);
  assert.deepEqual(await accessList(org, machine), ["Apps read", "Apps/a read"]);

  await open(page, org, "machine-accounts");
  await button(main(page), "Add machine account").first().click();
  const opened = dialog(page, "Add machine account");
  await field(opened, "Machine account name").fill("by the dialog");
  await opened.getByRole("tab", { name: "Projects" }).click();
  await addProject(page, opened, "Apps");
  await button(opened, "Remove Apps/a").waitFor();
  await save(opened);
  await eventually(async () => (await org.machines())["by the dialog"]?.access && Object.keys((await org.machines())["by the dialog"].access).sort(), ["Apps", "Apps/a"]);
});

// 17: the web vault reads the same certificates as vwsm

/** A certificate as DER. It is not verified anywhere, so its bytes can be changed afterwards. */
const der = () =>
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=test",
    "-days", "100", "-outform", "DER",
  ], { stdio: ["ignore", "pipe", "ignore"] });
const pem = (bytes) => `-----BEGIN CERTIFICATE-----\n${bytes.toString("base64")}\n-----END CERTIFICATE-----`;

/** The outer length of the certificate written with this many bytes. */
function longLength(bytes, count) {
  assert.deepEqual([bytes[0], bytes[1]], [0x30, 0x82]);
  const length = Buffer.alloc(count);
  length.writeUInt16BE(bytes.readUInt16BE(2), count - 2);
  return Buffer.concat([Buffer.from([0x30, 0x80 + count]), length, bytes.subarray(4)]);
}

/** With these seconds in the end of the validity, which is the second of the two times. */
function endSeconds(bytes, seconds) {
  const times = [...bytes.toString("latin1").matchAll(/\d{12}Z/g)];
  assert.equal(times.length, 2);
  const changed = Buffer.from(bytes);
  changed.write(seconds, times[1].index + 10, "latin1");
  return changed;
}

vaultTest("17: the web vault takes 3 length bytes and second 59, not 4 bytes or second 60", {}, async (page) => {
  const org = certificates;
  const cert = der();
  await open(page, org, "secrets");
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, "New secret");
  await field(opened, "Name").fill("TLS");
  const line = opened.getByText(/^\s*The certificate/);
  for (const [what, bytes, read] of [
    ["3 length bytes", longLength(cert, 3), 1], ["4 length bytes", longLength(cert, 4), 0],
    ["second 59", endSeconds(cert, "59"), 1], ["second 60", endSeconds(cert, "60"), 0],
  ]) {
    await field(opened, "Value").fill(pem(bytes));
    await eventually(async () => `${what}: ${await line.count()}`, `${what}: ${read}`);
  }
  await save(opened);
  assert.equal(await org.expiry(await org.secretId("TLS")), null);
});

// 18: the suggested names are never ones which `vwsm run` refuses (Addition 13, copied from the contract)

const REFUSED = (
  "BASH_ENV ENV SHELLOPTS BASHOPTS PS0 PS1 PS2 PS4 PROMPT_COMMAND IFS PATH HOME SHELL ZDOTDIR NODE_OPTIONS NODE_PATH " +
  "JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS CURL_CA_BUNDLE REQUESTS_CA_BUNDLE OPENSSL_CONF OPENSSL_MODULES EDITOR " +
  "VISUAL SUDO_EDITOR PAGER MANPAGER SYSTEMD_PAGER LESSOPEN LESSCLOSE BROWSER SUDO_ASKPASS RSYNC_RSH CVS_RSH MAKEFLAGS " +
  "MAKEFILES MFLAGS GNUMAKEFLAGS GOFLAGS TAR_OPTIONS GCONV_PATH GLIBC_TUNABLES " +
  "FPATH MODULE_PATH BASH_LOADABLES_PATH LUA_INIT CLASSPATH PHPRC PHP_INI_SCAN_DIR R_PROFILE R_PROFILE_USER " +
  "DOTNET_STARTUP_HOOKS RUSTC_WRAPPER OPENSSL_ENGINES VIMINIT GVIMINIT EXINIT ANSIBLE_CONFIG XDG_CONFIG_HOME " +
  "CURL_HOME NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED"
).split(" ");
const PREFIXES = ["LD_", "DYLD_", "PYTHON", "PERL", "RUBY", "GEM_", "GIT_", "SSH_", "SSL_CERT_", "VWSM_", "NPM_CONFIG_"];
const isRefused = (name) => {
  const upper = name.toUpperCase();
  return REFUSED.includes(upper) || PREFIXES.some((start) => upper.startsWith(start)) || upper.endsWith("_PROXY");
};

vaultTest("18: no suggested name is one which vwsm run refuses", {}, async (page) => {
  const org = suggestions;
  // A name of only signs is left out, so that each suggestion is the name of the field alone
  const wanted = [...REFUSED, ...PREFIXES.map((start) => `${start}X`), "HTTP_PROXY", "ld_preload"];
  await bella.createEntry("***", { org, fields: Object.fromEntries(wanted.map((name) => [name, "value"])) });

  await open(page, org, "secrets");
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, "New secret");
  await button(opened, "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await picker.getByPlaceholder("Search vault").fill("***");
  await picker.getByRole("button", { name: "***" }).click();
  await tick(picker, ...wanted);
  const list = page.getByRole("dialog").filter({ hasText: "New secrets" });
  await list.locator("input.tw-font-mono").nth(wanted.length - 1).waitFor();
  const suggested = await list.locator("input.tw-font-mono").evaluateAll((all) => all.map((input) => input.value));
  assert.equal(suggested.length, wanted.length);
  assert.deepEqual(suggested.filter(isRefused), []);
  // Still recognisable
  suggested.forEach((name, at) => assert.ok(name.includes(wanted[at].toUpperCase().replace(/^_/, "")), `${wanted[at]} became ${name}`));
  await button(list, "Cancel").click();
  await button(page.getByRole("dialog").last(), "Discard edits").click().catch(() => {});
});
