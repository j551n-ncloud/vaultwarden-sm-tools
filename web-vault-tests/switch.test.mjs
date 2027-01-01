// The switch per organization: off is off, in the API, for vwsm and in the web vault, and on again all is there.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { SERVER, machineLogin, request, signUp, vwsm, vwsmAdmin, vwsmAdminResult, vwsmResult } from "./helpers.mjs";
import { button, dialog, eventually, login, main, newPage, open, vaultTests } from "./page.mjs";

const SWITCHED = 2291;
const day = 86_400_000;

/** Status and body, also of a refusal. */
async function answer(method, path, { bearer, json, form } = {}) {
  try {
    return { status: 200, body: await request(method, path, { bearer, json, form }) };
  } catch (error) {
    if (!error.status) throw error;
    return { status: error.status, body: error.message };
  }
}

const machineForm = (token) => {
  const [, id, secret] = token.split(":")[0].split(".");
  return { grant_type: "client_credentials", scope: "api.secrets", client_id: id, client_secret: secret };
};
const loginMessage = (form) =>
  request("POST", "identity/connect/token", { form }).then(
    () => assert.fail("the login works"),
    (error) => [error.status, JSON.parse(error.message.slice(error.message.indexOf("{"))).message],
  );

async function flags(account, org) {
  const profile = await account.get("api/accounts/profile");
  const sync = await account.get("api/sync?excludeDomains=true");
  const all = [profile, sync.profile].flatMap((result) => {
    const { useSecretsManager, accessSecretsManager } = result.organizations.find(({ id }) => id === org.id);
    return [useSecretsManager, accessSecretsManager];
  });
  return [...new Set(all)];
}

test("a new organization is off, and only an Owner switches", async () => {
  const owner = await signUp("Odile", { orgs: ["New"], secretsManager: false });
  const [org] = owner.orgs;
  assert.deepEqual(await org.secretsManagerSwitch(), { enabled: false });
  assert.deepEqual(await flags(owner, org), [false]);
  await assert.rejects(org.createProject("early"), { status: 404 });

  const admin = await org.addMember("Adam", { type: 1 });
  const member = await org.addMember("Mina");
  const stranger = await signUp("Sven");
  const path = `api/organizations/${org.id}/secrets-manager`;
  assert.deepEqual(await admin.org.secretsManagerSwitch(), { enabled: false });
  for (const [account, methods] of [[admin.account, ["PUT"]], [member.account, ["GET", "PUT"]], [stranger, ["GET", "PUT"]]]) {
    for (const method of methods) {
      const json = method === "PUT" ? { enabled: true } : undefined;
      assert.equal((await answer(method, path, { bearer: account.bearer, json })).status, 404, `${account.name} ${method}`);
    }
  }
  assert.deepEqual(await org.secretsManagerSwitch(), { enabled: false });

  await org.switchSecretsManager(true);
  assert.deepEqual(await flags(owner, org), [true]);
  const project = await org.createProject("now");
  const token = await org.createToken(await org.createMachine("ci", { [project]: "read" }), "ci");
  const machine = await machineLogin(token);
  for (const method of ["GET", "PUT"]) {
    const json = method === "PUT" ? { enabled: false } : undefined;
    assert.equal((await answer(method, path, { bearer: machine, json })).status, 404, `a machine ${method}`);
    // Also an Admin doesn't, while it is on
    assert.equal((await answer(method, path, { bearer: admin.account.bearer, json })).status, method === "GET" ? 200 : 404, `an Admin ${method}`);
  }
  // Each change has its event, a switch to what it is already has none
  const switches = async () => (await org.events()).filter(({ type }) => type === SWITCHED).length;
  assert.equal(await switches(), 1);
  await org.switchSecretsManager(true);
  assert.equal(await switches(), 1);
});

test("for an organization which is off nothing answers, and on again all is there", async () => {
  const owner = await signUp("Olaf", { orgs: ["Resting"] });
  const [org] = owner.orgs;
  const kept = await org.createProject("kept");
  const doomed = await org.createProject("doomed");
  const secret = await org.createSecret(kept, "KEPT", "first");
  await org.editSecret(secret, { value: "second" });
  const [version] = await org.versions(secret);
  const deleted = await org.createSecret(kept, "DELETED", "x");
  const restored = await org.createSecret(kept, "RESTORED", "x");
  const emptied = await org.createSecret(kept, "EMPTIED", "x");
  await org.deleteSecret(restored);
  await org.deleteSecret(emptied);
  const { secrets: trashed } = await owner.get(`api/secrets/${org.id}/trash`);
  const { revisionDate } = trashed.find(({ id }) => id === emptied);
  const machine = await org.createMachine("ci", { [kept]: "write" });
  const doomedMachine = await org.createMachine("old", {});
  const token = await org.createToken(machine, "ci");
  await org.createToken(machine, "spare");
  const { data: tokens } = await owner.get(`api/service-accounts/${machine}/access-tokens`);
  const spare = tokens.find(({ name }) => org.open(name) === "spare").id;
  const member = await org.addMember("Mara");
  await org.giveAccess(kept, { member: member.id }, "write");

  const sealed = () => org.seal("changed");
  const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
  const grants = (ids) => ids.map((grantedId) => ({ grantedId, read: true, write: true }));
  // Every route of the Secrets Manager, in an order in which all of them succeed while it is on
  const routes = [
    ["GET", `api/organizations/${org.id}/projects`],
    ["GET", `api/organizations/${org.id}/secrets`],
    ["GET", `api/projects/${kept}/secrets`],
    ["GET", `api/secrets/${secret}`],
    ["GET", `api/secrets/${secret}/versions`],
    ["GET", `api/secrets/${org.id}/trash`],
    ["GET", `api/organizations/${org.id}/service-accounts`],
    ["GET", `api/service-accounts/${machine}/granted-policies`],
    ["GET", `api/service-accounts/${machine}/access-tokens`],
    ["GET", `api/projects/${kept}/granted-policies`],
    ["GET", `api/organizations/${org.id}/sm-events?${range}`],
    ["POST", `api/organizations/${org.id}/projects`, { name: sealed() }],
    ["PUT", `api/projects/${kept}`, { name: sealed() }],
    ["POST", `api/organizations/${org.id}/secrets`, { key: sealed(), value: sealed(), note: sealed(), projectIds: [kept] }],
    ["PUT", `api/secrets/${secret}`, { value: sealed() }],
    ["PUT", `api/secrets/${secret}/versions/restore`, { versionId: version.id }],
    ["POST", `api/organizations/${org.id}/service-accounts`, { name: sealed(), projectGrantedPolicyRequests: [] }],
    ["PUT", `api/service-accounts/${machine}`, { name: sealed() }],
    ["PUT", `api/service-accounts/${machine}/granted-policies`, { projectGrantedPolicyRequests: grants([kept]) }],
    ["POST", `api/service-accounts/${machine}/access-tokens`, { name: sealed(), encryptedPayload: sealed(), key: sealed(), expireAt: null }],
    ["POST", `api/service-accounts/${machine}/access-tokens/revoke`, { ids: [spare] }],
    ["PUT", `api/projects/${kept}/granted-policies`, { userGrantedPolicyRequests: grants([member.id]), groupGrantedPolicyRequests: [] }],
    ["POST", `api/secrets/${org.id}/trash/restore`, [restored]],
    ["POST", `api/secrets/${org.id}/trash/empty`, [{ id: emptied, revisionDate }]],
    ["POST", "api/secrets/delete", [deleted]],
    ["POST", "api/projects/delete", [doomed]],
    ["POST", "api/service-accounts/delete", [doomedMachine]],
  ];
  assert.equal(routes.length, 27, "the server has 27 routes");

  /** What is stored, as far as the Owner sees it. */
  const stored = async () => ({
    projects: await org.projects(),
    secrets: (await org.listSecrets()).map(({ id, revisionDate }) => [id, revisionDate]),
    trash: await org.trash(),
    history: await org.history(secret),
    machines: await org.machines(),
    access: await org.access(kept),
  });

  // First on, so that the refusals afterwards mean something
  const bearer = await machineLogin(token);
  assert.equal(await vwsm(token, ["secret", "get", secret]), "second\n");
  assert.equal((await answer("GET", `api/secrets/${secret}`, { bearer })).status, 200);
  assert.equal((await member.org.secret(secret)).value, "second");
  assert.deepEqual([await flags(owner, org), await flags(member.account, org)], [[true], [true]]);
  const before = await stored();
  const events = await org.events();

  await vwsmAdmin(owner, ["disable", org.id]);
  assert.deepEqual(await org.secretsManagerSwitch(), { enabled: false });
  const answered = [];
  for (const [who, as] of [["the Owner", owner.bearer], ["a member", member.account.bearer], ["the old token", bearer]]) {
    for (const [method, path, json] of routes) {
      const { status } = await answer(method, path, { bearer: as, json });
      // The paths which are for persons only answer 401 to a machine, whether the organization is on or not
      if (status !== 404 && !(as === bearer && status === 401)) answered.push(`${who}: ${method} ${path} ${status}`);
    }
  }
  assert.deepEqual(answered, []);
  assert.deepEqual([await flags(owner, org), await flags(member.account, org)], [[false], [false]]);
  assert.equal((await owner.get(`api/organizations/${org.id}`)).useSecretsManager, false);
  // The same answer as for a token which nobody has
  const unknown = await loginMessage({ ...machineForm(token), client_id: randomUUID() });
  assert.deepEqual(await loginMessage(machineForm(token)), unknown);
  const refused = await vwsmResult(token, ["secret", "get", secret]);
  assert.deepEqual([refused.code, refused.stdout], [1, ""]);
  assert.match(refused.stderr, /400 Invalid access token/);
  assert.notEqual((await vwsmAdminResult(owner, ["list-projects", org.id])).code, 0);
  // The password manager works
  const entry = await owner.createEntry("Still works", { org, password: "yes" });
  assert.equal((await entry.read()).password, "yes");

  await vwsmAdmin(owner, ["enable", org.id]);
  // Only the two switches since then: nothing of what was refused
  const since = (await org.events()).slice(0, -events.length);
  assert.deepEqual(since.map(({ type }) => type), [SWITCHED, SWITCHED]);
  assert.deepEqual(await stored(), before);
  assert.equal(await vwsm(token, ["secret", "get", secret]), "second\n");

  // The same requests succeed while it is on
  const failed = [];
  for (const [method, path, json] of routes) {
    const { status, body } = await answer(method, path, { bearer: owner.bearer, json });
    const denied = body?.data?.some?.((item) => item.error);
    if (status !== 200 || denied) failed.push(`${method} ${path}: ${status} ${JSON.stringify(body).slice(0, 200)}`);
  }
  assert.deepEqual(failed, []);
});

// The web vault

const SM_PATH = /\/api\/(.*\/)?(secrets|projects|service-accounts|sm-events|secrets-manager)(\/|$)/;

/** Collects the paths of the requests to the Secrets Manager. */
function watch(page) {
  const asked = [];
  page.on("request", (sent) => {
    const { pathname } = new URL(sent.url());
    if (SM_PATH.test(pathname)) asked.push(pathname);
  });
  return asked;
}

const OFF = "Secrets Manager is off for this organization";
const offHeading = (page) => page.getByRole("heading", { level: 1, name: OFF });
const entryLink = (page) => page.getByRole("link", { name: "Secrets Manager" });

/** A new account first gets asked to add the browser extension, and the vault comes after that. */
async function toVault(page) {
  await page.waitForURL(/#\/(vault|setup-extension)/);
  if (page.url().includes("setup-extension")) {
    await page.getByRole("button", { name: "Add it later" }).or(page.getByRole("link", { name: "Add it later" })).click();
    await page.getByRole("link", { name: "Skip to web app" }).click();
  }
  await page.waitForURL(/#\/vault/);
  // A welcome can come after that. Behind it nothing has a role, so every "there is no entry" would pass
  const welcome = page.getByRole("dialog").getByRole("button", { name: "Skip" });
  await welcome.waitFor({ timeout: 5_000 }).then(() => welcome.click(), () => {});
  await page.getByRole("link", { name: "Password Manager" }).first().waitFor();
}

const olive = await signUp("Olive", { orgs: ["Bakery"], secretsManager: false });
const [bakery] = olive.orgs;

vaultTests(olive)("an Owner switches on, and off with a question", {}, async (page) => {
  const asked = watch(page);
  await toVault(page);
  await entryLink(page).click();
  await offHeading(page).waitFor();
  assert.deepEqual(asked.filter((path) => !path.endsWith("/secrets-manager")), []);

  await button(main(page), "Switch on Secrets Manager").click();
  await offHeading(page).waitFor({ state: "detached" });
  await eventually(() => bakery.secretsManagerSwitch(), { enabled: true });
  await open(page, bakery, "secrets");

  const question = dialog(page, "Switch off Secrets Manager?");
  await button(page, "Switch off Secrets Manager").click();
  assert.match(await question.innerText(), /machine accounts/i);
  await button(question, "Cancel").click();
  await question.waitFor({ state: "detached" });
  assert.deepEqual(await bakery.secretsManagerSwitch(), { enabled: true });
  assert.equal(await offHeading(page).count(), 0);

  await button(page, "Switch off Secrets Manager").click();
  await button(question, "Switch off").click();
  await offHeading(page).waitFor();
  await eventually(() => bakery.secretsManagerSwitch(), { enabled: false });
});

for (const [role, type] of [["a User", 2], ["an Admin", 1]]) {
  test(`${role} sees no entry while it is off`, { timeout: 90_000 }, async (context) => {
    const owner = await signUp("Oskar", { orgs: ["Closed"] });
    const [org] = owner.orgs;
    const project = await org.createProject("hidden project");
    await org.createSecret(project, "HIDDEN_SECRET", "hidden value");
    const member = await org.addMember("Nils", { type });
    if (type === 2) await org.giveAccess(project, { member: member.id }, "write");

    const visit = async () => {
      const page = await newPage();
      context.after(() => page.context().close());
      const asked = watch(page);
      await login(page, member.account);
      await toVault(page);
      return { page, asked };
    };
    // There while it is on, so that the checks afterwards mean something
    await entryLink((await visit()).page).waitFor();

    await org.switchSecretsManager(false);
    const { page, asked } = await visit();
    assert.equal(await entryLink(page).count(), 0);
    for (const address of ["", `/${org.id}`, `/${org.id}/secrets`, `/${org.id}/projects/${project}`, `/${org.id}/trash`]) {
      await page.evaluate((hash) => (location.hash = hash), `#/sm${address}`);
      await page.waitForURL((url) => !url.hash.startsWith("#/sm"));
      assert.ok(!/hidden project|HIDDEN_SECRET/.test(await page.locator("body").innerText()), address);
      assert.equal(await entryLink(page).count(), 0, address);
    }
    assert.deepEqual(asked, []);
    assert.deepEqual(page.problems, []);
  });
}

test("the web vault asks nothing for an organization which is off, also after the login", { timeout: 90_000 }, async (context) => {
  const owner = await signUp("Orla", { orgs: ["Open", "Shut"] });
  const [opened, shut] = owner.orgs;
  // A connected secret in each, which the web vault looks at after a login
  const ids = [];
  for (const org of [opened, shut]) {
    const entry = await owner.createEntry("Database", { org, password: "first" });
    const secret = await org.createSecret(await org.createProject("infra"), "PASSWORD", "x");
    await org.connect(secret, entry);
    ids.push([org.id, secret]);
  }
  const of = (asked, [org, secret]) => asked.filter((path) => path.includes(org) || path.includes(secret));

  const visit = async () => {
    const page = await newPage();
    context.after(() => page.context().close());
    const asked = watch(page);
    await login(page, owner);
    await toVault(page);
    return { page, asked };
  };
  const first = await visit();
  await eventually(() => ids.map((each) => of(first.asked, each).length > 0), [true, true]);

  await shut.switchSecretsManager(false);
  const { page, asked } = await visit();
  await eventually(() => of(asked, ids[0]).length > 0, true);
  // Nothing to wait for if nothing is asked, as it should be
  await page.waitForTimeout(3_000);
  assert.deepEqual(asked.filter((path) => !of([path], ids[0]).length), []);
  assert.deepEqual(page.problems, []);
});
