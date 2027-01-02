// The switch per organization: off is off, in the API, for vwsm and in the web vault, and on again all is there.

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { SERVER, machineLogin, request, signUp, vwsm, vwsmAdmin, vwsmAdminResult, vwsmResult } from "./helpers.mjs";
import { worldTest } from "./connected.mjs";
import { button, connected as connectedToServer, dialog, eventually, login, main, newPage, open, settled, vaultTests } from "./page.mjs";

const SWITCHED = 2291;
/** A route which only persons can call. To a machine it answers 401, whether the organization is on or not. */
const PERSON = "only persons";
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
    ["GET", `api/secrets/${org.id}/trash`, undefined, PERSON],
    ["GET", `api/organizations/${org.id}/service-accounts`, undefined, PERSON],
    ["GET", `api/service-accounts/${machine}/granted-policies`, undefined, PERSON],
    ["GET", `api/service-accounts/${machine}/access-tokens`, undefined, PERSON],
    ["GET", `api/projects/${kept}/granted-policies`, undefined, PERSON],
    ["GET", `api/organizations/${org.id}/sm-events?${range}`, undefined, PERSON],
    ["POST", `api/organizations/${org.id}/projects`, { name: sealed() }, PERSON],
    ["PUT", `api/projects/${kept}`, { name: sealed() }, PERSON],
    ["POST", `api/organizations/${org.id}/secrets`, { key: sealed(), value: sealed(), note: sealed(), projectIds: [kept] }],
    ["PUT", `api/secrets/${secret}`, { value: sealed() }],
    ["PUT", `api/secrets/${secret}/versions/restore`, { versionId: version.id }],
    ["POST", `api/organizations/${org.id}/service-accounts`, { name: sealed(), projectGrantedPolicyRequests: [] }, PERSON],
    ["PUT", `api/service-accounts/${machine}`, { name: sealed() }, PERSON],
    ["PUT", `api/service-accounts/${machine}/granted-policies`, { projectGrantedPolicyRequests: grants([kept]) }, PERSON],
    ["POST", `api/service-accounts/${machine}/access-tokens`, { name: sealed(), encryptedPayload: sealed(), key: sealed(), expireAt: null }, PERSON],
    ["POST", `api/service-accounts/${machine}/access-tokens/revoke`, { ids: [spare] }, PERSON],
    ["PUT", `api/projects/${kept}/granted-policies`, { userGrantedPolicyRequests: grants([member.id]), groupGrantedPolicyRequests: [] }, PERSON],
    ["POST", `api/secrets/${org.id}/trash/restore`, [restored], PERSON],
    ["POST", `api/secrets/${org.id}/trash/empty`, [{ id: emptied, revisionDate }], PERSON],
    ["POST", "api/secrets/delete", [deleted]],
    ["POST", "api/projects/delete", [doomed], PERSON],
    ["POST", "api/service-accounts/delete", [doomedMachine], PERSON],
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

  assert.match(await vwsmAdmin(owner, ["list-projects", org.id]), new RegExp(kept));
  await vwsmAdmin(owner, ["disable", org.id]);
  assert.deepEqual(await org.secretsManagerSwitch(), { enabled: false });
  const answered = [];
  for (const [who, as] of [["the Owner", owner.bearer], ["a member", member.account.bearer], ["the old token", bearer]]) {
    for (const [method, path, json, only] of routes) {
      const { status } = await answer(method, path, { bearer: as, json });
      const expected = as === bearer && only === PERSON ? 401 : 404;
      if (status !== expected) answered.push(`${who}: ${method} ${path} ${status}, expected ${expected}`);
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
  const listed = await vwsmAdminResult(owner, ["list-projects", org.id]);
  assert.deepEqual([listed.code, listed.stdout, listed.stderr], [1, "", `Error: /api/organizations/${org.id}/projects: 404 Resource not found.\n`]);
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

/** The page "Organization info" of the Admin Console. */
async function toSettings(page, org) {
  const target = `#/organizations/${org.id}/settings/account`;
  await page.evaluate((hash) => (location.hash = hash), target);
  await page.waitForURL((url) => url.hash === target);
  await main(page).getByRole("heading", { name: "Secrets Manager", exact: true }).waitFor();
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

  // The switch is in the settings of the organization, not in the menu of the Secrets Manager
  assert.equal(await page.getByRole("navigation").getByText("Switch off Secrets Manager").count(), 0);
  await toSettings(page, bakery);

  const question = dialog(page, "Switch off Secrets Manager?");
  await button(main(page), "Switch off Secrets Manager").click();
  assert.match(await question.innerText(), /machine accounts/i);
  assert.match(await question.innerText(), /When you switch it on again, the same access tokens work again\./);
  await button(question, "Cancel").click();
  await question.waitFor({ state: "detached" });
  assert.deepEqual(await bakery.secretsManagerSwitch(), { enabled: true });
  assert.equal(await offHeading(page).count(), 0);

  await button(main(page), "Switch off Secrets Manager").click();
  await button(question, "Switch off").click();
  await eventually(() => bakery.secretsManagerSwitch(), { enabled: false });
  // The same place switches it on again
  await button(main(page), "Switch on Secrets Manager").waitFor();
  await page.evaluate((hash) => (location.hash = hash), `#/sm/${bakery.id}`);
  await offHeading(page).waitFor();

  await toSettings(page, bakery);
  await button(main(page), "Switch on Secrets Manager").click();
  await button(main(page), "Switch off Secrets Manager").waitFor();
  await eventually(() => bakery.secretsManagerSwitch(), { enabled: true });
  await button(main(page), "Switch off Secrets Manager").click();
  await button(question, "Switch off").click();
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
    const on = (await visit()).page;
    await entryLink(on).waitFor();
    if (type === 1) {
      // Only an Owner can switch off
      await open(on, org, "secrets");
      await on.getByRole("navigation").getByText("Trash", { exact: true }).waitFor();
      assert.equal(await on.getByText("Switch off Secrets Manager").count(), 0);
    }

    await org.switchSecretsManager(false);
    const { page, asked } = await visit();
    assert.equal(await entryLink(page).count(), 0);
    for (const address of ["", `/${org.id}`, `/${org.id}/secrets`, `/${org.id}/projects/${project}`, `/${org.id}/trash`]) {
      await page.evaluate((hash) => (location.hash = hash), `#/sm${address}`);
      await page.waitForURL((url) => !url.hash.startsWith("#/sm"));
      // The vault is there, and with it the side menu
      await page.getByRole("link", { name: "Password Manager" }).first().waitFor();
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
  await settled(page);
  assert.deepEqual(asked.filter((path) => !of([path], ids[0]).length), []);
  assert.deepEqual(page.problems, []);
});

test("switching to an organization which is off asks nothing of it", { timeout: 90_000 }, async (context) => {
  const owner = await signUp("Otto", { orgs: ["Lit", "Dark"] });
  const [lit, dark] = owner.orgs;
  const ids = [dark.id];
  for (const org of [lit, dark]) {
    const project = await org.createProject("infra");
    ids.push(project, await org.createSecret(project, `${org.name} secret`, "value"));
  }
  await dark.switchSecretsManager(false);
  const ofDark = [ids[0], ...ids.slice(3)];

  const page = await newPage();
  context.after(() => page.context().close());
  const asked = watch(page);
  await login(page, owner);
  await toVault(page);
  await open(page, lit, "secrets");
  await eventually(() => asked.some((path) => path.includes(lit.id)), true);

  const switcher = page.locator("org-switcher");
  const target = switcher.getByText(/^Dark\b/).first();
  if (!(await target.isVisible())) await switcher.getByRole("button", { name: /toggle|expand/i }).first().click();
  await target.click();
  await offHeading(page).waitFor();
  await settled(page);
  assert.deepEqual(asked.filter((path) => ofDark.some((id) => path.includes(id))), []);
  assert.deepEqual(page.problems, []);
});

worldTest("a question which waits asks nothing of an organization which was switched off meanwhile", async ({ page, openVault, org, token, connected }) => {
  // Two questions, the second one waits behind the first
  const both = [await connected("FIRST", { password: "before" }), await connected("SECOND", { password: "before" })];
  for (const { id } of both) await vwsmResult(token, ["secret", "edit", id, "--value"], "rotated");
  const asked = watch(page);
  await openVault();
  const question = dialog(page, "Use the new value in your vault too?");
  await question.waitFor();
  await connectedToServer(page);
  await settled(page);

  // From before the switch, so that what the window asks while it learns of it counts
  asked.length = 0;
  const synced = page.waitForResponse((response) => new URL(response.url()).pathname === "/api/sync");
  await org.switchSecretsManager(false);
  await synced;
  await offHeading(page).waitFor();
  // Whatever is still asked of the person gets an answer
  for (let i = 0; i < both.length && (await question.isVisible()); i++) {
    await button(question, "Use in the vault").click();
    await settled(page, 1_000);
  }
  await settled(page);
  assert.deepEqual(asked.filter((path) => !path.endsWith("/secrets-manager")), []);
  for (const { entry } of both) assert.equal((await entry.read()).password, "before");
});

test("an Owner with one organization on finds the one which is off in the switcher, marked", { timeout: 90_000 }, async (context) => {
  const owner = await signUp("Orsa", { orgs: ["Lively"] });
  const [lively] = owner.orgs;
  const sleeping = await owner.createOrg("Sleepy", { secretsManager: false });
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, owner);
  await toVault(page);
  await open(page, lively, "secrets");

  const switcher = page.locator("org-switcher");
  const entry = switcher.getByRole("link", { name: /Sleepy/ }).or(switcher.getByRole("button", { name: /Sleepy/ })).first();
  if (!(await entry.isVisible())) await switcher.getByRole("button", { name: /toggle|expand/i }).first().click();
  await entry.waitFor();
  // The word stands behind the link, in the same row. Screen readers get it as part of the link's name
  const row = switcher.locator("bit-nav-item").filter({ hasText: "Sleepy" });
  assert.match(await row.innerText(), /\boff\b/i);
  await row.getByText("off", { exact: true }).waitFor();
  await switcher.getByRole("link", { name: /Sleepy.*\boff\b/i }).waitFor();
  await entry.click();
  await page.waitForURL((url) => url.hash.startsWith(`#/sm/${sleeping.id}`));
  await offHeading(page).waitFor();
  assert.deepEqual(page.problems, []);
});
