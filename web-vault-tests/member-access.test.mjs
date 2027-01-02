// The Secrets Manager is given to each member with a check box, like in Bitwarden. An Owner or Admin always has it.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { dialog, eventually, main, names, open, save, toVault, vaultTests } from "./page.mjs";

const olga = await signUp("Olga", { orgs: ["Boxes", "Pages"] });
const [boxes, pages] = olga.orgs;

test("a member needs the box and an entry, and the entries wait while the box is off", async () => {
  const project = await boxes.createProject("shop");
  await boxes.createSecret(project, "SHOP_KEY", "value");
  const mia = await boxes.addMember("Mia");
  assert.equal(await boxes.allowed(mia.id), true);
  // Allowed, and no entry yet
  assert.equal(await mia.account.secretsManager(boxes), false);

  await boxes.giveAccess(project, { member: mia.id }, "write");
  assert.equal(await mia.account.secretsManager(boxes), true);
  assert.deepEqual(await mia.org.projects(), ["shop"]);

  // The same answers as for a member who never had an entry
  const zoe = await boxes.addMember("Zoe");
  const answers = async ({ org }) => {
    const all = [];
    for (const ask of [() => org.projects(), () => org.createSecret(project, "MORE", "value")]) {
      all.push(await ask().then((value) => ["ok", value], (error) => ["refused", error.status]));
    }
    return all;
  };
  await boxes.allow(mia.id, false);
  assert.equal(await boxes.allowed(mia.id), false);
  assert.equal(await mia.account.secretsManager(boxes), false);
  assert.deepEqual(await answers(mia), await answers(zoe));
  assert.deepEqual((await answers(mia))[1], ["refused", 404]);
  // The entry is still there, and says that it does nothing
  const list = await olga.get(`api/projects/${project}/granted-policies`);
  assert.deepEqual(list.userGrantedPolicies.map(({ organizationUserId, write, allowed }) => [organizationUserId, write, allowed]), [
    [mia.id, true, false],
  ]);

  await boxes.allow(mia.id, true);
  assert.equal(await mia.account.secretsManager(boxes), true);
  assert.deepEqual(await mia.org.projects(), ["shop"]);
});

test("an invite without the box is not allowed, and an edit without it changes nothing", async () => {
  const project = await boxes.createProject("old client");
  const nora = await boxes.addMember("Nora", { allowed: null });
  assert.equal(await boxes.allowed(nora.id), false);
  await boxes.giveAccess(project, { member: nora.id }, "read");
  assert.equal(await nora.account.secretsManager(boxes), false);

  await boxes.allow(nora.id, true);
  // `setRole` sends no box
  await boxes.setRole(nora.id, 2);
  assert.equal(await boxes.allowed(nora.id), true);
  assert.equal(await nora.account.secretsManager(boxes), true);
});

test("an Owner or Admin always has it, whatever is sent", async () => {
  const adam = await boxes.addMember("Adam", { type: 1, allowed: false });
  assert.equal(await boxes.allowed(adam.id), true);
  assert.equal(await adam.account.secretsManager(boxes), true);
  await boxes.allow(adam.id, false);
  assert.equal(await boxes.allowed(adam.id), true);
  assert.equal(await adam.account.secretsManager(boxes), true);
});

test("while the organization is off nobody has the box, and it is kept", async () => {
  const project = await boxes.createProject("kept");
  const kai = await boxes.addMember("Kai");
  await boxes.giveAccess(project, { member: kai.id }, "read");
  await boxes.switchSecretsManager(false);
  assert.equal(await boxes.allowed(kai.id), false);
  await boxes.switchSecretsManager(true);
  assert.equal(await boxes.allowed(kai.id), true);
  assert.equal(await kai.account.secretsManager(boxes), true);
});

const project = await pages.createProject("web");
await pages.createSecret(project, "WEB_KEY", "value");
const paul = await pages.addMember("Paul");
await pages.giveAccess(project, { member: paul.id }, "read");

const toMembers = async (page) => {
  const target = `#/organizations/${pages.id}/members`;
  await page.evaluate((hash) => (location.hash = hash), target);
  await page.waitForURL((url) => url.hash.startsWith(target));
  await main(page).getByText(paul.account.email).first().waitFor();
};
const rowOf = (page, account) => main(page).locator("tbody tr").filter({ hasText: account.email });
const BOX = "This user can access Secrets Manager";
const close = async (opened) => {
  await opened.getByRole("button", { name: "Close" }).first().click();
  await opened.waitFor({ state: "detached" });
};

vaultTests(olga)("the member list marks who has it, and the dialog of a member takes it away", {}, async (page) => {
  await toMembers(page);
  await rowOf(page, paul.account).getByText("Secrets Manager", { exact: true }).waitFor();
  // The Owner has it by the role
  await rowOf(page, olga).getByText("Secrets Manager", { exact: true }).waitFor();

  await rowOf(page, olga).getByRole("button", { name: "Olga" }).click();
  let opened = dialog(page, /member/i);
  await opened.getByLabel(BOX).waitFor();
  assert.equal(await opened.getByLabel(BOX).isChecked(), true);
  assert.equal(await opened.getByLabel(BOX).isDisabled(), true);
  await opened.getByText("Owners and Admins always have access to Secrets Manager.").waitFor();
  await close(opened);

  await rowOf(page, paul.account).getByRole("button", { name: "Paul" }).click();
  opened = dialog(page, /member/i);
  await opened.getByLabel(BOX).waitFor();
  assert.equal(await opened.getByLabel(BOX).isChecked(), true);
  await opened.getByLabel(BOX).uncheck();
  await save(opened);
  await eventually(() => pages.allowed(paul.id), false);
  await eventually(() => rowOf(page, paul.account).getByText("Secrets Manager", { exact: true }).count(), 0);
  await eventually(() => paul.account.secretsManager(pages), false);

  // The project says why the entry does nothing
  await open(page, pages, "projects");
  await eventually(() => names(page), ["web"]);
  await main(page).locator("tbody tr").filter({ hasText: "web" }).getByRole("button", { name: "Options" }).click();
  await page.getByRole("menuitem", { name: "Edit project" }).click();
  opened = dialog(page, "Edit project");
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.getByText("No Secrets Manager", { exact: true }).waitFor();
  await close(opened);
});

vaultTests(paul.account)("a member whose box was taken away has no Secrets Manager, and gets it back with the box", {}, async (page) => {
  await toVault(page);
  await pages.allow(paul.id, false);
  const entry = page.getByRole("link", { name: "Secrets Manager" });
  await eventually(() => entry.count(), 0);
  await pages.allow(paul.id, true);
  await entry.first().waitFor();
  await open(page, pages, "secrets");
  await eventually(() => names(page), ["WEB_KEY"]);
});
