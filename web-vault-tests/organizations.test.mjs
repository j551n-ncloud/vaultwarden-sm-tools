// Only the data of the organization which is open, and nothing of the Secrets Manager for members who aren't Owner or Admin.

import assert from "node:assert/strict";
import test from "node:test";
import { SERVER, signUp } from "./helpers.mjs";
import { button, dialog, eventually, field, login, main, names, newPage, open, rows, select, toast, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Alpha", "Beta"] });
const [alpha, beta] = alice.orgs;
/** One of each, with the name of its organization in it. */
async function fill(org) {
  const project = await org.createProject(`${org.name} project`);
  await org.createSecret(project, `${org.name} secret`, "value");
  await alice.post("api/secrets/delete", [await org.createSecret(project, `${org.name} trashed`, "value")]);
  await org.createMachine(`${org.name} machine`, { [project]: "read" });
  return project;
}
const alphaProject = await fill(alpha);
await fill(beta);

const vaultTest = vaultTests(alice);
const PAGES = { secrets: "secret", projects: "project", "machine-accounts": "machine", trash: "trashed" };
const sideMenu = (page) => page.getByRole("navigation");

async function switchTo(page, from, to) {
  const switcher = page.locator("org-switcher");
  const target = switcher.getByText(to.name, { exact: true });
  if (!(await target.isVisible())) await switcher.getByRole("button", { name: /toggle|expand/i }).first().click();
  await target.click();
  await page.waitForURL((url) => url.hash.startsWith(`#/sm/${to.id}`));
}

/** Everything on the page, also the side menu, is of this organization. */
async function onlyOf(page, org, other) {
  await sideMenu(page).getByText(`${org.name} project`).waitFor();
  assert.ok(!(await page.locator("body").innerText()).includes(`${other.name} `), `something of ${other.name} is shown`);
}

vaultTest("switching the organization shows only its data", {}, async (page) => {
  await open(page, alpha, "secrets");
  await eventually(() => names(page), ["Alpha secret"]);
  await onlyOf(page, alpha, beta);
  await select(page, "Alpha secret");
  await main(page).getByRole("textbox", { name: "Search" }).fill("alpha");
  await switchTo(page, alpha, beta);
  await eventually(() => names(page), ["Beta secret"]);
  await onlyOf(page, beta, alpha);
  assert.equal(await main(page).getByRole("textbox", { name: "Search" }).inputValue(), "");
  assert.equal(await main(page).getByRole("checkbox", { name: "Beta secret" }).isChecked(), false);

  for (const [path, kind] of Object.entries(PAGES)) {
    await open(page, alpha, path);
    await eventually(() => names(page), [`Alpha ${kind}`]);
    await open(page, beta, path);
    await eventually(() => names(page), [`Beta ${kind}`]);
    await onlyOf(page, beta, alpha);
  }
  await open(page, beta, "secrets");
  await button(main(page), "New secret").click();
  const created = dialog(page, "New secret");
  await field(created, "Project").click();
  await page.getByRole("option", { name: "Beta project" }).waitFor();
  assert.equal(await page.getByRole("option", { name: "Alpha project" }).count(), 0);
  await page.keyboard.press("Escape");
  await button(created, "Cancel").click();
});

vaultTest("an answer which arrives after the switch changes nothing", {}, async (page) => {
  for (const [path, kind] of Object.entries({ ...PAGES, events: null })) {
    await open(page, beta, "secrets");
    let release;
    const released = new Promise((resolve) => (release = resolve));
    const held = [];
    const ofAlpha = (url) => url.pathname.startsWith("/api/") && url.pathname.includes(alpha.id);
    await page.route(ofAlpha, async (route) => {
      held.push(route.request());
      await released;
      await route.continue();
    });
    await page.evaluate((hash) => (location.hash = hash), `#/sm/${alpha.id}/${path}`);
    await eventually(() => held.length > 0, true);
    await main(page).getByLabel("Loading").waitFor();
    // Nothing of the organization before is left while loading
    assert.equal(await main(page).locator("tbody tr").count(), 0, path);

    await switchTo(page, alpha, beta);
    await page.evaluate((hash) => (location.hash = hash), `#/sm/${beta.id}/${path}`);
    await main(page).getByLabel("Loading").waitFor({ state: "detached" });
    const shown = kind ? () => names(page) : async () => [...new Set((await rows(main(page))).map((cells) => cells[3].split(" ")[0]))].filter((name) => /^(Alpha|Beta)$/.test(name));
    const expected = kind ? [`Beta ${kind}`] : ["Beta"];
    await eventually(shown, expected);

    const answered = held.map((request) => request.response().then((response) => response.finished()));
    release();
    await Promise.all(answered);
    // There is nothing to wait for when the late answers are ignored, as they should be
    await page.waitForTimeout(500);
    assert.deepEqual(await shown(), expected, path);
    await onlyOf(page, beta, alpha);
    await page.unrouteAll({ behavior: "wait" });
  }
});

vaultTest("the address of a project of another organization shows nothing of it", {}, async (page) => {
  await open(page, beta, `projects/${alphaProject}`);
  await toast(page, "An unexpected error has occurred.");
  await button(main(page), "Try again").waitFor();
  const text = await page.locator("body").innerText();
  assert.ok(!text.includes("Alpha secret") && !text.includes("Alpha project"), text);
  assert.equal(await main(page).locator("tbody tr").count(), 0);
  // The encryption library logs that the names don't fit to this organization
  page.problems = page.problems.filter((problem) => !problem.startsWith("console: ERROR PureCrypto::"));
});

for (const [role, type] of [["a User", 2], ["a Custom member", 4]]) {
  test(`${role} sees no Secrets Manager and gets nothing by typing the address`, { timeout: 90_000 }, async (context) => {
    const owner = await signUp("Olga", { orgs: ["Family"] });
    const [family] = owner.orgs;
    const project = await family.createProject("hidden project");
    const id = await family.createSecret(project, "HIDDEN_SECRET", "hidden value");
    const member = await signUp("Mallory", { orgs: [] });
    await owner.invite(family, member, type);
    const page = await newPage();
    context.after(() => page.context().close());
    const asked = [];
    page.on("request", (request) => {
      const path = new URL(request.url()).pathname;
      if (/\/(secrets|projects|service-accounts|sm-events)(\/|$)/.test(path)) asked.push(path);
    });
    await login(page, member);
    await page.goto(`${SERVER}/#/vault`);
    await page.getByRole("heading", { level: 1 }).first().waitFor();
    assert.equal(await page.getByRole("link", { name: "Secrets Manager" }).count(), 0);

    for (const address of ["", `/${family.id}`, `/${family.id}/secrets`, `/${family.id}/projects/${project}`, `/${family.id}/machine-accounts`, `/${family.id}/events`, `/${family.id}/trash`, `/${family.id}/secrets?search=${id}`]) {
      await page.evaluate((hash) => (location.hash = hash), `#/sm${address}`);
      await page.waitForURL((url) => !url.hash.startsWith("#/sm"));
      const text = await page.locator("body").innerText();
      assert.ok(!/hidden project|HIDDEN_SECRET|hidden value/i.test(text), `${address}: ${text}`);
      assert.equal(await page.getByRole("link", { name: "Secrets Manager" }).count(), 0, address);
    }
    assert.deepEqual(asked, []);
    assert.deepEqual(page.problems, []);
  });
}
