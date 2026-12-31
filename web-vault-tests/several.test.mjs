// Several values of one vault entry, each as a secret of its own.

import assert from "node:assert/strict";
import { nothingAsked, worldTest } from "./connected.mjs";
import { vwsm } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, names, save, tick, toast } from "./page.mjs";

const PICKER = "Choose from vault";
const LOGIN = { username: "shop", password: "one", fields: { "API token": "token 1" } };

const several = (page) => dialog(page, /^New secrets/);
const combobox = (opened) => opened.getByRole("combobox");
const TAKEN = "There is already a secret with this name. Programs can't tell them apart.";

async function newSecret(page, typed = {}) {
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, /^New secret$/);
  await field(opened, "Name").waitFor();
  for (const [label, text] of Object.entries(typed)) await field(opened, label).fill(text);
  return opened;
}

async function openEntryIn(page, opened, entry) {
  await button(opened, PICKER).click();
  const picker = dialog(page, PICKER);
  await picker.getByRole("button", { name: entry }).click();
  await button(picker, "Back").waitFor();
  return picker;
}

/** Ticks the values and waits for the window with the names. */
async function pickSeveral(page, opened, entry, ...labels) {
  await tick(await openEntryIn(page, opened, entry), ...labels);
  await field(several(page), labels[0]).waitFor();
  return several(page);
}

const suggested = (opened, labels) => Promise.all(labels.map((label) => field(opened, label).inputValue()));

worldTest("a login becomes several secrets which stay in sync", async ({ page, openVault, nora, org, token }) => {
  const entry = await nora.createEntry("Shop database", { org, ...LOGIN });
  await openVault();
  const created = await newSecret(page);
  await choose(page, combobox(created), "infra");
  // Clicked in another order than they are listed
  const opened = await pickSeveral(page, created, "Shop database", "API token", "Password", "Username");
  const labels = ["Password", "Username", "API token"];
  const wanted = ["SHOP_DATABASE_PASSWORD", "SHOP_DATABASE_USERNAME", "SHOP_DATABASE_API_TOKEN"];
  assert.deepEqual(await suggested(opened, labels), wanted);
  assert.equal(await opened.getByText(TAKEN).count(), 0);
  await field(opened, "Username").fill("DB_USER");
  await save(opened);
  await toast(page, "3 secrets created");
  await created.waitFor({ state: "detached" });
  await eventually(() => names(page), ["DB_USER", "SHOP_DATABASE_API_TOKEN", "SHOP_DATABASE_PASSWORD"]);

  const ids = await Promise.all(["SHOP_DATABASE_PASSWORD", "DB_USER", "SHOP_DATABASE_API_TOKEN"].map((name) => org.secretId(name)));
  const values = () => Promise.all(ids.map(async (id) => (await org.secret(id)).value));
  assert.deepEqual(await values(), ["one", "shop", "token 1"]);
  assert.deepEqual(await Promise.all(ids.map((id) => org.linkState(id))), ["synced", "synced", "synced"]);
  assert.deepEqual(await Promise.all(ids.map(async (id) => (await org.link(id)).field)), ["password", "username", "custom"]);
  // A program gets them in the usual way, so they are in the project
  const output = await vwsm(token, ["run", "--env", "DB_USER", "--env", "SHOP_DATABASE_PASSWORD", "--", "/bin/sh", "-c", 'echo "$DB_USER $SHOP_DATABASE_PASSWORD"']);
  assert.equal(output.trim(), "shop one");

  await entry.edit({ username: "shop2", password: "two" });
  await openVault();
  await eventually(values, ["two", "shop2", "token 1"]);
  await nothingAsked(page);
});

worldTest("cancelling goes back to the new secret, with everything typed before", async ({ page, openVault, nora, org }) => {
  await nora.createEntry("Shop database", { org, ...LOGIN });
  await openVault();
  const created = await newSecret(page, { Name: "blog db", Notes: "for the blog" });
  const opened = await pickSeveral(page, created, "Shop database", "Username", "Password");
  // The name which was typed is the start of the suggested ones, and the note isn't lost
  assert.deepEqual(await suggested(opened, ["Username", "Password"]), ["BLOG_DB_USERNAME", "BLOG_DB_PASSWORD"]);
  await opened.getByText("Each of these secrets gets the note you wrote.").waitFor();
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });
  assert.deepEqual([await field(created, "Name").inputValue(), await field(created, "Notes").inputValue()], ["blog db", "for the blog"]);

  // One value is filled in as before
  await tick(await openEntryIn(page, created, "Shop database"), "Password");
  await created.getByText("Connected with Shop database (Password)").waitFor();
  assert.equal(await field(created, "Name").inputValue(), "blog db");
  await save(created);
  await eventually(() => names(page), ["blog db"]);
  assert.equal((await org.secret(await org.secretId("blog db"))).value, "one");
});

worldTest("a name which is already in the project is pointed out", async ({ page, openVault, nora, org, project }) => {
  await nora.createEntry("Shop", { org, ...LOGIN });
  await org.createSecret(project, "SHOP_PASSWORD", "other");
  await openVault();
  const created = await newSecret(page);
  await choose(page, combobox(created), "infra");
  const opened = await pickSeveral(page, created, "Shop", "Username", "Password");
  const warnings = opened.getByText(TAKEN);
  await eventually(() => warnings.count(), 1);
  // It belongs to the field with the name
  const describedBy = await field(opened, "Password").getAttribute("aria-describedby");
  assert.match(await opened.locator(`[id="${describedBy}"]`).innerText(), /already a secret with this name/);
  await choose(page, combobox(opened), "No project");
  await eventually(() => warnings.count(), 0);
  await field(opened, "Username").fill("SHOP_PASSWORD");
  await eventually(() => warnings.count(), 2);
  await field(opened, "Username").fill(" ");
  await button(opened, "Save").click();
  await eventually(() => opened.getByText("Input is required.").count(), 1);
  await field(opened, "Username").fill("SHOP_USER");
  await save(opened);
  await eventually(() => names(page), ["SHOP_PASSWORD", "SHOP_PASSWORD", "SHOP_USER"]);
});

worldTest("a failure in the middle keeps what is saved and only repeats the rest", async ({ page, openVault, nora, org }) => {
  await nora.createEntry("Shop", { org, ...LOGIN });
  await openVault();
  const failAt = async (number) => {
    let count = 0;
    await page.route(/\/api\/organizations\/[^/]+\/secrets$/, async (route) => {
      if (route.request().method() !== "POST" || ++count !== number) return route.fallback();
      await route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ object: "error", message: "Broken on purpose" }) });
    });
  };
  const failed = "500 POST /api/organizations/<id>/secrets";
  const submitFailed = "console: Async submit exception: [object Object]";
  const expectFailure = async () => {
    await toast(page, "Broken on purpose");
    await eventually(() => page.problems.includes(failed), true);
    // The form logs it too, sometimes only after the toast
    await eventually(() => page.problems.includes(submitFailed), true);
    page.problems = page.problems.filter((problem) => problem !== failed && !problem.includes("Broken on purpose") && problem !== submitFailed);
    await page.unrouteAll({ behavior: "wait" });
  };

  let opened = await pickSeveral(page, await newSecret(page), "Shop", "Password", "Username", "API token");
  await failAt(2);
  await button(opened, "Save").dblclick();
  await expectFailure();
  assert.equal(await opened.getByText("Secret created").count(), 1);
  assert.deepEqual(await Promise.all(["Password", "Username", "API token"].map((label) => field(opened, label).isDisabled())), [true, false, false]);
  assert.equal(await opened.getByText(TAKEN).count(), 0);
  await field(opened, "Username").fill("SECOND_TRY");
  await save(opened);
  await eventually(() => names(page), ["SECOND_TRY", "SHOP_API_TOKEN", "SHOP_PASSWORD"]);

  // Giving up after the first one: the list shows it, and the new secret is closed too
  opened = await pickSeveral(page, await newSecret(page, { Name: "again" }), "Shop", "Password", "Username");
  await failAt(2);
  await button(opened, "Save").click();
  await expectFailure();
  await button(opened, "Cancel").click();
  await eventually(() => page.getByRole("dialog").count(), 0);
  await eventually(() => names(page), ["AGAIN_PASSWORD", "SECOND_TRY", "SHOP_API_TOKEN", "SHOP_PASSWORD"]);
  assert.equal((await org.secret(await org.secretId("AGAIN_PASSWORD"))).value, "one");
});

worldTest("values which can't be used, and going back to another entry", async ({ page, openVault, nora, org }) => {
  await nora.createEntry("Long", { org, password: "short", fields: { huge: "x".repeat(26_192) } });
  await nora.createEntry("Shop", { org, ...LOGIN });
  await openVault();
  const picker = await openEntryIn(page, await newSecret(page), "Long");
  const box = (name) => picker.getByRole("checkbox", { name });
  assert.equal(await box(/^huge/).isDisabled(), true);
  await picker.getByText("This value is too long for a secret.").waitFor();
  assert.equal(await button(picker, "Continue").isDisabled(), true);
  await box("Password").check();
  assert.equal(await button(picker, "Continue").isDisabled(), false);
  // What was ticked before doesn't count for the next entry
  await button(picker, "Back").click();
  await picker.getByRole("button", { name: "Shop" }).click();
  await box("Username").waitFor();
  assert.equal(await box("Password").isChecked(), false);
  assert.equal(await button(picker, "Continue").isDisabled(), true);
});
