// Machine accounts and their tokens. vwsm uses the tokens which the web vault creates.

import assert from "node:assert/strict";
import { signUp, vwsm, vwsmResult } from "./helpers.mjs";
import { button, choose, clipboard, dialog, eventually, field, main, menu, names, open, openEntry, rows, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Access", "Tokens"] });
const [accessing, tokens] = alice.orgs;
const vaultTest = vaultTests(alice);

const TEXT = " first\r\n\tsecond: ümläut 🔐 ";
const tab = (opened, name) => opened.getByRole("tab", { name }).click();

/** In the tab with the projects: gives access to more of them. */
async function addProjects(page, opened, permission, projects) {
  await choose(page, field(opened, "Permission"), permission);
  const picker = opened.locator("bit-multi-select").getByRole("combobox");
  await picker.click();
  for (const name of projects) await page.getByRole("option", { name }).click();
  // Closing the list adds them
  await opened.getByText("Assign projects to this machine account.").click();
  for (const name of projects) await button(opened, `Remove ${name}`).waitFor();
}

vaultTest("create a machine account and change its access", {}, async (page) => {
  for (const name of ["infra", "shop", "web"]) await accessing.createProject(name);
  await open(page, accessing, "machine-accounts");
  await button(main(page), "Add machine account").first().click();
  const created = dialog(page, "Add machine account");
  await field(created, "Machine account name").fill("ci agent");
  assert.equal(await created.getByRole("tab", { name: "Access tokens" }).count(), 0);
  await tab(created, "Projects");
  await addProjects(page, created, "Can read", ["infra", "web"]);
  await addProjects(page, created, "Can read, write", ["shop"]);
  await save(created);
  await eventually(() => names(page), ["ci agent"]);
  assert.deepEqual(await accessing.machines(), { "ci agent": { access: { infra: "read", shop: "write", web: "read" }, tokens: {} } });

  let opened = await openEntry(page, "ci agent", "Edit machine account");
  await tab(opened, "Projects");
  await choose(page, opened.getByRole("row", { name: "web" }).getByRole("combobox"), "Can read, write");
  await choose(page, opened.getByRole("row", { name: "shop" }).getByRole("combobox"), "Can read");
  await button(opened, "Remove infra").click();
  await save(opened);
  assert.deepEqual((await accessing.machines())["ci agent"].access, { shop: "read", web: "write" });

  // The name and the access don't depend on each other
  opened = await openEntry(page, "ci agent", "Edit machine account");
  await field(opened, "Machine account name").fill("deploy agent");
  await save(opened);
  await eventually(() => names(page), ["deploy agent"]);
  assert.deepEqual(await accessing.machines(), { "deploy agent": { access: { shop: "read", web: "write" }, tokens: {} } });
  await menu(page, main(page), "deploy agent", "Projects");
  opened = dialog(page, "Edit machine account");
  await button(opened, "Remove shop").click();
  await button(opened, "Remove web").click();
  await save(opened);
  assert.deepEqual(await accessing.machines(), { "deploy agent": { access: {}, tokens: {} } });

  await menu(page, main(page), "deploy agent", "Delete machine account");
  await button(dialog(page, "Delete machine account"), "Delete").click();
  await eventually(() => names(page), []);
  assert.deepEqual(await accessing.machines(), {});
});

/** Creates a token in the opened machine account and returns it. */
async function createToken(page, opened, name, expires, date) {
  await button(opened, "Create access token").click();
  const created = dialog(page, "Create access token");
  await field(created, "Name").fill(name);
  if (expires) await choose(page, field(created, "Expires"), expires);
  if (date) await field(created, "Expiration date").fill(date);
  await button(created, "Create access token").click();
  const shown = field(page.getByRole("dialog").last(), "Access token");
  await shown.waitFor();
  return await shown.inputValue();
}

async function closeToken(page) {
  const shown = page.getByRole("dialog").last();
  await button(shown.getByRole("contentinfo").or(shown.locator("footer")), "Close").click();
  await eventually(() => page.getByRole("dialog").count(), 1);
}

vaultTest("a token gives exactly the access of its machine account", {}, async (page) => {
  const [infra, web] = [await tokens.createProject("infra"), await tokens.createProject("web")];
  const readable = await tokens.createSecret(infra, "READABLE", TEXT);
  const writable = await tokens.createSecret(web, "WRITABLE", "old");
  const hidden = await tokens.createSecret(null, "HIDDEN", "value");
  await tokens.createMachine("agent", { [infra]: "read", [web]: "write" });
  await open(page, tokens, "machine-accounts");
  await menu(page, main(page), "agent", "Access tokens");
  const opened = dialog(page, "Edit machine account");
  const token = await createToken(page, opened, "laptop", "Never");

  // Only "Close" closes it, since the token can't be shown again
  await page.keyboard.press("Escape");
  await page.mouse.click(5, 400);
  await button(page.getByRole("dialog").last(), "Copy token").click();
  await eventually(() => clipboard(page), token);
  assert.equal(await field(page.getByRole("dialog").last(), "Access token").inputValue(), token);
  await closeToken(page);
  await eventually(() => rows(opened), [["laptop", "Never"]]);
  assert.ok(!(await page.content()).includes(token));

  assert.deepEqual(JSON.parse(await vwsm(token, ["secret", "get", "--json", readable])), { [readable]: TEXT });
  await vwsm(token, ["secret", "edit", writable, "--value"], "new");
  assert.equal((await tokens.secret(writable)).value, "new");
  for (const [args, input] of [[["secret", "edit", readable, "--value"], "no"], [["secret", "delete", readable]], [["secret", "get", hidden]], [["secret", "create", infra, "NEW"], "no"]]) {
    const { code, stderr } = await vwsmResult(token, args, input);
    assert.notEqual(code, 0, `${args[1]} was allowed`);
    assert.match(stderr, /404|not found|exist|write access|denied|No /i);
  }
  assert.equal((await tokens.secret(readable)).value, TEXT);
  assert.equal(await tokens.secretId("NEW"), undefined);

  // Another one stays valid when this one is revoked
  const second = await createToken(page, opened, "server", "30 days");
  await closeToken(page);
  await button(opened, "Revoke access token laptop").click();
  let question = dialog(page, "Revoke access token");
  await button(question, "Cancel").click();
  await question.waitFor({ state: "detached" });
  await vwsm(token, ["secret", "get", readable]);
  await button(opened, "Revoke access token laptop").click();
  question = dialog(page, "Revoke access token");
  await question.getByText("laptop").waitFor();
  await button(question, "Revoke access token").click();
  await eventually(async () => (await rows(opened)).map(([name]) => name), ["server"]);
  assert.notEqual((await vwsmResult(token, ["secret", "get", readable])).code, 0);
  await vwsm(second, ["secret", "get", readable]);
  await button(opened, "Cancel").click();
});

const TOO_LATE = "console: Async submit exception: Error: The expiration date must be in the future.";

vaultTest("tokens expire", { problems: [TOO_LATE, TOO_LATE] }, async (page) => {
  const project = await tokens.createProject("expiry");
  const secret = await tokens.createSecret(project, "SECRET", "value");
  const machine = await tokens.createMachine("short", { [project]: "read" });
  await open(page, tokens, "machine-accounts");
  await menu(page, main(page), "short", "Access tokens");
  const opened = dialog(page, "Edit machine account");

  // The date is in the time zone of the browser, which is the one of this computer
  const minutes = (date) => new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
  await button(opened, "Create access token").click();
  const created = dialog(page, "Create access token");
  await field(created, "Name").fill("too late");
  await choose(page, field(created, "Expires"), "Custom");
  for (const date of ["", "2020-01-01T10:00"]) {
    await field(created, "Expiration date").fill(date);
    await button(created, "Create access token").click();
    await page.getByText("The expiration date must be in the future.").first().waitFor();
  }
  assert.deepEqual((await tokens.machines()).short.tokens, {});
  await button(created, "Cancel").click();

  const end = new Date(Date.now() + 26 * 60 * 60 * 1000);
  const custom = await createToken(page, opened, "custom", "Custom", minutes(end));
  await closeToken(page);
  const usual = await createToken(page, opened, "usual");
  await closeToken(page);
  const stored = (await tokens.machines()).short.tokens;
  assert.equal(new Date(stored.custom).toISOString().slice(0, 16), end.toISOString().slice(0, 16));
  assert.ok(Math.abs(new Date(stored.usual) - Date.now() - 90 * 24 * 60 * 60 * 1000) < 60_000);
  for (const token of [custom, usual]) await vwsm(token, ["secret", "get", secret]);

  // One which ends in a moment, and stays in the list
  const short = await tokens.createToken(machine, "short", new Date(Date.now() + 1_500).toISOString());
  await vwsm(short, ["secret", "get", secret]);
  await eventually(async () => (await vwsmResult(short, ["secret", "get", secret])).code !== 0, true);
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });
  await menu(page, main(page), "short", "Access tokens");
  await eventually(async () => (await rows(opened)).filter(([, expires]) => expires.includes("Expired")).map(([name]) => name), ["short"]);
});
