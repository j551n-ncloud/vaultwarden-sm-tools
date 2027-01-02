// The pages "Import data" and "Export data": the file, what is written, and who has them.

import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PASSWORD, signUp, vwsmAdmin } from "./helpers.mjs";
import { button, dialog, eventually, field, main, names, open, toVault, toast, vaultTests } from "./page.mjs";

const olga = await signUp("Olga", { orgs: ["Source", "Target", "Sample", "Reuse", "Refused", "Stopped", "Pages", "Nested", "Cross", "Back"] });
const [source, target, sample, reuse, refused, stopped, pages, nested, cross, back] = olga.orgs;
const vaultTest = vaultTests(olga);

const READ = 2100;

async function exportFile(page, org) {
  await open(page, org, "export");
  await main(page).getByText("The file holds every value in clear text.").waitFor();
  await button(main(page), "Export data").click();
  const verify = dialog(page, "Export data");
  await field(verify, "Master password").fill(PASSWORD);
  const download = page.waitForEvent("download");
  await button(verify, "Export data").click();
  const saved = await download;
  assert.match(saved.suggestedFilename(), /^vaultwarden_secrets_export_\d{4}-\d\d-\d\d\.json$/);
  await verify.waitFor({ state: "detached" });
  return JSON.parse(await readFile(await saved.path(), "utf8"));
}

/** Without ids, and in one order. */
function content({ projects, secrets }) {
  const nameOf = new Map(projects.map(({ id, name }) => [id, name]));
  return {
    projects: projects.map(({ name }) => name).sort(),
    secrets: secrets
      .map(({ key, value, note, projectIds }) => ({ key, value, note, projects: projectIds.map((id) => nameOf.get(id)) }))
      .sort((a, b) => a.key.localeCompare(b.key)),
  };
}

/** Chooses the file or pastes the text, and presses the button of the page. */
async function start(page, org, { text, file }) {
  await open(page, org, "import");
  if (file) {
    await main(page).locator("input[type=file]").setInputFiles({ name: "import.json", mimeType: "application/json", buffer: Buffer.from(file) });
  }
  if (text !== undefined) await main(page).getByRole("textbox").fill(text);
  await button(main(page), "Import data").click();
}

/** Says yes to the question, which has to have these parts. */
async function confirm(page, ...parts) {
  const question = dialog(page, "Import data");
  for (const part of parts) await question.getByText(part).waitFor();
  await button(question, "Import data").click();
  await question.waitFor({ state: "detached" });
}

const result = (page) => main(page).getByRole("alert");
const resultIs = (page, expected) => eventually(async () => (await result(page).innerText()).trim(), expected);

const nothingIn = async (org) => {
  assert.deepEqual(await org.projects(), []);
  assert.deepEqual(await org.listSecrets(), []);
};

vaultTest("export, import into an empty organization and export again", {}, async (page) => {
  const web = await source.createProject("web");
  const db = await source.createProject("web/db");
  await source.createProject("empty 🔑");
  const ids = [
    await source.createSecret(web, "DB_PASSWORD", "first line\nsecond \"line\"\t€", "a note\nof two lines"),
    await source.createSecret(db, "HIDDEN\u200bNAME", "value with \u200b too"),
    await source.createSecret(null, "ALONE", " spaces around "),
  ];
  const trashed = await source.createSecret(web, "IN_TRASH", "gone");
  assert.equal(await source.deleteSecret(trashed), null);

  const first = await exportFile(page, source);
  await toast(page, "Data successfully exported");
  assert.deepEqual(content(first), {
    projects: ["empty 🔑", "web", "web/db"],
    secrets: [
      { key: "ALONE", value: " spaces around ", note: "", projects: [] },
      { key: "DB_PASSWORD", value: "first line\nsecond \"line\"\t€", note: "a note\nof two lines", projects: ["web"] },
      { key: "HIDDEN\u200bNAME", value: "value with \u200b too", note: "", projects: ["web/db"] },
    ],
  });
  assert.deepEqual(first.secrets.map(({ id }) => id).sort(), [...ids].sort());
  assert.deepEqual(first.projects.map(({ id }) => id).includes(web), true);
  // Each value which was read is in the event log
  const read = (await source.events()).filter(({ type }) => type === READ).map(({ secretId }) => secretId);
  assert.deepEqual([...new Set(read)].sort(), [...ids].sort());

  await start(page, target, { file: JSON.stringify(first) });
  await confirm(page, "Projects to create: 3. Secrets to create: 3.");
  await resultIs(page, "The import is done. Created projects: 3. Created secrets: 3.");
  assert.deepEqual(content(await exportFile(page, target)), content(first));
});

vaultTest("the sample of the Bitwarden help page imports", {}, async (page) => {
  // Written from the documented format
  const text = JSON.stringify({
    projects: [{ id: "00000000-0000-0000-0000-000000000001", name: "web" }],
    secrets: [{
      key: "DB_PASSWORD", value: "...", note: "", id: "00000000-0000-0000-0000-000000000002",
      projectIds: ["00000000-0000-0000-0000-000000000001"],
    }],
  });
  await start(page, sample, { text });
  await confirm(page, "Projects to create: 1. Secrets to create: 1.");
  await resultIs(page, "The import is done. Created projects: 1. Created secrets: 1.");
  assert.equal(await main(page).getByRole("textbox").inputValue(), "");
  assert.deepEqual(await sample.projects(), ["web"]);
  assert.deepEqual(await sample.secret(await sample.secretId("DB_PASSWORD")), { name: "DB_PASSWORD", value: "...", note: "", project: "web" });
});

vaultTest("a project with the same name is reused, a secret with the same name is created again", {}, async (page) => {
  const web = await reuse.createProject("web");
  await reuse.createSecret(web, "SAME", "old");
  const text = JSON.stringify({
    projects: [{ id: "a", name: "web" }, { id: "b", name: "new" }],
    secrets: [{ key: "SAME", value: "new", note: "", projectIds: ["a"] }, { key: "SAME", value: "other", note: "", projectIds: ["b"] }],
  });

  await start(page, reuse, { text });
  await dialog(page, "Import data").getByText("Projects to create: 1. Secrets to create: 2.").waitFor();
  await button(dialog(page, "Import data"), "Cancel").click();
  await dialog(page, "Import data").waitFor({ state: "detached" });
  assert.deepEqual(await reuse.projects(), ["web"]);
  assert.equal((await reuse.listSecrets()).length, 1);

  await button(main(page), "Import data").click();
  await confirm(page, /because one with the same name is there: 1\. .*already in the same project: 1\./);
  await resultIs(page, "The import is done. Created projects: 1. Created secrets: 2.");
  assert.deepEqual(await reuse.projects(), ["new", "web"]);
  assert.equal(await reuse.projectId("web"), web);
  const secrets = await Promise.all((await reuse.listSecrets()).map(({ id }) => reuse.secret(id)));
  assert.deepEqual(secrets.map(({ value, project }) => [project, value]).sort(), [["new", "other"], ["web", "new"], ["web", "old"]]);
});

vaultTest("a refused file writes nothing, and no message has a value", {}, async (page) => {
  const project = { id: "a", name: "web" };
  const good = { key: "FINE", value: "TOPSECRET", note: "", projectIds: ["a"] };
  const file = (...secrets) => JSON.stringify({ projects: [project], secrets: [good, ...secrets] });
  const second = (reason) => `Secret 2 (BAD): ${reason} Nothing was created.`;
  const cases = [
    ['{"value": TOPSECRET', "This is not valid JSON. Nothing was created."],
    [JSON.stringify({ secrets: [good] }), 'The file needs the lists "projects" and "secrets". Nothing was created.'],
    [JSON.stringify({ projects: [project, { id: "b", name: "" }], secrets: [] }), "Project 2 (): The name is missing. Nothing was created."],
    [JSON.stringify({ projects: [project, project], secrets: [] }), "Project 2 (web): The id is used twice. Nothing was created."],
    [JSON.stringify({ projects: [{ name: "web" }], secrets: [] }), "Project 1 (web): The id is missing or not a text. Nothing was created."],
    [file({ key: "", value: "TOPSECRET" }), "Secret 2 (): The key is missing. Nothing was created."],
    [file({ key: "BAD", value: "" }), second("The value is missing.")],
    [file({ key: "BAD", value: "TOPSECRET", projectIds: ["a", "a"] }), second("A secret can only be in one project.")],
    [file({ key: "BAD", value: "TOPSECRET", projectIds: ["x"] }), second("The project is not in the file.")],
    [file({ key: "BAD", value: "TOPSECRET".repeat(3000) }), second("The value is too long.")],
    [file({ key: "BAD", value: "v", note: "n".repeat(7440) }), second("The note is too long.")],
    [file({ key: "k".repeat(688), value: "v" }), `Secret 2 (${"k".repeat(100)}…): The name is too long. Nothing was created.`],
  ];
  for (const [text, message] of cases) {
    await start(page, refused, { text });
    await resultIs(page, message);
  }
  assert.equal(await page.getByRole("dialog").count(), 0);
  await nothingIn(refused);
});

// The project of the second secret is deleted while the question is open, so the server refuses that one
vaultTest("a write which fails stops the import and says how far it got", { problems: ["404 POST /api/organizations/<id>/secrets"] }, async (page) => {
  const web = await stopped.createProject("web");
  const secrets = [["FIRST", []], ["SECOND", ["a"]], ["NEVER", []]]
    .map(([key, projectIds]) => ({ key, value: "TOPSECRET", note: "", projectIds }));
  await start(page, stopped, { text: JSON.stringify({ projects: [{ id: "a", name: "web" }, { id: "b", name: "new" }], secrets }) });
  await dialog(page, "Import data").getByText("Projects to create: 1. Secrets to create: 3.").waitFor();
  await stopped.owner.post("api/projects/delete", [web]);
  await confirm(page);
  await result(page).getByText("Failed: secret 2 (SECOND).").waitFor();
  const shown = await result(page).innerText();
  assert.match(shown, /^The import stopped\. Created projects: 1\. Created secrets: 1\. Nothing was taken back\./);
  assert.doesNotMatch(shown, /TOPSECRET/);
  assert.deepEqual(await stopped.projects(), ["new"]);
  assert.equal((await stopped.listSecrets()).length, 1);
});

vaultTest("a new project inside another gets its machine accounts, which the question names", {}, async (page) => {
  const web = await nested.createProject("web");
  await nested.createMachine("agent", { [web]: "write" });
  const text = JSON.stringify({ projects: [{ id: "a", name: "web/shop/db" }, { id: "b", name: "web/shop" }], secrets: [] });

  await start(page, nested, { text });
  await confirm(page, "Access is given to: web/shop: agent; web/shop/db: agent");
  await resultIs(page, "The import is done. Created projects: 2. Created secrets: 0.");
  assert.deepEqual((await nested.machines()).agent.access, { web: "write", "web/shop": "write", "web/shop/db": "write" });
});

vaultTest("nothing is read or made when the verification is cancelled", {}, async (page) => {
  await pages.createSecret(null, "ONLY", "value");
  let downloads = 0;
  const count = () => downloads++;
  page.on("download", count);
  await open(page, pages, "export");
  await button(main(page), "Export data").click();
  await button(dialog(page, "Export data"), "Cancel").click();
  await dialog(page, "Export data").waitFor({ state: "detached" });
  page.off("download", count);
  assert.equal(downloads, 0);
  assert.equal((await pages.events()).filter(({ type }) => type === READ).length, 0);
});

const project = await pages.createProject("web");
await pages.createSecret(project, "WEB_KEY", "value");
const paul = await pages.addMember("Paul");
await pages.giveAccess(project, { member: paul.id }, "write");

vaultTests(paul.account)("a member has neither page", {}, async (page) => {
  await toVault(page);
  await open(page, pages, "secrets");
  await eventually(() => names(page), ["WEB_KEY"]);
  const navigation = page.getByRole("navigation", { name: "Side navigation" });
  for (const name of ["Settings", "Import data", "Export data"]) assert.equal(await navigation.getByText(name, { exact: true }).count(), 0);
  for (const path of ["import", "export"]) {
    await page.evaluate((hash) => (location.hash = hash), `#/sm/${pages.id}/${path}`);
    await page.waitForURL((url) => url.hash === `#/sm/${pages.id}/secrets`);
  }
});

vaultTest("the menu of an Owner leads to both pages", {}, async (page) => {
  await open(page, pages, "secrets");
  const navigation = page.getByRole("navigation", { name: "Side navigation" });
  // The group stays open from the pages which were visited before in this window
  const first = navigation.getByRole("link", { name: "Import data" });
  if (!(await first.isVisible())) await navigation.getByText("Settings", { exact: true }).click();
  await navigation.getByRole("link", { name: "Import data" }).click();
  await main(page).getByRole("heading", { level: 1, name: "Import data" }).waitFor();
  await navigation.getByRole("link", { name: "Export data" }).click();
  await main(page).getByRole("heading", { level: 1, name: "Export data" }).waitFor();
});

vaultTest("vwsm and the web vault read the files of each other", {}, async (page) => {
  const folder = await mkdtemp(join(tmpdir(), "import-export-"));
  const expected = content(await exportFile(page, source));
  assert.equal(expected.secrets.length, 3);

  const byVwsm = join(folder, "by-vwsm.json");
  await vwsmAdmin(olga, ["export", source.id, "--output", byVwsm]);
  const file = await readFile(byVwsm, "utf8");
  assert.deepEqual(content(JSON.parse(file)), expected);

  await start(page, cross, { file });
  await confirm(page, "Projects to create: 3. Secrets to create: 3.");
  await resultIs(page, "The import is done. Created projects: 3. Created secrets: 3.");

  const byWeb = join(folder, "by-web.json");
  await writeFile(byWeb, JSON.stringify(await exportFile(page, cross)), { mode: 0o600 });
  await vwsmAdmin(olga, ["import", back.id, byWeb, "--yes"]);
  const again = join(folder, "again.json");
  await vwsmAdmin(olga, ["export", back.id, "--output", again]);
  assert.deepEqual(content(JSON.parse(await readFile(again, "utf8"))), expected);
});
