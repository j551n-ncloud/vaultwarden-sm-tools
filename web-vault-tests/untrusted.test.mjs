// Names, notes and values are somebody else's text: nothing in them runs or is interpreted, and hidden characters don't go unnoticed.

import assert from "node:assert/strict";
import { worldTest } from "./connected.mjs";
import { signUp, vwsm } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, field, main, menu, names, open, openEntry, row, rows, save, tick, toast, vaultTests } from "./page.mjs";

const HTML = `<img src=x onerror="window.pwned='html'">`;
const SCRIPT = `<script>window.pwned='script'</script> <b>bold</b>`;
const TEMPLATE = "{{7*7}} ${7*7} <%= 7*7 %> {{constructor.constructor('window.pwned=1')()}}";
const HIDDEN = "a\u202egnp.exe\u0007\u200b\u2066";
const SHOWN = "a⟨U+202E⟩gnp.exe⟨U+0007⟩⟨U+200B⟩⟨U+2066⟩";

/** Nothing of the texts became an element or ran. */
async function inert(page) {
  assert.equal(await page.evaluate(() => window.pwned), undefined);
  assert.equal(await page.locator('img[src="x"]').count(), 0);
  assert.equal(await page.locator("b", { hasText: /^bold$/ }).count(), 0);
  assert.equal(await page.evaluate(() => [...document.scripts].filter((script) => script.textContent.includes("pwned")).length), 0);
}

/** The whole text is there as it is. */
const literal = (scope, text) => scope.getByText(text, { exact: true }).first().waitFor();

const owner = await signUp(HTML, { orgs: ["Texts", "Copying"] });
const [texts, copying] = owner.orgs;
/** A member is shown with the email, since the name alone could be anybody's. */
const MEMBER = `${HTML} (${owner.email})`;
const vaultTest = vaultTests(owner);

vaultTest("names are shown as text in lists, the side menu, the trash and the event log", {}, async (page) => {
  const project = await texts.createProject(HTML);
  await texts.createProject(TEMPLATE);
  await texts.createProject(HIDDEN);
  for (const name of [HTML, SCRIPT, TEMPLATE, HIDDEN]) {
    await texts.createSecret(project, name, HTML, SCRIPT);
    await texts.createMachine(name);
  }
  await owner.post("api/secrets/delete", [await texts.createSecret(project, `trashed ${HTML}`, "value")]);
  const all = [HTML, SCRIPT, TEMPLATE, SHOWN].sort();

  await open(page, texts, "secrets");
  await eventually(async () => (await names(page)).sort(), all);
  await eventually(async () => [...new Set((await rows(main(page))).map((cells) => cells[1]))], [HTML]);
  for (const name of [HTML, TEMPLATE, SHOWN]) await literal(page.getByRole("navigation"), name);
  await inert(page);
  await open(page, texts, "projects");
  await eventually(async () => (await names(page)).sort(), [HTML, TEMPLATE, SHOWN].sort());
  await open(page, texts, `projects/${project}`);
  assert.equal(await main(page).getByRole("heading", { level: 1 }).innerText(), HTML);
  await inert(page);
  await open(page, texts, "machine-accounts");
  await eventually(async () => (await names(page)).sort(), all);
  await open(page, texts, "trash");
  await eventually(() => names(page), [`trashed ${HTML}`]);
  await open(page, texts, "events");
  for (const name of [...all, `trashed ${HTML}`]) await literal(main(page).locator("tbody"), name);
  // The name of the member
  await eventually(async () => (await rows(main(page)))[0][1], MEMBER);
  await inert(page);
});

vaultTest("dialogs, questions and toasts show texts as text", {}, async (page) => {
  const project = (await texts.projectId(HTML)) ?? (await texts.createProject(HTML));
  const name = `${HTML} ${SCRIPT} ${TEMPLATE}`;
  const id = await texts.createSecret(project, name, TEMPLATE, HTML);
  await owner.put(`api/secrets/${id}`, { value: texts.seal(SCRIPT) });
  await open(page, texts, "secrets");

  const edit = await openEntry(page, name, `Edit secret ${name}`);
  assert.deepEqual(
    [await field(edit, "Name").inputValue(), await field(edit, "Value").inputValue(), await field(edit, "Notes").inputValue()],
    [name, SCRIPT, HTML],
  );
  await literal(edit.locator("bit-select"), HTML);
  await field(edit, "Project").click();
  await page.getByRole("option", { name: HTML, exact: true }).waitFor();
  await inert(page);
  await page.keyboard.press("Escape");
  await button(edit, "Cancel").click();
  await edit.waitFor({ state: "detached" });

  await menu(page, main(page), name, "Version history");
  const history = dialog(page, `Version history ${name}`);
  await eventually(async () => (await rows(history)).map((cells) => cells[1]), [MEMBER, "-"]);
  await button(history.locator("tbody tr").nth(1), "Options").click();
  await page.getByRole("menuitem", { name: "Toggle visibility" }).click();
  await literal(history, TEMPLATE);
  await inert(page);
  await button(history, "Close").last().click();

  await menu(page, main(page), name, "Delete secret");
  const question = dialog(page, "Delete secret");
  await literal(question, name);
  await inert(page);
  await button(question, "Delete").click();
  await toast(page, "Secret sent to trash");
  await open(page, texts, "trash");
  await menu(page, main(page), name, "Permanently delete secret");
  await literal(dialog(page, "Permanently delete secret"), name);
  await inert(page);
  await button(dialog(page, "Permanently delete secret"), "Cancel").click();
});

vaultTest("machine accounts, their projects and tokens show texts as text", {}, async (page) => {
  const project = await texts.createProject(SCRIPT);
  const machine = await texts.createMachine(TEMPLATE + HTML, { [project]: "read" });
  await texts.createToken(machine, HTML);
  await texts.createToken(machine, HIDDEN);
  const name = TEMPLATE + HTML;
  await open(page, texts, "machine-accounts");
  const edit = await openEntry(page, name, `Edit machine account ${name}`);
  await edit.getByRole("tab", { name: "Projects" }).click();
  await literal(edit.locator("tbody"), SCRIPT);
  await inert(page);
  await edit.getByRole("tab", { name: "Access tokens" }).click();
  await literal(edit, HTML);
  await literal(edit, SHOWN);
  await button(edit, `Revoke access token ${HTML}`).click();
  const question = page.getByRole("dialog").last();
  await question.getByText(HTML).waitFor();
  await inert(page);
  await button(question, "Revoke access token").click();
  await toast(page, "Access tokens revoked");
  await inert(page);
  await button(edit, "Cancel").click();
  await edit.waitFor({ state: "detached" });
});

vaultTest("copying a value or name with hidden characters asks first", {}, async (page) => {
  const value = "echo safe\u001b[2K\u202e; rm -rf x\r";
  const name = "DB\u200bPASSWORD";
  const id = await copying.createSecret(null, name, value);
  await owner.put(`api/secrets/${id}`, { value: copying.seal(`${value}2`) });
  await copying.createSecret(null, "NORMAL", `line\r\n\ttab ${HTML} 👨‍👩‍👧`);
  await open(page, copying, "secrets");
  const shown = "DB⟨U+200B⟩PASSWORD";
  const question = dialog(page, "Hidden characters");

  /** `copy` is done twice: first it is cancelled, then confirmed. */
  const asks = async (copy, expected) => {
    await page.evaluate(() => navigator.clipboard.writeText("before"));
    await copy();
    await button(question, "Cancel").click();
    await question.waitFor({ state: "detached" });
    assert.equal(await clipboard(page), "before");
    await copy();
    await button(question, "Copy").click();
    await eventually(() => clipboard(page), expected);
    await question.waitFor({ state: "detached" });
  };
  await asks(() => menu(page, main(page), shown, "Copy secret value"), `${value}2`);
  await asks(() => menu(page, main(page), shown, "Copy secret name"), name);
  const edit = await openEntry(page, shown, `Edit secret ${shown}`);
  await asks(() => button(edit, "Copy secret value").click(), `${value}2`);
  await button(edit, "Cancel").click();
  await menu(page, main(page), shown, "Version history");
  const history = dialog(page, `Version history ${shown}`);
  await asks(async () => {
    await button(history.locator("tbody tr").nth(1), "Options").click();
    await page.getByRole("menuitem", { name: "Copy secret value" }).click();
  }, value);
  await button(history, "Close").last().click();

  // Line breaks, tabs and emoji are normal
  await menu(page, main(page), "NORMAL", "Copy secret value");
  await eventually(() => clipboard(page), `line\r\n\ttab ${HTML} 👨‍👩‍👧`);
  assert.equal(await question.count(), 0);
});

worldTest("vault entries in the picker and below the value are shown as text", async ({ page, openVault, nora, org }) => {
  await nora.createEntry(HTML, { org, username: SCRIPT, password: "value", fields: { [TEMPLATE]: "custom value", [`${HTML} field`]: "other" } });
  await openVault();
  await button(main(page), "New secret").first().click();
  const created = dialog(page, "New secret");
  await field(created, "Name").fill("PICKED");
  await button(created, "Choose from vault").click();
  const picker = dialog(page, "Choose from vault");
  await literal(picker, HTML);
  await picker.getByText(SCRIPT).waitFor();
  await inert(page);
  await picker.getByRole("button", { name: HTML }).click();
  await literal(picker, `${HTML} field`);
  await inert(page);
  await tick(picker, TEMPLATE);
  await created.getByText(`Connected with ${HTML} (${TEMPLATE})`).waitFor();
  await inert(page);
  await save(created);
  assert.equal((await org.secret(await org.secretId("PICKED"))).value, "custom value");
});

worldTest("the sync question and its toasts show texts as text", async ({ page, openVault, org, project, token, connected }) => {
  const field_ = `${HTML} {{7*7}}`;
  const asked = await connected(`${HTML} ${HIDDEN}`, { fields: { [field_]: TEMPLATE } }, field_);
  const updated = await connected(SCRIPT, { password: "one" });
  const machine = await org.createMachine(`${TEMPLATE}\u200b`, { [project]: "write" });
  await vwsm(await org.createToken(machine, "t"), ["secret", "edit", asked.id, "--value"], `${SCRIPT}\u202e`);
  await updated.entry.edit({ password: "two" });
  await openVault();

  const question = dialog(page, "Use the new value in your vault too?");
  const shownName = `${HTML} ${SHOWN}`;
  await question.getByText(`${shownName} (infra)`).waitFor();
  await question.getByText(`${shownName} (${HTML} {{7*7}})`).waitFor();
  await question.getByText(`${TEMPLATE}⟨U+200B⟩, `).waitFor();
  await button(question, "Toggle visibility").click();
  // The value has a hidden character, which is written out and not left to turn the text around
  await literal(question, `${SCRIPT}⟨U+202E⟩`);
  assert.ok(!(await question.innerText()).includes("\u202e"));
  await literal(question, TEMPLATE);
  await inert(page);
  await button(question, "Later").click();
  await page.locator("bit-toast").getByText(`Updated from your vault: ${SCRIPT}`).waitFor();
  await inert(page);
  await eventually(async () => (await row(main(page), SCRIPT).count()), 1);
});
