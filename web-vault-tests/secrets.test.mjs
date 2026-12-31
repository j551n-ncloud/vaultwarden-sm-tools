// Creating, changing and copying secrets.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import {
  button, choose, clipboard, dialog, eventually, field, main, menu, names, open, openEntry, rows, save, toast, vaultTests,
} from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Create", "Edit"] });
const [creating, editing] = alice.orgs;
const vaultTest = vaultTests(alice);

const TRICKY = "  first line\n\tsecond: 'quotes' \"double\" $HOME `id` \\n\n\nümläut 🔐 👩‍💻 end \n";

vaultTest("create a secret", {}, async (page) => {
  await creating.createProject("infra");
  await creating.createProject("web/shop");
  await open(page, creating, "secrets");
  assert.deepEqual(await rows(main(page)), []);
  await button(main(page), "New secret").first().click();
  let created = dialog(page, "New secret");

  // Nothing is sent without a name and a value
  await field(created, "Name").fill("   ");
  await button(created, "Save").click();
  await created.getByText("Input is required.").first().waitFor();
  assert.equal(await creating.secretId("   "), undefined);

  await field(created, "Name").fill(" Größe 🔑 ");
  await field(created, "Value").fill(TRICKY);
  await field(created, "Notes").fill("  first note\nsecond line  ");
  await choose(page, field(created, "Project"), "web/shop");
  await save(created);
  await toast(page, "Secret created");
  await eventually(async () => (await rows(main(page))).map((cells) => cells.slice(0, 2)), [["Größe 🔑", "web/shop"]]);
  const id = await creating.secretId(" Größe 🔑 ");
  assert.deepEqual(await creating.secret(id), { name: " Größe 🔑 ", value: TRICKY, note: "  first note\nsecond line  ", project: "web/shop" });

  // Without a project and a note
  await button(main(page), "New secret").click();
  created = dialog(page, "New secret");
  await field(created, "Name").fill("PLAIN");
  await field(created, "Value").fill("abc");
  await save(created);
  await eventually(() => names(page), ["Größe 🔑", "PLAIN"]);
  assert.deepEqual(await creating.secret(await creating.secretId("PLAIN")), { name: "PLAIN", value: "abc", note: "", project: null });

  // In a project, that one is chosen already
  await open(page, creating, `projects/${await creating.projectId("infra")}`);
  assert.equal(await main(page).getByRole("heading", { level: 1 }).innerText(), "infra");
  await button(main(page), "New secret").first().click();
  created = dialog(page, "New secret");
  await field(created, "Name").fill("IN_INFRA");
  await button(created, "Generate password").click();
  await button(page, "Use this password").click();
  await eventually(async () => (await field(created, "Value").inputValue()).length >= 14, true);
  const generated = await field(created, "Value").inputValue();
  await save(created);
  await eventually(() => names(page), ["IN_INFRA"]);
  assert.deepEqual(await creating.secret(await creating.secretId("IN_INFRA")), { name: "IN_INFRA", value: generated, note: "", project: "infra" });
});

vaultTest("change one part of a secret", {}, async (page) => {
  const web = await editing.createProject("web");
  await editing.createProject("infra");
  const value = "-----BEGIN KEY-----\r\nabc\r\n-----END KEY-----\r\n";
  const note = " a note\r\nwith two lines ";
  const id = await editing.createSecret(web, " KEY ", value, note);
  await open(page, editing, "secrets");
  const title = "Edit secret KEY";
  let before = await editing.stored(id);
  /** Changes something, and checks that nothing else was even encrypted again. */
  const change = async (name, edit, expected, changed) => {
    const opened = await openEntry(page, name, title);
    await edit(opened);
    await save(opened);
    assert.deepEqual(await editing.secret(id), expected);
    const after = await editing.stored(id);
    const parts = Object.keys(after).filter((part) => after[part] !== before[part]);
    assert.deepEqual(parts, changed);
    before = after;
  };
  const expected = { name: " KEY ", value, note, project: "web" };

  await change("KEY", () => {}, expected, []);
  await change("KEY", (opened) => choose(page, field(opened, "Project"), "infra"), { ...expected, project: "infra" }, []);
  await eventually(async () => (await rows(main(page)))[0].slice(0, 2), ["KEY", "infra"]);
  await change("KEY", (opened) => choose(page, field(opened, "Project"), "No project"), { ...expected, project: null }, []);
  expected.project = null;
  await change("KEY", (opened) => field(opened, "Name").fill("KEY 2"), { ...expected, name: "KEY 2" }, ["key"]);
  await change("KEY 2", (opened) => field(opened, "Name").fill("KEY"), { ...expected, name: "KEY" }, ["key"]);
  expected.name = "KEY";
  // Windows line breaks stay, also in a text which is changed
  await change("KEY", async (opened) => {
    await field(opened, "Value").focus();
    await page.keyboard.press("ControlOrMeta+End");
    await page.keyboard.type("more\n");
  }, { ...expected, value: `${value}more\r\n` }, ["value"]);
  expected.value = `${value}more\r\n`;
  await change("KEY", (opened) => field(opened, "Notes").fill("new\nnote"), { ...expected, note: "new\r\nnote" }, ["note"]);
  await change("KEY", (opened) => field(opened, "Notes").fill(""), { ...expected, note: "" }, ["note"]);
  assert.deepEqual(await editing.history(id), [value]);
});

vaultTest("copy from the list", {}, async (page) => {
  const value = "-----BEGIN KEY-----\r\nabc\r\n-----END KEY-----\r\n";
  const id = await creating.createSecret(null, " COPY ", value);
  await open(page, creating, "secrets");
  for (const [item, expected] of [["Copy secret value", value], ["Copy secret name", " COPY "], ["Copy UUID", id]]) {
    await menu(page, main(page), "COPY", item);
    await eventually(() => clipboard(page), expected);
  }
  assert.ok(!(await main(page).innerText()).includes("BEGIN KEY"));
});
