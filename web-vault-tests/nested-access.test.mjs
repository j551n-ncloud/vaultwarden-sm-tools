// A project inside another takes over its machine accounts: in the machine account dialog, when a project is created,
// and only on a yes when one is renamed.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, menu, names, nestSelect, open, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Nested"] });
const [org] = alice.orgs;
const vaultTest = vaultTests(alice);

const access = async (machine) => (await org.machines())[machine].access;

vaultTest("a project inside another takes over its machine accounts", {}, async (page) => {
  // Apps2 only starts like Apps, it is not inside it
  for (const name of ["Apps", "Apps/grafana", "Apps/grafana/db", "Apps2", "Other"]) await org.createProject(name);

  // Picking Apps brings the projects inside it, each as a row which can still be removed
  await open(page, org, "machine-accounts");
  await button(main(page), "Add machine account").first().click();
  const created = dialog(page, "Add machine account");
  await field(created, "Machine account name").fill("ci");
  await created.getByRole("tab", { name: "Projects" }).click();
  await created.getByText("Projects inside a selected project are added too.").waitFor();
  await choose(page, field(created, "Permission"), "Can read");
  await created.locator("bit-multi-select").getByRole("combobox").click();
  await page.getByRole("option", { name: "Apps", exact: true }).click();
  await created.getByText("Assign projects to this machine account.").click();
  for (const name of ["Apps", "Apps/grafana", "Apps/grafana/db"]) await button(created, `Remove ${name}`).waitFor();
  assert.equal(await button(created, "Remove Apps2").count(), 0);
  assert.equal(await button(created, "Remove Other").count(), 0);
  await button(created, "Remove Apps/grafana/db").click();
  await save(created);
  await eventually(() => names(page), ["ci"]);
  assert.deepEqual(await access("ci"), { Apps: "read", "Apps/grafana": "read" });

  // A new project inside Apps: the dialog names the machine account first, then it gets the project
  await open(page, org, "projects");
  await button(main(page), "New project").first().click();
  let opened = dialog(page, "New project");
  await field(opened, "Name").fill("Apps/web");
  await opened.getByText("Machine accounts which get access:").waitFor();
  await opened.getByRole("listitem").filter({ hasText: "ci" }).filter({ hasText: "Can read" }).waitFor();
  await save(opened);
  await eventually(() => access("ci"), { Apps: "read", "Apps/grafana": "read", "Apps/web": "read" });

  // The same with the parent picked in the select
  await button(main(page), "New project").first().click();
  opened = dialog(page, "New project");
  await choose(page, nestSelect(opened), "Apps");
  await field(opened, "Name").fill("picked");
  await opened.getByText("Machine accounts which get access:").waitFor();
  await opened.getByRole("listitem").filter({ hasText: "ci" }).filter({ hasText: "Can read" }).waitFor();
  await save(opened);
  await eventually(() => access("ci"), { Apps: "read", "Apps/grafana": "read", "Apps/picked": "read", "Apps/web": "read" });

  // A new project outside gives nothing, and the dialog names nobody
  await button(main(page), "New project").first().click();
  opened = dialog(page, "New project");
  await field(opened, "Name").fill("Apps2/web");
  assert.equal(await opened.getByText("Machine accounts which get access:").count(), 0);
  await save(opened);
  await eventually(async () => (await names(page)).includes("Apps2/web"), true);
  assert.deepEqual(await access("ci"), { Apps: "read", "Apps/grafana": "read", "Apps/picked": "read", "Apps/web": "read" });

  // A rename into Apps asks, and a no gives nothing
  const renameInto = async (answer) => {
    await menu(page, main(page), "Other", "Edit project");
    const edited = dialog(page, "Edit project");
    await field(edited, "Name").fill("Apps/other");
    await button(edited, "Save").click();
    const question = dialog(page, "Give access too?");
    await question.getByText("ci").waitFor();
    await button(question, answer).click();
  };
  await renameInto("Cancel");
  await eventually(async () => (await names(page)).includes("Apps/other"), true);
  assert.deepEqual(await access("ci"), { Apps: "read", "Apps/grafana": "read", "Apps/picked": "read", "Apps/web": "read" });

  // Back out, in again, and this time yes
  await menu(page, main(page), "Apps/other", "Edit project");
  opened = dialog(page, "Edit project");
  // The dialog split the name, so the parent has to be taken out in the select
  await eventually(() => field(opened, "Name").inputValue(), "other");
  await choose(page, nestSelect(opened), "No project");
  await field(opened, "Name").fill("Other");
  await save(opened);
  await eventually(async () => (await names(page)).includes("Other"), true);
  await renameInto("Give access");
  await eventually(() => access("ci"), { Apps: "read", "Apps/grafana": "read", "Apps/other": "read", "Apps/picked": "read", "Apps/web": "read" });
});
