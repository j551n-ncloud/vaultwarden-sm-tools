// The web vault with a server which has groups off. Not named like the other test files, so that a run of all of them
// leaves it out. Run it with ORG_GROUPS_ENABLED=false, see README.md.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, menu, open, save, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Without groups"] });
const [org] = alice.orgs;
const project = await org.createProject("web");
const ben = await org.addMember("Ben");
const name = `Ben (${ben.account.email})`;

vaultTests(alice)("without groups the access tab offers only members, and saves them", {}, async (page) => {
  // Otherwise this would say nothing
  await assert.rejects(org.createGroup("Developers"), "Run this with ORG_GROUPS_ENABLED=false");

  await open(page, org, "projects");
  await menu(page, main(page), "web", "Edit project");
  const opened = dialog(page, "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "web");
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.getByRole("columnheader", { name: "Permission" }).waitFor();
  await opened.getByText("Select members", { exact: true }).waitFor();
  assert.equal(await opened.getByText(/groups/i).filter({ hasText: "Select" }).count(), 0);

  await choose(page, field(opened, "Permission").first(), "Can read, write");
  await opened.getByRole("combobox", { name: /Select members/ }).click();
  await page.getByRole("option", { name, exact: true }).waitFor();
  for (const offered of await page.getByRole("option").allInnerTexts()) assert.match(offered, /@example\.com/);
  await page.getByRole("option", { name, exact: true }).click();
  // Leaving the field takes the choice over
  await opened.getByText(/Access gives all values of the project/).click();
  await opened.locator("tbody tr").filter({ hasText: name }).waitFor();
  await save(opened);
  await eventually(async () => (await org.access(project)).members, { [ben.id]: "write" });

  // And again from what is stored
  await menu(page, main(page), "web", "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "web");
  await opened.getByRole("tab", { name: "Access" }).click();
  await opened.locator("tbody tr").filter({ hasText: name }).waitFor();
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });
});
