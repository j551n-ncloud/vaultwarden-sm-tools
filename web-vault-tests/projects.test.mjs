// Projects, and how the menu nests them.

import assert from "node:assert/strict";
import { signUp } from "./helpers.mjs";
import { button, choose, clipboard, dialog, eventually, field, main, menu, names, nestSelect, nestedUnder, open, rows, save, select, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Projects", "Delete"] });
const [org, deleting] = alice.orgs;
const vaultTest = vaultTests(alice);

const navigation = (page) => page.getByRole("navigation", { name: "Side navigation" });

/** The projects in the menu, as [name, names of the projects inside]. */
const nested = async (page) => {
  const read = async (group) => {
    const children = [];
    // The items of a group are beside each other, and the group of an item comes after it
    for (const link of await group.getByRole("link").all()) children.push((await link.innerText()).trim());
    return children;
  };
  const all = await read(navigation(page).getByRole("group", { name: "Projects Submenu" }));
  const groups = {};
  for (const name of all) {
    const group = navigation(page).getByRole("group", { name: `${name} Submenu`, exact: true });
    if (await group.count()) groups[name] = await read(group);
  }
  return { all, groups };
};

/** A `name` with "/" puts it inside by itself, `parent` picks the project in the select instead. */
async function create(page, name, parent) {
  await button(main(page), "New project").first().click();
  const created = dialog(page, "New project");
  if (parent) await choose(page, nestSelect(created), parent);
  await field(created, "Name").fill(name);
  await save(created);
}

async function rename(page, name, to) {
  await menu(page, main(page), name, "Edit project");
  const opened = dialog(page, "Edit project");
  assert.equal(await field(opened, "Name").inputValue(), name);
  await field(opened, "Name").fill(to);
  await save(opened);
}

vaultTest("create, nest and rename projects", {}, async (page) => {
  await open(page, org, "projects");
  await create(page, "web/shop");
  await create(page, "Größe 🔑");
  // Without a project "web" it isn't inside of anything
  await eventually(() => nested(page), { all: ["Größe 🔑", "web/shop"], groups: {} });
  await create(page, "web");
  await create(page, "db", "web/shop");
  await eventually(() => nested(page), { all: ["Größe 🔑", "web", "shop", "db"], groups: { web: ["shop", "db"], shop: ["db"] } });
  // The list has the full names
  await eventually(() => names(page), ["Größe 🔑", "web", "web/shop", "web/shop/db"]);
  assert.deepEqual(await org.projects(), ["Größe 🔑", "web", "web/shop", "web/shop/db"]);

  // The dialog shows the two parts of a name, however it was made
  await menu(page, main(page), "web/shop", "Edit project");
  const opened = dialog(page, "Edit project");
  await eventually(() => field(opened, "Name").inputValue(), "shop");
  assert.equal(await nestedUnder(opened), "web");
  await button(opened, "Cancel").click();
  await opened.waitFor({ state: "detached" });

  const id = await org.projectId("web");
  await rename(page, "web", "www");
  await eventually(() => nested(page), { all: ["Größe 🔑", "web/shop", "db", "www"], groups: { "web/shop": ["db"] } });
  assert.equal(await org.projectId("www"), id);
  await menu(page, main(page), "www", "Copy UUID");
  await eventually(() => clipboard(page), id);

  // Only the parts which are nested open what they say
  await org.createSecret(await org.projectId("web/shop/db"), "IN_DB", "value");
  await org.createSecret(id, "IN_WWW", "value");
  await navigation(page).getByRole("link", { name: "db", exact: true }).click();
  await main(page).getByRole("heading", { level: 1, name: "web/shop/db" }).waitFor();
  await eventually(() => names(page), ["IN_DB"]);
  await navigation(page).getByRole("link", { name: "www", exact: true }).click();
  await main(page).getByRole("heading", { level: 1, name: "www" }).waitFor();
  await eventually(() => names(page), ["IN_WWW"]);
});

vaultTest("deleting projects keeps their secrets", {}, async (page) => {
  const [web, infra, other] = [await deleting.createProject("web"), await deleting.createProject("infra"), await deleting.createProject("other")];
  const id = await deleting.createSecret(web, "IN_WEB", "value", "note");
  await deleting.createSecret(web, "IN_WEB_2", "value");
  await deleting.createMachine("agent", { [web]: "write", [other]: "read" });
  await open(page, deleting, "projects");
  await eventually(async () => (await rows(main(page))).map((cells) => cells.slice(0, 2)), [["infra", "0"], ["other", "0"], ["web", "2"]]);

  const question = dialog(page, "Delete project");
  await menu(page, main(page), "web", "Delete project");
  await button(question, "Cancel").click();
  await question.waitFor({ state: "detached" });
  assert.equal((await deleting.projects()).length, 3);
  for (const name of ["web", "infra"]) await select(page, name);
  await menu(page, main(page), null, "Delete");
  for (const name of ["infra", "web"]) await question.getByText(name, { exact: true }).waitFor();
  await button(question, "Delete").click();
  await eventually(() => names(page), ["other"]);
  assert.deepEqual(await deleting.projects(), ["other"]);
  await eventually(async () => (await nested(page)).all, ["other"]);

  assert.deepEqual(await deleting.secret(id), { name: "IN_WEB", value: "value", note: "note", project: null });
  assert.deepEqual((await deleting.machines()).agent.access, { other: "read" });
  await open(page, deleting, "secrets");
  await eventually(() => names(page), ["IN_WEB", "IN_WEB_2"]);
  assert.ok(infra);
});

const ida = await signUp("Ida", { orgs: ["Inside"] });

vaultTests(ida)("the page of a project shows the projects inside it", {}, async (page) => {
  const [inside] = ida.orgs;
  const parent = await inside.createProject("infra");
  const child = await inside.createProject("infra/proxmox");
  await inside.createProject("infra/proxmox/api");
  await inside.createProject("infra/dns");
  await inside.createProject("other");
  await inside.createSecret(child, "PVE_TOKEN", "value");
  const inner = main(page).getByRole("list", { name: "Projects" });
  const shown = async () => (await inner.getByRole("link").allInnerTexts()).map((text) => text.trim());

  await open(page, inside, `projects/${parent}`);
  // Only what is directly inside, with the names of the menu
  await eventually(shown, ["dns", "proxmox"]);
  // It has no secret of its own, and says so without hiding the projects
  await main(page).getByText("No secrets to show").waitFor();

  // The search is for these rows too
  await main(page).getByPlaceholder("Search secrets").fill("prox");
  await eventually(shown, ["proxmox"]);
  await main(page).getByPlaceholder("Search secrets").fill("");
  await eventually(shown, ["dns", "proxmox"]);

  await inner.getByRole("link", { name: "proxmox" }).click();
  await main(page).getByRole("heading", { level: 1, name: "infra/proxmox" }).waitFor();
  await eventually(shown, ["api"]);
  await eventually(() => names(page), ["PVE_TOKEN"]);

  // A project with nothing inside has no such rows
  await inner.getByRole("link", { name: "api" }).click();
  await main(page).getByRole("heading", { level: 1, name: "infra/proxmox/api" }).waitFor();
  await eventually(shown, []);
});
