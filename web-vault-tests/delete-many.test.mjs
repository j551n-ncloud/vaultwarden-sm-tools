// Deleting many at once: the question names each of them, and stays usable with long names.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { button, dialog, eventually, login, main, menu, names, newPage, open, select } from "./page.mjs";

const LONG = "very-long-name-without-any-space-".repeat(12);
const NAMES = Array.from({ length: 40 }, (_, i) => `${String(i).padStart(2, "0")}, with  spaces ${i % 2 ? LONG : "short"}`);

/** The question lists exactly these, and its buttons can be reached although the list is long. */
async function namesAll(page, title, expected, accept) {
  const question = dialog(page, title);
  await question.waitFor();
  const listed = await question.locator("li span:first-child").evaluateAll((all) => all.map((name) => name.textContent));
  assert.deepEqual(listed, expected);
  const list = question.locator("ul");
  const { width, height } = page.viewportSize();
  const size = await list.evaluate((list) => ({ wide: list.scrollWidth - list.clientWidth, high: list.clientHeight, all: list.scrollHeight }));
  assert.ok(size.wide <= 1 && size.high < height / 2 && size.all > size.high, JSON.stringify(size));
  for (const name of [accept, "Cancel"]) {
    await button(question, name).click({ trial: true });
    const box = await button(question, name).boundingBox();
    assert.ok(box.x >= 0 && box.x + box.width <= width && box.y >= 0 && box.y + box.height <= height, `${name} at ${JSON.stringify(box)}`);
  }
  // The last one can be scrolled to
  await list.locator("li").last().scrollIntoViewIfNeeded();
  assert.ok(await list.evaluate((list) => list.scrollTop > 0));
  return question;
}

for (const [where, viewport] of [["", { width: 1280, height: 800 }], [" on a phone", { width: 390, height: 800 }]]) {
  test(`the questions about many secrets, projects and machine accounts${where}`, { timeout: 120_000 }, async (context) => {
    const nora = await signUp("Nora", { orgs: ["Homelab"] });
    const [org] = nora.orgs;
    for (const name of NAMES) {
      await org.createSecret(null, name, "value");
      await org.createProject(name);
      await org.createMachine(name);
    }
    const page = await newPage({ viewport });
    context.after(() => page.context().close());
    await login(page, nora);
    // The list itself is too wide on a phone (see long-names.test.mjs), so the menu of the table is used by keyboard
    const deleteAll = async () => {
      await eventually(() => main(page).locator("thead").count(), 1);
      await main(page).locator("thead input[type=checkbox]").check({ force: true });
      await button(main(page).locator("thead"), "Options").press("Enter");
      await page.getByRole("menuitem", { name: /^(Permanently delete|Delete)$/ }).click();
    };
    const rowCount = () => main(page).locator("tbody tr").count();
    for (const [path, title, accept] of [
      ["secrets", "Delete secrets", "Delete"],
      ["projects", "Delete projects", "Delete"],
      ["machine-accounts", "Delete machine accounts", "Delete"],
      ["trash", "Permanently delete secrets", "Permanently delete"],
    ]) {
      await open(page, org, path);
      await eventually(async () => (await rowCount()) > 0, true);
      await deleteAll();
      let question = await namesAll(page, title, NAMES, accept);
      await button(question, "Cancel").click();
      await question.waitFor({ state: "detached" });
      await deleteAll();
      question = await namesAll(page, title, NAMES, accept);
      await button(question, accept).click();
      await eventually(rowCount, 0);
    }
    assert.deepEqual(await org.trash(), []);
    assert.deepEqual(await org.projects(), []);
    assert.deepEqual(await org.machines(), {});
    assert.deepEqual(page.problems, []);
  });
}

test("more secrets than the server takes at once", { timeout: 180_000 }, async (context) => {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  const all = Array.from({ length: 502 }, (_, i) => `S${String(i).padStart(3, "0")}`);
  for (let i = 0; i < all.length; i += 20) await Promise.all(all.slice(i, i + 20).map((name) => org.createSecret(null, name, "value")));
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, nora);
  const requests = [];
  page.on("request", (request) => request.method() === "POST" && requests.push(new URL(request.url()).pathname.replace(org.id, "<id>")));

  const onAll = async (item, title, accept) => {
    await select(page, "Select all");
    await menu(page, main(page), null, item);
    if (!title) return;
    const question = dialog(page, title);
    await eventually(() => question.locator("li").count(), all.length);
    await button(question, accept).click();
  };
  const emptied = () => eventually(() => main(page).locator("tbody tr").count(), 0);
  await open(page, org, "secrets");
  await onAll("Delete", "Delete secrets", "Delete");
  await emptied();
  assert.deepEqual(await org.trash(), all);
  await open(page, org, "trash");
  await onAll("Restore");
  await emptied();
  assert.deepEqual(await org.trash(), []);
  await open(page, org, "secrets");
  await eventually(async () => (await names(page))[0], "S000");
  await onAll("Delete", "Delete secrets", "Delete");
  await emptied();
  await open(page, org, "trash");
  await onAll("Permanently delete", "Permanently delete secrets", "Permanently delete");
  await emptied();
  assert.deepEqual(await org.trash(), []);
  assert.deepEqual(requests.filter((path) => path.startsWith("/api/secrets")), [
    ...Array(2).fill("/api/secrets/delete"),
    ...Array(2).fill("/api/secrets/<id>/trash/restore"),
    ...Array(2).fill("/api/secrets/delete"),
    ...Array(2).fill("/api/secrets/<id>/trash/empty"),
  ]);
  assert.deepEqual(page.problems, []);
});
