// When the browser doesn't let the page copy, it says so instead of claiming that it did.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { button, clipboard, dialog, eventually, field, login, main, menu, newPage, open, openEntry, toast } from "./page.mjs";

const NOT_COPIED = "Copying didn't work. Show the text and copy it by hand.";

const nora = await signUp("Nora", { orgs: ["Homelab"] });
const [org] = nora.orgs;
const id = await org.createSecret(null, "TOKEN", "one");
await nora.put(`api/secrets/${id}`, { value: org.seal("two") });
await org.createSecret(null, "CONTROL", "a\u001bb");
await org.createMachine("Ansible");

/** Something is in the clipboard already, which has to stay. This window reads it. */
async function reader(context) {
  const page = await newPage();
  context.after(() => page.context().close());
  await login(page, nora);
  await page.evaluate(() => navigator.clipboard.writeText("before"));
  return page;
}

/**
 * A window without the permission for the clipboard. The headless browser still allows the old way with `execCommand`,
 * so `oldWay: false` refuses that one too.
 */
async function withoutPermission(context, { oldWay }) {
  const page = await newPage({ permissions: [] });
  context.after(() => page.context().close());
  if (!oldWay) await page.addInitScript(() => (document.execCommand = () => false));
  await login(page, nora);
  await open(page, org, "secrets");
  return page;
}

const successes = (page) => page.locator("bit-toast").filter({ hasText: / copied/i }).count();

/** Each try shows the message once more, and nothing says that it worked. */
async function fails(page, copy) {
  const shown = page.locator("bit-toast").getByText(NOT_COPIED, { exact: true });
  await eventually(() => shown.count(), 0);
  await copy();
  await shown.first().waitFor();
  assert.deepEqual(await page.locator("bit-toast").filter({ hasText: / copied/i }).allInnerTexts(), []);
  // A dialog can be above it
  await page.locator("bit-toast").filter({ hasText: NOT_COPIED }).getByTestId("bit-toast-close").dispatchEvent("click");
}

test("without the permission it still copies the old way", { timeout: 90_000 }, async (context) => {
  const other = await reader(context);
  const page = await withoutPermission(context, { oldWay: true });
  await menu(page, main(page), "TOKEN", "Copy secret value");
  await toast(page, "Value copied");
  await eventually(() => clipboard(other), "two");
  assert.deepEqual(page.problems, []);
});

test("a value or name which can't be copied is reported, everywhere it can be copied", { timeout: 90_000 }, async (context) => {
  const other = await reader(context);
  const page = await withoutPermission(context, { oldWay: false });

  await fails(page, () => menu(page, main(page), "TOKEN", "Copy secret value"));
  await fails(page, () => menu(page, main(page), "TOKEN", "Copy secret name"));
  // Also after the question
  await fails(page, async () => {
    await menu(page, main(page), "CONTROL", "Copy secret value");
    await button(dialog(page, "Hidden characters"), "Copy").click();
  });
  const edit = await openEntry(page, "TOKEN", "Edit secret TOKEN");
  await fails(page, () => button(edit, "Copy secret value").click());
  assert.equal(await field(edit, "Value").inputValue(), "two");
  await button(edit, "Cancel").click();
  await menu(page, main(page), "TOKEN", "Version history");
  const history = dialog(page, "Version history TOKEN");
  await fails(page, async () => {
    await button(history.locator("tbody tr").nth(1), "Options").click();
    await page.getByRole("menuitem", { name: "Copy secret value" }).click();
  });
  await button(history, "Close").last().click();

  await open(page, org, "machine-accounts");
  const account = await openEntry(page, "Ansible", "Edit machine account Ansible");
  await account.getByRole("tab", { name: "Access tokens" }).click();
  await button(account, "Create access token").click();
  const created = page.getByRole("dialog").last();
  await field(created, "Name").fill("laptop");
  await button(created, "Create access token").click();
  const token = created.locator("textarea[readonly]");
  const text = await token.inputValue();
  await fails(page, () => button(created, "Copy token").click());
  // It stays, so that it can be copied by hand
  assert.equal(await token.inputValue(), text);
  assert.equal(await clipboard(other), "before");
  assert.deepEqual(page.problems.filter((problem) => !problem.includes(NOT_COPIED)), []);
});

test("a refused clipboard leaves no unhandled error", { timeout: 90_000 }, async (context) => {
  const page = await withoutPermission(context, { oldWay: false });
  await menu(page, main(page), "CONTROL", "Copy secret value");
  await dialog(page, "Hidden characters").waitFor();
  assert.deepEqual(page.problems, []);
});

test("copying an id which can't be copied doesn't claim that it did", { timeout: 90_000, todo: "libs/components/src/copy-click/copy-click.directive.ts onClick() ignores the result (upstream), used for \"Copy UUID\" in the three lists" }, async (context) => {
  const page = await withoutPermission(context, { oldWay: false });
  await menu(page, main(page), "TOKEN", "Copy UUID");
  await page.locator("bit-toast").first().waitFor();
  assert.equal(await successes(page), 0);
});
