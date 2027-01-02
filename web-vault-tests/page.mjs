// The browser, and how to use the Secrets Manager of the web vault in it.

import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import test, { after } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { PASSWORD, SERVER, setting } from "./helpers.mjs";

const { chromium } = createRequire(import.meta.url)(setting("PLAYWRIGHT_CORE"));
// Without a path it is the one which playwright-core has installed
const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
after(() => browser.close());

const withoutIds = (url) => new URL(url).pathname.replace(/[\da-f]{8}-[\da-f-]{27}/g, "<id>");

/** A new browser window without any stored data. `page.problems` collects everything which goes wrong in it. */
export async function newPage(options = {}) {
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 }, locale: "en-US", ignoreHTTPSErrors: true, permissions: ["clipboard-read", "clipboard-write"], ...options,
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.problems = [];
  await context.exposeBinding("reportViolation", (_, text) => page.problems.push(`policy: ${text}`));
  await context.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => window.reportViolation(`${event.effectiveDirective} ${event.blockedURI}`));
  });
  // The connections to the server which are up: the server has answered, so it sends this window what changes
  page.hubs = new Set();
  page.on("websocket", (socket) => {
    if (!new URL(socket.url()).pathname.endsWith("/notifications/hub")) return;
    socket.on("framereceived", () => page.hubs.add(socket));
    socket.on("close", () => page.hubs.delete(socket));
  });
  // For `settled`
  page.waiting = new Set();
  page.lastTraffic = Date.now();
  const traffic = (add) => (request) => {
    page.waiting[add ? "add" : "delete"](request);
    page.lastTraffic = Date.now();
  };
  page.on("request", traffic(true));
  page.on("requestfinished", traffic(false));
  page.on("requestfailed", traffic(false));
  page.on("pageerror", (error) => page.problems.push(`error: ${error.message}`));
  page.on("console", (message) => {
    // The failed requests are listed below, with their method
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource")) page.problems.push(`console: ${message.text()}`);
  });
  page.on("response", (response) => {
    if (response.status() >= 400) page.problems.push(`${response.status()} ${response.request().method()} ${withoutIds(response.url())}`);
  });
  return page;
}

export async function login(page, account) {
  await page.goto(`${SERVER}/#/login`);
  await page.getByLabel(/^Email/).first().fill(account.email);
  await button(page, "Continue").click();
  await page.getByLabel(/^Master password/).first().fill(PASSWORD);
  await page.getByRole("button", { name: /^Log in( with master password)?$/ }).click();
  await page.waitForURL(/#\/(vault|setup-extension)/);
}

/**
 * Logs in once, and returns a function for tests which share this window, one after the other. After each one, `problems`
 * must be all that went wrong in the window. After a failed test the next one gets a new window.
 */
export function vaultTests(account) {
  let page;
  return (name, { problems = [] }, run) =>
    test(name, { timeout: 90_000 }, async () => {
      if (!page) {
        page = await newPage();
        await login(page, account);
      }
      page.problems.length = 0;
      try {
        await run(page);
        assert.deepEqual(page.problems, problems);
      } catch (error) {
        const folder = join(setting("SM_HOME"), "../failed");
        mkdirSync(folder, { recursive: true });
        const file = join(folder, `${name.replaceAll(/\W+/g, "-")}.png`);
        await page.screenshot({ path: file }).catch(() => {});
        console.error(`${name}: ${file}, problems: ${JSON.stringify(page.problems)}`);
        await page.context().close();
        page = undefined;
        throw error;
      }
    });
}

/** Waits until the window hears from the server about changes, and with that syncs after them. */
export async function connected(page) {
  const end = Date.now() + 20_000;
  while (page.hubs.size === 0) {
    assert.ok(Date.now() < end, "The page did not connect to the notifications of the server");
    await sleep(50);
  }
}

/** Waits until it is as expected. */
export async function eventually(get, expected) {
  const end = Date.now() + 7_000;
  for (;;) {
    try {
      return assert.deepEqual(await get(), expected);
    } catch (error) {
      if (Date.now() > end) throw error;
      await sleep(50);
    }
  }
}

/**
 * For checks that something is not asked: waits until every request of the window is answered and none was sent for a
 * while, so that what follows an answer has had its turn. A timer of the page which is longer than that is not seen.
 */
export async function settled(page, quiet = 3_000) {
  const end = Date.now() + 30_000;
  while (page.waiting.size > 0 || Date.now() - page.lastTraffic < quiet) {
    assert.ok(Date.now() < end, `The window does not come to rest: ${[...page.waiting].map((request) => withoutIds(request.url())).join()}`);
    await sleep(50);
  }
}

/** Opens a page of the Secrets Manager, like "secrets", without starting the web vault again. */
export async function open(page, org, path) {
  const target = `#/sm/${org.id}/${path}`;
  const go = (hash) => page.evaluate((hash) => (location.hash = hash), hash);
  if (new URL(page.url()).hash === target) {
    // Otherwise nothing happens, and it would still show what it loaded before
    await go(`#/sm/${org.id}/${path === "trash" ? "secrets" : "trash"}`);
    await main(page).getByRole("heading", { level: 1, name: path === "trash" ? "Secrets" : "Trash" }).waitFor();
  }
  await go(target);
  await page.waitForURL((url) => url.hash === target);
  await main(page).getByLabel("Loading").waitFor({ state: "detached" });
}

const escaped = (text) => text.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Icons are characters of a font, and part of the name. */
export const button = (scope, name) => scope.getByRole("button", { name: new RegExp(`^[\\s\\ue000-\\uf8ff]*${escaped(name)}\\s*$`) });
export const main = (page) => page.getByRole("main");
export const dialog = (page, title) => page.getByRole("dialog", { name: title });
export const field = (scope, label) => scope.getByLabel(new RegExp(`^${label}\\s*(\\*|$)`));
export const toast = (page, text) => page.locator("bit-toast").getByText(text, { exact: true }).first().waitFor();
export const clipboard = (page) => page.evaluate(() => navigator.clipboard.readText());

/** The cells of each row of a table, without the checkboxes and buttons. */
export const rows = (scope) =>
  scope.locator("tbody tr").evaluateAll((all) => all.map((row) => [...row.cells].map((cell) => cell.innerText.trim()).filter(Boolean)));

/** The names in the list which is open. */
export const names = async (page) => (await rows(main(page))).map(([name]) => name);

export const row = (scope, name) => scope.locator("tbody tr").filter({ has: scope.page().getByText(name, { exact: true }) });

/** Chooses something in the menu of a row, or of the whole table without a name. */
export async function menu(page, scope, name, item) {
  await button(name === null ? scope.locator("thead") : row(scope, name), "Options").click();
  await page.getByRole("menuitem", { name: item, exact: true }).click();
}

export async function select(page, name) {
  await main(page).getByRole("checkbox", { name, exact: true }).check();
}

export async function choose(page, combobox, option) {
  await combobox.click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

/** The select of the project dialog which puts a project inside another. */
export const nestSelect = (opened) => field(opened, "Nest project under");

/** What that select shows as picked. */
export const nestedUnder = async (opened) =>
  (await opened.locator("bit-form-field").filter({ hasText: "Nest project under" }).locator(".ng-value").innerText()).replaceAll(/[\s\ue000-\uf8ff]+$|^[\s\ue000-\uf8ff]+/g, "");

/** Ticks values in the picker, which shows checkboxes for a new secret. */
export async function tick(picker, ...labels) {
  for (const label of labels) await picker.getByRole("checkbox", { name: label, exact: true }).check();
  await button(picker, "Continue").click();
  await picker.waitFor({ state: "detached" });
}

/** Opens a secret, a machine account or something else by a click on its name. */
export async function openEntry(page, name, title) {
  await button(main(page), name).click();
  const opened = dialog(page, title);
  await opened.getByRole("button", { name: "Save" }).waitFor();
  // The fields are invisible until everything is loaded
  await opened.locator("input").first().waitFor();
  return opened;
}

export async function save(opened) {
  await button(opened, "Save").click();
  await opened.waitFor({ state: "detached" });
}

/** A new account first gets asked to add the browser extension, and the vault comes after that. */
export async function toVault(page) {
  await page.waitForURL(/#\/(vault|setup-extension)/);
  if (page.url().includes("setup-extension")) {
    await page.getByRole("button", { name: "Add it later" }).or(page.getByRole("link", { name: "Add it later" })).click();
    await page.getByRole("link", { name: "Skip to web app" }).click();
  }
  await page.waitForURL(/#\/vault/);
  // A welcome can come after that. Behind it nothing has a role, so every "there is no entry" would pass
  const welcome = page.getByRole("dialog").getByRole("button", { name: "Skip" });
  await welcome.waitFor({ timeout: 5_000 }).then(() => welcome.click(), () => {});
  await page.getByRole("link", { name: "Password Manager" }).first().waitFor();
}
