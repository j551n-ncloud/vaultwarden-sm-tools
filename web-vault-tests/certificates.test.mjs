// When a certificate in a value runs out: in the list, in the dialog of a secret and as a warning after unlocking.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { badge, worldTest } from "./connected.mjs";
import { PASSWORD, vwsm } from "./helpers.mjs";
import { button, dialog, eventually, field, main, menu, open, openEntry, row, save, toast } from "./page.mjs";

const DAY = 24 * 60 * 60 * 1000;

/** A certificate which runs out this many days from now, and its date as it is stored and as it is shown. */
function certificate(days) {
  const end = new Date(Math.floor((Date.now() + days * DAY) / 1000) * 1000);
  const time = (date) => date.toISOString().replace(/[-:T]|\.\d+/g, "");
  const pem = execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=test",
    "-not_before", time(new Date(end - 100 * DAY)), "-not_after", time(end),
  ], { stdio: ["ignore", "pipe", "ignore"] }).toString().trimEnd();
  return {
    pem,
    stored: end.toISOString().replace(".000", ""),
    shown: new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric" }).format(end),
  };
}

const icon = (page, name, kind) => row(main(page), name).locator(`[bitbadge] .bwi-${kind}, [bitbadge].bwi-${kind}`).count();

worldTest("the list and the dialog say when a certificate runs out", async ({ page, openVault, org, project }) => {
  const [later, soon, expired] = [certificate(200), certificate(5), certificate(-2)];
  // Saved without a date, like before there were dates
  await org.createSecret(project, "OLDER", later.pem);
  await openVault();
  for (const [name, { pem, shown }, line] of [["LATER", later, "expires"], ["SOON", soon, "expires"], ["EXPIRED", expired, "expired"]]) {
    await button(main(page), "New secret").first().click();
    const opened = dialog(page, "New secret");
    await field(opened, "Name").fill(name);
    await field(opened, "Value").fill(pem);
    await opened.getByText(`The certificate ${line} on ${shown}`).waitFor();
    await save(opened);
  }
  await eventually(() => badge(page, "LATER"), `Expires ${later.shown}`);
  await eventually(() => badge(page, "SOON"), `Expires ${soon.shown}`);
  await eventually(() => badge(page, "EXPIRED"), "Expired");
  assert.equal(await badge(page, "OLDER"), "");
  // Not only the color tells them apart
  assert.deepEqual([await icon(page, "LATER", "clock"), await icon(page, "SOON", "exclamation-triangle"), await icon(page, "EXPIRED", "clock")], [1, 1, 0]);
  for (const [name, { stored }] of [["LATER", later], ["SOON", soon], ["EXPIRED", expired]]) {
    assert.equal(await org.expiry(await org.secretId(name)), stored);
  }

  const older = await openEntry(page, "OLDER", "Edit secret OLDER");
  await older.getByText(`The certificate expires on ${later.shown}`).waitFor();
  const lines = older.getByText(/^\s*The certificate/);
  await field(older, "Value").fill("no certificate any more");
  await eventually(() => lines.count(), 0);
  await field(older, "Value").fill(`some text\n${soon.pem}\n${later.pem}`);
  // The earliest one counts
  await older.getByText(`The certificate expires on ${soon.shown}`).waitFor();
  await save(older);
  await eventually(() => badge(page, "OLDER"), `Expires ${soon.shown}`);

  const changed = await openEntry(page, "SOON", "Edit secret SOON");
  await field(changed, "Value").fill("a password");
  await save(changed);
  await eventually(() => badge(page, "SOON"), "");
  assert.equal(await org.expiry(await org.secretId("SOON")), null);
});

worldTest("a renewed certificate of a machine changes the date, an old version brings the old one back", async ({ page, openVault, org, project, token }) => {
  const [old, renewed] = [certificate(5), certificate(300)];
  await openVault();
  const id = await vwsm(token, ["secret", "create", project, "TLS"], old.pem).then((out) => out.trim());
  assert.equal(await org.expiry(id), old.stored);
  await open(page, org, "secrets");
  await eventually(() => badge(page, "TLS"), `Expires ${old.shown}`);
  await vwsm(token, ["secret", "edit", id, "--value"], renewed.pem);
  await open(page, org, "secrets");
  await eventually(() => badge(page, "TLS"), `Expires ${renewed.shown}`);

  await menu(page, main(page), "TLS", "Version history");
  const history = dialog(page, "Version history TLS");
  await button(history.locator("tbody tr").nth(1), "Options").click();
  await page.getByRole("menuitem", { name: "Restore this version" }).click();
  await button(page.getByRole("dialog").last(), "Restore").click();
  await history.waitFor({ state: "detached" });
  assert.equal(await org.expiry(id), old.stored);
  await eventually(() => badge(page, "TLS"), `Expires ${old.shown}`);
});

worldTest("a certificate copied from the vault gets its date", async ({ page, openVault, closeVault, org, connected }) => {
  const [first, next] = [certificate(100), certificate(400)];
  const { entry, id } = await connected("CA", { notes: first.pem }, "notes");
  await openVault();
  await entry.edit({ notes: next.pem });
  await eventually(() => org.expiry(id), next.stored);
  await eventually(() => badge(page, "CA"), `Expires ${next.shown}`);
  await closeVault();
});

/** A badge which shrinks by only a part of a pixel already cuts off the end of its date. */
const shrunk = (badge) => badge.evaluate((element) => {
  const width = () => element.getBoundingClientRect().width;
  const before = width();
  element.style.flexShrink = "0";
  const full = width();
  element.style.flexShrink = "";
  return full - before;
});

/** Where the parts are once the page stopped moving: after a change of the width it is drawn again step by step. */
async function settled(page, parts) {
  let last;
  for (let i = 0; i < 50; i++) {
    const boxes = await Promise.all(parts.map((part) => part.boundingBox()));
    if (JSON.stringify(boxes) === last) return boxes;
    last = JSON.stringify(boxes);
    await page.waitForTimeout(200);
  }
  throw new Error(`The layout never stopped moving: ${last}`);
}

worldTest("a row stays as high with a very long name, and the date stays whole", async ({ page, openVault, org, project, token, connected }) => {
  const name = "A_VERY_LONG_NAME_OF_A_CERTIFICATE_".repeat(8);
  const { entry, id } = await connected(name, { notes: "first" }, "notes");
  await vwsm(token, ["secret", "edit", id, "--value"], certificate(5).pem);
  await entry.edit({ notes: "second" });
  const other = `OTHER_${name}`;
  await org.createSecret(project, other, "value", "", { expiryDate: org.seal(certificate(5).stored) });
  await openVault();
  await button(dialog(page, "Which value is right?"), "Later").click();
  await page.getByRole("dialog").waitFor({ state: "detached" });
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 800 });
    const found = row(main(page), name);
    await found.getByText("Outdated").waitFor();
    const parts = [found.getByRole("button", { name }), found.getByText("Outdated"), found.locator("[bitbadge]").nth(1), button(found, "Options")];
    const [whole, ...boxes] = await settled(page, [found, ...parts]);
    assert.equal(Math.round(whole.height), 50, `${width} px`);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `${width} px: the page scrolls sideways`);
    // Neither lies on top of the other, and the menu of the row stays in the window
    boxes.forEach((box, i) => assert.ok(i === 0 || box.x >= boxes[i - 1].x + boxes[i - 1].width - 1, `${width} px: ${JSON.stringify(boxes)}`));
    assert.ok(boxes.at(-1).x + boxes.at(-1).width <= width, `${width} px: ${JSON.stringify(boxes)}`);
    // With both badges a phone has no room for the whole date
    assert.equal(await shrunk(row(main(page), other).locator("[bitbadge]").first()), 0, `${width} px`);
  }
});

const WARNING = /^\s*Certificates which expire soon:/;

/**
 * What the web vault logs without a fault of the Secrets Manager: the skipped minutes look like a lost connection to it,
 * and its lock reloads the page while something may still be loading.
 */
const NOISE = /^console: (\[SignalR\] Connection disconnected|Can't sync the connected secrets of an organization TypeError: Failed to fetch)/;

worldTest("the warning comes once after each unlock", async ({ page, openVault, nora, org, project }) => {
  const certificates = { FOURTH: certificate(12), FIRST: certificate(2), THIRD: certificate(9), SECOND: certificate(4), EXPIRED: certificate(-2), LATER: certificate(40) };
  for (const [name, { pem, stored }] of Object.entries(certificates)) {
    await org.createSecret(project, name, pem, "", { expiryDate: org.seal(stored) });
  }
  const named = ["FIRST", "SECOND", "THIRD"].map((name) => `${name} (${certificates[name].shown})`);
  const text = `Certificates which expire soon: ${named.join(", ")} +1`;
  const warnings = page.locator("bit-toast").getByText(WARNING);
  const closeWarning = async () => {
    await page.locator("bit-toast").filter({ hasText: "Certificates which expire soon" }).getByRole("button").click();
    await eventually(() => warnings.count(), 0);
  };
  await page.clock.install();
  await openVault();
  await toast(page, text);
  assert.equal(await warnings.count(), 1);
  await closeWarning();

  // A change on another device syncs again
  const synced = page.waitForResponse((response) => response.url().endsWith(`/organizations/${org.id}/secrets`));
  await nora.createEntry("Something else", { password: "x" });
  await synced;
  await page.waitForTimeout(2_000);
  assert.equal(await warnings.count(), 0);

  // The vault locks by itself after 15 minutes without anything happening
  await page.clock.fastForward("16:00");
  await page.waitForURL((url) => url.hash.startsWith("#/lock"));
  await field(page, "Master password").fill(PASSWORD);
  await button(page, "Unlock").click();
  await toast(page, text);
  assert.equal(await warnings.count(), 1);
  page.problems.splice(0, page.problems.length, ...page.problems.filter((problem) => !NOISE.test(problem)));
});
