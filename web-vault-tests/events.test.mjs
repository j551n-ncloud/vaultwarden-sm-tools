// The event log of the Secrets Manager, and what of it is in the one of the Admin Console.

import assert from "node:assert/strict";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setting, signUp, vwsm } from "./helpers.mjs";
import { button, eventually, field, main, names, open, rows, toast, vaultTests } from "./page.mjs";

const alice = await signUp("Alice", { orgs: ["Who", "Dates", "Pages", "Links", "Changes"] });
const [who, dates, pages, links, changes] = alice.orgs;
/** A member is shown with the email too, since everybody chooses their name themselves. */
const shownAs = (member) => `${member.name} (${member.email})`;
const ALICE = shownAs(alice);
const vaultTest = vaultTests(alice);

/** Who, what and on what, the newest first. Also the empty cells: the switch of the organization is on nothing. */
const events = (page) => main(page).locator("tbody tr").evaluateAll((all) => all.map((row) => [...row.cells].slice(1, 4).map((cell) => cell.innerText.trim())));
/** The first event of every organization here, since the helpers switch it on. */
const SWITCHED = [ALICE, "Switched the Secrets Manager on or off", ""];
const actors = (page) => main(page).locator("tbody tr").evaluateAll((all) => all.map((row) => row.querySelector("bit-icon").className.match(/bwi-(wrench|user)/)[1]));

/** As if it had happened some days ago. */
function backdate(secretId, days) {
  const database = new DatabaseSync(join(setting("SM_DATA"), "db.sqlite3"), { timeout: 5_000 });
  try {
    const { changes } = database.prepare("UPDATE event SET event_date = datetime(event_date, ?) WHERE secret_uuid = ?").run(`-${days} days`, secretId);
    assert.ok(changes > 0);
  } finally {
    database.close();
  }
}

/** A time some days from now, as a `datetime-local` field takes it. */
function daysFromNow(days) {
  const date = new Date(Date.now() + days * 24 * 60 * 60 * 1000);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

vaultTest("who did what, also to what is deleted by now", {}, async (page) => {
  const bob = await signUp("Bob", { orgs: [] });
  await alice.invite(who, bob, 1);
  const BOB = shownAs(bob);
  await bob.login();
  const project = await who.createProject("infra");
  const machine = await who.createMachine("Ansible", { [project]: "write" });
  const token = await who.createToken(machine, "laptop");
  const kept = await who.createSecret(project, "KEPT", "value");
  const gone = await who.createSecret(project, "GONE", "value");
  assert.equal(await vwsm(token, ["secret", "get", kept]), "value\n");
  await bob.put(`api/secrets/${kept}`, { note: who.seal("by Bob") });
  await alice.post("api/secrets/delete", [gone]);

  await open(page, who, "events");
  await eventually(async () => (await events(page)).slice(0, 3), [
    // The name of a secret in the trash is still known
    [ALICE, "Sent secret to trash", "GONE"],
    [BOB, "Edited secret", "KEPT"],
    ["Ansible", "Accessed secret", "KEPT"],
  ]);
  assert.deepEqual((await actors(page)).slice(0, 3), ["user", "user", "wrench"]);
  for (const row of await rows(main(page))) assert.equal(row.at(-1), "127.0.0.1");

  const { secrets: trashed } = await alice.get(`api/secrets/${who.id}/trash`);
  await alice.post(`api/secrets/${who.id}/trash/empty`, trashed.map(({ id, revisionDate }) => ({ id, revisionDate })));
  await alice.post("api/projects/delete", [project]);
  await alice.post("api/service-accounts/delete", [machine]);
  await open(page, who, "events");
  // Without a name, the id is shown
  await eventually(() => events(page), [
    [ALICE, "Deleted machine account", machine],
    [ALICE, "Deleted project", project],
    [ALICE, "Permanently deleted secret", gone],
    [ALICE, "Sent secret to trash", gone],
    [BOB, "Edited secret", "KEPT"],
    [machine, "Accessed secret", "KEPT"],
    [ALICE, "Created secret", gone],
    [ALICE, "Created secret", "KEPT"],
    [ALICE, "Created access token of machine account", machine],
    [ALICE, "Changed access of machine account", machine],
    [ALICE, "Created machine account", machine],
    [ALICE, "Created project", project],
    SWITCHED,
  ]);
});

vaultTest("filter by date", { problems: ["console: Async submit exception: Error: Invalid date range."] }, async (page) => {
  const old = await dates.createSecret(null, "OLD", "value");
  await dates.createSecret(null, "NEW", "value");
  backdate(old, 40);
  await open(page, dates, "events");
  const targets = async () => (await events(page)).map(([, , target]) => target);
  const filter = async (from, to) => {
    if (from !== null) await field(main(page), "From").fill(from);
    if (to !== null) await field(main(page), "To").fill(to);
    await button(main(page), "Update").click();
  };
  // The last 30 days at first
  await eventually(targets, ["NEW", ""]);
  await filter(daysFromNow(-50), null);
  await eventually(targets, ["NEW", "", "OLD"]);
  await filter(null, daysFromNow(-35));
  await eventually(targets, ["OLD"]);
  await filter(daysFromNow(-39), daysFromNow(-35));
  await main(page).getByText("There are no events to list.").waitFor();

  // Ending before it starts: nothing old stays on the page
  await filter(daysFromNow(1), daysFromNow(-1));
  await toast(page, "Invalid date range.");
  await button(main(page), "Try again").waitFor();
  assert.equal(await main(page).locator("tbody tr").count(), 0);
  await filter(daysFromNow(-50), daysFromNow(1));
  await eventually(targets, ["NEW", "", "OLD"]);
});

vaultTest("more than 200 events come in pages", {}, async (page) => {
  const created = [];
  for (let i = 0; i < 205; i++) {
    created.push(`S${String(i).padStart(3, "0")}`);
    await pages.createSecret(null, created.at(-1), "value");
  }
  const newestFirst = created.toReversed();
  const targets = () => main(page).locator("tbody tr td:nth-child(4)").allInnerTexts();
  const more = button(main(page), "Load more");
  await open(page, pages, "events");
  await eventually(targets, newestFirst.slice(0, 200));

  // A time range which wasn't asked for yet doesn't change what the next page is of
  await field(main(page), "From").fill(daysFromNow(1));
  await field(main(page), "To").fill(daysFromNow(2));
  await more.click();
  await eventually(targets, [...newestFirst, ""]);
  await more.waitFor({ state: "detached" });

  await button(main(page), "Update").click();
  await main(page).getByText("There are no events to list.").waitFor();
  assert.equal(await more.count(), 0);
});

vaultTest("the event log of the Admin Console links to a secret", {}, async (page) => {
  const id = await links.createSecret(null, "LINKED", "value");
  await links.createSecret(null, "OTHER", "value");
  await alice.get(`api/secrets/${id}`);
  await page.evaluate((hash) => (location.hash = hash), `#/organizations/${links.id}/reporting/events`);
  const short = id.slice(0, 8);
  const accessed = main(page).locator("tbody tr").filter({ hasText: `Accessed a secret with identifier: ${short}` });
  await accessed.getByRole("link", { name: short }).click();
  await page.waitForURL((url) => url.hash.startsWith(`#/sm/${links.id}/secrets?search=${short}`));
  await eventually(() => names(page), ["LINKED"]);
  assert.equal(await main(page).getByRole("textbox", { name: "Search" }).inputValue(), short);

  // The search from the link doesn't stay for the next visit
  await open(page, links, "trash");
  await open(page, links, "secrets");
  await eventually(() => names(page), ["LINKED", "OTHER"]);
});

vaultTest("a machine account changes a connected vault entry", {}, async (page) => {
  const project = await changes.createProject("infra");
  const machine = await changes.createMachine("Rotator", { [project]: "write" }, true);
  const token = await changes.createToken(machine, "test");
  const entry = await alice.createEntry("Router", { org: changes, password: "before" });
  const id = await changes.createSecret(project, "ROUTER", "nothing yet");
  await changes.connect(id, entry);
  await vwsm(token, ["secret", "edit", id, "--value"], "after");
  assert.equal((await entry.read()).password, "after");

  await open(page, changes, "events");
  await eventually(async () => (await events(page))[0], ["Rotator", "Edited secret", "ROUTER"]);

  // The change of the entry itself is in the log of the organization, with the machine account as the one who did it
  await page.evaluate((hash) => (location.hash = hash), `#/organizations/${changes.id}/reporting/events`);
  const edited = main(page).locator("tbody tr").filter({ hasText: `Edited item ${entry.id.slice(0, 8)}` }).first();
  await edited.getByText(`Machine account ${machine.slice(0, 8)}`).waitFor();

  // And in the history of the entry
  await page.evaluate((hash) => (location.hash = hash), `#/organizations/${changes.id}/vault?viewEvents=${entry.id}`);
  const history = page.getByRole("dialog");
  await history.locator("tbody tr").filter({ hasText: "Edited item" }).getByText(`Machine account ${machine.slice(0, 8)}`).waitFor();
});
