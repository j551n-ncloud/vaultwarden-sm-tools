// The private key of an SSH key entry. The keys are made and checked by ssh-keygen, not by the web vault.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { nothingAsked, worldTest } from "./connected.mjs";
import { setting, vwsm, vwsmResult } from "./helpers.mjs";
import { button, choose, dialog, eventually, field, main, save, tick, toast } from "./page.mjs";

const PICKER = "Choose from vault";
const USE_IN_VAULT = "Use the new value in your vault too?";
const NO_KEY = "Only a private key in the OpenSSH or PKCS#8 format without a passphrase works, so nothing was changed.";

const newFile = () => join(mkdtempSync(join(setting("SM_HOME"), "key-")), "key");
const sshKeygen = (...args) => execFileSync("ssh-keygen", args, { stdio: ["ignore", "pipe", "pipe"] }).toString();
/** Without the comment, which belongs to no key. */
const publicPart = (line) => line.trim().split(" ").slice(0, 2).join(" ");

/** As an SSH key entry has it. */
function keyPair(type = ["-t", "ed25519"], passphrase = "") {
  const file = newFile();
  sshKeygen("-q", ...type, "-N", passphrase, "-C", "", "-f", file);
  return {
    privateKey: readFileSync(file, "utf8"),
    publicKey: publicPart(readFileSync(`${file}.pub`, "utf8")),
    fingerprint: sshKeygen("-lf", `${file}.pub`).split(" ")[1],
  };
}

/** The public key and the fingerprint of the entry are those of its private key. */
function assertFits({ privateKey, publicKey, fingerprint }) {
  const [file, publicFile] = [newFile(), newFile()];
  writeFileSync(file, privateKey.replace(/\n?$/, "\n"), { mode: 0o600 });
  const derived = publicPart(sshKeygen("-y", "-P", "", "-f", file));
  assert.equal(publicPart(publicKey), derived);
  writeFileSync(publicFile, derived);
  assert.equal(fingerprint, sshKeygen("-lf", publicFile).split(" ")[1]);
}

worldTest("an SSH key entry offers its private key, which stays in sync", async ({ page, openVault, closeVault, nora, org, token }) => {
  const [first, second] = [keyPair(), keyPair()];
  const entry = await nora.createEntry("Git server", { org, ...first, notes: "for deploys", fields: { "deploy user": "git" } });
  await openVault();
  await button(main(page), "New secret").first().click();
  const opened = dialog(page, "New secret");
  await field(opened, "Name").fill("DEPLOY_KEY");
  // Otherwise the machine has no access
  await choose(page, opened.getByRole("combobox"), "infra");
  await button(opened, PICKER).click();
  const picker = dialog(page, PICKER);
  await picker.getByRole("button", { name: "Git server" }).click();
  await picker.getByRole("checkbox").first().waitFor();
  assert.deepEqual((await picker.locator("bit-form-control").allInnerTexts()).map((text) => text.trim()), ["Private key", "Notes", "deploy user"]);
  await picker.getByText("Machines get a new value at once.").waitFor();
  await tick(picker, "Private key");
  await save(opened);
  const id = await org.secretId("DEPLOY_KEY");
  const value = async () => (await org.secret(id)).value;
  assert.equal(await value(), first.privateKey);
  assert.deepEqual([(await org.link(id)).field, await org.linkState(id)], ["privateKey", "synced"]);
  await closeVault();

  await entry.edit(second);
  const { stdout, stderr } = await vwsmResult(token, ["secret", "get", id]);
  assert.deepEqual([stdout, stderr], [`${second.privateKey}\n`, ""]);
  assert.equal(await value(), first.privateKey);
  await openVault();
  await eventually(value, second.privateKey);
  await eventually(() => org.linkState(id), "synced");
  await nothingAsked(page);
});

worldTest("a new key of a machine goes into the entry with its public key and fingerprint", async ({ page, openVault, org, token, connected }) => {
  const { entry, id, value } = await connected("DEPLOY_KEY", { ...keyPair(), notes: "stays" }, "privateKey");
  for (const type of [["-t", "ed25519"], ["-t", "rsa", "-b", "3072", "-m", "PKCS8"]]) {
    const next = keyPair(type);
    await vwsm(token, ["secret", "edit", id, "--value"], next.privateKey);
    await openVault();
    const question = dialog(page, USE_IN_VAULT);
    await question.getByText("Private key").first().waitFor();
    await button(question, "Use in the vault").click();
    await question.waitFor({ state: "detached" });
    await eventually(() => org.linkState(id), "synced");
    const written = await entry.read();
    assert.deepEqual([written.publicKey, written.fingerprint, written.notes].map((text) => publicPart(text)), [next.publicKey, next.fingerprint, "stays"]);
    assertFits(written);
    // The entry has it in the OpenSSH format, and both sides have the same text
    assert.match(written.privateKey, /^-----BEGIN OPENSSH PRIVATE KEY-----/);
    assert.equal(await value(), written.privateKey);
    await nothingAsked(page);
  }
});

worldTest("a value which is no key, or has a passphrase, changes nothing", async ({ page, openVault, org, token, connected }) => {
  const first = keyPair();
  const { entry, id, value } = await connected("DEPLOY_KEY", first, "privateKey");
  const locked = keyPair(["-t", "ed25519"], "a passphrase");
  for (const wrong of ["not-a-key-7f3", locked.privateKey.trimEnd()]) {
    await vwsm(token, ["secret", "edit", id, "--value"], wrong);
    await openVault();
    const question = dialog(page, USE_IN_VAULT);
    await button(question, "Use in the vault").click();
    await toast(page, NO_KEY);
    const shown = await page.locator("bit-toast").allInnerTexts();
    for (const part of wrong.split("\n").filter((line) => !line.startsWith("-----"))) {
      assert.ok(!shown.join().includes(part) && !page.problems.join().includes(part), "A part of the value is shown or logged");
    }
    const { privateKey, publicKey, fingerprint } = await entry.read();
    assert.deepEqual({ privateKey, publicKey, fingerprint }, first);
    assert.equal(await value(), wrong);
    assert.equal(await org.linkState(id), "secretChanged");
    await button(question, "Later").click();
    await question.waitFor({ state: "detached" });
  }
});
