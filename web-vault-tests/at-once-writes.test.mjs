// Writes of secrets and of vault entries which run at the same time, many times each. What is asserted is what may never
// be true afterwards. Only the API, without a page.

import assert from "node:assert/strict";
import test from "node:test";
import { encrypt, signUp } from "./helpers.mjs";
import { asMachine, count, raced, soon, status } from "./race.mjs";

const alice = await signUp("Alice", { orgs: [] });

/** An organization with a project and a secret in it. */
async function fresh() {
  const org = await alice.createOrg("At once");
  const project = await org.createProject("web");
  const id = await org.createSecret(project, "KEY", "start");
  return { org, project, id };
}

/** A machine account which may write the project and change entries of the vault. */
async function machineFor(org, project, name = "ci") {
  const machine = await org.createMachine(name, { [project]: "write" }, true);
  const token = await org.createToken(machine, name);
  const session = await asMachine(token);
  return { token, session, org: org.as(session) };
}

/** What a machine sends to change the entry too: the new value, encrypted with the key of the entry. */
const vaultPassword = (entry, value, revisionDate) => ({ password: encrypt(entry.key, value), lastKnownRevisionDate: revisionDate });

/** The answer to a write of a machine, or `null` for the 409 of an entry which was saved meanwhile. */
const unlessSaved = (write) =>
  write.catch((error) => {
    if (error.status !== 409) throw error;
    assert.match(error.message, /The vault entry was changed in the meantime/);
    return null;
  });

const revisionOf = async (entry) => (await alice.get(entry.path())).revisionDate;

test("a machine writes while the Owner switches the organization off: nothing changes once off was answered", async (context) => {
  const { org, project, id } = await fresh();
  const machine = await machineFor(org, project);
  // Another organization, which stays on. A secret there has the time of the server.
  const clock = await fresh();
  const serverTime = async () => Date.parse((await clock.org.secretJson(await clock.org.createSecret(clock.project, "NOW", "x"))).creationDate);
  const outcomes = {};
  for (let i = 0; i < 40; i++) {
    const before = (await org.listSecrets()).length;
    const writes = [0, 1, 2, 3].flatMap((n) => [
      soon(async () => ["create", await status(machine.org.createSecret(project, `NEW_${i}_${n}`, "x"), 404, 503)], 40),
      soon(async () => ["edit", await status(machine.org.editSecret(id, { value: `edit-${i}-${n}` }), 404, 503)], 40),
    ]);
    const off = soon(async () => {
      await org.switchSecretsManager(false);
      const answered = await serverTime();
      assert.equal(await status(machine.org.editSecret(id, { value: "late" }), 404), 404, `round ${i}`);
      return answered;
    }, 20);
    const [answers, answered] = [await Promise.all(writes), await off];
    await org.switchSecretsManager(true);
    const secrets = await org.listSecrets();
    for (const { id, creationDate, revisionDate } of secrets) {
      assert.ok(Date.parse(creationDate) <= answered && Date.parse(revisionDate) <= answered, `round ${i}: ${id} written after off`);
    }
    const created = answers.filter(([kind, answer]) => kind === "create" && answer === 200).length;
    assert.equal(secrets.length, before + created, `round ${i}: what was refused left nothing`);
    assert.notEqual((await org.secret(id)).value, "late");
    for (const [kind, answer] of answers) count(outcomes, `${kind} ${answer}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "create 200", "create 404", "edit 200", "edit 404");
});

test("a member writes while an Admin connects that secret: never connected with a later value of the member", async (context) => {
  const { org, project, id } = await fresh();
  const ben = await org.addMember("Ben");
  await org.giveAccess(project, { member: ben.id }, "write");
  const entry = await alice.createEntry("Database", { org, password: "of the entry" });
  const revisionDate = await revisionOf(entry);
  const link = { cipherId: entry.id, field: "password", fieldName: null, cipherRevisionDate: revisionDate };
  const outcomes = {};
  for (let i = 0; i < 100; i++) {
    await org.editSecret(id, { value: `start-${i}`, raw: { link: null } });
    const [wrote] = await Promise.all([
      soon(() => status(ben.org.editSecret(id, { value: `member-${i}` }), 404, 503)),
      soon(() => org.editSecret(id, { value: "of the entry", raw: { link } })),
    ]);
    assert.notEqual(await org.link(id), null, `round ${i}`);
    assert.equal((await org.secret(id)).value, "of the entry", `round ${i}: member answered ${wrote}`);
    assert.equal(await status(ben.org.editSecret(id, { value: "late" }), 404), 404, `round ${i}`);
    count(outcomes, wrote);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, 200, 404);
});

/** A secret connected to the password of an entry of the organization, and `connect` to get back into step. */
async function connected() {
  const { org, project, id } = await fresh();
  const entry = await alice.createEntry("Database", { org, username: "start", password: "start" });
  return { org, project, id, entry, connect: () => org.connect(id, entry) };
}

test("a machine changes secret and entry while a person saves the entry: the change of the person is never lost", async (context) => {
  const { org, project, id, entry, connect } = await connected();
  const machine = await machineFor(org, project);
  const outcomes = {};
  for (let i = 0; i < 100; i++) {
    await entry.edit({ password: `start-${i}` });
    await connect();
    const revisionDate = await revisionOf(entry);
    const { organizationId, reprompt } = await alice.get(entry.path());
    const person = { ...(await entry.read()), username: `person-${i}`, password: `person-${i}` };
    const cipher = { ...entry.seal(person), organizationId, reprompt, lastKnownRevisionDate: revisionDate };
    const [saved, answer] = await Promise.all([
      soon(() => status(alice.put(entry.path(), cipher), 400, 409, 503)),
      soon(() =>
        unlessSaved(
          machine.org.editSecret(id, { value: `machine-${i}`, raw: { vaultPassword: vaultPassword(entry, `machine-${i}`, revisionDate) } }),
        ),
      ),
    ]);
    const { username, password } = await entry.read();
    const changed = answer ? answer.vaultEntryChanged : "409";
    const round = `round ${i}, person ${saved}, machine changed the entry ${changed}`;
    // 409 only because the person saved, and then nothing of the machine is saved
    if (!answer) assert.equal(saved, 200, round);
    if (saved === 200) assert.deepEqual([username, password], [`person-${i}`, `person-${i}`], round);
    // Refused as out of date, which leaves what the machine wrote
    else assert.deepEqual([username === `person-${i}`, password], [false, `machine-${i}`], round);
    assert.equal((await org.secret(id)).value, answer ? `machine-${i}` : `start-${i}`, round);
    count(outcomes, `machine changed ${changed}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "machine changed true", "machine changed false");
});

test("two machines write the same entry: one of them changes it", async (context) => {
  const { org, project, id, entry, connect } = await connected();
  const machines = [await machineFor(org, project, "a"), await machineFor(org, project, "b")];
  const outcomes = {};
  for (let i = 0; i < 100; i++) {
    await entry.edit({ password: `start-${i}` });
    await connect();
    const revisionDate = await revisionOf(entry);
    const answers = await Promise.all(
      machines.map(({ org }, n) =>
        soon(
          () => org.editSecret(id, { value: `${n}-${i}`, raw: { vaultPassword: vaultPassword(entry, `${n}-${i}`, revisionDate) } }),
          5,
        ),
      ),
    );
    const winners = answers.flatMap(({ vaultEntryChanged }, n) => (vaultEntryChanged ? [n] : []));
    assert.equal(winners.length, 1, `round ${i}: ${winners.length} machines changed the entry`);
    assert.equal((await entry.read()).password, `${winners[0]}-${i}`, `round ${i}`);
    count(outcomes, `machine ${winners[0]}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "machine 0", "machine 1");
});

test("a secret is written while its connected entry is deleted: the delete succeeds", async (context) => {
  const { org, project, id } = await fresh();
  const machine = await machineFor(org, project);
  const outcomes = {};
  for (let i = 0; i < 60; i++) {
    const entry = await alice.createEntry("Gone soon", { org, password: "start" });
    await org.connect(id, entry);
    const revisionDate = await revisionOf(entry);
    // The machine writes value and entry, the person connects the entry again
    const who = i % 2 ? "person" : "machine";
    const link = { cipherId: entry.id, field: "password", fieldName: null, cipherRevisionDate: revisionDate };
    const write = () =>
      who === "machine"
        ? unlessSaved(
            machine.org.editSecret(id, { value: `w-${i}`, raw: { vaultPassword: vaultPassword(entry, `w-${i}`, revisionDate) } }),
          )
        : org.editSecret(id, { value: `w-${i}`, raw: { link } });
    let answer;
    const [written] = await Promise.all([
      soon(() => status(write().then((json) => (answer = json)), 404, 409, 503)),
      soon(() => entry.delete()),
    ]);
    const round = `round ${i}, ${who} answered ${written}`;
    await assert.rejects(alice.get(entry.path()), (error) => error.status < 500, round);
    assert.equal(await org.link(id), null, round);
    if (who === "machine") assert.equal(written, 200, round);
    // `null` is the 409 for an entry which went between the read and the write, and then nothing is saved
    const saved = written === 200 && !(who === "machine" && !answer);
    const value = (await org.secret(id)).value;
    if (saved) assert.equal(value, `w-${i}`, round);
    else assert.notEqual(value, `w-${i}`, round);
    count(outcomes, who === "machine" ? `machine changed the entry ${answer ? answer.vaultEntryChanged : "409"}` : `person ${written}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "machine changed the entry true", "machine changed the entry false", "person 200", "person 404");
});
