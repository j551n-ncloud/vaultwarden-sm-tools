// Writes of the Secrets Manager while members, groups and organizations go, and many writes at once. A server error
// fails each of these. Only the API, without a page. The server needs ORG_GROUPS_ENABLED.

import assert from "node:assert/strict";
import test from "node:test";
import { signUp } from "./helpers.mjs";
import { asMachine, busy, count, raced, soon, status } from "./race.mjs";

const alice = await signUp("Alice", { orgs: [] });

async function fresh() {
  const org = await alice.createOrg("At once");
  const project = await org.createProject("web");
  const id = await org.createSecret(project, "KEY", "start");
  return { org, project, id };
}

const deleteOrg = (org) => alice.call("DELETE", `api/organizations/${org.id}`, { masterPasswordHash: alice.passwordHash });

test("entries of a project are replaced while that member or group is deleted", async (context) => {
  const { org, project } = await fresh();
  const ben = await org.addMember("Ben");
  let member = ben.id;
  const outcomes = {};
  for (let i = 0; i < 60; i++) {
    const kind = i % 2 ? "group" : "member";
    const group = await org.createGroup(`Group ${i}`);
    await org.setAccess(project);
    const [gone, remove] = kind === "member" ? [member, () => org.removeMember(member)] : [group, () => org.deleteGroup(group)];
    const entries = { members: { [member]: "write" }, groups: { [group]: "read" } };
    const [put] = await Promise.all([soon(() => status(org.setAccess(project, entries), 404, 503)), soon(remove)]);
    const { members, groups } = await org.access(project);
    assert.ok(!(gone in members) && !(gone in groups), `round ${i}: an entry of the deleted ${kind}, PUT answered ${put}`);
    assert.equal(await status(org.setAccess(project, entries), 404), 404, `round ${i}`);
    count(outcomes, `${kind} ${put}`);
    if (kind === "member") member = await alice.invite(org, ben.account, 2);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "member 200", "member 404", "group 200", "group 404");
});

// Whether the server has to answer 503 at all depends on how long the writes wait, so it isn't asked for
test("many writes in one and in two organizations, and bulk deletes over both: all succeed or 503", async (context) => {
  const both = [await fresh(), await fresh()];
  const outcomes = {};
  for (let i = 0; i < 10; i++) {
    /**
     * What the bulk deletes take, in each organization one of each kind, twice. The secret is not in the doomed project:
     * a delete of that project would take its project while it is deleted, and it would be refused.
     */
    const doomed = await Promise.all(
      [0, 1].map(async (half) =>
        Promise.all(
          both.map(async ({ org, project }) => ({
            projects: await org.createProject(`doomed ${i} ${half}`),
            secrets: await org.createSecret(project, `DOOMED_${i}_${half}`, "x"),
            "service-accounts": await org.createMachine(`doomed ${i} ${half}`),
          })),
        ),
      ),
    );
    const before = await Promise.all(both.map(async ({ org }) => (await org.listSecrets()).length));
    const writes = both.map(({ org, project, id }) =>
      Array.from({ length: 10 }, (_, n) => [
        soon(() => status(org.createSecret(project, `NEW_${i}_${n}`, "x"), 503), 50),
        soon(() => status(org.editSecret(id, { value: `edit-${i}-${n}` }), 503), 50),
      ]),
    );
    // Both calls of a kind name the same two organizations, the second one the other way round
    const bulk = ["secrets", "projects", "service-accounts"].flatMap((kind) =>
      [0, 1].map((half) => {
        const ids = doomed[half].map((entry) => entry[kind]);
        return soon(async () => {
          try {
            const { data } = await alice.post(`api/${kind}/delete`, half ? ids.reverse() : ids);
            assert.deepEqual(data.map(({ error }) => error), [null, null], `round ${i}, ${kind}`);
            return 200;
          } catch (error) {
            if (error.status !== 503) throw error;
            return busy(error);
          }
        }, 50);
      }),
    );
    const [answers, deleted] = await Promise.all([
      Promise.all(writes.map((of) => Promise.all(of.map((pair) => Promise.all(pair))))),
      Promise.all(bulk),
    ]);
    for (const answer of deleted) count(outcomes, `bulk ${answer}`);
    for (const [n, { org }] of both.entries()) {
      const created = answers[n].filter(([create]) => create === 200).length;
      // The two doomed secrets are in the trash or, after a 503, still there
      const left = (await org.listSecrets()).filter(({ key }) => org.open(key).startsWith("DOOMED_")).length;
      assert.equal((await org.listSecrets()).length, before[n] - 2 + left + created, `round ${i}`);
      for (const answer of answers[n].flat()) count(outcomes, `write ${answer}`);
    }
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "bulk 200", "write 200");
});

/** Writes while `demote` runs, then one more which has to be refused. */
async function demoted(outcomes, kind, writer, id, i, demote) {
  const writes = [0, 1, 2, 3].map((n) => soon(() => status(writer.editSecret(id, { value: `${kind}-${i}-${n}` }), 404, 503), 40));
  const seen = soon(demote, 20);
  const [answers] = await Promise.all([Promise.all(writes), seen]);
  assert.equal(await status(writer.editSecret(id, { value: "late" }), 404), 404, `round ${i}, ${kind}`);
  for (const answer of answers) count(outcomes, `${kind} ${answer}`);
  return seen;
}

test("a member is demoted while writing: the request after the answer is refused", async (context) => {
  const { org, project, id } = await fresh();
  const ben = await org.addMember("Ben");
  const adam = await org.addMember("Adam", { type: 1 });
  const group = await org.createGroup("Writers");
  const outcomes = {};
  for (let i = 0; i < 30; i++) {
    // By our route, which takes the same lock as the writes. So nothing changes any more after the answer.
    await org.setAccess(project, { members: { [ben.id]: "write" } });
    const seen = await demoted(outcomes, "project", ben.org, id, i, async () => {
      await org.giveAccess(project, { member: ben.id }, "read");
      return org.secret(id);
    });
    assert.deepEqual(await org.secret(id), seen, `round ${i}: changed after the demotion was answered`);

    // By the official routes. A write which overlaps may still land after the answer, see OPEN-1 of the contract.
    await org.setAccess(project);
    await org.setRole(adam.id, 1);
    await demoted(outcomes, "role", adam.org, id, i, () => org.setRole(adam.id, 2));

    await org.setAccess(project, { members: { [ben.id]: "write" } });
    await demoted(outcomes, "revoked", ben.org, id, i, () => org.revokeMember(ben.id));
    await alice.put(`api/organizations/${org.id}/users/${ben.id}/restore`, {});

    await org.setAccess(project, { groups: { [group]: "write" } });
    await org.addToGroup(group, ben.id);
    await demoted(outcomes, "group", ben.org, id, i, () => org.removeFromGroup(group, ben.id));
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, ...["project", "role", "revoked", "group"].flatMap((kind) => [`${kind} 200`, `${kind} 404`]));
});

test("an organization is deleted while its machine writes", async (context) => {
  const outcomes = {};
  for (let i = 0; i < 30; i++) {
    const { org, project, id } = await fresh();
    const token = await org.createToken(await org.createMachine("ci", { [project]: "write" }), "ci");
    const machine = org.as(await asMachine(token));
    // The delete checks the password first, which takes a while. So the machine goes on writing until it is refused.
    const writes = [
      () => machine.createSecret(project, "NEW", "x"),
      () => machine.editSecret(id, { value: "edit" }),
    ].flatMap((call) => [call, call, call, call]);
    const writing = writes.map(async (call) => {
      for (;;) {
        // 401 once the account of the machine is gone
        const answer = await status(call(), 401, 404, 503);
        count(outcomes, answer === 200 ? "written" : "refused");
        if (answer === 401 || answer === 404) return;
      }
    });
    await Promise.all([...writing, soon(() => deleteOrg(org))]);
    assert.notEqual(await status(machine.editSecret(id, { value: "late" }), 401, 404), 200, `round ${i}`);
    await assert.rejects(asMachine(token), { status: 400 }, `round ${i}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
  raced(outcomes, "written", "refused");
});
