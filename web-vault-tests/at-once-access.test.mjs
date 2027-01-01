// Requests which run at the same time while rights change, many times each. Who wins is open. What is asserted is what
// may never be true afterwards: above all, that nothing changes any more once the loss of a right has been answered.
// Only the API, without a page. The server needs ORG_GROUPS_ENABLED.

import assert from "node:assert/strict";
import { request as httpsRequest } from "node:https";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { SERVER, machineLogin, signUp } from "./helpers.mjs";

const alice = await signUp("Alice", { orgs: [] });

/** So that now the one and now the other comes first. */
const soon = async (call, most = 20) => {
  await sleep(Math.random() * most);
  return call();
};

/** 200, or the status of the refusal. Anything but the expected ones fails. */
async function status(promise, ...refusals) {
  try {
    await promise;
    return 200;
  } catch (error) {
    if (!refusals.includes(error.status)) throw error;
    return error.status;
  }
}

/**
 * A request whose body is only half sent, so that the server has let its sender in and waits for the rest. `finish`
 * sends it and returns the status.
 */
async function held(method, path, bearer, json) {
  const body = Buffer.from(JSON.stringify(json));
  const outgoing = httpsRequest(`${SERVER}/${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${bearer}`, "Content-Type": "application/json", "Content-Length": body.length,
      "Bitwarden-Client-Version": "2026.10.0",
    },
  });
  const answer = new Promise((resolve, reject) => {
    outgoing.on("response", (response) => {
      response.resume();
      resolve(response.statusCode);
    });
    outgoing.on("error", reject);
  });
  outgoing.write(body.subarray(0, body.length >> 1));
  await sleep(200);
  return {
    finish: () => {
      outgoing.end(body.subarray(body.length >> 1));
      return answer;
    },
  };
}

/** A member with write on `from` and `to`, none on `other`, and a secret in `from`. */
async function moving() {
  const org = await alice.createOrg("At once");
  const [from, to, other] = [await org.createProject("from"), await org.createProject("to"), await org.createProject("other")];
  const ben = await org.addMember("Ben");
  const id = await org.createSecret(from, "KEY", "start");
  const reset = async (value) => {
    for (const project of [from, to]) await org.setAccess(project, { members: { [ben.id]: "write" } });
    await org.setAccess(other);
    await org.editSecret(id, { value, project: from });
  };
  return { org, from, to, other, ben, id, reset };
}

test("a member moves a secret while the access is taken away and another one given", async (context) => {
  const { org, from, to, other, ben, id, reset } = await moving();
  const outcomes = {};
  for (let i = 0; i < 100; i++) {
    await reset(`start-${i}`);
    // The project the secret leaves, or the one it goes to
    const [victim, lost] = i % 2 ? ["to", to] : ["from", from];
    const [moved, afterTake] = await Promise.all([
      soon(() => status(ben.org.editSecret(id, { value: `moved-${i}`, project: to }), 404)),
      soon(async () => {
        await org.takeAccess(lost, { member: ben.id });
        const seen = await org.secret(id);
        await org.giveAccess(other, { member: ben.id }, "write");
        return seen;
      }),
    ]);
    const now = await org.secret(id);
    const round = `round ${i}, ${victim} taken, move answered ${moved}`;
    // All of the move or nothing of it, and as it was answered
    assert.deepEqual([now.value, now.project], moved === 200 ? [`moved-${i}`, "to"] : [`start-${i}`, "from"], round);
    assert.deepEqual(now, afterTake, `${round}: changed after the access was taken away`);
    // What was lost stays lost, also with the new access
    if (victim === "to") {
      assert.equal(await status(ben.org.editSecret(id, { value: "late", project: to }), 404), 404, round);
      if (moved === 200) assert.equal(await status(ben.org.secretJson(id), 404), 404, round);
    } else if (moved !== 200) {
      assert.equal(await status(ben.org.editSecret(id, { value: "late", project: other }), 404), 404, round);
    }
    assert.deepEqual(await org.secret(id), now, round);
    outcomes[`${victim} taken, move ${moved}`] = (outcomes[`${victim} taken, move ${moved}`] ?? 0) + 1;
  }
  context.diagnostic(JSON.stringify(outcomes));
});

test("a move which the server already received is refused if the access is taken before its body arrived", async () => {
  const { org, from, to, ben, id, reset } = await moving();
  for (const lost of [from, to]) {
    await reset("start");
    const move = await held("PUT", `api/secrets/${id}`, ben.account.bearer, { value: org.seal("moved"), projectIds: [to] });
    await org.takeAccess(lost, { member: ben.id });
    const before = await org.secret(id);
    assert.equal(await move.finish(), 404);
    assert.deepEqual(await org.secret(id), before);
  }
});

test("two Admins replace the entries of a project from the same version: one wins as a whole", async (context) => {
  const org = await alice.createOrg("At once");
  const project = await org.createProject("web");
  const dora = await org.addMember("Dora", { type: 1 });
  const [m1, m2, m3] = [await org.addMember("Ben"), await org.addMember("Cara"), await org.addMember("Dan")].map(({ id }) => id);
  const [g1, g2] = [await org.createGroup("One"), await org.createGroup("Two")];
  const mine = { members: { [m1]: "write", [m2]: "read" }, groups: { [g1]: "read" } };
  const theirs = { members: { [m2]: "write", [m3]: "read" }, groups: { [g2]: "write" } };
  const wins = { Alice: 0, Dora: 0 };
  for (let i = 0; i < 100; i++) {
    // The same start each time, otherwise writing what is there already would be no change
    await org.setAccess(project, { members: { [m1]: "read" } });
    const { version } = await org.access(project);
    const answers = await Promise.all([
      soon(() => status(org.setAccess(project, mine, version), 409), 5),
      soon(() => status(dora.org.setAccess(project, theirs, version), 409), 5),
    ]);
    assert.deepEqual([...answers].sort(), [200, 409], `round ${i}`);
    const { members, groups } = await org.access(project);
    assert.deepEqual({ members, groups }, answers[0] === 200 ? mine : theirs, `round ${i}`);
    wins[answers[0] === 200 ? "Alice" : "Dora"]++;
  }
  context.diagnostic(JSON.stringify(wins));
});

/** A machine account which may write in a project with one secret. */
async function writingMachine() {
  const org = await alice.createOrg("At once");
  const project = await org.createProject("web");
  const id = await org.createSecret(project, "KEY", "start");
  const machine = await org.createMachine("ci", { [project]: "write" });
  const newToken = async () => {
    const token = await org.createToken(machine, "ci");
    const bearer = await machineLogin(token);
    const revoke = () => alice.post(`api/service-accounts/${machine}/access-tokens/revoke`, { ids: [token.split(".")[1]] });
    return { bearer, revoke, as: org.as(asBearer(bearer)) };
  };
  /** Every secret with the time of its last change. */
  const stored = async () => (await org.listSecrets()).map(({ id, revisionDate }) => `${id} ${revisionDate}`).sort();
  return { org, project, id, newToken, stored };
}

/** What `Org` needs to call the API, with the token of a machine. */
function asBearer(bearer) {
  const call = async (method, path, json) => {
    const response = await fetch(`${SERVER}/${path}`, {
      method,
      headers: { Authorization: `Bearer ${bearer}`, "Bitwarden-Client-Version": "2026.10.0", "Content-Type": "application/json" },
      body: JSON.stringify(json),
    });
    const text = await response.text();
    if (!response.ok) throw Object.assign(new Error(`${response.status} ${method} ${path}: ${text}`), { status: response.status });
    return JSON.parse(text);
  };
  return { post: (path, json) => call("POST", path, json), put: (path, json) => call("PUT", path, json) };
}

test("a machine writes while its token is revoked: nothing changes once the revoke was answered", async (context) => {
  const { org, project, id, newToken, stored } = await writingMachine();
  const outcomes = { 200: 0, 401: 0 };
  for (let i = 0; i < 40; i++) {
    const { revoke, as } = await newToken();
    const count = (await stored()).length;
    const creates = [0, 1, 2, 3].map((n) => soon(() => status(as.createSecret(project, `NEW_${i}_${n}`, "x"), 401), 40));
    const edits = [0, 1, 2, 3].map((n) => soon(() => status(as.editSecret(id, { value: `edit-${i}-${n}` }), 401), 40));
    const revoked = soon(async () => {
      await revoke();
      return stored();
    }, 40);
    const [created, edited, afterRevoke] = [await Promise.all(creates), await Promise.all(edits), await revoked];
    const now = await stored();
    assert.deepEqual(now, afterRevoke, `round ${i}: written after the revoke was answered`);
    // What was refused left nothing, what was answered is there
    assert.equal(now.length, count + created.filter((answer) => answer === 200).length, `round ${i}`);
    for (const answer of [...created, ...edited]) outcomes[answer]++;
    assert.equal(await status(as.editSecret(id, { value: "late" }), 401), 401, `round ${i}`);
  }
  context.diagnostic(JSON.stringify(outcomes));
});

test("a write of a machine which the server already received is refused if its token is revoked before its body arrived", async () => {
  const { org, project, id, newToken, stored } = await writingMachine();
  for (const [method, path, json] of [
    ["PUT", `api/secrets/${id}`, { value: org.seal("after the revoke") }],
    ["POST", `api/organizations/${org.id}/secrets`, { key: org.seal("NEW"), value: org.seal("x"), note: org.seal(""), projectIds: [project] }],
  ]) {
    const { bearer, revoke } = await newToken();
    const write = await held(method, path, bearer, json);
    await revoke();
    const before = await stored();
    assert.equal(await write.finish(), 401, method);
    assert.deepEqual(await stored(), before, method);
  }
});

test("a member reads a secret and its history while it moves to a project they don't have", async (context) => {
  const org = await alice.createOrg("At once");
  const [visible, hidden] = [await org.createProject("visible"), await org.createProject("hidden")];
  const ben = await org.addMember("Ben");
  await org.giveAccess(visible, { member: ben.id }, "write");
  const outcomes = { 200: 0, 404: 0 };
  /** Only what was there before the move may be in an answer. */
  const read = async (call, values, round) => {
    let answer;
    try {
      answer = await call();
    } catch (error) {
      if (error.status !== 404) throw error;
      return void outcomes[404]++;
    }
    for (const value of values(answer)) assert.match(ben.org.open(value), /^(old|now)-/, round);
    outcomes[200]++;
  };
  const ofSecret = (round) => (secret) => {
    assert.deepEqual(secret.projects.map(({ name }) => ben.org.open(name)), ["visible"], round);
    return [secret.value];
  };
  for (let i = 0; i < 60; i++) {
    const id = await org.createSecret(visible, "KEY", `old-${i}`);
    await org.editSecret(id, { value: `now-${i}` });
    const round = `round ${i}`;
    const reads = Array.from({ length: 6 }, () => [
      soon(() => read(() => ben.org.versions(id), (versions) => versions.map(({ value }) => value), round), 30),
      soon(() => read(() => ben.org.secretJson(id), ofSecret(round), round), 30),
    ]).flat();
    const move = soon(async () => {
      await org.editSecret(id, { value: `moved-${i}`, project: hidden });
      // So that the value of the move is in the history too
      await org.editSecret(id, { value: `later-${i}` });
    });
    await Promise.all([...reads, move]);
    assert.equal(await status(ben.org.versions(id), 404), 404, round);
    assert.equal(await status(ben.org.secretJson(id), 404), 404, round);
  }
  context.diagnostic(JSON.stringify(outcomes));
});
