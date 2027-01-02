// Requests which run at the same time while rights change, many times each. Who wins is open. What is asserted is what
// may never be true afterwards: above all, that nothing changes any more once the loss of a right has been answered.
// Each loop also has to see both outcomes, otherwise it says nothing. That shows that both orders happened, not that the
// requests overlapped inside the server: the rechecks inside its transactions are tested in the server itself.
// Only the API, without a page. The server needs ORG_GROUPS_ENABLED.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { SERVER, machineLogin, setting, signUp } from "./helpers.mjs";

const alice = await signUp("Alice", { orgs: [] });
/** What the server says when a write finds its token gone, `SM_TOKEN_GONE` there. */
const TOKEN_GONE = "The access token was revoked or is expired";

/** So that now the one and now the other comes first. */
const soon = async (call, most = 20) => {
  await sleep(Math.random() * most);
  return call();
};

/** Fails unless each of these outcomes happened at least once. */
function raced(outcomes, ...expected) {
  for (const outcome of expected) {
    assert.ok(outcomes[outcome] > 0, `The race never happened: no "${outcome}" in ${JSON.stringify(outcomes)}`);
  }
}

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

/** What the server has logged so far, also for the files which run at the same time. */
const serverLog = () => readFileSync(join(setting("SM_HOME"), "../server.log"), "utf8");

/**
 * A request whose body is only partly sent. The server reads the first 512 bytes of a body before it looks at the
 * request at all, so the JSON gets spaces in front, and those are sent. Then the server checks who sends it and waits
 * for the rest. It says nothing when that check is done, so this waits for the request in its log, and a little more.
 * `finish` sends the rest and returns the status.
 */
async function held(method, path, bearer, json) {
  const spaces = " ".repeat(1024);
  const rest = Buffer.from(JSON.stringify(json));
  const line = `${method} /${path}`;
  const logged = () => serverLog().split(line).length;
  const before = logged();
  const outgoing = httpsRequest(`${SERVER}/${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${bearer}`, "Content-Type": "application/json", "Content-Length": spaces.length + rest.length,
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
  outgoing.write(spaces);
  for (let i = 0; logged() === before; i++) {
    assert.ok(i < 500, `The server did not log ${line}`);
    await sleep(10);
  }
  await sleep(200);
  return {
    finish: () => {
      outgoing.end(rest);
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
  raced(outcomes, ...["from", "to"].flatMap((victim) => [200, 404].map((answer) => `${victim} taken, move ${answer}`)));
});

// For a person, the server only checks who it is before it reads the whole body, and the permission after that. So this is an
// ordinary request after the access was taken away. The recheck inside the transaction is tested in the server.
test("a move whose body arrives only after the access was taken away is refused", async () => {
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
  raced(wins, "Alice", "Dora");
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
  raced(outcomes, 200, 401);
});

// The token of a machine is checked when the request comes in, and again in the write. Only the second one can see a
// revoke which comes in between, and the log says which of the two refused.
test("a write of a machine which the server already let in is refused if its token is revoked before its body arrived", async () => {
  const { org, project, id, newToken, stored } = await writingMachine();
  for (const [method, path, json] of [
    ["PUT", `api/secrets/${id}`, { value: org.seal("after the revoke") }],
    ["POST", `api/organizations/${org.id}/secrets`, { key: org.seal("NEW"), value: org.seal("x"), note: org.seal(""), projectIds: [project] }],
  ]) {
    const { bearer, revoke } = await newToken();
    const inTheWrite = () => serverLog().split(TOKEN_GONE).length;
    const write = await held(method, path, bearer, json);
    await revoke();
    const [before, refused] = [await stored(), inTheWrite()];
    assert.equal(await write.finish(), 401, method);
    assert.deepEqual(await stored(), before, method);
    for (let i = 0; inTheWrite() === refused; i++) {
      assert.ok(i < 500, `${method}: not refused by the recheck in the write, so the race was not tested`);
      await sleep(10);
    }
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
  raced(outcomes, 200, 404);
});
