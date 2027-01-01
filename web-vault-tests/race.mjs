// For the tests with requests which run at the same time. Who wins is open, so each loop also has to see every
// outcome, otherwise it says nothing. That shows that both orders happened, not that the requests overlapped inside
// the server.

import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { machineLogin, request } from "./helpers.mjs";

/** So that now the one and now the other comes first. */
export const soon = async (call, most = 20) => {
  await sleep(Math.random() * most);
  return call();
};

/** Fails unless each of these outcomes happened at least once. */
export function raced(outcomes, ...expected) {
  for (const outcome of expected) {
    assert.ok(outcomes[outcome] > 0, `The race never happened: no "${outcome}" in ${JSON.stringify(outcomes)}`);
  }
}

export const count = (outcomes, outcome) => (outcomes[outcome] = (outcomes[outcome] ?? 0) + 1);

/** A 503 of a write has to be the one for a busy database. */
export function busy(error) {
  assert.match(error.message, /The database is busy\. Try again\./);
  return 503;
}

/** 200, or the status of the refusal. Anything but the expected ones fails. */
export async function status(promise, ...refusals) {
  try {
    await promise;
    return 200;
  } catch (error) {
    if (!refusals.includes(error.status)) throw error;
    return error.status === 503 ? busy(error) : error.status;
  }
}

/** What `Org.as` needs, with the token of a machine. */
export async function asMachine(token) {
  const bearer = await machineLogin(token);
  const call = (method, path, json) => request(method, path, { bearer, json });
  return {
    bearer,
    call,
    get: (path) => call("GET", path),
    post: (path, json) => call("POST", path, json),
    put: (path, json) => call("PUT", path, json),
  };
}
