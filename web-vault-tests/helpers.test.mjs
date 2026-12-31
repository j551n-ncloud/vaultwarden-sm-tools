// The helpers themselves against vwsm, so that the other tests can rely on them.

import assert from "node:assert/strict";
import test from "node:test";
import { damage, signUp, vwsm, vwsmAdmin, vwsmResult } from "./helpers.mjs";

const TEXT = " first line\r\n\tsecond: ümläut 🔐 ";

test("the helpers and vwsm understand each other", async () => {
  const alice = await signUp("Alice");
  const [org] = alice.orgs;
  const project = (await vwsmAdmin(alice, ["create-project", org.id, "infra/dns"])).trim();
  const web = await org.createProject("web");
  assert.deepEqual(await org.projects(), ["infra/dns", "web"]);
  assert.equal(await org.projectId("infra/dns"), project);

  const machine = await org.createMachine("agent", { [project]: "write", [web]: "read" });
  const token = await org.createToken(machine, "laptop");
  assert.deepEqual(await org.machines(), { agent: { access: { "infra/dns": "write", web: "read" }, tokens: { laptop: null } } });
  const mine = await org.createSecret(web, "MINE", TEXT, "note");
  assert.deepEqual(JSON.parse(await vwsm(token, ["secret", "get", "--json", mine])), { [mine]: TEXT });
  const theirs = (await vwsm(token, ["secret", "create", "--exact", project, "THEIRS"], TEXT)).trim();
  assert.deepEqual(await org.secret(theirs), { name: "THEIRS", value: TEXT, note: "", project: "infra/dns" });
  assert.equal(await org.secretId("THEIRS"), theirs);
  await vwsm(token, ["secret", "edit", theirs, "--value"], "new");
  assert.deepEqual(await org.history(theirs), [TEXT]);
  assert.notEqual((await vwsmResult(token, ["secret", "edit", mine, "--value"], "refused")).code, 0);

  await vwsm(token, ["secret", "delete", theirs]);
  assert.deepEqual(await org.trash(), ["THEIRS"]);
  const damaged = damage("sm_secrets", mine, "value");
  assert.equal((await org.stored(mine)).value, damaged);
  await assert.rejects(org.secret(mine), /Encrypted with another key/);
});
