// Accounts, what the server has stored, and the vwsm command.
//
// The encryption here is written with node:crypto on purpose and uses nothing of the web vault. Otherwise a mistake in
// there would be on both sides, and nobody would see it.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  createCipheriv, createDecipheriv, createHmac, generateKeyPairSync, hkdfSync, pbkdf2Sync, publicEncrypt, randomBytes, randomUUID,
} from "node:crypto";
import { createServer } from "node:http";
import { request as httpsRequest } from "node:https";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function setting(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Set ${name}, see README.md`);
  return value;
}

export const SERVER = setting("SM_SERVER");
export const PASSWORD = "correct horse battery staple";
const ITERATIONS = 600_000;

// Encryption

const base64 = (bytes) => Buffer.from(bytes).toString("base64");
const unwrap = (key, encrypted) => decrypt(key, encrypted, "buffer");

export function encrypt(key, data) {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const body = Buffer.concat([cipher.update(data), cipher.final()]);
  const mac = createHmac("sha256", key.subarray(32)).update(iv).update(body).digest();
  return `2.${[iv, body, mac].map(base64).join("|")}`;
}

export function decrypt(key, encrypted, encoding = "utf8") {
  assert.match(encrypted, /^2\.[^|]+\|[^|]+\|[^|]+$/);
  const [iv, body, mac] = encrypted.slice(2).split("|").map((part) => Buffer.from(part, "base64"));
  assert.deepEqual(createHmac("sha256", key.subarray(32)).update(iv).update(body).digest(), mac, "Encrypted with another key");
  const decipher = createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([decipher.update(body), decipher.final()]);
  return encoding === "buffer" ? data : data.toString(encoding);
}

const wrap = (publicKey, key) => {
  const der = typeof publicKey === "string" ? { key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" } : { key: publicKey };
  return `4.${base64(publicEncrypt({ ...der, oaepHash: "sha1" }, key))}`;
};

// Accounts

export class RequestFailed extends Error {
  constructor(status, text) {
    super(`${status} ${text}`);
    this.status = status;
  }
}

export async function request(method, path, { bearer, json, form } = {}) {
  const response = await fetch(`${SERVER}/${path}`, {
    method,
    headers: { "Bitwarden-Client-Version": "2026.10.0", ...(bearer && { Authorization: `Bearer ${bearer}` }), ...(json !== undefined && { "Content-Type": "application/json" }) },
    body: form ? new URLSearchParams(form) : json === undefined ? undefined : JSON.stringify(json),
  });
  const text = await response.text();
  if (!response.ok) throw new RequestFailed(response.status, `${method} ${path}: ${text}`);
  // The one for the sign-up is a bare text
  return /^[[{"]/.test(text) ? JSON.parse(text) : text;
}

class Account {
  orgs = [];

  constructor(name) {
    this.name = name;
    this.email = `${name.toLowerCase().replaceAll(/[^a-z]/g, "") || "user"}-${randomUUID().slice(0, 8)}@example.com`;
    this.masterKey = pbkdf2Sync(PASSWORD, this.email, ITERATIONS, 32, "sha256");
    this.passwordHash = base64(pbkdf2Sync(this.masterKey, PASSWORD, 1, 32, "sha256"));
    this.userKey = randomBytes(64);
  }

  call = (method, path, json) => request(method, path, { bearer: this.bearer, json });
  get = (path) => this.call("GET", path);
  post = (path, json) => this.call("POST", path, json);
  put = (path, json) => this.call("PUT", path, json);

  async login() {
    const answer = await request("POST", "identity/connect/token", {
      form: {
        grant_type: "password", scope: "api offline_access", client_id: "web", username: this.email, password: this.passwordHash,
        device_identifier: randomUUID(), device_name: "Test", device_type: "14",
      },
    });
    this.bearer = answer.access_token;
  }

  /** Whether the profile says that this account has the Secrets Manager of that organization. */
  async secretsManager(org) {
    const { organizations } = await this.get("api/accounts/profile");
    return organizations.find(({ id }) => id === org.id)?.accessSecretsManager ?? false;
  }

  /** When something of the account changed last, so that its apps sync again. */
  revisionDate = () => this.get("api/accounts/revision-date");

  /** With the Secrets Manager switched on, which a new organization doesn't have. The official server can't. */
  async createOrg(name, { secretsManager = true } = {}) {
    const key = randomBytes(64);
    // A key pair of its own, as the web vault makes one: its settings page shows the fingerprint of it
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const keys = {
      publicKey: base64(pair.publicKey.export({ type: "spki", format: "der" })),
      encryptedPrivateKey: encrypt(key, pair.privateKey.export({ type: "pkcs8", format: "der" })),
    };
    const { id } = await this.post("api/organizations", {
      name, billingEmail: this.email, collectionName: encrypt(key, "Default"), key: wrap(this.publicKey, key), planType: 0, keys,
    });
    const org = new Org(this, id, name, key);
    this.orgs.push(org);
    if (secretsManager) await org.switchSecretsManager(true);
    return org;
  }

  /**
   * A login in the vault, as the apps create it: with a key of its own, unless `ownKey` is false like for old entries.
   * `fields` has the values of hidden custom fields by their names. With `org` it is in the first collection of that one.
   * With a `privateKey` it is an SSH key, which also has a `publicKey` and a `fingerprint`.
   */
  async createEntry(name, { org, ownKey = true, reprompt = false, ...content } = {}) {
    const entry = new Entry(this, org?.key ?? this.userKey, ownKey);
    const cipher = { ...entry.seal({ name, ...content }), organizationId: org?.id ?? null, reprompt: Number(reprompt) };
    if (org) {
      const { data } = await this.get(`api/organizations/${org.id}/collections`);
      entry.id = (await this.post("api/ciphers/create", { cipher, collectionIds: [data[0].id] })).id;
    } else {
      entry.id = (await this.post("api/ciphers", cipher)).id;
    }
    return entry;
  }

  /** Only an Owner or Admin can, and `type` is 0 for an Owner, 1 for an Admin and 2 for a User. */
  /** `allowed`: the check box "can access Secrets Manager" of the member. `null` sends nothing, like an older client. */
  async invite(org, account, type, { confirm = true, allowed = true } = {}) {
    const users = `api/organizations/${org.id}/users`;
    const box = allowed === null ? {} : { accessSecretsManager: allowed };
    await this.post(`${users}/invite`, { emails: [account.email], type, ...box });
    const { data } = await this.get(users);
    const member = data.find(({ email }) => email === account.email);
    if (confirm) await this.post(`${users}/${member.id}/confirm`, { key: wrap(account.publicKey, org.key) });
    return member.id;
  }
}

export async function signUp(name, { orgs = [`${name}'s homelab`], secretsManager = true } = {}) {
  const account = new Account(name);
  const expand = (label) => createHmac("sha256", account.masterKey).update(`${label}\x01`).digest();
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  account.publicKey = publicKey;
  const token = await request("POST", "identity/accounts/register/send-verification-email", {
    json: { email: account.email, name, receiveMarketingEmails: false },
  });
  await request("POST", "identity/accounts/register/finish", {
    json: {
      email: account.email,
      emailVerificationToken: token,
      masterPasswordHash: account.passwordHash,
      userSymmetricKey: encrypt(Buffer.concat([expand("enc"), expand("mac")]), account.userKey),
      userAsymmetricKeys: {
        publicKey: base64(publicKey.export({ type: "spki", format: "der" })),
        encryptedPrivateKey: encrypt(account.userKey, privateKey.export({ type: "pkcs8", format: "der" })),
      },
      kdf: 0,
      kdfIterations: ITERATIONS,
    },
  });
  await account.login();
  for (const org of orgs) await account.createOrg(org, { secretsManager });
  return account;
}

/** An entry of the vault. This is the same account on another device, for example the phone. */
class Entry {
  constructor(account, outerKey, ownKey) {
    Object.assign(this, { account, outerKey });
    this.key = ownKey ? randomBytes(64) : outerKey;
    this.wrappedKey = ownKey ? encrypt(outerKey, this.key) : null;
  }

  seal({ name, username, password, passwordDate = null, notes, fields = {}, history = [], privateKey, publicKey, fingerprint }) {
    const text = (value) => (value == null ? null : encrypt(this.key, value));
    const content = privateKey == null
      ? { type: 1, login: { username: text(username), password: text(password), passwordRevisionDate: passwordDate, uris: [], totp: null } }
      : { type: 5, sshKey: { privateKey: text(privateKey), publicKey: text(publicKey), keyFingerprint: text(fingerprint) } };
    return {
      ...content,
      key: this.wrappedKey,
      name: text(name),
      notes: text(notes),
      fields: Object.entries(fields).map(([name, value]) => ({ type: 1, name: text(name), value: text(value) })),
      passwordHistory: history.map(({ password, date }) => ({ password: text(password), lastUsedDate: date })),
    };
  }

  path = () => `api/ciphers/${this.id}`;

  async read() {
    const { key, name, notes, login, sshKey, fields, passwordHistory } = await this.account.get(this.path());
    if (key) this.key = unwrap(this.outerKey, key);
    const text = (value) => (value == null ? null : decrypt(this.key, value));
    return {
      name: text(name),
      username: text(login?.username),
      password: text(login?.password),
      passwordDate: login?.passwordRevisionDate,
      ...(sshKey && { privateKey: text(sshKey.privateKey), publicKey: text(sshKey.publicKey), fingerprint: text(sshKey.keyFingerprint) }),
      notes: text(notes),
      fields: Object.fromEntries((fields ?? []).map((field) => [text(field.name), text(field.value)])),
      history: (passwordHistory ?? []).map(({ password, lastUsedDate }) => ({ password: text(password), date: lastUsedDate })),
    };
  }

  /** Like the apps, a new password gets a date and the old one goes into the history. */
  async edit(changes) {
    const before = await this.read();
    const { organizationId, revisionDate, reprompt } = await this.account.get(this.path());
    if (changes.password !== undefined) {
      const date = new Date().toISOString();
      before.passwordDate = date;
      before.history = [{ password: before.password, date }, ...before.history].slice(0, 5);
    }
    const cipher = { ...this.seal({ ...before, ...changes }), organizationId, reprompt, lastKnownRevisionDate: revisionDate };
    await this.account.put(this.path(), cipher);
  }

  /**
   * Shares a personal entry into the organization, as the apps do it, into its first collection. `by` is an account which
   * uses the entry afterwards, which has to be an Owner or Admin there.
   */
  async share(org, by = this.account) {
    const content = await this.read();
    const { revisionDate, reprompt } = await this.account.get(this.path());
    const { data } = await this.account.get(`api/organizations/${org.id}/collections`);
    // The entry keeps its key, which the key of the organization wraps from now on
    this.wrappedKey = this.wrappedKey && encrypt(org.key, this.key);
    if (!this.wrappedKey) this.key = org.key;
    this.outerKey = org.key;
    const cipher = { ...this.seal(content), organizationId: org.id, reprompt, lastKnownRevisionDate: revisionDate };
    await this.account.put(`${this.path()}/share`, { cipher, collectionIds: [data[0].id] });
    this.account = by;
  }

  trash = () => this.account.put(`${this.path()}/delete`);
  restore = () => this.account.put(`${this.path()}/restore`);
  delete = () => this.account.call("DELETE", this.path());
}

/** What the server has stored, asked with the owner's own session and decrypted here. */
class Org {
  constructor(owner, id, name, key) {
    Object.assign(this, { owner, id, name, key });
  }

  seal = (text) => encrypt(this.key, text);
  open = (text) => decrypt(this.key, text);

  /**
   * The same organization with the session of another account, for example a member: all methods then ask as that one.
   * It has the key of the organization already, like a confirmed member.
   */
  as = (account) => new Org(account, this.id, this.name, this.key);

  /**
   * Signs up a new account and makes it a member, by default a confirmed User. `type` is as for `invite`. With `confirm`
   * false it stays accepted. Returns the id of the membership, the account with its `userId`, and `org` to act as it.
   */
  async addMember(name, { type = 2, confirm = true, allowed = true } = {}) {
    const account = await signUp(name, { orgs: [] });
    const id = await this.owner.invite(this, account, type, { confirm, allowed });
    account.userId = (await account.get("api/accounts/profile")).id;
    return { id, account, org: this.as(account) };
  }

  /** `type` as for `invite`. The groups of the member stay. */
  async setRole(memberId, type) {
    const path = `api/organizations/${this.id}/users/${memberId}`;
    const { groups } = await this.owner.get(`${path}?includeGroups=true`);
    await this.owner.put(path, { type, collections: [], groups, permissions: {} });
  }

  /** The check box "can access Secrets Manager" of a member. The role and the groups of the member stay. */
  async allow(memberId, allowed) {
    const path = `api/organizations/${this.id}/users/${memberId}`;
    // The collections stay too, so that nothing of the password manager changes
    const { type, groups, collections, permissions } = await this.owner.get(`${path}?includeGroups=true`);
    await this.owner.put(path, { type, collections: collections ?? [], groups, permissions: permissions ?? {}, accessSecretsManager: allowed });
  }

  /** What the member list says about a member: whether the check box is set. */
  async allowed(memberId) {
    const { data } = await this.owner.get(`api/organizations/${this.id}/users`);
    return data.find(({ id }) => id === memberId).accessSecretsManager;
  }

  /** Only an Owner can. While it is off, nothing else of the Secrets Manager answers for the organization. */
  async switchSecretsManager(enabled) {
    assert.deepEqual(await this.owner.put(`api/organizations/${this.id}/secrets-manager`, { enabled }), { enabled });
  }

  secretsManagerSwitch = () => this.owner.get(`api/organizations/${this.id}/secrets-manager`);

  revokeMember = (memberId) => this.owner.put(`api/organizations/${this.id}/users/${memberId}/revoke`, {});
  removeMember = (memberId) => this.owner.call("DELETE", `api/organizations/${this.id}/users/${memberId}`);

  // Groups. The server needs ORG_GROUPS_ENABLED, and knows their names.

  async createGroup(name, memberIds = []) {
    return (await this.owner.post(`api/organizations/${this.id}/groups`, { name, accessAll: false, collections: [], users: memberIds })).id;
  }

  /** Replaces the name or the members of a group, what isn't given stays. */
  async editGroup(groupId, { name, memberIds } = {}) {
    const path = `api/organizations/${this.id}/groups/${groupId}`;
    const group = await this.owner.get(`${path}/details`);
    const users = memberIds ?? (await this.owner.get(`${path}/users`));
    await this.owner.put(path, { name: name ?? group.name, accessAll: group.accessAll, collections: group.collections, users });
  }

  async addToGroup(groupId, memberId) {
    const users = await this.owner.get(`api/organizations/${this.id}/groups/${groupId}/users`);
    await this.editGroup(groupId, { memberIds: [...users, memberId] });
  }

  async removeFromGroup(groupId, memberId) {
    const users = await this.owner.get(`api/organizations/${this.id}/groups/${groupId}/users`);
    await this.editGroup(groupId, { memberIds: users.filter((id) => id !== memberId) });
  }

  deleteGroup = (groupId) => this.owner.call("DELETE", `api/organizations/${this.id}/groups/${groupId}`);

  // Access of members and groups to a project, "read" or "write" for each id

  async access(projectId) {
    const answer = await this.owner.get(`api/projects/${projectId}/granted-policies`);
    const levels = (list, id) => Object.fromEntries(list.map((entry) => [entry[id], entry.write ? "write" : "read"]));
    return {
      members: levels(answer.userGrantedPolicies, "organizationUserId"),
      groups: levels(answer.groupGrantedPolicies, "groupId"),
      version: answer.accessVersion,
    };
  }

  /**
   * Replaces all entries of the project. Without `version`, whatever is there. `expectedNames` has for some ids of members
   * or groups the email or name which they were chosen by, which the server then compares. `removed` has the same for
   * the ones which are taken away, which changes nothing about what is written.
   */
  async setAccess(projectId, { members = {}, groups = {} } = {}, version, expectedNames = {}, removed = {}) {
    const requests = (levels) =>
      Object.entries(levels).map(([grantedId, level]) => ({
        grantedId, read: true, write: level === "write", expectedName: expectedNames[grantedId],
      }));
    const removals = (names) => names && Object.entries(names).map(([grantedId, expectedName]) => ({ grantedId, expectedName }));
    await this.owner.put(`api/projects/${projectId}/granted-policies`, {
      userGrantedPolicyRequests: requests(members),
      groupGrantedPolicyRequests: requests(groups),
      userRemovedPolicyRequests: removals(removed.members),
      groupRemovedPolicyRequests: removals(removed.groups),
      lastKnownAccessVersion: version,
    });
  }

  /** `who` is `{ member: id }` or `{ group: id }`. The other entries stay. `expectedName` as for `setAccess`. */
  async giveAccess(projectId, who, level = "read", expectedName) {
    await this.#changeAccess(projectId, who, level, expectedName);
  }

  /** With `expectedName` the server only takes it away if the member or group still has that email or name. */
  async takeAccess(projectId, who, expectedName) {
    await this.#changeAccess(projectId, who, null, expectedName);
  }

  async #changeAccess(projectId, { member, group }, level, expectedName) {
    assert.ok((member === undefined) !== (group === undefined), "Either a member or a group");
    const { version, ...access } = await this.access(projectId);
    const [list, id] = member === undefined ? [access.groups, group] : [access.members, member];
    // Nothing to replace, like vwsm and the web vault
    if ((list[id] ?? null) === level) return;
    if (level) list[id] = level;
    else delete list[id];
    const removed = !level && expectedName !== undefined;
    await this.setAccess(
      projectId, access, version, { [id]: expectedName },
      removed ? { [member === undefined ? "groups" : "members"]: { [id]: expectedName } } : {},
    );
  }

  // Secrets as the server sends them and changes of them, for whoever `owner` is

  secretJson = (id) => this.owner.get(`api/secrets/${id}`);
  listSecrets = async () => (await this.owner.get(`api/organizations/${this.id}/secrets`)).secrets;
  versions = async (id) => (await this.owner.get(`api/secrets/${id}/versions`)).data;

  /** Only sends what is given. `project` is an id, or `null` for none. `raw` adds fields like `link`. */
  async editSecret(id, { name, value, note, project, raw = {} }) {
    const sealed = (text) => (text === undefined ? undefined : this.seal(text));
    const projectIds = project === undefined ? undefined : project ? [project] : [];
    return this.owner.put(`api/secrets/${id}`, { key: sealed(name), value: sealed(value), note: sealed(note), projectIds, ...raw });
  }

  /** Moves it to the trash. `null`, or the error for this id, since the server answers 200 for that too. */
  async deleteSecret(id) {
    const { data } = await this.owner.post("api/secrets/delete", [id]);
    return data.find((result) => result.id === id).error;
  }

  restoreSecrets = (...ids) => this.owner.post(`api/secrets/${this.id}/trash/restore`, ids);
  restoreVersion = (id, versionId) => this.owner.put(`api/secrets/${id}/versions/restore`, { versionId });

  /** The Secrets Manager events of the last day, newest first. */
  async events() {
    const day = 86_400_000;
    const range = new URLSearchParams({ start: new Date(Date.now() - day).toISOString(), end: new Date(Date.now() + day).toISOString() });
    return (await this.owner.get(`api/organizations/${this.id}/sm-events?${range}`)).data;
  }

  async createProject(name) {
    return (await this.owner.post(`api/organizations/${this.id}/projects`, { name: this.seal(name) })).id;
  }

  /** `raw` replaces fields after the encryption, for damaged entries. */
  async createSecret(project, name, value, note = "", raw = {}) {
    const body = { key: this.seal(name), value: this.seal(value), note: this.seal(note), projectIds: project ? [project] : [], ...raw };
    return (await this.owner.post(`api/organizations/${this.id}/secrets`, body)).id;
  }

  /** `access` has the ids of projects with "read" or "write". */
  async createMachine(name, access = {}, mayChangeVault = false) {
    const projectGrantedPolicyRequests = Object.entries(access).map(([grantedId, level]) => ({ grantedId, read: true, write: level === "write" }));
    return (await this.owner.post(`api/organizations/${this.id}/service-accounts`, { name: this.seal(name), projectGrantedPolicyRequests, mayChangeVault })).id;
  }

  /** Connects a secret with a value of an entry, and copies it. `field` is "password", another such value or the name of a custom field. */
  async connect(secretId, entry, field = "password") {
    const custom = !["password", "username", "notes", "privateKey"].includes(field);
    const content = await entry.read();
    const { revisionDate } = await this.owner.get(`api/ciphers/${entry.id}`);
    await this.owner.put(`api/secrets/${secretId}`, {
      value: this.seal(custom ? content.fields[field] : content[field]),
      link: { cipherId: entry.id, field: custom ? "custom" : field, fieldName: custom ? this.seal(field) : null, cipherRevisionDate: revisionDate },
    });
  }

  /** `null` for a secret without a connection. */
  async link(secretId) {
    return (await this.owner.get(`api/secrets/${secretId}`)).link ?? null;
  }

  async linkState(secretId) {
    return (await this.link(secretId))?.state ?? null;
  }

  async projects() {
    const { data } = await this.owner.get(`api/organizations/${this.id}/projects`);
    return data.map(({ name }) => this.open(name)).sort();
  }

  async projectId(name) {
    const { data } = await this.owner.get(`api/organizations/${this.id}/projects`);
    return data.find((project) => this.open(project.name) === name)?.id;
  }

  async secretId(name) {
    const { secrets } = await this.owner.get(`api/organizations/${this.id}/secrets`);
    return secrets.find((secret) => this.open(secret.key) === name)?.id;
  }

  async secret(id) {
    const secret = await this.owner.get(`api/secrets/${id}`);
    return {
      name: this.open(secret.key), value: this.open(secret.value), note: this.open(secret.note),
      project: secret.projects.length ? this.open(secret.projects[0].name) : null,
    };
  }

  /** When the certificate in the value runs out, `null` without one. */
  async expiry(id) {
    const { expiryDate } = await this.owner.get(`api/secrets/${id}`);
    return expiryDate && this.open(expiryDate);
  }

  /** The old values, newest first. */
  async history(id) {
    const { data } = await this.owner.get(`api/secrets/${id}/versions`);
    return data.map(({ value }) => this.open(value));
  }

  async trash() {
    const { secrets } = await this.owner.get(`api/secrets/${this.id}/trash`);
    return secrets.map(({ key }) => this.open(key)).sort();
  }

  /** The encrypted texts themselves. */
  async stored(id) {
    const { key, value, note } = await this.owner.get(`api/secrets/${id}`);
    return { key, value, note };
  }

  /** Creates an access token like the web vault does, and returns it. */
  async createToken(machine, name, expireAt = null) {
    const seed = randomBytes(16);
    const tokenKey = Buffer.from(hkdfSync("sha256", seed, "bitwarden-accesstoken", "sm-access-token", 64));
    const { id, clientSecret } = await this.owner.post(`api/service-accounts/${machine}/access-tokens`, {
      name: this.seal(name),
      encryptedPayload: encrypt(tokenKey, JSON.stringify({ encryptionKey: base64(this.key) })),
      key: this.seal(base64(tokenKey)),
      expireAt,
    });
    return `0.${id}.${clientSecret}:${base64(seed)}`;
  }

  /** Each machine account with its access, and its tokens with their expiry. */
  async machines() {
    const { data } = await this.owner.get(`api/organizations/${this.id}/service-accounts`);
    const { data: projects } = await this.owner.get(`api/organizations/${this.id}/projects`);
    const result = {};
    for (const { id, name } of data) {
      const { grantedProjectPolicies } = await this.owner.get(`api/service-accounts/${id}/granted-policies`);
      const { data: tokens } = await this.owner.get(`api/service-accounts/${id}/access-tokens`);
      const access = grantedProjectPolicies.map(({ accessPolicy }) => [
        this.open(projects.find((project) => project.id === accessPolicy.grantedProjectId).name), accessPolicy.write ? "write" : "read",
      ]);
      result[this.open(name)] = {
        access: Object.fromEntries(access.sort()),
        tokens: Object.fromEntries(tokens.map((token) => [this.open(token.name), token.expireAt])),
      };
    }
    return result;
  }
}

// Machine accounts

/** Logs in with an access token and returns the bearer token, to call the API as the machine. */
export async function machineLogin(token) {
  const [, id, secret] = token.split(":")[0].split(".");
  const form = { grant_type: "client_credentials", scope: "api.secrets", client_id: id, client_secret: secret };
  return (await request("POST", "identity/connect/token", { form })).access_token;
}

// vwsm

let beforeForward = null;

/** Runs `hook` with method, path and body of each request of vwsm before it reaches the server. `null` ends that. */
export const onVwsmRequest = (hook) => (beforeForward = hook);

/** vwsm doesn't trust the certificate of the test, but it takes HTTP on this computer. So this passes it on. */
const forwarder = createServer(async (incoming, outgoing) => {
  const { method, headers, url } = incoming;
  const body = Buffer.concat(await incoming.toArray());
  try {
    await beforeForward?.(method, url, body.toString());
  } catch (error) {
    console.error(error);
    return outgoing.destroy();
  }
  const upstream = httpsRequest(SERVER + url, { method, headers }, (response) => {
    outgoing.writeHead(response.statusCode, response.headers);
    response.pipe(outgoing);
  });
  upstream.on("error", () => outgoing.destroy());
  upstream.end(body);
});
forwarder.listen(0, "127.0.0.1").unref();

function runVwsm(env, args, stdin) {
  // Its own folder, since vwsm remembers a device id
  const home = setting("SM_HOME");
  const address = `http://127.0.0.1:${forwarder.address().port}`;
  return new Promise((resolve, reject) => {
    const child = spawn(setting("VWSM"), args, { env: { PATH: process.env.PATH, HOME: home, XDG_CONFIG_HOME: home, VWSM_SERVER: address, ...env } });
    let [stdout, stderr] = ["", ""];
    child.stdout.setEncoding("utf8").on("data", (text) => (stdout += text));
    child.stderr.setEncoding("utf8").on("data", (text) => (stderr += text));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.on("error", () => {});
    child.stdin.end(stdin);
  });
}

export const vwsmResult = (token, args, stdin = "") => runVwsm({ VWSM_ACCESS_TOKEN: token }, args, stdin);

async function output(result) {
  const { code, stdout, stderr } = await result;
  assert.equal(code, 0, stderr);
  return stdout;
}

/** As a machine, with its token. */
export const vwsm = (token, args, stdin) => output(vwsmResult(token, args, stdin));

export const vwsmAdminResult = (account, args, stdin = "") =>
  runVwsm({ VWSM_EMAIL: account.email, VWSM_PASSWORD: PASSWORD }, ["admin", ...args], stdin);

/** As an Owner or Admin, with the master password. */
export const vwsmAdmin = (account, args, stdin) => output(vwsmAdminResult(account, args, stdin));

// The database

/** Changes one byte of an encrypted text, so that it can't be decrypted any more. `column` is one of `table`. */
export function damage(table, id, column) {
  const database = new DatabaseSync(join(setting("SM_DATA"), "db.sqlite3"), { timeout: 5_000 });
  try {
    const { text } = database.prepare(`SELECT ${column} AS text FROM ${table} WHERE uuid = ?`).get(id);
    const [iv, body, mac] = text.slice(2).split("|");
    const bytes = Buffer.from(mac, "base64");
    bytes[0] ^= 1;
    const damaged = `2.${iv}|${body}|${base64(bytes)}`;
    assert.equal(database.prepare(`UPDATE ${table} SET ${column} = ? WHERE uuid = ?`).run(damaged, id).changes, 1);
    return damaged;
  } finally {
    database.close();
  }
}
