// Starts a Vaultwarden with an empty data folder, runs the tests against it and stops it again. See README.md.

import { execFileSync, spawn } from "node:child_process";
import { createWriteStream, mkdirSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

for (const name of ["VAULTWARDEN", "WEB_VAULT_FOLDER", "PLAYWRIGHT_CORE", "CHROMIUM", "VWSM"]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
const port = process.env.PORT ?? "8395";
const folder = process.env.WORK ?? mkdtempSync(join(tmpdir(), "web-vault-tests-"));
const [data, home] = [join(folder, "data"), join(folder, "home")];
for (const name of [data, home]) mkdirSync(name, { recursive: true });
if (readdirSync(data).length) throw new Error(`${data} has to be empty`);
const server = `https://localhost:${port}`;

// The web vault only works with HTTPS
const [cert, key] = [join(folder, "cert.pem"), join(folder, "key.pem")];
execFileSync("openssl", [
  "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
  "-keyout", key, "-out", cert,
], { stdio: "ignore" });

const logFile = join(folder, "server.log");
const vaultwarden = spawn(process.env.VAULTWARDEN, {
  cwd: home,
  // Nothing else from here, so that no setting of a real server gets in
  env: {
    PATH: "/usr/bin:/bin", HOME: home, DATA_FOLDER: data, DOMAIN: server, ROCKET_ADDRESS: "127.0.0.1", ROCKET_PORT: port,
    ROCKET_TLS: `{certs="${cert}",key="${key}"}`, WEB_VAULT_ENABLED: "true", WEB_VAULT_FOLDER: process.env.WEB_VAULT_FOLDER,
    SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", ORG_GROUPS_ENABLED: "true", PUSH_ENABLED: "false",
    DISABLE_ICON_DOWNLOAD: "true", ICON_SERVICE: "internal", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
    UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
  },
  stdio: ["ignore", "pipe", "pipe"],
});
const log = createWriteStream(logFile);
vaultwarden.stdout.pipe(log);
vaultwarden.stderr.pipe(log);
const stopped = new Promise((resolve) => vaultwarden.on("exit", resolve));
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => vaultwarden.kill());
console.log(`Vaultwarden ${vaultwarden.pid} on ${server}, log in ${logFile}`);

let failed = true;
try {
  for (let i = 0; !readFileSync(logFile, { encoding: "utf8", flag: "a+" }).includes("Rocket has launched"); i++) {
    if (i > 100 || vaultwarden.exitCode !== null) throw new Error("Vaultwarden didn't start");
    await sleep(100);
  }
  const args = process.argv.slice(2);
  if (!args.some((arg) => arg.endsWith(".mjs"))) args.push(join(import.meta.dirname, "*.test.mjs"));
  // Each file has a browser of its own
  const tests = spawn(process.execPath, ["--test", "--test-concurrency=4", ...args], {
    env: { ...process.env, SM_SERVER: server, SM_DATA: data, SM_HOME: home, NODE_EXTRA_CA_CERTS: cert },
    stdio: "inherit",
  });
  failed = (await new Promise((resolve) => tests.on("exit", resolve))) !== 0;
} finally {
  vaultwarden.kill();
  await stopped;
}
// Rocket's TLS asks a connection again after its handshake failed, for example since the browser didn't trust the
// certificate yet. That panic only ends this connection, and with a proxy in front there is no TLS in Rocket.
const KNOWN = "unexpected polling after handshake";
const panics = (readFileSync(logFile, "utf8").match(/^.*panicked at .*$/gm) ?? []).filter((line) => !line.includes(KNOWN));
if (panics.length) console.log(`The server panicked ${panics.length} times, for example: ${panics[0]}`);
process.exitCode = failed || panics.length ? 1 : 0;
