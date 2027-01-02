// Starts a Vaultwarden with an empty data folder, or a Docker image with one, runs the tests against it and stops it
// again. See README.md.

import { execFileSync, spawn } from "node:child_process";
import { createWriteStream, mkdirSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const { IMAGE: image, PORT: port = "8395" } = process.env;
// For an image: a database of its own instead of the one in the data folder, and the network in which it is
const { DATABASE_URL: database, DOCKER_NETWORK: network } = process.env;
for (const name of ["PLAYWRIGHT_CORE", "VWSM", ...(image ? [] : ["VAULTWARDEN", "WEB_VAULT_FOLDER"])]) {
  if (!process.env[name]) throw new Error(`Set ${name}, see README.md`);
}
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

const settings = {
  DATA_FOLDER: data, DOMAIN: server, ROCKET_PORT: port, ROCKET_TLS: `{certs="${cert}",key="${key}"}`, WEB_VAULT_ENABLED: "true",
  SIGNUPS_ALLOWED: "true", ORG_EVENTS_ENABLED: "true", ORG_GROUPS_ENABLED: process.env.ORG_GROUPS_ENABLED ?? "true", PUSH_ENABLED: "false",
  // For a member who may read the event logs and is no Admin
  EXPERIMENTAL_CUSTOM_ROLES: "true",
  DISABLE_ICON_DOWNLOAD: "true", ICON_SERVICE: "internal", LOGIN_RATELIMIT_MAX_BURST: "1000", LOGIN_RATELIMIT_SECONDS: "1",
  SM_LOGIN_RATELIMIT_MAX_BURST: "1000", SM_LOGIN_RATELIMIT_SECONDS: "1",
  UNAUTHENTICATED_RATELIMIT_MAX_BURST: "1000", UNAUTHENTICATED_RATELIMIT_SECONDS: "1",
};
const stdio = ["ignore", "pipe", "pipe"];
const logFile = join(folder, "server.log");
const vaultwarden = image
  ? spawn("docker", [
      "run", "--rm", "--platform", process.env.PLATFORM ?? "linux/amd64", "--user", `${process.getuid()}:${process.getgid()}`,
      // With the same paths as here
      "-v", `${folder}:${folder}`, "-p", `127.0.0.1:${port}:${port}`,
      ...(network ? ["--network", network] : []),
      ...Object.entries({ ...settings, ...(database && { DATABASE_URL: database }) }).flatMap(([name, value]) => ["-e", `${name}=${value}`]), image,
    ], { stdio })
  : spawn(process.env.VAULTWARDEN, {
      cwd: home,
      // Nothing else from here, so that no setting of a real server gets in
      env: { PATH: "/usr/bin:/bin", HOME: home, ROCKET_ADDRESS: "127.0.0.1", WEB_VAULT_FOLDER: process.env.WEB_VAULT_FOLDER, ...settings },
      stdio,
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
    // An image can be for another processor, and makes the tables of a database server first
    if (i > (image ? 900 : 100) || vaultwarden.exitCode !== null) throw new Error("Vaultwarden didn't start");
    await sleep(100);
  }
  const args = process.argv.slice(2);
  if (!args.some((arg) => arg.endsWith(".mjs"))) {
    const files = readdirSync(import.meta.dirname).filter((name) => name.endsWith(".test.mjs"));
    // These open the database themselves, which only works on the same system
    const left = image ? ["damaged.test.mjs", "events.test.mjs", "helpers.test.mjs"] : [];
    if (left.length) console.log(`Left out with an image: ${left.join(", ")}`);
    args.push(...files.filter((name) => !left.includes(name)).map((name) => join(import.meta.dirname, name)));
  }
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
