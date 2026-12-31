// A world of its own for each test of connected secrets.

import assert from "node:assert/strict";
import test from "node:test";
import { PASSWORD, SERVER, signUp } from "./helpers.mjs";
import { button, field, login, newPage, open, rows } from "./page.mjs";

/** Somebody of their own for each test, since every opened vault looks at all secrets of the organization. */
async function setUp() {
  const nora = await signUp("Nora", { orgs: ["Homelab"] });
  const [org] = nora.orgs;
  const project = await org.createProject("infra");
  const access = { [project]: "write" };
  const token = await org.createToken(await org.createMachine("Ansible", access), "test");
  const trusted = await org.createToken(await org.createMachine("Rotator", access, true), "test");
  /** A secret with the name of the entry, already connected. */
  const connected = async (name, content, value = "password", options = {}) => {
    const entry = await nora.createEntry(name, { org, ...content, ...options });
    const id = await org.createSecret(project, name, "nothing yet");
    await org.connect(id, entry, value);
    return { entry, id, value: async () => (await org.secret(id)).value };
  };
  return { nora, org, project, token, trusted, connected };
}

/**
 * `openVault` opens the web vault like somebody after a while, `closeVault` makes sure that nothing happens in it until
 * then. Everything which goes wrong in it fails the test.
 */
export const worldTest = (name, run) =>
  test(name, { timeout: 90_000 }, async (context) => {
    const world = await setUp();
    const page = await newPage();
    context.after(() => page.context().close());
    let loggedIn = false;
    const closeVault = () => page.goto("about:blank");
    const openVault = async () => {
      if (!loggedIn) {
        await login(page, world.nora);
        loggedIn = true;
      } else {
        // Not both, a reload while it starts is an error in the console
        await (page.url() === "about:blank" ? page.goto(SERVER) : page.reload());
        await field(page, "Master password").fill(PASSWORD);
        await button(page, "Unlock").click();
        await page.waitForURL((url) => !url.hash.startsWith("#/lock"));
      }
      await open(page, world.org, "secrets");
    };
    try {
      await run({ ...world, page, openVault, closeVault });
      assert.deepEqual(page.problems, []);
    } catch (error) {
      const file = `${process.env.SM_HOME}/../failed-${name.replaceAll(/\W+/g, "-")}.png`;
      await page.screenshot({ path: file }).catch(() => {});
      console.error(`${name}: ${file}, problems: ${JSON.stringify(page.problems)}`);
      throw error;
    }
  });

/** What is next to the name of a secret in the list, "" for only the icon. */
export const badge = async (page, name) => {
  // While something is asked, the page behind it has no role
  const texts = (await rows(page.locator("main"))).map(([first]) => first.split("\n").map((text) => text.trim()));
  return texts.find(([first]) => first === name)?.slice(1).join() ?? null;
};
/** Nothing is asked, also not a bit later. */
export const nothingAsked = async (page) => {
  await page.waitForTimeout(2_500);
  assert.equal(await page.getByRole("dialog").count(), 0);
};
