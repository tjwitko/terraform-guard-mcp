import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawnSync } from "child_process";
import path from "path";
import os from "os";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "fs";
import { fileURLToPath } from "url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const STORE = ["Library", "Application Support", "terraform-guard-mcp", "plans"];
const EARLIER = "00000000-0000-4000-8000-000000000001";
const modeOf = (p) => (statSync(p).mode & 0o777).toString(8);

// The store's place is set when the module is loaded, so each case is a process of its own. Umask 0, which
// takes nothing off the modes asked for, so that what is measured is what the store sets.
function inStore(env, code) {
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", `process.umask(0); const store = await import(process.env.STORE_MODULE); ${code}`], {
    cwd: ROOT,
    encoding: "utf8",
    env: { PATH: process.env.PATH, STORE_MODULE: path.join(ROOT, "lib", "plan-store.mjs"), ...env, ...(process.env.NODE_V8_COVERAGE ? { NODE_V8_COVERAGE: process.env.NODE_V8_COVERAGE } : {}) },
  });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
}

const KEEP = `
  let out;
  try { out = store.storePlan({ planFilePath: process.env.PLAN, workingDir: "/w", resourceSummary: {} }); }
  catch (e) { out = { error: e.message }; }
  console.log(JSON.stringify(out));`;

function setup() {
  const root = realpathSync(mkdtempSync(path.join(os.tmpdir(), "tfguard-store-")));
  const plan = path.join(root, "made.tfplan");
  writeFileSync(plan, "plan");
  chmodSync(plan, 0o644);
  const home = path.join(root, "home");
  mkdirSync(home);
  return { root, plan, home, store: path.join(home, ...STORE), done: () => rmSync(root, { recursive: true, force: true }) };
}

test("a stored plan's folders are 0700 and its files 0600, and it can be looked up", () => {
  const s = setup();
  try {
    const { planId } = inStore({ HOME: s.home, PLAN: s.plan }, KEEP);
    const entry = path.join(s.store, planId);
    assert.deepEqual([modeOf(s.store), modeOf(entry)], ["700", "700"]);
    assert.deepEqual(readdirSync(entry).sort().map((f) => [f, modeOf(path.join(entry, f))]), [["meta.json", "600"], ["plan.tfplan", "600"]]);
    const found = inStore({ HOME: s.home }, `console.log(JSON.stringify(store.lookupPlan(${JSON.stringify(planId)})));`);
    assert.equal(found.planFilePath, path.join(entry, "plan.tfplan"));
  } finally {
    s.done();
  }
});

for (const use of ["store", "look up"]) {
  test(`a store that is there already gets those modes at the next ${use}`, () => {
    const s = setup();
    try {
      const entry = path.join(s.store, EARLIER);
      mkdirSync(entry, { recursive: true });
      writeFileSync(path.join(entry, "plan.tfplan"), "plan");
      writeFileSync(path.join(entry, "meta.json"), JSON.stringify({ planId: EARLIER, workingDir: "/w", expiresAt: "2999-01-01T00:00:00Z" }));
      for (const d of [s.store, entry]) chmodSync(d, 0o755);
      for (const f of readdirSync(entry)) chmodSync(path.join(entry, f), 0o644);
      const out = inStore({ HOME: s.home, PLAN: s.plan }, use === "store" ? KEEP : `console.log(JSON.stringify(store.lookupPlan("${EARLIER}")));`);
      assert.ok(out.planId || out.meta.planId === EARLIER);
      assert.deepEqual([modeOf(s.store), modeOf(entry)], ["700", "700"]);
      for (const f of readdirSync(entry)) assert.equal(modeOf(path.join(entry, f)), "600", f);
    } finally {
      s.done();
    }
  });
}

test("without a HOME no plan is stored, and the error says why", () => {
  const s = setup();
  try {
    for (const env of [{}, { HOME: "" }]) {
      const out = inStore({ ...env, PLAN: s.plan }, KEEP);
      assert.match(out.error ?? "", /HOME is not set/);
      assert.equal(inStore(env, `store.consumePlan("${EARLIER}"); console.log(JSON.stringify(store.lookupPlan("${EARLIER}")));`), null);
    }
  } finally {
    s.done();
  }
});

test("a plan that cannot be read leaves no half entry in the store", () => {
  const s = setup();
  try {
    assert.match(inStore({ HOME: s.home, PLAN: path.join(s.root, "absent") }, KEEP).error, /ENOENT/);
    assert.ok(existsSync(s.store));
    assert.deepEqual(readdirSync(s.store), []);
  } finally {
    s.done();
  }
});

// Every MCP client starts a server of its own, and they share the store.
test("servers that store, look up and remove plans at the same time do not fail each other", async () => {
  const s = setup();
  try {
    const code = `const store = await import(process.env.STORE_MODULE);
      for (let i = 0; i < 150; i++) {
        const { planId } = store.storePlan({ planFilePath: process.env.PLAN, workingDir: "/w", resourceSummary: {} });
        if (!store.lookupPlan(planId)) throw new Error("its own plan is gone");
        store.consumePlan(planId);
      }`;
    const env = { PATH: process.env.PATH, HOME: s.home, PLAN: s.plan, STORE_MODULE: path.join(ROOT, "lib", "plan-store.mjs") };
    const run = () =>
      new Promise((resolve) => {
        execFile(process.execPath, ["--input-type=module", "-e", code], { env }, (error, _, stderr) => resolve(error ? stderr : ""));
      });
    assert.deepEqual(await Promise.all([run(), run(), run()]), ["", "", ""]);
    assert.deepEqual(readdirSync(s.store), []);
  } finally {
    s.done();
  }
});
