import test from "node:test";
import assert from "node:assert/strict";
import path from "path";
import os from "os";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "fs";
import { fileURLToPath } from "url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

// terraform_apply through the server, with a stand-in for terraform that writes down how it was started.
// Nothing real is planned or applied.

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const root = realpathSync(mkdtempSync(path.join(os.tmpdir(), "tfguard-id-")));
const [home, bin, work, log] = ["home", "bin", "work", "log"].map((n) => path.join(root, n));
for (const d of [home, bin, path.join(work, "p")]) mkdirSync(d, { recursive: true });
writeFileSync(path.join(bin, "terraform"), `#!/bin/sh\necho "$@" >> '${log}'\n`);
chmodSync(path.join(bin, "terraform"), 0o755);

// The store's place is set when the module is loaded. The server gets the same HOME.
process.env.HOME = home;
const { storePlan, lookupPlan, consumePlan } = await import("../lib/plan-store.mjs");
const STORE = path.join(home, "Library", "Application Support", "terraform-guard-mcp", "plans");
const workingDir = path.join(work, "p");
writeFileSync(path.join(root, "made.tfplan"), "plan");
const stored = () => storePlan({ planFilePath: path.join(root, "made.tfplan"), workingDir, resourceSummary: {} }).planId;

const client = new Client({ name: "test", version: "0" });
test.before(() =>
  client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [path.join(ROOT, "index.mjs")],
      env: { PATH: `${bin}${path.delimiter}${process.env.PATH}`, HOME: home, TF_WORKING_ROOT: work },
      stderr: "ignore",
    })
  )
);
test.after(async () => {
  await client.close();
  rmSync(root, { recursive: true, force: true });
});

/** The answer's text, and what terraform was started with. A refusal of the input may be a thrown error. */
async function apply(plan_id) {
  rmSync(log, { force: true });
  let answer;
  try {
    answer = await client.callTool({ name: "terraform_apply", arguments: { plan_id, working_dir: "p" } });
  } catch (error) {
    answer = { isError: true, content: [{ text: error.message }] };
  }
  return { refused: answer.isError === true, text: answer.content[0].text, ran: existsSync(log) ? readFileSync(log, "utf8") : "" };
}

/** A folder laid out as an entry is, in a place of the test's own. */
function laidOut(dir, expiresAt = "2999-01-01T00:00:00Z") {
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "plan.tfplan"), "plan");
  writeFileSync(path.join(dir, "meta.json"), JSON.stringify({ workingDir, expiresAt }));
  return dir;
}

test("an id from the store is applied once", async () => {
  const id = stored();
  const first = await apply(id);
  assert.equal(first.refused, false, first.text);
  assert.equal(first.ran.trim(), `apply -input=false -no-color ${path.join(STORE, id, "plan.tfplan")}`);
  assert.equal(existsSync(path.join(STORE, id)), false);
  const again = await apply(id);
  assert.deepEqual([again.refused, again.ran], [true, ""]);
  assert.match(again.text, /no stored plan found/);
});

test("an id in any other form is refused, and nothing is read, removed or swept for it", async () => {
  const id = stored();
  const elsewhere = laidOut(path.join(work, "elsewhere"));
  const expired = laidOut(path.join(STORE, "00000000-0000-4000-8000-000000000000"), "2000-01-01T00:00:00Z");
  const up = path.relative(STORE, elsewhere);
  const others = [up, `${id}/../${up}`, `./${id}`, `${id}/`, `${id}\n`, `\n${id}`, `${id}\r`, `${id}\0`, ` ${id}`, id.toUpperCase(), elsewhere, "", ".", ".."];
  for (const other of others) {
    const said = JSON.stringify(other);
    const r = await apply(other);
    assert.deepEqual([r.refused, r.ran], [true, ""], said);
    assert.match(r.text, /not a planId: pass the one terraform_plan returned/, said);
    // And by the store itself, whoever calls it.
    assert.equal(lookupPlan(other), null, said);
    consumePlan(other);
    for (const dir of [elsewhere, expired, path.join(STORE, id)]) assert.deepEqual(readdirSync(dir).sort(), ["meta.json", "plan.tfplan"], said);
  }
  for (const other of [undefined, null, 7, [id], { toString: () => id }]) {
    assert.equal(lookupPlan(other), null);
    consumePlan(other);
  }
  assert.ok(lookupPlan(id), "the plan that was there can still be used");
  assert.equal(existsSync(expired), false, "and an id in the right form sweeps as before");
});

test("an entry that is a link, or holds one, is not applied, and what it points at stays", async () => {
  for (const [n, linked] of ["", "plan.tfplan", "meta.json"].entries()) {
    const id = stored();
    const place = path.join(STORE, id, linked);
    const target = path.join(work, `target${n}`);
    if (linked) renameSync(place, target);
    else {
      rmSync(place, { recursive: true });
      laidOut(target);
    }
    symlinkSync(target, place);
    const r = await apply(id);
    assert.deepEqual([r.refused, r.ran], [true, ""], linked || "the folder");
    assert.match(r.text, /no stored plan found/);
    consumePlan(id);
    assert.ok(existsSync(target));
  }
});

test("a plan store that cannot be used is a refusal that says so, and terraform is not started", async () => {
  const id = stored();
  renameSync(STORE, `${STORE}.aside`);
  writeFileSync(STORE, "a file where the folder should be");
  try {
    const r = await apply(id);
    assert.deepEqual([r.refused, r.ran], [true, ""]);
    assert.match(r.text, /^Refusing to apply: the plan store cannot be used: ENOTDIR/);
  } finally {
    rmSync(STORE);
    renameSync(`${STORE}.aside`, STORE);
  }
  assert.equal((await apply(id)).refused, false, "and the plan is still there afterwards");
});
