import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "child_process";
import path from "path";
import os from "os";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "fs";
import { fileURLToPath } from "url";

// Where the plan file is made, and that it is gone afterwards, whichever way the call ends. Driven through
// the real server over stdio, with a stand-in for terraform, since CI has none.
const SERVER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "index.mjs");

// Writes its plan with mode 0644, as Terraform does, and records the plan's folder and the folder's mode.
// What it does next comes from TF_FAKE_: fail, write findings into the plan, or wait to be stopped.
const FAKE = `#!/bin/sh
case "$1" in
  version|init) exit 0 ;;
  validate) echo '{"valid":true,"diagnostics":[]}'; exit 0 ;;
  plan)
    for a in "$@"; do case "$a" in -out=*) out="\${a#-out=}" ;; esac; done
    (umask 022; echo plan > "$out")
    mode=$(stat -c %a "$(dirname "$out")" 2>/dev/null || stat -f %Lp "$(dirname "$out")")
    echo "begin $mode $out" >> "$TF_FAKE_LOG"
    if [ "$TF_FAKE_DO" = wait ]; then
      trap 'echo stopped >> "$TF_FAKE_LOG"; exit 1' TERM INT HUP
      echo waiting >> "$TF_FAKE_LOG"
      n=0; while [ $n -lt 300 ]; do sleep 0.1; n=$((n+1)); done
    fi
    [ "$TF_FAKE_DO" = slow ] && sleep 0.4
    echo "end $out" >> "$TF_FAKE_LOG"
    [ "$TF_FAKE_DO" = plan-fails ] && { echo "Error: no" >&2; exit 1; }
    exit 0 ;;
  show)
    [ "$TF_FAKE_DO" = show-fails ] && { echo "Error: unreadable" >&2; exit 1; }
    [ "$TF_FAKE_DO" = show-garbled ] && { echo "{"; exit 0; }
    if [ "$TF_FAKE_DO" = findings ]; then
      echo '{"resource_changes":[{"address":"aws_db_instance.d","type":"aws_db_instance","provider_name":"registry.terraform.io/hashicorp/aws","change":{"actions":["create"],"after":{"publicly_accessible":true,"storage_encrypted":false},"after_unknown":{}}}]}'
    else echo '{"resource_changes":[]}'; fi
    exit 0 ;;
esac
exit 2
`;

const ONLY_A_LOCAL = 'locals {\n  a = 1\n}\n';
const AWS_WITHOUT_CREDENTIALS = 'provider "aws" {\n  region = "eu-west-1"\n}\n';

const started = new Set();

function setup({ main = ONLY_A_LOCAL } = {}) {
  const root = realpathSync(mkdtempSync(path.join(os.tmpdir(), "tfguard-folder-")));
  for (const d of ["bin", "home", "tmp", "work", "work/proj"]) mkdirSync(path.join(root, d));
  writeFileSync(path.join(root, "bin", "terraform"), FAKE);
  chmodSync(path.join(root, "bin", "terraform"), 0o755);
  writeFileSync(path.join(root, "work", "proj", "main.tf"), main);
  const log = path.join(root, "calls.log");
  writeFileSync(log, "");
  return {
    root,
    tmp: path.join(root, "tmp"),
    proj: path.join(root, "work", "proj"),
    lines: () => readFileSync(log, "utf8").split("\n").filter(Boolean),
    // Only what is set here: the machine's own cloud credentials would change what the plan is.
    env: {
      PATH: `${path.join(root, "bin")}${path.delimiter}${process.env.PATH}`,
      HOME: path.join(root, "home"),
      TMPDIR: path.join(root, "tmp"),
      TF_WORKING_ROOT: path.join(root, "work"),
      TF_FAKE_LOG: log,
    },
    // A test that failed part-way has a server still waiting for input, which would hold the run open.
    done: () => {
      for (const proc of started) if (proc.exitCode === null && proc.signalCode === null) proc.kill("SIGKILL");
      started.clear();
      rmSync(root, { recursive: true, force: true });
    },
  };
}

function startServer(env) {
  const proc = spawn(process.execPath, [SERVER], { env, stdio: ["pipe", "pipe", "ignore"] });
  started.add(proc);
  const exited = new Promise((resolve) => proc.on("exit", (code, signal) => resolve({ code, signal })));
  const waiting = new Map();
  let buffer = "";
  proc.stdout.on("data", (d) => {
    buffer += d;
    for (let i; (i = buffer.indexOf("\n")) >= 0; buffer = buffer.slice(i + 1)) {
      const msg = JSON.parse(buffer.slice(0, i));
      waiting.get(msg.id)?.(msg);
    }
  });
  proc.stdin.on("error", () => {});
  const send = (o) => proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...o })}\n`);
  send({ id: 0, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
  send({ method: "notifications/initialized", params: {} });
  let id = 0;
  return {
    proc,
    exited,
    plan: () =>
      new Promise((resolve) => {
        waiting.set(++id, (msg) => {
          const { text } = msg.result.content[0];
          resolve(text.startsWith("{") ? JSON.parse(text) : { text });
        });
        send({ id, method: "tools/call", params: { name: "terraform_plan", arguments: { working_dir: "proj" } } });
      }),
    // The server ends by itself once its input closes, so that what it ran is counted as run.
    close: () => { proc.stdin.end(); return exited; },
  };
}

async function planOnce(env) {
  const server = startServer(env);
  const report = await server.plan();
  await server.close();
  return report;
}

async function until(what, ms = 20_000) {
  for (const end = Date.now() + ms; Date.now() < end; await new Promise((r) => setTimeout(r, 25))) if (what()) return;
  throw new Error("timed out waiting");
}

test("the plan is made in a folder of its own, mode 0700, under TMPDIR, and the folder is removed", async () => {
  const s = setup();
  try {
    const report = await planOnce(s.env);
    assert.equal(report.ok, true);
    assert.ok(report.planId, "a clean plan still reaches the store");
    const [, mode, plan] = s.lines()[0].split(" ");
    assert.equal(mode, "700");
    assert.equal(path.dirname(path.dirname(plan)), s.tmp);
    assert.deepEqual(readdirSync(s.tmp), []);
  } finally {
    s.done();
  }
});

// The scan's result stands; only the plan to apply is missing.
test("a clean plan that cannot be kept gives the scan's result, no planId, and why", async () => {
  const s = setup();
  try {
    const { HOME, ...withoutHome } = s.env;
    const closed = path.join(s.root, "closed");
    mkdirSync(closed, { mode: 0o500 });
    for (const [env, why] of [[withoutHome, /HOME is not set/], [{ ...s.env, HOME: closed }, /EACCES/]]) {
      const report = await planOnce(env);
      assert.deepEqual([report.ok, report.planScanned, report.planId, report.applyable], [true, true, null, false]);
      assert.match(report.planNotKept, why);
      assert.match(report.message, /Scanned clean: 0 violations/);
      assert.match(report.message, why);
    }
    assert.deepEqual(readdirSync(s.tmp), []);
  } finally {
    s.done();
  }
});

test("without a TMPDIR it is a folder of its own in the system's temporary directory", async () => {
  const s = setup();
  try {
    const { TMPDIR, ...env } = s.env;
    const report = await planOnce(env);
    // A sandbox may close /tmp. Then that is what the answer says, and there is no plan anywhere.
    let open = true;
    try { rmSync(mkdtempSync("/tmp/tfguard-probe-"), { recursive: true }); } catch { open = false; }
    if (!open) {
      assert.match(report.message, /the temporary directory \/tmp cannot be used/);
      assert.deepEqual(s.lines(), []);
      return;
    }
    assert.equal(report.ok, true);
    const [, mode, plan] = s.lines()[0].split(" ");
    assert.equal(mode, "700");
    assert.equal(path.dirname(path.dirname(plan)), "/tmp");
    assert.equal(existsSync(path.dirname(plan)), false);
  } finally {
    s.done();
  }
});

for (const [how, answer] of [
  ["plan-fails", /terraform plan failed/],
  ["show-fails", /show -json failed: Error: unreadable/],
  ["show-garbled", /JSON/],
  ["findings", /database\.public-access/],
]) {
  test(`the folder is removed when the check ends with ${how}`, async () => {
    const s = setup();
    try {
      const report = await planOnce({ ...s.env, TF_FAKE_DO: how });
      assert.match(report.message ?? report.text, answer);
      assert.match(s.lines()[0], /^begin 700 /, "a plan was made");
      assert.deepEqual(readdirSync(s.tmp), []);
    } finally {
      s.done();
    }
  });
}

for (const signal of ["SIGTERM", "SIGINT", "SIGHUP"]) {
  test(`${signal} during the plan removes the folder and the scan-only override, and stops terraform`, async () => {
    const s = setup({ main: AWS_WITHOUT_CREDENTIALS });
    try {
      const server = startServer({ ...s.env, TF_FAKE_DO: "wait" });
      server.plan();
      await until(() => s.lines().includes("waiting"));
      assert.equal(readdirSync(s.tmp).length, 1, "the folder is there while the plan is made");
      assert.deepEqual(readdirSync(s.proj).sort(), ["main.tf", "zzz_tfguard_scan_override.tf"]);
      server.proc.kill(signal);
      assert.deepEqual(await server.exited, { code: null, signal }, "the server ends, and by that signal");
      assert.deepEqual(readdirSync(s.tmp), []);
      assert.deepEqual(readdirSync(s.proj), ["main.tf"]);
      await until(() => s.lines().includes("stopped"));
    } finally {
      s.done();
    }
  });
}

test("two servers planning at once use two folders, and remove both", async () => {
  const s = setup();
  try {
    const env = { ...s.env, TF_FAKE_DO: "slow" };
    const reports = await Promise.all([planOnce(env), planOnce(env)]);
    assert.deepEqual(reports.map((r) => r.ok), [true, true]);
    const plans = s.lines().filter((l) => l.startsWith("begin")).map((l) => l.split(" ")[2]);
    assert.equal(new Set(plans.map((p) => path.dirname(p))).size, 2);
    assert.deepEqual(readdirSync(s.tmp), []);
  } finally {
    s.done();
  }
});

test("two calls to one server are made one after the other", async () => {
  const s = setup({ main: AWS_WITHOUT_CREDENTIALS });
  try {
    const server = startServer({ ...s.env, TF_FAKE_DO: "slow" });
    const reports = await Promise.all([server.plan(), server.plan()]);
    await server.close();
    assert.deepEqual(reports.map((r) => r.ok), [true, true]);
    assert.deepEqual(s.lines().map((l) => l.split(" ")[0]), ["begin", "end", "begin", "end"]);
    assert.deepEqual(readdirSync(s.tmp), []);
    assert.deepEqual(readdirSync(s.proj), ["main.tf"]);
  } finally {
    s.done();
  }
});

// Whether two spellings are one folder is the disk's to say, so each kind of disk has its own half of this.
test("a TMPDIR that is the project's in another letter case is judged by what the disk makes of it", async () => {
  const s = setup();
  try {
    const inProject = path.join(s.proj, "tmp");
    mkdirSync(inProject);
    const other = (p) => path.join(path.dirname(p), path.basename(p).toUpperCase());
    const shouted = path.join(other(s.proj), "tmp");
    const refused = async (env, why) => {
      const report = await planOnce({ ...s.env, ...env });
      assert.equal(report.unscannableReason, "no-plan-folder");
      assert.match(report.message, /cannot be used for the plan file/);
      assert.match(report.message, why);
      assert.deepEqual(s.lines(), [], "terraform plan was never started");
    };
    if (existsSync(shouted)) {
      // One folder: it is in the project, whichever of the two is written in other letters.
      await refused({ TMPDIR: shouted }, /inside the project/);
      const root = path.join(other(s.root), path.relative(s.root, s.env.TF_WORKING_ROOT));
      await refused({ TMPDIR: inProject, TF_WORKING_ROOT: root }, /inside the project/);
    } else {
      // Two names: one that is not there, and then a folder beside the project, which is as good as any.
      await refused({ TMPDIR: shouted }, /ENOENT/);
      mkdirSync(shouted, { recursive: true });
      const report = await planOnce({ ...s.env, TMPDIR: shouted });
      assert.equal(report.ok, true, report.message);
      assert.ok(s.lines().length > 0, "terraform plan was started");
      assert.deepEqual(readdirSync(shouted), []);
    }
    assert.deepEqual(readdirSync(inProject), []);
  } finally {
    s.done();
  }
});

test("a TMPDIR that cannot be used is a check that could not run, and no plan is made elsewhere", async () => {
  const s = setup();
  try {
    mkdirSync(path.join(s.root, "work", ".git"));
    mkdirSync(path.join(s.root, "work", "tmp"));
    const closed = path.join(s.root, "closed");
    mkdirSync(closed);
    chmodSync(closed, 0o500);
    const file = path.join(s.root, "file");
    writeFileSync(file, "");
    for (const [tmp, why] of [
      [path.join(s.root, "absent"), /ENOENT/],
      [closed, /EACCES/],
      [file, /ENOTDIR/],
      [s.proj, /inside the project/],
      [path.join(s.root, "work", "tmp"), /inside the project/],
    ]) {
      const report = await planOnce({ ...s.env, TMPDIR: tmp });
      assert.equal(report.ok, false, tmp);
      assert.equal(report.planScanned, false);
      assert.equal(report.unscannableReason, "no-plan-folder");
      assert.equal(report.environment, true);
      assert.match(report.message, why);
      assert.ok(report.message.includes(tmp) && report.message.includes("Set TMPDIR to"), report.message);
      assert.match(report.message, /RULES DID NOT RUN/);
    }
    assert.deepEqual(s.lines(), [], "terraform plan was never started");
  } finally {
    s.done();
  }
});
