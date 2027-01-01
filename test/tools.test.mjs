import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "child_process";
import path from "path";
import os from "os";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { fileURLToPath } from "url";

import { resolveWorkingDir } from "../lib/paths.mjs";
import { terraformUnavailableReason } from "../lib/terraform-cli.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVER = path.resolve(__dirname, "..", "index.mjs");
const FIXTURES = path.resolve(__dirname, "..", "fixtures");

/**
 * Drives the real server over stdio, the way an MCP client does.
 *
 * This file exists because `terraform_validate` never worked. It called
 * `resolveWorkingDir(working_dir)` while the function takes `(path, root)`, so every invocation
 * failed with `The "paths[0]" argument must be of type string. Received undefined` -- a Node path
 * error naming neither the tool nor the missing root, which reads like the caller's environment is
 * misconfigured. Two of three call sites passed the root; one did not.
 *
 * 130 tests did not catch it. They cover this tool's classification logic and never its handler,
 * and wolfproof's corpus calls `terraform_plan` rather than `terraform_validate`, so the gate
 * could not see it either. It surfaced when a model was told to use the tool and reported honestly
 * that it errored on every call.
 *
 * So these tests invoke the tools rather than the functions behind them. That is the layer that
 * shipped broken.
 */
function callTool(name, args, { timeoutMs = 60_000, root = FIXTURES, env = {} } = {}) {
  return new Promise((resolve, reject) => {
    const proc = spawn(process.execPath, [SERVER], {
      env: { ...process.env, TF_WORKING_ROOT: root, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let out = "";
    let settled = false;
    const done = (fn, v) => { if (!settled) { settled = true; proc.kill(); fn(v); } };
    const timer = setTimeout(() => done(reject, new Error(`${name} timed out`)), timeoutMs);

    proc.stdout.on("data", (d) => {
      out += d.toString();
      for (const line of out.split("\n")) {
        if (!line.trim().startsWith("{")) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id === 2) { clearTimeout(timer); done(resolve, msg); }
      }
    });
    proc.on("error", (e) => { clearTimeout(timer); done(reject, e); });

    const send = (o) => proc.stdin.write(`${JSON.stringify(o)}\n`);
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
      protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
    send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
    send({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name, arguments: args } });
  });
}

const textOf = (msg) => (msg?.result?.content || []).map((c) => c.text).join("\n");

// The exact failure, at the layer it happened.
test("terraform_validate resolves its working directory instead of crashing on an undefined root", async () => {
  const msg = await callTool("terraform_validate", { working_dir: "aws-secure" });
  const text = textOf(msg);
  assert.doesNotMatch(text, /paths\[0\]/, "the path resolver must receive a root");
  assert.doesNotMatch(text, /outside undefined/, "the containment root must not be undefined");
  assert.doesNotMatch(text, /requires a containment root/, "the server must pass its own root");
});

// Containment still holds. A fix that resolved the crash by dropping the check would be worse than
// the crash: this tool takes a caller-supplied path.
test("terraform_validate still refuses a directory outside the working root", async () => {
  const msg = await callTool("terraform_validate", { working_dir: "../../etc" });
  const text = textOf(msg);
  assert.match(text, /Refusing to validate|refuses to operate outside/i);
  assert.doesNotMatch(text, /paths\[0\]/);
});

// The defect was one call site of three disagreeing with the others, so the contract is pinned
// directly rather than only through the tools.
test("resolveWorkingDir refuses to run without a containment root", () => {
  assert.throws(() => resolveWorkingDir("terraform"), /requires a containment root/);
  assert.throws(() => resolveWorkingDir("terraform", ""), /requires a containment root/);
});

// Where it resolves to, and what it refuses, is tested over a real tree of files and symlinks in
// test/paths.test.mjs.

// var_file is a second caller-supplied path, and it was joined onto the working directory with no
// containment at all. terraform reads a -var-file as HCL and quotes the lines it cannot parse in
// its error, and terraform_plan returns that error -- so "../../.aws/credentials" came back as the
// file's contents. It is held to the same root as working_dir, before terraform is run.
test("terraform_plan refuses a var_file outside the working root", async () => {
  const msg = await callTool("terraform_plan", { working_dir: "aws-secure", var_file: "../../package.json" });
  const text = textOf(msg);
  assert.match(text, /Refusing to plan: var_file .*refuses to operate outside/);
  assert.doesNotMatch(text, /"name": "terraform-guard-mcp"/);
});

// A `terraform` that answers init with Terraform 1.15.8's real output for a module registry answering
// 401 (test/init-outputs/module-401.txt), and validate with "Module not installed", the way a failed
// init leaves things. A stand-in because CI has no terraform binary; the output is Terraform's own.
// It also records the GIT_TERMINAL_PROMPT that init ran with.
function fakeTerraform(dir) {
  const bin = path.join(dir, "bin");
  mkdirSync(bin);
  const script = path.join(bin, "terraform");
  writeFileSync(
    script,
    `#!/bin/sh
case "$1" in
  version) echo "Terraform v1.15.8"; [ -z "$TF_FAKE_VERSION_OUTPUT" ] || cat "$TF_FAKE_VERSION_OUTPUT"; exit 0 ;;
  init) echo "GIT_TERMINAL_PROMPT=$GIT_TERMINAL_PROMPT" >> "$TF_FAKE_LOG"; mkdir -p .terraform/modules; cat "$TF_FAKE_INIT_OUTPUT" >&2; exit 1 ;;
  validate)
    if [ "$2" = "-json" ]; then echo '{"valid":false,"diagnostics":[{"severity":"error","summary":"Module not installed","detail":"This module is not yet installed. Run \\"terraform init\\" to install all modules required by this configuration.","range":{"filename":"main.tf","start":{"line":1}}}]}'; exit 1; fi
    printf '\\nError: Module not installed\\n\\n  on main.tf line 1:\\n   1: module "net" {\\n\\nThis module is not yet installed. Run "terraform init" to install all modules\\nrequired by this configuration.\\n' >&2; exit 1 ;;
esac
echo "unexpected: $*" >&2; exit 2
`
  );
  chmodSync(script, 0o755);
  return bin;
}

function privateModuleProject() {
  const root = mkdtempSync(path.join(os.tmpdir(), "tfguard-tools-"));
  const proj = path.join(root, "proj");
  mkdirSync(proj);
  writeFileSync(path.join(proj, "main.tf"), 'module "net" {\n  source  = "artifactory.corp.test/platform/network/aws"\n  version = "1.4.0"\n}\n');
  const bin = fakeTerraform(root);
  const log = path.join(root, "calls.log");
  const env = {
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    TF_FAKE_INIT_OUTPUT: path.join(__dirname, "init-outputs", "module-401.txt"),
    TF_FAKE_LOG: log,
  };
  return { root, proj, env, log };
}

// The user's case: a configuration whose module is on a private registry, on a machine with no token
// for it. terraform_plan answered with validate's "Module not installed" as a schema error to fix in
// the caller's own files, and init's 401 was never shown.
test("terraform_plan reports a failed init as init's own failure: the host, the credential to set, and unscanned", async () => {
  const { root, env, log } = privateModuleProject();
  try {
    const msg = await callTool("terraform_plan", { working_dir: "proj" }, { root, env });
    const report = JSON.parse(textOf(msg));
    assert.equal(report.planScanned, false);
    assert.equal(report.unscannableReason, "init-failed");
    assert.equal(report.initFailure.kind, "authentication");
    assert.equal(report.initFailure.environment, true);
    assert.equal(report.initFailure.host, "artifactory.corp.test");
    assert.match(report.message, /TF_TOKEN_artifactory_corp_test/);
    assert.match(report.message, /PLAN-BASED SECURITY RULES DID NOT RUN/);
    assert.match(report.message, /401 Unauthorized/);
    assert.doesNotMatch(report.message, /fix these schema errors/);
    // Init ran with git's terminal prompt off, so a git source cannot hang waiting for a username.
    assert.match(readFileSync(log, "utf8"), /GIT_TERMINAL_PROMPT=0/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The second call: init had run before and left .terraform/modules/modules.json, so init is skipped,
// validate says "Module not installed", and the retried init fails. Its failure is the answer.
test("terraform_plan reports a retried init's failure instead of the validate error that prompted it", async () => {
  const { root, proj, env } = privateModuleProject();
  try {
    mkdirSync(path.join(proj, ".terraform", "modules"), { recursive: true });
    writeFileSync(path.join(proj, ".terraform", "modules", "modules.json"), '{"Modules":[]}');
    const msg = await callTool("terraform_plan", { working_dir: "proj" }, { root, env });
    const report = JSON.parse(textOf(msg));
    assert.equal(report.unscannableReason, "init-failed");
    assert.equal(report.initFailure.host, "artifactory.corp.test");
    assert.doesNotMatch(report.message, /not valid Terraform/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("terraform_validate names the host and the credential when init fails", async () => {
  const { root, env } = privateModuleProject();
  try {
    const text = textOf(await callTool("terraform_validate", { working_dir: "proj" }, { root, env }));
    assert.match(text, /Could not initialise proj for validation/);
    assert.match(text, /artifactory\.corp\.test/);
    assert.match(text, /TF_TOKEN_artifactory_corp_test/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// `terraform version` lists every provider in the current directory's lock file. However long that
// list is, terraform is installed, and the plan goes on to init.
test("terraform_plan goes on to init when terraform version prints more than spawnSync buffers", async () => {
  const { root, env } = privateModuleProject();
  try {
    const long = path.join(root, "version-output.txt");
    writeFileSync(long, "+ provider registry.terraform.io/hashicorp/aws v6.0.0\n".repeat(40_000));
    const msg = await callTool("terraform_plan", { working_dir: "proj" }, { root, env: { ...env, TF_FAKE_VERSION_OUTPUT: long } });
    const text = textOf(msg);
    assert.doesNotMatch(text, /not installed or not on PATH/);
    assert.equal(JSON.parse(text).unscannableReason, "init-failed");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// Both are failures to start. Only the second has a cause worth naming: the file is there.
test("terraform_plan tells a missing terraform from one on PATH that cannot be started", async () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "tfguard-tools-"));
  try {
    mkdirSync(path.join(root, "proj"));
    mkdirSync(path.join(root, "bin"));
    const env = { PATH: path.join(root, "bin") };
    const missing = await callTool("terraform_plan", { working_dir: "proj" }, { root, env });
    assert.equal(missing.result.isError, true);
    assert.match(textOf(missing), /^terraform is not installed or not on PATH\. Install it with/);

    writeFileSync(path.join(root, "bin", "terraform"), "not a program\n", { mode: 0o644 });
    const unstartable = await callTool("terraform_plan", { working_dir: "proj" }, { root, env });
    assert.equal(unstartable.result.isError, true);
    assert.match(textOf(unstartable), /not installed or not on PATH \(spawnSync terraform EACCES\)/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// A real spawnSync error from a process that did start, made with node standing in for terraform.
test("an error from a terraform that did start is named as itself, not as terraform missing", () => {
  const started = spawnSync(process.execPath, ["-e", "process.stdout.write('x'.repeat(1000))"], { maxBuffer: 10 });
  assert.equal(started.error.code, "ENOBUFS");
  const reason = terraformUnavailableReason(started);
  assert.match(reason, /ENOBUFS/);
  assert.doesNotMatch(reason, /not installed|brew install/);
  assert.equal(terraformUnavailableReason(spawnSync(process.execPath, ["-e", ""])), null);
});

// A company proxy is how this machine reaches its registry; the server used to delete it.
test("the proxy, CA and SSH-agent variables reach terraform", () => {
  const src = readFileSync(SERVER, "utf8");
  for (const v of ["HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSH_AUTH_SOCK"]) {
    assert.match(src, new RegExp(`"${v}"`), `${v} is kept`);
  }
});
