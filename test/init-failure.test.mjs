import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

import { describeInitFailure, initFailureText, tokenVariable } from "../lib/init-failure.mjs";
import { looksLikeInitRequired, missingLockedProviders, needsInit } from "../lib/terraform-cli.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Terraform 1.15.8's own output, captured verbatim: `terraform init` against a module registry host
// that answers 401, a provider host that answers 401, a provider mirror whose host does not resolve,
// one whose certificate is not trusted, a module version that does not exist, and a `git::` source
// that wants a username; then `validate` and `plan` with the provider cache empty and the lock file in
// place. The hosts are local test servers and `.test` names, never a real registry.
const said = (name) => readFileSync(path.join(__dirname, "init-outputs", `${name}.txt`), "utf8");

test("a module registry answering 401 is a missing credential for that host, with the variable to set", () => {
  const d = describeInitFailure(said("module-401"));
  assert.equal(d.kind, "authentication");
  assert.equal(d.environment, true);
  assert.equal(d.host, "artifactory.corp.test");
  assert.equal(d.subject, 'module "net" (main.tf:1)');
  assert.match(d.fix, /TF_TOKEN_artifactory_corp_test/);
  assert.match(d.fix, /credentials "artifactory\.corp\.test"/);
});

test("a provider host that requires credentials is named the same way", () => {
  const d = describeInitFailure(said("provider-401"));
  assert.equal(d.kind, "authentication");
  assert.equal(d.host, "artifactory.corp.test");
  assert.equal(d.subject, "provider artifactory.corp.test/corp/corp");
});

test("a provider mirror that cannot be resolved is the network, not a credential and not the configuration", () => {
  const d = describeInitFailure(said("mirror-dns"));
  assert.equal(d.kind, "network");
  assert.equal(d.environment, true);
  assert.equal(d.host, "artifactory.corp.test");
  assert.equal(d.subject, "provider hashicorp/aws");
  assert.doesNotMatch(d.fix, /TF_TOKEN/);
});

test("a certificate this machine does not trust is named as that", () => {
  const d = describeInitFailure(said("mirror-tls"));
  assert.equal(d.kind, "tls");
  assert.equal(d.environment, true);
  assert.equal(d.host, "127.0.0.1:18443");
  assert.match(d.fix, /trust store/);
});

test("a git source that wants a username is a git credential, not a registry token", () => {
  const d = describeInitFailure(said("git-401"));
  assert.equal(d.kind, "authentication");
  assert.equal(d.host, "127.0.0.1:18402");
  assert.equal(d.subject, 'module "net" (main.tf:1)');
  assert.match(d.fix, /git/);
  assert.doesNotMatch(d.fix, /TF_TOKEN/);
});

test("a module version that does not exist is the configuration's to fix", () => {
  const d = describeInitFailure(said("module-version"));
  assert.equal(d.kind, "version");
  assert.equal(d.environment, false);
  assert.doesNotMatch(initFailureText(d), /not a defect in the configuration/);
});

test("output that names nothing this knows is left to Terraform's own words", () => {
  assert.equal(describeInitFailure(""), null);
  assert.equal(describeInitFailure("Error: Unsupported block type\n\nBlocks of type \"resorce\" are not expected here."), null);
});

test("an environment cause tells the caller not to edit the configuration", () => {
  assert.match(initFailureText(describeInitFailure(said("module-401"))), /not a defect in the configuration: do not edit it/);
});

test("TF_TOKEN_ names write periods as underscores and hyphens as two, and a host with a port has none", () => {
  // Both forms were checked against Terraform 1.15.8: with the variable set, the registry received an
  // Authorization header.
  assert.equal(tokenVariable("artifactory.corp.test"), "TF_TOKEN_artifactory_corp_test");
  assert.equal(tokenVariable("my-artifactory.corp.test"), "TF_TOKEN_my__artifactory_corp_test");
  assert.equal(tokenVariable("127.0.0.1:18443"), null);
  assert.equal(tokenVariable(null), null);
});

test("validate's and plan's wording for an empty provider cache both ask for init", () => {
  assert.equal(looksLikeInitRequired(said("validate-no-package")), true);
  assert.equal(looksLikeInitRequired(said("plan-plugins-not-installed")), true);
});

function tmpRoot() {
  return mkdtempSync(path.join(os.tmpdir(), "tfguard-init-"));
}

const LOCK = `provider "registry.terraform.io/hashicorp/aws" {
  version     = "4.31.0"
  constraints = "4.31.0"
  hashes = [
    "h1:placeholder",
  ]
}
`;

test("needsInit: a .terraform left by a failed init, with a locked provider not installed, still needs init", () => {
  const dir = tmpRoot();
  try {
    writeFileSync(path.join(dir, "main.tf"), 'resource "aws_s3_bucket" "b" {}\n');
    writeFileSync(path.join(dir, ".terraform.lock.hcl"), LOCK);
    mkdirSync(path.join(dir, ".terraform", "providers"), { recursive: true });
    assert.deepEqual(missingLockedProviders(dir), ["registry.terraform.io/hashicorp/aws 4.31.0"]);
    assert.equal(needsInit(dir), true);
    mkdirSync(path.join(dir, ".terraform", "providers", "registry.terraform.io", "hashicorp", "aws", "4.31.0"), { recursive: true });
    assert.deepEqual(missingLockedProviders(dir), []);
    assert.equal(needsInit(dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("needsInit: a root declaring a module, with no module ever installed, needs init", () => {
  const dir = tmpRoot();
  try {
    writeFileSync(path.join(dir, "main.tf"), 'module "net" {\n  source = "artifactory.corp.test/platform/network/aws"\n}\n');
    // What a module registry's 401 leaves behind: the directory, and nothing in it.
    mkdirSync(path.join(dir, ".terraform", "modules"), { recursive: true });
    assert.equal(needsInit(dir), true);
    writeFileSync(path.join(dir, ".terraform", "modules", "modules.json"), '{"Modules":[]}');
    assert.equal(needsInit(dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("needsInit: no .terraform at all needs init, and a root with no modules and no lock does not once it exists", () => {
  const dir = tmpRoot();
  try {
    writeFileSync(path.join(dir, "main.tf"), 'resource "aws_s3_bucket" "b" {}\n');
    assert.equal(needsInit(dir), true);
    mkdirSync(path.join(dir, ".terraform"));
    assert.equal(needsInit(dir), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
