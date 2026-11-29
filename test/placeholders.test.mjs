import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { declaredVariables, placeholderFor, syntheticVarEnv, planInputs } from "../lib/plan-inputs.mjs";
import { placeholderJudged } from "../lib/placeholder-judged.mjs";
import { PROVIDER_PACKS } from "../rules/index.mjs";

function withDir(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "tfguard-placeholders-"));
  for (const [name, contents] of Object.entries(files)) writeFileSync(path.join(dir, name), contents);
  return dir;
}

// The reproduction. Every list was given ["tfguard-scan-a","tfguard-scan-b"], so a list feeding
// cidr_blocks failed the provider's CIDR check, the plan failed with `"tfguard-scan-a" is not a
// valid CIDR block`, and no plan rule ran on a correct project.
const SG = `variable "allowed_cidrs" {
  type = list(string)
}
resource "aws_security_group" "lb" {
  name = "lb"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }
}
`;

test("a list feeding cidr_blocks gets CIDRs the provider accepts", () => {
  const dir = withDir({ "main.tf": SG });
  try {
    const env = syntheticVarEnv(dir);
    assert.deepEqual(JSON.parse(env.TF_VAR_allowed_cidrs), ["10.255.0.0/24", "10.255.1.0/24"]);
    // Named by the report, as the variables were.
    assert.deepEqual(planInputs(dir, {}, "/nonexistent-tfguard-home").placedValues, { allowed_cidrs: '["10.255.0.0/24","10.255.1.0/24"]' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a placeholder is chosen from where the variable is used, then its name, then its type", () => {
  const dir = withDir({
    "main.tf": `
variable "ingress_ranges" { type = list(string) }
variable "trusted" { type = string }
variable "zones" { type = list(string) }
variable "notify" { type = string }
resource "aws_vpc_security_group_ingress_rule" "r" {
  cidr_ipv4 = var.trusted
}
resource "aws_security_group_rule" "s" {
  ipv6_cidr_blocks = var.ingress_ranges
}
resource "aws_autoscaling_group" "g" {
  availability_zones = var.zones
}
resource "aws_sns_topic_subscription" "e" {
  endpoint = var.notify
}
`,
  });
  try {
    const v = Object.fromEntries(declaredVariables(dir).map((x) => [x.name, placeholderFor(x, dir)]));
    assert.deepEqual([v.trusted.value, v.trusted.why], ["10.255.0.0/24", "it is assigned to cidr_ipv4"]);
    assert.deepEqual(JSON.parse(v.ingress_ranges.value), ["fd00:ffff::/64", "fd00:fffe::/64"]);
    assert.deepEqual(JSON.parse(v.zones.value), ["us-east-1a", "us-east-1b"]);
    // `endpoint` says nothing about what it holds; neither does the name: the type decides.
    assert.equal(v.notify.value, "tfguard-scan-placeholder-01");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  for (const [name, type, want] of [
    ["admin_email", "string", "tfguard-scan@example.com"],
    ["deploy_role_arn", "string", "arn:aws:iam::123456789012:role/tfguard-scan-placeholder"],
    ["kms_key_arn", "string", "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-4000-8000-000000000000"],
    ["aws_region", "string", "us-east-1"],
    ["vpc_id", "string", "vpc-0123456789abcdef0"],
    ["db_port", "number", "443"],
    ["db_password", "string", "tfguard-scan-placeholder-01"],
  ]) assert.equal(placeholderFor({ name, type }, "/nonexistent").value, want, name);
});

test("a validation block decides first: its allowed values, a CIDR check, a length bound", () => {
  for (const [v, want] of [
    [{ name: "env", type: "string", validations: ['contains(["staging", "prod"], var.env)'] }, "staging"],
    [{ name: "tiers", type: "list(string)", validations: ['alltrue([for t in var.tiers : contains(["web", "api"], t)])'] }, '["web"]'],
    [{ name: "office", type: "string", validations: ["can(cidrhost(var.office, 0))"] }, "10.255.0.0/24"],
    [{ name: "prefix", type: "string", validations: ["length(var.prefix) <= 10"] }, "tfguardsca"],
    [{ name: "code", type: "string", validations: ["length(var.code) == 4"] }, "tfgu"],
  ]) assert.equal(placeholderFor(v, "/nonexistent").value, want, v.name);
});

// What terraform show -json records in `configuration` for the reproduction, nested block included.
const configuration = (root) => ({ configuration: { root_module: root } });

test("an attribute a rule checks, set from a placed value, is named as judged on a placeholder", () => {
  const plan = configuration({
    resources: [
      { address: "aws_security_group.lb", type: "aws_security_group", expressions: { name: { constant_value: "lb" }, ingress: [{ cidr_blocks: { references: ["var.allowed_cidrs"] }, from_port: { constant_value: 443 } }] } },
      { address: "aws_sns_topic.t", type: "aws_sns_topic", expressions: { name: { references: ["var.allowed_cidrs"] } } },
    ],
    module_calls: {
      net: {
        expressions: { cidrs: { references: ["var.allowed_cidrs"] }, name: { constant_value: "x" } },
        module: { resources: [{ address: "aws_vpc_security_group_ingress_rule.in", type: "aws_vpc_security_group_ingress_rule", expressions: { cidr_ipv4: { references: ["var.cidrs[0]", "var.cidrs"] } } }] },
      },
    },
  });
  assert.deepEqual(placeholderJudged(plan, ["allowed_cidrs"], PROVIDER_PACKS), [
    { address: "aws_security_group.lb", attribute: "ingress.cidr_blocks", variable: "allowed_cidrs", rules: ["aws.network.sg-open-ingress-sensitive-port"] },
    { address: "module.net.aws_vpc_security_group_ingress_rule.in", attribute: "cidr_ipv4", variable: "allowed_cidrs", rules: ["aws.network.sg-open-ingress-sensitive-port"] },
  ]);
  // An attribute no rule reads is not named, on a resource a rule checks or not: a password, tags.
  const db = configuration({ resources: [{ address: "aws_db_instance.db", type: "aws_db_instance", expressions: { password: { references: ["var.db_password"] }, tags: { references: ["var.env"] }, publicly_accessible: { references: ["var.public"] } } }] });
  assert.deepEqual(placeholderJudged(db, ["db_password", "env", "public"], PROVIDER_PACKS).map((j) => `${j.attribute} ${j.rules.join(",")}`), ["publicly_accessible aws.database.rds-publicly-accessible"]);
  // A variable with a real value is not named; a plan with no configuration is not "none".
  assert.deepEqual(placeholderJudged(plan, ["other"], PROVIDER_PACKS), []);
  assert.equal(placeholderJudged({ resource_changes: [] }, ["allowed_cidrs"], PROVIDER_PACKS), null);
});

// The list is only as good as each rule's own `reads`: a rule without one would judge placeholders
// unreported.
test("every rule says which attributes its verdict reads", () => {
  for (const [provider, rules] of Object.entries(PROVIDER_PACKS)) for (const r of rules) assert.ok(r.reads && typeof r.reads === "object", `${provider} ${r.id} has no reads`);
});
