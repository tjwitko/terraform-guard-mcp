// Makes a plan possible on a machine with no cloud account, so the rule engine has something to
// evaluate.
//
// Why this exists: across sixteen agent runs, not one generated project ever produced a plan, so
// not one plan-based security rule ever ran. The causes were counted rather than guessed — four
// runs failed on a required variable with no value, two on absent credentials, and two on genuine
// configuration errors. The first two classes are the harness's fault, not the configuration's: a
// perfectly secure project would have failed identically. This module removes them.
//
// The hard constraint that shapes everything below: **terraform bakes variable values into the
// plan file**, unlike credentials, which the provider re-resolves at apply time (verified
// separately, see CLAUDE.md). So a plan built with synthesized values must never become an
// applyable planId — applying it would deploy a database whose password is
// "tfguard-scan-placeholder". Callers get the security verdict and no plan id. That keeps the
// enforcement guarantee exactly where it was while letting the rules finally run.

import { existsSync, readdirSync, readFileSync, writeFileSync, unlinkSync } from "fs";
import path from "path";
import os from "os";

import { blockBodyAt } from "./source-scan.mjs";

const VARIABLE_BLOCK_RE = /(?:^|\n)\s*variable\s+"([^"]+)"\s*\{/g;
const TYPE_RE = /(?:^|\n)\s*type\s*=\s*([^\n]+)/;
const HAS_DEFAULT_RE = /(?:^|\n)\s*default\s*=/;

// Terraform auto-loads exactly these: terraform.tfvars, terraform.tfvars.json, and anything
// matching *.auto.tfvars(.json). A file the model happens to name dummy.tfvars is NOT loaded,
// which is precisely how one run ended up with a required variable it believed it had supplied.
function autoLoadedAssignments(dir) {
  const assigned = new Set();
  let files = [];
  try {
    files = readdirSync(dir);
  } catch {
    return assigned;
  }
  for (const f of files) {
    if (f !== "terraform.tfvars" && !f.endsWith(".auto.tfvars")) continue;
    let text = "";
    try {
      text = readFileSync(path.join(dir, f), "utf8");
    } catch {
      continue;
    }
    for (const m of text.matchAll(/(?:^|\n)\s*([A-Za-z_][A-Za-z0-9_-]*)\s*=/g)) assigned.add(m[1]);
  }
  return assigned;
}

/** Every `variable` block in the directory, with whether it already has a value. */
export function declaredVariables(dir) {
  const out = [];
  const assigned = autoLoadedAssignments(dir);
  let files = [];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".tf"));
  } catch {
    return out;
  }
  for (const file of files) {
    let source = "";
    try {
      source = readFileSync(path.join(dir, file), "utf8");
    } catch {
      continue;
    }
    VARIABLE_BLOCK_RE.lastIndex = 0;
    let m;
    while ((m = VARIABLE_BLOCK_RE.exec(source))) {
      const name = m[1];
      const body = blockBodyAt(source, VARIABLE_BLOCK_RE.lastIndex - 1);
      out.push({
        name,
        type: (body.match(TYPE_RE)?.[1] || "string").trim(),
        satisfied: HAS_DEFAULT_RE.test(body) || assigned.has(name),
        validations: [...body.matchAll(/\bcondition\s*=\s*([^\n]+)/g)].map((c) => c[1].trim()),
      });
    }
  }
  return out;
}

// TF_VAR_ values are parsed as HCL for complex types, so a list has to look like a list. The
// string placeholder is 26 characters because real resources impose minimum lengths — an RDS
// master password under 8 characters fails at plan time and would trade one blocked plan for
// another.
export function syntheticValue(type, kind = null) {
  const t = type.toLowerCase();
  if (/^bool/.test(t)) return "false";
  if (/^number/.test(t)) return kind === "port" ? "443" : "1";
  if (/^(list|set|tuple)/.test(t)) {
    const [a, b] = KINDS[kind] ?? ["tfguard-scan-a", "tfguard-scan-b"];
    return JSON.stringify([a, b ?? a]);
  }
  if (/^(map|object)/.test(t)) return "{}";
  return KINDS[kind]?.[0] ?? "tfguard-scan-placeholder-01";
}

// A placeholder the provider's own validation accepts, by what the value is. A list of CIDRs given
// `["tfguard-scan-a","tfguard-scan-b"]` failed the provider's CIDR check, so the plan failed and no
// rule ran on a correct project whose deployer supplies the ranges. Each is chosen so that it does
// not itself make a rule fire: a private range, not 0.0.0.0/0; an ARN in the documentation account.
// What a real value would expose is not judged by these, and the report says so
// (lib/placeholder-judged.mjs).
const KINDS = {
  cidr: ["10.255.0.0/24", "10.255.1.0/24"],
  ipv6cidr: ["fd00:ffff::/64", "fd00:fffe::/64"],
  ip: ["10.255.0.10", "10.255.0.11"],
  arn: ["arn:aws:iam::123456789012:role/tfguard-scan-placeholder"],
  kmsarn: ["arn:aws:kms:us-east-1:123456789012:key/00000000-0000-4000-8000-000000000000"],
  region: ["us-east-1"],
  az: ["us-east-1a", "us-east-1b"],
  email: ["tfguard-scan@example.com"],
  account: ["123456789012"],
  url: ["https://tfguard-scan.example.com"],
  domain: ["tfguard-scan.example.com"],
  ami: ["ami-0123456789abcdef0"],
  vpc: ["vpc-0123456789abcdef0"],
  subnet: ["subnet-0123456789abcdef0", "subnet-0123456789abcdef1"],
  sg: ["sg-0123456789abcdef0"],
  instancetype: ["t3.micro"],
};

// What a value is, from the attribute it is assigned to. The attribute's own name is the strongest
// evidence there is short of the provider schema.
const ATTRIBUTE_KINDS = [
  [/^(?:ipv6_cidr_blocks?|cidr_ipv6|ipv6_cidr_block)$/, "ipv6cidr"],
  [/(?:^|_)cidr(?:_blocks?|_ipv4)?$|^(?:public_access_cidrs|source_cidr_block|destination_cidr_block|allowed_cidrs)$/, "cidr"],
  [/^kms_key_(?:id|arn)$/, "kmsarn"],
  [/(?:^|_)arns?$|^role$|^policy_arn$|^principals?$/, "arn"],
  [/^region$/, "region"],
  [/^availability_zones?$/, "az"],
  [/^(?:email|email_address|endpoint_email)$/, "email"],
  [/^(?:account_id|owner_id|aws_account_id)$/, "account"],
  [/^(?:ami|image_id)$/, "ami"],
  [/^vpc_id$/, "vpc"],
  [/^subnet_ids?$|^subnets$/, "subnet"],
  [/^(?:vpc_)?security_group_ids$|^security_groups$/, "sg"],
  [/^instance_type$/, "instancetype"],
  [/^(?:from_port|to_port|port)$/, "port"],
  [/(?:^|_)url$/, "url"],
  [/^(?:domain_name|domain|hostname|fqdn)$/, "domain"],
  [/^(?:private_ip|ip_address)$/, "ip"],
];

// The same from the variable's own name, when nothing it is assigned to says.
const NAME_KINDS = [
  [/ipv6.*cidr|cidr.*ipv6/, "ipv6cidr"],
  [/cidr|ip_range|ip_ranges|network_range/, "cidr"],
  [/kms.*arn|kms_key/, "kmsarn"],
  [/arn/, "arn"],
  [/(?:^|_)region$/, "region"],
  [/(?:^|_)(?:azs?|availability_zones?)$/, "az"],
  [/email/, "email"],
  [/account_id/, "account"],
  [/(?:^|_)ami(?:_id)?$/, "ami"],
  [/vpc_id/, "vpc"],
  [/subnet/, "subnet"],
  [/security_group|(?:^|_)sg_ids?$/, "sg"],
  [/instance_type/, "instancetype"],
  [/(?:^|_)port$/, "port"],
  [/(?:^|_)url$/, "url"],
  [/domain|hostname|fqdn/, "domain"],
];

/** The attributes `var.<name>` is assigned to in the directory's .tf files, directly or in a list. */
export function variableUses(dir, name) {
  const uses = new Set();
  let files = [];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".tf"));
  } catch {
    return uses;
  }
  const re = new RegExp(`(?:^|\\n)\\s*([A-Za-z_][\\w-]*)\\s*=\\s*(?:\\[\\s*|(?:tolist|toset|flatten|concat)\\(\\s*)?var\\.${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "g");
  for (const f of files) {
    let text = "";
    try {
      text = readFileSync(path.join(dir, f), "utf8");
    } catch {
      continue;
    }
    for (const m of text.matchAll(re)) uses.add(m[1]);
  }
  return uses;
}

/**
 * The placeholder for one variable: { value, kind, why }. A `validation` block decides first, since
 * the plan fails on a value it rejects: a `contains([...], var.x)` list gives its first entry, a
 * CIDR function or an ARN or email pattern gives that kind, a length bound gives a value of a length
 * it allows. Then the attribute the variable is assigned to, then its name, then its type alone.
 */
export function placeholderFor(variable, dir) {
  const t = variable.type.toLowerCase();
  const isList = /^(list|set|tuple)/.test(t);
  for (const c of variable.validations || []) {
    // Any contains([...], …) in the variable's own validation constrains it, directly or per element
    // (`alltrue([for t in var.tiers : contains(["web", "api"], t)])`).
    const allowed = /\bcontains\(\s*\[([^\]]*)\]\s*,/.exec(c);
    if (allowed) {
      const first = /"([^"]*)"|(-?\d+(?:\.\d+)?)|\b(true|false)\b/.exec(allowed[1]);
      if (first) {
        const v = first[1] ?? first[2] ?? first[3];
        const value = isList ? JSON.stringify([v]) : v;
        return { value, kind: "validation", why: "the first value its validation allows" };
      }
    }
  }
  const validations = (variable.validations || []).join(" ");
  let kind = null;
  let why = null;
  if (/\bcidr(?:host|netmask|subnet)\(/.test(validations)) [kind, why] = [/:/.test(validations) && /ipv6/i.test(validations) ? "ipv6cidr" : "cidr", "its validation reads a CIDR"];
  else if (/regex\(\s*"\^?arn:/.test(validations)) [kind, why] = ["arn", "its validation reads an ARN"];
  else if (/regex\([^)]*@/.test(validations)) [kind, why] = ["email", "its validation reads an email address"];
  if (!kind) {
    for (const use of variableUses(dir, variable.name)) {
      const hit = ATTRIBUTE_KINDS.find(([re]) => re.test(use));
      if (hit) {
        [kind, why] = [hit[1], `it is assigned to ${use}`];
        break;
      }
    }
  }
  if (!kind) {
    const hit = NAME_KINDS.find(([re]) => re.test(variable.name.toLowerCase()));
    if (hit) [kind, why] = [hit[1], "its name"];
  }
  let value = syntheticValue(variable.type, kind);
  // A length bound: `length(var.x) <= 10`. The default string is 27 characters.
  const len = /\blength\(\s*var\.[\w-]+\s*\)\s*(<=|<|==|>=|>)\s*(\d+)/.exec(validations);
  if (len && !isList && !/^(number|bool|map|object)/.test(t) && !kind) {
    const n = Number(len[2]);
    const want = len[1] === "<" ? n - 1 : len[1] === ">" ? n + 1 : n;
    if ((len[1].startsWith("<") && value.length > want) || len[1] === "==" || (len[1].startsWith(">") && value.length < want)) {
      value = "tfguardscan".repeat(Math.ceil(Math.max(want, 1) / 11)).slice(0, Math.max(want, 1));
      why = "a length its validation allows";
    }
  }
  return { value, kind, why: why ?? "its type" };
}

/** TF_VAR_* entries for every variable that has no value from any other source. */
export function syntheticVarEnv(dir) {
  const env = {};
  for (const v of declaredVariables(dir)) {
    if (v.satisfied) continue;
    env[`TF_VAR_${v.name}`] = placeholderFor(v, dir).value;
  }
  return env;
}

// Scan-only credentials, per provider. Deliberately a table rather than an AWS special case, so a
// second cloud is a data change; but only AWS is filled in, because what makes an offline plan
// succeed differs per provider and is not something to write from memory. The AWS values are
// Amazon's own documented example key pair.
//
// These never reach an apply: any injection makes the plan scan-only, and terraform_apply resolves
// credentials from the real environment.
const SCAN_CREDENTIALS = {
  aws: {
    resolvedBy: ["AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"],
    configFiles: [".aws/credentials", ".aws/config"],
    env: {
      AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
      AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      AWS_DEFAULT_REGION: "us-east-1",
    },
    // Placeholder credentials alone are not enough for any resource that needs the account id:
    // the provider calls STS GetCallerIdentity and fails with InvalidClientTokenId. There are no
    // environment-variable equivalents for skip_credentials_validation or
    // skip_requesting_account_id -- only skip_metadata_api_check has one -- so the settings have
    // to come from configuration. An override file supplies them without touching the caller's
    // source: Terraform merges `*_override.tf` into the matching block, adding these arguments
    // while leaving everything the original set (verified: `region` survives the merge).
    //
    // This is the same mechanism as the "make a plan succeed with no account" trick that
    // aws.provider.hardcoded-credentials exists to catch. The difference is where it lives and how
    // long: in a scanner-owned file, deleted before this call returns, and never on a path that
    // can produce an applyable planId.
    overrideBody:
      'provider "aws" {\n' +
      "  skip_credentials_validation = true\n" +
      "  skip_requesting_account_id  = true\n" +
      "  skip_metadata_api_check     = true\n" +
      "}\n",
  },
};

// Named to sort last and to be unmistakable if it ever survives a crash. Terraform loads any file
// matching *_override.tf, so the name also has to end that way.
export const SCAN_OVERRIDE_FILE = "zzz_tfguard_scan_override.tf";

/** Write the scan-only provider override, returning true if one was needed. */
export function writeScanOverride(dir, providers) {
  const bodies = [...providers].map((p) => SCAN_CREDENTIALS[p]?.overrideBody).filter(Boolean);
  if (bodies.length === 0) return false;
  writeFileSync(
    path.join(dir, SCAN_OVERRIDE_FILE),
    "# Written by terraform-guard for a scan-only plan, and deleted immediately after.\n" +
      "# If you are reading this in a committed repository, a scan crashed: delete it.\n" +
      bodies.join("\n"),
    "utf8"
  );
  return true;
}

/** Remove it. Safe to call when it was never written. */
export function removeScanOverride(dir) {
  try {
    unlinkSync(path.join(dir, SCAN_OVERRIDE_FILE));
  } catch {
    /* absent is the normal case */
  }
}

const PROVIDER_BLOCK_RE = /(?:^|\n)\s*provider\s+"([\w-]+)"\s*\{/g;

export function providersUsed(dir) {
  const found = new Set();
  let files = [];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".tf"));
  } catch {
    return found;
  }
  for (const file of files) {
    let source = "";
    try {
      source = readFileSync(path.join(dir, file), "utf8");
    } catch {
      continue;
    }
    PROVIDER_BLOCK_RE.lastIndex = 0;
    let m;
    while ((m = PROVIDER_BLOCK_RE.exec(source))) found.add(m[1]);
  }
  return found;
}

// Attributes that mean this provider block carries its own credentials. Kept deliberately broad:
// the question here is only "can this configuration authenticate on its own", and a false yes
// simply leaves the configuration untouched, which is the safe direction.
const INLINE_CREDENTIAL_ATTRS =
  /(^|[\s{])(access_key|secret_key|token|access_token|client_secret|credentials|password|private_key)\s*=/m;

/**
 * Providers that supply their own credentials in source. This repo's own aws-secure fixture is
 * exactly that shape -- it hardcodes MinIO credentials so it can run a real apply end to end --
 * and without this check it would be treated as credential-less, turned into a scan-only plan, and
 * denied a planId, breaking the test that proves the plan->apply guarantee holds.
 */
export function providersWithInlineCredentials(dir) {
  const found = new Set();
  let files = [];
  try {
    files = readdirSync(dir).filter((f) => f.endsWith(".tf"));
  } catch {
    return found;
  }
  for (const file of files) {
    let source = "";
    try {
      source = readFileSync(path.join(dir, file), "utf8");
    } catch {
      continue;
    }
    PROVIDER_BLOCK_RE.lastIndex = 0;
    let m;
    while ((m = PROVIDER_BLOCK_RE.exec(source))) {
      const body = blockBodyAt(source, PROVIDER_BLOCK_RE.lastIndex - 1);
      if (INLINE_CREDENTIAL_ATTRS.test(body)) found.add(m[1]);
    }
  }
  return found;
}

function credentialsAlreadyResolvable(spec, baseEnv, home) {
  if (spec.resolvedBy.some((k) => baseEnv[k])) return true;
  return spec.configFiles.some((f) => existsSync(path.join(home, f)));
}

/**
 * Placeholder credentials for providers in this configuration that have none available. Returns
 * `{}` when the machine can already authenticate — a real account must always win, or the scan
 * would silently run against different credentials than the caller expects.
 */
export function scanCredentialEnv(dir, baseEnv = process.env, home = os.homedir()) {
  const env = {};
  const inline = providersWithInlineCredentials(dir);
  for (const provider of providersUsed(dir)) {
    const spec = SCAN_CREDENTIALS[provider];
    if (!spec) continue;
    if (inline.has(provider)) continue;
    if (credentialsAlreadyResolvable(spec, baseEnv, home)) continue;
    Object.assign(env, spec.env);
  }
  return env;
}

/**
 * Everything needed to make this directory plannable, plus why. An empty `injected` means nothing
 * was synthesized and the resulting plan is a real one that may be stored for apply.
 */
export function planInputs(dir, baseEnv = process.env, home = os.homedir()) {
  const vars = syntheticVarEnv(dir);
  const credentials = scanCredentialEnv(dir, baseEnv, home);
  const injectedVars = Object.keys(vars).map((k) => k.replace(/^TF_VAR_/, ""));
  return {
    env: { ...vars, ...credentials },
    injectedVariables: injectedVars,
    // Each value placed, by variable, so the report can name it.
    placedValues: Object.fromEntries(Object.entries(vars).map(([k, v]) => [k.replace(/^TF_VAR_/, ""), v])),
    injectedCredentials: Object.keys(credentials).length > 0,
    providers: providersUsed(dir),
    scanOnly: injectedVars.length > 0 || Object.keys(credentials).length > 0,
  };
}
