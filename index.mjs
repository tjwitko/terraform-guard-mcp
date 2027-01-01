#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import path from "path";
import { existsSync, readFileSync } from "fs";

import { resolveWorkingDir } from "./lib/paths.mjs";
import {
  terraformUnavailableReason,
  needsInit,
  terraformInitNoBackend,
  terraformInit,
  terraformValidate,
  classifyValidationErrors,
  looksLikeInitRequired,
  terraformPlan,
  terraformShowJson,
  terraformApply,
  buildApplyEnv,
  stopTerraform,
} from "./lib/terraform-cli.mjs";
import { assumeApplyRole, isScopedCredentialsConfigured } from "./lib/aws-credentials.mjs";
import { scanTerraformSources } from "./lib/source-scan.mjs";
import { planInputs, writeScanOverride, removeScanOverride } from "./lib/plan-inputs.mjs";
import { placeholderJudged } from "./lib/placeholder-judged.mjs";
import { findRemovedResources } from "./lib/resource-census.mjs";
import { moduleArgumentHint } from "./lib/module-interface.mjs";
import { describeInitFailure, initFailureText } from "./lib/init-failure.mjs";
import { makePlanFolder, removePlanFolder } from "./lib/plan-folder.mjs";
import { PLAN_ID, storePlan, lookupPlan, consumePlan } from "./lib/plan-store.mjs";
import { formatRefusalMessage, worstSeverity } from "./lib/format.mjs";
import { evaluate } from "./rules/engine.mjs";
import { PROVIDER_PACKS } from "./rules/index.mjs";

// A stdio MCP server inherits its entire parent environment by default — drop everything not
// needed, same guardrail as the sibling servers. This one diverges from their exact-name
// allowlist on purpose: `terraform plan`/`apply` genuinely needs whatever cloud credentials the
// user's setup relies on (AWS_*, ARM_*/AZURE_*, GOOGLE_*/GCLOUD_*, TF_VAR_*), and an exact-name
// list would silently break the first time a new provider or TF_VAR_* is introduced. This
// server passes cloud credentials through to `terraform` by design — sanitization here is about
// not leaking *unrelated* secrets from the parent process, not about denying terraform what it
// needs to function.
// TFGUARD_ needs its own entry: /^TF_/ does NOT match "TFGUARD_" (it requires the underscore
// directly after TF), so this server's own config vars would be silently deleted at startup and
// credential scoping would appear broken for entirely non-obvious reasons. Kept as a distinct
// prefix rather than renaming to TF_GUARD_* so this server's config never sits inside
// Terraform's own TF_ namespace.
// The proxy, CA and SSH-agent variables are how this machine reaches a private module registry or
// provider mirror, and Terraform reads them: Go's HTTP client the proxy ones and, on Linux, the CA
// ones; git, for a `git::` source over SSH, the agent socket. Deleted, `terraform init` behind a
// company proxy could not reach the registry that the user's own shell reached, and the failure
// read as the host being down.
// TMPDIR is where the plan file is made (lib/plan-folder.mjs), and where terraform puts its own temporary
// files: on macOS the user's private directory.
const EXACT_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "HTTPS_PROXY",
  "HTTP_PROXY",
  "NO_PROXY",
  "https_proxy",
  "http_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "SSH_AUTH_SOCK",
];
const PREFIX_ALLOWLIST = [/^AWS_/, /^ARM_/, /^AZURE_/, /^GOOGLE_/, /^GCLOUD_/, /^TF_/, /^TFGUARD_/];

function sanitizeEnv() {
  for (const key in process.env) {
    if (EXACT_ALLOWLIST.includes(key)) continue;
    if (PREFIX_ALLOWLIST.some((re) => re.test(key))) continue;
    delete process.env[key];
  }
}
sanitizeEnv();

// Sole allowed root for working_dir, same containment pattern as dep-audit-mcp's SCAN_ROOT /
// local-delegate-mcp's CONTEXT_ROOT.
const WORKING_ROOT = path.resolve(process.env.TF_WORKING_ROOT || process.cwd());

// Read, not written in. This said "0.1.0" while package.json moved on, so an MCP client asking the
// server what it was got an answer that was releases out of date.
const { version: VERSION } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));

const server = new McpServer({
  name: "terraform-guard",
  version: VERSION,
});

// One tool call at a time. Two at once in one directory would share its .terraform and the scan-only
// override file, and the first to end would take the override from the other. The folder of a plan is
// removed here, so every way out of a call goes through it, a throw among them.
let lastCall = Promise.resolve();
function inTurn(handler) {
  return (args) => {
    const call = lastCall.then(() => handler(args)).finally(removePlanFolder);
    lastCall = call.catch(() => {});
    return call;
  };
}

// The refusal for a plan that had no place to be written to. Nothing in the configuration caused it, which
// `environment: true` says, as initFailure's does.
function noPlanFolder(resolvedDir, error, regressionWarning) {
  const sourceFindings = scanTerraformSources(resolvedDir);
  const report = {
    ok: false,
    workingDir: resolvedDir,
    planScanned: false,
    unscannableReason: "no-plan-folder",
    environment: true,
    violationCount: sourceFindings.length,
    worstSeverity: sourceFindings.length ? worstSeverity(sourceFindings) : null,
    violations: sourceFindings,
    message:
      `Could not run: ${error.message} No plan was made and THE PLAN-BASED SECURITY RULES DID NOT RUN. ` +
      `Treat this configuration as unscanned, not as clean; this is not a defect in it.` +
      (sourceFindings.length
        ? `\n\nThe source scan DID find ${sourceFindings.length} issue(s):\n${formatRefusalMessage(sourceFindings)}`
        : `\n\nThe source scan found no issues in the patterns it can check without a plan.`) +
      regressionWarning,
  };
  return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }], isError: true };
}

// Cheap syntax and schema checking, with no plan, no credentials and no backend. Added because the
// expensive path was unreachable: across a three-run series with an unchanged gate, two runs never
// produced a scannable plan at all, so the entire security rule pack — the EKS endpoint rule
// included — never evaluated them. One shipped an internet-facing control plane completely
// unchecked. A model that cannot cheaply find out whether its HCL parses spends its turns guessing,
// and the security rules sit behind a gate it never reaches.
//
// This deliberately reports NOTHING about security. Saying so is the whole point: a tool that
// returns "valid" must not be mistaken for one that returns "safe", and the response says as much
// on every call, including the clean one.
// The refusal for a `terraform init` that failed: structured like the failed-plan one, so a caller
// reads `planScanned` and `unscannableReason` rather than the prose, with what stopped init, from
// which host, and the fix (lib/init-failure.mjs). The source scan still runs, since it needs neither
// init nor credentials, and its findings are the caller's whatever stopped the plan.
function initFailed(resolvedDir, init, regressionWarning = "") {
  const said = init.stderr || init.stdout || "";
  const described = describeInitFailure(said);
  const sourceFindings = scanTerraformSources(resolvedDir);
  const preamble =
    `Refusing to plan-approve: terraform init failed, so no plan was made and THE PLAN-BASED ` +
    `SECURITY RULES DID NOT RUN. Treat this configuration as unscanned, not as clean.` +
    (described ? ` ${initFailureText(described)}` : "");
  const findingsText = sourceFindings.length
    ? `\n\nThe source scan DID find ${sourceFindings.length} issue(s):\n${formatRefusalMessage(sourceFindings)}`
    : `\n\nThe source scan found no issues in the patterns it can check without a plan.`;
  const report = {
    ok: false,
    workingDir: resolvedDir,
    planScanned: false,
    unscannableReason: "init-failed",
    ...(described ? { initFailure: { kind: described.kind, environment: described.environment, host: described.host, subject: described.subject, fix: described.fix } } : {}),
    violationCount: sourceFindings.length,
    worstSeverity: sourceFindings.length ? worstSeverity(sourceFindings) : null,
    violations: sourceFindings,
    message: `${preamble}${findingsText}\n\nterraform init said:\n${said.slice(0, 4000)}${regressionWarning}`,
  };
  return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }], isError: true };
}

server.tool(
  "terraform_validate",
  "Check that a Terraform directory parses and matches the provider schemas. Fast, needs no cloud " +
    "credentials and no backend — use it freely while writing HCL. This performs NO security " +
    "scanning whatsoever and never returns a planId: a directory that validates cleanly may still " +
    "be refused by terraform_plan. Run it to fix syntax and schema errors, then call terraform_plan " +
    "for the security scan.",
  {
    working_dir: z
      .string()
      .describe("Path to the Terraform root module, relative to this server's working root or absolute within it."),
  },
  inTurn(async ({ working_dir }) => {
    let resolvedDir;
    try {
      resolvedDir = resolveWorkingDir(working_dir, WORKING_ROOT);
    } catch (err) {
      return { content: [{ type: "text", text: `Refusing to validate: ${err.message}` }], isError: true };
    }

    if (needsInit(resolvedDir)) {
      const init = terraformInitNoBackend(resolvedDir);
      if (init.status !== 0) {
        return {
          content: [
            {
              type: "text",
              text: (() => {
                const said = init.stderr || init.stdout || "";
                const described = initFailureText(describeInitFailure(said));
                return (
                  `Could not initialise ${working_dir} for validation. ` +
                  (described ||
                    `This is usually a module source that cannot be downloaded, or a provider version constraint with no solution.`) +
                  `\n\n${said.slice(0, 2000)}`
                );
              })(),
            },
          ],
          isError: true,
        };
      }
    }

    const { parsed, own, vendored } = classifyValidationErrors(resolvedDir);
    if (!parsed) {
      const raw = terraformValidate(resolvedDir);
      return {
        content: [
          {
            type: "text",
            text:
              `terraform validate could not be read as JSON, so this is its raw output. Treat an ` +
              `unreadable result as unchecked, not as clean.\n\n${(raw.stdout || raw.stderr || "").slice(0, 2000)}`,
          },
        ],
        isError: true,
      };
    }

    // Errors inside a downloaded module are not the caller's to fix, and telling them to fix code
    // they do not own sent one run rewriting its own main.tf ten times.
    if (own.length === 0 && vendored.length > 0) {
      return {
        content: [
          {
            type: "text",
            text:
              `Your own configuration is valid. ${vendored.length} error(s) are inside downloaded ` +
              `modules under .terraform/modules — NOT in files you wrote. Do not rewrite your ` +
              `configuration to chase them; they almost always mean the module version and the ` +
              `provider version are incompatible. Raise the module version, or constrain the ` +
              `provider to one the module supports.\n\n${vendored.slice(0, 10).join("\n")}\n\n` +
              `NOTE: no security scanning was performed. Call terraform_plan for that.`,
          },
        ],
        isError: true,
      };
    }

    if (own.length > 0) {
      return {
        content: [
          {
            type: "text",
            text:
              `${own.length} schema/syntax error(s) in your configuration:\n\n${own.slice(0, 20).join("\n")}` +
              (vendored.length ? `\n\n(${vendored.length} further error(s) are inside downloaded modules.)` : "") +
              `\n\nNOTE: no security scanning was performed. Fix these, then call terraform_plan.`,
          },
        ],
        isError: true,
      };
    }

    return {
      content: [
        {
          type: "text",
          text:
            `${working_dir} is valid Terraform: it parses and matches the provider schemas.\n\n` +
            `This says NOTHING about whether it is safe to apply. No security rule was evaluated ` +
            `and no planId was issued. Call terraform_plan for the security scan — a directory that ` +
            `validates cleanly is regularly refused there.`,
        },
      ],
    };
  })
);

server.tool(
  "terraform_plan",
  "Run `terraform plan` against a working directory, scan the resulting plan for insecure " +
    "configurations (AWS only in this version — public S3 buckets, open security-group ingress " +
    "on sensitive ports, wildcard IAM policies, publicly-accessible/unencrypted RDS instances, " +
    "disabled KMS key rotation, IMDSv1 allowed), and either refuse with an itemized list of " +
    "violations, or approve the plan and return a planId. A clean plan is NOT applied by this " +
    "tool — call terraform_apply with the returned planId to actually apply it. This is the " +
    "only way to get a planId: there is no way to skip scanning and go straight to apply.",
  {
    working_dir: z
      .string()
      .describe(
        "Path to the Terraform root module to plan, relative to this server's working root " +
          "(TF_WORKING_ROOT env var, default: server's startup cwd) or absolute within it."
      ),
    var_file: z
      .string()
      .optional()
      .describe("Optional .tfvars file path, relative to working_dir, passed as -var-file."),
  },
  inTurn(async ({ working_dir, var_file }) => {
    let resolvedDir;
    try {
      resolvedDir = resolveWorkingDir(working_dir, WORKING_ROOT);
    } catch (error) {
      return { content: [{ type: "text", text: `Refusing to plan: ${error.message}` }], isError: true };
    }

    // var_file is the other caller-supplied path, and it was joined onto resolvedDir unchecked.
    // terraform quotes the lines of a var file it cannot parse in its error, and the error is
    // returned below, so "../../.aws/credentials" came back as that file's contents. Relative to
    // working_dir, as documented, and held to the same root: a shared ../env/prod.tfvars still works.
    let varFileArg;
    if (var_file) {
      try {
        varFileArg = resolveWorkingDir(path.join(resolvedDir, var_file), WORKING_ROOT);
      } catch (error) {
        return { content: [{ type: "text", text: `Refusing to plan: var_file ${error.message}` }], isError: true };
      }
    }

    const unavailable = terraformUnavailableReason();
    if (unavailable) return { content: [{ type: "text", text: unavailable }], isError: true };

    if (needsInit(resolvedDir)) {
      const init = terraformInit(resolvedDir);
      if (init.status !== 0) return initFailed(resolvedDir, init);
    }

    // `validate` runs before `plan` because it needs no cloud credentials. Schema errors — a
    // hallucinated resource type, a misspelled argument — are the most common generated-Terraform
    // defect, and without this they were only reachable in environments that could authenticate.
    // Any resource that vanished since the last scan of this directory. Advisory, not blocking —
    // deleting resources is legitimate. It's deleting them *silently while fixing something else*
    // that isn't, and that pattern is invisible in any single tool response.
    const removed = findRemovedResources(resolvedDir);
    const regressionWarning = removed.length
      ? `\n\n[REGRESSION WARNING] These resources were present the last time this directory was ` +
        `scanned and are now gone: ${removed.join(", ")}. If you removed them on purpose, ignore ` +
        `this. If they disappeared while you were fixing something else, you have deleted working ` +
        `infrastructure — restore it before continuing.`
      : "";

    let validate = terraformValidate(resolvedDir);
    // A stale .terraform directory (a module or provider added after the first init) surfaces as
    // a validation error that looks like the caller's fault. Re-initialize and retry once rather
    // than reporting a problem this server created.
    if (validate.status !== 0 && looksLikeInitRequired(validate.stdout || validate.stderr || "")) {
      const reinit = terraformInit(resolvedDir);
      // An init that fails here is the answer: reporting validate's "Module not installed" instead
      // told the caller to fix a configuration that a missing credential had stopped.
      if (reinit.status !== 0) return initFailed(resolvedDir, reinit, regressionWarning);
      validate = terraformValidate(resolvedDir);
    }
    if (validate.status !== 0) {
      // Errors inside a downloaded module are not the caller's to fix. Saying "fix these schema
      // errors" when every error is in vendored code sends a caller rewriting its own files
      // forever — observed for real, ten rewrites deep, against terraform-aws-modules/eks pinned
      // incompatibly with the provider.
      const { parsed, own, vendored } = classifyValidationErrors(resolvedDir);
      const raw = (validate.stdout || validate.stderr || "").slice(0, 4000);

      if (parsed && own.length === 0 && vendored.length > 0) {
        return {
          content: [
            {
              type: "text",
              text:
                `Refusing to plan-approve: validation failed, but every error is inside a ` +
                `downloaded module under .terraform/modules — NOT in your own configuration. Do ` +
                `not rewrite your files; they are not the problem. This almost always means the ` +
                `module version and the provider version are incompatible. Pin a module release ` +
                `that supports your provider version, or constrain the provider to one the module ` +
                `supports.\n\n${vendored.slice(0, 8).join("\n")}${regressionWarning}`,
            },
          ],
          isError: true,
        };
      }

      const moduleHint = moduleArgumentHint(resolvedDir, raw);
      const detail = parsed && own.length
        ? own.slice(0, 10).join("\n") +
          (vendored.length ? `\n\n(${vendored.length} further error(s) are inside downloaded modules and are not yours to fix.)` : "")
        : raw;
      return {
        content: [
          {
            type: "text",
            text:
              `Refusing to plan-approve: the configuration is not valid Terraform. No security ` +
              `scan was performed — fix these schema errors first.\n\n${detail}${moduleHint}${regressionWarning}`,
          },
        ],
        isError: true,
      };
    }

    let tmpPlanPath;
    try {
      const folder = makePlanFolder(resolvedDir, (signal) => {
        removeScanOverride(resolvedDir);
        stopTerraform(signal);
      });
      tmpPlanPath = path.join(folder, "plan.tfplan");
    } catch (error) {
      return noPlanFolder(resolvedDir, error, regressionWarning);
    }
    // Supply whatever this configuration needs in order to plan at all, and remember that we did.
    // Sixteen agent runs produced sixteen unscanned deliverables: four blocked on a required
    // variable with no value, two on the machine having no cloud account. Neither is a property of
    // the configuration -- a flawless project failed identically -- and neither was the model's to
    // fix. Real credentials and real variable values always win; this only fills genuine gaps.
    const inputs = planInputs(resolvedDir);
    const planEnv = inputs.scanOnly ? { ...process.env, ...inputs.env } : undefined;
    // Only when we supplied the credentials ourselves: a machine with a real account plans against
    // it, unmodified. The override is removed in `finally` so a throw between here and there
    // cannot leave a provider-weakening file behind in someone's repository.
    let plan;
    try {
      if (inputs.injectedCredentials) writeScanOverride(resolvedDir, inputs.providers);
      plan = await terraformPlan(resolvedDir, tmpPlanPath, varFileArg, planEnv);
    } finally {
      removeScanOverride(resolvedDir);
    }
    if (plan.status !== 0 || !existsSync(tmpPlanPath)) {
      const output = (plan.stderr || plan.stdout || "").slice(0, 4000);
      // A credentials failure is not a clean bill of health, and it used to read like one: the
      // caller saw "plan failed", treated it as an environment problem, and moved on believing
      // nothing had been flagged — when in fact no security rule had run at all. Say so outright.
      const looksLikeCredentials =
        /credential|InvalidClientTokenId|GetCallerIdentity|AuthFailure|ExpiredToken|no valid provider/i.test(output);
      // The source scan needs no credentials, so it still produces real findings here. Without it
      // this path returned zero security signal, which is how a wide-open bucket policy sailed
      // through unnoticed in a real generated project.
      const sourceFindings = scanTerraformSources(resolvedDir);
      const preamble = looksLikeCredentials
        ? `Refusing to plan-approve: terraform plan could not authenticate to the cloud provider, ` +
          `so THE PLAN-BASED SECURITY RULES DID NOT RUN. Schema validation passed and the ` +
          `credential-free source scan did run, but this is a PARTIAL result, not a clean one. For ` +
          `a full scan, either supply working credentials, or add skip_credentials_validation, ` +
          `skip_requesting_account_id and skip_metadata_api_check to the provider block with dummy ` +
          `keys (there are no environment-variable equivalents for the first two).`
        : `Refusing to plan-approve: terraform plan failed, so the plan-based security rules did not run.`;
      const findingsText = sourceFindings.length
        ? `\n\nThe source scan DID find ${sourceFindings.length} issue(s):\n${formatRefusalMessage(sourceFindings)}`
        : `\n\nThe source scan found no issues in the patterns it can check without a plan.`;
      // Structured, like the other two exit paths, and for a specific reason: the caller used to
      // have to decide from prose whether this was "the plan could not run" or "the plan found
      // something", and the only available signal was a regex over the whole blob. A source-scan
      // finding whose text contains the word "credential" -- which every credential finding does --
      // was therefore classified as an authentication failure and demoted to advisory. A
      // hardcoded credential shipped that way in a real run while validation reported PASSED.
      // `planScanned` and `violations` answer both questions without reading the message.
      const report = {
        ok: false,
        workingDir: resolvedDir,
        planScanned: false,
        unscannableReason: looksLikeCredentials ? "provider-authentication" : "plan-failed",
        violationCount: sourceFindings.length,
        worstSeverity: sourceFindings.length ? worstSeverity(sourceFindings) : null,
        violations: sourceFindings,
        // The values placed for variables with none, since a value the provider rejected is a cause
        // to read first: give the variable its real value and plan again.
        ...(inputs.injectedVariables.length ? { placedValues: inputs.placedValues } : {}),
        message:
          `${preamble}${findingsText}\n\n${output}` +
          (inputs.injectedVariables.length
            ? `\n\nValues placed for variables with none of their own: ${Object.entries(inputs.placedValues).map(([k, v]) => `${k} = ${v}`).join("; ")}. If the error names one, give that variable a real value (terraform.tfvars, *.auto.tfvars or TF_VAR_*).`
            : "") +
          regressionWarning,
      };
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }], isError: true };
    }

    let planJson;
    try {
      planJson = await terraformShowJson(resolvedDir, tmpPlanPath);
    } catch (error) {
      return { content: [{ type: "text", text: `Refusing to plan-approve: ${error.message}` }], isError: true };
    }

    const resourceChanges = planJson.resource_changes || [];
    const resourceSummary = {
      toAdd: resourceChanges.filter((r) => r.change.actions.includes("create")).length,
      toChange: resourceChanges.filter((r) => r.change.actions.includes("update")).length,
      toDestroy: resourceChanges.filter((r) => r.change.actions.includes("delete")).length,
    };

    // Source findings are merged with plan-based ones: they catch literals the plan JSON cannot
    // represent at all (a Principal inside a jsonencode() that also references an unresolved ARN
    // is absent from `after`, `after_unknown` and `configuration` alike — verified directly).
    const violations = [...evaluate(planJson, PROVIDER_PACKS), ...scanTerraformSources(resolvedDir)];

    // What a rule judged on a placed value rather than the deployer's. A placeholder is chosen to pass
    // the provider's validation without itself making a rule fire, so an attribute it sets was not
    // checked for what a real value would expose, and the report says which (lib/placeholder-judged.mjs).
    const judged = inputs.injectedVariables.length ? placeholderJudged(planJson, inputs.injectedVariables, PROVIDER_PACKS) : [];
    const placed = Object.entries(inputs.placedValues || {}).map(([k, v]) => `${k} = ${v}`);
    const judgedNote = !inputs.injectedVariables.length
      ? ""
      : judged === null
        ? `\n\nThe plan carries no configuration to read, so which attributes the placed values set is not known: treat every attribute set from ${inputs.injectedVariables.join(", ")} as unchecked.`
        : judged.length
          ? `\n\nThese attributes a rule's verdict reads were set from a placed value, so the rule judged the placeholder and the deployer's value is unchecked: ` +
            judged.map((j) => `${j.address} ${j.attribute} from var.${j.variable} (read by ${j.rules.join(", ")})`).join("; ") +
            `. Give the variable its real value (terraform.tfvars, *.auto.tfvars or TF_VAR_*) and plan again to have it judged.`
          : "";

    if (violations.length > 0) {
      // Never persisted for apply — the whole enforcement guarantee rests on there being no
      // path from "scan found violations" to "a plan file exists that terraform_apply could
      // reach," not even a stale/unused one left on disk: inTurn() removes its folder.
      const report = {
        ok: false,
        workingDir: resolvedDir,
        planScanned: true,
        violationCount: violations.length,
        worstSeverity: worstSeverity(violations),
        message: formatRefusalMessage(violations) + judgedNote + regressionWarning,
        violations,
        removedSinceLastScan: removed,
        ...(inputs.injectedVariables.length ? { placedValues: inputs.placedValues, placeholderJudged: judged } : {}),
      };
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }], isError: true };
    }

    // A plan built on synthesized inputs is a scan result, not something to apply. Terraform
    // writes variable values INTO the plan file -- unlike credentials, which the provider
    // re-resolves at apply time -- so applying this one would deploy a database whose password is
    // literally "tfguard-scan-placeholder-01". No planId is issued, which leaves the plan->apply
    // chokepoint exactly as strict as it was while letting every rule finally run.
    if (inputs.scanOnly) {
      const supplied = [
        inputs.injectedVariables.length
          ? `values for ${inputs.injectedVariables.length} variable(s) with no value of their own ` +
            `(${inputs.injectedVariables.join(", ")})`
          : null,
        inputs.injectedCredentials ? "placeholder cloud credentials" : null,
      ].filter(Boolean);
      const report = {
        ok: true,
        planId: null,
        applyable: false,
        planScanned: true,
        workingDir: resolvedDir,
        resourceSummary,
        resourcesScanned: resourceChanges.length,
        removedSinceLastScan: removed,
        scanOnlyInputs: { variables: inputs.injectedVariables, credentials: inputs.injectedCredentials },
        placedValues: inputs.placedValues,
        // null: the plan had no configuration to read, so which attributes were set from a placed
        // value is not known. [] : none a rule checks.
        placeholderJudged: judged,
        message:
          `Scanned clean: 0 violations across ${resourceChanges.length} resource change(s). ` +
          `Every plan-based rule ran.\n\nNo planId was issued, because this plan was only ` +
          `possible after supplying ${supplied.join(" and ")}. Terraform stores variable values in ` +
          `the plan file, so applying this one would deploy those placeholders. To get an ` +
          `applyable plan, give the variables real values (terraform.tfvars, *.auto.tfvars, or ` +
          `TF_VAR_*) and make real credentials available, then plan again.` +
          (placed.length ? `\n\nValues placed: ${placed.join("; ")}.` : "") +
          judgedNote + regressionWarning,
      };
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    }

    let meta;
    try {
      meta = storePlan({ planFilePath: tmpPlanPath, workingDir: resolvedDir, resourceSummary });
    } catch (error) {
      // The scan ran and found nothing, so this is its result; what is missing is only the way to apply it.
      const report = {
        ok: true,
        planId: null,
        applyable: false,
        planNotKept: error.message,
        planScanned: true,
        workingDir: resolvedDir,
        resourceSummary,
        resourcesScanned: resourceChanges.length,
        removedSinceLastScan: removed,
        message:
          `Scanned clean: 0 violations across ${resourceChanges.length} resource change(s). Every plan-based ` +
          `rule ran.\n\nNo planId was issued, because the plan could not be kept: ${error.message}. It was not ` +
          `stored anywhere else. Fix that and plan again to get one that can be applied.` +
          regressionWarning,
      };
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    }

    const report = {
      ok: true,
      planId: meta.planId,
      workingDir: resolvedDir,
      planScanned: true,
      // Stated explicitly rather than left undefined: the scan-only path sets applyable:false, and
      // a consumer writing `if (!report.applyable)` would otherwise reject every real plan.
      applyable: true,
      expiresAt: meta.expiresAt,
      resourceSummary,
      resourcesScanned: resourceChanges.length,
      removedSinceLastScan: removed,
      message:
        `Plan is clean: 0 violations across ${resourceChanges.length} resource change(s). ` +
        `Call terraform_apply with planId "${meta.planId}" before ${meta.expiresAt} to apply exactly this plan.` +
        regressionWarning,
    };
    return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
  })
);

server.tool(
  "terraform_apply",
  "Apply a previously plan_id-approved Terraform plan. This tool can ONLY apply a plan that " +
    "was just scanned clean by terraform_plan and issued a planId — there is no parameter to " +
    "pass a plan file directly, no way to re-plan internally, and no way to apply anything that " +
    "wasn't scanned. A planId is single-use (consumed on this call, success or failure) and " +
    "expires after a short TTL. Terraform's own plan-file staleness check also refuses if the " +
    "working directory changed since the plan was generated, as a second layer of defense.",
  {
    plan_id: z
      .string()
      .regex(PLAN_ID, "not a planId: pass the one terraform_plan returned, unchanged")
      .describe("planId returned by a prior clean terraform_plan call."),
    working_dir: z
      .string()
      .describe("Must match the working_dir used for the terraform_plan call that produced plan_id."),
  },
  inTurn(async ({ plan_id, working_dir }) => {
    let resolvedDir;
    try {
      resolvedDir = resolveWorkingDir(working_dir, WORKING_ROOT);
    } catch (error) {
      return { content: [{ type: "text", text: `Refusing to apply: ${error.message}` }], isError: true };
    }

    let found;
    try {
      found = lookupPlan(plan_id);
    } catch (error) {
      return { content: [{ type: "text", text: `Refusing to apply: the plan store cannot be used: ${error.message}` }], isError: true };
    }
    if (!found) {
      return {
        content: [
          {
            type: "text",
            text:
              `Refusing to apply: no stored plan found for planId "${plan_id}" (expired, already ` +
              `applied, or never scanned). Run terraform_plan again — a fresh plan must be scanned ` +
              `before it can be applied; there is no way to apply an unscanned or stale plan through this tool.`,
          },
        ],
        isError: true,
      };
    }

    if (found.meta.workingDir !== resolvedDir) {
      return {
        content: [
          {
            type: "text",
            text:
              `Refusing to apply: planId "${plan_id}" was scanned against "${found.meta.workingDir}", ` +
              `not "${resolvedDir}". Re-run terraform_plan against the directory you actually want to apply.`,
          },
        ],
        isError: true,
      };
    }

    // Mint short-lived apply-capable credentials, so that the ambient environment (what a raw
    // shell inherits) can stay plan/read-only. See lib/aws-credentials.mjs.
    let applyEnv;
    let scopedCredentials = false;
    let roleSessionName = null;
    if (isScopedCredentialsConfigured()) {
      try {
        const credentials = await assumeApplyRole({ planId: plan_id });
        applyEnv = buildApplyEnv(process.env, credentials);
        scopedCredentials = true;
        roleSessionName = credentials.roleSessionName;
      } catch (error) {
        // Deliberately never falls back to ambient credentials. A silent fallback would run the
        // apply at a different privilege level than configured while still reporting success —
        // the exact failure this whole mechanism exists to prevent.
        consumePlan(plan_id);
        return {
          content: [
            {
              type: "text",
              text:
                `Refusing to apply: could not assume the configured apply role ` +
                `(TFGUARD_APPLY_ROLE_ARN=${process.env.TFGUARD_APPLY_ROLE_ARN}). ${error.message}\n\n` +
                `Not falling back to ambient credentials — those are meant to be plan-only, and ` +
                `applying with them would run at a different privilege level than configured. ` +
                `Fix the role/trust policy and run terraform_plan again (this planId is now consumed).`,
            },
          ],
          isError: true,
        };
      }
    }

    const apply = terraformApply(resolvedDir, found.planFilePath, applyEnv);
    consumePlan(plan_id); // single-use regardless of outcome — no replay even if apply itself fails

    // scopedCredentials is reported on every apply — including failures — so the caller can never
    // assume a guarantee that isn't actually in force, and so a permissions-shaped failure can be
    // read against the credential mode that produced it. Reporting it only on success would hide
    // it in exactly the case where "which identity ran this?" is the first question worth asking.
    const note = scopedCredentials
      ? `\n\n[scopedCredentials: true — applied with short-lived credentials from the configured ` +
        `apply role, CloudTrail RoleSessionName "${roleSessionName}"]`
      : `\n\n[scopedCredentials: false — TFGUARD_APPLY_ROLE_ARN is not set, so this applied with ` +
        `ambient credentials. A raw \`terraform apply\` outside this server would have the same ` +
        `power. See README "Credential scoping" to close that gap.]`;

    if (apply.status !== 0) {
      return {
        content: [
          {
            type: "text",
            text: `terraform apply failed:\n${(apply.stderr || apply.stdout || "").slice(0, 4000)}${note}`,
          },
        ],
        isError: true,
      };
    }

    return { content: [{ type: "text", text: (apply.stdout || "Apply completed.") + note }] };
  })
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("terraform-guard MCP server running on stdio");
}
main().catch(console.error);
