import { execFile, spawnSync } from "child_process";
import { existsSync, readdirSync, readFileSync } from "fs";
import path from "path";

// No shell:true — args-array invocation only, same reasoning as dep-audit-mcp's osv-scanner
// spawn (Node flags shell:true+args as unsafe in general, DEP0190, even without a concrete
// injection path here). ENOENT surfaces as spawnSync's own .error, not a shell exit code.
//
// Only whether it runs is asked, so its output is discarded: `terraform version` also lists every
// provider in the current directory's lock file, and a list longer than spawnSync's buffer is an
// error (ENOBUFS) about the buffer, not about terraform.
const runTerraformVersion = () => spawnSync("terraform", ["version"], { stdio: "ignore" });

/**
 * Why terraform cannot be used, or null when it can. Takes a spawnSync result so each kind of error
 * can be tested. A process that never started has pid 0, and only that is reported as not installed;
 * an error from one that did start is reported as the error it is.
 */
export function terraformUnavailableReason(result = runTerraformVersion()) {
  if (!result.error) return null;
  if (result.pid) return `terraform is installed, but \`terraform version\` failed: ${result.error.message}`;
  // ENOENT is the plain case. Any other code, such as EACCES for a file that is not executable, is
  // named, because installing terraform again may not be what fixes it.
  const cause = result.error.code === "ENOENT" ? "" : ` (${result.error.message})`;
  return `terraform is not installed or not on PATH${cause}. Install it with \`brew install hashicorp/tap/terraform\` and retry.`;
}

// `GIT_TERMINAL_PROMPT=0` because a `git::` module source on a host git has no credential for makes git
// ask for a username on the terminal, and a gate started from one would wait there for an answer no one
// is going to type. With it, git fails at once with "could not read Username ... terminal prompts
// disabled", which lib/init-failure.mjs reads as the credential it is.
const INIT_ENV = () => ({ ...process.env, GIT_TERMINAL_PROMPT: "0" });

export function terraformInit(cwd) {
  return spawnSync("terraform", ["init", "-input=false", "-no-color"], { cwd, encoding: "utf8", env: INIT_ENV() });
}

// Init for validation only. `-backend=false` skips backend configuration entirely, so a config
// naming an S3 backend it has no credentials for can still be checked — validation needs the
// provider and module schemas and nothing else. This is what makes a validate-only path cheap
// enough to call repeatedly while iterating.
export function terraformInitNoBackend(cwd) {
  return spawnSync("terraform", ["init", "-backend=false", "-input=false", "-no-color"], {
    cwd,
    encoding: "utf8",
    env: INIT_ENV(),
  });
}

// Whether `terraform init` has to run before validate or plan can. `.terraform/` existing is not
// enough: an init that failed part-way leaves it behind with nothing in it (a module registry that
// answered 401 leaves `.terraform/modules/` empty), and this used to skip init on every call after
// that, so the caller was shown validate's "Module not installed" or "there is no package for ...
// cached in .terraform/providers" as schema errors instead of init's own reason. So it also needs
// init when a provider the lock file selected is not installed, or the root declares a module and
// no module was ever installed.
export function needsInit(cwd) {
  const dotTf = path.join(cwd, ".terraform");
  if (!existsSync(dotTf)) return true;
  return missingLockedProviders(cwd).length > 0 || (declaresModules(cwd) && !existsSync(path.join(dotTf, "modules", "modules.json")));
}

/** The providers `.terraform.lock.hcl` selects that are not installed under `.terraform/providers`, as `address version`. */
export function missingLockedProviders(cwd) {
  let lock;
  try {
    lock = readFileSync(path.join(cwd, ".terraform.lock.hcl"), "utf8");
  } catch {
    return [];
  }
  const missing = [];
  for (const m of lock.matchAll(/^provider\s+"([^"]+)"\s*\{([\s\S]*?)^\}/gm)) {
    const version = /^\s*version\s*=\s*"([^"]+)"/m.exec(m[2])?.[1];
    if (!version) continue;
    const parts = m[1].split("/");
    if (parts.length !== 3) continue;
    if (!existsSync(path.join(cwd, ".terraform", "providers", ...parts, version))) missing.push(`${m[1]} ${version}`);
  }
  return missing;
}

// A `module "name" {` block in one of the root's own .tf files. Comments are not stripped: a module
// block commented out makes init run when it need not, which costs a second and decides nothing.
function declaresModules(cwd) {
  let names;
  try {
    names = readdirSync(cwd).filter((n) => n.endsWith(".tf"));
  } catch {
    return false;
  }
  return names.some((n) => {
    try {
      return /^\s*module\s+"[^"]+"\s*\{/m.test(readFileSync(path.join(cwd, n), "utf8"));
    } catch {
      return false;
    }
  });
}

// `.terraform` existing is not the same as `.terraform` being current. Adding a module or
// provider after the first init leaves the directory in place but the new dependency
// uninstalled, and every subsequent validate/plan fails with an init-required error.
//
// This is not hypothetical: a real agent run hit "Module not installed" here, read it as a defect
// in its own configuration, and rewrote the file twice more trying to fix a problem this server
// had manufactured — deleting working resources in the process. Detect Terraform's own signal and
// re-initialize instead of blaming the caller's code.
//
// Validate and plan word a provider missing from `.terraform/providers` differently: validate says
// "there is no package for <address> <version> cached in .terraform/providers", plan says "Required
// plugins are not installed" and ends "run:" with "terraform init" on the next line. Neither matched,
// so a provider cache emptied by a failed init was reported as a schema error (Terraform 1.15.8).
const INIT_REQUIRED_RE =
  /Module not installed|Missing required provider|required providers? .*not installed|Required plugins are not installed|no package for \S+ \S+ cached in \.terraform[\\/]providers|please run "?terraform init|run:?\s+"?terraform init/i;

export function looksLikeInitRequired(output) {
  return INIT_REQUIRED_RE.test(output || "");
}

// `validate` needs no cloud credentials — it checks the configuration against the provider
// schemas already downloaded by `init`. That matters because `plan` requires working credentials
// for most providers, so without this a credential-less environment gets no signal at all.
export function terraformValidate(cwd) {
  return spawnSync("terraform", ["validate", "-no-color"], { cwd, encoding: "utf8" });
}

// Splits validation errors by whose file they are in. A third-party module downloaded into
// .terraform/modules can be incompatible with the selected provider version, and its errors are
// not the caller's to fix.
//
// This is not hypothetical: a real agent run pinned terraform-aws-modules/eks against AWS provider
// 6.x, got told "the configuration is not valid Terraform — fix these schema errors first", and
// rewrote its own main.tf ten times chasing errors inside a vendored file it never wrote. Telling
// someone to fix code they do not own is worse than saying nothing.
export function classifyValidationErrors(cwd) {
  const r = spawnSync("terraform", ["validate", "-json"], { cwd, encoding: "utf8" });
  let parsed;
  try {
    parsed = JSON.parse(r.stdout || "{}");
  } catch {
    return { parsed: false, own: [], vendored: [] };
  }
  const own = [];
  const vendored = [];
  for (const d of parsed.diagnostics || []) {
    if (d.severity !== "error") continue;
    const file = d.range?.filename || "";
    const line = `${file}${d.range?.start?.line ? `:${d.range.start.line}` : ""} — ${d.summary}${d.detail ? `: ${d.detail}` : ""}`;
    (file.includes(`.terraform${path.sep}modules`) || file.includes(".terraform/modules") ? vendored : own).push(line);
  }
  return { parsed: true, own, vendored };
}

// The terraform that is making or reading a plan, for stopTerraform().
let running = null;

// Like spawnSync, and with the same result, but without blocking the server: while a plan file exists, a
// signal has to be able to have it removed, and a handler does not run during spawnSync.
function runTerraform(args, options) {
  return new Promise((resolve) => {
    const child = execFile("terraform", args, { encoding: "utf8", maxBuffer: 50 * 1024 * 1024, ...options }, (error, stdout, stderr) => {
      if (running === child) running = null;
      resolve({ status: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr, error });
    });
    running = child;
    // No input, as with spawnSync. A terraform that is already gone makes this EPIPE, which is no news.
    child.stdin?.on("error", () => {});
    child.stdin?.end();
  });
}

/**
 * Passes a signal on to the terraform that is running, so that it does not go on planning for no one. It may
 * end without releasing its state lock, as it does when the server it writes to is gone: measured with 1.15.8,
 * a local state's lock file stays, and the next plan runs.
 */
export function stopTerraform(signal) {
  running?.kill(signal);
}

// `env`, when given, fully replaces the child environment (callers build it from process.env plus
// their additions). Used to supply scan-only variable values and placeholder credentials so the
// rule engine has a plan to evaluate on a machine with no cloud account -- see lib/plan-inputs.mjs
// for why a plan produced that way must never be stored for apply.
export function terraformPlan(cwd, planFilePath, varFile, env) {
  const args = ["plan", "-input=false", "-no-color", `-out=${planFilePath}`];
  if (varFile) args.push(`-var-file=${varFile}`);
  return runTerraform(args, { cwd, ...(env ? { env } : {}) });
}

export async function terraformShowJson(cwd, planFilePath) {
  const result = await runTerraform(["show", "-json", planFilePath], { cwd });
  if (result.status !== 0) {
    throw new Error(`terraform show -json failed: ${result.stderr || result.stdout || result.error.message}`);
  }
  return JSON.parse(result.stdout);
}

// Builds the environment for a credential-scoped apply. Pure and exported so the AWS_PROFILE
// behaviour below can be unit-tested without spawning anything.
//
// Deleting AWS_PROFILE / AWS_DEFAULT_PROFILE is the non-obvious part and the reason this is a
// named function rather than an inline spread: a profile set in the ambient environment takes
// precedence in the AWS credential chain and would silently override the injected static
// credentials. The failure mode is nasty — the apply would run under the ambient (plan-only)
// identity and fail with a confusing AccessDenied, or under some other profile entirely, while
// this server reported that it had scoped the credentials.
export function buildApplyEnv(baseEnv, credentials) {
  const env = { ...baseEnv };
  env.AWS_ACCESS_KEY_ID = credentials.accessKeyId;
  env.AWS_SECRET_ACCESS_KEY = credentials.secretAccessKey;
  env.AWS_SESSION_TOKEN = credentials.sessionToken;
  delete env.AWS_PROFILE;
  delete env.AWS_DEFAULT_PROFILE;
  return env;
}

// `env` omitted => inherit this process's environment, i.e. the pre-credential-scoping
// behaviour, which is still the correct path when no apply role is configured.
export function terraformApply(cwd, planFilePath, env) {
  return spawnSync("terraform", ["apply", "-input=false", "-no-color", planFilePath], {
    cwd,
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
    ...(env ? { env } : {}),
  });
}
