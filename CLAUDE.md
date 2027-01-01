# CLAUDE.md

An MCP server that blocks an LLM agent from applying insecure Terraform infrastructure — not
an advisory linter, a real block. Exposes two tools, `terraform_plan` and `terraform_apply`,
that together are the only way to get from a working directory to applied infrastructure through
this server: `terraform_apply` can only apply a plan that was just scanned clean and issued a
`planId` by `terraform_plan`. There is no parameter to pass a plan file directly and no way to
re-plan internally from inside `terraform_apply`.

## Architecture

Calling model → `terraform_plan` → `terraform init`/`plan`/`show -json` (real `terraform`
binary, real provider) → rule engine (`rules/engine.mjs` + `rules/aws.mjs`) → clean plans get
copied into a server-side plan store (`lib/plan-store.mjs`, keyed by a random UUID) and the folder
the plan was made in is removed (`lib/plan-folder.mjs`); violating plans never get a `planId` and are refused with an itemized
list. `terraform_apply` looks up a `planId` in that store — nowhere else — and runs
`terraform apply <that exact file>`.

**Honest limitation, not a bug to fix**: this only governs actions taken *through* these two
tools. An agent with a raw shell available can always run `terraform apply` directly, bypassing
this server entirely — the same boundary `local-delegate-mcp` has around delegation calls that
don't go through its own tool.

## Key files

- `index.mjs` — server bootstrap, env sanitization, the two tool registrations
- `lib/paths.mjs` — `resolveWorkingDir()`, `TF_WORKING_ROOT` containment (same shape as
  dep-audit-mcp's `resolveScanPath`)
- `lib/terraform-cli.mjs` — wrappers for `terraform version/init/plan/show/apply`,
  no `shell: true` anywhere
- `lib/plan-folder.mjs` — the folder a plan file is made in: mode 0700, under `TMPDIR`, removed at the end
  of the call or by a signal
- `lib/plan-store.mjs` — **the enforcement-critical file.** Plan-id issuance, on-disk storage
  under `~/Library/Application Support/terraform-guard-mcp/plans/`, TTL, single-use consumption.
  A `planId` is taken only as the whole of `PLAN_ID`, in the tool's input and again in `lookupPlan` and
  `consumePlan`, before the store is touched or swept; an entry is a real folder with real files.
  Folders 0700, files 0600, set again on each use; without a `HOME` nothing is stored and the clean report
  has `planId: null` and `planNotKept`. `copyFileSync` takes the original's mode, so the plan is written.
  This is what makes "block insecure applies" a real guarantee instead of an advisory check —
  read this file before touching anything else if you're auditing the security model.
- `lib/aws-credentials.mjs` — STS AssumeRole for credential scoping (see "Things to know")
- `rules/engine.mjs` — `buildIndex()`/`evaluate()`, provider routing by `provider_name`'s final
  path segment (not `type` prefix — deliberate, see "Things to know")
- `rules/aws.mjs` — the only provider pack implemented so far, 14 rules
- `rules/taxonomy.mjs` — shared category-id list, includes categories reserved for GCP/Azure
  packs that don't exist yet
- `fixtures/aws-insecure/`, `fixtures/aws-secure/` — real Terraform configs for end-to-end
  testing (not fake JSON), see "Common commands"
- `test/engine.test.mjs` — unit tests over hand-authored `resource_changes[]` fixtures matching
  the real `terraform show -json` shape, no `terraform` binary required to run these

## Common commands

```sh
npm install
node --check index.mjs
node --test                      # unit tests, no terraform binary needed
terraform version                # confirm the prerequisite is installed (brew install hashicorp/tap/terraform —
                                  # NOT `brew install terraform`, HashiCorp pulled it from homebrew-core
                                  # after their license change; it now lives in their own tap)
```

No build step. Run directly by an MCP client via:
```json
{"command": "node", "args": ["/absolute/path/to/terraform-guard-mcp/index.mjs"]}
```

**End-to-end testing** (proves the block is real, not just unit-tested logic) needs a local
MinIO container for the `aws-secure` fixture's `terraform_apply` step to actually succeed —
fake `access_key`/`secret_key` alone gets `plan`/`validate` to pass (pure local computation) but
a real `apply` genuinely calls the AWS API and gets a real 403 without a reachable endpoint:
```sh
docker run -d --name minio-tfguard -p 9100:9000 \
  -e MINIO_ROOT_USER=minioadmin -e MINIO_ROOT_PASSWORD=minioadmin minio/minio server /data
```
`fixtures/aws-secure/main.tf` already points its `endpoints { s3 = "http://localhost:9100" }`
at this. `fixtures/aws-insecure/` needs no backing service — it's rejected by `terraform_plan`
before any real API call happens.

## Things to know

- **Containment bounds the paths a caller names, not what terraform reads.** `resolveWorkingDir`
  compares real paths, so `working_dir` and `var_file` cannot leave `TF_WORKING_ROOT` by `../`,
  by an absolute path or through a symlink. Inside the working directory terraform is
  terraform: it reads a symlinked `.tf` file wherever it points (verified, 1.15.8, and its parse
  errors quote the target's lines), a local module `source` may be any path, and `file()` reads
  whatever it is given. Refusing symlinks here would not change that, so it does not pretend
  to. `scanTerraformSources` likewise reads a symlinked `.tf` file and does not enter a
  symlinked directory.
- **`provider_name`'s final path segment routes to a rule pack, not `type` prefix matching.**
  `"registry.terraform.io/hashicorp/aws"` → `aws`. Deliberate: a community/wrapped provider using
  a non-`aws_`-prefixed type naming convention would silently miss every rule under prefix
  matching; `provider_name` is Terraform's own authoritative statement of which provider produced
  a resource change.
- **Four cases per checked attribute, not three**: present-safe, present-unsafe, present-but-
  `after_unknown` (config sets it to something not yet resolvable), and genuinely absent from
  both. The last two get the same `absentBehavior`, but that behavior must be verified per
  attribute against real docs, not assumed uniformly — `aws_db_instance.publicly_accessible`
  defaults to `false` (absence is safe) while `storage_encrypted` also defaults to `false`
  (absence is unsafe). Same shape, opposite correct handling.
- **A rule this repo does NOT have, on purpose**: flagging S3 buckets with no
  `aws_s3_bucket_server_side_encryption_configuration`. Checked the real provider docs before
  writing it — AWS has applied default SSE-S3 encryption to every new bucket automatically since
  2023, with or without this resource declared. That would have been a false positive on every
  ordinary bucket, not a real finding. Worth re-checking before ever adding an "encryption
  missing" rule for any resource type: verify the resource genuinely has no default, don't assume.
- **`aws.compute.imdsv1-allowed` only flags an explicit `"optional"` value, never absence.**
  Unlike its sibling `metadata_options` attributes (which each state a documented default),
  `http_tokens` has none in the provider docs — the effective default depends on AWS
  account-level instance-metadata-defaults settings that aren't visible in a plan at all. Flagging
  absence here would be guessing, not verifying.
- **S3 bucket ↔ public-access-block matching is by `module_address`, not by resolved value.** A
  newly-created bucket's `id` is unresolved at plan time (`after_unknown.id === true`), so a PAB's
  `bucket = aws_s3_bucket.this.id` reference is unresolved too — there's no literal value to
  match on for the common case. Same-module is a deliberate simplification: it can miss a PAB
  declared in a different module than its bucket (rare in practice), but it will never wrongly
  clear a bucket that's actually unprotected — the safer failure direction for a blocking tool.
- **Terraform's own "Saved plan is stale" check fires on state changes, not on editing the `.tf`
  source after planning.** Verified directly this session, not assumed: editing a resource's
  config between `terraform_plan` and `terraform_apply` did NOT trigger it — the saved plan file
  is a self-contained snapshot of intended actions and gets applied as originally computed,
  silently ignoring the edit. Only a genuine concurrent state change (a real `terraform apply`
  run outside this server, advancing the state serial) triggered the real error. The defense
  this buys is against races with a concurrent apply on the same state, not against someone
  editing config after a plan was approved — don't oversell it as the latter.
- **MinIO doesn't fully support `PutPublicAccessBlock`.** `fixtures/aws-secure`'s bucket creates
  fine against a local MinIO container; the accompanying `aws_s3_bucket_public_access_block`
  fails with a MinIO-side `MalformedXML` error on `apply`. This is a MinIO API-compatibility
  gap, confirmed by getting the bucket itself created successfully first — not a defect in this
  server's plan/apply plumbing, which was proven correct by every other end-to-end test
  (violation detection, clean approval, fabricated-id rejection, single-use/replay, staleness,
  TTL expiry all passed for real). If you need a fully-succeeding PAB apply for some future test,
  you'll need real AWS credentials or LocalStack instead of MinIO for that specific resource.
- **Env sanitization here is prefix-based (`/^(AWS_|ARM_|AZURE_|GOOGLE_|GCLOUD_|TF_)/`), not the
  exact-name allowlist both sibling servers use.** `terraform plan`/`apply` genuinely needs
  whatever cloud credentials the user's setup relies on, which can't be fully enumerated in
  advance — an exact-name list would silently break the first time a new provider or `TF_VAR_*`
  shows up. This server passes cloud credentials through to `terraform` by design; sanitization
  here is about not leaking *unrelated* secrets from the parent process, not about denying
  `terraform` what it needs.
- **`plan` and `show` run without blocking the server; everything else is `spawnSync`.** While a plan file
  exists a signal has to be able to remove it, and no handler runs during `spawnSync`. MCP clients end a
  server by closing its input, then SIGTERM, then SIGKILL two seconds later, so the handler does not wait for
  terraform: it removes the folder and the scan-only override, passes the signal on and ends. The handlers
  exist only while the folder does; installed for good, they would hold off a SIGTERM for as long as an
  `init` runs. And `inTurn()` keeps calls one at a time, which blocking used to do: without it the first of
  two plans in one directory to end would remove the override the other still needs.
- **`TFGUARD_` is its own sanitization prefix, and it has to be.** `/^TF_/` does NOT match
  `TFGUARD_` — that regex requires the underscore immediately after `TF`. Before this was
  explicitly added to `PREFIX_ALLOWLIST`, every `TFGUARD_*` var would have been silently deleted
  at startup and credential scoping would have looked broken for completely non-obvious reasons.
  If you add more config vars, keep them on this prefix and don't assume `TF_` covers it.
- **`buildApplyEnv()` deletes `AWS_PROFILE`/`AWS_DEFAULT_PROFILE`, deliberately.** A profile set
  in the ambient environment wins over static credentials in the AWS credential chain, so leaving
  it would silently run the apply under the ambient (plan-only) identity while this server
  reported it had scoped the credentials. There's a unit test pinning this; don't "simplify" it
  back into an inline object spread.
- **Terraform re-resolves env-sourced credentials at apply time, and does not object to them
  differing from plan time.** Verified four ways before the feature was built, since the whole
  injection design depends on it: the plan JSON's `provider_config` contains no credential
  fields when they come from the environment; `strings` over the binary plan file finds no
  credential material (which also matters because the plan store persists these files to disk);
  applying a stored plan with deliberately-invalid credentials fails with `InvalidAccessKeyId`
  (proving re-resolution rather than pinning); and applying with *different valid* credentials
  succeeds. If you ever move credentials into the provider block literally, all of that stops
  holding — keep them env-sourced.
- **An STS failure refuses the apply and never falls back to ambient credentials.** A fallback
  would run at a different privilege level than configured while reporting success. The plan is
  consumed on that path too, so a failed assume-role can't be retried against the same planId.
- **`scopedCredentials` is reported on failures as well as successes.** This was originally
  success-only and testing caught it — a permissions-shaped apply failure is exactly when
  "which identity ran this?" is the first question worth asking.
- **The AWS SDK dependency is a deliberate divergence from the siblings**, which carry only
  `@modelcontextprotocol/sdk` + `zod`. `@aws-sdk/client-sts` (24 packages) is used instead of
  shelling out to the `aws` CLI because the CLI is a second prerequisite that may not be
  installed, and the SDK resolves the ambient credential chain (env → `~/.aws` → SSO → IMDS) the
  same way Terraform does — security-critical logic not worth reimplementing.
- **`terraform validate` runs before `plan`, and a plan failure is never reported as clean.**
  `validate` needs no cloud credentials; `plan` does. Before this, a credential-less environment
  got a bare "plan failed" that read like an environment nuisance — and a real generated project
  sailed through with a wide-open bucket policy because every security rule had silently been
  skipped. Credential failures are now detected specifically and the response says outright that
  the plan-based rules did not run. Note there are **no environment-variable equivalents** for
  `skip_credentials_validation` or `skip_requesting_account_id` (only `skip_metadata_api_check` has
  one, `AWS_EC2_METADATA_DISABLED`), so injecting dummy credentials cannot on its own force an
  offline plan — verified directly. `lib/plan-inputs.mjs` gets there anyway, via a different route.
- **`lib/plan-inputs.mjs` makes a plan possible so the rules have something to evaluate, and the
  price is that the plan can never be applied.** Across sixteen agent runs not one generated
  project ever produced a plan, so not one plan-based rule ever ran. The causes were counted, not
  guessed: four runs blocked on a required variable with no value, two on the machine having no
  cloud account, two on real configuration errors. Only the last class is the configuration's
  fault — a flawless project failed identically. The module supplies `TF_VAR_*` values for
  variables nothing else provides, placeholder credentials for providers that cannot otherwise
  authenticate, and a scanner-owned `*_override.tf` carrying the three `skip_*` settings, deleted
  in a `finally` before the call returns. Three rules keep it honest:
  1. **Real inputs always win.** A machine with a real account, a `terraform.tfvars`, or a provider
     block carrying its own credentials is left completely untouched. Without that last check this
     repo's own `aws-secure` fixture would be treated as credential-less and denied a planId,
     breaking the end-to-end test that proves the plan→apply guarantee.
  2. **Any injection makes the plan scan-only: `planId` is `null` and `applyable` is `false`.**
     Terraform writes variable *values* into the plan file — unlike credentials, which the provider
     re-resolves at apply — so applying such a plan would deploy a database whose password is
     literally `tfguard-scan-placeholder-01`. The chokepoint stays exactly as strict as it was.
  3. **Only `terraform.tfvars` and `*.auto.tfvars` count as supplying a value.** A run wrote
     `dummy.tfvars`, believed the variable was supplied, and could not plan for the rest of the run.
  4. **A placed value has to pass the provider's validation, and must not pass for the real one.**
     Every list got `["tfguard-scan-a","tfguard-scan-b"]`, so a list feeding `cidr_blocks` failed the
     provider's CIDR check and the plan failed on a correct project. `placeholderFor` now chooses by
     the variable's `validation` blocks, the attribute it is assigned to, its name and its type, and
     each kind is chosen not to make a rule fire (a private CIDR, the documentation account). Because
     of that, a rule reading such an attribute judged a placeholder: `lib/placeholder-judged.mjs`
     names each one from `plan.configuration`, and the response says the deployer's value is
     unchecked. Keep both halves: a placeholder that fails validation blocks a correct project, and
     one that passes silently would let a real `0.0.0.0/0` through unseen.
  Measured effect: a config with an unencrypted, publicly-accessible RDS instance now returns
  `aws.database.rds-unencrypted` and `aws.database.rds-publicly-accessible` on a machine with no
  AWS account at all. Note this is the same mechanism as the "buy a clean plan with fake
  credentials" trick that the hardcoded-credentials rule exists to catch; the difference is that it
  lives in a scanner-owned file, lasts one call, and cannot produce an applyable plan.
- **`lib/source-scan.mjs` exists because some dangerous literals are structurally absent from
  plan JSON.** A policy built with `jsonencode({... Principal = {AWS = "arn:aws:iam::*:role/x"} ...})`
  that also interpolates a not-yet-created ARN is unknown at plan time: verified directly that
  `after.policy` is null, `after_unknown.policy` is true, and `configuration` records only the
  expression's *references* — the literal text appears nowhere. Since bucket policies nearly
  always reference their own bucket's ARN, that is the common case. The scan is deliberately a
  handful of unambiguous literal patterns, not an HCL parser; resist growing it into a second rule
  system. It also runs without credentials, so it's the only signal available on the failed-plan path.
- **`.terraform` existing is not the same as `.terraform` being current.** `needsInit` only checked
  for the directory, so a module or provider added after the first init stayed uninstalled and
  every later validate/plan failed with an init-required error. That is not a hypothetical: in a
  real agent run the model read "Module not installed" as a defect in its own configuration and
  rewrote the file twice more chasing a problem this server had manufactured, deleting working
  resources on the way. `terraform_plan` now detects Terraform's own init-required signals via
  `looksLikeInitRequired`, re-initializes, and retries once. When a tool's error message is wrong,
  the caller does not get to find that out — it just acts on it.
- **When init itself fails, init's error is the answer, not whatever validate says next.** A
  configuration whose modules or providers come from a private registry (an internal Artifactory)
  cannot be initialised on a machine with no token for that host. The first failed init left an
  empty `.terraform/modules`, so later calls skipped init and reported validate's "Module not
  installed", or "there is no package for … cached in .terraform/providers" (a wording the re-init
  regex did not match), as schema errors to fix in the caller's own files. A user had to work
  through four layers by hand to learn one host needed a token. Now `needsInit` also checks that the
  providers the lock file selects are installed and that a root declaring modules has
  `modules.json`; a failed init or re-init returns `unscannableReason: "init-failed"` with
  `initFailure` (`lib/init-failure.mjs`): what could not be fetched, from which host, and whether the
  cause is the machine's (`environment: true`: a credential, an untrusted CA, no route) or the
  configuration's (a version that does not exist). The fix names Terraform's own mechanism:
  `TF_TOKEN_<host>` with periods as `_` and hyphens as `__` (both checked against 1.15.8, the
  registry received the header), or a `credentials` block, or git credentials for a `git::` source.
  Init runs with `GIT_TERMINAL_PROMPT=0` so a git source cannot wait on a username prompt, and the
  proxy, CA and SSH-agent variables are kept through env sanitization, since a proxy is how a
  company machine reaches its registry. The wording patterns come from Terraform's real output,
  kept verbatim in `test/init-outputs/`; add a capture there before widening one.
- **`lib/resource-census.mjs` watches the trajectory, not the snapshot.** It records which
  resources a directory declared at each scan and reports anything that disappeared. The failure
  it exists for: a model fixing a validation error rewrote `main.tf` three times and silently
  dropped the S3 bucket and Object Lock configuration — the entire point of the project. Every
  individual response looked like a reasonable fix; only the sequence showed the regression, and
  nothing was watching the sequence. Advisory, never blocking — deleting resources is legitimate,
  doing it silently while fixing something else is not. The warning is attached to every response
  path including the failed-plan one, because that is where the thrashing actually happens.
- **Hardcoded provider credentials are blocked partly because of what they do to the *plan*.**
  The obvious reason is that a secret in a `.tf` file gets committed. The non-obvious one, and the
  reason this rule exists at all: there are no env-var equivalents for
  `skip_credentials_validation`/`skip_requesting_account_id`, so a literal fake key in the
  provider block is the standard trick for making `terraform plan` succeed with no credentials —
  and a plan bought that way reports clean on a configuration that cannot deploy. A real agent
  run did this and passed `validate`, every security rule, and a pre-commit hook. The exemption
  for provider blocks aimed at `localhost`/`127.0.0.1` exists so this repo's own `aws-secure`
  fixture (real `apply` against MinIO) doesn't fail the scanner written to prove the scanner
  works; it deliberately does *not* cover `AKIA…`/`ASIA…`-shaped values, so an `endpoints` block
  can't launder a genuine key. `actualValue` is `<redacted>` — a finding that echoed the secret
  would copy it into tool output, agent context, and every log downstream of both.
- **A wildcard in an ARN's ACCOUNT field is a cross-account hole that looks scoped.**
  `arn:aws:iam::*:role/log-service-role` grants access to anyone who creates that role name in
  their own account. The original rule only matched a bare `"*"` and missed it entirely. Note
  `arn:aws:iam::aws:policy/...` has the literal string `aws` in that field and must not be
  confused for a wildcard, and `arn:aws:iam::123456789012:role/*` is a normal same-account pattern
  that is deliberately not flagged.
- **The wildcard rule covers resource-based policies, not just IAM ones.** It originally listed
  only `aws_iam_*` types, so a wide-open `aws_s3_bucket_policy` was invisible no matter how
  permissive — and resource-based policies are precisely what grant *outside* principals access.
  Wildcards inside `Deny` statements are ignored, since those restrict rather than grant.
- **A static permission `deny` rule always beats a PreToolUse hook's `allow`.** Verified
  empirically while building this workspace's `.claude/hooks/terraform-local-guard.mjs`: with
  `Bash(terraform destroy*)` in the deny list, a hook returning `permissionDecision: "allow"` for
  a proven-local config was still refused. Any design that layers a hook-based exception on top
  of a deny rule silently does nothing — the deny entries must be removed and the hook made the
  sole decision point. Don't re-add them "for defense in depth"; that just disables the hook.
- **GCP/Azure are not implemented.** The engine and taxonomy are provider-agnostic by design —
  adding `rules/gcp.mjs`/`rules/azure.mjs` and a line in `rules/index.mjs` is the entire
  integration surface, no engine changes needed — but no attribute defaults for either cloud have
  been verified against real docs yet. Don't write GCP/Azure rules from memory; verify each one
  the same way the AWS pack's defaults were verified (real provider doc fetch, not recollection).
- **An EKS control plane is open to the internet unless two separate attributes say otherwise.**
  Verified against terraform-provider-aws's own docs: `endpoint_public_access` is "Default is
  `true`" and of `public_access_cidrs` they say "EKS defaults this to a list with `0.0.0.0/0`".
  So a `vpc_config` block that sets only `subnet_ids` — the shape every generated config in the
  benchmark produced, 6 clusters out of 6 — is a Kubernetes API server reachable from anywhere,
  with nothing in the source text to notice. Two consequences for rule-writing here: test
  `endpoint_public_access === false` rather than falsiness, since `undefined` is the *unsafe*
  case; and read `public_access_cidrs` out of `after_unknown`, because it is Optional+Computed and
  never appears in `after` at all when unset (confirmed on a real `terraform show -json`, after a
  first draft that only handled the null-in-`after` branch that real plans never take).
- **Advisory-only findings that arguably belong in the blocking pack are tracked in
  `docs/candidate-rules.md`.** None are open there: the three that were are recorded under
  "Closed without promotion", each closed on verified provider behaviour so none gets re-opened
  from recollection. Nothing is promoted without verifying the
  attribute's real default first — the same discipline that dropped the originally-planned 8th S3
  rule — because a false positive in a blocking gate destroys work rather than merely missing a
  finding.
- **Companion resources are paired by the reference they declare, read from `plan.configuration` —
  not by module.** Both S3 companion rules used to pair a bucket with anything of the right type in
  the same module, because a new bucket's `id` is unknown at plan time and there is no literal value
  in `resource_changes` to match on. The comment defending it argued the shortcut could only miss a
  cross-module companion and "will never wrongly flag a correctly-configured same-module setup,
  which is the safer failure direction for a blocking tool." That reasoned about wrongly flagging
  and not about wrongly passing. `pabs.find(...)` returned the **first** public access block in the
  module, so a bucket with no block of its own was evaluated against a sibling's and came back
  clean — a critical blocking rule reporting an unprotected bucket as protected, confirmed against a
  real `terraform plan`. `lib/plan-references.mjs` reads `configuration.root_module`, which records
  each attribute as written (`bucket = aws_s3_bucket.this.id`) and so survives the value being
  unknown; that block was previously never read anywhere in this project. Three things to keep:
  addresses are compared with count/for_each keys stripped, because `configuration` is
  per-declaration and `resource_changes` is per-instance; `index.referencing()` returns **null**
  rather than `[]` when a plan has no configuration, so a caller cannot read "could not ask" as
  "found none"; and **all** matching companions are checked rather than the first, which is the
  original defect one level down. Found by an Opus run that hit the same shortcut's other half — the
  object-lock rule flagging a bucket no lock configuration named, which now resolves the same way.
  Both directions of that rule were wrong too: it flagged a bucket a sibling's lock configuration
  made look targeted, and it could not see a lock configuration naming a bucket in another module,
  which is a pairing that fails at apply.

## How changes land

Changes to this repository go through a pull request, not a push to `main`.

- Work on a branch, push it, and open a pull request.
- Wait for the four required checks (`agent-gate` and the three `tests` jobs) before merging.
- Do not merge your own pull request unless the user says to; they merge.

One exception: the wolfproof release moves this repository's wolfproof pin with its own script,
which commits `.github/workflows/gate.yml` and pushes straight to `main`. Leave that as it is.
