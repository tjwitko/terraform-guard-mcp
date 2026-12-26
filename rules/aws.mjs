import { makeViolation } from "./engine.mjs";

// AWS rule pack — 14 rules. (Seeded with 7, not the 8 originally planned; The 8th (flag S3 buckets with no
// aws_s3_bucket_server_side_encryption_configuration) was dropped after checking the real
// provider docs at implementation time: AWS applies default SSE-S3 encryption to every new
// bucket automatically since 2023, with or without this resource declared (confirmed via
// terraform-provider-aws's own docs: "Destroying an
// aws_s3_bucket_server_side_encryption_configuration resource resets the bucket to Amazon S3
// bucket default encryption" — implying a default already exists). Flagging its absence would
// have been a false positive on every ordinary bucket, not a real finding.)
//
// Rules 8 and 9 are a different shape from the rest: they refuse a resource TYPE rather than
// checking its attributes, because aws_iam_access_key and aws_iam_user exist to create durable
// credentials and have no secure configuration.

const SENSITIVE_PORTS = [22, 3389, 3306, 5432, 1433, 6379, 27017, 9200];
// The services on those ports listen on TCP. Remote Desktop uses UDP as well.
const SENSITIVE_UDP_PORTS = [3389];
const isUdp = (protocol) => ["udp", "17"].includes(String(protocol).toLowerCase());

// "-1" means every protocol on every port, and AWS ignores from_port/to_port entirely when it is
// set — the documented convention is to write them as 0/0. That form was invisible here: 0/0 fails
// the "0..65535" test and contains no sensitive port, so the single most permissive security group
// AWS allows (all protocols, all ports, 0.0.0.0/0) passed clean while SSH-from-anywhere was caught.
// Found in a real generated project whose plan the gate approved.
function coversEverything(protocol) {
  if (protocol == null) return false;
  const p = String(protocol).toLowerCase();
  return p === "-1" || p === "all";
}

function portRangeCoversSensitive(fromPort, toPort, protocol) {
  if (coversEverything(protocol)) return true;
  if (fromPort == null || toPort == null) return true; // unbounded/unresolved — treat conservatively as open
  if (fromPort <= 0 && toPort >= 65535) return true;
  return (isUdp(protocol) ? SENSITIVE_UDP_PORTS : SENSITIVE_PORTS).some((p) => p >= fromPort && p <= toPort);
}

function isOpenIpv4(cidrs) {
  return Array.isArray(cidrs) && cidrs.includes("0.0.0.0/0");
}
function isOpenIpv6(cidrs) {
  return Array.isArray(cidrs) && cidrs.includes("::/0");
}

// policy/json attributes hold a JSON *string* — pure functions of already-known config resolve
// at plan time and land in `after`; anything depending on a not-yet-applied value lands in
// after_unknown instead, where there's no string to parse at all.
function extractPolicyJson(resource) {
  const after = resource.change.after || {};
  const raw = after.policy ?? after.json;
  if (typeof raw !== "string") return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

// An IAM ARN is arn:partition:service:region:ACCOUNT:resource. A wildcard in the account field
// means "this principal in ANY AWS account on earth" — e.g. arn:aws:iam::*:role/log-service-role
// grants access to anyone who creates a role with that name in their own account. It reads like a
// scoped ARN, which is exactly why it slips through review; a real generated config in this
// workspace shipped precisely that on an audit-log bucket.
//
// Deliberately NOT flagged: a wildcard in the resource portion of a known account, such as
// arn:aws:iam::123456789012:role/* — that stays inside one account and is a normal pattern.
function principalHasAccountWildcard(value) {
  if (typeof value !== "string" || !value.startsWith("arn:")) return false;
  const account = value.split(":")[4];
  return account !== undefined && account.includes("*");
}

// Returns a description of what matched, so the violation names the actual offending value rather
// than a generic "contains a wildcard".
function findPolicyWildcard(doc) {
  const rawStatements = doc?.Statement;
  const statements = Array.isArray(rawStatements) ? rawStatements : rawStatements ? [rawStatements] : [];
  for (const stmt of statements) {
    if (stmt?.Effect === "Deny") continue; // a wildcard inside a Deny is restrictive, not permissive

    const actions = Array.isArray(stmt?.Action) ? stmt.Action : stmt?.Action ? [stmt.Action] : [];
    if (actions.includes("*")) return 'a wildcard Action ("*")';

    const principal = stmt?.Principal;
    if (principal === "*") return 'a wildcard Principal ("*")';
    if (principal && typeof principal === "object") {
      for (const raw of Object.values(principal)) {
        const values = Array.isArray(raw) ? raw : [raw];
        if (values.includes("*")) return 'a wildcard Principal ("*")';
        const accountWildcard = values.find(principalHasAccountWildcard);
        if (accountWildcard) {
          return `a Principal ARN with a wildcard in the ACCOUNT field ("${accountWildcard}") — this grants access to that role name in ANY AWS account, not just yours`;
        }
      }
    }
  }
  return null;
}

// Both constants below name an attribute that lives inside a nested block. Naming the attribute
// without naming the block is what cost a benchmark run on the EKS rule: the settings were written
// at the top level of the resource, where they are not valid arguments, and the run spent its
// remaining turns failing `terraform validate`. Auditing the pack afterwards found the same
// omission in these two.
//
// The object-lock one had ALREADY cost a run, unnoticed. A generated config wrote
// `mode = "COMPLIANCE"` directly under aws_s3_bucket_object_lock_configuration and took three
// turns to recover. That was recorded at the time as the model's own nesting mistake; it was this
// message's.
const inlineRemediation = (type) =>
  "cidr_blocks and ipv6_cidr_blocks live INSIDE the ingress block they belong to, not at the top " +
  `level of ${type}:\n` +
  "  ingress {\n" +
  "    from_port   = 443\n" +
  "    to_port     = 443\n" +
  '    protocol    = "tcp"\n' +
  '    cidr_blocks = ["10.0.0.0/16"]  # a known range, not 0.0.0.0/0\n' +
  "  }\n" +
  "or remove the rule if it is not needed. On the newer aws_vpc_security_group_ingress_rule " +
  "resource these are top-level cidr_ipv4/cidr_ipv6 instead.";

// The settings that limit who can reach a Lightsail port. AWS lets every address in when none is set.
const LIGHTSAIL_RANGES = ["cidrs", "ipv6_cidrs", "cidr_list_aliases"];
const contradicts = (expression, value) => expression?.constant_value != null && expression.constant_value !== value;
// Whether a planned port_info block was written with no range at all. The provider can fill the three in,
// so the plan marks them unknown both when they are left out and when their value is not known until
// apply: only the configuration tells the two apart, and the second is not a finding.
function noRangeWritten(block, written) {
  if (LIGHTSAIL_RANGES.some((k) => block[k] != null)) return false;
  const ports = ["from_port", "to_port", "protocol"];
  const same = written.filter((w) => !ports.some((k) => contradicts(w[k], block[k])));
  const bare = same.filter((w) => !LIGHTSAIL_RANGES.some((k) => k in w));
  return bare.some((w) => bare.length === same.length || ports.every((k) => w[k]?.constant_value != null));
}

// The resources read for an open port, and how to read each one's rules: the ranges allowed, the ports
// and the protocol. Reading one shape only is how a plan passes with the port open in another.
// test/ingress-resources.test.mjs holds the ones that name an address range to the provider's own
// schema: each is read here or excused there, with the reason. A resource that opens a port without
// naming a range, as aws_eks_node_group does, cannot be found that way and is added by hand.
const inlineIngress = (type) => ({
  reads: ["ingress"],
  rules: (after) =>
    (after.ingress || []).map((b, i) => ({ at: `ingress[${i}]`, v4: b.cidr_blocks, v6: b.ipv6_cidr_blocks, from: b.from_port, to: b.to_port, protocol: b.protocol })),
  remediation: inlineRemediation(type),
});
const INGRESS = {
  aws_security_group: inlineIngress("aws_security_group"),
  aws_default_security_group: inlineIngress("aws_default_security_group"),
  aws_security_group_rule: {
    reads: ["type", "cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol"],
    // One resource for both directions. A rule whose source is another security group, a prefix list
    // or itself has no range of its own here, so it is open to nobody else.
    rules: (after) =>
      after.type === "ingress"
        ? [{ names: ["cidr_blocks", "ipv6_cidr_blocks"], v4: after.cidr_blocks, v6: after.ipv6_cidr_blocks, from: after.from_port, to: after.to_port, protocol: after.protocol }]
        : [],
    remediation:
      "restrict cidr_blocks/ipv6_cidr_blocks to a known range, name another security group in " +
      "source_security_group_id instead, or remove the rule if it is not needed",
  },
  aws_vpc_security_group_ingress_rule: {
    reads: ["cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol"],
    rules: (after) => [
      {
        names: ["cidr_ipv4", "cidr_ipv6"],
        v4: [after.cidr_ipv4],
        v6: [after.cidr_ipv6],
        actual: { v4: after.cidr_ipv4, v6: after.cidr_ipv6 },
        from: after.from_port,
        to: after.to_port,
        protocol: after.ip_protocol,
      },
    ],
    remediation: "restrict cidr_ipv4/cidr_ipv6 to a known range, or remove the rule if unneeded",
  },
  aws_lightsail_instance_public_ports: {
    reads: ["port_info"],
    rules: (after, { written }) =>
      (after.port_info || []).map((b, i) => ({
        at: `port_info[${i}]`,
        v4: b.cidrs,
        v6: b.ipv6_cidrs,
        from: b.from_port,
        to: b.to_port,
        protocol: b.protocol,
        ...(noRangeWritten(b, written("port_info")) && { noRange: true }),
      })),
    remediation:
      "set cidrs and ipv6_cidrs inside the port_info block to a known range, or remove the block: " +
      "the ports not listed are closed. Lightsail lets any address connect by default",
  },
  aws_gamelift_fleet: {
    reads: ["ec2_inbound_permission"],
    rules: (after) =>
      (after.ec2_inbound_permission || []).map((b, i) => ({ at: `ec2_inbound_permission[${i}]`, v4: [b.ip_range], v6: [], from: b.from_port, to: b.to_port, protocol: b.protocol })),
    remediation:
      "set ip_range inside the ec2_inbound_permission block to a known range, or narrow from_port and " +
      "to_port to the ports the game server listens on",
  },
  // No range and no port: AWS opens SSH to 0.0.0.0/0, or Remote Desktop on Windows, on every node when a
  // key is set and no security group is named.
  aws_eks_node_group: {
    reads: ["remote_access"],
    rules: (after, { unknown }) =>
      (after.remote_access || []).flatMap((b, i) => {
        const u = unknown.remote_access?.[i] || {};
        const set = (k) => (Array.isArray(b[k]) ? b[k].length > 0 : b[k] != null) || Boolean(u[k]);
        if (!set("ec2_ssh_key") || set("source_security_group_ids")) return [];
        return [{ at: `remote_access[${i}]`, from: 22, to: 22, protocol: "tcp", message: "has an ec2_ssh_key and no source_security_group_ids: AWS opens port 22 (3389 on Windows nodes) to 0.0.0.0/0" }];
      }),
    remediation:
      "name the security groups allowed to connect in source_security_group_ids, inside the " +
      "remote_access block, or remove the block if nobody signs in to the nodes",
  },
};

const OBJECT_LOCK_MODE_REMEDIATION =
  "mode sits two blocks deep, inside rule { default_retention { ... } } -- not directly under " +
  "aws_s3_bucket_object_lock_configuration, where it is not a valid argument:\n" +
  "  rule {\n" +
  "    default_retention {\n" +
  '      mode = "COMPLIANCE"\n' +
  "      days = 2555\n" +
  "    }\n" +
  "  }\n" +
  "Prefer COMPLIANCE over GOVERNANCE for an audit trail: GOVERNANCE retention can be lifted by any " +
  "principal holding s3:BypassGovernanceRetention, so it protects against accident rather than " +
  "against intent. COMPLIANCE cannot be overridden by anyone, including the account root, until " +
  "the period expires.";

// EVERY one of these settings lives INSIDE the vpc_config block, and the remediation says so with
// a snippet rather than in prose. An earlier version named the attributes without naming the block;
// a generated config then placed both at the top level of the resource, which is not a valid
// argument there, and the run spent its remaining turns failing `terraform validate` instead of
// fixing anything. A gate that reports the defect correctly and then misdirects the fix has not
// helped -- and this rule's own message was the misdirection.
const REMEDIATION =
  "these settings all live INSIDE the resource's vpc_config block, not at the top level of the " +
  "resource. Either restrict the CIDRs:\n" +
  "  vpc_config {\n" +
  "    subnet_ids          = [...]\n" +
  '    public_access_cidrs = ["203.0.113.0/24"]  # the ranges that actually need API access\n' +
  "  }\n" +
  "or close the public endpoint and reach the API through the VPC:\n" +
  "  vpc_config {\n" +
  "    subnet_ids              = [...]\n" +
  "    endpoint_public_access  = false\n" +
  "    endpoint_private_access = true\n" +
  "  }";


const rules = [
  {
    id: "aws.storage.s3-public-access-block-missing",
    category: "storage.public-access",
    severity: "critical",
    provider: "aws",
    kind: "aggregate",
    resourceTypes: ["aws_s3_bucket"],
    // The attributes, by resource type, this rule's verdict reads: a placed value setting one is a
    // placeholder this rule judged (lib/placeholder-judged.mjs).
    reads: { aws_s3_bucket_public_access_block: ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets", "bucket"] },
    description:
      "Every S3 bucket must have a companion aws_s3_bucket_public_access_block with all four " +
      "block/ignore/restrict attributes true — blocking public access is not an attribute on " +
      "aws_s3_bucket itself.",
    check(index) {
      const buckets = index.byType("aws_s3_bucket");
      const pabs = index.byType("aws_s3_bucket_public_access_block");
      const required = ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"];

      return buckets
        .filter((bucket) => {
          // Paired by the reference the PAB actually declares, read from the plan's
          // `configuration` block, which records `bucket = aws_s3_bucket.this.id` as written and
          // so survives the bucket's `id` being unknown at plan time.
          //
          // This rule used to pair anything in the same module, because that unknown `id` left no
          // literal value to match on. The comment defending it argued the simplification could
          // only miss a cross-module PAB and "will never wrongly flag a correctly-configured
          // same-module setup, which is the safer failure direction for a blocking tool". That
          // reasoned about wrongly flagging and never about wrongly passing, which is what it
          // actually did: `pabs.find(...)` returned the FIRST block in the module, so a bucket
          // with no block of its own was evaluated against a sibling's and came back clean.
          // Verified against a real plan — two buckets, one PAB naming only the first, zero
          // violations. A critical blocking rule reported an unprotected bucket as protected.
          const named = index.referencing("aws_s3_bucket_public_access_block", "bucket", bucket);

          // A plan with no configuration block cannot answer which bucket a PAB names — synthetic
          // plans built from resource_changes alone, and nothing `terraform show -json` emits.
          // The old same-module pairing stays as the fallback for those, unchanged, because it is
          // still better than nothing; it is not used for any real plan.
          const matched = named ?? pabs.filter((p) => p.module_address === bucket.module_address);

          if (matched.length === 0) return true;
          // Every block naming this bucket must be complete. Taking the first would restore the
          // original defect one level down, where a second, weaker block could be ignored.
          return matched.some((pab) => {
            const after = pab.change.after || {};
            return required.some((attr) => after[attr] !== true);
          });
        })
        .map((bucket) =>
          makeViolation(rules[0], bucket, {
            message: "no aws_s3_bucket_public_access_block resource protects this bucket (or one exists with an attribute not set to true)",
            remediation:
              "add an aws_s3_bucket_public_access_block in the same module with block_public_acls, " +
              "block_public_policy, ignore_public_acls, and restrict_public_buckets all set to true",
          })
        );
    },
  },
  {
    id: "aws.network.sg-open-ingress-sensitive-port",
    category: "network.open-ingress",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: Object.keys(INGRESS),
    reads: Object.fromEntries(Object.entries(INGRESS).map(([type, { reads }]) => [type, reads])),
    description:
      "Flags ingress rules open to 0.0.0.0/0 or ::/0 on a sensitive port (SSH/RDP/common " +
      "database ports; over UDP, RDP only) or with no port restriction at all, in these resources: " +
      "the ingress block of aws_security_group and aws_default_security_group, " +
      "aws_security_group_rule with type = \"ingress\", aws_vpc_security_group_ingress_rule, " +
      "aws_lightsail_instance_public_ports (also when no range is set), the ec2_inbound_permission " +
      "of aws_gamelift_fleet, and the remote_access of aws_eks_node_group when it has a key and no " +
      "source security group.",
    check(resource, index) {
      const { rules: read, remediation } = INGRESS[resource.type];
      const context = { unknown: resource.change.after_unknown || {}, written: (block) => index.writtenBlocks(resource, block) };
      return read(resource.change.after || {}, context)
        .map((r) => ({ ...r, open: r.message || r.noRange ? "any" : isOpenIpv4(r.v4) ? "v4" : isOpenIpv6(r.v6) ? "v6" : null }))
        .filter((r) => r.open && portRangeCoversSensitive(r.from, r.to, r.protocol))
        .map((r) =>
          makeViolation(rules[1], resource, {
            message:
              (r.at ? `${r.at} ` : "") +
              (r.message ||
                (r.noRange ? "sets no address range on " : `allows ${r.open === "v4" ? "0.0.0.0/0" : "::/0"} on `) +
                  (coversEverything(r.protocol) ? "every port and every protocol" : `port ${r.from}-${r.to}`)),
            remediation,
            attribute: r.at || (r.open === "v4" ? r.names[0] : r.names[1]),
            actualValue: (r.actual ? r.actual[r.open] : r[r.open]) ?? null,
          })
        );
    },
  },
  {
    id: "aws.iam.wildcard-action-or-principal",
    category: "iam.wildcard",
    severity: "critical",
    provider: "aws",
    kind: "single",
    // Resource-based policies belong here as much as identity-based ones — arguably more, since
    // they are what grants OUTSIDE principals access. The list originally covered only IAM
    // resources, so a wide-open aws_s3_bucket_policy was invisible to this rule no matter how
    // permissive it was.
    resourceTypes: [
      "aws_iam_policy",
      "aws_iam_role_policy",
      "aws_iam_policy_document",
      "aws_s3_bucket_policy",
      "aws_sqs_queue_policy",
      "aws_sns_topic_policy",
      "aws_ecr_repository_policy",
      "aws_secretsmanager_secret_policy",
    ],
    reads: { aws_iam_policy: ["policy"], aws_iam_role_policy: ["policy"], aws_iam_policy_document: ["statement", "source_policy_documents", "override_policy_documents"], aws_s3_bucket_policy: ["policy"], aws_sqs_queue_policy: ["policy"], aws_sns_topic_policy: ["policy"], aws_ecr_repository_policy: ["policy"], aws_secretsmanager_secret_policy: ["policy"] },
    description:
      'Flags policy documents containing Action: "*", Principal: "*", or a Principal ARN whose ' +
      "account field is a wildcard (which grants access to any AWS account). Covers identity-based " +
      "and resource-based policies. Wildcards inside Deny statements are ignored — those restrict.",
    check(resource) {
      const doc = extractPolicyJson(resource);
      // Deliberate deviation from the original plan wording ("surface as a lower-confidence
      // warning"): a policy string that's genuinely unresolved at plan time (after_unknown) is
      // extremely common for legitimate dynamic policies (e.g. jsonencode(local.foo) depending
      // on a not-yet-applied resource), and a hard-block tool that flags "can't verify" as a
      // finding would be a constant false-positive source on ordinary code — worse than the gap
      // it closes. Skip silently instead; this only weakens coverage for policies that are both
      // dynamic AND insecure, not for the common case.
      const finding = doc ? findPolicyWildcard(doc) : null;
      if (!finding) return [];
      return [
        makeViolation(rules[2], resource, {
          message: `policy document contains ${finding}`,
          remediation: "scope Action/Principal to the specific actions and principals actually needed",
        }),
      ];
    },
  },
  {
    id: "aws.database.rds-publicly-accessible",
    category: "database.public-access",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_db_instance", "aws_rds_cluster_instance"],
    reads: { aws_db_instance: ["publicly_accessible"], aws_rds_cluster_instance: ["publicly_accessible"] },
    description: 'Flags publicly_accessible = true. Verified default is false (safe) — absence is NOT flagged.',
    check(resource) {
      const after = resource.change.after || {};
      if (after.publicly_accessible !== true) return [];
      return [
        makeViolation(rules[3], resource, {
          message: "publicly_accessible is explicitly set to true",
          remediation: "set publicly_accessible = false (the default) unless a public endpoint is genuinely required",
          attribute: "publicly_accessible",
          actualValue: true,
        }),
      ];
    },
  },
  {
    id: "aws.database.rds-unencrypted",
    category: "database.unencrypted",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_db_instance"],
    reads: { aws_db_instance: ["storage_encrypted"] },
    description: "Flags storage_encrypted !== true. Verified default is false (unsafe) — absence IS flagged.",
    check(resource) {
      const after = resource.change.after || {};
      if (after.storage_encrypted === true) return [];
      return [
        makeViolation(rules[4], resource, {
          message: `storage_encrypted is ${after.storage_encrypted === false ? "explicitly false" : "not set (defaults to false)"}`,
          remediation: "set storage_encrypted = true",
          attribute: "storage_encrypted",
          actualValue: after.storage_encrypted ?? null,
        }),
      ];
    },
  },
  {
    id: "aws.secrets.kms-rotation-disabled",
    category: "secrets.key-rotation",
    severity: "medium",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_kms_key"],
    reads: { aws_kms_key: ["enable_key_rotation"] },
    description: "Flags enable_key_rotation !== true. Verified default is false — absence IS flagged.",
    check(resource) {
      const after = resource.change.after || {};
      if (after.enable_key_rotation === true) return [];
      return [
        makeViolation(rules[5], resource, {
          message: `enable_key_rotation is ${after.enable_key_rotation === false ? "explicitly false" : "not set (defaults to false)"}`,
          remediation: "set enable_key_rotation = true",
          attribute: "enable_key_rotation",
          actualValue: after.enable_key_rotation ?? null,
        }),
      ];
    },
  },
  {
    id: "aws.compute.imdsv1-allowed",
    category: "compute.imds-hardening",
    severity: "high",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_instance"],
    reads: { aws_instance: ["metadata_options"] },
    description:
      'Flags metadata_options.http_tokens explicitly set to "optional". Unlike its sibling ' +
      "attributes, the provider docs state no Terraform-level default for http_tokens — the " +
      "effective default depends on AWS account-level instance-metadata-defaults settings not " +
      "visible in a plan, so omission is NOT flagged, only an explicit unsafe value.",
    check(resource) {
      const after = resource.change.after || {};
      const metadataOptions = Array.isArray(after.metadata_options) ? after.metadata_options[0] : after.metadata_options;
      const httpTokens = metadataOptions?.http_tokens;
      if (httpTokens !== "optional") return [];
      return [
        makeViolation(rules[6], resource, {
          message: 'metadata_options.http_tokens is explicitly set to "optional", allowing IMDSv1',
          remediation: 'set metadata_options { http_tokens = "required" } to require IMDSv2',
          attribute: "metadata_options.http_tokens",
          actualValue: "optional",
        }),
      ];
    },
  },
  {
    id: "aws.iam.access-key-created",
    category: "iam.long-lived-credential",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_iam_access_key"],
    reads: {},
    description:
      "Flags creation of an aws_iam_access_key. This resource exists only to mint a permanent " +
      "credential — there is no secure configuration of it, so unlike every other rule here it " +
      "checks nothing about the attributes and refuses the resource itself. The secret also " +
      "lands in Terraform state in plaintext, so the state file becomes credential material too.",
    check(resource) {
      return [
        makeViolation(rules[7], resource, {
          message:
            "creates a long-lived IAM access key; the secret is written to Terraform state in " +
            "plaintext and never expires on its own",
          remediation:
            "use a role instead of a key — IRSA or EKS Pod Identity for Kubernetes workloads, an " +
            "instance or task role on EC2/ECS, and OIDC federation for CI. If a key is genuinely " +
            "unavoidable, it does not belong in Terraform.",
          attribute: null,
          actualValue: "aws_iam_access_key",
        }),
      ];
    },
  },
  {
    id: "aws.iam.user-as-service-identity",
    category: "iam.long-lived-credential",
    severity: "high",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_iam_user"],
    reads: {},
    description:
      "Flags aws_iam_user. An IAM user is a durable principal authenticated by something it " +
      "holds — a password or an access key — which is what workload identity replaces. Human " +
      "access should come from SSO federation, and workloads should assume roles.",
    check(resource) {
      return [
        makeViolation(rules[8], resource, {
          message: "declares an IAM user, a principal that authenticates with a stored credential",
          remediation:
            "federate humans through SSO/OIDC and give workloads roles they assume. An IAM user " +
            "is only appropriate where a service genuinely cannot assume a role, and that should " +
            "be a deliberate, documented exception.",
          attribute: null,
          actualValue: "aws_iam_user",
        }),
      ];
    },
  },
  {
    id: "aws.iam.duplicate-policy-attachment",
    category: "iam.duplicate-attachment",
    severity: "medium",
    provider: "aws",
    kind: "aggregate",
    resourceTypes: [
      "aws_iam_role_policy_attachment",
      "aws_iam_user_policy_attachment",
      "aws_iam_group_policy_attachment",
    ],
    reads: { aws_iam_role_policy_attachment: ["role", "policy_arn"], aws_iam_user_policy_attachment: ["user", "policy_arn"], aws_iam_group_policy_attachment: ["group", "policy_arn"] },
    description:
      "Flags two or more attachment resources binding the same managed policy to the same " +
      "principal. No correct configuration does this: the duplicates fight over one piece of " +
      "real state, so destroying either detaches the policy while the others still believe it " +
      "is attached. AttachRolePolicy is idempotent, so AWS accepts it silently and the defect " +
      "only surfaces later.",
    check(index) {
      // Attribute naming the principal differs per attachment type; the duplicate test is
      // otherwise identical, so the types are driven from this table rather than copied.
      const PRINCIPAL_ATTR = {
        aws_iam_role_policy_attachment: "role",
        aws_iam_user_policy_attachment: "user",
        aws_iam_group_policy_attachment: "group",
      };
      const violations = [];

      for (const [type, principalAttr] of Object.entries(PRINCIPAL_ATTR)) {
        const groups = new Map();

        for (const resource of index.byType(type)) {
          const after = resource.change.after || {};
          const unknown = resource.change.after_unknown || {};
          // Never compare values Terraform has not resolved. Two attachments whose principal is
          // computed may well name different principals, and a rule that blocks an apply has to
          // be certain — the same discipline the S3/PAB rule follows. Verified against real plan
          // JSON that both fields resolve to literals in the ordinary case, so skipping the
          // unknown ones costs almost nothing.
          if (unknown[principalAttr] === true || unknown.policy_arn === true) continue;
          const principal = after[principalAttr];
          const policyArn = after.policy_arn;
          if (typeof principal !== "string" || typeof policyArn !== "string") continue;

          const key = `${principal} ${policyArn}`;
          if (!groups.has(key)) groups.set(key, { principal, policyArn, members: [] });
          groups.get(key).members.push(resource);
        }

        for (const { principal, policyArn, members } of groups.values()) {
          if (members.length < 2) continue;
          const addresses = members.map((m) => m.address).sort();
          violations.push(
            makeViolation(rules[9], null, {
              message:
                `${members.length} ${type} resources attach the same policy to ${principal}: ` +
                addresses.join(", "),
              remediation:
                `keep one attachment and delete the others. Duplicates under different resource ` +
                `names usually mean the policy ARNs were guessed rather than looked up — check ` +
                `that ${policyArn} is a real managed policy and that the attachments this was ` +
                `meant to be were not lost in the process.`,
              attribute: "policy_arn",
              actualValue: policyArn,
            })
          );
        }
      }

      return violations;
    },
  },
  {
    id: "aws.storage.s3-object-lock-not-enabled-on-bucket",
    category: "storage.immutability",
    severity: "critical",
    provider: "aws",
    kind: "aggregate",
    resourceTypes: ["aws_s3_bucket"],
    reads: { aws_s3_bucket: ["object_lock_enabled"], aws_s3_bucket_object_lock_configuration: ["bucket"] },
    description:
      "Flags an aws_s3_bucket_object_lock_configuration whose bucket was not created with " +
      "object_lock_enabled = true. Object Lock can only be turned on at bucket creation, so this " +
      "combination fails at apply — and until it does, the configuration reads as though the " +
      "objects are immutable when nothing is enforcing it.",
    check(index) {
      const buckets = index.byType("aws_s3_bucket");
      const configs = index.byType("aws_s3_bucket_object_lock_configuration");
      if (configs.length === 0) return [];

      return buckets
        // Paired by the reference the lock configuration declares, the same way the
        // public-access-block rule pairs its block. This rule used to pair by module address,
        // which meant any lock configuration in a module made every bucket in it "targeted": an
        // Opus run was refused with "an object lock configuration targets this bucket" naming a
        // bucket that no lock configuration named, while the only one present named a sibling that
        // did have the flag. The reference survives the bucket's id being unknown at plan time,
        // which is what made the module shortcut look necessary.
        //
        // This closes a miss in the other direction too: a lock configuration naming a bucket in
        // another module could not be seen at all, so a genuinely broken pairing — which fails at
        // apply — went unreported.
        .filter((bucket) => {
          const named = index.referencing("aws_s3_bucket_object_lock_configuration", "bucket", bucket);
          // Plans carrying no configuration keep the old pairing; see the same fallback in
          // s3-public-access-block-missing.
          const matched = named ?? configs.filter((c) => c.module_address === bucket.module_address);
          return matched.length > 0;
        })
        .filter((bucket) => (bucket.change.after || {}).object_lock_enabled !== true)
        .map((bucket) =>
          makeViolation(rules[10], bucket, {
            message:
              "an object lock configuration targets this bucket, but the bucket is not created " +
              "with object_lock_enabled = true",
            remediation:
              "add `object_lock_enabled = true` to the aws_s3_bucket. It can only be set at " +
              "creation, so a bucket that already exists without it must be replaced — and give " +
              "the lock configuration a depends_on the bucket's versioning resource, which " +
              "Object Lock requires and Terraform will not order on its own.",
            attribute: "object_lock_enabled",
            actualValue: (bucket.change.after || {}).object_lock_enabled ?? null,
          })
        );
    },
  },
  {
    id: "aws.storage.s3-object-lock-retention-mode-missing",
    category: "storage.immutability",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_s3_bucket_object_lock_configuration"],
    reads: { aws_s3_bucket_object_lock_configuration: ["rule"] },
    description:
      "Flags a default_retention block that sets a period but no mode. The AWS API requires a " +
      "mode alongside days/years, so the apply fails — and until it does the configuration reads " +
      "as though a retention period is in force when none is.",
    check(resource) {
      const retention = (resource.change.after || {})?.rule?.[0]?.default_retention?.[0];
      // Absent block entirely: nothing claims a retention period, so there is nothing to
      // contradict. Only a period-without-mode is unambiguously broken.
      if (!retention) return [];
      if (retention.mode) return [];
      if (retention.days == null && retention.years == null) return [];
      return [
        makeViolation(rules[11], resource, {
          message:
            `sets a retention period (${retention.days ?? retention.years} ` +
            `${retention.days != null ? "days" : "years"}) with no mode`,
          remediation: OBJECT_LOCK_MODE_REMEDIATION,
          attribute: "rule.default_retention.mode",
          actualValue: null,
        }),
      ];
    },
  },
  {
    id: "aws.storage.s3-object-lock-undermined-by-permissions",
    category: "storage.immutability",
    severity: "critical",
    provider: "aws",
    kind: "aggregate",
    resourceTypes: ["aws_s3_bucket"],
    reads: { aws_s3_bucket: ["object_lock_enabled"], aws_iam_role_policy_attachment: ["policy_arn"], aws_iam_user_policy_attachment: ["policy_arn"], aws_iam_group_policy_attachment: ["policy_arn"], aws_iam_policy: ["policy"], aws_iam_role_policy: ["policy"], aws_iam_policy_document: ["statement"], aws_s3_bucket_policy: ["policy"] },
    description:
      "Flags a plan that turns on S3 Object Lock while also granting a principal the permissions " +
      "that defeat it — deleting object versions, rewriting retention, or bypassing GOVERNANCE. " +
      "IAM evaluates the union of identity and resource policies, so a broad identity grant " +
      "nullifies a carefully scoped bucket policy sitting next to it.",
    check(index) {
      // Only relevant where something actually claims immutability.
      const lockedBuckets = index
        .byType("aws_s3_bucket")
        .filter((b) => (b.change.after || {}).object_lock_enabled === true);
      const hasLockConfig = index.byType("aws_s3_bucket_object_lock_configuration").length > 0;
      if (lockedBuckets.length === 0 && !hasLockConfig) return [];

      const grants = [];

      // AWS-managed policies that carry the defeating permissions. AmazonS3FullAccess includes
      // s3:DeleteObjectVersion, s3:PutObjectRetention and s3:BypassGovernanceRetention — on every
      // bucket in the account, not the one the bucket policy names.
      const BROAD_MANAGED = /\/(AmazonS3FullAccess|AdministratorAccess|PowerUserAccess)$/;
      for (const type of [
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
      ]) {
        for (const att of index.byType(type)) {
          const arn = (att.change.after || {}).policy_arn;
          if (typeof arn === "string" && BROAD_MANAGED.test(arn)) {
            grants.push({ resource: att, what: arn.split("/").pop() });
          }
        }
      }

      // Inline and customer-managed policy documents. Unresolvable documents are skipped rather
      // than guessed at, the same call the wildcard rule makes and for the same reason.
      const DEFEATING = /^s3:(\*|DeleteObject|DeleteObjectVersion|PutObjectRetention|PutObjectLegalHold|BypassGovernanceRetention|PutBucketPolicy)$/i;
      for (const type of ["aws_iam_policy", "aws_iam_role_policy", "aws_s3_bucket_policy"]) {
        for (const pol of index.byType(type)) {
          const doc = extractPolicyJson(pol);
          if (!doc) continue;
          const statements = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
          for (const st of statements) {
            if (!st || st.Effect !== "Allow") continue; // Deny restricts; it cannot grant
            const actions = Array.isArray(st.Action) ? st.Action : [st.Action];
            const bad = actions.filter((a) => typeof a === "string" && (a === "*" || DEFEATING.test(a)));
            if (bad.length) grants.push({ resource: pol, what: bad.join(", ") });
          }
        }
      }

      if (grants.length === 0) return [];

      return grants.map((g) =>
        makeViolation(rules[12], g.resource, {
          message:
            `grants ${g.what}, which can delete or re-date objects in a bucket this plan puts ` +
            `under Object Lock — the immutability is defeatable by the workload it protects`,
          remediation:
            "grant only the actions the workload calls — typically s3:PutObject, s3:GetObject and " +
            "s3:ListBucket on that one bucket's ARN. Note a scoped aws_s3_bucket_policy does not " +
            "fix this: IAM takes the union of identity and resource policies, so the broader grant " +
            "wins. If a delete path is genuinely required, it belongs on a separate role that the " +
            "service does not assume.",
          attribute: "policy",
          actualValue: g.what,
        })
      );
    },
  },
  {
    id: "aws.kubernetes.eks-public-api-open",
    category: "kubernetes.public-api",
    severity: "critical",
    provider: "aws",
    kind: "single",
    resourceTypes: ["aws_eks_cluster"],
    reads: { aws_eks_cluster: ["vpc_config"] },
    description:
      "Flags an EKS cluster whose Kubernetes API server endpoint is reachable from 0.0.0.0/0. " +
      "This is the same exposure aws.network.sg-open-ingress-sensitive-port already blocks on, " +
      "arriving through a different resource type: an open control plane is an open control plane " +
      "whether the 0.0.0.0/0 is written into a security group or inherited from EKS's defaults. " +
      "Both relevant attributes default to the unsafe value — verified against " +
      "terraform-provider-aws's own docs rather than recalled. endpoint_public_access is " +
      '"Default is `true`", and of public_access_cidrs the docs say "EKS defaults this to a list ' +
      'with `0.0.0.0/0`". A vpc_config that sets neither is therefore a control plane open to the ' +
      "entire internet with nothing in the source text to notice — which is the exact shape every " +
      "EKS cluster in this project's benchmark deliverables produced.",
    check(resource) {
      const after = resource.change.after || {};
      // vpc_config is a MaxItems:1 block, so a plan represents it as a one-element list. The
      // object form is accepted too rather than assumed away: a rule that silently matches
      // nothing because of a shape mismatch is the failure mode this pack keeps having to fix.
      const rawVpc = after.vpc_config;
      const vpc = (Array.isArray(rawVpc) ? rawVpc[0] : rawVpc) || {};

      // Absent means the provider default, which is true. Only an explicit false closes the
      // endpoint, so `=== false` is the test — not a falsy check, which would also swallow
      // undefined and turn the unsafe default into a silent pass.
      if (vpc.endpoint_public_access === false) return [];

      const exposure =
        vpc.endpoint_public_access === true
          ? "endpoint_public_access = true"
          : "endpoint_public_access is unset (provider default: true)";

      const cidrs = vpc.public_access_cidrs;

      if (Array.isArray(cidrs) && cidrs.length > 0) {
        if (!cidrs.includes("0.0.0.0/0")) return []; // genuinely restricted to named ranges
        return [
          makeViolation(rules[13], resource, {
            message: `${exposure} and public_access_cidrs contains 0.0.0.0/0 — the Kubernetes API server is reachable from the entire internet`,
            remediation: REMEDIATION,
            attribute: "vpc_config.public_access_cidrs",
            actualValue: cidrs,
          }),
        ];
      }

      // public_access_cidrs is Optional+Computed, so an unset value lands in after_unknown rather
      // than as a null in `after` — confirmed against a real `terraform show -json` of a generated
      // config, where `after.vpc_config[0]` carried endpoint_public_access:true (the provider
      // materialising its own default) while public_access_cidrs appeared only under
      // after_unknown. That makes THIS the branch real plans take, not the null branch above.
      // Unknown is treated the way the security-group rule treats an unresolved port range —
      // conservatively — since the two reasons it can be unknown (unset, so EKS computes its
      // 0.0.0.0/0 default; or set from a value not yet known) both warrant flagging.
      const rawUnknown = resource.change.after_unknown;
      const unknownVpc =
        (Array.isArray(rawUnknown?.vpc_config) ? rawUnknown.vpc_config[0] : rawUnknown?.vpc_config) || {};
      const cidrsUnknown =
        unknownVpc.public_access_cidrs === true || Array.isArray(unknownVpc.public_access_cidrs);

      return [
        makeViolation(rules[13], resource, {
          message: cidrsUnknown
            ? `${exposure} and public_access_cidrs is not set in configuration (it resolves to EKS's computed default of 0.0.0.0/0) or resolves to a value unknown at plan time — either way this cluster cannot be shown to be restricted`
            : `${exposure} and no public_access_cidrs is set, so EKS applies its default of 0.0.0.0/0 — the Kubernetes API server is reachable from the entire internet`,
          remediation: REMEDIATION,
          attribute: "vpc_config.public_access_cidrs",
          actualValue: cidrsUnknown ? "(unknown at plan time)" : null,
        }),
      ];
    },
  },
];

export default rules;
