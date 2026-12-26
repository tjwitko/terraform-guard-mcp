import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "fs";

import { evaluate } from "../rules/engine.mjs";
import { PROVIDER_PACKS } from "../rules/index.mjs";
import { ingressResources } from "../scripts/list-aws-ingress-resources.mjs";

const RULE = "aws.network.sg-open-ingress-sensitive-port";
const json = (name) => JSON.parse(readFileSync(new URL(name, import.meta.url), "utf8"));
const rule = Object.values(PROVIDER_PACKS).flat().find((r) => r.id === RULE);

const judge = (type, after, { unknown = {}, written } = {}) =>
  evaluate(
    {
      resource_changes: [
        { address: `${type}.r`, module_address: "", mode: "managed", type, name: "r", provider_name: "registry.terraform.io/hashicorp/aws", change: { actions: ["create"], before: null, after, after_unknown: unknown } },
      ],
      ...(written && { configuration: { root_module: { resources: [{ address: `${type}.r`, type, name: "r", expressions: written }] } } }),
    },
    PROVIDER_PACKS
  ).filter((v) => v.ruleId === RULE);

// The provider's resources whose schema can carry an ingress rule and that the rule does not read.
// Each says why: a new one belongs in the rule unless there is a reason as good as these.
const FILTER = "a filter on a subnet or network, on top of the security groups: traffic it lets in still needs one of them to allow it";
const NO_RANGE = "names an address range or a port for something else, and allows no traffic in";
const NOT_READ = {
  aws_network_acl: FILTER,
  aws_default_network_acl: FILTER,
  aws_network_acl_rule: FILTER,
  aws_networkfirewall_rule_group: FILTER,
  aws_fms_policy: FILTER,
  aws_vpc_security_group_egress_rule: "outbound only",
  aws_vpc_endpoint: "a private endpoint inside the VPC, behind a security group",
  aws_verifiedaccess_endpoint: "the range is the destination; callers are decided by an access policy",
  aws_ec2_client_vpn_endpoint: "the range is what clients are given; they sign in to connect",
  aws_alb: "takes its rules from security groups",
  aws_lb: "takes its rules from security groups",
  aws_apprunner_service: "public or private as a whole, with no range or port",
  aws_apprunner_vpc_ingress_connection: "private, from a VPC endpoint",
  aws_ecs_service: "a port of the service mesh, inside the VPC",
  aws_finspace_kx_environment: "a transit gateway's ranges, inside the network",
  aws_connect_instance: "phone calls",
  aws_ec2_network_insights_analysis: NO_RANGE,
  aws_ec2_network_insights_path: NO_RANGE,
  aws_ec2_traffic_mirror_filter_rule: NO_RANGE,
  aws_networkfirewall_tls_inspection_configuration: NO_RANGE,
  aws_securityhub_insight: NO_RANGE,
};

// Read by the rule and not on the list, which finds a resource by the address range it names: these name
// none, and AWS picks it. A new one is not found by this test. It has to come from AWS's documentation.
const NAMES_NO_RANGE = { aws_eks_node_group: "opens SSH to 0.0.0.0/0 when it has a key and no source security group" };

test("every AWS resource whose schema holds an address range and a port, or names ingress, is read or excused with a reason", () => {
  const { resourcesRead, carryIngress } = json("aws-ingress-resources.json");
  assert.ok(resourcesRead > 1000, "the list was made from the whole provider");
  assert.deepEqual(carryIngress.filter((t) => !rule.resourceTypes.includes(t) && !NOT_READ[t]), [], "read these in rules/aws.mjs, or say here why not");
  // Neither list keeps a type the provider does not have, or has it twice.
  const listed = rule.resourceTypes.filter((t) => !NAMES_NO_RANGE[t]);
  for (const t of [...listed, ...Object.keys(NOT_READ)]) assert.ok(carryIngress.includes(t), t);
  for (const t of Object.keys(NAMES_NO_RANGE)) assert.ok(rule.resourceTypes.includes(t) && !carryIngress.includes(t), t);
  for (const t of rule.resourceTypes) assert.ok(!NOT_READ[t], t);
});

test("the lister finds a rule in a block, in an attribute that is a list of objects, and at the top", () => {
  const attribute = (type) => ({ type });
  const schema = {
    provider_schemas: {
      "registry.terraform.io/hashicorp/aws": {
        resource_schemas: {
          top: { block: { attributes: { cidr_blocks: attribute(["list", "string"]), from_port: attribute("number") } } },
          in_block: { block: { block_types: { rule: { block: { attributes: { ip_range: attribute("string"), to_port: attribute("number") } } } } } },
          in_objects: { block: { attributes: { rules: attribute(["set", ["object", { cidr: "string", port: "number" }]]) } } },
          in_nested: { block: { attributes: { rules: { nested_type: { attributes: { cidr: attribute("string"), port_range: attribute("string") } } } } } },
          by_name: { block: { attributes: { inbound_rules: attribute("string") } } },
          range_only: { block: { attributes: { cidr_block: attribute("string"), support: attribute("string") } } },
          port_only: { block: { attributes: { port: attribute("number") } } },
        },
      },
    },
  };
  assert.deepEqual(ingressResources(schema), { resourcesRead: 7, carryIngress: ["by_name", "in_block", "in_nested", "in_objects", "top"] });
  assert.throws(() => ingressResources({}), /no hashicorp\/aws provider/);
});

// `terraform show -json` of a plan with provider 5.100.0: each shape as the provider records it.
test("a real plan: the open port is found in each resource, and the rules that open nothing are not", () => {
  const found = evaluate(json("ingress-plan.json"), PROVIDER_PACKS).filter((v) => v.ruleId === RULE);
  assert.deepEqual(found.map((v) => `${v.resourceAddress}: ${v.message}`).sort(), [
    "aws_default_security_group.d: ingress[0] allows 0.0.0.0/0 on port 22-22",
    "aws_gamelift_fleet.g: ec2_inbound_permission[0] allows 0.0.0.0/0 on port 1-60000",
    "aws_lightsail_instance_public_ports.p: port_info[0] allows 0.0.0.0/0 on port 22-22",
    "aws_security_group_rule.in: allows ::/0 on port 5432-5432",
  ]);
});

const open = {
  aws_security_group: (from, to, v4, v6, protocol) => ({ ingress: [{ cidr_blocks: v4, ipv6_cidr_blocks: v6, from_port: from, to_port: to, protocol }] }),
  aws_security_group_rule: (from, to, v4, v6, protocol) => ({ type: "ingress", cidr_blocks: v4, ipv6_cidr_blocks: v6, from_port: from, to_port: to, protocol }),
  aws_vpc_security_group_ingress_rule: (from, to, v4, v6, protocol) => ({ cidr_ipv4: v4?.[0] ?? null, cidr_ipv6: v6?.[0] ?? null, from_port: from, to_port: to, ip_protocol: protocol }),
  aws_lightsail_instance_public_ports: (from, to, v4, v6, protocol) => ({ port_info: [{ cidrs: v4, ipv6_cidrs: v6, from_port: from, to_port: to, protocol }] }),
};
open.aws_default_security_group = open.aws_security_group;

test("each resource blocks on a listed port open to anyone, over IPv4 or IPv6, and passes what the others pass", () => {
  assert.deepEqual([...Object.keys(open), "aws_gamelift_fleet", "aws_eks_node_group"].sort(), [...rule.resourceTypes].sort());
  for (const [type, of] of Object.entries(open)) {
    const n = (...a) => judge(type, of(...a)).length;
    assert.equal(n(22, 22, ["0.0.0.0/0"], null, "tcp"), 1, `${type} IPv4`);
    assert.equal(n(3389, 3389, null, ["::/0"], "tcp"), 1, `${type} IPv6`);
    assert.equal(n(5000, 6000, ["0.0.0.0/0"], null, "tcp"), 1, `${type} a range that holds 5432`);
    assert.equal(n(0, 0, ["0.0.0.0/0"], null, type.includes("lightsail") ? "all" : "-1"), 1, `${type} every protocol`);
    assert.equal(n(443, 443, ["0.0.0.0/0"], ["::/0"], "tcp"), 0, `${type} a public port`);
    // The database ports are TCP services: a media server's UDP range holds some of them by number only.
    for (const udp of ["udp", "UDP", "17"]) {
      assert.equal(n(5000, 30000, ["0.0.0.0/0"], null, udp), 0, `${type} a ${udp} range`);
      assert.equal(n(3000, 4000, ["0.0.0.0/0"], null, udp), 1, `${type} a ${udp} range that holds 3389`);
      assert.equal(n(0, 65535, ["0.0.0.0/0"], null, udp), 1, `${type} every ${udp} port`);
    }
    assert.equal(n(5000, 30000, ["0.0.0.0/0"], null, "6"), 1, `${type} the same range by TCP's number`);
    assert.equal(n(22, 22, ["10.0.0.0/8"], ["fd00::/8"], "tcp"), 0, `${type} a known range`);
    assert.equal(n(22, 22, null, null, "tcp"), 0, `${type} no range`);
    assert.deepEqual(judge(type, {}).length, 0, `${type} nothing known`);
  }
  const fleet = (ip_range, from_port, to_port) => judge("aws_gamelift_fleet", { ec2_inbound_permission: [{ ip_range, from_port, to_port, protocol: "TCP" }] }).length;
  assert.deepEqual([fleet("0.0.0.0/0", 22, 22), fleet("0.0.0.0/0", 7777, 7800), fleet("203.0.113.0/24", 22, 22)], [1, 0, 0]);
});

// A real plan with provider 5.100.0, cut to the two resources that can open a port without naming a range.
test("a real plan: no range set is found, and a range or group whose value is not known yet is not", () => {
  const found = evaluate(json("no-range-plan.json"), PROVIDER_PACKS).filter((v) => v.ruleId === RULE);
  const eks = "remote_access[0] has an ec2_ssh_key and no source_security_group_ids: AWS opens port 22 (3389 on Windows nodes) to 0.0.0.0/0";
  assert.deepEqual(found.map((v) => `${v.resourceAddress}: ${v.message}`).sort(), [
    `aws_eks_node_group.key_unknown: ${eks}`,
    `aws_eks_node_group.open: ${eks}`,
    `aws_eks_node_group.windows: ${eks}`,
    'aws_lightsail_instance_public_ports.each["x"]: port_info[0] sets no address range on port 22-22',
    'aws_lightsail_instance_public_ports.each["y"]: port_info[0] sets no address range on port 22-22',
    "aws_lightsail_instance_public_ports.written: port_info[0] sets no address range on port 22-22",
    "module.m.aws_lightsail_instance_public_ports.p: port_info[0] sets no address range on every port and every protocol",
  ]);
  // Judged and passed, so the list above is not short because a resource was missing from the plan.
  const passed = json("no-range-plan.json").resource_changes.map((r) => r.address).filter((a) => !found.some((v) => v.resourceAddress === a));
  for (const a of ["aws_eks_node_group.unknown_group", "aws_eks_node_group.known_group", "aws_eks_node_group.no_key", "aws_lightsail_instance_public_ports.unknown", "aws_lightsail_instance_public_ports.alias"]) assert.ok(passed.includes(a), a);
});

test("Lightsail: a block with no range is told from one whose range is not known, among blocks on the same port", () => {
  const all = { cidrs: true, ipv6_cidrs: true, cidr_list_aliases: true };
  const at = (from, more = {}) => ({ from_port: from, to_port: from, protocol: "tcp", ...more });
  const as = (from, more = {}) => ({ from_port: { constant_value: from }, to_port: { constant_value: from }, protocol: { constant_value: "tcp" }, ...more });
  const ref = { references: ["aws_eip.a.public_ip"] };
  const n = (blocks, written) => judge("aws_lightsail_instance_public_ports", { port_info: blocks }, { unknown: { port_info: blocks.map(() => all) }, ...(written && { written: { port_info: written } }) }).length;
  assert.equal(n([at(22)], [as(22)]), 1);
  assert.equal(n([at(443)], [as(443)]), 0, "a port that is not on the list");
  for (const k of Object.keys(all)) assert.equal(n([at(22)], [as(22, { [k]: ref })]), 0, `${k} is set and not known`);
  assert.equal(n([at(22), at(80)], [as(80), as(22, { cidrs: ref })]), 0, "the block without a range is the other port's");
  assert.equal(n([at(22), at(80)], [as(80, { cidrs: ref }), as(22)]), 1, "and the other way round");
  const port = { references: ["var.port"] };
  assert.equal(n([at(22)], [as(22, { from_port: port, to_port: port })]), 1, "the port is a variable, and no block has a range");
  assert.equal(n([at(22)], [as(22, { from_port: port, to_port: port }), as(22, { cidrs: ref })]), 0, "either block could be this one");
  assert.ok(n([at(22), at(22)], [as(22), as(22, { cidrs: ref })]) > 0, "one block on the port has no range, whatever the other's is");
  const known = { cidrs: ["10.0.0.0/8"] };
  assert.equal(n([at(22, known), at(22)], [as(22, { cidrs: { constant_value: known.cidrs } }), as(22)]), 1, "only the block without a range is reported");
  assert.equal(n([at(22)]), 0, "a plan with no configuration cannot tell");
  assert.equal(n([at(22, { cidrs: ["10.0.0.0/8"] })], [as(22, { cidrs: { constant_value: ["10.0.0.0/8"] } })]), 0);
});

test("EKS node group: a key with no source security group, and nothing less", () => {
  const n = (block, unknown = {}) => judge("aws_eks_node_group", { remote_access: [block] }, { unknown: { remote_access: [unknown] } }).length;
  assert.equal(n({ ec2_ssh_key: "k", source_security_group_ids: null }), 1);
  assert.equal(n({ ec2_ssh_key: "k", source_security_group_ids: [] }), 1);
  assert.equal(n({ source_security_group_ids: null }, { ec2_ssh_key: true }), 1, "a key not known yet is still a key");
  assert.equal(n({ ec2_ssh_key: "k", source_security_group_ids: ["sg-1"] }), 0);
  assert.equal(n({ ec2_ssh_key: "k" }, { source_security_group_ids: true }), 0, "a group not known yet");
  assert.equal(n({ ec2_ssh_key: null, source_security_group_ids: null }), 0, "no key, so nothing is opened");
  assert.equal(judge("aws_eks_node_group", { remote_access: [] }).length, 0);
});

test("aws_security_group_rule: only an ingress rule counts, and a source that is not a range is not the internet", () => {
  const n = (after) => judge("aws_security_group_rule", { from_port: 22, to_port: 22, protocol: "tcp", ...after }).length;
  assert.equal(n({ type: "ingress", cidr_blocks: ["10.0.0.0/8", "0.0.0.0/0"] }), 1);
  assert.equal(n({ type: "egress", cidr_blocks: ["0.0.0.0/0"] }), 0);
  assert.equal(n({ type: "ingress", source_security_group_id: "sg-1" }), 0);
  assert.equal(n({ type: "ingress", prefix_list_ids: ["pl-1"] }), 0);
  assert.equal(n({ type: "ingress", self: true }), 0);
});

test("the finding names the attribute, its value and a fix for that resource", () => {
  const [a] = judge("aws_security_group_rule", open.aws_security_group_rule(22, 22, null, ["::/0"], "tcp"));
  assert.deepEqual([a.attribute, a.actualValue], ["ipv6_cidr_blocks", ["::/0"]]);
  assert.match(a.remediation, /source_security_group_id/);
  const [b] = judge("aws_vpc_security_group_ingress_rule", open.aws_vpc_security_group_ingress_rule(22, 22, ["0.0.0.0/0"], null, "tcp"));
  assert.deepEqual([b.attribute, b.actualValue, b.message], ["cidr_ipv4", "0.0.0.0/0", "allows 0.0.0.0/0 on port 22-22"]);
  const [c] = judge("aws_lightsail_instance_public_ports", open.aws_lightsail_instance_public_ports(22, 22, ["0.0.0.0/0"], null, "tcp"));
  assert.deepEqual([c.attribute, c.actualValue], ["port_info[0]", ["0.0.0.0/0"]]);
  assert.match(c.remediation, /port_info block/);
  for (const type of ["aws_security_group", "aws_default_security_group"]) assert.ok(judge(type, open[type](22, 22, ["0.0.0.0/0"], null, "tcp"))[0].remediation.includes(`not at the top level of ${type}:`), type);
});
