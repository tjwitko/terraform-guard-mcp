#!/usr/bin/env node
// Lists the AWS provider's resources that can carry an ingress rule, by the shape of their schema:
//
//   terraform providers schema -json | node scripts/list-aws-ingress-resources.mjs <provider version> > test/aws-ingress-resources.json
//
// run in a directory initialised with only the hashicorp/aws provider. A resource is listed when it
// names something ingress or inbound, or when one object of it holds both an address range and a
// port. test/ingress-resources.test.mjs then fails on any listed resource that
// aws.network.sg-open-ingress-sensitive-port neither reads nor is excused from, with the reason.
//
// What it cannot see: a resource that opens a port without naming a range, because AWS picks the range
// (aws_eks_node_group with an SSH key), and one whose rule is inside a JSON or free-text argument.
// Those have to be found in the AWS documentation and added by hand.
import { readFileSync } from "fs";
import path from "path";
import { pathToFileURL } from "url";

const DIRECTION = /ingress|inbound/i;
const RANGE = /cidr|ip_range|source_ip|ipv[46]_(?:address|range)|^source$/i;
const PORT = /(?:^|_)ports?(?:$|_)/i;

// An attribute's type is nested JSON: ["set", ["object", { cidr_blocks: [...], from_port: "number" }]].
const objectOf = (type) => (Array.isArray(type) ? (type[0] === "object" ? type[1] : objectOf(type[1])) : null);

function carriesIngress(block) {
  const names = [];
  const children = [];
  const nested = (name, attributes) => {
    names.push(name);
    if (attributes) children.push(attributes);
  };
  for (const [name, a] of Object.entries(block.attributes || {})) {
    const object = a.type ? objectOf(a.type) : null;
    nested(name, a.nested_type || (object && { attributes: Object.fromEntries(Object.entries(object).map(([k, type]) => [k, { type }])) }));
  }
  for (const [name, b] of Object.entries(block.block_types || {})) nested(name, b.block);
  if (names.some((n) => DIRECTION.test(n))) return true;
  if (names.some((n) => RANGE.test(n)) && names.some((n) => PORT.test(n))) return true;
  return children.some(carriesIngress);
}

export function ingressResources(schema) {
  const provider = Object.entries(schema.provider_schemas || {}).find(([name]) => name.endsWith("/hashicorp/aws"))?.[1];
  if (!provider) throw new Error("no hashicorp/aws provider in this schema");
  const all = Object.entries(provider.resource_schemas);
  return { resourcesRead: all.length, carryIngress: all.filter(([, r]) => carriesIngress(r.block)).map(([type]) => type).sort() };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const version = process.argv[2];
  if (!version) {
    console.error("usage: terraform providers schema -json | node scripts/list-aws-ingress-resources.mjs <provider version>");
    process.exit(2);
  }
  console.log(JSON.stringify({ provider: `hashicorp/aws ${version}`, ...ingressResources(JSON.parse(readFileSync(0, "utf8"))) }, null, 2));
}
