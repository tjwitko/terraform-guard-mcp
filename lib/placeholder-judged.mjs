// Which attributes a rule judged on a placeholder rather than on the deployer's value.
//
// lib/plan-inputs.mjs places a value for every variable that has none, chosen so the provider's own
// validation accepts it: a private CIDR for a list feeding `cidr_blocks`, an ARN in the
// documentation account. The plan then runs and every rule with it. But a rule that reads such an
// attribute judged the placeholder: `cidr_blocks = var.allowed_cidrs` given 10.255.0.0/24 is not
// open ingress, and the deployer's ranges may be 0.0.0.0/0. So the report names each one, and says
// the deployer's value was not checked, rather than letting the placed value pass for it.
//
// Read from `plan.configuration`, which records each attribute as written, with the references in
// it, whatever it evaluates to (lib/plan-references.mjs). Nested blocks are walked (an ingress
// block's `cidr_blocks`), and a placed variable passed into a module follows it there: the module's
// own `var.<input>` is the placed value too. Only an attribute some rule's verdict reads is named,
// with the rules that read it: each rule declares them, by resource type, as `reads`.

/** resource type -> top-level attribute -> the ids of the rules whose verdict reads it. */
export function judgedTypes(packs) {
  const types = new Map();
  for (const rules of Object.values(packs || {})) {
    for (const r of rules) {
      for (const [type, attrs] of Object.entries(r.reads || {})) {
        if (!types.has(type)) types.set(type, new Map());
        for (const a of attrs) {
          if (!types.get(type).has(a)) types.get(type).set(a, []);
          types.get(type).get(a).push(r.id);
        }
      }
    }
  }
  return types;
}

/** Every `path -> references` in an expressions object, nested blocks included. */
function walkExpressions(expressions, prefix, out) {
  for (const [attr, expr] of Object.entries(expressions || {})) {
    const at = prefix ? `${prefix}.${attr}` : attr;
    if (Array.isArray(expr)) {
      for (const block of expr) if (block && typeof block === "object") walkExpressions(block, at, out);
    } else if (expr && typeof expr === "object") {
      if (Array.isArray(expr.references)) out.push([at, expr.references]);
      else if (!("constant_value" in expr)) walkExpressions(expr, at, out);
    }
  }
  return out;
}

const placedIn = (references, placed) => [...new Set(references.map((r) => /^var\.([\w-]+)/.exec(r)?.[1]).filter((v) => v && placed.has(v)))];

function walkModule(module, address, placed, origin, types, out) {
  for (const resource of module?.resources || []) {
    const read = types.get(resource.type);
    if (!read) continue;
    for (const [attribute, refs] of walkExpressions(resource.expressions, "", [])) {
      const rules = read.get(attribute.split(".")[0]);
      if (!rules) continue;
      for (const v of placedIn(refs, placed)) out.push({ address: address ? `${address}.${resource.address}` : resource.address, attribute, variable: origin.get(v) ?? v, rules: [...rules] });
    }
  }
  for (const [name, call] of Object.entries(module?.module_calls || {})) {
    // The module's inputs that a placed variable feeds are placed variables inside it.
    const inner = new Set();
    const innerOrigin = new Map();
    for (const [input, refs] of walkExpressions(call.expressions, "", [])) {
      for (const v of placedIn(refs, placed)) {
        inner.add(input.split(".")[0]);
        innerOrigin.set(input.split(".")[0], origin.get(v) ?? v);
      }
    }
    if (inner.size) walkModule(call.module, address ? `${address}.module.${name}` : `module.${name}`, inner, innerOrigin, types, out);
  }
}

/**
 * The attributes a rule's verdict reads that a placed variable sets:
 * [{ address, attribute, variable, rules }], or null when the plan has no configuration to read,
 * which is not the same as none.
 */
export function placeholderJudged(planJson, placedNames, packs) {
  if (!planJson?.configuration?.root_module) return null;
  const out = [];
  walkModule(planJson.configuration.root_module, "", new Set(placedNames), new Map(), judgedTypes(packs), out);
  return out;
}
