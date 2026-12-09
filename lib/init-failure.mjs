// What stopped `terraform init`, read from its output, and what to do about it.
//
// A configuration whose modules or providers come from a private registry (an internal Artifactory,
// say) cannot be initialised on a machine with no credentials for that host. Terraform's error says
// so, but this server used to bury it: the first failed init left `.terraform/` behind, so the next
// call skipped init, ran validate, and reported validate's "Module not installed" or "there is no
// package for ... cached in .terraform/providers" as schema errors to fix in the caller's own
// configuration. A user on such a machine had to work through four layers by hand to learn that the
// one thing missing was a token for one host.
//
// So init's own output is read here for three things: what could not be fetched (a module or a
// provider), from which host, and why. "Why" separates what the configuration's author can fix (a
// version that does not exist) from what only the machine's owner can (a credential, a trusted CA, a
// route to the host). The second kind is not a defect in the configuration, and the caller is told
// not to edit it.
//
// The patterns are Terraform's own wording, captured from Terraform 1.15 against a registry host that
// answers 401, a provider host that answers 401, a provider mirror that cannot be resolved, and one
// whose certificate is not trusted (test/init-failure.test.mjs keeps those outputs verbatim).

// Terraform wraps its diagnostics at about 78 columns, so a host name and the words around it can be
// split across lines. Every pattern is matched against the output with its whitespace collapsed.
const oneLine = (s) => String(s || "").replace(/\s+/g, " ");

const HOST = "([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::\\d+)?)";

// 401 and 403 from a registry or a mirror, and Terraform's own words for a host it has no credentials
// for (providers.v1 and network mirrors both say "requires authentication credentials").
const AUTH_RE = /\b401 Unauthorized\b|\b403 Forbidden\b|requires authentication credentials|rejected the given authentication credentials/i;
// git, for a `git::` source or a GitHub/Bitbucket shorthand.
const GIT_AUTH_RE = /could not read Username|Authentication failed for|Permission denied \(publickey|terminal prompts disabled|Repository not found/i;
const TLS_RE = /x509:|certificate signed by unknown authority|tls: failed to verify certificate|certificate is not trusted/i;
const NETWORK_RE = /no such host|connection refused|i\/o timeout|network is unreachable|TLS handshake timeout|context deadline exceeded|request failed after \d+ attempts|Could not resolve host/i;
// The configuration's own to fix: what it asks for does not exist, or cannot be satisfied.
const VERSION_RE = /Unresolvable module version constraint|no available version of module|no available releases match|Unsupported Terraform Core version|Could not find module version|does not have a provider named|no versions matching|Incompatible provider version|Failed to resolve provider packages/i;

function hostOf(text) {
  const tries = [
    new RegExp(`\\bfrom ${HOST}: error looking up module versions`),
    new RegExp(`\\bhost ${HOST} (?:requires|rejected the given) authentication credentials`),
    new RegExp(`failed to query provider mirror https?://${HOST}`),
    new RegExp(`lookup ${HOST}(?: on [^:]+)?: no such host`),
    new RegExp(`for provider ${HOST}/[\\w-]+/[\\w-]+`),
    new RegExp(`(?:Get|Post|Head) "?https?://${HOST}`),
    new RegExp(`(?:git::)?(?:https?|ssh)://(?:[^@\\s/]+@)?${HOST}`),
    new RegExp(`git@${HOST}:`),
  ];
  for (const re of tries) {
    const m = re.exec(text);
    // A provider address with no host part is the public registry's.
    if (m && m[1] && m[1].includes(".")) return m[1].toLowerCase();
  }
  return null;
}

function subjectOf(text) {
  // Terraform names a module `module "net" (main.tf:1)` in its message, after quoting the source line
  // `module "net" {`; the form with the file and line is the one to report.
  const mod = /\bmodule "([^"]+)" \(([^)]+)\)/.exec(text) || /\bmodule "([^"]+)"/.exec(text);
  if (/Initializing modules|remote module registry|Failed to download module|module versions/i.test(text) && mod) {
    return `module "${mod[1]}"${mod[2] ? ` (${mod[2]})` : ""}`;
  }
  const prov = /(?:for provider|versions for provider|provider packages for) ((?:[\w.-]+\/)?[\w-]+\/[\w-]+)/.exec(text);
  if (prov) return `provider ${prov[1]}`;
  if (mod) return `module "${mod[1]}"`;
  return null;
}

/**
 * Terraform's name for the environment variable that holds a token for `host`: TF_TOKEN_ and the host
 * with each period written as an underscore and each hyphen as two. A host with a port has no such
 * name, and needs a `credentials` block in the CLI configuration instead.
 */
export function tokenVariable(host) {
  if (!host || host.includes(":") || !/^[A-Za-z0-9.-]+$/.test(host)) return null;
  return `TF_TOKEN_${host.replace(/-/g, "__").replace(/\./g, "_")}`;
}

function credentialFix(host, git) {
  if (git) {
    return `Give git on this machine a credential for ${host || "the module's host"} (a credential helper, or an SSH key the ssh agent holds), so that \`git clone\` of the module's repository works without a prompt, and run again.`;
  }
  const env = tokenVariable(host);
  const where = `a \`credentials "${host || "<host>"}" { token = "..." }\` block in the Terraform CLI configuration (~/.terraformrc, or the file TF_CLI_CONFIG_FILE names)`;
  return `Give Terraform a token for ${host || "that host"}: ${env ? `set ${env} in the environment this runs in, or add ${where}` : `add ${where}`}, and run again. For an Artifactory registry or provider mirror, the token is an Artifactory identity token or API key.`;
}

/**
 * What stopped `terraform init`, or null when the output says nothing this can name.
 * `environment` is true when the cause is this machine's (a credential, a trusted CA, a route), not
 * the configuration's: then editing the configuration cannot fix it.
 */
export function describeInitFailure(output) {
  const text = oneLine(output);
  if (!text.trim()) return null;
  const host = hostOf(text);
  const subject = subjectOf(text);
  const what = subject ? `${subject}` : "a module or provider";
  const from = host ? ` from ${host}` : "";

  if (AUTH_RE.test(text) || GIT_AUTH_RE.test(text)) {
    const git = !AUTH_RE.test(text) && GIT_AUTH_RE.test(text);
    return {
      kind: "authentication",
      environment: true,
      host,
      subject,
      summary: `terraform init could not fetch ${what}${from}: the host refused the request for want of credentials`,
      fix: credentialFix(host, git),
    };
  }
  if (TLS_RE.test(text)) {
    return {
      kind: "tls",
      environment: true,
      host,
      subject,
      summary: `terraform init could not fetch ${what}${from}: this machine does not trust the certificate the host presented`,
      fix:
        `Add the certificate authority that signed ${host || "the host"}'s certificate (often a company's own CA) to this machine's trust store and run again. ` +
        `On macOS that is the System keychain, since Terraform there does not read SSL_CERT_FILE; on Linux, the system CA bundle or SSL_CERT_FILE.`,
    };
  }
  if (NETWORK_RE.test(text)) {
    return {
      kind: "network",
      environment: true,
      host,
      subject,
      summary: `terraform init could not fetch ${what}${from}: the host could not be reached from this machine`,
      fix: `Run where ${host || "the host"} can be reached (on the network it is on, through the VPN or the proxy, with HTTPS_PROXY set if one is needed), and run again.`,
    };
  }
  if (VERSION_RE.test(text)) {
    return {
      kind: "version",
      environment: false,
      host,
      subject,
      summary: `terraform init could not satisfy what the configuration asks for${subject ? ` (${subject})` : ""}`,
      fix: `Ask for a version that exists and that the other constraints allow; Terraform's error below says which.`,
    };
  }
  return null;
}

/** The lines a refusal opens with for an init that failed: what, why, and the fix, or init's own words. */
export function initFailureText(described) {
  if (!described) return "";
  return described.environment
    ? `${described.summary}. This is not a defect in the configuration: do not edit it to get past this. ${described.fix}`
    : `${described.summary}. ${described.fix}`;
}
