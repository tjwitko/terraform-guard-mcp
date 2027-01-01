import { randomUUID } from "crypto";
import { chmodSync, lstatSync, mkdirSync, writeFileSync, readFileSync, readdirSync, renameSync, rmSync, existsSync } from "fs";
import path from "path";

// This file is the enforcement-critical piece of the whole server: terraform_apply can ONLY
// apply a plan file it looks up here by id, never one passed to it directly. That's what makes
// "block insecure applies" a real guarantee rather than an advisory check the LLM could route
// around by re-planning and applying without asking for another scan.
//
// Same base-directory convention as local-delegate-mcp's ledger — ~/Library/Application
// Support/<server-name>/ — not repo-relative or /tmp, so an approved-but-unapplied plan
// survives independently of any one working directory and is never accidentally git-tracked.
//
// Null without a HOME: there is then no place that is this user's own, and a plan can hold secret values.
const STORE_DIR = process.env.HOME
  ? path.join(process.env.HOME, "Library", "Application Support", "terraform-guard-mcp", "plans")
  : null;

const DEFAULT_TTL_SECONDS = 15 * 60;

function ttlSeconds() {
  const raw = Number(process.env.TF_PLAN_TTL_SECONDS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_TTL_SECONDS;
}

// The form randomUUID gives, and the whole of it. An id becomes part of a path and comes from the caller, so
// one in any other form is refused before anything is looked at, here as well as in the tool's input.
export const PLAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const isPlanId = (id) => typeof id === "string" && PLAN_ID.test(id);

// What storePlan makes: a folder and two files. A link in the place of one is not an entry.
const isOwnFolder = (p) => lstatSync(p, { throwIfNoEntry: false })?.isDirectory() === true;
const isOwnFile = (p) => lstatSync(p, { throwIfNoEntry: false })?.isFile() === true;

function entryDir(planId) {
  return path.join(STORE_DIR, planId);
}

// Folders 0700 and files 0600, whatever the umask, and also those that are there already. Changing the mode
// of what another account owns is an error, so a store that is not this user's is not used either.
function keepPrivate() {
  chmodSync(STORE_DIR, 0o700);
  for (const entry of readdirSync(STORE_DIR, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    try {
      chmodSync(entryDir(entry.name), 0o700);
      for (const file of readdirSync(entryDir(entry.name), { withFileTypes: true })) {
        if (file.isFile()) chmodSync(path.join(entryDir(entry.name), file.name), 0o600);
      }
    } catch (error) {
      // Another server uses the same store, and applied or expired this entry meanwhile.
      if (error.code !== "ENOENT") throw error;
    }
  }
}

// On-disk, not in-memory: an MCP stdio server isn't guaranteed to stay alive across an entire
// client session, and losing an approved-but-unapplied plan on a restart would silently force a
// confusing re-plan, not just be an inconvenience.
//
// No background timer — a lazy sweep (delete anything expired) runs at the start of every
// store()/lookup() call instead, matching both sibling servers, neither of which runs one.
function sweepExpired() {
  if (!STORE_DIR || !existsSync(STORE_DIR)) return;
  keepPrivate();
  const now = Date.now();
  for (const id of readdirSync(STORE_DIR)) {
    const metaPath = path.join(entryDir(id), "meta.json");
    if (!existsSync(metaPath)) continue;
    try {
      const meta = JSON.parse(readFileSync(metaPath, "utf8"));
      if (new Date(meta.expiresAt).getTime() <= now) {
        rmSync(entryDir(id), { recursive: true, force: true });
      }
    } catch {
      // an unreadable meta.json means this entry is unusable either way — remove it rather
      // than leaving an orphaned directory that sweepExpired trips over on every future call
      rmSync(entryDir(id), { recursive: true, force: true });
    }
  }
}

// Throws when the plan cannot be kept where only this user can read it. There is no second place.
export function storePlan({ planFilePath, workingDir, resourceSummary }) {
  if (!STORE_DIR) {
    throw new Error("HOME is not set, and approved plans are kept only in a folder of the user's own, under HOME");
  }
  mkdirSync(STORE_DIR, { recursive: true, mode: 0o700 });
  sweepExpired();

  const planId = randomUUID();
  const dir = entryDir(planId);
  mkdirSync(dir, { mode: 0o700 });

  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + ttlSeconds() * 1000);

  // Written, not copied: a copy takes the mode of the original, and terraform's is 0644.
  const own = { mode: 0o600, flag: "wx" };
  const meta = {
    planId,
    workingDir,
    createdAt: createdAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
    resourceSummary,
  };
  try {
    writeFileSync(path.join(dir, "plan.tfplan"), readFileSync(planFilePath), own);
    // Renamed into place whole: another server's sweep removes an entry whose meta.json it cannot parse, and
    // one half written is that.
    writeFileSync(path.join(dir, "meta.json.part"), JSON.stringify(meta, null, 2), own);
    renameSync(path.join(dir, "meta.json.part"), path.join(dir, "meta.json"));
  } catch (error) {
    rmSync(dir, { recursive: true, force: true }); // half an entry has no meta.json, and no sweep would find it
    throw error;
  }

  return meta;
}

// Returns { meta, planFilePath } or null if the id isn't one, doesn't exist, is expired, or was already
// consumed. Does NOT delete the entry — that's consumePlan()'s job, called only after apply
// actually runs, so a lookup alone (e.g. for a future "inspect this plan" tool) stays read-only.
export function lookupPlan(planId) {
  if (!STORE_DIR || !isPlanId(planId)) return null;
  sweepExpired();
  const dir = entryDir(planId);
  const metaPath = path.join(dir, "meta.json");
  const planFilePath = path.join(dir, "plan.tfplan");
  if (!isOwnFolder(dir) || !isOwnFile(metaPath) || !isOwnFile(planFilePath)) return null;

  const meta = JSON.parse(readFileSync(metaPath, "utf8"));
  if (new Date(meta.expiresAt).getTime() <= Date.now()) {
    rmSync(dir, { recursive: true, force: true });
    return null;
  }
  return { meta, planFilePath };
}

// Single-use: called after terraform_apply resolves (success OR failure) so a plan_id can never
// be replayed, regardless of how much TTL remained.
export function consumePlan(planId) {
  if (!STORE_DIR || !isPlanId(planId)) return;
  rmSync(entryDir(planId), { recursive: true, force: true });
}
