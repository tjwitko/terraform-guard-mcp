import { existsSync, mkdtempSync, realpathSync, rmSync } from "fs";
import os from "os";
import path from "path";

// Terraform writes the plan file with mode 0644 and puts variable values in it as they are, so what
// keeps it to this user is the folder it is in: a new one for each plan, which mkdtemp makes with mode
// 0700, under TMPDIR. It is removed when the tool call ends, whichever way that is, and when a signal
// ends the server. SIGKILL cannot be caught: after one the folder stays, still open to this user only,
// until the system clears its temporary directory.
//
// One folder at a time, because index.mjs runs one tool call at a time.
let current = null;

const SIGNALS = ["SIGTERM", "SIGINT", "SIGHUP"];

function removeFolder(dir) {
  try {
    // Retried, since a terraform that is being stopped may still be writing into it.
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  } catch (error) {
    console.error(`terraform-guard: could not remove ${dir}, which may hold a plan file: ${error.message}`);
  }
}

/** The repository `dir` is in, or `dir` itself when it is in none: what another tool would scan as the project. */
function projectOf(dir) {
  for (let at = dir; ; at = path.dirname(at)) {
    if (existsSync(path.join(at, ".git"))) return at;
    if (at === path.dirname(at)) return dir;
  }
}

const isInside = (dir, parent) => {
  const rel = path.relative(parent, dir);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
};

/**
 * Makes the folder for one plan of `workingDir` (a real path) and returns its path. Throws an error that
 * says what to change when TMPDIR cannot be used. There is no second choice of place: a plan put
 * somewhere the user did not set would be one they do not know of.
 *
 * `onSignal` runs when a signal ends the server while the folder exists, after the folder is removed. The
 * handlers are there only for that time, so that at any other a signal ends the server as it always did,
 * also during a `terraform init` that blocks it.
 */
export function makePlanFolder(workingDir, onSignal = () => {}) {
  const base = path.resolve(os.tmpdir());
  let dir;
  try {
    // .native, for both: on a disk that ignores the case of letters realpathSync keeps the spelling it was
    // given, and two spellings of one folder would not compare as the same.
    const project = projectOf(realpathSync.native(workingDir));
    if (isInside(realpathSync.native(base), project)) {
      throw new Error(`it is inside the project (${project}), where other tools would read the plan`);
    }
    dir = mkdtempSync(path.join(base, "tfguard-plan-"));
  } catch (error) {
    throw new Error(
      `the temporary directory ${base} cannot be used for the plan file: ${error.message}. ` +
        `Set TMPDIR to an existing directory outside the project that you can write to, and run again.`
    );
  }
  const handler = (signal) => {
    removePlanFolder();
    onSignal(signal);
    // With its handlers gone, the signal does what it does by default, and the exit says which it was.
    process.kill(process.pid, signal);
  };
  current = { dir, handler };
  for (const s of SIGNALS) process.on(s, handler);
  return dir;
}

/** Removes the folder of the plan being made, if there is one. */
export function removePlanFolder() {
  if (!current) return;
  const { dir, handler } = current;
  current = null;
  removeFolder(dir);
  for (const s of SIGNALS) process.off(s, handler);
}
