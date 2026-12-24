'use strict';

/**
 * Where does a path live relative to git? Used by the restore policy
 * (write to an ignored file: restore; to a tracked file: keep the token) and
 * by secrets_render_file (values only in ignored paths or outside a repo).
 */

const fs = require('fs');
const path = require('path');
// child_process is loaded on the first git call: most hook calls never ask git, and loading it costs a few milliseconds.
let spawnSyncLazy = null;
function spawnSync(...args) {
  if (!spawnSyncLazy) spawnSyncLazy = require('child_process').spawnSync;
  return spawnSyncLazy(...args);
}

function existingDir(p) {
  let cur = path.resolve(p);
  for (;;) {
    try {
      if (fs.statSync(cur).isDirectory()) return cur;
    } catch (_) { /* walk up */ }
    const parent = path.dirname(cur);
    if (parent === cur) return cur;
    cur = parent;
  }
}

/**
 * 'ignored' | 'tracked' | 'outside' | 'unknown'
 *   ignored: inside a git work tree and matched by .gitignore
 *   tracked: inside a git work tree and not ignored (could be committed)
 *   outside: not inside any git work tree
 *   unknown: git is not available; callers treat it as 'tracked'
 */
function gitStatusOf(file) {
  const abs = path.resolve(file);
  const dir = existingDir(path.dirname(abs));
  // git from the absolute PATH entries only: this runs inside hooks, whose current folder is the project.
  const exe = require('../exe');
  const git = exe.findProgram('git');
  if (!git) return 'unknown';
  // English messages (to tell "not a repository" from other failures), and no fsmonitor: core.fsmonitor in the
  // repository's own .git/config names a program that git would otherwise run.
  const env = { ...exe.programEnv(), LC_ALL: 'C', LANGUAGE: 'C' };
  // The repository, its configuration and the programs git uses come from the folder alone: GIT_DIR, GIT_CONFIG_COUNT,
  // GIT_EXEC_PATH and the other GIT_* variables of the agent's environment, which the project can set, are not passed on.
  for (const k of Object.keys(env)) if (/^GIT_/i.test(k)) delete env[k];
  const run = (args) => spawnSync(git, ['-c', 'core.fsmonitor=false', '-C', dir, ...args], { encoding: 'utf8', windowsHide: true, env });
  const top = run(['rev-parse', '--show-toplevel']);
  if (top.error) return 'unknown';
  // Only "not a git repository" means outside; any other failure (a repository git refuses to read, such as one owned by
  // someone else) is unknown, which callers treat as tracked.
  if (top.status !== 0) return /not a git repository/i.test(String(top.stderr || '')) ? 'outside' : 'unknown';
  const ign = run(['check-ignore', '-q', '--', abs]);
  if (ign.error) return 'unknown';
  if (ign.status === 0) return 'ignored';
  if (ign.status === 1) return 'tracked';
  return 'unknown';
}

// What the disk answered during the check of one command (withLookups). Null outside of one: every call then asks the disk.
let lookups = null;

/**
 * Run `check` (synchronous) asking the disk once for each path. A command with {} or $f and .. is read again at every depth, and
 * each reading names the same few folders: without this, one harmless find made over a thousand lookups, which took seconds where
 * a lookup is slow (a network home folder, /home on macOS). Nothing is kept for the next command.
 */
function withLookups(check) {
  if (lookups) return check();
  lookups = { exists: new Map(), real: new Map(), missing: new Set(), led: [] };
  try { return check(); } finally { lookups = null; }
}

const isWhole = (p) => path.isAbsolute(p) && path.normalize(p) === p;

/** Whether p, or a folder above it, was found missing. */
function missingAt(p) {
  for (let cur = p; ;) {
    if (lookups.missing.has(cur)) return true;
    const up = path.dirname(cur);
    if (up === cur) return false;
    cur = up;
  }
}

/**
 * Whether this check already found that p, or a folder above it, is not there: then nothing below it is, and the disk is not
 * asked. Also by the other name of a folder: on macOS /home leads to /System/Volumes/Data/home, and what is missing below the first is
 * missing below the second. Only for a whole path without "..", and not on Windows, where a folder that cannot be read may
 * still lead to one that can.
 */
function knownMissing(p) {
  if (!lookups.missing.size || !isWhole(p)) return false;
  return missingAt(p) || lookups.led.some(([dir, real]) => p.startsWith(real + path.sep) && missingAt(dir + p.slice(real.length)));
}

function noteMissing(p) {
  if (process.platform !== 'win32') lookups.missing.add(p);
}

/** dir really is `real`. Only the first few: a folder can hold thousands of links, and each is one more to compare. */
function noteLed(dir, real) {
  if (dir !== real && lookups.led.length < 32 && isWhole(dir) && !dir.endsWith(path.sep)) lookups.led.push([dir, real]);
}

/** fs.existsSync, asked once per path during a check. */
function exists(p) {
  if (!lookups) return fs.existsSync(p);
  let found = lookups.exists.get(p);
  if (found === undefined) {
    found = !knownMissing(p) && fs.existsSync(p);
    lookups.exists.set(p, found);
    if (!found) noteMissing(p);
  }
  return found;
}

/** `realpath(p)`, or null when it fails, asked once per path and resolver during a check. */
function realOf(p, realpath) {
  const ofDisk = realpath === fs.realpathSync || realpath === fs.realpathSync.native; // not one passed in by a test
  const ask = () => {
    if (lookups && ofDisk && knownMissing(p)) return null;
    try {
      const real = realpath(p);
      if (lookups && ofDisk) noteLed(p, real);
      return real;
    } catch (e) {
      if (lookups && ofDisk && e && e.code === 'ENOENT') noteMissing(p);
      return null;
    }
  };
  if (!lookups) return ask();
  let known = lookups.real.get(realpath);
  if (!known) lookups.real.set(realpath, known = new Map());
  let real = known.get(p);
  if (real === undefined) known.set(p, real = ask());
  return real;
}

/**
 * The path a file has, or would have once created: the nearest existing
 * ancestor with its symlinks resolved, then the rest of the path as typed.
 */
function resolveTarget(file, realpath) {
  const abs = path.resolve(file);
  const root = path.parse(abs).root;
  const parts = abs.slice(root.length).split(path.sep).filter(Boolean);
  // Walk down to the first name that does not exist (nothing below it can),
  // then resolve that ancestor once: a long path that does not exist costs one
  // check per existing level, not one realpath per missing one.
  let cur = root;
  let i = 0;
  while (i < parts.length) {
    const next = path.join(cur, parts[i]);
    if (!exists(next)) break;
    cur = next;
    i++;
  }
  const real = realOf(cur, realpath);
  return real === null ? abs : path.join(real, ...parts.slice(i));
}

function realTargetOf(file) {
  return resolveTarget(file, fs.realpathSync);
}

/**
 * Like realTargetOf, but on Windows it uses the native call, which also turns 8.3 short names (JOSPRE~1\AWS~1\CREDEN~1)
 * into the long names the protected-path rules read: a short name of a folder with spaces or accents is not a prefix of its
 * long name. It only adds a candidate path for the rules to check; realTargetOf stays the identity of an approved location.
 * Elsewhere it is the same as realTargetOf. The platform and the resolver can be passed in for tests.
 */
function nativeTargetOf(file, { platform = process.platform, realpath = fs.realpathSync.native } = {}) {
  return platform === 'win32' ? resolveTarget(file, realpath) : realTargetOf(file);
}

/**
 * Every candidate target of a path for the protected-path rules: the realTargetOf result, plus nativeTargetOf on Windows only.
 * Off Windows nativeTargetOf is that same result, so it is not resolved again (one realpath per candidate, as before on Linux
 * and macOS paying for a second identical walk). Windows gets exactly the two targets it always had.
 */
function targetsOf(file, opts = {}) {
  const real = realTargetOf(file);
  return (opts.platform || process.platform) === 'win32' ? [real, nativeTargetOf(file, opts)] : [real];
}

/**
 * Write a file atomically with mode 0600 (best effort on Windows). The temporary file has an unpredictable name and is created
 * with O_EXCL, so a file that somebody else planted under any name is never opened (it would keep its owner and access list
 * through the rename); the rename then replaces the target in one step.
 */
function writeFileAtomic(file, data, mode = 0o600) {
  const tmp = path.join(path.dirname(file), '.' + path.basename(file) + '.' + process.pid + '.' + require('crypto').randomBytes(8).toString('hex') + '.zn-tmp');
  const fd = fs.openSync(tmp, 'wx', mode);
  try {
    try { fs.writeFileSync(fd, data); } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch (_) { /* best effort */ }
    throw e;
  }
}

module.exports = { exists, realOf, gitStatusOf, withLookups, realTargetOf, nativeTargetOf, targetsOf, writeFileAtomic };
