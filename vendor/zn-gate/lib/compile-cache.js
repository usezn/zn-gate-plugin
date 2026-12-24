'use strict';

/**
 * Node's compile cache for the hook process (Node >= 22.1).
 *
 * A hook is a fresh process on every tool call, so most of its own time goes
 * to compiling the same JavaScript again. module.enableCompileCache() keeps
 * the compiled code on disk and reuses it, which makes the second and later
 * calls start faster.
 *
 * The cache holds code that runs inside every hook, and Node.js runs a cached
 * entry instead of the source it was asked to compile: the hash check of the
 * hook launcher reads the source, not the cache. So the cache is only used
 * where nothing but this user can have written it:
 *  - the folder is ~/.zn/cache/compile in the home of the account that runs
 *    the hook (from the system's user database), never one named by the
 *    environment (ZN_HOME, HOME, NODE_COMPILE_CACHE), which the project the
 *    agent works in can set;
 *  - ~/.zn belongs to this user and no one else can write to it, and the
 *    cache and compile folders are owner-only (0700): every folder inside
 *    the cache must belong to this user, be a real folder and not be
 *    writable by others.
 * If any of that does not hold, the cache is skipped and the hook runs
 * exactly as before. Any failure is silent; the cache is never required.
 * Set ZN_NO_COMPILE_CACHE=1 to turn it off.
 */

const fs = require('fs');
const path = require('path');

/** The cache folder: ~/.zn/cache/compile in the account's own home, or null when that home cannot be read. `zn` (tests only) is that ~/.zn. */
function cacheRoot(zn = require('./user-home').userHome()) {
  return typeof zn === 'string' && zn ? path.join(path.resolve(zn), 'cache', 'compile') : null;
}

/* True when `dir` is a real directory owned by the current user that no one else can write to (ownerOnly: that no one else can
 * read, enter or write either, 0700). */
function isPrivateDir(dir, ownerOnly = true) {
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) return false;
  if (process.platform === 'win32') return true; // the profile's ACLs apply; there is no uid/mode to check
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return false;
  return (st.mode & (ownerOnly ? 0o077 : 0o022)) === 0;
}

/* True when every entry of the cache folder (Node.js keeps one folder per Node.js version in it) is a real folder of this user that no
 * one else can write to. Entries are not followed: a link, a file or a foreign folder makes the whole cache untrusted. */
function entriesPrivate(dir) {
  if (process.platform === 'win32') return true;
  for (const name of fs.readdirSync(dir)) {
    if (!isPrivateDir(path.join(dir, name), false)) return false;
  }
  return true;
}

/** Make the directory (and its parent, inside an existing ~/.zn) private to this user. Returns its path or null. ~/.zn itself is
 * never created here: a hook started before zn-gate set up the account runs without the cache. */
function prepare(dir) {
  const home = path.dirname(path.dirname(dir));
  for (const d of [home, path.dirname(dir), dir]) {
    if (d !== home) {
      try {
        fs.mkdirSync(d, { mode: 0o700 });
      } catch (err) {
        if (!err || err.code !== 'EEXIST') return null;
      }
    }
    // A directory we did not just create must already be ours: ~/.zn closed to writes by others, the cache folders owner-only.
    if (!isPrivateDir(d, d !== home)) return null;
  }
  return entriesPrivate(dir) ? dir : null;
}

/** Enable the cache when it is safe to. Returns the directory in use, or null. `zn` (tests only): the ~/.zn to use. */
function enable(env = process.env, zn = undefined) {
  try {
    if (env.ZN_NO_COMPILE_CACHE) return null;
    const mod = require('module');
    if (typeof mod.enableCompileCache !== 'function') return null;
    const root = cacheRoot(zn);
    const dir = root && prepare(root);
    if (!dir) return null;
    const r = mod.enableCompileCache(dir);
    return r && r.directory ? r.directory : null;
  } catch (_) {
    return null;
  }
}

module.exports = { enable, cacheRoot, isPrivateDir };
