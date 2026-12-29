'use strict';

/**
 * In the process of a hook, no file call reaches another computer.
 *
 * The checks judge such a path by its name (leadsFar in ../broker/files.js) and do not look it up. This is the net under them: a file
 * call that forgot to ask fails here as a file that may not be read, and a program is not started in such a folder, before the system opens
 * a connection. The shares the user works in (farPath) stay open. The hook installs it first thing (main in runner.js).
 */

const fs = require('fs');
const path = require('path');
const { fileURLToPath } = require('url');
const { farPath, lookAt, keepFar } = require('../broker/files');
const { checkPrograms } = require('../programs');

// Every function of fs that takes a path first. Each one is guarded in its three forms: fs.x, fs.xSync and fs.promises.x.
const ONE_PATH = ['access', 'appendFile', 'chmod', 'chown', 'createReadStream', 'createWriteStream', 'exists', 'glob', 'lchmod', 'lchown', 'lstat', 'lutimes', 'mkdir', 'mkdtemp', 'mkdtempDisposable',
  'open', 'openAsBlob', 'opendir', 'readdir', 'readFile', 'readlink', 'realpath', 'rm', 'rmdir', 'stat', 'statfs', 'truncate', 'unlink', 'unwatchFile', 'utimes', 'watch',
  'watchFile', 'writeFile'];
const TWO_PATHS = ['copyFile', 'cp', 'link', 'rename', 'symlink'];
// These work on the name itself: a link that leads to another computer can be read, moved or removed without going there.
const ON_THE_NAME = new Set(['lchmod', 'lchown', 'lstat', 'lutimes', 'readlink', 'rename', 'rm', 'rmdir', 'symlink', 'unlink']);

function refusal() {
  const err = new Error('zn does not look up a path on another computer, or on a drive that can be one, before the call is approved');
  err.code = 'EACCES';
  return err;
}

// zn's own files, which every hook loads: they are where zn was installed, so they are not asked about.
const OWN = path.resolve(__dirname, '..', '..') + path.sep;

let asking = false; // lookAt reads the links of this computer through the guarded calls

const isFar = (p, onTheName) => seen(p, onTheName) === 'far';

/** What the guard has seen of the path of a call: 'far', 'missing' (there is no such name) or null. */
function seen(p, onTheName) {
  if (p instanceof URL) try { p = fileURLToPath(p); } catch (_) { return null; } // not a file: the call itself says so
  if (Buffer.isBuffer(p)) p = p.toString();
  if (typeof p !== 'string' || p === '' || (p.startsWith(OWN) && !p.includes('..'))) return null;
  if (farPath(p)) return 'far';
  if (asking) return null;
  asking = true;
  try {
    return lookAt(onTheName ? path.dirname(p) : p);
  } catch (_) {
    return null; // the current folder is gone: a name inside it leads nowhere
  } finally { asking = false; }
}

function guarded(real, name, paths) {
  const onTheName = ON_THE_NAME.has(name.replace(/Sync$/, ''));
  const asks = name === 'existsSync' || name === 'statSync'; // the two that only ask whether a name is there: not asked twice
  const f = function (...args) {
    if (asks) {
      const what = seen(args[0], false);
      if (what === null) return real.apply(this, args);
      if (name === 'existsSync') return false;
      if (what === 'far') throw refusal();
      return args[1] && args[1].throwIfNoEntry === false ? undefined : real.apply(this, args); // the real call makes the error
    }
    if (!args.slice(0, paths).some((p) => isFar(p, onTheName))) return real.apply(this, args);
    const back = args[args.length - 1];
    if (typeof back !== 'function' || /Sync$/.test(name)) throw refusal();
    process.nextTick(back, name === 'exists' ? false : refusal());
    return undefined;
  };
  Object.assign(f, real);
  if (typeof real.native === 'function') f.native = guarded(real.native, name, paths);
  return f;
}

function guardFiles(undo) {
  const put = (on, name, f) => { const old = on[name]; on[name] = f; undo.push(() => { on[name] = old; }); };
  for (const [names, paths] of [[ONE_PATH, 1], [TWO_PATHS, 2]]) {
    for (const name of names) {
      for (const n of [name, name + 'Sync']) if (typeof fs[n] === 'function') put(fs, n, guarded(fs[n], n, paths));
    }
  }
  // No hook uses the promises, and loading them takes time: they are guarded when they are first asked for.
  const lazy = Object.getOwnPropertyDescriptor(fs, 'promises');
  let ready = false;
  Object.defineProperty(fs, 'promises', { ...lazy, get() {
    const all = lazy.get.call(fs);
    if (!ready) { ready = true; guardPromises(all, put); }
    return all;
  } });
  undo.push(() => Object.defineProperty(fs, 'promises', lazy));
}

function guardPromises(all, put) {
  for (const [names, paths] of [[ONE_PATH, 1], [TWO_PATHS, 2]]) {
    for (const name of names.filter((n) => typeof all[n] === 'function')) {
      const real = all[name];
      const onTheName = ON_THE_NAME.has(name);
      put(all, name, async function (...args) {
        if (args.slice(0, paths).some((p) => isFar(p, onTheName))) throw refusal();
        return real.apply(this, args);
      });
    }
  }
}

/** A program that is on another computer, starts there, or is told to work on a path there is not started. */
function refusedProgram(name, args) {
  const list = Array.isArray(args[1]) ? args[1] : [];
  const opts = args.find((a) => a && typeof a === 'object' && !Array.isArray(a)) || {};
  if (![args[0], opts.cwd].some((p) => isFar(p, false)) && !list.some((a) => typeof a === 'string' && farPath(a))) return null;
  if (name !== 'spawnSync') throw refusal();
  return { pid: 0, output: null, stdout: null, stderr: null, status: null, signal: null, error: refusal() };
}

let installed = false;

/** Puts the guard in place, once per process. Returns what takes it away again (for tests). */
function installFarGuard() {
  if (installed) return () => {};
  installed = true;
  const undo = [];
  keepFar(true);
  guardFiles(undo);
  checkPrograms(refusedProgram);
  return () => {
    checkPrograms(null);
    for (const f of undo.reverse()) f();
    keepFar(false);
    installed = false;
  };
}

module.exports = { installFarGuard, ONE_PATH, TWO_PATHS };
