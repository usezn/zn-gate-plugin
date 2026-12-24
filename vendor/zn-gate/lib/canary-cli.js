'use strict';

/**
 * zn-gate canary create [--path FILE]   write a file of fake credentials and remember it
 * zn-gate canary status                 say whether the file and the check are in place
 * zn-gate canary remove                 delete the canary file and forget it
 *
 * The file (default ~/zn-canary/credentials.env) holds obviously fake keys. It is only watched when
 * {"hooks": {"canaryCredentials": true}} is set in ~/.zn/config.json (see lib/canary.js); creating the file does not
 * change that file, because an agent must never be able to switch the check off or on by editing it. For the same reason
 * these commands refuse to run from an AI agent (see run).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const stats = require('./stats');
const canary = require('./canary');
const { writeFileAtomic } = require('./safe-write');
const { readRegularText } = require('./read-regular');

const USAGE = 'usage: zn-gate canary create [--path FILE] | zn-gate canary status | zn-gate canary remove\n';

function homeOf(io) {
  if (io.home) return io.home;
  const own = stats.userHome();
  return own ? path.dirname(own) : os.homedir();
}

function create(args, io) {
  let target = path.join(homeOf(io), 'zn-canary', 'credentials.env');
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--path' && args[i + 1]) target = path.resolve(args[++i]);
    else if (args[i].startsWith('--path=') && args[i].length > 7) target = path.resolve(args[i].slice(7));
    else { io.stderr.write('zn-gate canary: unknown argument "' + String(args[i]).replace(/[^\x20-\x7e]/g, '?').slice(0, 40) + '".\n' + USAGE); return 2; }
  }
  if (!/canary/i.test(canary.tailOf(target))) {
    io.stderr.write('zn-gate canary: the file name or its folder must contain "canary", so a normal file is never mistaken for it.\n');
    return 2;
  }
  const dir = canary.dirFor(io.home);
  const reg = canary.readRegistry(dir);
  if (reg && !reg.invalid) {
    io.stderr.write('zn-gate canary: a canary file is already set up. Run "zn-gate canary remove" first to make a new one.\n');
    return 2;
  }
  if (fs.existsSync(target)) {
    io.stderr.write('zn-gate canary: ' + target + ' already exists, so nothing was written. Choose another --path.\n');
    return 2;
  }
  const v = canary.newValues();
  // Folders that do not exist yet and that create makes, deepest first: remove deletes them again when they are left empty.
  const madeDirs = [];
  for (let d = path.dirname(target); !fs.existsSync(d) && path.dirname(d) !== d; d = path.dirname(d)) madeDirs.push(d);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  writeFileAtomic(target, canary.canaryText(v), { mode: 0o600 });
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileAtomic(canary.registryFile(dir), canary.registryText(target, v, madeDirs), { mode: 0o600, replaceSpecial: true });
  io.stdout.write('Canary file written: ' + target + '\n');
  io.stdout.write('Every value in it is fake. To watch it, add "canaryCredentials": true under "hooks" in ~/.zn/config.json.\n');
  return 0;
}

function status(io) {
  const reg = canary.readRegistry(canary.dirFor(io.home));
  if (!reg) {
    io.stdout.write('No canary file is set up. Create one with: zn-gate canary create\n');
    return 0;
  }
  if (reg.invalid) {
    io.stdout.write('The canary record cannot be read, so no canary is being watched. Run "zn-gate canary remove", then "zn-gate canary create".\n');
    return 1;
  }
  const mode = canary.stateOf(canary.dirFor(io.home), reg);
  const f = reg.files && reg.files[0];
  if (!f || typeof f.path !== 'string') {
    io.stdout.write('The canary record cannot be read, so no canary is being watched. Run "zn-gate canary remove", then "zn-gate canary create".\n');
    return 1;
  }
  io.stdout.write('Canary file: ' + f.path + (fs.existsSync(f.path) ? '' : ' (missing)') + '\n');
  const check = mode.mode === 'off' ? 'off (set "canaryCredentials": true under "hooks" in ~/.zn/config.json)'
    : mode.broken ? 'on, asks (the config file cannot be read; fix ~/.zn/config.json)'
      : mode.mode === 'ask' ? 'on, asks' : 'on, blocks';
  io.stdout.write('Check: ' + check + '\n');
  return 0;
}

/** 'removed', 'gone' or 'replaced' (a different file now sits there: never deleted) or 'failed' (the delete did not work). */
function removeCanaryFile(file, values) {
  let st;
  try {
    st = fs.lstatSync(file);
  } catch (e) {
    return e && e.code === 'ENOENT' ? 'gone' : 'failed';
  }
  let ours = false;
  if (st.isFile() && !st.isSymbolicLink()) {
    try {
      const text = readRegularText(file);
      ours = values.length > 0 && values.every((v) => text.includes(v));
    } catch (_) { ours = false; }
  }
  if (!ours) return 'replaced';
  try {
    fs.unlinkSync(file);
    return 'removed';
  } catch (e) {
    return e && e.code === 'ENOENT' ? 'gone' : 'failed';
  }
}

/* The folders `canary create` made, deleted again only if they are empty (rmdir never removes anything else). The record can
   be edited by hand, so a folder counts only if it is above the canary file, below its own parent chain, and has a name. */
function removeMadeDirs(f) {
  if (!Array.isArray(f.madeDirs)) return;
  const home = path.dirname(path.resolve(f.path));
  for (const d of f.madeDirs.slice(0, 16)) {
    if (typeof d !== 'string') continue;
    const dir = path.resolve(d);
    const rel = path.relative(dir, home);
    if (rel.startsWith('..') || path.isAbsolute(rel)) continue; // not the file's folder or one above it
    try { fs.rmdirSync(dir); } catch (_) { break; } // not empty (or gone): leave it, and keep the ones above it
  }
}

function remove(io) {
  const dir = canary.dirFor(io.home);
  const reg = canary.readRegistry(dir);
  if (!reg) {
    io.stdout.write('No canary file is set up.\n');
    return 0;
  }
  if (!reg.invalid) {
    for (const f of reg.files) {
      const r = removeCanaryFile(f.path, reg.values);
      if (r === 'failed') {
        io.stderr.write('zn-gate canary: could not delete ' + f.path + '. The record was kept; fix the permissions and run "zn-gate canary remove" again.\n');
        return 1;
      }
      if (r === 'replaced') io.stdout.write('Left ' + f.path + ' alone: it is no longer the canary file zn created.\n');
      else removeMadeDirs(f);
    }
  }
  try {
    fs.unlinkSync(canary.registryFile(dir));
  } catch (e) {
    if (!e || e.code !== 'ENOENT') {
      io.stderr.write('zn-gate canary: could not delete the canary record. Delete ' + canary.registryFile(dir) + ' by hand.\n');
      return 1;
    }
  }
  io.stdout.write('Canary file removed.\n');
  return 0;
}

function run(args, io = {}) {
  const o = { stdout: process.stdout, stderr: process.stderr, ...io };
  const [sub, ...rest] = args;
  // Only the person may set up, inspect or remove the canary: an agent that ran remove would switch the trap off, status
  // would tell it where the file is, and create after remove would let it choose the path. The hook refuses these
  // commands too (lib/hooks/policy.js, adminCommand); this is the second line, with the same detection as the vault.
  if (sub === 'create' || sub === 'status' || sub === 'remove') {
    const agent = require('./broker/tty').agentDetected(o.env || process.env, o);
    if (agent) {
      o.stderr.write('zn-gate canary: ' + require('./messages').agentRefusal('zn-gate canary ' + sub, agent) + '\n');
      return 1;
    }
  }
  if (sub === 'create') return create(rest, o);
  if (sub === 'status' && !rest.length) return status(o);
  if (sub === 'remove' && !rest.length) return remove(o);
  o.stderr.write(USAGE);
  return 2;
}

module.exports = { run };
