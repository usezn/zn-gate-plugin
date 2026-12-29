'use strict';

/**
 * Where does a path live relative to git? Used by the restore policy
 * (write to an ignored file: restore; to a tracked file: keep the token) and
 * by secrets_render_file (values only in ignored paths or outside a repo).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('../programs');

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
 *   unknown: git is not available, or the file is on another computer; callers treat it as 'tracked'
 */
function gitStatusOf(file) {
  const abs = path.resolve(file);
  if (leadsFar(abs) !== null) return 'unknown'; // git is not started in a folder of another computer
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

// Another computer (//host/share), a device (\\.\name) or a folder that is mounted when it is looked at (/net/host): looking such a path up
// could open a connection, and on Windows send the user's sign-in to that computer, before anybody has approved the command.
const MAYBE_FAR_RE = /^[\\/](?:[\\/]|(?:system|net|network|afs)[\\/])/i; // asked first, as it is about nearly every path
const FAR_RE = /^(?:\/{2}|(?:\/System\/Volumes\/Data)?\/(?:net|network|afs)\/)/i;
const SHARE_RE = /^\/{2}[^/]+\/+[^/]+|^(?:\/System\/Volumes\/Data)?\/(?:net|network|afs)\/+[^/]+/i;
// A drive, a mounted disk or the Windows folder of this computer in its long form, and the names of this computer itself. With a .. in it
// such a path can leave the disk it starts on (\\.\C:\..\UNC\host), so it is then a far one.
const LOCAL_RE = /^\/{2}(?:[?.]\/(?:[A-Za-z]:(?:\/|$)|Volume\{|GLOBALROOT\/SystemRoot(?:\/|$))|(?:localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:\/|$))/i;
// The share, or the Windows folder, that a Windows device path names. Its first names tell nothing by themselves (\\?\UNC\host, \\?\GLOBALROOT).
const DEVICE_ROOT_RE = /^\\\\[?.]\\(?:UNC\\[^\\]+\\[^\\]+|GLOBALROOT\\SystemRoot)(?=\\|$)/i;
const UP_RE = /(?:^|\/)\.\.(?:\/|$)/;
const spelled = (p) => String(p).replace(/\\/g, '/').replace(/^\/{2}[?.]\/+UNC\/+/i, '//');
const shareOf = (p) => (SHARE_RE.exec(spelled(p)) || [''])[0].replace(/\/+/g, '/').toLowerCase();

// The folders the agent said the session works in (nearTo). They may be on a share, which is open already.
let near = [];
/*
 * The folders of this computer already seen to be real ones (not links), kept for the whole life of a hook process (keepFar): each file call
 * of a hook asks about every folder above the file, and they are nearly always the same few. A name that is not there, a link and a file are
 * asked about again each time, as a new link in their place is an everyday event. Turning a folder into a link in the milliseconds a hook
 * runs takes a program of the same user that waits for it. Asking again would not stop that one: it can do it between the look and the
 * use of the path, and open the connection itself. The name of a path is judged at every call, so nearTo changes nothing of what is kept here.
 */
let kept = null;
let chains = null; // of those, the ones with only real folders above them: a name in one is the only thing left to ask about
function nearTo(dirs) {
  near = dirs.filter((d) => typeof d === 'string' && d !== '');
  drives = null;
}
function keepFar(on) { kept = on ? new Set() : null; chains = on ? new Set() : null; }

/** The folders whose share is looked up as before: the session's (without one, the folder this process runs in), the home folder of the
 *  account (HOME can be set by a project) and the one zn is installed in. */
function ownFolders() {
  const own = [...near, __dirname];
  try { own.push(require('../user-home').userHome()); } catch (_) { /* no account record */ }
  if (!near.length) try { own.push(process.cwd()); } catch (_) { /* the folder is gone */ }
  return own;
}

/*
 * Windows: a drive letter can stand for a folder of another computer (Z: on a server that is off), and looking anything up there then holds
 * the hook until the system gives up. Whether a letter is such a drive cannot be asked without that risk, so only the drives of Windows, of
 * this Node.js and of the folders above are looked up, each taken from the system or the session and none from a variable, which a project can
 * set for the agent. Another disk of this computer is judged by its name too.
 */
const DRIVE_RE = /^(?:[\\/]{2}[?.][\\/])?([A-Za-z]):/;
let drives = null;
let system = null; // where Windows is: it does not move while a process runs, so it is asked once
function systemFolder() {
  if (system === null) try { system = fs.realpathSync.native('\\\\?\\GLOBALROOT\\SystemRoot\\System32'); } catch (_) { system = 'C:'; } // the system does not say
  return system;
}
function otherDrive(p, own) {
  const d = DRIVE_RE.exec(p);
  if (!d) return false;
  if (!own) {
    if (!drives) {
      const letters = [process.execPath, systemFolder(), ...ownFolders()].map((f) => DRIVE_RE.exec(f || ''));
      drives = new Set(letters.filter(Boolean).map((m) => m[1].toLowerCase()));
    }
    own = drives;
  }
  return !own.has(d[1].toLowerCase());
}

/** What to call the place of a far path in a message. */
function farPlace(p) {
  const d = DRIVE_RE.exec(p);
  return d ? 'drive ' + d[1].toUpperCase() + ': (it can be a folder of another computer)' : 'another computer';
}

/** Whether zn does not look `p` up on the disk. `mine`: more folders of the user. */
function farPath(p, mine = []) {
  if (process.platform === 'win32' && otherDrive(p)) return !mine.some((m) => m && String(m).slice(0, 2).toLowerCase() === String(p).slice(0, 2).toLowerCase());
  if (!MAYBE_FAR_RE.test(p)) return false;
  const s = spelled(p);
  if (!FAR_RE.test(s) || (LOCAL_RE.test(s) && !UP_RE.test(s))) return false;
  const share = shareOf(s);
  if (!share) return true;
  if (s.startsWith('//') && share.startsWith('/' + os.hostname().toLowerCase() + '/')) return false;
  return ![...mine, ...ownFolders()].some((m) => m && shareOf(m) === share);
}

const NOT_THERE = Symbol('not there');

/*
 * A ".." after a name. Windows takes it off the text of a path. Every other system goes to the folder that name really is, and up from there:
 * with s a link to /other/deep, s/../x is /other/x, and the text says x. The same holds for the text of a link. path.resolve goes by the text
 * on every system, and so did Node's own fs.realpathSync up to Node.js 25 (from 26 on it does so on Windows only). Where the two differ both
 * places are judged: a tool can work the path out by the text before it opens it. textPath gives the place by the text on every Node.js.
 */
const BY_TEXT = process.platform === 'win32';
const DOTS_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;
function upAfterName(text) {
  if (BY_TEXT || !text.includes('..')) return false;
  let named = false;
  for (const seg of text.split('/')) {
    if (seg === '..') { if (named) return true; } else if (seg !== '' && seg !== '.') named = true;
  }
  return false;
}
let upLinks = false; // whether this process has read a link with such a text: then the system is asked too where a path leads (targetsOf)
let sawUpLink = false; // the same, and never set back (realTargetOf sets upLinks back for a moment)
const TEXT_LINKS_MAX = 255;

/**
 * The real path of `p` with each ".." taken off the text, in the path and in every link: what fs.realpathSync gave on every system up to
 * Node.js 25. The two only differ over a link with a ".." after a name, so Node's own is asked until one was read (realOf follows the
 * links of a path before it asks). Then the system is not asked whether a link leads anywhere: the file can be at the place by the text and
 * not at the one the system finds. Throws when there is nothing at the place by the text, unless `missing`: then it is that place.
 */
function textPath(p, missing = false) {
  if (BY_TEXT || !sawUpLink) return fs.realpathSync(path.resolve(p));
  let rest = path.resolve(p).split('/').filter(Boolean);
  let cur = '/';
  let links = 0;
  while (rest.length) {
    const next = path.join(cur, rest.shift());
    let own;
    try { own = fs.lstatSync(next); } catch (e) { if (missing === true && e.code === 'ENOENT') return path.join(next, ...rest); throw e; }
    if (!own.isSymbolicLink()) { cur = next; continue; }
    if (++links > TEXT_LINKS_MAX) throw Object.assign(new Error('ELOOP: too many symbolic links encountered, realpath'), { code: 'ELOOP', path: p });
    rest = path.resolve(cur, fs.readlinkSync(next)).split('/').filter(Boolean).concat(rest);
    cur = '/';
  }
  return cur;
}

/** fs.realpathSync as the system does it. Only for a path that does not lead far. On Windows, Node's own version: the native one also changes short names. */
function realPath(p) {
  return BY_TEXT ? fs.realpathSync(p) : fs.realpathSync.native(p);
}

/** follow, for a text with a ".." after a name: each name is followed, and ".." goes up from the real place of what is before it. */
function followUp(text, base, steps) {
  const parts = text.split('/');
  let cur = path.isAbsolute(text) ? '/' : base;
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === '' || parts[i] === '.') continue;
    if (parts[i] === '..') {
      try { cur = path.dirname(realPath(cur)); } catch (_) { return null; } // it cannot be entered: the system says so when it is used
      continue;
    }
    cur = path.join(cur, parts[i]);
    // Only the new name: the folder it is in was followed just before, and following it again would use up the links a path may have.
    let far = lookups ? lookups.far.get(cur) : undefined;
    if (far === undefined) {
      far = kept && kept.has(cur) ? null : linkedFar(cur, steps);
      if (lookups) lookups.far.set(cur, far);
    }
    if (far === NOT_THERE) return far;
    if (far !== null) return path.join(far, ...parts.slice(i + 1));
  }
  return null;
}

/** follow, for a path as it was typed. With a ".." in it, NOT_THERE is left for the system to say. */
function followTyped(p, steps) {
  const text = String(p);
  let far = follow(text, steps);
  if (upAfterName(text) && (far === null || far === NOT_THERE)) far = followUp(text, process.cwd(), steps);
  return far === NOT_THERE && DOTS_RE.test(text) ? null : far;
}

/**
 * Where the link `p` leads when that is a far path, NOT_THERE when there is no such name, or null. The folder `p` is in has been followed already.
 * A link that seems to lead nowhere is null too: only the system says that something is not there behind a link.
 */
function linkedFar(p, steps) {
  if (farPath(p)) return p;
  let to;
  try {
    const own = fs.lstatSync(p, { throwIfNoEntry: false });
    if (!own) return NOT_THERE;
    if (!own.isSymbolicLink()) {
      if (kept && own.isDirectory()) kept.add(p);
      return null;
    }
  } catch (_) { return null; }
  try { to = fs.readlinkSync(p); } catch (_) { return p; } // a link nobody can read: not looked up
  if (farPath(to)) return to;
  if (steps.left-- <= 0) return p; // too many links to follow: not looked up
  let dir = path.dirname(p);
  if (!path.isAbsolute(to)) try { dir = realPath(dir); } catch (_) { /* taken as written */ }
  let far = follow(path.resolve(dir, to), steps);
  if (upAfterName(to)) {
    upLinks = sawUpLink = true;
    if (far === null || far === NOT_THERE) far = followUp(to, dir, steps);
  }
  return far === NOT_THERE ? null : far;
}

/**
 * The far path that `p` is, or leads to through a link in any of its folders, or null. Nothing is asked of another computer: each link is
 * read by itself before anything behind it is.
 */
function leadsFar(p) {
  const far = followTyped(p, { left: 40 });
  return far === NOT_THERE ? null : far;
}

/**
 * leadsFar in one word: 'far', 'missing' when the disk has just said that there is no such name, or null. A path that goes over a link or
 * has a ".." in it is never 'missing': the system then says it itself.
 */
function lookAt(p) {
  const far = followTyped(p, { left: 40 });
  if (far === NOT_THERE) return lookups ? null : 'missing'; // during a check it can be an earlier answer
  return far === null ? null : 'far';
}

/** leadsFar, or NOT_THERE when `p` does not exist. In a Windows device path the links are looked for below the place it names (DEVICE_ROOT_RE). */
function follow(p, steps) {
  const abs = path.resolve(p);
  if (farPath(abs)) return abs;
  const known = lookups ? lookups.far : null;
  if (known) {
    const before = known.get(abs);
    if (before !== undefined) return before;
    const last = abs.lastIndexOf(path.sep);
    const above = known.get(abs.slice(0, last));
    if (above === NOT_THERE) return above;
    if (above === null) { // the folder was followed already: only the last name is new
      const far = knownMissing(abs) ? NOT_THERE : linkedFar(abs, steps);
      known.set(abs, far);
      return far;
    }
  }
  if (chains && !known && chains.has(path.dirname(abs))) return linkedFar(abs, steps);
  const device = process.platform === 'win32' ? DEVICE_ROOT_RE.exec(abs) : null;
  const root = device ? device[0] : path.parse(abs).root;
  const parts = abs.slice(root.length).split(path.sep).filter(Boolean);
  let cur = root;
  let real = chains !== null;
  for (let i = 0; i < parts.length; i++) {
    cur = cur.endsWith(path.sep) ? cur + parts[i] : cur + path.sep + parts[i];
    let far = known ? known.get(cur) : undefined;
    if (far === undefined && kept && kept.has(cur)) far = null;
    else if (far === undefined) {
      if (lookups && knownMissing(cur)) return NOT_THERE;
      far = linkedFar(cur, steps);
      if (known) known.set(cur, far);
    }
    if (far === NOT_THERE) return far; // and nothing below it is
    if (far !== null) return path.join(far, ...parts.slice(i + 1));
    real = real && kept.has(cur);
    if (real) chains.add(cur);
  }
  return null;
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
  lookups = { exists: new Map(), real: new Map(), missing: new Set(), led: [], far: new Map() };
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

/** fs.existsSync, asked once per path during a check. False for a path that is not looked up (leadsFar). */
function exists(p) {
  const far = followTyped(p, { left: 40 });
  if (far !== null && (far !== NOT_THERE || lookups)) return false;
  if (!lookups) return fs.existsSync(p);
  let found = lookups.exists.get(p);
  if (found === undefined) {
    found = !knownMissing(p) && fs.existsSync(p);
    lookups.exists.set(p, found);
    if (!found) noteMissing(p);
  }
  return found;
}

/** `realpath(p)`, or null when it fails or p is not looked up (leadsFar), asked once per path and resolver during a check. */
function realOf(p, realpath) {
  if (BY_TEXT && realpath === textPath) realpath = fs.realpathSync; // the same question on Windows: asked once for both
  const ofDisk = realpath === textPath || realpath === fs.realpathSync || realpath === fs.realpathSync.native; // not one passed in by a test
  // By the text, once a link with a ".." after a name was read: the answer can be about another file, so nothing is concluded from it.
  const byText = () => upLinks && realpath === textPath;
  const ask = () => {
    const far = ofDisk ? followTyped(p, { left: 40 }) : null;
    if (far !== null && (far !== NOT_THERE || (lookups && !byText()))) return null;
    if (lookups && ofDisk && !byText() && knownMissing(p)) return null; // what the system does not find can be there by the text
    try {
      const real = realpath(p);
      if (lookups && ofDisk && !byText()) noteLed(p, real);
      return real;
    } catch (e) {
      if (lookups && ofDisk && !byText() && e && e.code === 'ENOENT') noteMissing(p);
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
 * A path on another computer, or a link that leads there, is only followed as far as its name (leadsFar).
 */
function resolveTarget(file, realpath) {
  const abs = path.resolve(file);
  const far = leadsFar(abs);
  if (far !== null) return far;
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

/** When a link on the way has a ".." after a name, the system says where the path leads: textPath goes by the text. */
function realTargetOf(file) {
  const before = upLinks;
  upLinks = false;
  const byText = resolveTarget(file, textPath);
  const onTheWay = upLinks;
  upLinks = before || onTheWay;
  return onTheWay || (lookups && upLinks) ? resolveTarget(file, fs.realpathSync.native) : byText;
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
 * and macOS paying for a second identical walk). Windows gets exactly the two targets it always had. Elsewhere the second one is asked for
 * once a link with a ".." after a name was read: then the place by the text and the place of the system can differ, and both are judged.
 */
function targetsOf(file, opts = {}) {
  const real = resolveTarget(file, textPath);
  if ((opts.platform || process.platform) === 'win32') return [real, nativeTargetOf(file, opts)];
  if (!upLinks) return [real];
  const places = [real, resolveTarget(file, fs.realpathSync.native)];
  const byText = textPlace(file);
  if (byText !== null && !places.includes(byText)) places.push(byText);
  return places;
}

/** Where the text of `file` and of its links leads, whether or not something is there; null for a path that is not looked up, or a circle. */
function textPlace(file) {
  if (leadsFar(path.resolve(file)) !== null) return null;
  try { return textPath(file, true); } catch (_) { return null; }
}

/** Where the text of the links of `p` leads (textPath), when a link with a ".." after a name was read; null otherwise. */
function textTargetOf(p) {
  return upLinks ? realOf(p, textPath) : null;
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

module.exports = { farPath, leadsFar, lookAt, realPath, textPath, textTargetOf, farPlace, otherDrive, nearTo, keepFar, exists, realOf, gitStatusOf, withLookups, realTargetOf, nativeTargetOf, targetsOf, writeFileAtomic };
