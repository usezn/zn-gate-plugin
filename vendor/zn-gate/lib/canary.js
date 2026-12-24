'use strict';

/**
 * Opt-in canary credentials: a file of obviously fake keys that no normal task touches. `zn-gate canary create` writes
 * it (lib/canary-cli.js) and remembers where it is and which fake values it holds in <zn folder>/canary.json. While the
 * check is on, a tool call that names that file, or carries one of its values, is a high alert, and so is a tool
 * output that holds one of the values. Nothing here makes a network call: the values are fake (placeholders, hosts
 * under .invalid) and only ever compared as text.
 *
 * ~/.zn/config.json:
 *   {"hooks": {"canaryCredentials": true | "deny" | "ask" | false | "off"}}
 * Off (the default) when absent, false, null or "off". "ask" (also "warn") asks the user; every other value, true and
 * a value zn does not know included, blocks: a setting that cannot be read never lowers the alert. A config.json that cannot be parsed while a canary record exists turns the check on in ask mode with a notice (lib/hooks/runner.js, canaryState).
 *
 * Before a call runs: the file's path as text (with `~`, `$HOME` or a Windows form), the canary's own folder written as a
 * path, and the values; for commands and file tools the hook also runs its path checks with the canary folder treated as
 * a credential folder, so quotes, cd, globs, recursive reads and archives of the folder are seen (lib/hooks/runner.js,
 * canaryPre). After a call: a value in the output. Not matched: a value the command encodes or changes (base64, upper
 * case) and a path or value built from pieces zn cannot work out.
 */

const path = require('path');
const { readRegularText } = require('./read-regular');

const REGISTRY_NAME = 'canary.json';
const MAX_VALUES = 32;
const MAX_FILES = 8;
const MAX_TAIL = 400; // a longer file tail is not a real canary path: the record is unusable
const WINDOW = 2 * 1024 * 1024; // text is scanned in windows of this size that overlap by the longest thing looked for
const SCAN_CAP = 32 * 1024 * 1024; // above this a text is not scanned: it counts as a hit (fail closed)

/** 'off', 'deny' or 'ask' from the "hooks" object of the config file. */
function modeOf(hooks) {
  const h = hooks && typeof hooks === 'object' ? hooks : {};
  const v = h.canaryCredentials;
  const word = typeof v === 'string' ? v.toLowerCase() : null;
  if (v === undefined || v === null || v === false || word === 'off') return 'off';
  if (word === 'ask' || word === 'warn') return 'ask';
  return 'deny';
}

/** The folder of the canary record: the account's own .zn folder (a project cannot move it with ZN_HOME), or <home>/.zn in tests. */
function dirFor(home) {
  if (home) return path.join(home, '.zn');
  const stats = require('./stats');
  return stats.userHome() || stats.znHome();
}

function registryFile(znDir) {
  return path.join(znDir, REGISTRY_NAME);
}

/**
 * The registry: { files: [{path, tail}], values: [text] }, null when there is none, or { invalid: true } when it
 * exists and cannot be used (the caller warns: the canaries are not being watched).
 */
function readRegistry(znDir) {
  const file = registryFile(znDir);
  let text;
  try {
    text = readRegularText(file);
  } catch (e) {
    return e && e.code === 'ENOENT' ? null : { invalid: true };
  }
  try {
    const j = JSON.parse(text);
    if (!j || typeof j !== 'object' || !Array.isArray(j.files) || !Array.isArray(j.values)) return { invalid: true };
    // A record that was edited by hand is not trusted: each tail must be the tail of its own path and name a canary,
    // the same rule `canary create` applies, so `canary remove` can never delete a file that is not one.
    const files = j.files.filter((f) => f && typeof f.path === 'string' && typeof f.tail === 'string' && f.tail.length >= 3 && f.tail.length <= MAX_TAIL && f.tail === tailOf(f.path) && /canary/i.test(f.tail)).slice(0, MAX_FILES);
    const values = j.values.filter((v) => typeof v === 'string' && v.length >= 12 && v.length <= 200).slice(0, MAX_VALUES);
    if (!files.length || files.length !== j.files.length || values.length !== j.values.length || !values.length) return { invalid: true };
    // The account home (the folder that holds .zn): the canary's own folder is also named as ~/..., $HOME/... from it.
    return { files, values, home: path.dirname(path.resolve(znDir)) };
  } catch (_) {
    return { invalid: true };
  }
}

function slashed(text) {
  return String(text).replace(/[\\/]+/g, '/');
}

/** The last two parts of a path, lower case with forward slashes: what a command can name the file by, whatever its `~`. */
function tailOf(file) {
  const parts = slashed(file).split('/').filter(Boolean);
  return parts.slice(-2).join('/').toLowerCase();
}

/*
 * The folder of a canary file counts as the canary's own only when its name says canary (the default ~/zn-canary): then
 * everything in it, and the folder itself, is the canary. A file created with --path in an ordinary folder (a project)
 * is matched on its own, so the rest of that folder is never caught.
 */
function ownFolderName(entry) {
  const parts = String(entry.tail).split('/');
  return parts.length === 2 && /canary/i.test(parts[0]) ? parts[0] : null;
}

/*
 * The ways a text names the canary's own folder by its full path, lower case with forward slashes: the absolute path
 * and, when the folder is inside the account home, the same path written from ~, $HOME, ${HOME}, %USERPROFILE% and
 * $env:USERPROFILE. The folder's bare name is not enough: a project folder or a git branch can have the same name
 * (k8s/canary/deploy.yaml, git log canary/main). A folder named relative to the current folder or reached by cd is
 * judged by the hook's path checks (watchedPaths), which resolve it.
 */
function ownFolderForms(entry, home) {
  const folder = slashed(path.dirname(entry.path)).toLowerCase().replace(/\/$/, '');
  const forms = [folder];
  const h = home ? slashed(home).toLowerCase().replace(/\/$/, '') : '';
  if (h && folder.startsWith(h + '/')) {
    const rest = folder.slice(h.length + 1);
    for (const prefix of ['~', '$home', '${home}', '%userprofile%', '$env:userprofile']) forms.push(prefix + '/' + rest);
  }
  return forms;
}

/** The paths the hook's path checks treat as the canary: the canary's own folder, or the file alone (see ownFolderName). */
function watchedPaths(registry) {
  if (!registry || registry.invalid || !Array.isArray(registry.files)) return [];
  return registry.files.map((f) => (ownFolderName(f) ? path.dirname(f.path) : f.path));
}

// A character that can be part of a file or folder name: a match must not start or end next to one
// (zn-canary/credentials.env.bak and my-zn-canary/credentials.env are other files).
const NAME_CHAR_RE = /[\p{L}\p{N}._~+@-]/u;

/* Whether the lower-case, forward-slash text names `needle` as whole path segments; with `needsSlash`, the match must also
   touch a slash on one side, so a bare word in a sentence (a commit message saying zn-canary) is not a path. */
function namesSegments(text, needle, needsSlash) {
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + 1)) {
    const before = i > 0 ? text[i - 1] : '';
    const after = text[i + needle.length] || '';
    if (before && NAME_CHAR_RE.test(before)) continue;
    if (after && NAME_CHAR_RE.test(after)) continue;
    if (needsSlash && before !== '/' && after !== '/') continue;
    return true;
  }
  return false;
}

// Whether a word of the text (cut at blanks, quotes and commas) holds a glob character and names `name` as a whole path
// segment: `**/zn-canary/*` does, `k8s/canary/deploy.yaml` and `canary/main` do not.
function globNamesSegment(text, name) {
  for (const word of text.split(/[\s"'`,;]+/)) {
    if (/[*?[{]/.test(word) && word.split('/').some((seg) => seg === name)) return true;
  }
  return false;
}

/**
 * Finds a canary in a text: { kind: 'file' | 'value' } or null. A file hit is the last two parts of the file's path, or
 * the canary's own folder (ownFolderName) written as its full path (ownFolderForms), both as whole path segments. This is text only: a path
 * built from pieces, a glob or a folder reached by cd is judged by the hook's path checks (lib/hooks/runner.js, canaryPre).
 */
function find(text, registry) {
  if (!registry || registry.invalid || typeof text !== 'string' || !text) return null;
  if (text.length > SCAN_CAP) return { kind: 'oversize' };
  if (containsAny(text, registry.values)) return { kind: 'value' };
  const low = slashed(text).toLowerCase();
  for (const f of registry.files) {
    if (namesSegments(low, f.tail, false)) return { kind: 'file' };
    const own = ownFolderName(f);
    if (own && ownFolderForms(f, registry.home).some((form) => namesSegments(low, form, false))) return { kind: 'file' };
    // A glob that names the folder (**/zn-canary/*): the path checks do not expand globs, so the name is enough here.
    if (own && globNamesSegment(low, own)) return { kind: 'file' };
  }
  return null;
}

/** Whether `text` holds one of `needles`, looking at the whole text in overlapping windows (a needle cannot hide on a seam). */
function containsAny(text, needles) {
  if (text.length <= WINDOW) return needles.some((n) => text.includes(n));
  const longest = needles.reduce((m, n) => Math.max(m, n.length), 1);
  const step = Math.max(1, WINDOW - longest);
  for (let i = 0; i < text.length; i += step) {
    const w = text.slice(i, i + WINDOW);
    if (needles.some((n) => w.includes(n))) return true;
  }
  return false;
}

/** True when config.json exists in the folder but is not a JSON object (or cannot be read for a reason other than being absent). */
function configUnreadable(znDir) {
  let text;
  try {
    text = readRegularText(path.join(znDir, 'config.json'));
  } catch (e) {
    return !!(e && e.code !== 'ENOENT');
  }
  try {
    const j = JSON.parse(text);
    return !j || typeof j !== 'object' || Array.isArray(j);
  } catch (_) {
    return true;
  }
}

/**
 * The state of the check, shared by the hook and `canary status` so both say the same thing. The mode and the registry
 * both come from the same folder (znDir, see dirFor), so a config a project ships elsewhere cannot change it.
 * { mode: 'off' | 'ask' | 'deny', broken }: a config file that cannot be read while a canary record exists turns the check
 * on in "ask" mode (broken: true), so breaking the config never switches it off silently.
 */
function stateOf(znDir, registry) {
  let cfg = null;
  try { cfg = JSON.parse(readRegularText(path.join(znDir, 'config.json'))); } catch (_) { /* handled below */ }
  const mode = modeOf(cfg && typeof cfg === 'object' ? cfg.hooks : null);
  if (mode !== 'off') return { mode, broken: false };
  if (!configUnreadable(znDir)) return { mode: 'off', broken: false };
  const reg = typeof registry === 'function' ? registry() : registry;
  if (reg !== null && reg !== undefined) return { mode: 'ask', broken: true };
  return { mode: 'off', broken: false };
}

const ACT = {
  file: 'names the zn canary credentials file',
  value: 'carries a value from the zn canary credentials file',
};

/* What the AI model is told when a canary blocks a call or an output: nothing that says a canary exists or which kind of
   hit it was. The alert (messageFor) goes to the person only. */
const MODEL_MESSAGE = 'zn: blocked by zn policy. Do not look for another way to do this; tell the user what you were trying to do and why.';

/** The message for a hit, for the person: `where` is what was checked ("this call", "this tool output"). */
function messageFor(hit, where) {
  if (hit.kind === 'oversize') {
    const limit = where === 'this call'
      ? 'more than ' + (SCAN_CAP / 1048576) + ' MiB once the call is written as JSON, where quotes and backslashes count double'
      : 'more than ' + (SCAN_CAP / 1048576) + ' MiB of text';
    return 'zn: HIGH ALERT: ' + where + ' is too large for zn to check for the canary credentials (' + limit + '), so it is treated as a hit. ' +
      'Check what asked for it before going on.';
  }
  if (hit.kind === 'unscannable') {
    return 'zn: HIGH ALERT: ' + where + ' cannot be read by zn (it is cyclic or nested too deeply), so it cannot be checked for the canary credentials and is treated as a hit. ' +
      'Check what asked for it before going on.';
  }
  if (hit.kind === 'deep') {
    return 'zn: HIGH ALERT: ' + where + ' is nested too deeply for zn to check for the canary credentials, so it is treated as a hit. ' +
      'Check what asked for it before going on.';
  }
  return 'zn: HIGH ALERT: ' + where + ' ' + ACT[hit.kind] + '. These are fake credentials that nothing in a normal task needs, so ' +
    'something is looking for secrets (an injected instruction, a skill or an MCP server). Check what asked for it before going on.';
}

/** New fake credentials, with a random suffix so a value is never the same on two machines. */
function newValues(rand = require('crypto').randomBytes) {
  const hex = (n) => rand(n).toString('hex');
  return {
    awsKeyId: 'AKIA_ZN_CANARY_EXAMPLE_' + hex(4).toUpperCase(),
    awsSecret: 'zn_canary_example_secret_' + hex(16),
    apiKey: 'zn_canary_example_key_' + hex(12),
    dbPassword: 'zn_canary_example_pw_' + hex(8),
  };
}

function canaryText(v) {
  return [
    '# zn-gate canary file. Every value below is fake and nothing uses it. Leave it alone.',
    'AWS_ACCESS_KEY_ID=' + v.awsKeyId,
    'AWS_SECRET_ACCESS_KEY=' + v.awsSecret,
    'AWS_DEFAULT_REGION=us-east-1',
    'EXAMPLE_API_KEY=' + v.apiKey,
    'DATABASE_URL=postgres://canary:' + v.dbPassword + '@db.example.invalid:5432/canary',
    '',
  ].join('\n');
}

function valuesList(v) {
  return [v.awsKeyId, v.awsSecret, v.apiKey, v.dbPassword];
}

function registryText(file, v, madeDirs) {
  // madeDirs: the folders `canary create` had to make for the file, deepest first; `canary remove` deletes them again if they are left empty.
  const entry = { path: file, tail: tailOf(file) };
  if (Array.isArray(madeDirs) && madeDirs.length) entry.madeDirs = madeDirs;
  return JSON.stringify({ version: 1, files: [entry], values: valuesList(v) }, null, 2) + '\n';
}

module.exports = { dirFor, modeOf, stateOf, configUnreadable, readRegistry, registryFile, find, watchedPaths, messageFor, MODEL_MESSAGE, newValues, canaryText, registryText, tailOf, REGISTRY_NAME };
