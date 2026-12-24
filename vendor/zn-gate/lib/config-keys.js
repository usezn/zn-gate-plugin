'use strict';

/*
 * Checks the settings in the person's own ~/.zn/config.json against the settings zn reads, and the ZN_ environment
 * variable names against the ones zn reads.
 *
 * A key that zn does not know is ignored by every reader, so a misspelled protection setting ("agentInstructionWrite",
 * "strcit", "egresCheck") used to be dropped without a word and the default applied. This module says so, on stderr
 * and in `zn-gate doctor`, with the closest valid name. It also keeps a typo from lowering protection:
 *   - a list of destructive-command rule names with an unknown name keeps the default rules on, on top of the valid names;
 *   - "true" in quotes for a setting that adds protection (strict, blockDestructiveCommands)
 *     counts as true.
 * A value of the wrong type for a setting that relaxes a check never relaxes it: the default stays, and it is said.
 * Same rule and wording as the Python package for the environment names (zn_gate/_env_names.py).
 */

const { readRegularText } = require('./read-regular');

const SHOWN = '~/.zn/config.json';

const BOOL = { type: 'boolean', expect: 'true or false' };
// type: boolean | enum | string | stringList | int | boolOrList | boolOrEnum | object
const HOOKS = {
  whenUnavailable: { type: 'enum', values: ['deny', 'allow'], fallback: 'deny' },
  failMode: { type: 'enum', values: ['open', 'closed'], fallback: 'closed' },
  replaceToolOutputOnSecret: BOOL,
  checkToolOutputInstructions: BOOL,
  cloudCheckToolOutput: BOOL,
  blockDestructiveCommands: { type: 'boolOrList', raise: true },
  packageInstallCheck: { type: 'boolOrEnum', values: ['off', 'offline', 'online'], fallback: 'off' },
  packageInstallAllow: { type: 'stringList' },
  packageInstallNewDays: { type: 'int' },
  packageInstallNotices: { type: 'noticeList' },
  agentInstructionWrites: { type: 'boolOrEnum', values: ['ask', 'deny', 'off', 'allow'], fallback: 'ask' },
  strict: { ...BOOL, raise: true },
  egressCheck: { type: 'boolOrEnum', values: ['ask', 'deny', 'off'], fallback: 'ask' },
  egressAllowHosts: { type: 'stringList' },
  stopReview: { type: 'enum', values: ['warn', 'block'], fallback: 'warn' },
  autoAllow: BOOL,
  instructionSignatures: { type: 'boolOrEnum', values: ['warn', 'off'], fallback: 'on' },
  instructionSignatureKey: { type: 'string' },
  instructionSignatureIdentity: { type: 'string' },
  instructionSignatureIssuer: { type: 'string' },
  instructionSignatureOffline: BOOL,
};
const TOP = {
  hooks: { type: 'object' },
  cloud: { type: 'object' },
  stats: { type: 'object' },
  mcpPinning: { type: 'enum', values: ['off', 'warn', 'block'], fallback: 'off' },
};
const NOTICE_KINDS = ['fresh_version', 'no_lockfile'];

// The ZN_ variables a person can set (and the ones zn sets for its own processes), in both packages.
const KNOWN_ENV = [
  'ZN_HOME', 'ZN_API_KEY', 'ZN_API_URL', 'ZN_STAGE', 'ZN_CLOUD', 'ZN_CLOUD_API_KEY', 'ZN_LOCAL_ONLY', 'ZN_LONG_INPUT', 'ZN_STATS',
  'ZN_STRICT', 'ZN_VERBOSE', 'ZN_BLOCK_TRUNCATED', 'ZN_ALLOW_TRUNCATED', 'ZN_HOOK_FAIL_MODE', 'ZN_PACKAGE_CHECK', 'ZN_EGRESS_CHECK',
  'ZN_BLOCK_DESTRUCTIVE', 'ZN_MCP_PINNING', 'ZN_NO_SECURE_STORE', 'ZN_NPM_REGISTRY', 'ZN_HOOK_VAULT_WAIT_MS', 'ZN_HOOK_DIR',
  'ZN_KEYCHAIN_SERVICE', 'ZN_KEYCHAIN_PATH', 'ZN_KEYCHAIN_BACKEND', 'ZN_TEAM_JOIN_TOKEN', 'ZN_TEAM_TIMEOUT', 'ZN_TEAM_NETWORK',
  'ZN_NO_COMPILE_CACHE', 'ZN_SHIELD_LIMITS', 'ZN_AGENT', 'ZN_HOOK_EVENT', 'ZN_HOOK_ACK', 'ZN_RUNNER', 'ZN_NODE', 'ZN_LOADER',
];

function distance(a, b) {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[b.length];
}

/** The name in `names` closest to `name` (case ignored), or null when none is within two edits (one for short names). */
function closest(name, names) {
  const lower = String(name).toLowerCase();
  const limit = lower.length <= 4 ? 1 : 2;
  let best = null;
  let bestD = limit + 1;
  for (const n of names) {
    const d = distance(lower, n.toLowerCase());
    if (d < bestD) { best = n; bestD = d; }
  }
  return best;
}

/*
 * The ZN_ name closest to `name`, for a variable that is not one zn reads. Stricter than closest(): other tools use the
 * ZN_ prefix, so only one edit away counts, or two edits for a long name (a swapped pair of letters).
 */
function closestEnv(name) {
  const lower = name.toLowerCase();
  let best = null;
  let bestD = 3;
  for (const n of KNOWN_ENV) {
    const d = distance(lower, n.toLowerCase());
    if ((d <= 1 || (d === 2 && n.length >= 12)) && d < bestD) { best = n; bestD = d; }
  }
  return best;
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const word = (v) => (typeof v === 'string' ? v.trim().toLowerCase() : null);
const show = (v) => JSON.stringify(typeof v === 'string' ? v.slice(0, 40) : v);
const didYouMean = (c) => (c ? ' Did you mean "' + c + '"?' : '');

/** Why `value` is not acceptable for `spec`, or null when it is. `where` names the setting. */
function valueProblem(where, spec, value) {
  const oneOf = (vals) => vals.join(', ');
  switch (spec.type) {
    case 'boolean':
      return typeof value === 'boolean' ? null : where + ' must be true or false, not ' + show(value) + '; the default is used.';
    case 'string':
      return typeof value === 'string' && value ? null : where + ' must be text in quotes, not ' + show(value) + '; it is ignored.';
    case 'int':
      return Number.isInteger(value) ? null : where + ' must be a whole number, not ' + show(value) + '; the default is used.';
    case 'stringList':
      return Array.isArray(value) && value.every((x) => typeof x === 'string') ? null : where + ' must be a list of text values, not ' + show(value) + '; it is ignored.';
    case 'boolOrList':
      return typeof value === 'boolean' || Array.isArray(value) ? null : where + ' must be true, false or a list of rule names, not ' + show(value) + '; the default rules are used.';
    case 'noticeList':
      return typeof value === 'boolean' || Array.isArray(value) ? null : where + ' must be true, false or a list, not ' + show(value) + '; no notices are added.';
    case 'object':
      return isObj(value) ? null : where + ' must be an object in braces, not ' + show(value) + '; it is ignored.';
    case 'enum':
    case 'boolOrEnum': {
      if (spec.type === 'boolOrEnum' && typeof value === 'boolean') return null;
      const w = word(value);
      if (w !== null && spec.values.includes(w)) return null;
      return where + ' is ' + show(value) + ', which is not one of ' + oneOf(spec.values) + '; the default (' + spec.fallback + ') is used.' + (typeof value === 'string' ? didYouMean(closest(value.trim(), spec.values)) : '');
    }
    default:
      return null;
  }
}

/**
 * Keys that appear twice in the same object, at the top level and in "hooks" (JSON.parse keeps the last one without
 * a word). A small scanner over the text: strings are skipped as a whole and only the object depth is tracked.
 * -> ['hooks.strict', ...]
 */
function duplicateKeys(text) {
  const out = [];
  const stack = []; // per open object: {name, keys:Set}, or null for an array
  let name = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      let s = '';
      while (j < text.length && text[j] !== '"') {
        if (text[j] === '\\') { s += text[j + 1] === undefined ? '' : text[j + 1]; j += 2; } else { s += text[j]; j += 1; }
      }
      let k = j + 1;
      while (k < text.length && /\s/.test(text[k])) k++;
      const top = stack[stack.length - 1];
      if (text[k] === ':' && top) {
        if (top.keys.has(s)) { if (stack.length <= 2 && !out.includes(top.path + s)) out.push(top.path + s); } else top.keys.add(s);
        name = s;
      }
      i = j;
    } else if (c === '{') {
      const parent = stack[stack.length - 1];
      stack.push({ keys: new Set(), path: stack.length === 1 && parent && name ? name + '.' : '' });
    } else if (c === '[') {
      stack.push(null);
    } else if (c === '}' || c === ']') {
      stack.pop();
    }
  }
  return out;
}

/**
 * What is wrong with the settings in `cfg`, and the settings to use instead.
 * -> { notes: [text], cfg } where `cfg` is `cfg` with the two protective readings above applied (a copy; `cfg` is untouched).
 * `text` (the file's text) is optional; with it, keys set twice are reported too.
 */
function check(cfg, text) {
  const notes = [];
  if (!isObj(cfg)) return { notes, cfg };
  let destructive = null; // loaded only for a list of rule names
  const out = { ...cfg };
  for (const key of Object.keys(cfg)) {
    if (!has(TOP, key)) {
      const c = closest(key, Object.keys(TOP));
      notes.push('"' + key + '" is not a setting zn reads, so it is ignored.' + didYouMean(c));
      continue;
    }
    const problem = valueProblem('"' + key + '"', TOP[key], cfg[key]);
    if (problem) notes.push(problem);
  }
  if (isObj(cfg.hooks)) {
    const hooks = { ...cfg.hooks };
    for (const key of Object.keys(cfg.hooks)) {
      const v = cfg.hooks[key];
      const spec = has(HOOKS, key) ? HOOKS[key] : null;
      if (!spec) {
        notes.push('hooks.' + key + ' is not a setting zn reads, so it is ignored and the default applies.' + didYouMean(closest(key, Object.keys(HOOKS))));
        continue;
      }
      if (spec.raise && typeof v === 'string' && word(v) === 'true') {
        hooks[key] = true;
        notes.push('hooks.' + key + ' is the text "' + v.slice(0, 10) + '"; it is read as true. Write true without quotes.');
        continue;
      }
      const problem = valueProblem('hooks.' + key, spec, v);
      if (problem) notes.push(problem);
      if (spec.type === 'boolOrList' && Array.isArray(v)) {
        destructive = destructive || require('./destructive');
        const DEFAULT_RULES = destructive.DEFAULT_RULES;
        const RULE_NAMES = destructive.RULES.map((r) => r.replace(/^destructive:/, ''));
        const names = v.map((r) => (typeof r === 'string' ? r.replace(/^destructive:/, '') : r));
        const unknown = names.filter((r) => typeof r !== 'string' || !RULE_NAMES.includes(r));
        if (unknown.length) {
          for (const r of unknown) {
            notes.push('hooks.' + key + ' lists ' + show(r) + ', which is not a rule name.' + didYouMean(typeof r === 'string' ? closest(r, RULE_NAMES) : null) + ' Rule names: ' + RULE_NAMES.join(', ') + '.');
          }
          // A typo must not leave fewer rules on than the default: the default rules stay on with the valid names.
          hooks[key] = Array.from(new Set(DEFAULT_RULES.concat(names.filter((r) => RULE_NAMES.includes(r)))));
          notes.push('hooks.' + key + ' has a name that is not a rule, so the default rules (' + DEFAULT_RULES.join(', ') + ') stay on besides the valid names.');
        }
      }
      if (spec.type === 'noticeList' && Array.isArray(v)) {
        for (const r of v.filter((x) => !NOTICE_KINDS.includes(x))) {
          notes.push('hooks.' + key + ' lists ' + show(r) + ', which is not a notice; it is ignored.' + didYouMean(typeof r === 'string' ? closest(r, NOTICE_KINDS) : null));
        }
      }
    }
    out.hooks = hooks;
  }
  if (typeof text === 'string') {
    for (const d of duplicateKeys(text)) notes.push('"' + d + '" is set twice; the last one is used.');
  }
  return { notes, cfg: out };
}

/** Notes for ZN_ variable names that look like a misspelling of one zn reads (not names it does not know at all). */
function envNotes(env) {
  const notes = [];
  for (const name of Object.keys(env || {})) {
    if (!name.startsWith('ZN_') || KNOWN_ENV.includes(name)) continue;
    const c = closestEnv(name);
    if (c) notes.push(name + ' is not a variable zn reads, so it has no effect. Did you mean ' + c + '?');
  }
  // Values that look like "on" or "off" but that zn does not read as such.
  const cloud = env && env.ZN_CLOUD;
  if (cloud !== undefined && cloud !== '' && cloud !== '0' && cloud !== '1') {
    notes.push('ZN_CLOUD is set to ' + show(cloud) + ', but only ZN_CLOUD=1 turns the optional cloud check on, so it is off.');
  }
  const st = env && env.ZN_STATS;
  if (st !== undefined && st !== '' && st.toLowerCase() !== 'off' && st !== '1' && st.toLowerCase() !== 'on') {
    notes.push('ZN_STATS is set to ' + show(st) + ', but only ZN_STATS=off turns the local counters off, so they stay on.');
  }
  return notes;
}

/**
 * Everything wrong with the account's settings file and the environment, for `zn-gate doctor`: the same notes the hooks
 * say on stderr, plus a file that cannot be read. [] when all is well or there is no file.
 */
function inspectUserConfig() {
  const path = require('path');
  const stats = require('./stats');
  const out = [];
  const dir = stats.userHome() || stats.znHome();
  let text = null;
  // The regular-file reader: a pipe or device at that name is never opened, so doctor cannot hang on it.
  try { text = readRegularText(path.join(dir, 'config.json')); } catch (err) {
    if (err && err.code === 'ENOTREG') out.push(SHOWN + ' is not a regular file, so none of its settings apply.');
    else if (err && err.code !== 'ENOENT' && err.code !== 'ENOTDIR') out.push(SHOWN + ' cannot be read (' + (err.code || 'error') + '), so none of its settings apply.');
  }
  if (text !== null && text.trim()) {
    let parsed;
    try { parsed = JSON.parse(text); } catch (_) {
      out.push(SHOWN + ' is not valid JSON (comments and trailing commas are not allowed), so none of its settings apply.');
    }
    if (parsed !== undefined) {
      if (!isObj(parsed)) out.push(SHOWN + ' must hold one JSON object in braces, so none of its settings apply.');
      else for (const n of check(parsed, text).notes) out.push(SHOWN + ': ' + n);
    }
  }
  return out.concat(envNotes(process.env));
}

/**
 * Notes on the project rules file zn.config.json in `dir` (what zn reads is bannedPatterns, forbiddenPaths and strict).
 * A misspelled key ("forbiddenPath") leaves that protection off without a word, so it is named with the closest key.
 * Nothing when .znrules is there (zn reads it first and zn.config.json not at all) or the file is missing or not an object.
 * -> { file, notes }
 */
function inspectRulesFile(dir) {
  const fs = require('fs');
  const path = require('path');
  const known = ['bannedPatterns', 'forbiddenPaths', 'strict'];
  const none = { file: 'zn.config.json', notes: [] };
  let text;
  let parsed;
  try {
    if (fs.existsSync(path.join(dir, '.znrules'))) return none;
    text = readRegularText(path.join(dir, 'zn.config.json'));
    parsed = JSON.parse(text);
  } catch (_) { return none; }
  if (!isObj(parsed)) return none;
  const notes = [];
  for (const k of Object.keys(parsed)) {
    if (known.includes(k) || k.startsWith('$') || k.startsWith('_')) continue;
    const near = closest(k, known);
    notes.push(near
      ? '"' + k + '" is not a setting zn reads, so the protection you meant is not on.' + didYouMean(near)
      : '"' + k + '" is not a setting zn reads (settings: ' + known.join(', ') + ').');
  }
  for (const d of duplicateKeys(text)) notes.push('"' + d + '" is set twice; the last one is used.');
  return { file: 'zn.config.json', notes };
}

const said = new Set();
/** Writes each note once per process on stderr (a hook's stdout carries the answer). Never throws. */
function say(notes, prefix = 'zn: ' + SHOWN + ': ') {
  for (const n of notes) {
    const line = prefix + n;
    if (said.has(line)) continue;
    said.add(line);
    try { process.stderr.write(line + '\n'); } catch (_) { /* a closed stderr must not change a verdict */ }
  }
}

let envSaid = false;
/** The environment names that look misspelled, said once per process. */
function sayEnv(env = process.env) {
  if (envSaid) return;
  envSaid = true;
  say(envNotes(env), 'zn: ');
}

/** Tests only: forget what was said, so the next note is written again. */
function _reset() { said.clear(); envSaid = false; }

module.exports = { _reset, check, closest, inspectUserConfig, inspectRulesFile, duplicateKeys, envNotes, say, sayEnv, HOOKS, TOP };
