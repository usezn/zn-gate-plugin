'use strict';

/*
 * Reads the account's zn settings file (~/.zn/config.json). A file that is not there is "no settings": defaults, and
 * nothing to say. A file that is there but cannot be used (broken JSON, empty, not an object, not readable) is a
 * different state and never turns into {}: that would silently drop every protection the person tightened. Readers
 * that make a decision use STRICT_HOOKS instead; commands that write the file refuse to overwrite it.
 */

const path = require('path');
const { readRegularText } = require('./safe-write');

/* The hook settings used while the file is broken: the strictest ones, so a broken file never relaxes anything. */
const STRICT_HOOKS = Object.freeze({
  whenUnavailable: 'deny',
  failMode: 'closed',
  blockDestructiveCommands: true,
  strict: true,
  agentInstructionWrites: 'deny',
  egressCheck: 'deny',
  stopReview: 'block',
  checkToolOutputInstructions: true,
  replaceToolOutputOnSecret: true,
});

class ConfigCorruptError extends Error {
  constructor(file, reason) {
    super(message(file, reason));
    this.name = 'ConfigCorruptError';
    this.code = 'ZN_CONFIG_CORRUPT';
    this.file = file;
    this.reason = reason;
  }
}

function message(file, reason) {
  return file + ' exists but zn-gate cannot use it (' + reason + '). Until it is fixed, the zn-gate hooks use their strictest ' +
    'settings and commands that save settings leave the file unchanged. Fix the JSON, or move the file aside to start ' +
    'again with the defaults, then run zn-gate check.';
}

/**
 * { state: 'missing' | 'ok' | 'corrupt', data, reason, file }. `data` is {} unless the state is ok. A leading byte
 * order mark is allowed (editors on Windows add one).
 */
function loadConfigFile(file) {
  let text;
  try {
    text = readRegularText(file);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return { state: 'missing', data: {}, reason: '', file };
    const why = err && err.code === 'ENOTREG' ? 'it is not a regular file' : 'it cannot be read' + (err && err.code ? ': ' + err.code : '');
    return { state: 'corrupt', data: {}, reason: why, file };
  }
  const body = text.charCodeAt(0) === 0xFEFF ? text.slice(1) : text;
  if (body.trim() === '') return { state: 'corrupt', data: {}, reason: 'the file is empty', file };
  let data;
  try {
    data = JSON.parse(body);
  } catch (_) {
    return { state: 'corrupt', data: {}, reason: 'the file is not valid JSON', file };
  }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) {
    return { state: 'corrupt', data: {}, reason: 'the file is not a JSON object', file };
  }
  return { state: 'ok', data, reason: '', file };
}

/** The config for a command that will write it back: {} when there is no file, an error when it is unusable. */
function readConfigForWrite(file) {
  const r = loadConfigFile(file);
  if (r.state === 'corrupt') throw new ConfigCorruptError(file, r.reason);
  return r.data;
}

/** The unusable settings files among the account's own and the one ZN_HOME names: [{file, reason, message}]. */
function problems() {
  const stats = require('./stats');
  const dirs = [];
  const own = stats.userHome();
  if (own) dirs.push(own);
  const zn = stats.znHome();
  if (!dirs.some((d) => path.resolve(d) === path.resolve(zn))) dirs.push(zn);
  const out = [];
  for (const d of dirs) {
    const file = path.join(d, 'config.json');
    const r = loadConfigFile(file);
    if (r.state === 'corrupt') out.push({ file, reason: r.reason, message: message(file, r.reason) });
  }
  return out;
}

module.exports = { loadConfigFile, readConfigForWrite, problems, ConfigCorruptError, STRICT_HOOKS, message };
