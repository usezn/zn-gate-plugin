'use strict';

// Loaded with this module, not on the first check: a file loaded in the middle of a check would run with whatever built-in
// functions the process has replaced by then (Node.js 18 reads module files with Buffer.prototype.toString).
const { sayEnv } = require('./config-keys');

/**
 * True when the hardening flag `name` (ZN_STRICT, ZN_BLOCK_TRUNCATED) is set to "1", the only value that turns it
 * on. Any other value (true, yes, on...) leaves it off, so it is said once on stderr rather than ignored silently.
 * Same rule and wording as env_flag in the Python package. Never writes to stdout: hooks talk JSON there.
 */
const warned = new Set();

function envFlag(name) {
  sayEnv();
  const value = process.env[name];
  if (value === '1') return true;
  if (value !== undefined && value !== '' && value !== '0') {
    const key = name + '\0' + value;
    if (!warned.has(key)) {
      warned.add(key);
      try {
        process.stderr.write(`zn_gate: ${name} is set to '${value.slice(0, 20)}', but only ${name}=1 turns it on, so it is off\n`);
      } catch (_) { /* a closed stderr must not change a verdict */ }
    }
  }
  return false;
}

/**
 * ZN_LOCAL_ONLY: a privacy switch, so the usual truthy spellings (1, true, yes, on, any case) all turn it on and
 * 0, false, no, off, empty or unset leave it off. Any other value is not understood: it is said once on stderr and
 * treated as ON, because guessing "off" would send text to the cloud against what the person most likely meant.
 * Same rule and wording as local_only_env in the Python package.
 */
function localOnlyEnv() {
  sayEnv();
  const raw = process.env.ZN_LOCAL_ONLY;
  if (raw === undefined) return false;
  const v = raw.trim().toLowerCase();
  if (v === '' || v === '0' || v === 'false' || v === 'no' || v === 'off') return false;
  if (v === '1' || v === 'true' || v === 'yes' || v === 'on') return true;
  const key = 'ZN_LOCAL_ONLY:' + raw;
  if (!warned.has(key)) {
    warned.add(key);
    try {
      process.stderr.write(`zn_gate: ZN_LOCAL_ONLY is set to a value that is not understood (use 1, true, yes or on), so it is treated as on: nothing leaves this machine
`);
    } catch (_) { /* a closed stderr must not change a verdict */ }
  }
  return true;
}

module.exports = { envFlag, localOnlyEnv, _warned: warned };
