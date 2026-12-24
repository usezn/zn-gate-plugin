'use strict';

/**
 * A time limit for code that is computing.
 *
 * The timers of the hook (armSupervisor in runner.js) fire only when the running code gives the turn back. A command that is slow to read
 * kept the turn, so the answer could come after the time limit of the agent. The launcher scripts have a deadline of their own, but not
 * every agent has a launcher (Copilot CLI has none) and on Windows most of them have no such deadline, and some agents let a call run when
 * its hook is late. vm can stop code that is computing, a regular expression included, so the checks run through it.
 */

const vm = require('vm');

const SLOT = Symbol.for('zn.hook.timed');
const CALL = new vm.Script('globalThis[Symbol.for("zn.hook.timed")]()', { filename: 'zn-timed.js' });

let limit = null; // { at: when the answer is due (ms, monotonic), late: gives that answer and ends the process }
let running = false;

const now = () => Number(process.hrtime.bigint() / 1000000n);

/** Sets the limit: `ms` from now, and what to do when it is reached. */
function setTimeLimit(ms, late) { limit = { at: now() + ms, late }; }

function clearTimeLimit() { limit = null; }

/** Runs fn and returns its result. When the time is over, `late` is called (it does not return in the hook). With no limit set, fn just runs. */
function timed(fn) {
  if (!limit || running) return fn();
  const mine = limit;
  running = true;
  globalThis[SLOT] = fn;
  try {
    return CALL.runInThisContext({ timeout: Math.max(1, mine.at - now()), displayErrors: false });
  } catch (err) {
    if (err && err.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT') mine.late();
    throw err;
  } finally {
    running = false;
    delete globalThis[SLOT];
  }
}

/**
 * The same module, with every function called through timed(). Read at each call, so a function replaced later is the one that runs.
 * An async function would run without the limit after its first await: policy.js exports none, and hooks_time_limit.test.js checks it.
 */
function timedModule(mod) {
  const out = {};
  for (const key of Object.keys(mod)) {
    Object.defineProperty(out, key, {
      enumerable: true,
      get() {
        const v = mod[key];
        return typeof v === 'function' ? (...args) => timed(() => v.apply(mod, args)) : v;
      },
    });
  }
  return out;
}

module.exports = { setTimeLimit, clearTimeLimit, timed, timedModule };
