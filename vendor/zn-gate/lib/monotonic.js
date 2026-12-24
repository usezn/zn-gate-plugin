'use strict';
/**
 * Clock for durations: cache lifetimes, reload gaps and time budgets. Date.now() follows the wall clock, which
 * the system or a time sync can set back; a duration measured with it can turn negative and then never runs out.
 * performance.now() only moves forward. Timestamps written to records or shown to people stay on Date.
 */
const { performance } = require('perf_hooks');

function monotonicNow() {
  return performance.now();
}

/**
 * True while the entry stamped at `at` (a monotonicNow() value) is younger than `ttlMs`. A stamp in the future
 * (a bad value, or one taken from another clock) is not fresh: it is treated as expired.
 */
function isFresh(at, ttlMs, now = monotonicNow()) {
  const age = now - at;
  return age >= 0 && age < ttlMs;
}

module.exports = { monotonicNow, isFresh };
