'use strict';

/**
 * How the code that a hook can load starts a program. Two reasons not to ask for child_process directly:
 * - it takes a few milliseconds to load and most hooks start no program, so it is loaded at the first one;
 * - the hook refuses a program on another computer (hooks/far-guard.js), and the refusal is asked for at each call, so it also holds for
 *   a file that took the function before the guard was in place.
 * test/hooks_programs.test.js fails when a file that a hook can load asks for child_process itself.
 */

let check = null; // (name, args) => what to answer instead of starting the program, or null; it can also throw

/** Sets the check of every program started from here on, or none (null). */
function checkPrograms(f) { check = f; }

const starting = (name) => (...args) => (check && check(name, args)) || require('child_process')[name](...args);

module.exports = { checkPrograms, execFileSync: starting('execFileSync'), spawn: starting('spawn'), spawnSync: starting('spawnSync') };
