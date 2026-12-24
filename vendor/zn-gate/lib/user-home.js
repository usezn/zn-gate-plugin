'use strict';

/* On its own because every hook call needs it first, for the compile cache, before the modules that the cache speeds up. */

const os = require('os');
const path = require('path');

/*
 * The .zn folder in the home directory of the operating-system account running this process, or null when the system
 * does not report one. Used for settings a project must not be able to redirect (the opt-in cloud check of tool output).
 * os.homedir() is not used here: it follows HOME (and USERPROFILE on Windows), which a project can set for the agent.
 * os.userInfo().homedir comes from the account itself: the passwd entry (getpwuid_r) on Linux and macOS, the profile
 * directory of the process token (GetUserProfileDirectoryW) on Windows. ZN_HOME is not read either. When os.userInfo()
 * throws (no passwd entry for the uid, as in some containers), the answer is null and callers treat it as "off".
 */
let realHomeForTests = null;
function userHome() {
  try {
    const home = realHomeForTests ? realHomeForTests() : os.userInfo().homedir;
    return typeof home === 'string' && home ? path.join(path.resolve(home), '.zn') : null;
  } catch (_) {
    return null;
  }
}

/** Tests only: a function returning the account home userHome() should use, or null to restore os.userInfo(). */
function _useRealHome(fn) { realHomeForTests = typeof fn === 'function' ? fn : null; }

module.exports = { userHome, _useRealHome };
