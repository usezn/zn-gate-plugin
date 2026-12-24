'use strict';

/**
 * Where the zn API key lives once `zn-gate connect` has stored it, and how
 * the rest of zn-gate finds it.
 *
 * The key is kept in exactly one of two places, never in a plain file:
 *
 *   keychain  the system keychain (macOS Keychain, Windows Credential Manager,
 *             Secret Service), under the service name `zn-cloud`
 *   vault     the zn vault (age-encrypted), as the secret ZN_CLOUD_API_KEY,
 *             only when the system has no keychain and the vault is unlocked
 *
 * With neither, nothing is stored and the person is told about ZN_API_KEY.
 *
 * ~/.zn/config.json holds only a marker under "cloud": where the key is and
 * when it was connected, plus its last four characters for display. It never
 * holds the key. The marker is what makes `connect` an explicit opt-in: a key
 * in ZN_API_KEY alone still enables nothing (see isCloudEnabled in client.js).
 *
 * This module must not require ./client (client.js requires it) and is never
 * loaded by the agent hooks.
 */

const fs = require('fs');
const { writeFileAtomic } = require('./safe-write');
const path = require('path');
const userConfig = require('./user-config');

const KEY_RE = /^[A-Za-z0-9._-]{16,256}$/;
const VAULT_SECRET = 'ZN_CLOUD_API_KEY';
// The vault resolves the cloud key only for a request that says this: the hooks and the secrets broker never do.
const RESOLVE_PURPOSE = 'zn-cloud-key';
const STORES = ['keychain', 'vault'];

/**
 * Why a saved key must not be sent now, or null. The key goes only over a connection checked against the
 * system's certificate authorities: not while the environment turns checking off or adds authorities or code
 * (NODE_TLS_REJECT_UNAUTHORIZED=0, NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, NODE_DEBUG, or NODE_OPTIONS with --require, --import,
 * -r, --use-openssl-ca, --tls-keylog or --inspect*). A key given with --key or ZN_API_KEY is the person's own choice and is not held back.
 *
 * The answer is one plain sentence that names the variable and the way to remove it. opts.saved is false
 * while the key is being connected (nothing is saved yet), so the sentence says "the key", not "the saved key".
 */
function tlsRefusal(env = process.env, opts = {}) {
  const saved = opts.saved !== false;
  const refuse = (name, why) => require('./messages').environmentRefusal(name, why, saved);
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') return refuse('NODE_TLS_REJECT_UNAUTHORIZED', 'it switches off the check that the connection really goes to usezn.com');
  for (const name of ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE']) {
    if (env[name]) return refuse(name, 'it could make the connection trust other certificate authorities');
  }
  if (env.OPENSSL_CONF) return refuse('OPENSSL_CONF', 'it could change the security settings of the connection');
  // Node prints the request headers, Authorization included, when NODE_DEBUG names http, https, tls or net: any value is refused.
  if (typeof env.NODE_DEBUG === 'string' && env.NODE_DEBUG.trim()) {
    return refuse('NODE_DEBUG', 'Node could print the key on the screen');
  }
  if (nodeOptionsList(env.NODE_OPTIONS).some((t) => RISKY_NODE_OPTION.test(optionName(t)))) {
    return refuse('NODE_OPTIONS', 'it can load other code, change the security settings of the connection or open a debugger');
  }
  return null;
}

// Options that load code, change the certificates or TLS settings Node uses, write the TLS session keys to a file,
// or open a debugger that can read the key from memory.
const RISKY_NODE_OPTION = /^(?:-r|--require|--import|--loader|--experimental-loader|--use-openssl-ca|--openssl-config|--openssl-shared-config|--tls-keylog|--inspect(?:-brk|-port|-wait)?)(?:=|$)/;

/** Node reads `_` in the name of a `--option` like `-` (--tls_keylog is --tls-keylog); the value after `=` is left alone. */
function optionName(token) {
  if (!token.startsWith('--')) return token;
  const eq = token.indexOf('=');
  return (eq < 0 ? token : token.slice(0, eq)).replace(/_/g, '-') + (eq < 0 ? '' : token.slice(eq));
}

/** NODE_OPTIONS split the way Node does: on spaces outside quotes, quotes removed (a backslash escapes inside double quotes). */
function nodeOptionsList(value) {
  const out = [];
  let cur = '';
  let inQuote = null;
  let has = false;
  const s = String(value || '');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQuote) {
      if (ch === '\\' && inQuote === '"' && i + 1 < s.length) { cur += s[++i]; continue; }
      if (ch === inQuote) { inQuote = null; continue; }
      cur += ch;
    } else if (ch === '"' || ch === "'") { inQuote = ch; has = true; }
    else if (/\s/.test(ch)) { if (has || cur) out.push(cur); cur = ''; has = false; }
    else { cur += ch; has = true; }
  }
  if (has || cur) out.push(cur);
  return out;
}

/**
 * A usable API key, or null. zn keys and tokens are letters, digits, `_`,
 * `-` and `.` only; anything else counts as unset: blank, too short, or a
 * placeholder a launcher did not expand (for example a plugin option left
 * empty, `${user_config.api_key}`, or `%ZN_API_KEY%`). Sending text to the
 * cloud with such a value would only get a 401.
 */
function usableApiKey(value) {
  if (typeof value !== 'string') return null;
  const k = value.trim();
  return KEY_RE.test(k) ? k : null;
}

/** The shape zn issues: `zn_` and more. `connect` refuses anything else. */
function looksLikeZnKey(value) {
  const k = usableApiKey(value);
  return Boolean(k && k.startsWith('zn_') && k.length > 8);
}

function last4(key) {
  return typeof key === 'string' && key.length >= 8 ? key.slice(-4) : null;
}

/* ------------------------------ marker ------------------------------ */

function znHome() {
  if (process.env.ZN_HOME) return path.resolve(process.env.ZN_HOME);
  return path.join(require('os').homedir(), '.zn');
}

function configFile() {
  return path.join(znHome(), 'config.json');
}

// Reads only: a settings file that cannot be used reads as no settings. Writers use readConfigForWrite.
function readConfigAt(file) {
  const r = userConfig.loadConfigFile(file);
  return r.state === 'ok' ? r.data : {};
}

function readConfigForWrite() {
  return userConfig.readConfigForWrite(configFile());
}

function readConfig() {
  return readConfigAt(configFile());
}

function writeConfig(cfg) {
  const file = configFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  writeFileAtomic(file, JSON.stringify(cfg, null, 2) + '\n');
}

/** {store, connectedAt, last4} when `connect` stored a key, else null. Never the key. */
function readMarker(file) {
  const c = (file ? readConfigAt(file) : readConfig()).cloud;
  if (!c || typeof c !== 'object' || !STORES.includes(c.store)) return null;
  return {
    store: c.store,
    connectedAt: typeof c.connectedAt === 'string' ? c.connectedAt : null,
    last4: typeof c.last4 === 'string' && /^[A-Za-z0-9._-]{4}$/.test(c.last4) ? c.last4 : null,
  };
}

function writeMarker(marker) {
  const cfg = readConfigForWrite();
  cfg.cloud = { store: marker.store, connectedAt: marker.connectedAt || new Date().toISOString(), last4: marker.last4 || undefined };
  writeConfig(cfg);
}

function clearMarker() {
  const cfg = readConfigForWrite();
  if (!('cloud' in cfg)) return;
  delete cfg.cloud;
  writeConfig(cfg);
}

/** Remove only zn's own setting, whatever state the keychain or vault is in. */
function forgetMarker() {
  try { clearMarker(); } catch (e) {
    // The file stays as it is; the caller already reports what is left.
    if (!(e && e.code === 'ZN_CONFIG_CORRUPT')) throw e;
    process.stderr.write('zn-gate: ' + e.message + '\n');
  }
}

/** True when `zn-gate connect` has stored a key (a cheap file read; no keychain access). */
function isConnected() {
  return readMarker() !== null;
}

/**
 * True when `zn-gate connect` stored a key, judged only by the .zn/config.json in the home folder of the operating-system
 * account (stats.userHome: from os.userInfo(), not from HOME, USERPROFILE or ZN_HOME, which a project can set for the
 * agent and point at a folder it ships). Used for the opt-in cloud check of tool output. False when the system does not
 * report the account home, and false when the folder the rest of zn uses (ZN_HOME, HOME) is a different one: the stored
 * key is looked up through the marker in that folder, so it must be the account's own.
 */
function isConnectedAtUserHome() {
  const real = require('./stats').userHome();
  if (!real) return false;
  const same = process.platform === 'win32'
    ? path.resolve(znHome()).toLowerCase() === path.resolve(real).toLowerCase()
    : path.resolve(znHome()) === path.resolve(real);
  if (!same) return false;
  return readMarker(path.join(real, 'config.json')) !== null;
}

/* ------------------------------ stores ------------------------------ */

let testDeps = null;
/** Tests only: replace the keychain and vault backends. Pass null to restore. */
function _use(deps) { testDeps = deps; }

/** The native keychain, or null when this system has none (Linux without a desktop session, WSL, CI). */
function nativeKeychain(deps) {
  const d = deps || testDeps;
  if (d && 'native' in d) return d.native;
  try {
    const kc = require('./vault/keychain');
    const name = kc.detectBackend();
    if (name === 'passphrase') return null;
    const impl = kc._native[name];
    return impl ? { name, impl, slot: kc.CLOUD_SLOT } : null;
  } catch (_) { return null; }
}

function vaultClient(deps) {
  const d = deps || testDeps;
  return (d && d.vault) || require('./vault/client');
}

async function vaultUnlocked(deps) {
  try { return Boolean(await vaultClient(deps).isUnlocked()); } catch (_) { return false; }
}

/** Where a new key could be kept: 'keychain', 'vault' or null. */
async function availableStore(deps) {
  if (nativeKeychain(deps)) return 'keychain';
  if (await vaultUnlocked(deps)) return 'vault';
  return null;
}

class NoSecureStore extends Error {
  constructor() {
    super('there is no secure place to keep the key on this computer');
    this.code = 'ZN_NO_SECURE_STORE';
  }
}

/** Store the key and record the marker. Returns the store used. Throws NoSecureStore or the store's error. */
async function saveKey(key, deps) {
  if (!usableApiKey(key)) throw new Error('not a usable API key');
  readConfigForWrite(); // refuse before anything is stored when the settings file cannot take the marker
  const store = await availableStore(deps);
  if (!store) throw new NoSecureStore();
  if (store === 'keychain') {
    const n = nativeKeychain(deps);
    n.impl.store(key, n.slot);
    // Read it back: a keychain that silently drops the item must fail here, not later.
    if (n.impl.load(n.slot) !== key) {
      try { n.impl.remove(n.slot); } catch (_) { /* nothing to undo */ }
      throw new Error('the system keychain did not return the stored key');
    }
  } else {
    await vaultClient(deps).setSecret(VAULT_SECRET, key, { mode: 'proxy', allowHosts: ['api.usezn.com'], source: 'local' });
  }
  writeMarker({ store, last4: last4(key) });
  return store;
}

/**
 * The marker must prove that `connect` wrote it: it carries the last four characters of the key it stored, and
 * the stored key must end the same way. A marker written by hand cannot know them, and without a matching stored
 * key it turns nothing on. (Not a secret: four characters, shown by `status`.)
 */
function provesMarker(marker, key) {
  return Boolean(marker.last4) && marker.last4 === last4(key);
}

/** The stored key {key, store}, or null (nothing stored, keychain empty, vault locked). Never throws. */
async function loadStoredKey(deps) {
  const m = readMarker();
  if (!m) return null;
  try {
    if (m.store === 'keychain') {
      const n = nativeKeychain(deps);
      const v = n ? usableApiKey(n.impl.load(n.slot)) : null;
      return v && provesMarker(m, v) ? { key: v, store: 'keychain' } : null;
    }
    const raw = await vaultClient(deps).resolve(process.cwd(), '__ZN_' + VAULT_SECRET + '__', { purpose: RESOLVE_PURPOSE });
    const v = usableApiKey(raw);
    return v && provesMarker(m, v) ? { key: v, store: 'vault' } : null;
  } catch (_) {
    return null;
  }
}

/**
 * Delete the local copy and the marker. Returns {removed: bool, store, error?}.
 * When the vault is locked the secret cannot be removed: the marker stays so a
 * second try after `zn unlock` still finds it.
 */
async function deleteKey(deps) {
  const m = readMarker();
  if (!m) return { removed: false, store: null };
  try {
    if (m.store === 'keychain') {
      const n = nativeKeychain(deps);
      if (!n) return { removed: false, store: m.store, error: new Error('the system keychain is not available here, so the key could not be removed') };
      n.impl.remove(n.slot);
      // remove() can fail without throwing: only a keychain that no longer returns the key counts.
      if (n.impl.load(n.slot)) return { removed: false, store: m.store, error: new Error('the key is still in the system keychain') };
    } else {
      await vaultClient(deps).removeSecret(VAULT_SECRET);
    }
  } catch (err) {
    const missing = err && err.code === 'ZN_NOT_FOUND';
    if (!missing) return { removed: false, store: m.store, error: err };
  }
  clearMarker();
  return { removed: true, store: m.store };
}

/**
 * The key to use and where it came from, or null.
 * Order: --key / ZN_API_KEY first, then the key `connect` stored.
 * source: 'flag' | 'environment' | 'keychain' | 'vault'.
 */
async function resolveApiKey(options = {}, deps) {
  const given = usableApiKey(options.apiKey || process.env.ZN_API_KEY);
  if (given) {
    const fromEnv = given === usableApiKey(process.env.ZN_API_KEY);
    return { key: given, source: fromEnv ? 'environment' : 'flag' };
  }
  const stored = await loadStoredKey(deps);
  return stored ? { key: stored.key, source: stored.store } : null;
}

module.exports = {
  usableApiKey,
  looksLikeZnKey,
  last4,
  readMarker,
  forgetMarker,
  isConnected,
  isConnectedAtUserHome,
  availableStore,
  saveKey,
  loadStoredKey,
  deleteKey,
  resolveApiKey,
  NoSecureStore,
  tlsRefusal,
  VAULT_SECRET,
  RESOLVE_PURPOSE,
  _use,
};
