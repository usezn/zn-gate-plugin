'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { readRegularText } = require('./safe-write');
const crypto = require('crypto');
// Loaded on first use: most calls run no other program, and a hook is a new process each time.
const execFileSync = (...args) => require('child_process').execFileSync(...args);

const ALGORITHM = 'ed25519+ml-dsa-65';
const ED25519_SPKI_LEN = 44;
const MLDSA65_SPKI_LEN = 1974;
const ED25519_SIG_LEN = 64;
const MLDSA65_SIG_LEN = 3309;
const MAX_SAFE_INT = 9007199254740991; // 2^53 - 1
const GENESIS_HASH = '0'.repeat(64);

const KEY_FP_PREFIX = 'zn-gate-key-v1\n';
const CHECKPOINT_PREFIX = 'zn-gate-checkpoint-v1\n';
const PACK_PREFIX = 'zn-gate-pack-v1\n';

const SIDECAR_NAME = 'evidence.checkpoints.jsonl';
const PACK_SIG_NAME = 'checkpoint.sig.json';
const DEFAULT_INTERVAL_RECORDS = 100;
const DEFAULT_INTERVAL_SECONDS = 3600;
const OPENSSL_TIMEOUT_MS = 1000;
const WIN_TOOL_TIMEOUT_MS = 5000;
const WARN_INTERVAL_MS = 5 * 60 * 1000;

const HEX64_RE = /^[0-9a-f]{64}$/;
const UTC_TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const B64_STD_RE = /^[A-Za-z0-9+/]+=*$/;

const CHECKPOINT_BODY_KEYS = [
  'algorithm',
  'key_fingerprint',
  'key_id',
  'kind',
  'next_key_fingerprint',
  'prev_checkpoint_hash',
  'record_count',
  'timestamp_utc',
  'tip_record_hash',
  'version',
];
const CHECKPOINT_RECORD_KEYS = [...CHECKPOINT_BODY_KEYS, 'checkpoint_hash', 'signatures'].sort();

const PACK_BODY_KEYS = [
  'algorithm',
  'chain_records',
  'chain_tip_record_hash',
  'key_fingerprint',
  'key_id',
  'kind',
  'manifest_sha256',
  'public_keys',
  'signed_at_utc',
  'version',
];
const PACK_RECORD_KEYS = [...PACK_BODY_KEYS, 'signatures'].sort();

const KEY_FILES = {
  edPriv: 'checkpoint-ed25519.key',
  edPub: 'checkpoint-ed25519.pub',
  mldsaPriv: 'checkpoint-mldsa65.key',
  mldsaPub: 'checkpoint-mldsa65.pub',
};
const PENDING_FILES = {
  edPriv: 'pending-ed25519.key',
  edPub: 'pending-ed25519.pub',
  mldsaPriv: 'pending-mldsa65.key',
  mldsaPub: 'pending-mldsa65.pub',
};

const FILE_MODE = 0o600;
const DIR_MODE = 0o700;

/* ---------------- Canonical JSON & Strict Validators ---------------- */

function escapeAsciiJsonString(str) {
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    const code = str.charCodeAt(i);
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (ch === '\b') out += '\\b';
    else if (ch === '\f') out += '\\f';
    else if (code < 0x20 || code >= 0x7f) {
      out += '\\u' + code.toString(16).padStart(4, '0');
    } else {
      out += ch;
    }
  }
  return out + '"';
}

function compareCodePoints(a, b) {
  const iterA = Array.from(a);
  const iterB = Array.from(b);
  const len = Math.min(iterA.length, iterB.length);
  for (let i = 0; i < len; i++) {
    const cpA = iterA[i].codePointAt(0);
    const cpB = iterB[i].codePointAt(0);
    if (cpA !== cpB) return cpA - cpB;
  }
  return iterA.length - iterB.length;
}

function canonicalJson(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isInteger(value) || value < 0 || value > MAX_SAFE_INT) {
      throw new Error(`Invalid canonical integer: ${value}`);
    }
    return String(value);
  }
  if (t === 'string') return escapeAsciiJsonString(value);
  if (Array.isArray(value)) {
    return '[' + value.map((v) => canonicalJson(v)).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(value).sort(compareCodePoints);
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) throw new Error(`Undefined value for key ${k}`);
      parts.push(escapeAsciiJsonString(k) + ':' + canonicalJson(value[k]));
    }
    return '{' + parts.join(',') + '}';
  }
  throw new Error(`Unsupported canonical JSON type: ${t}`);
}

function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || (year % 400 === 0);
}

function daysInMonth(year, month) {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

function isValidUtcTimestamp(s) {
  if (typeof s !== 'string') return false;
  const m = UTC_TS_RE.exec(s);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (year < 1970 || year > 9999) return false;
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  if (hour < 0 || hour > 23) return false;
  if (minute < 0 || minute > 59) return false;
  if (second < 0 || second > 59) return false;
  return true;
}

function formatUtcTimestamp(date = new Date()) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function decodeCanonicalBase64(str, expectedLen) {
  if (typeof str !== 'string' || str.length === 0 || str.length % 4 !== 0) return null;
  if (!B64_STD_RE.test(str)) return null;
  const buf = Buffer.from(str, 'base64');
  if (typeof expectedLen === 'number' && buf.length !== expectedLen) return null;
  // Strict canonical base64 round-trip (rejects non-zero trailing padding bits).
  if (buf.toString('base64') !== str) return null;
  return buf;
}

function encodeCanonicalPem(label, derBuf) {
  const b64 = Buffer.from(derBuf).toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function decodeCanonicalPem(pemStr, expectedLabel, expectedDerLen) {
  if (typeof pemStr !== 'string') return null;
  const header = `-----BEGIN ${expectedLabel}-----\n`;
  const footer = `\n-----END ${expectedLabel}-----\n`;
  if (!pemStr.startsWith(header) || !pemStr.endsWith(footer)) return null;
  const body = pemStr.slice(header.length, pemStr.length - footer.length);
  if (body.includes('\r')) return null;
  const lines = body.split('\n');
  if (lines.length === 0) return null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length === 0 || line.length > 64) return null;
    if (i < lines.length - 1 && line.length !== 64) return null;
  }
  const b64 = lines.join('');
  const der = decodeCanonicalBase64(b64, expectedDerLen);
  if (!der) return null;
  if (encodeCanonicalPem(expectedLabel, der) !== pemStr) return null;
  return der;
}

function computeKeyFingerprint(edSpkiDer, mldsaSpkiDer) {
  if (!Buffer.isBuffer(edSpkiDer) || edSpkiDer.length !== ED25519_SPKI_LEN) {
    throw new Error(`Invalid Ed25519 SPKI DER length: ${edSpkiDer ? edSpkiDer.length : 0}`);
  }
  if (!Buffer.isBuffer(mldsaSpkiDer) || mldsaSpkiDer.length !== MLDSA65_SPKI_LEN) {
    throw new Error(`Invalid ML-DSA-65 SPKI DER length: ${mldsaSpkiDer ? mldsaSpkiDer.length : 0}`);
  }
  const lenEd = Buffer.alloc(4);
  lenEd.writeUInt32BE(ED25519_SPKI_LEN, 0);
  const lenMl = Buffer.alloc(4);
  lenMl.writeUInt32BE(MLDSA65_SPKI_LEN, 0);
  const h = crypto.createHash('sha256');
  h.update(Buffer.from(KEY_FP_PREFIX, 'utf8'));
  h.update(lenEd);
  h.update(edSpkiDer);
  h.update(lenMl);
  h.update(mldsaSpkiDer);
  return h.digest('hex');
}

function keyIdFromFingerprint(fp) {
  return 'znck_' + fp.slice(0, 32);
}

function checkpointSigningInput(body) {
  return Buffer.from(CHECKPOINT_PREFIX + canonicalJson(body), 'utf8');
}

function packSigningInput(body) {
  return Buffer.from(PACK_PREFIX + canonicalJson(body), 'utf8');
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function hasExactKeys(obj, expectedSorted) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const keys = Object.keys(obj).sort();
  if (keys.length !== expectedSorted.length) return false;
  for (let i = 0; i < keys.length; i++) {
    if (keys[i] !== expectedSorted[i]) return false;
  }
  return true;
}

/* ---------------- File Safety & Locking ---------------- */

function assertRegularNoSymlink(filePath) {
  let st;
  try {
    st = fs.lstatSync(filePath);
  } catch (e) {
    const err = new Error(`Cannot inspect ${filePath}: ${e.code || e.message}`);
    err.code = e.code;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refused symlink: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Refused non-regular file: ${filePath}`);
  }
  return st;
}

function readRegularUtf8(filePath) {
  assertRegularNoSymlink(filePath);
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`Refused non-regular file: ${filePath}`);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function ensurePrivateDir(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true, mode: DIR_MODE });
  }
  const st = fs.lstatSync(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refused non-directory or symlink at ${dirPath}`);
  }
  if (process.platform !== 'win32') {
    try { fs.chmodSync(dirPath, DIR_MODE); } catch (_) { /* best effort */ }
  }
}

function writeFileExclusive(filePath, content, mode = FILE_MODE) {
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, mode);
  try {
    if (process.platform !== 'win32') {
      try { fs.fchmodSync(fd, mode); } catch (_) { /* best effort */ }
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8');
    fs.writeSync(fd, buf, 0, buf.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function assertOwnerOnlyAccess(targetPath, { isDir = false } = {}) {
  const st = fs.lstatSync(targetPath);
  if (st.isSymbolicLink()) throw new Error(`Refused symlink: ${targetPath}`);
  if (isDir ? !st.isDirectory() : !st.isFile()) {
    throw new Error(`Refused unexpected file type: ${targetPath}`);
  }
  if (!isWindowsPlatform()) {
    if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw new Error(`Refused ${isDir ? 'key directory' : 'private key'} not owned by current user: ${targetPath}`);
    }
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`Refused ${isDir ? 'key directory' : 'private key'} with overly permissive mode ${(st.mode & 0o777).toString(8)}: ${targetPath}`);
    }
  } else {
    // Fail closed: if the ACL cannot be read and checked, the key is not used.
    const label = isDir ? 'key directory' : 'private key';
    let sddl;
    let userSid;
    try {
      userSid = currentWindowsUserSid();
      sddl = readWindowsSddl(targetPath);
    } catch (e) {
      throw new Error(`Refused ${label}: its Windows ACL could not be checked (${e.message}): ${targetPath}`);
    }
    let offender;
    try {
      offender = sddlOwnerOnlyViolation(sddl, userSid);
    } catch (e) {
      throw new Error(`Refused ${label}: its Windows ACL could not be parsed (${e.message}): ${targetPath}`);
    }
    if (offender !== null) {
      throw new Error(`Refused ${label} with a Windows ACL that grants access to ${offender}: ${targetPath}`);
    }
  }
}

/**
 * Makes the key directory private before any private key is written to it, then checks it.
 * Windows: removes inherited entries and grants the current account full control (inherited by
 * new files) with icacls, then checks the resulting ACL with the same rule as key loading.
 * POSIX: ensurePrivateDir already set mode 0700; the owner and mode are checked here.
 * Throws when the directory cannot be made private (fail closed).
 */
function securePrivateKeyDir(dirPath) {
  if (isWindowsPlatform()) {
    try {
      const userSid = currentWindowsUserSid();
      setWindowsOwnerOnlyDirAcl(dirPath, userSid);
    } catch (e) {
      throw new Error(`Refused key directory: an owner-only Windows ACL could not be set (${e.message}): ${dirPath}`);
    }
  }
  assertOwnerOnlyAccess(dirPath, { isDir: true });
}

/**
 * Writes private and public key files into a directory secured by securePrivateKeyDir, then checks
 * each private key file's access. On any failure, every file written by this call is removed and
 * the error is thrown, so no private key is left behind with unchecked access.
 * files: [{ name, content, isPrivate }]
 */
function writeKeyFilesChecked(dirPath, files) {
  const written = [];
  try {
    for (const f of files) {
      const p = path.join(dirPath, f.name);
      writeFileExclusive(p, f.content, FILE_MODE);
      written.push(p);
    }
    for (const f of files) {
      if (f.isPrivate) assertOwnerOnlyAccess(path.join(dirPath, f.name), { isDir: false });
    }
  } catch (e) {
    for (const p of written) {
      try { fs.unlinkSync(p); } catch (_) { /* best effort */ }
    }
    throw e;
  }
  return written;
}

/* ---------------- Windows ACL Checks (SDDL) ---------------- */

const SID_SYSTEM = 'S-1-5-18';
const SID_ADMINISTRATORS = 'S-1-5-32-544';
const SID_TRUSTED_INSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';
const SDDL_SID_ALIASES = { SY: SID_SYSTEM, BA: SID_ADMINISTRATORS };
const SDDL_RIGHTS = {
  GA: 0x10000000, GR: 0x80000000, GW: 0x40000000, GX: 0x20000000,
  RC: 0x20000, SD: 0x10000, WD: 0x40000, WO: 0x80000,
  CC: 0x1, DC: 0x2, LC: 0x4, SW: 0x8, RP: 0x10, WP: 0x20, DT: 0x40, LO: 0x80, CR: 0x100,
  FA: 0x1f01ff, FR: 0x120089, FW: 0x120116, FX: 0x1200a0,
  KA: 0xf003f, KR: 0x20019, KW: 0x20006, KX: 0x20019,
};
// Rights that let a principal change a file's content, or replace, rename or re-permission it.
const FILE_WRITE_RIGHTS = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000 | 0x2000000 | 0x10000000 | 0x40000000;
// Rights on a directory that let a principal remove, rename or re-permission what it holds.
const DIR_WRITE_RIGHTS = 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x2000000 | 0x10000000 | 0x40000000;
const DENY_ACE_TYPES = new Set(['D', 'OD', 'XD']);

const _winHooks = { platform: null, readSddl: null, userSid: null, setDirAcl: null };
let _cachedWinUserSid = null;
function _setWindowsAclTestHooks(hooks) {
  Object.assign(_winHooks, hooks || {});
  _cachedWinUserSid = null;
}
function _resetWindowsAclTestHooks() {
  _winHooks.platform = null;
  _winHooks.readSddl = null;
  _winHooks.userSid = null;
  _winHooks.setDirAcl = null;
  _cachedWinUserSid = null;
}
function isWindowsPlatform() {
  return (_winHooks.platform || process.platform) === 'win32';
}

function windowsSystemTool(exeName) {
  const sysRoot = process.env.SystemRoot && path.win32.isAbsolute(process.env.SystemRoot) ? process.env.SystemRoot : 'C:\\Windows';
  return path.win32.join(sysRoot, 'System32', exeName);
}

function currentWindowsUserSid() {
  if (typeof _winHooks.userSid === 'function') return _winHooks.userSid();
  if (_cachedWinUserSid) return _cachedWinUserSid;
  const out = execFileSync(windowsSystemTool('whoami.exe'), ['/user', '/fo', 'csv', '/nh'], {
    encoding: 'utf8',
    timeout: WIN_TOOL_TIMEOUT_MS,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const m = /"(S-1-[0-9]+(?:-[0-9]+)+)"\s*$/m.exec(out);
  if (!m) throw new Error('could not read the current account SID');
  _cachedWinUserSid = m[1];
  return _cachedWinUserSid;
}

function decodeToolText(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.slice(2).toString('utf16le');
  if (buf.length >= 2 && buf[1] === 0x00) return buf.toString('utf16le');
  return buf.toString('utf8');
}

// Returns the SDDL DACL string of one file or directory (icacls /save), or throws.
function readWindowsSddl(targetPath) {
  if (typeof _winHooks.readSddl === 'function') return _winHooks.readSddl(targetPath);
  return withPrivateTempDir((tmp) => {
    const outFile = path.join(tmp, 'acl.txt');
    execFileSync(windowsSystemTool('icacls.exe'), [targetPath, '/save', outFile, '/q'], {
      timeout: WIN_TOOL_TIMEOUT_MS,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const text = decodeToolText(fs.readFileSync(outFile));
    const lines = text.split(/\r?\n/).filter((l) => l.length > 0);
    const sddl = lines.find((l, i) => i > 0 && /^(?:O:|G:|D:)/.test(l));
    if (!sddl) throw new Error('icacls returned no security descriptor');
    return sddl;
  });
}

// Replaces a directory's ACL with one entry: full control for userSid, inherited by new files and
// subfolders. Explicit entries for other accounts are not removed here; the caller's ACL check
// refuses them.
function setWindowsOwnerOnlyDirAcl(dirPath, userSid) {
  if (typeof _winHooks.setDirAcl === 'function') return _winHooks.setDirAcl(dirPath, userSid);
  if (typeof userSid !== 'string' || !/^S-1-[0-9-]+$/.test(userSid)) throw new Error('no current account SID');
  execFileSync(windowsSystemTool('icacls.exe'), [dirPath, '/inheritance:r', '/grant:r', `*${userSid}:(OI)(CI)F`, '/q'], {
    timeout: WIN_TOOL_TIMEOUT_MS,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  return undefined;
}

function parseSddlRights(rights) {
  if (/^0x[0-9a-f]+$/i.test(rights)) return Number.parseInt(rights.slice(2), 16);
  if (rights.length === 0 || rights.length % 2 !== 0) return 0xffffffff;
  let mask = 0;
  for (let i = 0; i < rights.length; i += 2) {
    const v = SDDL_RIGHTS[rights.slice(i, i + 2).toUpperCase()];
    if (v === undefined) return 0xffffffff; // unknown right: assume the worst
    mask = (mask | v) >>> 0;
  }
  return mask >>> 0;
}

/**
 * Parses the DACL of an SDDL string into [{ type, flags, inheritOnly, rights, sid }]. Throws when
 * there is no DACL, the DACL is null (no access control) or an entry cannot be read.
 */
function parseSddlDacl(sddl) {
  if (typeof sddl !== 'string') throw new Error('no security descriptor');
  const m = /^(?:O:(?:[A-Z]{2}|S-[0-9-]+))?(?:G:(?:[A-Z]{2}|S-[0-9-]+))?D:([A-Z_]*)((?:\([^()]*\))*)/.exec(sddl.trim());
  if (!m) throw new Error('the security descriptor has no DACL');
  if (m[1].includes('NO_ACCESS_CONTROL')) throw new Error('the DACL is null (no access control)');
  const aces = [];
  const re = /\(([^()]*)\)/g;
  let a;
  while ((a = re.exec(m[2])) !== null) {
    const f = a[1].split(';');
    if (f.length < 6) throw new Error(`unreadable ACL entry (${a[1]})`);
    const type = f[0].toUpperCase();
    const flags = f[1].toUpperCase();
    const flagTokens = flags.match(/.{1,2}/g) || [];
    const sidRaw = f[5].toUpperCase();
    const sid = SDDL_SID_ALIASES[sidRaw] || sidRaw;
    aces.push({ type, flags, inheritOnly: flagTokens.includes('IO'), rights: parseSddlRights(f[2]), sid });
  }
  return aces;
}

// Owner-only rule for key files and the key directory: every entry that grants access to this
// object must be for the current account, SYSTEM or Administrators. Returns the first other
// principal found, or null.
function sddlOwnerOnlyViolation(sddl, userSid) {
  if (typeof userSid !== 'string' || !/^S-1-[0-9-]+$/.test(userSid)) throw new Error('no current account SID');
  const allowed = new Set([userSid.toUpperCase(), SID_SYSTEM, SID_ADMINISTRATORS]);
  for (const ace of parseSddlDacl(sddl)) {
    if (DENY_ACE_TYPES.has(ace.type) || ace.inheritOnly) continue;
    if (!allowed.has(ace.sid)) return ace.sid;
  }
  return null;
}

// Returns the first principal other than SYSTEM, Administrators or TrustedInstaller that can
// modify or replace this object, or null.
function sddlWriteByUntrustedPrincipal(sddl, { isDir = false } = {}) {
  const trusted = new Set([SID_SYSTEM, SID_ADMINISTRATORS, SID_TRUSTED_INSTALLER]);
  const mask = isDir ? DIR_WRITE_RIGHTS : FILE_WRITE_RIGHTS;
  for (const ace of parseSddlDacl(sddl)) {
    if (DENY_ACE_TYPES.has(ace.type) || ace.inheritOnly) continue;
    if (trusted.has(ace.sid)) continue;
    if ((ace.rights & mask) !== 0) return ace.sid;
  }
  return null;
}

function appendLineFsync(filePath, line) {
  if (fs.existsSync(filePath)) assertRegularNoSymlink(filePath);
  const flags = fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, FILE_MODE);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error(`Refused non-regular file: ${filePath}`);
    if (process.platform !== 'win32') {
      try { fs.fchmodSync(fd, FILE_MODE); } catch (_) { /* best effort */ }
    }
    let prefix = '';
    if (st.size > 0) {
      const lastByte = Buffer.alloc(1);
      fs.readSync(fd, lastByte, 0, 1, st.size - 1);
      if (lastByte[0] !== 0x0a) prefix = '\n';
    }
    const buf = Buffer.from(prefix + (line.endsWith('\n') ? line : line + '\n'), 'utf8');
    fs.writeSync(fd, buf, 0, buf.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

// waitMs: how long to wait for a busy lock (0 = one attempt). onBusy: if given, its result is
// returned when the lock stays busy, instead of an error.
// The sidecar lock uses the same protocol as the ledger write lock (lib/evidence.js): an exclusive
// lock file holding its owner's token, and a short-lived `<lock>.break` mutex that a process takes
// before it breaks a stale lock. Without the mutex, two waiters that both judged the lock stale could
// each remove "the" lock (the second removing a fresh lock another waiter had just created) and both
// proceed. The window is longer than the ledger's because a checkpoint does more work.
const SIDECAR_LOCK_STALE_MS = 15000;

function withSidecarLock(sidecarPath, fn, { waitMs = 5000, onBusy = null } = {}) {
  const lock = require('./evidence')._lock;
  const lockPath = sidecarPath + '.lock';
  ensurePrivateDir(path.dirname(sidecarPath));
  let token = null;
  try {
    token = lock.acquireLock(lockPath, Math.max(0, waitMs), SIDECAR_LOCK_STALE_MS);
    // Still ours? If it was taken over before we started, run nothing.
    if (!lock.ownsLock(lockPath, token)) throw new lock.EvidenceLockError('the lock was taken over');
  } catch (e) {
    if (token !== null) lock.releaseLock(lockPath, token);
    if (!(e instanceof lock.EvidenceLockError)) throw e;
    if (typeof onBusy === 'function') return onBusy();
    throw new Error(`Could not acquire checkpoint lock: ${lockPath}`);
  }
  try {
    return fn();
  } finally {
    lock.releaseLock(lockPath, token);
  }
}

/* ---------------- Crypto Backends (Native + OpenSSL CLI) ---------------- */

let _cachedNative = null;
let _cachedOpenssl = null;

function _resetBackendCache() {
  _cachedNative = null;
  _cachedOpenssl = null;
}

function probeNativeMldsa() {
  if (process.env.ZN_TEST_DISABLE_MLDSA === '1') return false;
  if (process.env.ZN_TEST_FORCE_OPENSSL === '1') return false;
  if (_cachedNative !== null) return _cachedNative;
  try {
    const kp = crypto.generateKeyPairSync('ml-dsa-65');
    const msg = Buffer.from('probe', 'utf8');
    const sig = crypto.sign(null, msg, kp.privateKey);
    const ok = sig.length === MLDSA65_SIG_LEN && crypto.verify(null, msg, kp.publicKey, sig);
    _cachedNative = Boolean(ok);
  } catch (_) {
    _cachedNative = false;
  }
  return _cachedNative;
}

function findAbsoluteOpensslCandidates() {
  const candidates = [];
  const seen = new Set();
  const add = (p) => {
    if (!p || !path.isAbsolute(p)) return;
    if (seen.has(p)) return;
    seen.add(p);
    candidates.push(p);
  };
  if (process.env.ZN_OPENSSL_BIN) {
    add(process.env.ZN_OPENSSL_BIN);
    return candidates;
  }
  // Every candidate, the override included, must also pass isTrustedOpensslBinary.
  const defaults = isWindowsPlatform()
    ? ['C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe', 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe']
    : ['/usr/bin/openssl', '/usr/local/bin/openssl', '/opt/homebrew/bin/openssl'];
  for (const d of defaults) add(d);
  const pathEnv = process.env.PATH || '';
  const exeName = isWindowsPlatform() ? 'openssl.exe' : 'openssl';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (dir && path.isAbsolute(dir)) add(path.join(dir, exeName));
  }
  return candidates;
}

function pathChain(p) {
  const chain = [];
  let cur = path.dirname(p);
  for (;;) {
    chain.push(cur);
    const up = path.dirname(cur);
    if (up === cur) break;
    cur = up;
  }
  return chain;
}

/**
 * A signature is only as trustworthy as the verifier binary, so an OpenSSL binary is used only
 * when no ordinary account can change it. POSIX: the binary (after resolving links) and every
 * directory above it, and above the path that was given, are owned by root and not writable by
 * group or others. Windows: only an absolute *.exe (never .cmd or .bat) that no principal other
 * than SYSTEM, Administrators or TrustedInstaller can modify or replace, nor any folder above it.
 * Any error means not trusted.
 */
function isTrustedOpensslBinary(bin) {
  try {
    if (typeof bin !== 'string' || bin.length === 0) return false;
    if (isWindowsPlatform()) {
      if (!path.win32.isAbsolute(bin) || !/\.exe$/i.test(bin)) return false;
      const st = fs.lstatSync(bin);
      if (st.isSymbolicLink() || !st.isFile()) return false;
      if (sddlWriteByUntrustedPrincipal(readWindowsSddl(bin), { isDir: false }) !== null) return false;
      for (const dir of pathChain(bin)) {
        if (sddlWriteByUntrustedPrincipal(readWindowsSddl(dir), { isDir: true }) !== null) return false;
      }
      return true;
    }
    if (!path.isAbsolute(bin)) return false;
    const real = fs.realpathSync(bin);
    const st = fs.statSync(real);
    if (!st.isFile()) return false;
    const rootOwnedNotShared = (s) => s.uid === 0 && (s.mode & 0o022) === 0;
    if (!rootOwnedNotShared(st)) return false;
    const lst = fs.lstatSync(bin);
    if (lst.isSymbolicLink() && !rootOwnedNotShared(lst)) return false;
    for (const dir of new Set([...pathChain(bin), ...pathChain(real)])) {
      const ds = fs.statSync(dir);
      if (!ds.isDirectory() || !rootOwnedNotShared(ds)) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function probeOpensslMldsa() {
  if (process.env.ZN_TEST_DISABLE_MLDSA === '1') return null;
  if (_cachedOpenssl !== null) return _cachedOpenssl || null;
  for (const bin of findAbsoluteOpensslCandidates()) {
    try {
      if (!fs.existsSync(bin)) continue;
      if (!isTrustedOpensslBinary(bin)) continue;
      const out = execFileSync(bin, ['list', '-signature-algorithms'], {
        encoding: 'utf8',
        timeout: OPENSSL_TIMEOUT_MS,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
      if (/ML-DSA-65/i.test(out)) {
        _cachedOpenssl = bin;
        return bin;
      }
    } catch (_) {
      // try next candidate
    }
  }
  _cachedOpenssl = '';
  return null;
}

function probeBackend({ allowSubprocess = true } = {}) {
  if (probeNativeMldsa()) return { available: true, mode: 'native', openssl: null };
  if (allowSubprocess) {
    const bin = probeOpensslMldsa();
    if (bin) return { available: true, mode: 'openssl', openssl: bin };
  }
  return { available: false, mode: 'none', openssl: null };
}

function withPrivateTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zn-ck-'));
  if (process.platform !== 'win32') {
    try { fs.chmodSync(dir, DIR_MODE); } catch (_) { /* best effort */ }
  }
  try {
    return fn(dir);
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) { /* best effort */ }
  }
}

function runOpenssl(bin, args) {
  return execFileSync(bin, args, {
    timeout: OPENSSL_TIMEOUT_MS,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
}

function generateHybridKeyPair(backend) {
  if (backend.mode === 'native') {
    const ed = crypto.generateKeyPairSync('ed25519');
    const ml = crypto.generateKeyPairSync('ml-dsa-65');
    const edPrivPem = ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const edPubDer = ed.publicKey.export({ type: 'spki', format: 'der' });
    const mlPrivPem = ml.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const mlPubDer = ml.publicKey.export({ type: 'spki', format: 'der' });
    return {
      edPrivPem,
      edPubPem: encodeCanonicalPem('PUBLIC KEY', edPubDer),
      edPubDer,
      mldsaPrivPem: mlPrivPem,
      mldsaPubPem: encodeCanonicalPem('PUBLIC KEY', mlPubDer),
      mldsaPubDer: mlPubDer,
      key_fingerprint: computeKeyFingerprint(edPubDer, mlPubDer),
    };
  }
  if (backend.mode === 'openssl') {
    return withPrivateTempDir((tmp) => {
      const edKey = path.join(tmp, 'ed.key');
      const mlKey = path.join(tmp, 'ml.key');
      runOpenssl(backend.openssl, ['genpkey', '-algorithm', 'ED25519', '-out', edKey]);
      runOpenssl(backend.openssl, ['genpkey', '-algorithm', 'ML-DSA-65', '-out', mlKey]);
      const edPrivPem = fs.readFileSync(edKey, 'utf8');
      const mlPrivPem = fs.readFileSync(mlKey, 'utf8');
      const edPubDer = runOpenssl(backend.openssl, ['pkey', '-in', edKey, '-pubout', '-outform', 'DER']);
      const mlPubDer = runOpenssl(backend.openssl, ['pkey', '-in', mlKey, '-pubout', '-outform', 'DER']);
      return {
        edPrivPem,
        edPubPem: encodeCanonicalPem('PUBLIC KEY', edPubDer),
        edPubDer,
        mldsaPrivPem: mlPrivPem,
        mldsaPubPem: encodeCanonicalPem('PUBLIC KEY', mlPubDer),
        mldsaPubDer: mlPubDer,
        key_fingerprint: computeKeyFingerprint(edPubDer, mlPubDer),
      };
    });
  }
  throw new Error('ML-DSA-65 backend unavailable');
}

function deriveSpkiDerFromPrivFile(privPath, backend) {
  assertRegularNoSymlink(privPath);
  if (backend.mode === 'native') {
    const pem = readRegularUtf8(privPath);
    const privObj = crypto.createPrivateKey(pem);
    const pubObj = crypto.createPublicKey(privObj);
    return pubObj.export({ type: 'spki', format: 'der' });
  }
  if (backend.mode === 'openssl') {
    // Pass existing 0600 key path directly; never copy private key to temp files.
    return runOpenssl(backend.openssl, ['pkey', '-in', privPath, '-pubout', '-outform', 'DER']);
  }
  throw new Error('ML-DSA-65 backend unavailable');
}

function signHybrid(signingInputBuf, edPrivPath, mldsaPrivPath, backend) {
  assertRegularNoSymlink(edPrivPath);
  assertRegularNoSymlink(mldsaPrivPath);
  if (backend.mode === 'native') {
    const edPriv = crypto.createPrivateKey(readRegularUtf8(edPrivPath));
    const mlPriv = crypto.createPrivateKey(readRegularUtf8(mldsaPrivPath));
    const edSig = crypto.sign(null, signingInputBuf, edPriv);
    const mlSig = crypto.sign(null, signingInputBuf, mlPriv);
    if (edSig.length !== ED25519_SIG_LEN || mlSig.length !== MLDSA65_SIG_LEN) {
      throw new Error('Unexpected signature length');
    }
    return {
      ed25519: edSig.toString('base64'),
      ml_dsa_65: mlSig.toString('base64'),
    };
  }
  if (backend.mode === 'openssl') {
    return withPrivateTempDir((tmp) => {
      const msgFile = path.join(tmp, 'msg.bin');
      const edSigFile = path.join(tmp, 'ed.sig');
      const mlSigFile = path.join(tmp, 'ml.sig');
      writeFileExclusive(msgFile, signingInputBuf, FILE_MODE);
      runOpenssl(backend.openssl, ['pkeyutl', '-sign', '-rawin', '-in', msgFile, '-inkey', edPrivPath, '-out', edSigFile]);
      runOpenssl(backend.openssl, ['pkeyutl', '-sign', '-rawin', '-in', msgFile, '-inkey', mldsaPrivPath, '-out', mlSigFile]);
      const edSig = fs.readFileSync(edSigFile);
      const mlSig = fs.readFileSync(mlSigFile);
      if (edSig.length !== ED25519_SIG_LEN || mlSig.length !== MLDSA65_SIG_LEN) {
        throw new Error('Unexpected signature length');
      }
      return {
        ed25519: edSig.toString('base64'),
        ml_dsa_65: mlSig.toString('base64'),
      };
    });
  }
  throw new Error('ML-DSA-65 backend unavailable');
}

function verifyHybrid(signingInputBuf, edPubPem, mldsaPubPem, edSigBuf, mldsaSigBuf, backend) {
  if (edSigBuf.length !== ED25519_SIG_LEN || mldsaSigBuf.length !== MLDSA65_SIG_LEN) return false;
  if (backend.mode === 'native') {
    try {
      const edPub = crypto.createPublicKey(edPubPem);
      const mlPub = crypto.createPublicKey(mldsaPubPem);
      const okEd = crypto.verify(null, signingInputBuf, edPub, edSigBuf);
      const okMl = crypto.verify(null, signingInputBuf, mlPub, mldsaSigBuf);
      return Boolean(okEd && okMl);
    } catch (_) {
      return false;
    }
  }
  if (backend.mode === 'openssl') {
    return withPrivateTempDir((tmp) => {
      const msgFile = path.join(tmp, 'msg.bin');
      const edPubFile = path.join(tmp, 'ed.pub');
      const mlPubFile = path.join(tmp, 'ml.pub');
      const edSigFile = path.join(tmp, 'ed.sig');
      const mlSigFile = path.join(tmp, 'ml.sig');
      writeFileExclusive(msgFile, signingInputBuf, FILE_MODE);
      writeFileExclusive(edPubFile, edPubPem, FILE_MODE);
      writeFileExclusive(mlPubFile, mldsaPubPem, FILE_MODE);
      writeFileExclusive(edSigFile, edSigBuf, FILE_MODE);
      writeFileExclusive(mlSigFile, mldsaSigBuf, FILE_MODE);
      try {
        runOpenssl(backend.openssl, ['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', edPubFile, '-in', msgFile, '-sigfile', edSigFile]);
        runOpenssl(backend.openssl, ['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', mlPubFile, '-in', msgFile, '-sigfile', mlSigFile]);
        return true;
      } catch (_) {
        return false;
      }
    });
  }
  throw new Error('ML-DSA-65 backend unavailable');
}

/* ---------------- Key Store Helpers ---------------- */

function defaultKeyDir(znDir) {
  return path.join(znDir, 'keys');
}

function defaultSidecarPath(ledgerPath) {
  return path.join(path.dirname(ledgerPath), SIDECAR_NAME);
}

function hasAnyActiveKeyFile(keyDir) {
  return Object.values(KEY_FILES).some((f) => fs.existsSync(path.join(keyDir, f)));
}

function hasAllActiveKeyFiles(keyDir) {
  return Object.values(KEY_FILES).every((f) => fs.existsSync(path.join(keyDir, f)));
}

function hasAllActivePubFiles(keyDir) {
  return fs.existsSync(path.join(keyDir, KEY_FILES.edPub)) && fs.existsSync(path.join(keyDir, KEY_FILES.mldsaPub));
}

function loadPubPairFromFiles(edPubPath, mldsaPubPath) {
  const edPubPem = readRegularUtf8(edPubPath);
  const mldsaPubPem = readRegularUtf8(mldsaPubPath);
  const edPubDer = decodeCanonicalPem(edPubPem, 'PUBLIC KEY', ED25519_SPKI_LEN);
  const mldsaPubDer = decodeCanonicalPem(mldsaPubPem, 'PUBLIC KEY', MLDSA65_SPKI_LEN);
  if (!edPubDer) throw new Error(`Corrupt or non-canonical Ed25519 public key: ${edPubPath}`);
  if (!mldsaPubDer) throw new Error(`Corrupt or non-canonical ML-DSA-65 public key: ${mldsaPubPath}`);
  const key_fingerprint = computeKeyFingerprint(edPubDer, mldsaPubDer);
  return {
    edPubPem,
    mldsaPubPem,
    edPubDer,
    mldsaPubDer,
    key_fingerprint,
    key_id: keyIdFromFingerprint(key_fingerprint),
  };
}

/**
 * Loads the active key pair and verifies all 4 files exist,
 * are regular non-symlinks, and both private keys derive the exact active public keys
 * yielding one consistent key_fingerprint.
 */
function loadVerifiedActiveKeyPair(keyDir, backend, { allowPending = false } = {}) {
  if (!allowPending && Object.values(PENDING_FILES).some((f) => fs.existsSync(path.join(keyDir, f)))) {
    throw new Error(`Incomplete key rotation (pending-* files present in ${keyDir}); run "zn-gate evidence keygen --rotate" to finish rotation`);
  }
  assertOwnerOnlyAccess(keyDir, { isDir: true });
  const edPrivPath = path.join(keyDir, KEY_FILES.edPriv);
  const edPubPath = path.join(keyDir, KEY_FILES.edPub);
  const mldsaPrivPath = path.join(keyDir, KEY_FILES.mldsaPriv);
  const mldsaPubPath = path.join(keyDir, KEY_FILES.mldsaPub);
  if (!hasAllActiveKeyFiles(keyDir)) {
    throw new Error(`Incomplete active checkpoint key set in ${keyDir}`);
  }
  assertOwnerOnlyAccess(edPrivPath, { isDir: false });
  assertOwnerOnlyAccess(mldsaPrivPath, { isDir: false });
  const pub = loadPubPairFromFiles(edPubPath, mldsaPubPath);
  const derivedEd = deriveSpkiDerFromPrivFile(edPrivPath, backend);
  const derivedMl = deriveSpkiDerFromPrivFile(mldsaPrivPath, backend);
  if (!derivedEd.equals(pub.edPubDer)) {
    throw new Error(`Active Ed25519 private key does not match public key in ${keyDir}`);
  }
  if (!derivedMl.equals(pub.mldsaPubDer)) {
    throw new Error(`Active ML-DSA-65 private key does not match public key in ${keyDir}`);
  }
  const derivedFp = computeKeyFingerprint(derivedEd, derivedMl);
  if (derivedFp !== pub.key_fingerprint) {
    throw new Error(`Active key pair fingerprint mismatch in ${keyDir}`);
  }
  return { ...pub, edPrivPath, edPubPath, mldsaPrivPath, mldsaPubPath };
}

// Quotes a path for a POSIX shell command shown to the user.
function shQuote(p) {
  return /^[A-Za-z0-9_./=:@%+-]+$/.test(p) ? p : `'${p.replace(/'/g, `'"'"'`)}'`;
}

// Refuses a key folder or public key file that another account could change: another account could swap the
// keys a check trusts. POSIX: the owner must be the current user and group and others must not have write access
// (lstat, so a link is judged as itself). Windows has no owner or mode to read this way: the key folder keygen
// creates already gets an owner-only access list (securePrivateKeyDir), and other folders are not checked here.
function refuseSharedKeyPath(target, isDir = true) {
  if (process.platform === 'win32' || typeof process.geteuid !== 'function') return;
  const st = fs.lstatSync(target);
  const what = isDir ? 'folder' : 'file';
  const quoted = shQuote(target);
  if (st.uid !== process.geteuid()) {
    const fix = `sudo chown${isDir ? ' -R' : ''} "$(id -un)" ${quoted}`;
    throw new Error(`Refused key ${what} ${target}: it belongs to another user, who could change the keys it trusts. If it is yours, take it over with: ${fix}`);
  }
  if ((st.mode & 0o022) !== 0) {
    throw new Error(`Refused key ${what} ${target}: other users can write to it (mode ${(st.mode & 0o777).toString(8)}), so they could change the keys it trusts. Fix it with: chmod go-w ${quoted}`);
  }
}

// The public keys a check trusts: the active pair in keyDir and every pair under keyDir/trusted. znDir is the zn
// state folder when keyDir is its default keys folder; it is checked too, because whoever can write to it can
// replace the keys folder.
function loadTrustedKeyMap(keyDir, znDir = null) {
  const map = new Map();
  if (!fs.existsSync(keyDir)) return map;
  if (znDir) {
    let zst = null;
    try { zst = fs.lstatSync(znDir); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (zst) {
      if (zst.isSymbolicLink() || !zst.isDirectory()) {
        throw new Error(`Refused non-directory or symlink zn folder: ${znDir}`);
      }
      refuseSharedKeyPath(znDir);
    }
  }
  const st = fs.lstatSync(keyDir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refused non-directory or symlink key dir: ${keyDir}`);
  }
  refuseSharedKeyPath(keyDir);
  const edPubPath = path.join(keyDir, KEY_FILES.edPub);
  const mldsaPubPath = path.join(keyDir, KEY_FILES.mldsaPub);
  const hasEd = fs.existsSync(edPubPath);
  const hasMl = fs.existsSync(mldsaPubPath);
  if (hasEd !== hasMl) {
    throw new Error(`Incomplete active public key pair in ${keyDir}`);
  }
  if (hasEd && hasMl) {
    refuseSharedKeyPath(edPubPath, false);
    refuseSharedKeyPath(mldsaPubPath, false);
    const pair = loadPubPairFromFiles(edPubPath, mldsaPubPath);
    map.set(pair.key_fingerprint, pair);
  }
  const trustedRoot = path.join(keyDir, 'trusted');
  if (fs.existsSync(trustedRoot)) {
    const tst = fs.lstatSync(trustedRoot);
    if (tst.isSymbolicLink() || !tst.isDirectory()) {
      throw new Error(`Refused non-directory or symlink at ${trustedRoot}`);
    }
    refuseSharedKeyPath(trustedRoot);
    for (const entry of fs.readdirSync(trustedRoot)) {
      const sub = path.join(trustedRoot, entry);
      const sst = fs.lstatSync(sub);
      if (sst.isSymbolicLink() || !sst.isDirectory()) {
        throw new Error(`Refused non-directory or symlink in trusted keys: ${sub}`);
      }
      refuseSharedKeyPath(sub);
      const subEd = path.join(sub, 'ed25519.pub');
      const subMl = path.join(sub, 'mldsa65.pub');
      for (const f of [subEd, subMl]) {
        let exists = true;
        try { fs.lstatSync(f); } catch { exists = false; }
        if (exists) refuseSharedKeyPath(f, false);
      }
      const pair = loadPubPairFromFiles(subEd, subMl);
      if (entry !== pair.key_id) {
        throw new Error(`Trusted key folder ${entry} does not match recomputed key_id ${pair.key_id}`);
      }
      map.set(pair.key_fingerprint, pair);
    }
  }
  return map;
}

/* ---------------- Schema Validation (Checkpoint & Pack) ---------------- */

function parseAndValidateCheckpointLine(rawLine) {
  let obj;
  try {
    obj = JSON.parse(rawLine);
  } catch (e) {
    return { ok: false, error: `Invalid checkpoint JSON: ${e.message}` };
  }
  if (!hasExactKeys(obj, CHECKPOINT_RECORD_KEYS)) {
    return { ok: false, error: 'Checkpoint has unexpected or missing top-level keys' };
  }
  if (obj.version !== 1) return { ok: false, error: 'Unsupported checkpoint version' };
  if (obj.kind !== 'ledger-checkpoint') return { ok: false, error: 'Invalid checkpoint kind' };
  if (obj.algorithm !== ALGORITHM) return { ok: false, error: `Unsupported algorithm: ${obj.algorithm}` };
  if (typeof obj.key_fingerprint !== 'string' || !HEX64_RE.test(obj.key_fingerprint)) {
    return { ok: false, error: 'Invalid key_fingerprint' };
  }
  if (obj.key_id !== keyIdFromFingerprint(obj.key_fingerprint)) {
    return { ok: false, error: 'key_id does not match key_fingerprint' };
  }
  if (obj.next_key_fingerprint !== null) {
    if (typeof obj.next_key_fingerprint !== 'string' || !HEX64_RE.test(obj.next_key_fingerprint) || obj.next_key_fingerprint === obj.key_fingerprint) {
      return { ok: false, error: 'Invalid next_key_fingerprint' };
    }
  }
  if (typeof obj.prev_checkpoint_hash !== 'string' || !HEX64_RE.test(obj.prev_checkpoint_hash)) {
    return { ok: false, error: 'Invalid prev_checkpoint_hash' };
  }
  if (typeof obj.record_count !== 'number' || !Number.isInteger(obj.record_count) || obj.record_count < 0 || obj.record_count > MAX_SAFE_INT) {
    return { ok: false, error: 'Invalid record_count' };
  }
  if (!isValidUtcTimestamp(obj.timestamp_utc)) {
    return { ok: false, error: 'Invalid timestamp_utc' };
  }
  if (typeof obj.tip_record_hash !== 'string' || !HEX64_RE.test(obj.tip_record_hash)) {
    return { ok: false, error: 'Invalid tip_record_hash' };
  }
  // record_count 0 is only valid as the genesis checkpoint that keygen signs over an empty ledger:
  // first in the chain, empty-ledger tip, no key handoff.
  if (obj.record_count === 0 && (obj.tip_record_hash !== GENESIS_HASH || obj.prev_checkpoint_hash !== GENESIS_HASH || obj.next_key_fingerprint !== null)) {
    return { ok: false, error: 'Invalid genesis checkpoint (record_count 0)' };
  }
  if (typeof obj.checkpoint_hash !== 'string' || !HEX64_RE.test(obj.checkpoint_hash)) {
    return { ok: false, error: 'Invalid checkpoint_hash' };
  }
  if (!hasExactKeys(obj.signatures, ['ed25519', 'ml_dsa_65'])) {
    return { ok: false, error: 'Invalid signatures object' };
  }
  const edSigBuf = decodeCanonicalBase64(obj.signatures.ed25519, ED25519_SIG_LEN);
  const mlSigBuf = decodeCanonicalBase64(obj.signatures.ml_dsa_65, MLDSA65_SIG_LEN);
  if (!edSigBuf) return { ok: false, error: 'Invalid or non-canonical Ed25519 signature base64' };
  if (!mlSigBuf) return { ok: false, error: 'Invalid or non-canonical ML-DSA-65 signature base64' };

  // Stored-bytes canonical round-trip check (rejects duplicate keys, extra spaces, 1.0, alt escapes).
  let canonical;
  try {
    canonical = canonicalJson(obj);
  } catch (e) {
    return { ok: false, error: `Canonical serialization error: ${e.message}` };
  }
  if (canonical !== rawLine) {
    return { ok: false, error: 'Checkpoint line is not byte-for-byte canonical JSON' };
  }

  const body = {};
  for (const k of CHECKPOINT_BODY_KEYS) body[k] = obj[k];
  const signingInput = checkpointSigningInput(body);
  const recomputedHash = sha256Hex(signingInput);
  if (recomputedHash !== obj.checkpoint_hash) {
    return { ok: false, error: 'checkpoint_hash does not match signing_input SHA-256' };
  }

  return { ok: true, obj, body, signingInput, edSigBuf, mlSigBuf };
}

function parseAndValidatePackSig(rawBytesStr) {
  const rawTrimmed = rawBytesStr.endsWith('\n') ? rawBytesStr.slice(0, -1) : rawBytesStr;
  if (rawTrimmed.includes('\n') || rawTrimmed.includes('\r')) {
    return { ok: false, error: 'checkpoint.sig.json must be a single canonical JSON line' };
  }
  let obj;
  try {
    obj = JSON.parse(rawTrimmed);
  } catch (e) {
    return { ok: false, error: `Invalid checkpoint.sig.json: ${e.message}` };
  }
  if (!hasExactKeys(obj, PACK_RECORD_KEYS)) {
    return { ok: false, error: 'checkpoint.sig.json has unexpected or missing top-level keys' };
  }
  if (obj.version !== 1) return { ok: false, error: 'Unsupported pack signature version' };
  if (obj.kind !== 'evidence-pack-checkpoint') return { ok: false, error: 'Invalid pack signature kind' };
  if (obj.algorithm !== ALGORITHM) return { ok: false, error: `Unsupported algorithm: ${obj.algorithm}` };
  if (typeof obj.chain_records !== 'number' || !Number.isInteger(obj.chain_records) || obj.chain_records < 0 || obj.chain_records > MAX_SAFE_INT) {
    return { ok: false, error: 'Invalid chain_records' };
  }
  if (obj.chain_records === 0) {
    if (obj.chain_tip_record_hash !== null) return { ok: false, error: 'chain_tip_record_hash must be null when chain_records is 0' };
  } else if (typeof obj.chain_tip_record_hash !== 'string' || !HEX64_RE.test(obj.chain_tip_record_hash)) {
    return { ok: false, error: 'Invalid chain_tip_record_hash' };
  }
  if (typeof obj.key_fingerprint !== 'string' || !HEX64_RE.test(obj.key_fingerprint)) {
    return { ok: false, error: 'Invalid key_fingerprint' };
  }
  if (obj.key_id !== keyIdFromFingerprint(obj.key_fingerprint)) {
    return { ok: false, error: 'key_id does not match key_fingerprint' };
  }
  if (typeof obj.manifest_sha256 !== 'string' || !HEX64_RE.test(obj.manifest_sha256)) {
    return { ok: false, error: 'Invalid manifest_sha256' };
  }
  if (!isValidUtcTimestamp(obj.signed_at_utc)) {
    return { ok: false, error: 'Invalid signed_at_utc' };
  }
  if (!hasExactKeys(obj.public_keys, ['ed25519_spki_pem', 'ml_dsa_65_spki_pem'])) {
    return { ok: false, error: 'Invalid public_keys object' };
  }
  const edPubDer = decodeCanonicalPem(obj.public_keys.ed25519_spki_pem, 'PUBLIC KEY', ED25519_SPKI_LEN);
  const mlPubDer = decodeCanonicalPem(obj.public_keys.ml_dsa_65_spki_pem, 'PUBLIC KEY', MLDSA65_SPKI_LEN);
  if (!edPubDer) return { ok: false, error: 'Invalid or non-canonical ed25519_spki_pem' };
  if (!mlPubDer) return { ok: false, error: 'Invalid or non-canonical ml_dsa_65_spki_pem' };
  const fp = computeKeyFingerprint(edPubDer, mlPubDer);
  if (fp !== obj.key_fingerprint) {
    return { ok: false, error: 'public_keys do not hash to key_fingerprint' };
  }
  if (!hasExactKeys(obj.signatures, ['ed25519', 'ml_dsa_65'])) {
    return { ok: false, error: 'Invalid signatures object' };
  }
  const edSigBuf = decodeCanonicalBase64(obj.signatures.ed25519, ED25519_SIG_LEN);
  const mlSigBuf = decodeCanonicalBase64(obj.signatures.ml_dsa_65, MLDSA65_SIG_LEN);
  if (!edSigBuf) return { ok: false, error: 'Invalid or non-canonical Ed25519 signature base64' };
  if (!mlSigBuf) return { ok: false, error: 'Invalid or non-canonical ML-DSA-65 signature base64' };

  let canonical;
  try {
    canonical = canonicalJson(obj);
  } catch (e) {
    return { ok: false, error: `Canonical serialization error: ${e.message}` };
  }
  if (canonical !== rawTrimmed) {
    return { ok: false, error: 'checkpoint.sig.json is not byte-for-byte canonical JSON' };
  }

  const body = {};
  for (const k of PACK_BODY_KEYS) body[k] = obj[k];
  const signingInput = packSigningInput(body);
  return { ok: true, obj, body, signingInput, edPubDer, mlPubDer, edSigBuf, mlSigBuf };
}

/* ---------------- Sidecar Reading & Truncated-Tail Recovery ---------------- */

function sidecarTruncatedRecoveryProcedure(sidecarPath, keyDir) {
  return [
    `The checkpoint sidecar ${sidecarPath} ends with an incomplete line (cut off by a crash or disk-full write).`,
    'Recovery procedure:',
    `  1. Back up ${sidecarPath} before editing.`,
    '  2. Remove only the incomplete trailing bytes after the last newline so the file ends on a complete JSON line.',
    '  3. Re-run "zn-gate evidence --verify" to confirm all remaining checkpoints verify.',
    `  4. If pending-*.key files exist in ${keyDir} (crash during key rotation), re-run "zn-gate evidence keygen --rotate" to resume or cleanly restart the rotation (if the cut line was the handoff, --rotate discards stale pending keys and starts cleanly; if the handoff was complete, --rotate finishes installing the new key).`,
    '  5. Otherwise run "zn-gate evidence checkpoint" to write a fresh checkpoint for the current ledger tip.',
  ].join('\n');
}

function readSidecarLines(sidecarPath) {
  if (!fs.existsSync(sidecarPath)) return { exists: false, lines: [], truncatedTail: false };
  const raw = readRegularUtf8(sidecarPath);
  if (raw.length === 0) return { exists: true, lines: [], truncatedTail: false };
  const endsWithLf = raw.endsWith('\n');
  const rawParts = endsWithLf ? raw.slice(0, -1).split('\n') : raw.split('\n');
  if (!endsWithLf && rawParts.length > 0) {
    return { exists: true, lines: rawParts.slice(0, -1), truncatedTail: true };
  }
  return { exists: true, lines: rawParts, truncatedTail: false };
}

function readLastSidecarRecord(sidecarPath) {
  const { exists, lines, truncatedTail } = readSidecarLines(sidecarPath);
  if (truncatedTail) {
    const err = new Error(`Checkpoint sidecar ${sidecarPath} has a truncated trailing line`);
    err.truncatedTail = true;
    throw err;
  }
  if (!exists || lines.length === 0) return null;
  const parsed = parseAndValidateCheckpointLine(lines[lines.length - 1]);
  if (!parsed.ok) throw new Error(`Corrupt last checkpoint line: ${parsed.error}`);
  return parsed.obj;
}

/* ---------------- Signing Checkpoints ---------------- */

function buildAndAppendCheckpoint({
  ledgerPath,
  sidecarPath,
  keyDir,
  recordCount,
  tipRecordHash,
  nextKeyFingerprint = null,
  backend,
  now = new Date(),
  skipHandoffGuard = false,
  allowGenesis = false,
}) {
  const isGenesis = allowGenesis && recordCount === 0;
  if (!Number.isInteger(recordCount) || (recordCount < 1 && !isGenesis) || recordCount > MAX_SAFE_INT) {
    throw new Error('Cannot sign checkpoint for empty ledger');
  }
  if (!HEX64_RE.test(tipRecordHash)) {
    throw new Error('Invalid tip_record_hash');
  }
  if (isGenesis && (tipRecordHash !== GENESIS_HASH || nextKeyFingerprint !== null)) {
    throw new Error('Invalid genesis checkpoint');
  }
  const active = loadVerifiedActiveKeyPair(keyDir, backend, { allowPending: nextKeyFingerprint !== null });
  const last = readLastSidecarRecord(sidecarPath);
  if (isGenesis && last) {
    throw new Error('A genesis checkpoint can only start a new checkpoint chain');
  }

  // Terminal handoff guard: refuse signing after a terminal handoff by the active key.
  if (!skipHandoffGuard && last && last.next_key_fingerprint !== null && last.key_fingerprint === active.key_fingerprint) {
    const err = new Error("incomplete key rotation: run 'zn-gate evidence keygen --rotate' to finish rotation before signing new checkpoints");
    err.code = 'INCOMPLETE_ROTATION';
    throw err;
  }

  const prevHash = last ? last.checkpoint_hash : GENESIS_HASH;
  const body = {
    algorithm: ALGORITHM,
    key_fingerprint: active.key_fingerprint,
    key_id: active.key_id,
    kind: 'ledger-checkpoint',
    next_key_fingerprint: nextKeyFingerprint,
    prev_checkpoint_hash: prevHash,
    record_count: recordCount,
    timestamp_utc: formatUtcTimestamp(now),
    tip_record_hash: tipRecordHash,
    version: 1,
  };
  const signingInput = checkpointSigningInput(body);
  const checkpoint_hash = sha256Hex(signingInput);
  const signatures = signHybrid(signingInput, active.edPrivPath, active.mldsaPrivPath, backend);
  const record = { ...body, checkpoint_hash, signatures };
  const line = canonicalJson(record);
  appendLineFsync(sidecarPath, line + '\n');
  return { record, line };
}

/* ---------------- Keygen & Crash-Safe Rotation ---------------- */

function collectLedgerState(ledgerPath, verifyLedgerFn) {
  const res = verifyLedgerFn(ledgerPath);
  if (!res.valid) return { valid: false, error: res.error, truncated_tail: Boolean(res.truncated_tail), total: res.total || 0, recordHashes: [] };
  const recordHashes = [];
  if (res.total > 0 && fs.existsSync(ledgerPath)) {
    // Same rules as the chain check: a link to the log is followed (reading only) and a line of
    // only spaces, tabs or CR is skipped.
    const raw = readRegularText(ledgerPath);
    const lines = raw.split('\n').filter((l) => !/^[ \t\r]*$/.test(l));
    for (const l of lines) {
      const rec = JSON.parse(l);
      recordHashes.push(rec.record_hash);
    }
  }
  return { valid: true, total: res.total, tip_record_hash: res.tip_record_hash, recordHashes };
}

function keygen({ ledgerPath, keyDir, sidecarPath, verifyLedgerFn, now = new Date() }) {
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return {
      exitCode: 3,
      error: 'ML-DSA-65 signing is not available in this runtime (requires Node.js built with OpenSSL 3.5+ ML-DSA-65 support, or a trusted OpenSSL 3.5+ openssl program: one ordinary accounts cannot change, such as a root-owned binary that is not group- or world-writable, or on Windows one whose ACL lets only SYSTEM, Administrators or TrustedInstaller change it; an openssl owned by your own account is not used). No files were modified.',
    };
  }
  const kDir = keyDir || defaultKeyDir(path.dirname(ledgerPath));
  const sPath = sidecarPath || defaultSidecarPath(ledgerPath);
  ensurePrivateDir(kDir);
  if (hasAnyActiveKeyFile(kDir)) {
    return {
      exitCode: 1,
      error: `Checkpoint keys already exist in ${kDir}. Use "zn-gate evidence keygen --rotate" to rotate keys.`,
    };
  }
  const kp = generateHybridKeyPair(backend);
  try {
    securePrivateKeyDir(kDir);
    writeKeyFilesChecked(kDir, [
      { name: KEY_FILES.edPriv, content: kp.edPrivPem, isPrivate: true },
      { name: KEY_FILES.edPub, content: kp.edPubPem, isPrivate: false },
      { name: KEY_FILES.mldsaPriv, content: kp.mldsaPrivPem, isPrivate: true },
      { name: KEY_FILES.mldsaPub, content: kp.mldsaPubPem, isPrivate: false },
    ]);
  } catch (e) {
    return { exitCode: 1, error: `${e.message}. No keys were kept.` };
  }

  // The first checkpoint is always signed here: over the current tip when the ledger has records,
  // or a genesis checkpoint (record_count 0) when it is empty or missing. So once keys exist the
  // checkpoint file is never legitimately empty, and a deleted checkpoint file is still detected.
  let initialCheckpoint = null;
  let ledgerNote = null;
  const emptyNote = 'Ledger is empty; signed a genesis checkpoint (record_count 0). Later checkpoints are signed automatically while events are recorded (settings evidence.checkpointIntervalRecords and evidence.checkpointIntervalSeconds), or with "zn-gate evidence checkpoint".';
  const ledgerExists = fs.existsSync(ledgerPath);
  const ledger = verifyLedgerFn && ledgerExists ? collectLedgerState(ledgerPath, verifyLedgerFn) : null;
  if (ledger && ledger.valid && ledger.total > 0) {
    withSidecarLock(sPath, () => {
      initialCheckpoint = buildAndAppendCheckpoint({
        ledgerPath,
        sidecarPath: sPath,
        keyDir: kDir,
        recordCount: ledger.total,
        tipRecordHash: ledger.tip_record_hash,
        backend,
        now,
      });
    });
  } else if (!ledgerExists || (ledger && ledger.valid && ledger.total === 0)) {
    withSidecarLock(sPath, () => {
      if (readLastSidecarRecord(sPath)) {
        ledgerNote = `Ledger is empty but ${sPath} already holds checkpoints; no genesis checkpoint was written. Move that file aside to start a new checkpoint chain.`;
        return;
      }
      initialCheckpoint = buildAndAppendCheckpoint({
        ledgerPath,
        sidecarPath: sPath,
        keyDir: kDir,
        recordCount: 0,
        tipRecordHash: GENESIS_HASH,
        backend,
        now,
        allowGenesis: true,
      });
      ledgerNote = emptyNote;
    });
  } else if (ledger) {
    ledgerNote = `Ledger could not be verified (${ledger.error}); no initial checkpoint was written.`;
  } else {
    ledgerNote = 'No ledger verifier was available; no initial checkpoint was written.';
  }

  return {
    exitCode: 0,
    key_fingerprint: kp.key_fingerprint,
    key_id: keyIdFromFingerprint(kp.key_fingerprint),
    key_dir: kDir,
    initial_checkpoint: initialCheckpoint ? initialCheckpoint.record : null,
    note: ledgerNote,
  };
}

function unlinkIfExists(p) {
  try {
    fs.unlinkSync(p);
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
  }
}

function installPendingPairAtomic(keyDir) {
  const pairs = [
    [PENDING_FILES.edPriv, KEY_FILES.edPriv],
    [PENDING_FILES.edPub, KEY_FILES.edPub],
    [PENDING_FILES.mldsaPriv, KEY_FILES.mldsaPriv],
    [PENDING_FILES.mldsaPub, KEY_FILES.mldsaPub],
  ];
  for (const [pendName, activeName] of pairs) {
    const src = path.join(keyDir, pendName);
    const dst = path.join(keyDir, activeName);
    if (!fs.existsSync(src)) {
      // partial Step 4 resume — this file may already be installed.
      if (!fs.existsSync(dst)) {
        throw new Error(`Missing both ${pendName} and ${activeName} during rotation install`);
      }
      continue;
    }
    assertRegularNoSymlink(src);
    if (process.platform === 'win32') {
      // tolerate missing target on Windows.
      unlinkIfExists(dst);
    }
    fs.renameSync(src, dst);
  }
}

function archivePubPair(keyDir, pubPair) {
  const trustedRoot = path.join(keyDir, 'trusted');
  ensurePrivateDir(trustedRoot);
  const targetDir = path.join(trustedRoot, pubPair.key_id);
  ensurePrivateDir(targetDir);
  const edDst = path.join(targetDir, 'ed25519.pub');
  const mlDst = path.join(targetDir, 'mldsa65.pub');
  if (!fs.existsSync(edDst)) writeFileExclusive(edDst, pubPair.edPubPem, FILE_MODE);
  if (!fs.existsSync(mlDst)) writeFileExclusive(mlDst, pubPair.mldsaPubPem, FILE_MODE);
}

function resolveCandidateK2ForResume(keyDir, expectedFp, backend) {
  // in a partial Step 4 crash, each of the 4 K2 files is either at pending-* or already at checkpoint-*.
  const edPubPath = fs.existsSync(path.join(keyDir, PENDING_FILES.edPub))
    ? path.join(keyDir, PENDING_FILES.edPub)
    : path.join(keyDir, KEY_FILES.edPub);
  const mlPubPath = fs.existsSync(path.join(keyDir, PENDING_FILES.mldsaPub))
    ? path.join(keyDir, PENDING_FILES.mldsaPub)
    : path.join(keyDir, KEY_FILES.mldsaPub);
  const edPrivPath = fs.existsSync(path.join(keyDir, PENDING_FILES.edPriv))
    ? path.join(keyDir, PENDING_FILES.edPriv)
    : path.join(keyDir, KEY_FILES.edPriv);
  const mlPrivPath = fs.existsSync(path.join(keyDir, PENDING_FILES.mldsaPriv))
    ? path.join(keyDir, PENDING_FILES.mldsaPriv)
    : path.join(keyDir, KEY_FILES.mldsaPriv);
  if (![edPubPath, mlPubPath, edPrivPath, mlPrivPath].every((p) => fs.existsSync(p))) return null;
  try {
    const pub = loadPubPairFromFiles(edPubPath, mlPubPath);
    if (pub.key_fingerprint !== expectedFp) return null;
    const derivedEd = deriveSpkiDerFromPrivFile(edPrivPath, backend);
    const derivedMl = deriveSpkiDerFromPrivFile(mlPrivPath, backend);
    if (!derivedEd.equals(pub.edPubDer) || !derivedMl.equals(pub.mldsaPubDer)) return null;
    return pub;
  } catch (_) {
    return null;
  }
}

function rotateKeys({ ledgerPath, keyDir, sidecarPath, verifyLedgerFn, now = new Date(), _stopAfterStep = null }) {
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return {
      exitCode: 3,
      error: 'ML-DSA-65 signing is not available in this runtime. Key rotation aborted without modifying disk.',
    };
  }
  const kDir = keyDir || defaultKeyDir(path.dirname(ledgerPath));
  const sPath = sidecarPath || defaultSidecarPath(ledgerPath);
  if (!fs.existsSync(kDir)) {
    return { exitCode: 1, error: `No checkpoint key directory at ${kDir}. Run "zn-gate evidence keygen" first.` };
  }

  return withSidecarLock(sPath, () => {
    const ledger = collectLedgerState(ledgerPath, verifyLedgerFn);
    if (!ledger.valid) {
      return { exitCode: 1, error: `Cannot rotate keys while ledger is damaged: ${ledger.error}` };
    }
    if (ledger.total === 0) {
      return { exitCode: 1, error: 'Cannot rotate keys on an empty ledger.' };
    }

    let last = null;
    try {
      last = readLastSidecarRecord(sPath);
    } catch (e) {
      return { exitCode: 1, error: e.truncatedTail ? sidecarTruncatedRecoveryProcedure(sPath, kDir) : e.message };
    }

    const anyPending = Object.values(PENDING_FILES).some((f) => fs.existsSync(path.join(kDir, f)));
    let resumingFromStep3 = false;

    if (last && last.next_key_fingerprint !== null) {
      // Sidecar ends with a terminal handoff to K2. Check if pending/partial Step 4 matches K2.
      const k2Candidate = resolveCandidateK2ForResume(kDir, last.next_key_fingerprint, backend);
      if (k2Candidate) {
        resumingFromStep3 = true;
      } else {
        return {
          exitCode: 1,
          error: `Sidecar ends with handoff to ${last.next_key_fingerprint}, but matching pending/new keys were not found in ${kDir}.`,
        };
      }
    } else if (anyPending) {
      // Crash before Step 2: remove stale pending-* files and start fresh.
      for (const f of Object.values(PENDING_FILES)) {
        unlinkIfExists(path.join(kDir, f));
      }
    }

    if (!resumingFromStep3) {
      // Verify existing ledger + sidecar before modifying anything.
      if (last) {
        const preCheck = verifyCheckpoints({ ledgerPath, sidecarPath: sPath, keyDir: kDir, verifyLedgerFn });
        if (preCheck.exitCode !== 0) {
          return { exitCode: preCheck.exitCode, error: `Cannot rotate keys: existing checkpoints failed verification (${preCheck.error}).` };
        }
      }
      const k1 = loadVerifiedActiveKeyPair(kDir, backend);
      // Step 1: persist K2 to pending-* first (never memory-only).
      const k2 = generateHybridKeyPair(backend);
      try {
        securePrivateKeyDir(kDir);
        writeKeyFilesChecked(kDir, [
          { name: PENDING_FILES.edPriv, content: k2.edPrivPem, isPrivate: true },
          { name: PENDING_FILES.edPub, content: k2.edPubPem, isPrivate: false },
          { name: PENDING_FILES.mldsaPriv, content: k2.mldsaPrivPem, isPrivate: true },
          { name: PENDING_FILES.mldsaPub, content: k2.mldsaPubPem, isPrivate: false },
        ]);
      } catch (e) {
        return { exitCode: 1, error: `Key rotation aborted before any change to the checkpoints: ${e.message}` };
      }
      if (_stopAfterStep === 1) return { exitCode: 0, stoppedAfterStep: 1, pending_fingerprint: k2.key_fingerprint };

      // Step 2: terminal handoff signed by K1.
      buildAndAppendCheckpoint({
        ledgerPath,
        sidecarPath: sPath,
        keyDir: kDir,
        recordCount: ledger.total,
        tipRecordHash: ledger.tip_record_hash,
        nextKeyFingerprint: k2.key_fingerprint,
        backend,
        now,
      });
      if (_stopAfterStep === 2) return { exitCode: 0, stoppedAfterStep: 2, pending_fingerprint: k2.key_fingerprint };

      // Step 3: archive K1 public keys.
      archivePubPair(kDir, k1);
      if (_stopAfterStep === 3) return { exitCode: 0, stoppedAfterStep: 3, pending_fingerprint: k2.key_fingerprint };
    } else {
      // Resume at Step 3: archive K1 public keys if active pub pair is still K1.
      if (hasAllActivePubFiles(kDir)) {
        try {
          const activePub = loadPubPairFromFiles(path.join(kDir, KEY_FILES.edPub), path.join(kDir, KEY_FILES.mldsaPub));
          if (activePub.key_fingerprint === last.key_fingerprint) {
            archivePubPair(kDir, activePub);
          }
        } catch (_) {
          // Partial Step 4 may have already replaced one of the active pub files; K1 should already be archived in Step 3.
        }
      }
    }

    // Step 4: install K2 (finishes partial Step 4 if resuming) and remove K1 private keys.
    installPendingPairAtomic(kDir);
    // Verify full active pair consistency before Step 5.
    const activeK2 = loadVerifiedActiveKeyPair(kDir, backend);
    if (_stopAfterStep === 4) return { exitCode: 0, stoppedAfterStep: 4, key_fingerprint: activeK2.key_fingerprint };

    // Step 5: initial checkpoint signed by K2.
    const initK2 = buildAndAppendCheckpoint({
      ledgerPath,
      sidecarPath: sPath,
      keyDir: kDir,
      recordCount: ledger.total,
      tipRecordHash: ledger.tip_record_hash,
      nextKeyFingerprint: null,
      backend,
      now,
      skipHandoffGuard: true,
    });

    return {
      exitCode: 0,
      resumed: resumingFromStep3,
      key_fingerprint: activeK2.key_fingerprint,
      key_id: activeK2.key_id,
      checkpoint: initK2.record,
    };
  });
}

/* ---------------- Manual & Automatic Checkpointing ---------------- */

function createCheckpoint({ ledgerPath, keyDir, sidecarPath, verifyLedgerFn, now = new Date() }) {
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return { exitCode: 3, error: 'ML-DSA-65 signing is not available in this runtime.' };
  }
  const kDir = keyDir || defaultKeyDir(path.dirname(ledgerPath));
  const sPath = sidecarPath || defaultSidecarPath(ledgerPath);
  if (!hasAllActiveKeyFiles(kDir)) {
    return { exitCode: 1, error: `No active checkpoint keys in ${kDir}. Run "zn-gate evidence keygen" first.` };
  }
  return withSidecarLock(sPath, () => {
    const ledger = collectLedgerState(ledgerPath, verifyLedgerFn);
    if (!ledger.valid) return { exitCode: 1, error: `Cannot checkpoint damaged ledger: ${ledger.error}` };
    if (ledger.total === 0) return { exitCode: 1, error: 'Cannot checkpoint an empty ledger.' };
    if (fs.existsSync(sPath) && fs.lstatSync(sPath).size > 0) {
      const preCheck = verifyCheckpoints({ ledgerPath, sidecarPath: sPath, keyDir: kDir, verifyLedgerFn });
      if (preCheck.exitCode !== 0) {
        return { exitCode: preCheck.exitCode, error: `Cannot checkpoint: existing checkpoints failed verification (${preCheck.error}).` };
      }
    }
    try {
      const res = buildAndAppendCheckpoint({
        ledgerPath,
        sidecarPath: sPath,
        keyDir: kDir,
        recordCount: ledger.total,
        tipRecordHash: ledger.tip_record_hash,
        backend,
        now,
      });
      return { exitCode: 0, checkpoint: res.record, line: res.line };
    } catch (e) {
      return { exitCode: 1, error: e.message, code: e.code };
    }
  });
}

let _lastAutoFailAt = null;
function _resetAutoBackoff() {
  _lastAutoFailAt = null;
}

// With no checkpoint at all nothing is due: keygen always signs the first checkpoint, so an empty
// checkpoint file next to active keys means it was removed, and signing a fresh chain here would
// hide that. Only "zn-gate evidence checkpoint" starts a new chain.
function autoCheckpointDue(last, total, intervalRecords, intervalSeconds, nowMs) {
  if (!last) return false;
  const deltaRecords = total - last.record_count;
  if (deltaRecords <= 0) return false;
  if (deltaRecords >= intervalRecords) return true;
  const lastMs = Date.parse(last.timestamp_utc);
  const deltaSec = Number.isFinite(lastMs) ? (nowMs - lastMs) / 1000 : Infinity;
  return deltaSec >= intervalSeconds;
}

/**
 * Automatic interval checkpointing for logEvidence.
 * Fail-open for the caller: it never throws. On any failure it signs nothing, prints a
 * rate-limited warning and backs off signing attempts for WARN_INTERVAL_MS. It signs only with
 * the native node:crypto backend (it never starts OpenSSL). On Windows, checking the key ACLs
 * runs whoami and icacls (only when a checkpoint is due). It never waits for the sidecar lock:
 * if another process holds it, this checkpoint is skipped and a later record retries.
 * Before signing, like createCheckpoint, it verifies the ledger hash chain and every existing
 * checkpoint, and it takes record_count and tip_record_hash from the same verified read of the
 * ledger, so a record appended by another writer in the meantime cannot pair a count with the
 * wrong tip. A damaged ledger or sidecar is never signed over.
 */
function maybeAutoCheckpoint({
  ledgerPath,
  verifyLedgerFn,
  intervalRecords = DEFAULT_INTERVAL_RECORDS,
  intervalSeconds = DEFAULT_INTERVAL_SECONDS,
  nowMs = Date.now(),
  keyDir,
  sidecarPath,
}) {
  try {
    if (_lastAutoFailAt !== null && nowMs - _lastAutoFailAt < WARN_INTERVAL_MS) return null;
    // Without a ledger verifier nothing can be checked, so nothing is signed.
    if (typeof verifyLedgerFn !== 'function') return null;
    const kDir = keyDir || defaultKeyDir(path.dirname(ledgerPath));
    if (!hasAllActiveKeyFiles(kDir)) return null;
    const backend = probeBackend({ allowSubprocess: false });
    if (!backend.available) return null; // Never spawn openssl in logEvidence.

    const sPath = sidecarPath || defaultSidecarPath(ledgerPath);
    return withSidecarLock(sPath, () => {
      const last = readLastSidecarRecord(sPath);
      if (!last) {
        // keygen always signs the first checkpoint; see autoCheckpointDue.
        throw new Error('active checkpoint keys exist but the checkpoint file is empty or missing; run "zn-gate evidence --verify"');
      }

      // Cheap pre-check on the raw line count, so most calls stop here without a full verify.
      // This count is only used to decide whether to look closer; it is never signed.
      const raw = readRegularUtf8(ledgerPath);
      let approxTotal = 0;
      for (let i = 0; i < raw.length; i++) if (raw.charCodeAt(i) === 10) approxTotal++;
      if (raw.length > 0 && raw.charCodeAt(raw.length - 1) !== 10) approxTotal++;
      if (approxTotal < 1) return null;
      if (!autoCheckpointDue(last, approxTotal, intervalRecords, intervalSeconds, nowMs)) return null;

      // Full verification before signing. record_count and tip_record_hash both come from one
      // verifyLedgerFn result, i.e. one read of the ledger.
      const pre = verifyCheckpoints({ ledgerPath, sidecarPath: sPath, keyDir: kDir, verifyLedgerFn, intervalRecords });
      if (pre.exitCode !== 0) {
        throw new Error(`existing checkpoints or the ledger failed verification: ${pre.error}`);
      }
      if (pre.hasCheckpoints !== true || pre.latest_checkpoint_hash !== last.checkpoint_hash) {
        throw new Error('the checkpoint sidecar changed during verification');
      }
      const total = pre.total;
      const tip = pre.tip_record_hash;
      if (!Number.isInteger(total) || total < 1 || typeof tip !== 'string' || !HEX64_RE.test(tip)) return null;
      if (!autoCheckpointDue(last, total, intervalRecords, intervalSeconds, nowMs)) return null;

      const res = buildAndAppendCheckpoint({
        ledgerPath,
        sidecarPath: sPath,
        keyDir: kDir,
        recordCount: total,
        tipRecordHash: tip,
        backend,
        now: new Date(nowMs),
      });
      return res.record;
    }, { waitMs: 0, onBusy: () => null });
  } catch (e) {
    if (_lastAutoFailAt === null || nowMs - _lastAutoFailAt >= WARN_INTERVAL_MS) {
      _lastAutoFailAt = nowMs;
      process.stderr.write(`zn-gate: automatic evidence checkpoint skipped (${e.message}).\n`);
    }
    return null;
  }
}

/* ---------------- Step-by-Step Verification Algorithm (§5) ---------------- */

function parseAnchorSpec(anchorSpec) {
  if (typeof anchorSpec !== 'string' || anchorSpec.length === 0) return { ok: false, error: 'Empty --anchor value' };
  const m = /^([0-9a-f]{64}):([1-9]\d*)$/.exec(anchorSpec);
  if (m) {
    const count = Number(m[2]);
    if (!Number.isSafeInteger(count) || count < 1 || count > MAX_SAFE_INT) {
      return { ok: false, error: 'Anchor record_count out of range' };
    }
    return { ok: true, kind: 'inline', hash: m[1], count };
  }
  if (fs.existsSync(anchorSpec)) {
    try {
      assertRegularNoSymlink(anchorSpec);
      return { ok: true, kind: 'file', filePath: anchorSpec };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }
  return { ok: false, error: `Invalid --anchor "${anchorSpec}": must be a readable checkpoint file or <64-hex>:<record_count>` };
}

function verifyCheckpoints({
  ledgerPath,
  sidecarPath,
  keyDir,
  verifyLedgerFn,
  requireCheckpoints = false,
  anchor = null,
  expectKey = null,
  intervalRecords = DEFAULT_INTERVAL_RECORDS,
}) {
  // Step 1: Validate CLI args -> exit 2 on invalid arg.
  if (expectKey !== null && expectKey !== undefined) {
    if (typeof expectKey !== 'string' || !HEX64_RE.test(expectKey)) {
      return { exitCode: 2, error: 'Invalid --expect-key: must be 64 lowercase hex characters.' };
    }
  }
  let parsedAnchor = null;
  if (anchor !== null && anchor !== undefined) {
    parsedAnchor = parseAnchorSpec(anchor);
    if (!parsedAnchor.ok) return { exitCode: 2, error: parsedAnchor.error };
  }
  const kDir = keyDir || defaultKeyDir(path.dirname(ledgerPath));
  if (keyDir) {
    if (!fs.existsSync(keyDir)) return { exitCode: 2, error: `--key-dir does not exist: ${keyDir}` };
    const st = fs.lstatSync(keyDir);
    if (st.isSymbolicLink() || !st.isDirectory()) return { exitCode: 2, error: `--key-dir must be a regular directory: ${keyDir}` };
  }
  const sPath = sidecarPath || defaultSidecarPath(ledgerPath);

  // Step 2: Verify ledger hash chain.
  const ledger = collectLedgerState(ledgerPath, verifyLedgerFn);
  if (!ledger.valid) {
    return { exitCode: 1, ledgerInvalid: true, truncated_tail: ledger.truncated_tail, total: ledger.total, error: ledger.error };
  }
  const total = ledger.total;
  const recordHashes = ledger.recordHashes;

  // Step 3: Check presence of keys and sidecar.
  const hasActiveKeys = hasAllActivePubFiles(kDir);
  let sidecarData;
  try {
    sidecarData = readSidecarLines(sPath);
  } catch (e) {
    return { exitCode: 1, error: e.message };
  }
  const hasSidecar = sidecarData.exists && (sidecarData.lines.length > 0 || sidecarData.truncatedTail);
  if (!hasSidecar) {
    if (requireCheckpoints || parsedAnchor || expectKey) {
      return { exitCode: 1, error: `No signed checkpoints found at ${sPath}, but checkpoints were required.` };
    }
    if (hasActiveKeys) {
      return {
        exitCode: 1,
        error: `Active checkpoint keys exist in ${kDir} but no checkpoints exist at ${sPath}. "zn-gate evidence keygen" always signs a first checkpoint, so the checkpoint file was removed or emptied. If you know why, run "zn-gate evidence checkpoint" to start a new checkpoint chain.`,
      };
    }
    return {
      exitCode: 0,
      hasCheckpoints: false,
      total,
      tip_record_hash: ledger.tip_record_hash,
      message: 'Ledger has no signed checkpoints',
    };
  }

  // Step 4: Probe ML-DSA-65 verifier -> exit 3 if unavailable.
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return {
      exitCode: 3,
      error: 'Signed checkpoints are present, but ML-DSA-65 verification is not available in this runtime.',
    };
  }

  // Step 5: Load trusted public keys.
  let keyMap;
  try {
    keyMap = loadTrustedKeyMap(kDir, keyDir ? null : path.dirname(kDir));
  } catch (e) {
    return { exitCode: 1, error: e.message };
  }

  // Step 6: Truncated tail check.
  if (sidecarData.truncatedTail) {
    return {
      exitCode: 1,
      truncated_tail: true,
      error: sidecarTruncatedRecoveryProcedure(sPath, kDir),
    };
  }

  // Step 7: Initialize state.
  let expectedPrev = GENESIS_HASH;
  let prevCount = 0;
  let prevTip = GENESIS_HASH; // the empty ledger's tip, so a genesis first line passes (e)
  let currentFp = null;
  const retired = new Set();
  let pendingHandoff = null;
  const verified = [];
  const handoffEdges = new Map();

  // Step 8: Verify each checkpoint line in order.
  for (let i = 0; i < sidecarData.lines.length; i++) {
    const rawLine = sidecarData.lines[i];
    // (a)-(c): parse, exact schema, canonical round-trip, checkpoint_hash recomputation.
    const p = parseAndValidateCheckpointLine(rawLine);
    if (!p.ok) return { exitCode: 1, error: `Checkpoint line ${i + 1}: ${p.error}` };
    const { obj, signingInput, edSigBuf, mlSigBuf } = p;

    // (d): prev_checkpoint_hash chain.
    if (obj.prev_checkpoint_hash !== expectedPrev) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: broken prev_checkpoint_hash chain` };
    }
    // (e): record_count bounds & monotonicity.
    if (obj.record_count > total) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: record_count (${obj.record_count}) exceeds ledger total (${total})` };
    }
    if (obj.record_count < prevCount) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: record_count (${obj.record_count}) decreased below previous (${prevCount})` };
    }
    if (obj.record_count === prevCount && obj.tip_record_hash !== prevTip) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: same record_count (${obj.record_count}) with different tip_record_hash` };
    }
    // (f): Unconditional ledger binding. A genesis checkpoint (record_count 0, signed by keygen over
    // an empty ledger) binds to the empty chain and may only be the first line.
    if (obj.record_count === 0) {
      if (i !== 0 || obj.tip_record_hash !== GENESIS_HASH) {
        return { exitCode: 1, error: `Checkpoint line ${i + 1}: a genesis checkpoint (record_count 0) may only start the chain` };
      }
    } else if (recordHashes[obj.record_count - 1] !== obj.tip_record_hash) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: tip_record_hash does not match ledger record #${obj.record_count}` };
    }
    // (g): Key resolution & monotonic rotation.
    const pubPair = keyMap.get(obj.key_fingerprint);
    if (!pubPair) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: unknown signing key fingerprint ${obj.key_fingerprint}` };
    }
    if (currentFp === null) {
      currentFp = obj.key_fingerprint;
    } else if (obj.key_fingerprint === currentFp) {
      if (pendingHandoff !== null) {
        return { exitCode: 1, error: `Checkpoint line ${i + 1}: key ${currentFp} signed after terminal handoff to ${pendingHandoff}` };
      }
    } else {
      if (retired.has(obj.key_fingerprint) || pendingHandoff !== obj.key_fingerprint) {
        return { exitCode: 1, error: `Checkpoint line ${i + 1}: unchained or retired key switch to ${obj.key_fingerprint}` };
      }
      retired.add(currentFp);
      handoffEdges.set(currentFp, obj.key_fingerprint);
      currentFp = obj.key_fingerprint;
      pendingHandoff = null;
    }
    if (obj.next_key_fingerprint !== null) {
      pendingHandoff = obj.next_key_fingerprint;
    }

    // (h): Verify BOTH Ed25519 and ML-DSA-65 signatures.
    if (!verifyHybrid(signingInput, pubPair.edPubPem, pubPair.mldsaPubPem, edSigBuf, mlSigBuf, backend)) {
      return { exitCode: 1, error: `Checkpoint line ${i + 1}: hybrid signature verification failed` };
    }

    // (i): Update state.
    expectedPrev = obj.checkpoint_hash;
    prevCount = obj.record_count;
    prevTip = obj.tip_record_hash;
    verified.push({
      checkpoint_hash: obj.checkpoint_hash,
      record_count: obj.record_count,
      tip_record_hash: obj.tip_record_hash,
      key_fingerprint: obj.key_fingerprint,
      timestamp_utc: obj.timestamp_utc,
      rawLine,
    });
  }

  // Step 9: Anchor check (--anchor).
  if (parsedAnchor) {
    let targetHash;
    let targetCount;
    let targetTip = null;
    if (parsedAnchor.kind === 'file') {
      let anchorRaw;
      try {
        anchorRaw = readRegularUtf8(parsedAnchor.filePath);
      } catch (e) {
        return { exitCode: 1, error: `Cannot read anchor file: ${e.message}` };
      }
      const trimmed = anchorRaw.endsWith('\n') ? anchorRaw.slice(0, -1) : anchorRaw;
      const ap = parseAndValidateCheckpointLine(trimmed);
      if (!ap.ok) return { exitCode: 1, error: `Invalid anchor file: ${ap.error}` };
      const aPub = keyMap.get(ap.obj.key_fingerprint);
      if (!aPub) return { exitCode: 1, error: `Anchor file signed by unknown key ${ap.obj.key_fingerprint}` };
      if (!verifyHybrid(ap.signingInput, aPub.edPubPem, aPub.mldsaPubPem, ap.edSigBuf, ap.mlSigBuf, backend)) {
        return { exitCode: 1, error: 'Anchor file signature verification failed' };
      }
      targetHash = ap.obj.checkpoint_hash;
      targetCount = ap.obj.record_count;
      targetTip = ap.obj.tip_record_hash;
    } else {
      targetHash = parsedAnchor.hash;
      targetCount = parsedAnchor.count;
    }
    const matched = verified.some((v) =>
      v.checkpoint_hash === targetHash &&
      v.record_count === targetCount &&
      (targetTip === null || v.tip_record_hash === targetTip)
    );
    if (!matched) {
      return { exitCode: 1, error: `Anchor mismatch: checkpoint ${targetHash}:${targetCount} not found in verified chain` };
    }
  }

  // Step 10: Expected key check (--expect-key) and tail warning.
  let rotationNotice = null;
  if (expectKey) {
    let cursor = expectKey;
    const seen = new Set();
    let reached = cursor === currentFp;
    while (!reached && handoffEdges.has(cursor) && !seen.has(cursor)) {
      seen.add(cursor);
      cursor = handoffEdges.get(cursor);
      if (cursor === currentFp) reached = true;
    }
    if (!reached) {
      return { exitCode: 1, error: `Expected key ${expectKey} does not match or chain to current signing key ${currentFp}` };
    }
    if (expectKey !== currentFp) {
      rotationNotice = `Key rotated from ${expectKey} to ${currentFp}; update your off-host trusted key record.`;
    }
  }

  let tailWarning = null;
  if (hasActiveKeys && (total - prevCount) > intervalRecords) {
    tailWarning = `Warning: ${total - prevCount} record(s) appended after the last checkpoint (exceeds interval of ${intervalRecords}). Run "zn-gate evidence checkpoint" to checkpoint the current tip.`;
  }

  const latest = verified[verified.length - 1];
  return {
    exitCode: 0,
    hasCheckpoints: true,
    total,
    tip_record_hash: ledger.tip_record_hash,
    verified_count: verified.length,
    latest_record_count: latest.record_count,
    latest_timestamp_utc: latest.timestamp_utc,
    latest_checkpoint_hash: latest.checkpoint_hash,
    latest_line: latest.rawLine,
    key_fingerprint: currentFp,
    rotation_notice: rotationNotice,
    tail_warning: tailWarning,
  };
}

/* ---------------- Evidence Pack Signing & Verification ---------------- */

function signEvidencePack({ outDir, manifestSha256, chainRecords, chainTipRecordHash, keyDir, now = new Date() }) {
  const kDir = keyDir;
  if (!kDir || !hasAllActiveKeyFiles(kDir)) {
    return { signed: false, note: 'Pack is unsigned (no active checkpoint keys; run "zn-gate evidence keygen" to enable signed packs).' };
  }
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return { signed: false, note: 'Pack is unsigned (ML-DSA-65 signing is not available in this runtime).' };
  }
  try {
    const active = loadVerifiedActiveKeyPair(kDir, backend);
    const body = {
      algorithm: ALGORITHM,
      chain_records: chainRecords,
      chain_tip_record_hash: chainRecords === 0 ? null : chainTipRecordHash,
      key_fingerprint: active.key_fingerprint,
      key_id: active.key_id,
      kind: 'evidence-pack-checkpoint',
      manifest_sha256: manifestSha256,
      public_keys: {
        ed25519_spki_pem: active.edPubPem,
        ml_dsa_65_spki_pem: active.mldsaPubPem,
      },
      signed_at_utc: formatUtcTimestamp(now),
      version: 1,
    };
    const signingInput = packSigningInput(body);
    const signatures = signHybrid(signingInput, active.edPrivPath, active.mldsaPrivPath, backend);
    const record = { ...body, signatures };
    const line = canonicalJson(record);
    writeFileExclusive(path.join(outDir, PACK_SIG_NAME), line + '\n', FILE_MODE);
    return { signed: true, key_fingerprint: active.key_fingerprint, key_id: active.key_id };
  } catch (e) {
    return { signed: false, note: `Pack is unsigned (signing failed: ${e.message}).` };
  }
}

function verifyEvidencePackSignature({
  packDir,
  manifestSha256,
  chainRecords,
  chainTipRecordHash,
  keyDir,
  expectKey = null,
  requireSignature = false,
}) {
  if (expectKey !== null && expectKey !== undefined) {
    if (typeof expectKey !== 'string' || !HEX64_RE.test(expectKey)) {
      return { exitCode: 2, error: 'Invalid --expect-key: must be 64 lowercase hex characters.' };
    }
  }
  if (keyDir) {
    if (!fs.existsSync(keyDir)) return { exitCode: 2, error: `--key-dir does not exist: ${keyDir}` };
    const st = fs.lstatSync(keyDir);
    if (st.isSymbolicLink() || !st.isDirectory()) return { exitCode: 2, error: `--key-dir must be a regular directory: ${keyDir}` };
  }

  const sigPath = path.join(packDir, PACK_SIG_NAME);
  if (!fs.existsSync(sigPath)) {
    if (requireSignature || expectKey) {
      return { exitCode: 1, present: false, error: 'Pack is unsigned (checkpoint.sig.json is missing) and a trusted signature was required.' };
    }
    return { exitCode: 0, present: false, trusted: false, statusText: 'UNSIGNED' };
  }

  // 1. Probe ML-DSA-65 verifier -> exit 3 if unavailable.
  const backend = probeBackend({ allowSubprocess: true });
  if (!backend.available) {
    return { exitCode: 3, present: true, error: 'checkpoint.sig.json is present, but ML-DSA-65 verification is not available in this runtime.' };
  }

  // 2. Read, parse, validate exact 11-key schema & canonical round-trip.
  let raw;
  try {
    raw = readRegularUtf8(sigPath);
  } catch (e) {
    return { exitCode: 1, present: true, error: e.message };
  }
  const p = parseAndValidatePackSig(raw);
  if (!p.ok) return { exitCode: 1, present: true, error: p.error };

  // 3. Verify manifest_sha256, chain_records, chain_tip_record_hash.
  if (p.obj.manifest_sha256 !== manifestSha256) {
    return { exitCode: 1, present: true, error: 'checkpoint.sig.json manifest_sha256 does not match manifest.json' };
  }
  if (p.obj.chain_records !== chainRecords) {
    return { exitCode: 1, present: true, error: 'checkpoint.sig.json chain_records does not match chain.json' };
  }
  const expectedTip = chainRecords === 0 ? null : chainTipRecordHash;
  if (p.obj.chain_tip_record_hash !== expectedTip) {
    return { exitCode: 1, present: true, error: 'checkpoint.sig.json chain_tip_record_hash does not match chain.json' };
  }

  // 4. Verify BOTH Ed25519 and ML-DSA-65 signatures over signing_input.
  if (!verifyHybrid(p.signingInput, p.obj.public_keys.ed25519_spki_pem, p.obj.public_keys.ml_dsa_65_spki_pem, p.edSigBuf, p.mlSigBuf, backend)) {
    return { exitCode: 1, present: true, error: 'checkpoint.sig.json hybrid signature verification failed' };
  }

  // 5. Trust check: compare against --expect-key, --key-dir, or local ~/.zn/keys/.
  let trusted = false;
  if (expectKey) {
    if (p.obj.key_fingerprint !== expectKey) {
      return { exitCode: 1, present: true, error: `Pack signer ${p.obj.key_fingerprint} does not match --expect-key ${expectKey}` };
    }
    trusted = true;
  }
  const effectiveKeyDir = keyDir || defaultKeyDir(require('./stats').znHome());
  if (fs.existsSync(effectiveKeyDir)) {
    let keyMap;
    try {
      keyMap = loadTrustedKeyMap(effectiveKeyDir, keyDir ? null : path.dirname(effectiveKeyDir));
    } catch (e) {
      return { exitCode: 1, present: true, error: e.message };
    }
    const localMatch = keyMap.get(p.obj.key_fingerprint);
    if (localMatch) {
      if (!localMatch.edPubDer.equals(p.edPubDer) || !localMatch.mldsaPubDer.equals(p.mlPubDer)) {
        return { exitCode: 1, present: true, error: 'Embedded public keys do not match trusted key material' };
      }
      trusted = true;
    }
  }

  if (trusted) {
    return {
      exitCode: 0,
      present: true,
      trusted: true,
      key_fingerprint: p.obj.key_fingerprint,
      statusText: `SIGNED (trusted key, fingerprint ${p.obj.key_fingerprint})`,
    };
  }
  if (requireSignature) {
    return {
      exitCode: 1,
      present: true,
      trusted: false,
      key_fingerprint: p.obj.key_fingerprint,
      statusText: `SIGNED (unverified signer: embedded key only, fingerprint ${p.obj.key_fingerprint})`,
      error: `Pack signature verified against embedded key only (${p.obj.key_fingerprint}), which is not in trusted keys and --require-signature was set.`,
    };
  }
  return {
    exitCode: 0,
    present: true,
    trusted: false,
    key_fingerprint: p.obj.key_fingerprint,
    statusText: `SIGNED (unverified signer: embedded key only, fingerprint ${p.obj.key_fingerprint})`,
  };
}

module.exports = {
  ALGORITHM,
  ED25519_SPKI_LEN,
  MLDSA65_SPKI_LEN,
  ED25519_SIG_LEN,
  MLDSA65_SIG_LEN,
  MAX_SAFE_INT,
  GENESIS_HASH,
  SIDECAR_NAME,
  PACK_SIG_NAME,
  DEFAULT_INTERVAL_RECORDS,
  DEFAULT_INTERVAL_SECONDS,
  KEY_FILES,
  PENDING_FILES,
  canonicalJson,
  isValidUtcTimestamp,
  formatUtcTimestamp,
  decodeCanonicalBase64,
  encodeCanonicalPem,
  decodeCanonicalPem,
  computeKeyFingerprint,
  keyIdFromFingerprint,
  checkpointSigningInput,
  packSigningInput,
  probeBackend,
  isTrustedOpensslBinary,
  parseSddlDacl,
  sddlOwnerOnlyViolation,
  sddlWriteByUntrustedPrincipal,
  assertOwnerOnlyAccess,
  securePrivateKeyDir,
  _withSidecarLock: withSidecarLock, // test seam
  _setWindowsAclTestHooks,
  _resetWindowsAclTestHooks,
  _resetBackendCache,
  _resetAutoBackoff,
  generateHybridKeyPair,
  signHybrid,
  verifyHybrid,
  defaultKeyDir,
  defaultSidecarPath,
  loadVerifiedActiveKeyPair,
  loadTrustedKeyMap,
  parseAndValidateCheckpointLine,
  parseAndValidatePackSig,
  keygen,
  rotateKeys,
  createCheckpoint,
  maybeAutoCheckpoint,
  verifyCheckpoints,
  signEvidencePack,
  verifyEvidencePackSignature,
  sidecarTruncatedRecoveryProcedure,
};
