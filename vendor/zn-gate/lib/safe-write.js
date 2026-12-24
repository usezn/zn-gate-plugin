'use strict';
/* Shared file helpers for zn's own state files (config, stats, pins, hook state, request log, audit log, evidence log).
 *
 * Reading: openRegularRead / readRegularBuffer open a file without blocking and check, once it is open, that it is a regular
 * file. A named pipe (FIFO), a socket or a device is never read: opening a pipe with no writer blocks for as long as nobody
 * writes to it, and a hook that waits blocks the agent. A link to a regular file is still read (a relocated log is fine).
 *
 * Writing: writeFileAtomic writes a temporary file next to the target with a random name, created exclusively and without
 * following links (mode 0600), then renames it over the target, so a link planted at a predictable name is never written
 * through. appendLineSafe appends to a file only when it is a regular file of the current user with a single name.
 *
 * Failures carry a code (ENOTREG for a file that is not a regular file, ELINK for a link or a file with another name,
 * EFOREIGN for a file of another user) and a message that says what is wrong. */
const fs = require('fs');
const path = require('path');

const K = fs.constants;
const NOFOLLOW = K.O_NOFOLLOW || 0;
const NONBLOCK = K.O_NONBLOCK || 0;

function fail(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}

/** Text for an error from these helpers: the plain sentence for ours, the system code for any other. */
function errText(e) {
  if (e && (e.code === 'ENOTREG' || e.code === 'ELINK' || e.code === 'EFOREIGN')) return e.message;
  return (e && (e.code || e.message)) || String(e);
}

/** Opens `file` for reading without blocking; returns the descriptor. Throws ENOTREG when it is not a regular file. */
function openRegularRead(file) {
  const fd = fs.openSync(file, K.O_RDONLY | NONBLOCK);
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) throw fail('EISDIR', 'is a directory');
    if (!st.isFile()) throw fail('ENOTREG', 'it is not a regular file');
  } catch (e) {
    try { fs.closeSync(fd); } catch (_) { /* closed */ }
    throw e;
  }
  return fd;
}

function readRegularBuffer(file) {
  const fd = openRegularRead(file);
  try { return fs.readFileSync(fd); } finally { try { fs.closeSync(fd); } catch (_) { /* closed */ } }
}

function readRegularText(file) {
  return readRegularBuffer(file).toString('utf8');
}


/* The destination of a write that must not follow anything: absent, or a regular file with its own name. */
function checkDestination(file) {
  let st;
  try { st = fs.lstatSync(file); } catch (e) { if (e.code === 'ENOENT') return; throw e; }
  if (st.isSymbolicLink()) throw fail('ELINK', `${file} is a link, so zn-gate did not write it. Replace the link with a regular file or remove it.`);
  if (!st.isFile()) throw fail('ENOTREG', `${file} is not a regular file, so zn-gate did not write it. Remove it to let zn-gate create it again.`);
}

function renameOver(tmp, file) {
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(tmp, file);
      return;
    } catch (err) {
      // Windows refuses to replace a file another process is reading; retry briefly.
      if (process.platform !== 'win32' || attempt >= 4 || !['EPERM', 'EBUSY', 'EACCES'].includes(err.code)) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20 * (attempt + 1));
    }
  }
}

/* The part of a temporary name that keeps two writes apart, next to the process id: the clock in nanoseconds. Nothing rests on it being
 * hard to guess: the file is created exclusively and no link is followed, so a name that is already taken ends in an error. That is why
 * it does not load crypto, which costs every hook call that saves its statistics more time than the write itself.
 * In hexadecimal: shownPath in errors.js reads the name of the file back from it. */
function tmpId() {
  return process.hrtime.bigint().toString(16);
}

/**
 * writeFileAtomic(file, data, {mode, replaceSpecial})
 * Temporary file with a name of its own (exclusive, no links followed, 0600 by default), then an atomic rename. When the target
 * exists and is a link or not a regular file the write is refused, unless replaceSpecial is true: then the entry is
 * replaced by the new file (the link or pipe itself goes, never what it points to). Whatever a hard link points to is left
 * alone: the rename replaces the name, not the other file.
 */
function writeFileAtomic(file, data, opts) {
  const o = opts || {};
  if (!o.replaceSpecial) checkDestination(file);
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${process.pid}.${tmpId()}.zn-tmp`);
  let done = false;
  try {
    const fd = fs.openSync(tmp, K.O_WRONLY | K.O_CREAT | K.O_EXCL | NOFOLLOW, o.mode === undefined ? 0o600 : o.mode);
    try {
      fs.writeFileSync(fd, data);
    } finally {
      fs.closeSync(fd);
    }
    renameOver(tmp, file);
    done = true;
  } finally {
    if (!done) { try { fs.unlinkSync(tmp); } catch (_) { /* nothing was created */ } }
  }
}

/**
 * appendLineSafe(file, text, {mode})
 * Appends to `file` (created 0600) only when it is a regular file owned by the current user with one name. No link is
 * followed and nothing is opened that could block. Throws ELINK, ENOTREG or EFOREIGN otherwise, writing nothing.
 */
function appendLineSafe(file, text, opts) {
  const o = opts || {};
  let fd;
  try {
    fd = fs.openSync(file, K.O_WRONLY | K.O_APPEND | K.O_CREAT | NOFOLLOW | NONBLOCK, o.mode === undefined ? 0o600 : o.mode);
  } catch (e) {
    if (e.code === 'ELOOP') throw fail('ELINK', `${file} is a link, so zn-gate did not write it.`);
    // A pipe with no reader cannot be opened for writing without blocking.
    if (e.code === 'ENXIO') throw fail('ENOTREG', `${file} is not a regular file, so zn-gate did not write it.`);
    throw e;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw fail('ENOTREG', `${file} is not a regular file, so zn-gate did not write it.`);
    // Windows has hard links too (NTFS), and fstat reports their count there as well.
    if (st.nlink !== 1) throw fail('ELINK', `${file} has more than one name (a hard link), so zn-gate did not write it.`);
    if (process.platform !== 'win32' && typeof process.getuid === 'function' && st.uid !== process.getuid()) {
      throw fail('EFOREIGN', `${file} belongs to another user, so zn-gate did not write it.`);
    }
    fs.writeSync(fd, text);
  } finally {
    try { fs.closeSync(fd); } catch (_) { /* closed */ }
  }
}

module.exports = { openRegularRead, readRegularBuffer, readRegularText, errText, writeFileAtomic, appendLineSafe, checkDestination };
