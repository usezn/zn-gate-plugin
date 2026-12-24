'use strict';
/**
 * Local audit log: ~/.zn/audit.jsonl, one JSON record per line, chained
 * with HMAC-SHA256 under a local key (kept inside the encrypted vault, so
 * only an unlocked daemon can append or verify).
 *
 * Record: {v, seq, ts, secret, mode, agent, tool, argv0, host, decision, reason, prev, mac}
 *   prev = mac of the previous record (64 zeros for the first one)
 *   mac  = HMAC(key, JSON of every other field, in this order)
 *
 * Metadata only. Fields are whitelisted and format-checked; anything else
 * is dropped. Values never enter the log, and neither do hashes of values
 * (a hash of a low-entropy value is reversible). As a last guard, any field
 * that contains a known secret value is replaced with "[redacted]".
 */

const fs = require('fs');
const { openRegularRead } = require('../safe-write');
const path = require('path');
const crypto = require('crypto');

const GENESIS = '0'.repeat(64);
const FIELDS = ['secret', 'mode', 'agent', 'tool', 'argv0', 'host', 'decision', 'reason'];
const MODES = new Set(['proxy', 'env', 'file', 'named', 'detected', 'resolve', 'set', 'remove', 'unlock', 'lock', 'expire']);
const DECISIONS = new Set(['allow', 'deny', 'warn', 'ask', 'ask:yes', 'ask:no', 'restore', 'withhold', 'error']);
const FORMATS = {
  secret: /^[A-Z0-9_]{1,80}$/,
  agent: /^[A-Za-z0-9_.:/-]{1,64}$/,
  tool: /^[A-Za-z0-9_.:/-]{1,64}$/,
  argv0: /^[A-Za-z0-9_.+-]{1,64}$/,
  host: /^[a-z0-9.-]{1,253}(?::\d{1,5})?$/,
  reason: /^[A-Za-z0-9_:.-]{1,64}$/,
};

function cleanField(name, value, knownValues) {
  if (value === undefined || value === null || value === '') return undefined;
  let v = String(value);
  if (knownValues) {
    for (const secret of knownValues) {
      if (secret && secret.length >= 8 && v.includes(secret)) return '[redacted]';
    }
  }
  if (name === 'mode') return MODES.has(v) ? v : 'other';
  if (name === 'decision') return DECISIONS.has(v) ? v : 'other';
  if (name === 'argv0') v = v.split(/[\\/]/).pop().split(/\s/)[0];
  if (name === 'host') v = v.toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/^[^@/]*@/, '').split('/')[0];
  return FORMATS[name].test(v) ? v : '[invalid]';
}

/** Whitelist and format-check an event. */
function sanitize(event, knownValues) {
  const out = {};
  for (const f of FIELDS) {
    const v = cleanField(f, event && event[f], knownValues);
    if (v !== undefined) out[f] = v;
  }
  return out;
}

function macOf(key, record) {
  return crypto.createHmac('sha256', key).update(JSON.stringify(record)).digest('hex');
}

/* A pipe, a socket or a folder at the log path: say so in one sentence (the code stays EISDIR, as before). */
function notLog(err) {
  // ENXIO: a named pipe with no reader cannot be opened for writing without blocking.
  if (err.code !== 'EISDIR' && err.code !== 'ENOTREG' && err.code !== 'ENXIO') return err;
  const e = new Error('the audit log is not a regular file');
  e.code = 'EISDIR';
  return e;
}

/*
 * forEachLine(file, fn, {chunkSize, maxLine}) -> boolean (false when the file does not exist)
 * Reads the file in chunks and calls fn(line, lineNo) for every non-empty line,
 * so a log of any size is never held in one string (a single string over
 * ~512 MiB throws ERR_STRING_TOO_LONG). A line longer than maxLine bytes
 * (default 4 MiB; the daemon never writes one) is handed over as null.
 * fn returns true to stop early. Read errors other than ENOENT are thrown.
 * opts.onChunk(buffer, length), when given, sees every raw chunk as it is read
 * (used to hash the exact bytes that were read).
 */
function forEachLine(file, fn, opts) {
  const o = opts || {};
  const chunkSize = Number.isInteger(o.chunkSize) && o.chunkSize > 0 ? o.chunkSize : 1024 * 1024;
  const maxLine = Number.isInteger(o.maxLine) && o.maxLine > 0 ? o.maxLine : 4 * 1024 * 1024;
  let fd;
  try { fd = openRegularRead(file); } catch (err) { if (err.code === 'ENOENT') return false; throw notLog(err); }
  try {
    const buf = Buffer.allocUnsafe(chunkSize);
    let parts = [];
    let partLen = 0;
    let tooLong = false;
    let lineNo = 0;
    const emit = (bytes) => {
      if (!tooLong && bytes.length === 0) return false;
      lineNo += 1;
      return fn(tooLong ? null : bytes.toString('utf8'), lineNo) === true;
    };
    for (;;) {
      const n = fs.readSync(fd, buf, 0, chunkSize, null);
      if (n === 0) break;
      if (typeof o.onChunk === 'function') o.onChunk(buf, n);
      let start = 0;
      for (;;) {
        const nl = buf.indexOf(0x0a, start);
        if (nl < 0 || nl >= n) break;
        let bytes = buf.subarray(start, nl);
        if (partLen > 0) { parts.push(Buffer.from(bytes)); bytes = Buffer.concat(parts); }
        const stop = emit(bytes);
        parts = []; partLen = 0; tooLong = false;
        if (stop) return true;
        start = nl + 1;
      }
      if (start < n && !tooLong) {
        partLen += n - start;
        if (partLen > maxLine) { tooLong = true; parts = []; partLen = 1; } else parts.push(Buffer.from(buf.subarray(start, n)));
      }
    }
    if (partLen > 0 || tooLong) emit(tooLong ? Buffer.alloc(0) : Buffer.concat(parts));
    return true;
  } finally {
    fs.closeSync(fd);
  }
}

/* Last record of the log (reads only the tail of the file). */
function lastRecord(file) {
  let fd;
  try { fd = openRegularRead(file); } catch (err) { if (err.code === 'ENOENT') return null; throw notLog(err); }
  try {
    const size = fs.fstatSync(fd).size;
    if (size === 0) return null;
    let chunk = 4096;
    for (;;) {
      const len = Math.min(size, chunk);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      // Drop trailing newlines without a regex: /\n+$/ backtracks on a long run of
      // newlines that is not at the end of the chunk.
      let end = len;
      while (end > 0 && buf[end - 1] === 0x0a) end--;
      const text = buf.toString('utf8', 0, end);
      const nl = text.lastIndexOf('\n');
      if (nl >= 0 || len === size) return JSON.parse(text.slice(nl + 1));
      chunk *= 4;
    }
  } finally {
    fs.closeSync(fd);
  }
}

/* Writes data at the end of the log, or nothing: a write that fails part way (a full disk) is cut back to size. */
function writeWhole(fd, file, data, size) {
  let done = 0;
  try {
    while (done < data.length) done += fs.writeSync(fd, data, done, data.length - done);
  } catch (err) {
    if (done > 0) cutBack(fd, file, size);
    throw err;
  }
}

function cutBack(fd, file, size) {
  try { fs.ftruncateSync(fd, size); return; } catch (err) { /* Windows: a handle opened to append cannot truncate */ }
  let rw;
  try {
    rw = fs.openSync(file, 'r+');
    const a = fs.fstatSync(fd, { bigint: true });
    const b = fs.fstatSync(rw, { bigint: true });
    if (a.ino === b.ino && a.dev === b.dev) fs.ftruncateSync(rw, size);
  } catch (err) {
    /* The partial record stays: the next check of the log reports it. */
  } finally {
    if (rw !== undefined) fs.closeSync(rw);
  }
}

/**
 * append(events, {file, key, knownValues}) -> the last record written
 * events: one event, or an array with the events of one change: all of them are written, in order, or none.
 * key: Buffer or hex string (32 bytes). Single writer (the daemon).
 */
function append(events, opts) {
  const o = opts || {};
  const key = Buffer.isBuffer(o.key) ? o.key : Buffer.from(String(o.key || ''), 'hex');
  if (key.length < 32) throw new Error('audit key missing');
  const file = o.file;
  let record = lastRecord(file);
  let lines = '';
  for (const event of [].concat(events)) {
    const last = record;
    record = Object.assign(
      { v: 1, seq: last ? last.seq + 1 : 1, ts: new Date().toISOString() },
      sanitize(event, o.knownValues),
      { prev: last ? last.mac : GENESIS },
    );
    record.mac = macOf(key, record);
    lines += JSON.stringify(record) + '\n';
  }
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  // Flushed to disk before the vault saves its checkpoint of this record: after a
  // power loss the checkpoint then never points past the end of the log.
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | (fs.constants.O_NONBLOCK || 0), 0o600);
  } catch (err) {
    throw notLog(err);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw notLog({ code: 'ENOTREG' });
    writeWhole(fd, file, Buffer.from(lines, 'utf8'), st.size);
    try { fs.fsyncSync(fd); } catch (err) { /* a file system without fsync: keep going */ }
  } finally {
    fs.closeSync(fd);
  }
  if (process.platform !== 'win32') { try { fs.chmodSync(file, 0o600); } catch (err) { /* ignore */ } }
  return record;
}

/* Transient file system errors: the log could not be read just now (a failing disk, too
 * many open files, a busy file), which says nothing about what it holds. Only these are a
 * read error. Everything else stays a tamper finding:
 * - errors that may come from the content (a SyntaxError, a TypeError, an Error without
 *   a code);
 * - a log path that is not a regular file any more (EISDIR, which lastRecord also sets
 *   for any non-regular file; ENXIO or ENOTREG for a pipe): someone replaced the log;
 * - EACCES and EPERM: the log is the daemon's own file, created 0600 and never changed
 *   by zn, so a permission change on it is deliberate, not transient. */
const READ_ERROR_CODES = new Set(['EIO', 'EMFILE', 'ENFILE', 'EAGAIN', 'EBUSY']);

/* True only for a transient file system read error on the log (see READ_ERROR_CODES). */
function isReadError(err) {
  return !!(err && typeof err.code === 'string' && READ_ERROR_CODES.has(err.code));
}

/**
 * checkHead(file, head) -> {ok, found?, reason?, readError?, error?}
 * readError: the tail could not be read because of a transient IO error (not a finding:
 * callers must not call it tampering and must not write past a head they could not check).
 * The daemon is the only writer, so the last record in the file must be the
 * one it remembers (sequence number and MAC). A different tail means the log
 * was changed behind the daemon's back. head null: nothing to compare.
 */
function checkHead(file, head) {
  if (!head) return { ok: true };
  let last;
  try { last = lastRecord(file); } catch (err) {
    // A transient read error (EIO, EMFILE...) says nothing about the content: it is not a finding.
    if (isReadError(err)) {
      return { ok: false, readError: true, found: null, reason: 'the last record of the log cannot be read', error: err };
    }
    // Anything else is a finding: a line that is not a record any more, a log replaced by a
    // directory or a pipe, or a permission change on the log.
    const code = err && typeof err.code === 'string' && /^E[A-Z]+$/.test(err.code) ? ' (' + err.code + ')' : '';
    return { ok: false, found: null, reason: 'the last record of the log cannot be read' + code };
  }
  if (!last) return { ok: false, found: null, reason: 'the log is empty or missing, but the vault expects ' + head.seq + ' records' };
  if (last.seq === head.seq && typeof head.mac === 'string' && last.mac === head.mac) return { ok: true };
  const found = { seq: last.seq, mac: last.mac };
  return {
    ok: false,
    found,
    reason: last.seq < head.seq
      ? 'log truncated (vault expects ' + head.seq + ' records, the log ends at ' + last.seq + ')'
      : 'the last record of the log is not the one the vault remembers',
  };
}

/**
 * verify({file, key, checkpoint}) -> {ok, records, error?, line?}
 * The log is read in chunks, never as one string. A file that cannot be read
 * throws (an IO error is not a finding: callers must not call it tampering).
 * Checks every MAC, the prev links and the sequence numbers.
 * checkpoint: {seq, mac}, the last record the vault remembers. The log must
 * reach that sequence number and the record there must carry that MAC, so a
 * tail lost after a crash (or swapped for another valid-looking one) is
 * reported. Records written after the checkpoint are fine.
 */
function verify(opts) {
  const o = opts || {};
  const key = Buffer.isBuffer(o.key) ? o.key : Buffer.from(String(o.key || ''), 'hex');
  const cp = o.checkpoint && Number.isInteger(o.checkpoint.seq) && o.checkpoint.seq > 0 ? o.checkpoint : null;
  let prev = GENESIS;
  let seq = 0;
  let count = 0;
  let failure = null;
  const fileHash = crypto.createHash('sha256');
  let fileBytes = 0;
  const fail = (line, error) => { failure = { ok: false, records: line - 1, line, error }; return true; };
  const exists = forEachLine(o.file, (text, line) => {
    let rec;
    try { rec = JSON.parse(text); } catch (err) { rec = undefined; }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) return fail(line, 'unparseable record');
    const mac = rec.mac;
    delete rec.mac;
    const expected = macOf(key, rec);
    if (typeof mac !== 'string' || mac.length !== expected.length ||
        !crypto.timingSafeEqual(Buffer.from(mac, 'hex'), Buffer.from(expected, 'hex'))) return fail(line, 'bad mac');
    if (rec.prev !== prev) return fail(line, 'broken chain');
    if (rec.seq !== seq + 1) return fail(line, 'bad sequence');
    prev = mac;
    seq = rec.seq;
    count = line;
    if (cp && seq === cp.seq && mac !== cp.mac) {
      return fail(line, 'log differs from the vault checkpoint (record ' + seq + ' has a different MAC)');
    }
    return false;
  }, { chunkSize: o.chunkSize, maxLine: o.maxLine, onChunk: (b, n) => { fileHash.update(b.subarray(0, n)); fileBytes += n; } });
  if (!exists) {
    if (cp) return { ok: false, records: 0, error: 'log truncated (vault expects ' + cp.seq + ' records)' };
    // No log yet (a vault that has not written a record): with opts.hash the checked bytes are the empty input.
    return o.hash === true ? { ok: true, records: 0, sha256: fileHash.digest('hex'), bytes: 0 } : { ok: true, records: 0 };
  }
  if (failure) return failure;
  if (cp && seq < cp.seq) {
    return { ok: false, records: count, error: 'log truncated (vault expects ' + cp.seq + ' records)' };
  }
  // With opts.hash: also the sha256 and size of the exact bytes that were checked (a caller that reads the file later can tell whether it changed).
  return o.hash === true ? { ok: true, records: count, sha256: fileHash.digest('hex'), bytes: fileBytes } : { ok: true, records: count };
}

function parseSince(since) {
  if (since === undefined || since === null || since === '') return null;
  if (since instanceof Date) return since.getTime();
  if (typeof since === 'number') return since;
  const m = /^(\d+)\s*(s|m|h|d)$/.exec(String(since));
  if (m) return Date.now() - Number(m[1]) * { s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2]];
  const t = Date.parse(String(since));
  if (Number.isNaN(t)) throw new Error('invalid since: ' + since);
  return t;
}

/**
 * read({file, since, limit}) -> events[] (oldest first)
 * since: Date, epoch ms, ISO string or a duration such as "1d" / "12h".
 * limit: keep only the newest N. Reading needs no key; it does not verify
 * the chain (use verify for that).
 */
function read(opts) {
  const o = opts || {};
  const file = o.file || require('./store').paths(o).auditFile;
  const from = parseSince(o.since);
  const limit = Number(o.limit) > 0 ? Number(o.limit) : 0;
  let out = [];
  forEachLine(file, (line) => {
    if (line === null) return false;
    let rec;
    try { rec = JSON.parse(line); } catch (err) { return false; }
    if (!rec || typeof rec !== 'object') return false;
    if (from !== null && Date.parse(rec.ts) < from) return false;
    const ev = { seq: rec.seq, ts: rec.ts };
    for (const f of FIELDS) if (rec[f] !== undefined) ev[f] = rec[f];
    out.push(ev);
    // Keep only about the newest `limit` events while reading.
    if (limit && out.length >= limit * 2) out = out.slice(-limit);
    return false;
  });
  return limit ? out.slice(-limit) : out;
}

module.exports = { append, verify, checkHead, isReadError, read, sanitize, lastRecord, forEachLine, FIELDS, GENESIS };
