'use strict';

// The evidence pack for auditors: a folder with the records of a date range, the result of checking
// the whole hash chain, a summary, a control map in plain English, a manifest with the hash of each
// file, and a README. Nothing is uploaded; the folder is written to disk.
//
// The log is copied once to a private file (up to the size seen when it was opened) in zn's private
// folder (<state folder>/tmp, never next to the pack folder), and both passes read that copy: one to check the whole chain (streamed, as the export does), one to
// pick the records of the range. So chain.json always describes the bytes the records come from,
// even if the log changes while the pack is made. Records are written in log order.
// A record with no valid UTC time is counted as undated; it is left out when a date range is given
// and kept otherwise. Without --include-preview the payload_preview field is removed from each
// record (the other fields are written as JSON, in the same order), and a line that is not a JSON
// object is left out, because it may hold preview text. With it, the records are the
// log lines as they are, the same bytes that the jsonl export writes for them.
// The Python package (zn_gate/evidence_pack.py) writes the same bytes. The pack folder is 0700 and its
// files 0600 whatever the umask. "chain verified" in a pack means the chain is intact (no record changed
// or removed in the middle); the chain has no key, so it cannot show that the log was not cut short or
// rewritten as a whole. checkEvidencePack re-checks a finished pack.

const fs = require('fs');
const { openRegularRead, errText } = require('./safe-write');
const path = require('path');
const crypto = require('crypto');
const { timesketchMicros, ocsfEvent } = require('./evidence_export');

const STRICT_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const NEWLINE = Buffer.from('\n');
const READ_CHUNK = 256 * 1024;

// The formats of the records file. Each one turns one log line into the bytes written for it, so a
// new format (OCSF, later) is one more entry here.
// objectsOnly: the format writes JSON objects only (as the export does for OCSF); other lines are left out.
// line(raw, rec, ctx): rec is the parsed record when the line is a JSON object, else undefined;
// ctx = { includePreview, index (chain index), verified (the chain verified up to this record) }.
const PACK_FORMATS = {
  jsonl: {
    recordsFile: 'records.jsonl',
    objectsOnly: false,
    line(raw, rec, ctx) {
      if (ctx.includePreview || rec === undefined || !Object.prototype.hasOwnProperty.call(rec, 'payload_preview')) {
        return Buffer.concat([raw, NEWLINE]);
      }
      const { payload_preview: _removed, ...rest } = rec;
      return Buffer.from(JSON.stringify(rest) + '\n', 'utf8');
    },
  },
  ocsf: {
    recordsFile: 'records.ocsf.jsonl',
    objectsOnly: true,
    // The same OCSF event the ocsf export writes for the record (preview only with includePreview).
    line(raw, rec, ctx) {
      return Buffer.from(JSON.stringify(ocsfEvent(rec, ctx.index, ctx.verified, ctx.includePreview)) + '\n', 'utf8');
    },
  },
};
const PACK_FILES = ['records.jsonl', 'chain.json', 'summary.json', 'controls.md', 'README.txt'];
// Every pack holds these besides its one records file (and manifest.json, which does not list itself).
const STANDARD_MEMBERS = PACK_FILES.filter((n) => n !== 'records.jsonl');

const CONTROLS_TEXT = `# Control map

This map shows which records in this pack may help as evidence for these criteria. zn-gate does not make a system compliant, and this pack is not an attestation. Your auditor decides what evidence is sufficient.

Each entry gives a plain-English reading of one criterion, the records in this pack that may support it, and the fields to look at. Field names are the ones in records.jsonl. In records.ocsf.jsonl the same values sit under OCSF names, and the zn-gate fields under unmapped. The verdict is "allow" or "block".

## CC6.1 Logical access

The criterion is about limiting access to systems and data to the people and programs that need it, and checking that access.

Records that may help: records with verdict "block" show actions that zn-gate stopped. Records with verdict "allow" show actions it let through.

Where to look: verdict, agent_environment (which agent ran), tool_name (what it tried to do), rule (the rule that decided).

## CC6.6 Threats from outside the system boundary

The criterion is about protecting the system against threats that come from outside its boundary, such as untrusted content or outside connections.

Records that may help: records with a rule or a reason that concerns outside content, tool results or network use. The summary counts rule ids in summary.json.

Where to look: rule, reason, phase (the point at which the check ran), verdict.

## CC7.2 Monitoring for anomalies

The criterion is about monitoring the system for unusual activity and reviewing what the monitoring finds.

Records that may help: the block records over time, and the counts by rule in summary.json. chain.json shows whether the whole log checked out when the pack was made.

Where to look: timestamp, verdict, rule, agent_environment; chain.json fields verified and break_index.

## CC8.1 Change management

The criterion is about making changes to software, data and configuration through a controlled and authorized process.

Records that may help: records of tool calls that write or change files, settings or other systems, with the verdict that zn-gate gave them. payload_sha256 links a record to the content it checked, without storing that content.

Where to look: tool_name, verdict, rule, payload_sha256.
`;

// The README names the records file this pack actually writes (records.jsonl, or records.ocsf.jsonl for --format ocsf).
const readmeText = (recordsFile) => `zn-gate evidence pack
=====================

This folder holds the zn-gate records for one period, the result of checking the whole log, a summary, and a map of records that may help with a few audit criteria.

Files
- ${recordsFile}   ${recordsFile === 'records.jsonl' ? 'the records in the period, one per line, in log order' : 'the records in the period as OCSF events, one per line, in log order'}
- chain.json      the result of checking the hash chain of the whole log, and the first and last record of the period
- summary.json    counts by verdict, agent and rule for the records in this folder
- controls.md     which records may help as evidence for four criteria, and where to look
- manifest.json   the sha256 and size of each file above (written last; if it is missing, the pack is incomplete)
- README.txt      this file

How to check the pack
1. Compute the sha256 of each file and compare it with manifest.json.
   Linux or macOS:  sha256sum ${recordsFile} chain.json summary.json controls.md README.txt
   Windows:         Get-FileHash -Algorithm SHA256 ${recordsFile}
2. Run "zn-gate evidence pack --check <this folder>". It compares every file with manifest.json, recomputes the record hashes it can, and prints the tip hash.
3. Run "zn-gate evidence --verify" on the original log. This checks the hash chain again. The check covers the whole log, not only the period in this folder. Compare its "Tip Hash" and "Total Records" with "tip_record_hash" and "records" in chain.json. If they differ, the log has changed since the pack was made, or this pack is not from this log.
4. Open chain.json. "verified": true means the chain was intact when the pack was made: no record was changed or removed in the middle. It does not show that the log was not cut short or rewritten as a whole. For that, keep the tip hash and the record count somewhere else (a ticket, a mail, another machine) and compare them later.

Notes
- Without --include-preview, the payload_preview field is removed from each record. Its hash is not in the pack, so re-checking the hashes needs the original log.
- manifest.json is not signed. Someone who can change this folder can change the files and the manifest together. Keep the sha256 of manifest.json (printed by --check) somewhere else.
- A pack is a copy of records. It is not an attestation.
`;

const isLeapYear = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;

/** A YYYY-MM-DD calendar date that exists, or null. */
function parseDay(text) {
  const m = typeof text === 'string' ? DATE_RE.exec(text) : null;
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12) return null;
  const days = mo === 2 && isLeapYear(y) ? 29 : MONTH_DAYS[mo - 1];
  if (d < 1 || d > days) return null;
  return text;
}

/**
 * Checks the options of a pack. Returns { since, until, format } (null for a missing date) or
 * { error } with a one-line message for the user.
 */
function validatePackOptions(opts = {}) {
  const format = (opts.format || 'jsonl').toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(PACK_FORMATS, format)) {
    return { error: `zn-gate: evidence pack supports --format jsonl or ocsf (got "${String(opts.format).replace(/[^\x20-\x7e]/g, '?').slice(0, 40)}").` };
  }
  let since = null;
  let until = null;
  if (opts.since !== undefined && opts.since !== null) {
    since = parseDay(opts.since);
    if (since === null) return { error: `zn-gate: --since must be a real date in the form YYYY-MM-DD (got "${String(opts.since).slice(0, 40)}").` };
  }
  if (opts.until !== undefined && opts.until !== null) {
    until = parseDay(opts.until);
    if (until === null) return { error: `zn-gate: --until must be a real date in the form YYYY-MM-DD (got "${String(opts.until).slice(0, 40)}").` };
  }
  if (since !== null && until !== null && since > until) {
    return { error: 'zn-gate: --since is after --until, so the period is empty.' };
  }
  return { since, until, format };
}

/**
 * Null when outDir can be used for a new pack (missing, or an empty folder); else a one-line reason.
 * A pack is never written over existing files.
 */
function packTargetProblem(outDir) {
  let st;
  try {
    st = fs.lstatSync(outDir);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    return `zn-gate: cannot use ${outDir}: ${e.code || e.message}.`;
  }
  if (st.isSymbolicLink()) return `zn-gate: ${outDir} is a link; give the real folder.`;
  if (!st.isDirectory()) return `zn-gate: ${outDir} exists and is not a folder.`;
  let names;
  try {
    names = fs.readdirSync(outDir);
  } catch (e) {
    return `zn-gate: cannot use ${outDir}: ${e.code || e.message}.`;
  }
  if (names.length > 0) return `zn-gate: ${outDir} is not empty; choose a new folder.`;
  return null;
}

const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// Counts are kept in a Map, not a plain object: a rule named "constructor" or "__proto__" must be an
// ordinary key. They are written with the keys sorted (UTF-16 order, as the Python package does).
function bump(counts, key) {
  counts.set(key, (counts.get(key) || 0) + 1);
}

function countsJson(counts) {
  const keys = [...counts.keys()].sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + counts.get(k)).join(',') + '}';
}

// JSON.stringify of the summary, with the Map counts written by countsJson.
function summaryText(summary) {
  const parts = [];
  for (const k of Object.keys(summary)) {
    const v = summary[k];
    const text = v instanceof Map ? countsJson(v) : JSON.stringify(v);
    if (text !== undefined) parts.push(JSON.stringify(k) + ':' + text);
  }
  return '{' + parts.join(',') + '}\n';
}

// Private copies of the log live in <zn state folder>/tmp/pack-<random>, never next to the pack folder
// (which may be synced to the cloud, shared or inside a git tree) and never in the system temporary folder.
const STALE_COPY_MS = 60 * 60 * 1000;

// The private work folder for one copy: <folder of the log>/tmp (0700; owner-only ACL on Windows), after
// removing pack-* folders there that are older than an hour (left by a process that was killed).
function privateWorkDir(logPath, now) {
  const base = path.join(path.dirname(path.resolve(logPath)), 'tmp');
  fs.mkdirSync(base, { recursive: true, mode: 0o700 });
  const st = fs.lstatSync(base);
  if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('not a folder: ' + base);
  if (process.platform === 'win32') {
    require('./vault/winacl').ensurePrivate(base, { dir: true });
  } else if ((st.mode & 0o077) !== 0) {
    fs.chmodSync(base, 0o700);
  }
  const cutoff = (now === undefined ? Date.now() : now) - STALE_COPY_MS;
  for (const name of fs.readdirSync(base)) {
    if (!/^pack-/.test(name)) continue;
    const p = path.join(base, name);
    try {
      const s = fs.lstatSync(p);
      if (s.isDirectory() && !s.isSymbolicLink() && s.mtimeMs < cutoff) fs.rmSync(p, { recursive: true, force: true });
    } catch { /* ignore */ }
  }
  return fs.mkdtempSync(path.join(base, 'pack-'));
}

/**
 * Calls onLine(bytes) for each line of the first `size` bytes of the file, without its newline.
 * Throws the given error class when the file cannot be read in full.
 */
function forEachLine(filePath, size, EvidenceLedgerError, onLine) {
  let fd;
  try {
    fd = openRegularRead(filePath);
  } catch (e) {
    throw new EvidenceLedgerError(`Cannot read the evidence log: ${errText(e)}`);
  }
  try {
    const buf = Buffer.alloc(Math.max(1, Math.min(READ_CHUNK, size)));
    let pos = 0;
    let carry = [];
    while (pos < size) {
      let n;
      try {
        n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos);
      } catch (e) {
        throw new EvidenceLedgerError(`Cannot read the evidence log: ${e.code || e.message}`);
      }
      if (n === 0) throw new EvidenceLedgerError('Cannot read the evidence log: the log got shorter while it was read');
      const chunk = buf.subarray(0, n);
      pos += n;
      let start = 0;
      for (;;) {
        const nl = chunk.indexOf(0x0a, start);
        if (nl === -1) break;
        if (carry.length) {
          carry.push(chunk.subarray(start, nl));
          onLine(Buffer.concat(carry));
          carry = [];
        } else {
          onLine(chunk.subarray(start, nl));
        }
        start = nl + 1;
      }
      if (start < n) carry.push(Buffer.from(chunk.subarray(start, n)));
    }
    if (carry.length) onLine(Buffer.concat(carry));
  } finally {
    try { fs.closeSync(fd); } catch { /* ignore */ }
  }
}

/**
 * Copies the first `size` bytes of the log, as seen on one open file, to a private file (folder 0700,
 * file 0600) in zn's own private folder (<state folder>/tmp), not next to the pack folder (which may be
 * synced, shared or in a git tree) and not in the system temporary folder (which can be memory). Stale
 * copies are removed when the next one is made. Returns { path, cleanup }, or null
 * when the log does not exist.
 */
function snapshotLog(filePath, EvidenceLedgerError) {
  let fd;
  try {
    fd = openRegularRead(filePath);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw new EvidenceLedgerError(`Cannot read the evidence log: ${errText(e)}`);
  }
  let dir = null;
  const cleanup = () => { if (dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ } } };
  try {
    try {
      dir = privateWorkDir(filePath);
    } catch (e) {
      throw new EvidenceLedgerError(`Cannot read the evidence log: cannot make a private folder for the copy (${e.code || e.message})`);
    }
    const copy = path.join(dir, 'evidence.jsonl');
    const out = fs.openSync(copy, 'wx', 0o600);
    try {
      let st;
      try {
        st = fs.fstatSync(fd);
      } catch (e) {
        throw new EvidenceLedgerError(`Cannot read the evidence log: ${e.code || e.message}`);
      }
      // openRegularRead has already refused a folder or a pipe at the log path (on Windows a folder opens without error).
      const size = st.size;
      const buf = Buffer.alloc(Math.max(1, Math.min(READ_CHUNK, size)));
      let pos = 0;
      while (pos < size) {
        let n;
        try {
          n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos);
        } catch (e) {
          throw new EvidenceLedgerError(`Cannot read the evidence log: ${e.code || e.message}`);
        }
        if (n === 0) throw new EvidenceLedgerError('Cannot read the evidence log: the log got shorter while it was read');
        fs.writeSync(out, buf, 0, n);
        pos += n;
      }
    } finally {
      try { fs.closeSync(out); } catch { /* ignore */ }
    }
    return { path: copy, cleanup };
  } catch (e) {
    cleanup();
    throw e;
  } finally {
    try { fs.closeSync(fd); } catch { /* ignore */ }
  }
}

/**
 * Writes the pack into outDir (which must be missing or empty; see packTargetProblem).
 * deps: { exporter, EvidenceLedgerError, trimBytes }. opts: { since, until, format, includePreview,
 * generator, now (Date, for tests) }. Resolves with { valid, total, records, undated, files }.
 * Read errors throw EvidenceLedgerError; a chain that does not verify is reported, not thrown: the
 * pack is still written, with chain.json saying so.
 */
function writeEvidencePack(filePath, outDir, opts, deps) {
  // state.started turns true once the folder exists: an error before that leaves nothing on disk.
  const state = { started: false };
  let snap = null;
  try {
    snap = snapshotLog(filePath, deps.EvidenceLedgerError);
    const effOpts = { ...opts, keyDir: opts.keyDir || require("./evidence_checkpoints").defaultKeyDir(path.dirname(filePath)) };
    return writePackFromSnapshot(snap ? snap.path : filePath, outDir, effOpts, deps, state);
  } catch (e) {
    if (e !== null && typeof e === 'object') e.packStarted = state.started;
    throw e;
  } finally {
    if (snap) snap.cleanup();
  }
}

// Fails closed: the pack folder must belong to the current user and be closed to group and others
// (POSIX: owner is us and mode & 0o077 is 0; Windows: the owner-only ACL of the vault, set and read back).
function verifyPrivateFolder(dir) {
  if (process.platform === 'win32') {
    try {
      require('./vault/winacl').ensurePrivate(dir, { dir: true });
    } catch (e) {
      throw new Error(`${dir} is not private to your account and zn could not make it so (${e.message}). Use a new folder`);
    }
    return;
  }
  const st = fs.lstatSync(dir);
  if (!st.isDirectory()) throw new Error(`${dir} is a link or not a folder. Use a new folder`);
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`${dir} is owned by another user. Use a new folder`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`${dir} is open to other users (mode ${(st.mode & 0o777).toString(8)}) and zn could not close it. Use a new folder`);
  }
}

function writePackFromSnapshot(filePath, outDir, opts, deps, state) {
  const { exporter, EvidenceLedgerError, trimBytes } = deps;
  const req = validatePackOptions(opts);
  if (req.error) throw new Error(req.error);
  const format = PACK_FORMATS[req.format];
  const includePreview = !!opts.includePreview;
  const hasRange = req.since !== null || req.until !== null;

  // Pass 1: the chain check of the whole snapshot.
  const check = {};
  for (const piece of exporter.exportChunks(filePath, 'none', check)) void piece;
  const res = check.result;
  const size = res.bytes;

  // lstat first: a link at the pack folder is refused before anything is created or chmod'ed, so its target
  // (any folder of the user's) never has its mode changed.
  let outSt = null;
  try { outSt = fs.lstatSync(outDir); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  if (outSt && (outSt.isSymbolicLink() || !outSt.isDirectory())) {
    throw new Error(`${outDir} is a link or not a folder. Use a new folder`);
  }
  const existed = outSt !== null;
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  // The umask cannot add permissions, but a folder that already existed keeps its own mode: set it, then
  // check it. If the folder is not private and ours, nothing is written (the pack can hold payload previews).
  try { fs.chmodSync(outDir, 0o700); } catch { /* checked below */ }
  try {
    verifyPrivateFolder(outDir);
  } catch (e) {
    if (!existed) { try { fs.rmdirSync(outDir); } catch { /* ignore */ } }
    throw e;
  }
  state.started = true;
  const write = (name, buf) => {
    const p = path.join(outDir, name);
    fs.writeFileSync(p, buf, { flag: 'wx', mode: 0o600 });
    return { sha256: sha256Hex(buf), bytes: buf.length };
  };

  // Pass 2: the records of the period, in log order.
  const recordsPath = path.join(outDir, format.recordsFile);
  const recordsFd = fs.openSync(recordsPath, 'wx', 0o600);
  const recordsHash = crypto.createHash('sha256');
  let recordsBytes = 0;
  let chainIndex = 0;
  let undated = 0;
  let included = 0;
  let rangeFirst = null;
  let rangeLast = null;
  let firstTs = null;
  let lastTs = null;
  const verdicts = new Map();
  const agents = new Map();
  const rules = new Map();
  const writeRecord = (buf) => {
    fs.writeSync(recordsFd, buf);
    recordsHash.update(buf);
    recordsBytes += buf.length;
  };
  try {
    if (fs.existsSync(filePath) && size > 0) {
      forEachLine(filePath, size, EvidenceLedgerError, (raw) => {
        const b = trimBytes(raw);
        if (b.length === 0) return;
        const index = chainIndex++;
        let rec;
        try {
          rec = JSON.parse(STRICT_UTF8.decode(b));
        } catch {
          rec = undefined;
        }
        const isObj = rec !== null && typeof rec === 'object' && !Array.isArray(rec);
        const ts = isObj && typeof rec.timestamp === 'string' && timesketchMicros(rec.timestamp) !== '' ? rec.timestamp : null;
        let keep;
        if (ts === null) {
          undated++;
          keep = !hasRange;
        } else {
          const day = ts.slice(0, 10);
          keep = (req.since === null || day >= req.since) && (req.until === null || day <= req.until);
        }
        if (!keep) return;
        // A line that is not a JSON object (a cut-off record) cannot have its preview removed.
        if ((format.objectsOnly || !includePreview) && !isObj) return;
        // A record is verified when the chain verified up to it: every record before the first break.
        const verified = res.valid === true || index < res.broken_index;
        writeRecord(format.line(raw, isObj ? rec : undefined, { includePreview, index, verified }));
        included++;
        if (ts !== null) {
          if (firstTs === null) firstTs = ts;
          lastTs = ts;
        }
        if (isObj) {
          if (typeof rec.verdict === 'string') bump(verdicts, rec.verdict);
          if (typeof rec.agent_environment === 'string') bump(agents, rec.agent_environment);
          if (typeof rec.rule === 'string' && rec.rule !== '') bump(rules, rec.rule);
          if (typeof rec.record_hash === 'string') {
            const entry = { chain_index: index, record_hash: rec.record_hash };
            if (rangeFirst === null) rangeFirst = entry;
            rangeLast = entry;
          }
        }
      });
    }
  } finally {
    fs.closeSync(recordsFd);
  }
  const recordsFile = { sha256: recordsHash.digest('hex'), bytes: recordsBytes };

  const chain = {
    records: res.total,
    verified: res.valid === true,
    break_index: res.valid ? null : (res.broken_index ?? null),
    error: res.valid ? null : (res.error ?? null),
    truncated_tail: res.truncated_tail === true,
    tip_record_hash: res.tip_record_hash ?? null,
    range_records: included,
    range_first: rangeFirst,
    range_last: rangeLast,
  };
  const summary = {
    generator: opts.generator,
    period: { since: req.since, until: req.until },
    records: included,
    undated,
    undated_included: !hasRange,
    first_timestamp: firstTs,
    last_timestamp: lastTs,
    verdicts,
    agents,
    rules,
  };

  const files = {
    [format.recordsFile]: recordsFile,
    'chain.json': write('chain.json', Buffer.from(JSON.stringify(chain) + '\n', 'utf8')),
    'summary.json': write('summary.json', Buffer.from(summaryText(summary), 'utf8')),
    'controls.md': write('controls.md', Buffer.from(CONTROLS_TEXT, 'utf8')),
    'README.txt': write('README.txt', Buffer.from(readmeText(format.recordsFile), 'utf8')),
  };
  const now = opts.now instanceof Date ? opts.now : new Date();
  const manifest = {
    generator: opts.generator,
    pack_time_utc: now.toISOString().slice(0, 19) + 'Z',
    files,
  };
  // Written last: its presence means every file above was written.
  const manifestMeta = write('manifest.json', Buffer.from(JSON.stringify(manifest) + '\n', 'utf8'));
  const ck = require('./evidence_checkpoints');
  const signature = ck.signEvidencePack({
    outDir,
    manifestSha256: manifestMeta.sha256,
    chainRecords: chain.records,
    chainTipRecordHash: chain.tip_record_hash,
    keyDir: opts.keyDir || ck.defaultKeyDir(path.dirname(filePath)),
    now,
  });

  return { valid: res.valid === true, total: res.total, records: included, undated, files, error: chain.error, tip_record_hash: chain.tip_record_hash, signature };
}

const RECORDS_FILES = ['records.jsonl', 'records.ocsf.jsonl'];
const HEX64 = /^[0-9a-f]{64}$/;
const shown = (v) => String(v).replace(/[^\x20-\x7e]/g, '?').slice(0, 40);

function sha256FileSync(p) {
  const h = crypto.createHash('sha256');
  const fd = openRegularRead(p);
  try {
    const buf = Buffer.alloc(READ_CHUNK);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally {
    fs.closeSync(fd);
  }
  return h.digest('hex');
}

/**
 * Re-checks a finished pack folder, without the log: every file against manifest.json (sha256 and
 * size, and no file the manifest does not list), chain.json against the records file, and, when the
 * records keep their payload_preview (--include-preview), the hash of each record from its content and
 * its prev_hash. Returns { ok, problems, notes, manifest_sha256, tip_record_hash, log_records,
 * recomputed, last_record_hash }. It does not throw for a bad pack; it lists the problems.
 * deps: { canonicalForms, trimBytes }. This cannot show that the log was not cut short or rewritten
 * as a whole, nor that the folder was not replaced as a whole (the manifest is not signed): compare
 * tip_record_hash with the live log, and keep manifest_sha256 elsewhere.
 */
function checkEvidencePack(dir, deps, opts = {}) {
  const problems = [];
  const notes = [];
  const out = { ok: false, problems, notes, manifest_sha256: null, tip_record_hash: null, log_records: null, recomputed: 0, last_record_hash: null };
  let st;
  try {
    st = fs.lstatSync(dir);
  } catch (e) {
    problems.push(`cannot read ${dir}: ${e.code || e.message}`);
    return out;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    problems.push(`${dir} is not a folder`);
    return out;
  }
  const readBytes = (name) => {
    const p = path.join(dir, name);
    if (!fs.lstatSync(p).isFile()) throw new Error('not a regular file');
    return fs.readFileSync(p);
  };
  // Strict UTF-8, like the Python package: bytes that are not valid UTF-8 make the file unreadable.
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const readText = (name) => decoder.decode(readBytes(name));
  let manifest;
  try {
    const raw = readBytes('manifest.json');
    const text = decoder.decode(raw);
    manifest = JSON.parse(text);
    out.manifest_sha256 = sha256Hex(raw);
  } catch (e) {
    problems.push(`manifest.json is missing or unreadable (${e.code || e.message}): the pack is incomplete`);
    return out;
  }
  const entries = manifest !== null && typeof manifest === 'object' && manifest.files !== null && typeof manifest.files === 'object' && !Array.isArray(manifest.files)
    ? Object.entries(manifest.files) : null;
  if (entries === null) {
    problems.push('manifest.json has no "files" list');
    return out;
  }
  const allowed = new Set([...PACK_FILES, ...RECORDS_FILES]);
  const listed = new Set();
  for (const [name, meta] of entries) {
    if (!allowed.has(name)) {
      problems.push(`manifest.json lists an unexpected file name (${shown(name)})`);
      continue;
    }
    listed.add(name);
    const p = path.join(dir, name);
    try {
      const s = fs.lstatSync(p);
      if (!s.isFile()) { problems.push(`${name} is not a regular file`); continue; }
      const sum = sha256FileSync(p);
      if (!meta || typeof meta !== 'object' || sum !== meta.sha256) problems.push(`${name}: sha256 does not match manifest.json`);
      else if (s.size !== meta.bytes) problems.push(`${name}: size does not match manifest.json`);
    } catch (e) {
      problems.push(`${name}: listed in manifest.json but cannot be read (${e.code || e.message})`);
    }
  }
  let names = [];
  try { names = fs.readdirSync(dir); } catch { /* reported above */ }
  for (const n of names) {
    if (n !== 'manifest.json' && n !== 'checkpoint.sig.json' && !listed.has(n)) problems.push(`${shown(n)} is in the folder but not in manifest.json`);
  }
  const recordsListed = RECORDS_FILES.filter((n) => listed.has(n));
  const recordsName = recordsListed[0];
  if (recordsName === undefined) problems.push('manifest.json lists no records file');
  if (recordsListed.length > 1) problems.push('manifest.json lists more than one records file');
  for (const n of STANDARD_MEMBERS) {
    if (!listed.has(n)) problems.push(`manifest.json does not list ${n}`);
  }
  if (problems.length > 0 || recordsName === undefined) return out;

  let chain;
  try {
    chain = JSON.parse(readText('chain.json'));
  } catch (e) {
    problems.push(`chain.json is not valid JSON (${e.message})`);
    return out;
  }
  if (chain === null || typeof chain !== 'object') {
    problems.push('chain.json is not an object');
    return out;
  }
  out.tip_record_hash = typeof chain.tip_record_hash === 'string' ? chain.tip_record_hash : null;
  out.log_records = Number.isInteger(chain.records) ? chain.records : null;
  if (chain.verified !== true) notes.push('chain.json says the chain was NOT intact when the pack was made' + (chain.error ? ` (${shown(chain.error)})` : ''));
  if (out.tip_record_hash !== null && !HEX64.test(out.tip_record_hash)) problems.push('chain.json: tip_record_hash is not a sha256');

  // The records file: count, first and last record_hash, and the hashes where they can be recomputed.
  let count = 0;
  let first = null;
  let last = null;
  let anyPreview = false;
  const items = [];
  const recordsPath = path.join(dir, recordsName);
  try {
    forEachLine(recordsPath, fs.lstatSync(recordsPath).size, Error, (raw) => {
      const b = deps.trimBytes(raw);
      if (b.length === 0) return;
      count++;
      let rec;
      try { rec = JSON.parse(STRICT_UTF8.decode(b)); } catch { rec = undefined; }
      if (rec === null || typeof rec !== 'object' || Array.isArray(rec)) return;
      if (Object.prototype.hasOwnProperty.call(rec, 'payload_preview')) anyPreview = true;
      if (typeof rec.record_hash === 'string') {
        if (first === null) first = rec.record_hash;
        last = rec.record_hash;
      }
      items.push(rec);
    });
  } catch (e) {
    problems.push(`${recordsName} cannot be read: ${e.message}`);
    return out;
  }
  if (Number.isInteger(chain.range_records) && chain.range_records !== count) problems.push(`${recordsName} has ${count} records but chain.json says ${chain.range_records}`);
  out.last_record_hash = last;
  if (recordsName === 'records.ocsf.jsonl') {
    notes.push('OCSF records carry no record_hash: only the files, the count and chain.json were checked');
  } else {
    const rf = chain.range_first ? (chain.range_first.record_hash ?? null) : null;
    const rl = chain.range_last ? (chain.range_last.record_hash ?? null) : null;
    if (rf !== first) problems.push('the first record does not match range_first in chain.json');
    if (rl !== last) problems.push('the last record does not match range_last in chain.json');
    if (!anyPreview) {
      notes.push('the records have no payload_preview (the pack was made without --include-preview), so their hashes cannot be recomputed from the pack');
    } else {
      let prev = null;
      let gaps = 0;
      for (const rec of items) {
        const { record_hash: recordHash, ...base } = rec;
        const hashOf = (text) => crypto.createHash('sha256').update(String(rec.prev_hash) + ':' + text).digest('hex');
        let good = false;
        try { good = deps.canonicalForms(base).some((text) => hashOf(text) === recordHash); } catch { good = false; }
        if (!good) {
          problems.push(`record ${shown(rec.id)}: its hash does not match its content`);
          continue;
        }
        out.recomputed++;
        if (prev !== null && rec.prev_hash !== prev) gaps++;
        prev = recordHash;
      }
      if (gaps > 0) notes.push(`${gaps} place(s) where the records are not consecutive in the log (a date range or undated records): the link there is not checked`);
    }
  }
  if (problems.length === 0) {
    const ck = require('./evidence_checkpoints');
    const sigRes = ck.verifyEvidencePackSignature({
      packDir: dir,
      manifestSha256: out.manifest_sha256,
      chainRecords: out.log_records,
      chainTipRecordHash: out.tip_record_hash,
      keyDir: opts.keyDir || null,
      expectKey: opts.expectKey || null,
      requireSignature: Boolean(opts.requireSignature),
    });
    out.signature = sigRes;
    if (sigRes.exitCode !== 0) {
      out.exitCode = sigRes.exitCode;
      problems.push(sigRes.error);
    }
  }
  out.ok = problems.length === 0;
  return out;
}

/**
 * The line printed when the pack stops. Before the folder was created nothing was written; after that
 * the folder may hold part of the pack, and the message says not to use it.
 */
function packStoppedMessage(err, outDir) {
  const state = err && err.packStarted === true ? 'is incomplete: do not use it.' : 'was not written.';
  return `zn-gate: the pack stopped. ${err.message}. ${outDir} ${state}`;
}

module.exports = { privateWorkDir, writeEvidencePack, checkEvidencePack, validatePackOptions, packTargetProblem, packStoppedMessage, PACK_FILES, PACK_FORMATS };
