'use strict';
/**
 * Parsers for the agent config formats `zn audit` reads. No dependencies:
 *   parseJsonc(text)  JSON with // and /* comments and trailing commas
 *                     (VS Code, OpenCode and Claude Code accept both).
 *   parseToml(text)   the TOML subset agent configs use: tables, arrays of
 *                     tables, dotted and quoted keys, strings (all four
 *                     kinds), numbers, booleans, dates (kept as strings),
 *                     arrays and inline tables.
 * Both throw an Error with a `line` property on invalid input.
 */

/* ------------------------------ JSONC ------------------------------ */

/** End index (exclusive) of the JSON string that starts at `i`. */
function stringEnd(text, i) {
  const n = text.length;
  let j = i + 1;
  while (j < n && text[j] !== '"') {
    if (text[j] === '\\') j++;
    j++;
  }
  return Math.min(n, j + 1);
}

/** Pass 1: comments become spaces (newlines kept, so line numbers stay right). */
function stripComments(text) {
  const parts = [];
  let i = 0;
  let last = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '"') { i = stringEnd(text, i); continue; }
    if (c === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) {
      const block = text[i + 1] === '*';
      if (block && text.indexOf('*/', i + 2) < 0) {
        const e = new Error('Unterminated /* comment');
        e.line = text.slice(0, i).split('\n').length;
        throw e;
      }
      const end = block ? text.indexOf('*/', i + 2) + 2 : (text.indexOf('\n', i) < 0 ? n : text.indexOf('\n', i));
      parts.push(text.slice(last, i), text.slice(i, end).replace(/[^\n]/g, ' '));
      i = end;
      last = end;
      continue;
    }
    i++;
  }
  parts.push(text.slice(last));
  return parts.join('');
}

/** Pass 2: a trailing comma (after a value, before } or ]) becomes a space. A comma with no value before it stays, so the parser refuses it. */
function stripTrailingCommas(text) {
  const out = text.split('');
  const n = text.length;
  let i = 0;
  let prev = '';
  while (i < n) {
    const c = text[i];
    if (c === '"') { i = stringEnd(text, i); prev = '"'; continue; }
    if (c === ',') {
      let j = i + 1;
      while (j < n && /\s/.test(text[j])) j++;
      if ((text[j] === '}' || text[j] === ']') && prev !== '' && !'{[,:'.includes(prev)) out[i] = ' ';
      prev = ',';
      i = j;
      continue;
    }
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out.join('');
}

/** Offset of the first character the JSON text cannot continue with, found by bisecting prefixes: a prefix of valid JSON fails only at its end. */
function failOffset(text) {
  const atEnd = (prefix) => {
    try { JSON.parse(prefix); return false; } catch (err) {
      if (/end of JSON input|Unterminated string/.test(err.message)) return true;
      const m = /position (\d+)/.exec(err.message);
      return m !== null && Number(m[1]) >= prefix.length;
    }
  };
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (atEnd(text.slice(0, mid))) lo = mid; else hi = mid - 1;
  }
  return lo;
}

function stripJsonc(text) {
  return stripTrailingCommas(stripComments(text));
}

function parseJsonc(text) {
  const src = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const clean = stripJsonc(src);
  try {
    return JSON.parse(clean);
  } catch (err) {
    const e = new Error(err.message);
    const m = /position (\d+)/.exec(err.message);
    const l = /line (\d+)/.exec(err.message);
    // Some engine messages carry no position ("Unexpected token ..."): find the offset ourselves, never default to line 1.
    e.line = m ? clean.slice(0, Number(m[1])).split('\n').length : l ? Number(l[1]) : clean.slice(0, failOffset(clean)).split('\n').length;
    throw e;
  }
}

/* ------------------------------ TOML ------------------------------- */

const DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/** True when `text` is a TOML 1.0 offset or local date-time, local date or local time with real calendar and clock values. */
function validDateTime(text) {
  let m = /^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))?)?$/.exec(text);
  if (m) {
    const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
    if (mo < 1 || mo > 12 || d < 1 || d > DAYS[mo - 1] + (mo === 2 && leap ? 1 : 0)) return false;
    if (m[4] !== undefined && (Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 60)) return false;
    return m[7] === undefined || (Number(m[7]) <= 23 && Number(m[8]) <= 59);
  }
  m = /^(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?$/.exec(text);
  return m !== null && Number(m[1]) <= 23 && Number(m[2]) <= 59 && Number(m[3]) <= 60;
}

const BARE_KEY = /[A-Za-z0-9_-]/;

function parseToml(text) {
  const s = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const n = s.length;
  let i = 0;
  let line = 1;
  const info = new WeakMap(); // table -> { kind: 'header' | 'implicit' | 'dotted' | 'inline' }
  const aot = new WeakSet(); // arrays made by [[...]]
  function newTable(kind) {
    const t = Object.create(null);
    info.set(t, { kind });
    return t;
  }
  const root = newTable('header');
  const lines = Object.create(null);
  let current = root;
  let currentPath = [];

  function fail(msg) {
    const e = new Error(msg + ' (line ' + line + ')');
    e.line = line;
    throw e;
  }
  function skipWs() {
    while (i < n && (s[i] === ' ' || s[i] === '\t')) i++;
  }
  function control(c, next) {
    const k = c.charCodeAt(0);
    return (k < 0x20 && k !== 9 && !(k === 13 && next === '\n')) || k === 0x7f;
  }
  function skipComment() {
    if (s[i] === '#') {
      while (i < n && s[i] !== '\n') {
        if (control(s[i], s[i + 1])) fail('control character in comment');
        i++;
      }
    }
  }
  function skipWsNl() {
    for (;;) {
      skipWs();
      skipComment();
      if (s[i] === '\n') { line++; i++; continue; }
      if (s[i] === '\r' && s[i + 1] === '\n') { line++; i += 2; continue; }
      break;
    }
  }
  function endOfLine() {
    skipWs();
    skipComment();
    if (i < n && s[i] !== '\n' && s[i] !== '\r') fail('unexpected text after value');
  }
  /* One TOML 1.0 escape: s[i] is the backslash. Single-line and multi-line basic strings share it. */
  function escapeAt() {
    const e = s[i + 1];
    i += 2;
    switch (e) {
      case 'b': return '\b';
      case 't': return '\t';
      case 'n': return '\n';
      case 'f': return '\f';
      case 'r': return '\r';
      case '"': return '"';
      case '\\': return '\\';
      case 'u':
      case 'U': {
        const len = e === 'u' ? 4 : 8;
        const hex = s.slice(i, i + len);
        if (!/^[0-9A-Fa-f]+$/.test(hex) || hex.length !== len) fail('bad unicode escape');
        const cp = parseInt(hex, 16);
        if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) fail('bad unicode escape');
        i += len;
        return String.fromCodePoint(cp);
      }
      default: return fail('invalid escape \\' + (e === undefined ? '' : JSON.stringify(e).slice(1, -1)));
    }
  }
  function basicString() {
    i++; // opening quote
    let out = '';
    while (i < n && s[i] !== '"') {
      if (s[i] === '\n') fail('newline in string');
      if (s[i] === '\\') { out += escapeAt(); continue; }
      if (control(s[i], '')) fail('control character in string');
      out += s[i++];
    }
    if (s[i] !== '"') fail('unterminated string');
    i++;
    return out;
  }
  function literalString() {
    i++;
    const end = s.indexOf("'", i);
    const nl = s.indexOf('\n', i);
    if (end < 0 || (nl >= 0 && nl < end)) fail('unterminated string');
    const out = s.slice(i, end);
    for (let k = 0; k < out.length; k++) if (control(out[k], '')) fail('control character in string');
    i = end + 1;
    return out;
  }
  /* A multi-line string, read one character at a time: an escaped quote never starts the closing delimiter,
     and one or two quotes may sit right before it ("""a""""). */
  function multiline(quote) {
    const q = quote[0];
    const basic = q === '"';
    i += 3;
    if (s[i] === '\r' && s[i + 1] === '\n') { i += 2; line++; } else if (s[i] === '\n') { i++; line++; }
    let out = '';
    for (;;) {
      if (i >= n) fail('unterminated multi-line string');
      const c = s[i];
      if (c === q) {
        let k = 0;
        while (s[i + k] === q) k++;
        if (k >= 3) {
          if (k > 5) fail('too many quotes at the end of a multi-line string');
          i += k;
          return out + q.repeat(k - 3);
        }
        out += q.repeat(k);
        i += k;
        continue;
      }
      if (c === '\n') { line++; out += c; i++; continue; }
      if (basic && c === '\\') {
        let j = i + 1;
        while (s[j] === ' ' || s[j] === '\t') j++;
        if (s[j] === '\n' || (s[j] === '\r' && s[j + 1] === '\n')) {
          // A backslash ending a line drops the line break and the white space that follows.
          i = j;
          while (i < n) {
            if (s[i] === ' ' || s[i] === '\t') i++;
            else if (s[i] === '\n') { line++; i++; } else if (s[i] === '\r' && s[i + 1] === '\n') { line++; i += 2; } else break;
          }
          continue;
        }
        out += escapeAt();
        continue;
      }
      if (control(c, s[i + 1])) fail('control character in string');
      out += c;
      i++;
    }
  }
  function key() {
    const parts = [];
    for (;;) {
      skipWs();
      if (s[i] === '"') parts.push(basicString());
      else if (s[i] === "'") parts.push(literalString());
      else {
        const start = i;
        while (i < n && BARE_KEY.test(s[i])) i++;
        if (i === start) fail('expected a key');
        parts.push(s.slice(start, i));
      }
      const last = parts[parts.length - 1];
      if (last === '__proto__' || last === 'constructor' || last === 'prototype') fail('reserved key ' + JSON.stringify(last));
      skipWs();
      if (s[i] === '.') { i++; continue; }
      return parts;
    }
  }
  function value() {
    const c = s[i];
    if (c === '"') return s.startsWith('"""', i) ? multiline('"""') : basicString();
    if (c === "'") return s.startsWith("'''", i) ? multiline("'''") : literalString();
    if (c === '[') {
      i++;
      const arr = [];
      for (;;) {
        skipWsNl();
        if (s[i] === ']') { i++; return arr; }
        arr.push(value());
        skipWsNl();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === ']') { i++; return arr; }
        fail('expected , or ] in array');
      }
    }
    if (c === '{') {
      i++;
      const obj = newTable('dotted');
      skipWs();
      if (s[i] === '}') { i++; info.get(obj).kind = 'inline'; return obj; }
      for (;;) {
        const k = key();
        if (s[i] !== '=') fail('expected = in inline table');
        i++;
        skipWs();
        setPath(obj, k, value());
        skipWs();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === '}') { i++; info.get(obj).kind = 'inline'; return obj; }
        fail('expected , or } in inline table');
      }
    }
    const start = i;
    while (i < n && !/[,\]\}\s#]/.test(s[i])) i++;
    const raw = s.slice(start, i);
    // A date-time may contain one space between date and time.
    let text = raw;
    if (/^\d{4}-\d{2}-\d{2}$/.test(raw) && /^ \d{2}:/.test(s.slice(i, i + 4))) {
      const st = i;
      i++;
      while (i < n && !/[,\]\}\s#]/.test(s[i])) i++;
      text = raw + s.slice(st, i);
    }
    if (text === 'true') return true;
    if (text === 'false') return false;
    if (text === '') fail('expected a value');
    if (/^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}/.test(text)) {
      if (!validDateTime(text)) fail('invalid date or time ' + JSON.stringify(text.slice(0, 40)));
      return text;
    }
    if (/^[+-]?(inf|nan)$/.test(text)) return Number(text.replace(/inf/, 'Infinity').replace(/nan/, 'NaN'));
    const plain = text.replace(/_/g, '');
    if (/^0x[0-9A-Fa-f](_?[0-9A-Fa-f])*$/.test(text) || /^0o[0-7](_?[0-7])*$/.test(text) || /^0b[01](_?[01])*$/.test(text)
      || (/^[+-]?(0|[1-9](_?[0-9])*)$/.test(text))) {
      // TOML 1.0, Integer: 64-bit signed values (-2^63 to 2^63 - 1) must be accepted; anything outside is an error.
      // Integers inside the safe range (|n| <= 2^53 - 1) are Numbers. Past it the exact value is kept as a BigInt, so no
      // digit is lost; code that serialises a parsed table must handle BigInt (JSON.stringify throws on it).
      const sign = plain[0] === '-' ? -1n : 1n;
      const digits = plain.replace(/^[+-]/, '');
      const big = sign * BigInt(/^0[xob]/.test(digits) ? digits : digits.replace(/^0+(?=\d)/, ''));
      if (big > 9223372036854775807n || big < -9223372036854775808n) fail('integer does not fit in 64 bits ' + JSON.stringify(text.slice(0, 40)));
      return big >= -9007199254740991n && big <= 9007199254740991n ? Number(big) : big;
    }
    if (/^[+-]?(0|[1-9](_?[0-9])*)(\.[0-9](_?[0-9])*)?([eE][+-]?[0-9](_?[0-9])*)?$/.test(text)) return Number(plain);
    return fail('invalid value ' + JSON.stringify(text.slice(0, 40)));
  }
  /* Assigns a key, possibly dotted. A key can be defined once; dotted keys can only add to tables that dotted keys made. */
  function setPath(obj, parts, val) {
    let o = obj;
    for (let k = 0; k < parts.length - 1; k++) {
      const p = parts[k];
      if (!(p in o)) {
        const t = newTable('dotted');
        o[p] = t;
        o = t;
        continue;
      }
      const c = o[p];
      if (c !== null && typeof c === 'object' && !Array.isArray(c) && info.get(c).kind === 'dotted') { o = c; continue; }
      fail('key ' + JSON.stringify(p) + ' is already defined');
    }
    const last = parts[parts.length - 1];
    if (last in o) fail('duplicate key ' + JSON.stringify(last));
    o[last] = val;
  }
  /* Opens the table [a.b] or the array element [[a.b]]: each table is defined once, inline tables and plain arrays are closed. */
  function table(parts, isArray) {
    let o = root;
    for (let k = 0; k < parts.length; k++) {
      const p = parts[k];
      const last = k === parts.length - 1;
      const c = p in o ? o[p] : undefined;
      if (last) {
        if (isArray) {
          let arr = c;
          if (arr === undefined) { arr = []; aot.add(arr); o[p] = arr; } else if (!(Array.isArray(arr) && aot.has(arr))) fail('[[' + parts.join('.') + ']] is not an array of tables');
          const t = newTable('header');
          arr.push(t);
          return t;
        }
        if (c === undefined) { const t = newTable('header'); o[p] = t; return t; }
        if (c !== null && typeof c === 'object' && !Array.isArray(c) && info.get(c).kind === 'implicit') { info.get(c).kind = 'header'; return c; }
        return fail('table [' + parts.join('.') + '] is already defined');
      }
      if (c === undefined) { const t = newTable('implicit'); o[p] = t; o = t; continue; }
      if (Array.isArray(c)) {
        if (!aot.has(c)) fail('[' + parts.join('.') + '] extends an array that is not an array of tables');
        o = c[c.length - 1];
        continue;
      }
      // TOML 1.0, Table: "The [table] form can, however, be used to define sub-tables within tables defined via dotted keys."
      // So a header may pass through a table that dotted keys made ([fruit.apple.texture] after `apple.color = ...`), but not
      // be that table (the last part, above): "redefining such tables using a [table] header is not allowed".
      if (c !== null && typeof c === 'object' && ['implicit', 'header', 'dotted'].includes(info.get(c).kind)) { o = c; continue; }
      fail('[' + parts.join('.') + '] extends ' + JSON.stringify(p) + ', which is already defined');
    }
    return o;
  }

  for (;;) {
    skipWsNl();
    if (i >= n) break;
    if (s[i] === '[') {
      const isArray = s[i + 1] === '[';
      i += isArray ? 2 : 1;
      const parts = key();
      if (isArray ? !s.startsWith(']]', i) : s[i] !== ']') fail('unterminated table header');
      i += isArray ? 2 : 1;
      current = table(parts, isArray);
      currentPath = parts;
      lines[parts.join('.')] = lines[parts.join('.')] || line;
      endOfLine();
      continue;
    }
    const startLine = line;
    const k = key();
    if (s[i] !== '=') fail('expected =');
    i++;
    skipWs();
    const v = value();
    setPath(current, k, v);
    lines[currentPath.concat(k).join('.')] = startLine;
    endOfLine();
  }
  return { data: root, lines };
}

/* The MCP part of an OpenCode configuration. OpenCode 1.x puts the server names directly under "mcp"; OpenCode 2.x puts
 * them under "mcp.servers". Returns { flat, nested }: flat holds the 1.x entries (every key but a "servers" that holds
 * servers), nested holds the 2.x object, or null. A 1.x server that happens to be named "servers" has a type, command or
 * url of its own, and stays in flat. */
function openCodeMcp(mcp) {
  const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
  if (!isObj(mcp)) return { flat: {}, nested: null };
  const s = mcp.servers;
  const asServer = isObj(s) && (typeof s.type === 'string' || typeof s.command === 'string' || Array.isArray(s.command) || typeof s.url === 'string');
  if (!isObj(s) || asServer) return { flat: mcp, nested: null };
  const flat = {};
  for (const k of Object.keys(mcp)) if (k !== 'servers') flat[k] = mcp[k];
  return { flat, nested: s };
}

module.exports = { parseJsonc, parseToml, stripJsonc, openCodeMcp };
