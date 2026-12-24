'use strict';

/*
 * Literal variables assigned earlier on the same command line (a variable that an assignment may have changed keeps
 * every value it may hold, and the caller checks each one): `X=curl; $X URL | sh`, `S=sh; curl URL | $S`,
 * `T=~/.bashrc; curl URL >> $T`, `export X=curl`. Nothing is evaluated: a value is only text copied from an earlier
 * assignment, and a variable that was not assigned on the line stays as it was (unknown). The work is linear in the
 * text and capped: past the caps the assignments are counted as too many (the caller refuses the line) or the value
 * is left unresolved. Once the substitutions have added more text than MAX_EXPANDED, a known variable is no longer
 * filled in: the scope is marked as overflowed, so the caller refuses the line instead of checking a command whose
 * target it can no longer see (X=/etc; rm -rf $X after a long value used many times).
 */

const MAX_ASSIGNMENTS = 256; // assignments kept per command line; one more and the caller refuses the line
// A longer value is not kept; the variable is marked too long, and a command that uses it sets overflow (the caller
// refuses the line).
const MAX_VALUE = 64 * 1024;
const MAX_EXPANDED = 256 * 1024; // total text added by substitutions; past it the scope overflows (the caller refuses the line)
const MAX_ALTERNATIVES = 16; // values one variable may hold at once; one more and the caller refuses the line
const MAX_READINGS = 64; // readings of one command (every combination of its variables' values); past it the line is refused
// A for/select loop over a list of plain words: every word is checked on its own, so a long list of harmless words is read
// in full instead of being refused at MAX_ALTERNATIVES. Past these (distinct words of one list, plus the value the
// variable may keep; readings of one command whose several-valued variables all come from such lists) the line is refused.
const MAX_LOOP_ALTERNATIVES = 256;
const MAX_LOOP_READINGS = 256;

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/;
const REF_RE = /\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g;
const SOLE_REF_RE = /^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$/;
// The blanks an unquoted expansion is split on (the default IFS).
const IFS_SPLIT_RE = /[ \t\n]+/;
const DECLARERS = new Set(['export', 'declare', 'typeset', 'readonly', 'local']);

function newScope() {
  return {
    vars: new Map(), assignments: 0, expanded: 0, overflow: false, hasMulti: false,
    // Whether an unquoted reference was split on a blank of its value: zsh keeps that value as one word, so the caller
    // reads the line again without `dollars`.
    splits: false,
    // Variables that may hold a value longer than MAX_VALUE: any use of one sets overflow.
    tooLong: new Set(),
    // The variables whose values come from the word list of a for/select loop (see MAX_LOOP_ALTERNATIVES).
    loopVars: new Set(),
    // Where the line has got to: inside a ( ) group, a { } group or an if/while/for/case block, or right after && or ||.
    // An assignment there may not run, so it adds a possible value instead of replacing the old one.
    parens: 0, braces: 0, blocks: 0, afterAndOr: false, cases: 0,
  };
}

/* A copy of a scope: a child shell starts from what the line had set so far, and what it assigns does not leak back. */
function cloneScope(scope) {
  const c = { ...scope, splits: false, vars: new Map(), loopVars: new Set(scope.loopVars), tooLong: new Set(scope.tooLong) };
  for (const [name, alts] of scope.vars) c.vars.set(name, alts.slice());
  return c;
}

/* One variable holds a list of the values it may have at this point (null = not known, written as it stands). A plain
   assignment that always runs replaces the list; one that may not run adds to it. */
function pick(scope, name, chosen) {
  const alts = scope.vars.get(name);
  if (!alts) return undefined;
  return chosen && chosen.has(name) ? chosen.get(name) : alts[0];
}

function substitute(scope, word, chosen) {
  if ((!scope.vars.size && !scope.tooLong.size) || word.indexOf('$') < 0) return word;
  return word.replace(REF_RE, (all, braced, plain) => {
    if (scope.tooLong.has(braced || plain)) { scope.overflow = true; return all; }
    const v = pick(scope, braced || plain, chosen);
    if (v === undefined || v === null) return all;
    scope.expanded += v.length;
    if (scope.expanded <= MAX_EXPANDED) return v;
    // The reference stays as written, so what the command acts on is unknown: refuse rather than read it as a literal.
    scope.overflow = true;
    return all;
  });
}

/* The words an argument becomes once its variables are filled in. The value of an unquoted reference (its $ is at an
   offset listed in `dollars`) is split on blanks (space, tab, line break: the default IFS), as the shell does; the literal
   text of the word and a quoted reference ("$X") are not. Empty words are dropped, as an unquoted empty expansion is. */
function fieldsOf(scope, word, dollars, chosen) {
  const unquoted = new Set(dollars);
  const fields = [];
  let cur = []; // the pieces of the word being built (joined once: linear in the word)
  let pos = 0;
  for (const m of word.matchAll(REF_RE)) {
    cur.push(word.slice(pos, m.index));
    pos = m.index + m[0].length;
    const val = substitute(scope, m[0], chosen);
    if (!unquoted.has(m.index) || val === m[0]) { cur.push(val); continue; }
    const pieces = val.split(IFS_SPLIT_RE);
    if (pieces.length > 1) scope.splits = true;
    cur.push(pieces[0]);
    for (let i = 1; i < pieces.length; i++) { fields.push(cur.join('')); cur = [pieces[i]]; }
  }
  cur.push(word.slice(pos));
  fields.push(cur.join(''));
  return fields.filter(Boolean);
}

/* The words that are assignments (X=$Y): the shell does not split their value. They lead the command, or follow a
   declaration builtin (export X=$Y). */
function assignmentWords(words) {
  const out = new Set();
  let i = 0;
  while (i < words.length && BEFORE_ASSIGN.has(words[i])) i++;
  while (i < words.length && ASSIGN_RE.test(words[i])) out.add(i++);
  if (i < words.length && DECLARERS.has(words[i])) for (let j = i + 1; j < words.length; j++) if (ASSIGN_RE.test(words[j])) out.add(j);
  return out;
}

/* The readings of a command: one word list for each combination of the values its variables may hold. `dollars` (from
   the tokenizer, optional) holds for each word the offsets of its unquoted $: those expansions are split on blanks. */
function readingsOf(scope, words, dollars) {
  const names = [];
  if (scope.hasMulti) {
    const seen = new Set();
    for (const w of words) {
      if (w.indexOf('$') < 0) continue;
      for (const m of w.matchAll(REF_RE)) {
        const n = m[1] || m[2];
        const alts = scope.vars.get(n);
        if (alts && alts.length > 1 && !seen.has(n)) { seen.add(n); names.push(n); }
      }
    }
  }
  let total = 1;
  const cap = names.length && names.every((n) => scope.loopVars.has(n)) ? MAX_LOOP_READINGS : MAX_READINGS;
  for (const n of names) {
    total *= scope.vars.get(n).length;
    if (total > cap) { scope.overflow = true; total = 1; names.length = 0; break; }
  }
  const outs = [];
  const keys = new Set();
  const idx = names.map(() => 0);
  const active = scope.vars.size > 0 || scope.tooLong.size > 0;
  const noSplit = active && dollars && dollars.some(Boolean) ? assignmentWords(words) : null;
  for (let k = 0; k < total; k++) {
    const chosen = names.length ? new Map(names.map((n, i) => [n, scope.vars.get(n)[idx[i]]])) : null;
    let out = words;
    if (active) {
      out = [];
      for (let i = 0; i < words.length; i++) {
        const w = words[i];
        const d = dollars ? dollars[i] : null;
        const sole = i === 0 ? SOLE_REF_RE.exec(w) : null;
        if (sole && scope.vars.has(sole[1] || sole[2])) {
          // A command word that is just a variable (`$X url`, `| $S`, also "$X") is split on blanks.
          for (const t of substitute(scope, w, chosen).split(/\s+/)) if (t) out.push(t);
        } else if (d && d.length && !(noSplit && noSplit.has(i))) {
          // An unquoted variable in an argument is split on blanks: X="/tmp /etc"; rm -rf $X is two paths.
          for (const t of fieldsOf(scope, w, d, chosen)) out.push(t);
        } else {
          out.push(substitute(scope, w, chosen));
        }
      }
    }
    const key = total > 1 ? out.join('\u0000') : '';
    if (!keys.has(key)) { keys.add(key); outs.push(out); }
    for (let i = idx.length - 1; i >= 0; i--) { if (++idx[i] < scope.vars.get(names[i]).length) break; idx[i] = 0; }
  }
  return outs;
}

const countTicks = (w) => { let n = 0; for (let i = 0; i < w.length; i++) if (w[i] === '`') n++; return n; };

/* An assignment whose value is a `...` substitution is split into words by the tokenizer (X=`curl URL`): the words
   up to the closing backtick are joined into the value again. One pass. */
function joinBackticks(words) {
  let joined = null;
  for (let i = 0; i < words.length; i++) {
    if (!ASSIGN_RE.test(words[i]) || countTicks(words[i]) % 2 === 0) { if (joined) joined.push(words[i]); continue; }
    if (!joined) joined = words.slice(0, i);
    let w = words[i];
    while (i + 1 < words.length && countTicks(w) % 2 === 1) w += ' ' + words[++i];
    joined.push(w);
  }
  return joined || words;
}

const OPEN_BLOCK = new Set(['if', 'while', 'until', 'for', 'case', 'select']);
const CLOSE_BLOCK = new Set(['fi', 'done', 'esac']);
// Words after which a new command starts in the same segment.
const CMD_LEADERS = new Set(['then', 'do', 'else', 'elif', '{', '!', 'time', 'if', 'while', 'until']);
const OPENER_WORDS = new Set(['then', 'else', 'elif', 'do', 'function']);
// Words that can stand in front of an assignment without making it part of another command.
const BEFORE_ASSIGN = new Set(['if', 'then', 'else', 'elif', 'while', 'until', 'do', '!', '{', 'time']);

/* The assignments a command makes, as [name, value] pairs, or null when it is not only assignments. */
function assignmentsOf(out) {
  let i = 0;
  while (i < out.length && BEFORE_ASSIGN.has(out[i])) i++;
  if (i < out.length && DECLARERS.has(out[i])) {
    i++;
    while (i < out.length && /^-[A-Za-z]+$/.test(out[i])) i++;
  }
  if (i >= out.length) return null;
  const pairs = [];
  for (let j = i; j < out.length; j++) {
    const m = ASSIGN_RE.exec(out[j]);
    if (!m) return null;
    pairs.push([m[1], m[2]]);
  }
  return pairs;
}

/* For `for X in a b c` (or select): the variable and the literal words of its list; null when the command is not a loop
   header or no word of the list is a literal. A word with $, a command substitution, a glob, a brace list or another
   expansion in it is left out: the variable then stays as written for it, as before. */
const LOOP_NONLITERAL_RE = /[$`*?[\]{}()<>|&;!\\]/;
function loopValues(out) {
  let i = 0;
  while (i < out.length && BEFORE_ASSIGN.has(out[i])) i++;
  if (i + 3 > out.length || (out[i] !== 'for' && out[i] !== 'select') || out[i + 2] !== 'in') return null;
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(out[i + 1])) return null;
  // Every word counts, harmless or not: past the number of values a loop variable may hold the rest does not matter,
  // record() refuses the line.
  const seen = new Set();
  for (let j = i + 3; j < out.length && seen.size <= MAX_LOOP_ALTERNATIVES; j++) if (out[j] && !LOOP_NONLITERAL_RE.test(out[j])) seen.add(out[j]);
  return seen.size ? [out[i + 1], Array.from(seen)] : null;
}

const unique = (list) => Array.from(new Set(list));

function record(scope, name, values, conditional, loop = false) {
  // A value too long to keep is not dropped silently: the name is marked, and any later use of it sets overflow. An
  // assignment that always runs and keeps every value clears the mark.
  if (values.some((v) => v.length > MAX_VALUE)) scope.tooLong.add(name);
  else if (!conditional) scope.tooLong.delete(name);
  let alts = unique(values.map((v) => (v.length > MAX_VALUE ? null : v)));
  if (conditional) alts = unique((scope.vars.get(name) || [null]).concat(alts));
  // A loop variable (and a later assignment that may not run, which adds to it) keeps the larger cap of a loop list; a
  // plain assignment that always runs replaces it with an ordinary value.
  const fromLoop = loop || (conditional && scope.loopVars.has(name));
  if (fromLoop) scope.loopVars.add(name); else scope.loopVars.delete(name);
  if (alts.every((v) => v === null)) { scope.vars.delete(name); scope.loopVars.delete(name); return; }
  if (alts.length > (fromLoop ? MAX_LOOP_ALTERNATIVES : MAX_ALTERNATIVES)) { scope.overflow = true; return; }
  scope.vars.set(name, alts);
  if (alts.length > 1) scope.hasMulti = true;
}

function track(scope, words, sep, opens) {
  // Every block word that starts a command counts: first in the segment, or after then/do/else/elif/{/!/time (a block
  // nested as `then if b`, `do for j in 1`, `else case ...`), so its fi/done/esac closes the right block.
  for (let i = 0; i < words.length; i++) {
    if (i > 0 && !CMD_LEADERS.has(words[i - 1])) continue;
    const w = words[i];
    if (OPEN_BLOCK.has(w)) scope.blocks++;
    else if (CLOSE_BLOCK.has(w)) scope.blocks = Math.max(0, scope.blocks - 1);
    if (w === 'case') scope.cases++;
    else if (w === 'esac') scope.cases = Math.max(0, scope.cases - 1);
    // A } closes a group only in command position; elsewhere it is a plain argument (echo }, echo '}').
    if (w === '}') scope.braces = Math.max(0, scope.braces - 1);
  }
  // Every { word of the segment counts, not only a leading one (a function body opens after f() or function f): an
  // extra { only keeps later assignments conditional, which fails closed.
  for (const w of words) if (w === '{') scope.braces++;
  if (sep === '(') scope.parens++;
  scope.parens += opens;
  // Inside a case block a ')' may close a pattern (a) ...) rather than a group: it never lowers the group count there,
  // so the assignments after it stay conditional (fail-safe).
  if (sep === ')' && scope.cases === 0) scope.parens = Math.max(0, scope.parens - 1);
  scope.afterAndOr = sep === '&&' || sep === '||';
}

function readAndRecord(scope, words, sep, conditional, dollars) {
  const outs = readingsOf(scope, words, dollars);
  // An assignment in a pipe or a background command runs in a subshell: the rest of the line does not see it.
  if (sep === '|' || sep === '|&' || sep === '&') return outs;
  const lists = [];
  const loops = new Map();
  for (let k = 0; k < outs.length; k++) {
    outs[k] = joinBackticks(outs[k]);
    const pairs = assignmentsOf(outs[k]);
    if (pairs) { lists.push(pairs); continue; }
    const lv = loopValues(outs[k]);
    if (lv) loops.set(lv[0], (loops.get(lv[0]) || []).concat(lv[1]));
  }
  if (loops.size) {
    // The loop variable holds each literal of its list inside the body: every reading of the body is checked. (It may
    // also keep an earlier value if the list is empty, so it is recorded as conditional.)
    scope.assignments += loops.size;
    if (scope.assignments > MAX_ASSIGNMENTS) { scope.overflow = true; return outs; }
    for (const [n, values] of loops) record(scope, n, values, true, true);
  }
  if (!lists.length) return outs;
  scope.assignments += Math.max(...lists.map((l) => l.length));
  if (scope.assignments > MAX_ASSIGNMENTS) { scope.overflow = true; return outs; }
  // Every value a name may take across the readings, in order of appearance.
  const byName = new Map();
  for (const pairs of lists) for (const [n, v] of pairs) { if (!byName.has(n)) byName.set(n, []); byName.get(n).push(v); }
  for (const [n, values] of byName) record(scope, n, values, conditional);
  return outs;
}

/* The readings of one simple command with the known variables filled in (one word list for each value its variables
   may hold: the first is the one when every variable has a single value), and any assignment it makes recorded.
   `sep` is the operator after the command; `opens` counts the ( the tokenizer dropped after it; `dollars` (optional) holds,
   for each word, the offsets of its unquoted $ (see scanFirstCommand).
   An assignment that always runs replaces the old value (D=a; D=b is b). One that may not run adds a possible value
   instead: after && or ||, inside ( ), { }, if, while, until, for or case (a function body is a { } group), so the
   variable holds both and every reading is checked. */
function applyVariants(scope, words, sep, opens = 0, dollars = null) {
  // A group or block opened in this same segment (f() { D=x; }, { D=x; }, if ...; then D=x) makes it conditional too.
  const opensHere = words.some((w) => w === '{' || w === '(' || OPEN_BLOCK.has(w) || OPENER_WORDS.has(w) || /\(\)$/.test(w));
  const conditional = scope.afterAndOr || scope.parens > 0 || scope.braces > 0 || scope.blocks > 0 || opensHere || sep === '(' || opens > 0;
  try {
    return readAndRecord(scope, words, sep, conditional, dollars);
  } finally {
    track(scope, words, sep, opens);
  }
}

module.exports = { newScope, cloneScope, applyVariants, substitute, MAX_ASSIGNMENTS, MAX_VALUE, MAX_EXPANDED, MAX_ALTERNATIVES, MAX_READINGS, MAX_LOOP_ALTERNATIVES, MAX_LOOP_READINGS };
