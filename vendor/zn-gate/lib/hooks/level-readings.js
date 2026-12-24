'use strict';

/*
 * A command can use a path it does not spell out: the {} of find and xargs, the variable of a loop. When .. follows it, the file it
 * names depends on how deep that path is: from ~/app, {}/../../../.zn is ~/.zn for a match two folders down. Here the command is
 * written again with that path at each depth that matters, and the checks read each of those as a plain command. No disk is read.
 */

const os = require('node:os');
const path = require('node:path');
const ANY = 'x';
// More readings than this and the command is refused, not checked in part.
const MAX_READINGS = 128;
// The .. of more cd words than this are not added up: a long script has many, one after another.
const MAX_ENTERED = 8;
const ENTERS_RE = /^(?:cd|chdir|pushd|-C.*|--(?:chdir|directory|cwd|cd|wd|workdir)(?:=.*)?)$/;
// What takes the end off a path: dirname, ${f%/*}, {//}, find -printf %h.
const CUTS_RE = /\bdirname\b|\$\{[^{}\s]{1,100}%|\{\d{0,3}\/\/\}|%h/;
const MARK = '\u0001';
const MARKS_RE = /\u0001/g;
// The name of zn's folder as the last or a middle part of a path, after an unknown part; quotes and backslashes may stand between the letters.
const OWN_NAME_RE = /\.["'\\]{0,3}z["'\\]{0,3}n/i;
const OWN_RE = /([\u0001/\\]["'\\]{0,3})\.["'\\]{0,3}z["'\\]{0,3}n["'\\]{0,3}(?=[/\\`:,"'}]|$)/i;
const FIND_RE = /^(?:g?find|bfs)(?:\.exe)?$/i;
// Folders that name no parent of their own in the text.
const NO_PARENT_RE = /^(?:\.|\.\.|~[^/]*|\$\w+|\$\{\w+\}|)$/;

const baseOf = (word) => word.slice(word.lastIndexOf('/') + 1);
/** `word` without the slashes at its end; a word of slashes only is the root. */
function noSlash(word) {
  let end = word.length;
  while (end > 1 && word[end - 1] === '/') end--;
  return word.slice(0, end);
}

/** The words of each simple command, without quotes and backslashes. A backslash is read as a separator too, as on Windows. */
function segmentsOf(text) {
  const bare = text.replace(/["']/g, '');
  const reads = [bare.replace(/\\/g, '')];
  if (bare.includes('\\')) reads.push(bare.replace(/\\/g, '/'));
  return reads.map((t) => t.split(/[;|&()`<>\n]/).map((s) => s.split(/\s+/).filter(Boolean)));
}

/** How many folders up the .. of a command can go: those of its cd (and -C) words together, and the most that another word has. */
function upsOf(text) {
  if (!text.includes('.')) return 0;
  let most = 0;
  for (const segments of segmentsOf(text)) {
    let entered = 0;
    let enter = 0;
    let word = 0;
    for (const words of segments) {
      const enters = words.some((w) => ENTERS_RE.test(w));
      for (const w of words) {
        if (!w.includes('..')) continue;
        const n = w.split(/[/=:,{}]/).filter((x) => x === '..' || x === '-C..').length;
        if (enters) { entered += n; enter = Math.max(enter, n); } else word = Math.max(word, n);
      }
    }
    most = Math.max(most, Math.max(Math.min(entered, MAX_ENTERED), enter) + word);
  }
  return most;
}

/** The folders below `folder`, down to `levels`, and the folder itself unless `from` is 1. */
function foldersDown(folder, levels, from = 0) {
  const out = [];
  for (let d = from; d <= levels; d++) out.push(d ? (folder === '/' ? '' : noSlash(folder)) + ('/' + ANY).repeat(d) : folder);
  return out;
}

/**
 * A starting point as the folder that holds it: what is under src, a or b is under the folder they are in, one level down. `self` when the text
 * names no parent (., .., ~, $DIR), so the folder is the starting point.
 */
function holder(word) {
  const w = noSlash(word.split('/').map((x) => (/[*?[{]/.test(x) ? ANY : x)).join('/'));
  const name = baseOf(w);
  if (w === '/' || NO_PARENT_RE.test(name)) return { folder: w || '.', self: true };
  const cut = w.lastIndexOf('/');
  return { folder: cut < 0 ? '.' : w.slice(0, cut) || '/', self: false };
}

/**
 * The folders the paths of the command can be under: this one, and those of the starting points of its finds and of the words of its loops. The
 * value is true when a path can also be the folder itself: it is the starting point, or the command takes the end off its paths.
 */
function startsOf(text) {
  const cut = CUTS_RE.test(text);
  const starts = new Map([['.', cut]]);
  const add = (word) => {
    const { folder, self } = holder(word);
    starts.set(folder, cut || self || starts.get(folder) === true);
  };
  for (const words of segmentsOf(text)[0]) {
    const at = words.findIndex((w) => FIND_RE.test(baseOf(w)));
    if (at >= 0) {
      let i = at + 1;
      while (i < words.length && (/^-(?:[HLPEXdsx]+|O\d*|-)$/.test(words[i]) || words[i] === '-D')) i += words[i] === '-D' ? 2 : 1;
      if (i === words.length || /^(?:-.+|[!,])$/.test(words[i])) add('.');
      for (; i < words.length && !/^(?:-.+|[!,])$/.test(words[i]); i++) add(words[i]);
    }
    const loop = words.indexOf('in');
    if (loop >= 2 && words[loop - 2] === 'for') {
      for (const w of words.slice(loop + 1)) if (/^[/~$]|(?:^|\/)\.\.(?:\/|$)/.test(w)) add(w);
    }
  }
  return starts;
}

// The command changes its working folder, so $PWD, $OLDPWD and ~- are not the ones it started with. Read without quotes: \cd and "cd" are cd.
const MOVES_RE = /(?:^|[\s;|&({`])(?:cd|pushd|popd)(?![\w./=:-])|\s(?:-C|--chdir)/;
const bare = (text) => text.replace(/[\\"']/g, '');
// $1 has a value: sh -c '...' sh ARG, set -- ARG, a function.
const ARGS_RE = /\b[a-z]{0,4}sh\s(?:[^;|&\n]{0,200}\s)?-\w{0,9}c\b|\bset\s+(?:--|[^-+\s;|&])|\w\s*\(\)|\bfunction\s/;

/**
 * The places of the text that hold a path it does not spell out: [from, to, known, filled] in order, `known` for a plain variable whose value zn
 * knows and `filled` for one that the command itself gives a value zn does not know (D=$(dirname $PWD), a loop, read).
 * `named` when the text names .zn: then $PWD after a cd, $1 with a value and ~user are read too. Null when it has more xargs marks than are read.
 */
function unknownsOf(text, known, filled, named) {
  const found = [];
  const moves = named && MOVES_RE.test(bare(text));
  const args = named && ARGS_RE.test(bare(text));
  const take = (re, base = 0) => {
    for (const m of text.slice(base).matchAll(re)) {
      const name = m[1] && m[1].replace(/[{}]/g, '');
      const old = moves && name === 'OLDPWD';
      const given = old || (/^\$\{?\d/.test(m[0]) ? args : Boolean(name && filled(name)));
      found.push([base + m.index, base + m.index + m[0].length, Boolean(name && !old && known(name)), given]);
    }
  };
  // {} at the end of -exec ... {} + closes the command: it stays.
  take(/\{\d{0,3}[/.]{0,2}\}(?!\s+\+(?:\s|$|[;&|)]))/g);
  take(/\$(?!\{?(?:HOME|PWD)(?![\w%#/:]))(?:(\{\w+\}|[A-Za-z_]\w*)|[@*\d]|\{!?[A-Za-z_@*\d][^{}$`\s]{0,200}\})/g);
  if (moves) take(/~[-+]\d{0,3}(?=\/)/g);
  if (named) take(/(?<![\w"'/.~$-])~[A-Za-z_][\w.-]{0,60}(?=\/)/g);
  // xargs -I % rm %/.. (and parallel): the mark can be any text.
  let marks = 0;
  for (const m of text.matchAll(/\b(?:xargs|parallel)\b/g)) {
    const mark = /^[^;|&\n]{0,400}?\s(?:-I\s*|--replace=)(["']?)([^\s"']{1,40})\1(?=\s)/.exec(text.slice(m.index, m.index + 500));
    if (!mark || mark[2] === '{}') continue;
    if (++marks > 20) return null;
    const from = m.index + mark[0].length;
    const word = mark[2].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    take(new RegExp(/^\w+$/.test(mark[2]) ? '(?<![\\w.-])' + word + '(?![\\w.-])' : word, 'g'), from);
  }
  // $(...) and `...` with a path after them: $(dirname $f)/../.zn
  const open = [];
  let tick = -1;
  for (let i = 0; i < text.length; i++) {
    let from = -1;
    if (text[i] === '\\') { i++; continue; }
    if (text[i] === '(') { open.push(text[i - 1] === '$' ? i - 1 : -1); continue; }
    if (text[i] === ')') from = open.length ? open.pop() : -1;
    else if (text[i] === '`') { from = tick; tick = tick < 0 ? i : -1; }
    if (from >= 0 && /^["']?\//.test(text.slice(i + 1, i + 3))) found.push([from, i + 1, false]);
  }
  found.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const out = [];
  for (const f of found) if (!out.length || f[0] >= out[out.length - 1][1]) out.push(f);
  return out;
}

/**
 * The command with each path that names .zn after an unknown part read as zn's own folder: ${f%/*}/.zn is ~/.zn for some f. Not when the part
 * is a variable with a known value, or one plain variable alone that the command does not fill ($DIR/.zn, which the other checks decide). Null
 * when there is no such path.
 */
function namedReading(text, unknowns, home) {
  let masked = '';
  let at = 0;
  for (const [from, to] of unknowns) { masked += text.slice(at, from).replace(MARKS_RE, '?') + MARK; at = to; }
  masked += text.slice(at).replace(MARKS_RE, '?');
  let k = 0;
  let named = false;
  const back = (part) => part.replace(MARKS_RE, () => { const [from, to] = unknowns[k++]; return text.slice(from, to); });
  const out = masked.split(/([\s;|&<>()]+)/).map((part) => {
    const first = part.indexOf(MARK);
    if (first < 0) return part;
    const own = OWN_RE.exec(part.slice(first));
    const dropped = own ? part.slice(first, first + own.index).split(MARK).length - 1 + (own[0][0] === MARK ? 1 : 0) : 0;
    const alone = own && dropped === 1 && !unknowns[k][3] && own.index < 3 && /^\$(?:\w+|\{\w+\})$/.test(text.slice(unknowns[k][0], unknowns[k][1])) && !/\w/.test(part.slice(first, first + own.index));
    if (!own || alone || unknowns.slice(k, k + dropped).every((u) => u[2])) return back(part);
    named = true;
    k += dropped;
    const rest = first + own.index + own[1].length;
    // The quotes of the part that goes stay, so that each one still has its pair.
    return part.slice(0, first).replace(/(^|["'=:])\.\/+$/, '$1') + part.slice(first, rest).replace(/[^"']/g, '') + home + '/' + back(part.slice(rest));
  });
  return named ? out.join('') : null;
}

// The names of the user of this session, so ~NAME is ~.
let user = null;
function namesOf(home) {
  if (user === null) {
    try { user = os.userInfo().username; } catch { user = ''; }
  }
  return [...new Set([path.basename(home), user])].filter((n) => /^[A-Za-z_][\w.-]*$/.test(n));
}

/**
 * The command with the other names of two folders written plainly: ~NAME of the user of this session is ~, and after a cd $PWD and ~+ are the
 * folder the command is in then, as the . of cd .. && rm -r ./x. The same text when it has none.
 */
function plainFolders(text, home) {
  let out = text;
  for (const name of out.includes('~') ? namesOf(home) : []) {
    out = out.replace(new RegExp('(^|[\\s;|&(<>=:"\'`{,])~' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '(?=[\\s;|&)<>/:"\'`},]|$)', 'g'), '$1~');
  }
  if (/\$\{?PWD\b|~\+/.test(out) && MOVES_RE.test(bare(out))) {
    out = out.replace(/\$(?:PWD\b|\{PWD\})/g, '.').replace(/(^|[\s;|&(<>=:"'`])~\+(?=[\s;|&)<>/"'`]|$)/g, '$1.');
  }
  return out;
}

/** The command written again with its unknown paths at each depth: a list of texts, empty when it has none, or null when there are too many. */
function levelReadings(text, { home = '', cwd = '', known = () => false, filled = () => false } = {}) {
  const ups = upsOf(text);
  const named = OWN_NAME_RE.test(text);
  if (!ups && !named) return [];
  const unknowns = unknownsOf(text, known, filled, named);
  if (!unknowns) return null;
  if (!unknowns.length) return [];
  // A folder whose name has a space or a quote in it stays a variable, so that it is still one word.
  const written = (folder, name) => (/^[\w./:@+-]+$/.test(folder.replace(/\\/g, '/')) ? noSlash(folder.replace(/\\/g, '/')) : name);
  const homeText = written(home, '$HOME');
  const cwdText = written(cwd, '$PWD');
  const plain = (folder) => folder.replace(/^~(?=\/|$)|^\$HOME\b|^\$\{HOME\}/, () => homeText).replace(/^~\+(?=\/|$)|^\$PWD\b|^\$\{PWD\}/, () => cwdText);
  const paths = new Set();
  if (ups) {
    for (const [folder, itself] of startsOf(text)) {
      for (const p of foldersDown(plain(folder), ups, itself ? 0 : 1)) paths.add(p);
      if (paths.size > MAX_READINGS) return null;
    }
  }
  const out = new Set();
  const own = named ? namedReading(text, unknowns, homeText) : null;
  if (own !== null) out.add(own);
  for (const p of paths) {
    let at = 0;
    let t = '';
    for (const [from, to] of unknowns) { t += text.slice(at, from) + p; at = to; }
    out.add(t + text.slice(at));
  }
  out.delete(text);
  return [...out];
}

module.exports = { levelReadings, upsOf, foldersDown, holder, MAX_READINGS, plainFolders };
