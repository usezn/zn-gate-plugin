'use strict';

/*
 * Works out whether a `find` command can reach the files zn keeps in its own folder (~/.zn: the vault, the settings and the
 * audit log), and with which action. Nothing is run and this module does not read the disk: the expression is evaluated on the names of
 * those files. A test zn cannot work out (a date, an owner, a variable) counts as "may be true", so it never hides a file.
 */

// Relative to the zn folder. `d`: a folder.
const ENTRIES = [
  ['', 'd'], ['vault', 'd'], ['vault/secrets.age', 'f'], ['vault/identity.age', 'f'], ['vault/keychain.json', 'f'],
  ['audit.jsonl', 'f'], ['evidence.jsonl', 'f'], ['config.json', 'f'], ['org-policy.json', 'f'], ['auto-allow.json', 'f'],
  ['hook-launcher.json', 'f'], ['stats.json', 'f'], ['requests.jsonl', 'f'], ['team.json', 'f'], ['team-upload.json', 'f'], ['team-upload.lock', 'f'],
  ['audit.jsonl.lock', 'f'], ['evidence.jsonl.lock', 'f'], ['unlock-failures', 'f'], ['state', 'd'], ['state/instruction-signatures.json', 'f'],
  ['state/zcode-hooks-enabled.json', 'f'], ['canary.json', 'f'], ['team-notice.json', 'f'], ['mcp-pins', 'd'], ['run', 'd'], ['keys', 'd'], ['hooks', 'd'],
  ['evidence.damaged.jsonl', 'f'], ['evidence.checkpoints.jsonl', 'f'], ['evidence.checkpoints.jsonl.lock', 'f'], ['stats.damaged.json', 'f'], ['projects.json', 'f'],
  ['reach-last.json', 'f'], ['baselines', 'd'], ['created', 'd'], ['run/session.key', 'f'], ['run/vault.sock', 's'],
  ['keys/checkpoint-ed25519.key', 'f'], ['keys/checkpoint-ed25519.pub', 'f'], ['keys/checkpoint-mldsa65.key', 'f'], ['keys/checkpoint-mldsa65.pub', 'f'],
  ['keys/pending-ed25519.key', 'f'], ['keys/pending-ed25519.pub', 'f'], ['keys/pending-mldsa65.key', 'f'], ['keys/pending-mldsa65.pub', 'f'],
  ['keys/trusted', 'd'], ['keys/trusted/ed25519.pub', 'f'], ['keys/trusted/mldsa65.pub', 'f'],
  // The names that carry an id or an agent: one of each stands for the rest.
  ['vault/0123456789abcdef0123456789abcdef.age', 'f'], ['hooks/zn-hook-claude-code.sh', 'f'],
];
// What opens the vault: not read through a find that points at it.
const KEY_FILE_RE = /\.age$|^vault\/keychain\.json$|^run\/session\.key$/;

const KEY_FOLDERS = new Set(['', 'vault', 'run']);

const FIND_PROGRAM_RE = /^(?:g?find|bfs)(?:\.exe)?$/i;
const ONE_ARG = new Set(['-amin', '-anewer', '-atime', '-cmin', '-cnewer', '-context', '-ctime', '-fstype', '-gid', '-group', '-ilname', '-inum',
  '-links', '-lname', '-mmin', '-mtime', '-newer', '-perm', '-samefile', '-uid', '-used', '-user', '-xtype', '-regextype', '-mindepth', '-flags',
  '-Bmin', '-Bnewer', '-Btime', '-files0-from']);
const OUTPUT_ARGS = { '-print': 0, '-print0': 0, '-ls': 0, '-printf': 1, '-fprint': 1, '-fprint0': 1, '-fls': 1, '-fprintf': 2 };
const ALWAYS = new Set(['-depth', '-d', '-daystart', '-follow', '-ignore_readdir_race', '-noignore_readdir_race', '-noleaf', '-mount', '-xdev', '-x', '-warn',
  '-nowarn', '-true']);
const EXEC = new Set(['-exec', '-execdir', '-ok', '-okdir']);
const NAME_TESTS = { '-name': [0, 0], '-iname': [0, 1], '-path': [1, 0], '-wholename': [1, 0], '-ipath': [1, 1], '-iwholename': [1, 1] };

// Words in front of the program a command runs, with their options that take a value in the next word.
const WRAPPERS = new Map(Object.entries({
  sudo: 'ughpCTUDR', doas: 'uC', env: 'uC', command: '', nohup: '', nice: 'n', ionice: 'cnp', time: 'fo', timeout: 'ks', busybox: '', toybox: '', stdbuf: 'ioe', setsid: '',
  exec: 'a', xargs: 'adEILnPs', parallel: 'jaINn', do: '', then: '', else: '', if: '', elif: '', while: '', until: '', '!': '', '{': '',
}));
const CHANGERS = new Set(['rm', 'unlink', 'shred', 'srm', 'wipe', 'rmdir', 'truncate', 'mv', 'dd', 'tee', 'trash', 'trash-put', 'gio', 'del', 'erase', 'remove-item', 'chmod',
  'chown', 'chattr', 'ln', 'install']);
const LISTERS = new Set(['ls', 'stat', 'du', 'wc', 'echo', 'printf', 'basename', 'dirname', 'realpath', 'readlink', 'test', '[', '[[', 'true', 'cksum', 'md5sum', 'sha1sum',
  'sha256sum', 'sha512sum', 'shasum', 'b2sum']);
// Programs that may be given names of zn's files: none of them writes a file or runs a program, whatever its options and its environment.
const READERS = new Set(['cat', 'grep', 'egrep', 'fgrep', 'head', 'tail', 'jq', 'diff', 'cmp', 'cut', 'strings', 'od', 'hexdump', 'tr', 'nl', 'column', 'comm', 'tac', 'rev', 'paste', 'fold']);
// Programs that may stand in a pipe, where they are given text and not files: an option or a second file could make them write.
const FILTERS = new Set(['sort', 'uniq', 'sed', 'rg', 'xxd', 'less', 'more']);
// Long options zn reads after a reader or a lister, by their whole name (a shortened one is not read): those without a value ...
const LONG = (words) => new RegExp('^--(?:' + words.split(' ').join('|') + ')$');
const GREP_LONG = LONG('ignore-case invert-match word-regexp line-regexp count files-with-matches files-without-match quiet silent no-messages only-matching line-number ' +
  'with-filename no-filename recursive dereference-recursive text null extended-regexp fixed-strings basic-regexp perl-regexp color');
const SUM_LONG = LONG('binary text tag zero');
const LONG_OPTIONS = { grep: GREP_LONG, egrep: GREP_LONG, fgrep: GREP_LONG, ls: LONG('all almost-all human-readable reverse recursive color full-time group-directories-first directory inode size numeric-uid-gid no-group'),
  stat: LONG('terse dereference'), du: LONG('all bytes summarize human-readable total apparent-size'), wc: LONG('lines words chars bytes max-line-length'), cat: LONG('number number-nonblank show-all show-ends show-tabs squeeze-blank'),
  head: LONG('quiet silent verbose'), tail: LONG('quiet silent verbose'), jq: LONG('raw-output compact-output'), diff: LONG('brief recursive unified'), basename: LONG('multiple zero'),
  md5sum: SUM_LONG, sha1sum: SUM_LONG, sha256sum: SUM_LONG, sha512sum: SUM_LONG, b2sum: SUM_LONG };
// ... and those with a value written after an = sign. They choose files or shape the output, and write nothing.
const VALUED = (words) => new RegExp('^--(?:' + words.split(' ').join('|') + ')=[^$`{}\\u0001]*$');
const GREP_VALUES = VALUED('include exclude exclude-dir color max-count binary-files directories');
const VALUE_OPTIONS = { grep: GREP_VALUES, egrep: GREP_VALUES, fgrep: GREP_VALUES, stat: VALUED('format printf'), ls: VALUED('color sort time time-style block-size ignore hide') };
const readsOption = (name, x) => /^-[A-Za-z0-9]{1,8}$|^--$/.test(x) || [LONG_OPTIONS, VALUE_OPTIONS].some((t) => Object.hasOwn(t, name) && t[name].test(x));
const SHELL_WORDS = new Set(['do', 'then', 'else', 'if', 'elif', 'while', 'until', '!', '{']);
// Programs that change a folder itself and not what it holds, unless they are told to go into it.
const ONE_AT_A_TIME = new Set(['rm', 'unlink', 'rmdir', 'truncate', 'chmod', 'chown', 'chattr', 'touch', 'tee', 'dd']);
const SED_READS_RE = /^(?:(?:\d+|\$)?(?:,(?:\d+|\$))?[pdq]|s([^\w\s\\])(?:(?!\1)[^\n])*\1(?:(?!\1)[^\n])*\1[gpiI\d]*)$/;

const PATTERN_MAX = 4096;
const NEST_MAX = 200;
const REGEX_BRACKETS_MAX = 200;
// Steps (expression nodes, pattern characters, names compared) spent on the finds of one command. An ordinary find takes a
// few hundred; past the cap the command is refused, because starting points x tests x files can grow without end.
const WORK_MAX = 2000000;
const NO = 0; const MAYBE = 1; const YES = 2;

class TooMuchWork extends Error {}
const newWork = (max = WORK_MAX) => ({
  left: max,
  use(n) { this.left -= n; if (this.left < 0) throw new TooMuchWork('find'); },
});
const FREE = { use() {} };

const baseName = (w) => String(w || '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');

/** Where the program of a command stands, after sudo, xargs and the like and their options. A best guess: only used to say that something changes. */
function programAt(words) {
  let values = '';
  let k = 0;
  for (; k < words.length; k++) {
    const w = words[k];
    if (/^-./.test(w)) {
      // The first letter that takes a value takes the rest of the word, or the next word when nothing is left.
      if (/^-[A-Za-z]/.test(w)) {
        const at = [...w.slice(1)].findIndex((c) => values.includes(c));
        if (at >= 0 && at === w.length - 2) k++;
      }
      continue;
    }
    if (/^[A-Za-z_]\w*=/.test(w) || /^\d+[smhd]?$/.test(w)) continue;
    const name = baseName(w);
    if (!WRAPPERS.has(name)) break;
    values = WRAPPERS.get(name);
  }
  return k;
}

/** Whether a filter writes a file, or runs a program, with these arguments. */
function writesWith(name, rest) {
  const has = (re) => rest.some((x) => re.test(x));
  if (has(/[$`\u0001]/)) return true;
  if (name === 'sort') return has(/^-[a-zA-Z]*o|^--(?:o|comp)/);
  if (name === 'uniq' || name === 'xxd') return rest.filter((x) => !/^-|^\d+$/.test(x)).length > 1;
  if (name === 'rg') return has(/^--(?:pre|hostname-bin)(?:=|$)/);
  if (name === 'less' || name === 'more') return rest.length > 0;
  if (has(/^-[a-zA-Z]*[if]|^--(?:in|fi)/)) return true;
  const e = rest.findIndex((x) => /^(?:-[a-zA-Z]*e|--expression)$/.test(x));
  const script = e >= 0 ? rest[e + 1] : rest.find((x) => !x.startsWith('-'));
  return !SED_READS_RE.test(script || '') || rest.filter((x) => /^(?:-[a-zA-Z]*e|--expression)/.test(x)).length > 1;
}

/** After the word xargs: where its program stands, or -1 when an option is not one of the few zn reads. */
function afterXargs(words, k) {
  while (k < words.length && words[k].startsWith('-')) {
    const w = words[k];
    const value = words[k + 1];
    if (/^-(?:[0rt]+|[nPL]\d+|I\{\})$|^--(?:null|no-run-if-empty|verbose)$/.test(w)) k++;
    else if (/^-[nPL]$/.test(w) && /^\d+$/.test(value || '')) k += 2;
    else if (w === '-I' && value === '{}') k += 2;
    else if (w === '-d' && (value === '\\n' || value === '\n')) k += 2;
    else return -1;
  }
  return k;
}

/**
 * What a command does with the names or the text it is given: 'list' or 'read' only when all of it is known and written out;
 * else 'change' (a program that changes files) or 'other' (zn cannot tell), and both count as a change.
 * `how`: 'args' when the names are its arguments, 'text' when they come through a pipe. `shadow`: see shadowOf.
 */
function commandKind(words, how = 'args', shadow = null) {
  const unknown = () => {
    const at = programAt(words);
    const name = baseName(words[at]);
    return CHANGERS.has(name) || (FILTERS.has(name) && writesWith(name, words.slice(at + 1))) ? 'change' : 'other';
  };
  const plain = (w) => {
    if (/[$`\u0001]/.test(w)) return null;
    const name = w.replace(/^\/(?:usr\/)?s?bin\//, '');
    return /[\\/]/.test(name) || (shadow && (shadow.all || shadow.names.has(name))) ? null : name;
  };
  let k = 0;
  while (SHELL_WORDS.has(words[k]) || /^(?:LC_[A-Z]+|LANG)=[\w.-]*$/.test(words[k] || '')) k++;
  let args = how === 'args';
  if (k < words.length && plain(words[k]) === 'xargs') {
    args = true;
    k = afterXargs(words, k + 1);
    if (k < 0) return unknown();
    if (k === words.length) return 'list'; // xargs alone prints
  }
  if (k >= words.length) return 'other';
  const name = plain(words[k]);
  const rest = words.slice(k + 1);
  if (!args && FILTERS.has(name)) return writesWith(name, rest) ? 'change' : 'list';
  if (!LISTERS.has(name) && !READERS.has(name)) return unknown();
  if (args && rest.some((x) => /^-./.test(x) && !readsOption(name, x))) return 'other';
  if (rest.some((x) => /^--f/.test(x)) && /^(?:wc|du)$/.test(name)) return 'other'; // --files0-from: a list of files to open
  return LISTERS.has(name) ? 'list' : 'read';
}

// What may take the names a find prints through a pipe: the whole list of its words has to fit one of these forms.
// Each entry reads one word (an option with its value counts as two); `more`: how many other words it may have.
const PIPE_FORMS = {
  sort: { one: /^-(?:[rnuhVfbz]+|[rnuhVfbz]*k\d[\d.,rnuhVfbz]*|t.)$/, two: { '-k': /^\d[\d.,rnuhVfbz]*$/, '-t': /^(?:.|\\[0t])$/ } },
  uniq: { one: /^-[cdiu]+$/ },
  head: { one: /^-n?[+-]?\d+$/, two: { '-n': /^[+-]?\d+$/ } },
  tail: { one: /^-n?[+-]?\d+$/, two: { '-n': /^[+-]?\d+$/ } },
  wc: { one: /^-[lwcm]+$/, stops: /^-[lwcm]*[lwc]/ },
  grep: { one: /^(?:-[viEFnwxoqc]+|--(?:ignore-case|invert-match|word-regexp|line-regexp|count|quiet|silent|only-matching|line-number|extended-regexp|fixed-strings|color)|--(?:color|max-count|binary-files)=[^$`{}]*)$/,
    two: { '-e': /^/ }, more: 1, stops: /^(?:-[viEFnwxoqc]*[qc][viEFnwxoqc]*|--(?:count|quiet|silent))$/ },
  cut: { one: /^-(?:d.|[fc][\d,-]+)$/, two: { '-d': /^.$/, '-f': /^[\d,-]+$/, '-c': /^[\d,-]+$/ } },
  tr: { one: /^-[dsc]+$/, more: 2 },
  cat: { one: /^-[nbsvetAET]+$/ },
  nl: { one: /^-[a-z]{1,3}$/ },
  column: { one: /^-t$/ },
  ls: {}, true: {}, tac: {}, rev: {}, less: {}, more: {}, xxd: {}, rg: {}, md5sum: {}, sha1sum: {}, sha256sum: {}, sha512sum: {}, shasum: {}, b2sum: {}, cksum: {},
};
PIPE_FORMS.egrep = PIPE_FORMS.fgrep = PIPE_FORMS.grep;

/** What a program does with the names a pipe gives it (`toks`: the words after it): 'list', 'stops' when it only counts them, or null when its words fit no form. */
function pipeForm(name, toks) {
  if (toks.some((t) => t.dyn || t.open || t.input)) return null;
  const rest = toks.map((t) => t.v);
  if (name === 'sed') {
    const script = /^-(?:n|E|r|nE|En)$/.test(rest[0]) ? rest.slice(1) : rest;
    if (script[0] === '-e') script.shift();
    return script.length === 1 && SED_READS_RE.test(script[0]) ? 'list' : null;
  }
  if (!Object.hasOwn(PIPE_FORMS, name)) return null;
  const form = PIPE_FORMS[name];
  let more = 0;
  let given = false; // the pattern came with -e
  let stops = false;
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    if (form.two && Object.hasOwn(form.two, w)) {
      if (rest[k + 1] === undefined || !form.two[w].test(rest[k + 1]) || (w === '-e' && given)) return null;
      if (w === '-e') given = true;
      k++;
    } else if (/^-./.test(w)) {
      if (!form.one || !form.one.test(w)) return null;
      if (form.stops && form.stops.test(w)) stops = true;
    } else if (++more > (form.more || 0)) return null;
  }
  if (form.more && more + (given ? 1 : 0) !== 1 && !(name === 'tr' && more === 2)) return null;
  return stops ? 'stops' : 'list';
}

/** How deep a reader goes with these words: 'inside' when a word is {} with more path glued to it, 'folder' when it reads all of a folder (grep -r), or null. */
function goesInto(words, name) {
  // $(find ...)/keychain.json: the same with a substitution.
  if (words.some((x) => (x !== '{}' && x.includes('{}')) || (x.length > 1 && x.includes('\u0001') && /[\\/]/.test(x)))) return 'inside';
  // diff reads the files right under a folder without being told to.
  return name === 'diff' || words.some((x) => /^-[A-Za-z0-9]*[rR]|^--(?:recursive|dereference-recursive|directories=(?!read$|skip$))/.test(x) || /recurse$/.test(x)) ? 'folder' : null;
}

/** The programs a shell text gives another meaning: { all } when it changes where programs are found, and the names it defines or looks up itself. */
function shadowOf(text) {
  const names = new Set();
  for (const m of text.matchAll(/\(\s*\)/g)) { const f = /([^\s;&|(){}]{1,80})\s*$/.exec(text.slice(Math.max(0, m.index - 100), m.index)); if (f) names.add(f[1]); }
  for (const m of text.matchAll(/(?:^|[\s;&|({"'`])(?:function|alias|hash|enable|builtin|command)(?=\s)/g)) {
    for (const w of text.slice(m.index + m[0].length, m.index + m[0].length + 200).split(/[;&|\n]/)[0].split(/[\s=(){}"']+/)) if (w) names.add(w);
  }
  return { all: /(?:^|[\s;&|({"'`])(?:PATH|LD_\w{1,40}|DYLD_\w{1,40}|BASH_ENV|BASH_FUNC\w{0,40})\+?=/.test(text), names };
}

/** Whether a command given a folder can also take what the folder holds (rm -r, mv, an unknown program). */
function takesFolders(words) {
  const name = String(words[0] || '').replace(/^\/(?:usr\/)?s?bin\//, '');
  return !ONE_AT_A_TIME.has(name) || words.slice(1).some((x) => /^-[a-zA-Z]*[rR]|^--rec|[$`\u0001]/.test(x) || (x !== '{}' && x.includes('{}')));
}

/** One character set of a glob at `i` ([abc], [!a-z]): { end, has } or null when it is not closed. */
function charSet(p, i, work) {
  let j = i + 1;
  const not = p[j] === '!' || p[j] === '^';
  if (not) j++;
  const from = j;
  const parts = [];
  let exact = true;
  while (j < p.length && (p[j] !== ']' || j === from)) {
    if (p[j] === '[' && /[:.=]/.test(p[j + 1] || '')) {
      const close = p.indexOf(p[j + 1] + ']', j + 2);
      if (close < 0) { work.use(p.length - i); return null; }
      exact = false;
      j = close + 2;
      continue;
    }
    if (p[j] === '\\' && j + 1 < p.length) j++;
    const a = p[j];
    if (p[j + 1] === '-' && j + 2 < p.length && p[j + 2] !== ']') { parts.push([a, p[j + 2]]); j += 3; } else { parts.push([a, a]); j++; }
  }
  work.use(j - i);
  if (j >= p.length) return null;
  return { end: j, exact, has: (c) => !exact || parts.some(([a, b]) => c >= a && c <= b) !== not };
}

/** A find glob, read once: { toks, exact }, or null when zn cannot tell what it matches. */
function compileGlob(pattern, fold, work = FREE) {
  work.use(Math.min(pattern.length, PATTERN_MAX) + 1);
  if (pattern.length > PATTERN_MAX || /[$`]/.test(pattern)) return null;
  const p = fold ? pattern.toLowerCase() : pattern;
  const toks = [];
  let exact = true;
  // Past the last ] no set can be closed: a [ there stands for itself.
  const lastClose = p.lastIndexOf(']');
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '*') { if (toks[toks.length - 1] !== '*') toks.push('*'); continue; }
    if (p[i] === '?') { toks.push(() => true); continue; }
    const set = p[i] === '[' && i < lastClose ? charSet(p, i, work) : null;
    if (set) { toks.push(set.has); if (!set.exact) exact = false; i = set.end; continue; }
    if (p[i] === '\\' && i + 1 < p.length) i++;
    const c = p[i];
    toks.push((x) => x === c);
  }
  return { toks, exact };
}

/** Whether a compiled glob matches `text` (a * also takes a slash and a leading dot). */
function runGlob(glob, text, fold, work = FREE) {
  if (!glob) return MAYBE;
  const { toks, exact } = glob;
  const s = fold ? text.toLowerCase() : text;
  work.use(fold ? s.length + 1 : 1);
  let t = 0; let n = 0; let star = -1; let mark = 0; let steps = 0;
  while (n < s.length) {
    if (++steps === 256) { work.use(steps); steps = 0; }
    if (t < toks.length && toks[t] === '*') { star = t++; mark = n; } else if (t < toks.length && toks[t](s[n])) { t++; n++; } else if (star >= 0) { t = star + 1; n = ++mark; } else { work.use(steps); return NO; }
  }
  work.use(steps);
  while (toks[t] === '*') t++;
  if (t < toks.length) return NO;
  return exact ? YES : MAYBE;
}

const globMatch = (pattern, text, fold, work = FREE) => runGlob(compileGlob(pattern, fold, work), text, fold, work);

/**
 * The plain text a -regex needs in a path, read once: a list of groups, each a list of alternatives, each a list of pieces.
 * null when zn cannot tell. The pattern is never run (it comes from the command and could take very long).
 */
function compileRegex(pattern, work = FREE) {
  work.use(Math.min(pattern.length, PATTERN_MAX) + 1);
  if (pattern.length > PATTERN_MAX || /[$`]/.test(pattern.replace(/\$$/, ''))) return null;
  if ((pattern.match(/[{(]/g) || []).length > REGEX_BRACKETS_MAX) return null;
  // After a backslash: a sign that stands for itself, or an operator (\w \W \s \b \< \1 ...), which is not text the path needs.
  const read = pattern.toLowerCase().replace(/\\([\s\S])/g, (m, c) => {
    if (c === '.') return '\u0001';
    if (/[-_/]/.test(c)) return c;
    return /[\w\\<>'`]/.test(c) ? '\u0002' : m;
  });
  // A set may hold a ] as its first character: []a], [^]a].
  const last = read.lastIndexOf(']') + 1;
  const plain = read.slice(0, last).replace(/\[\^?\]?[^\]]*\]/g, '\u0002') + read.slice(last);
  // A character with a quantifier after it, and all of a group (it may be optional), are not needed text.
  const need = (piece) => piece.replace(/[\s\S](?:\\?[?*+]|\\?\{[^}]*\})/g, '\u0002').split(/[^\w\u0001/-]+/).map((x) => x.replace(/\u0001/g, '.')).filter(Boolean);
  if (!/\\?[()]/.test(plain)) return [plain.split(/\\?\|/).map(need)];
  const groups = [];
  const outside = plain.replace(/\\?\((?:[^()\\]|\\[^()])*\\?\)(?:\\?[?*+])?/g, '\u0002');
  if (!/[()|]/.test(outside)) groups.push([need(outside)]);
  const inner = /\\?\(((?:[^()\\]|\\[^()])*)\\?\)(?!\\?[?*{])/.exec(plain);
  if (inner && !/[()|]/.test(outside)) groups.push(inner[1].split(/\\?\|/).map(need));
  return groups;
}

/** NO only when a piece of plain text the regex needs is not in the path; anything else may match. */
function runRegex(groups, text, work = FREE) {
  if (!groups) return MAYBE;
  const s = text.toLowerCase();
  const missing = (pieces) => pieces.some((x) => { work.use(s.length + 1); return !s.includes(x); });
  return groups.some((alternatives) => alternatives.every(missing)) ? NO : MAYBE;
}

const regexMayMatch = (pattern, text) => runRegex(compileRegex(pattern), text);

class Unreadable extends Error {}

const TEST_WORDS = new Set([...ALWAYS, '-false', '-prune', '-empty', '-quit', '-nouser', '-nogroup', '-readable', '-writable', '-executable', '-delete',
  '-a', '-and', '-o', '-or', '-not', '!', '(', ')', ',']);
const ONE_ARG_WORDS = new Set([...ONE_ARG, ...Object.keys(NAME_TESTS), '-regex', '-iregex', '-type', '-size', '-maxdepth']);
ONE_ARG_WORDS.delete('-files0-from');
const ALONE_RE = /^(?:\$(?:\w+|\{\w+\}))+$/;

/**
 * What zn cannot read in the words after `find` (tokens of tokensOf): null when each one is a known test, action or value written out;
 * 'text' when one of them is made by this very text (a substitution, a brace list, a variable it sets), so it may be any action;
 * 'word' for another variable or a word zn does not know. `sets`: whether the text sets a variable; `known(root)`: whether zn can place a starting point.
 */
function unreadWords(toks, sets, known) {
  let worst = null;
  const mark = (t) => {
    const made = t.brace || /\u0001|`|\$\(|\$\{\w*[^\w}]|\$\{?[\d@*]/.test(t.raw) || [...t.raw.matchAll(/\$\{?([A-Za-z_]\w*)/g)].some((m) => sets(m[1]));
    worst = made ? 'text' : worst || 'word';
  };
  let i = 0;
  for (; i < toks.length; i++) {
    const v = toks[i].v;
    if (v === '-D') { i++; continue; }
    if (toks[i].open || !/^-(?:[HLPEXdsx]+|O\d*|-)$/.test(v)) break;
  }
  let placed = false;
  let loose = false; // $X among the starting points: it may hold an action too
  for (; i < toks.length && !/^(?:-.+|[(!),])$/.test(toks[i].v); i++) {
    if (!toks[i].dyn || known(toks[i])) { placed = true; continue; }
    loose = loose || (toks[i].open && ALONE_RE.test(toks[i].raw));
    mark(toks[i]);
  }
  if (placed && loose) return 'text';
  for (; i < toks.length; i++) {
    const t = toks[i];
    if (t.input && !t.dyn) continue;
    // $X on its own may hold several words, an action among them.
    if (t.open && ALONE_RE.test(t.raw)) return 'text';
    if (t.open || t.dyn || (t.slash && !/^[()!,]$/.test(t.v))) { mark(t); continue; }
    if (TEST_WORDS.has(t.v)) continue;
    let values = 0;
    if (EXEC.has(t.v)) {
      while (i + 1 < toks.length && toks[i + 1].v !== ';' && !(toks[i + 1].v === '+' && toks[i].v === '{}')) values = Math.max(values, toks[++i].open ? (mark(toks[i]), 1) : 1);
      i++;
      continue;
    }
    if (t.v in OUTPUT_ARGS) values = OUTPUT_ARGS[t.v];
    else if (ONE_ARG_WORDS.has(t.v) || /^-newer[aBcm][aBcmt]$/.test(t.v)) values = 1;
    else mark(t);
    while (values-- > 0 && i + 1 < toks.length) if (toks[++i].open) mark(toks[i]);
  }
  return worst;
}

/** A word of a command that -execdir runs, written so that it reads the same again; {} is some file there. */
function written(tok) {
  const v = tok.v.split('{}').join('./x');
  if (tok.dyn || tok.open) return tok.raw.split('{}').join('./x');
  return /^[\w./:=@%+,~*?[\]-]+$/.test(v) ? v : "'" + v.replace(/'/g, "'\\''") + "'";
}

/** The folder that holds an outer start, where -execdir runs when the start itself matches; none for . and .., which run in place. */
function folderOf(start) {
  const v = start.v.replace(/^(.*[^/])\/+$/, '$1');
  const cut = v.lastIndexOf('/');
  const name = v.slice(cut + 1);
  if (name === '.' || name === '..' || v === '/') return [];
  // ~ and $DIR name a folder that is not in the text.
  const up = cut < 0 ? (/[~$`]/.test(name) ? v + '/..' : '.') : /[$`]/.test(name) ? v + '/..' : v.slice(0, cut) || '/';
  return [{ ...start, v: up }];
}

/**
 * The finds that a find runs with -exec and the like (`toks`: its words): { words, unread, here } as printedGoesTo gives them, or { lost } when zn
 * cannot tell where one starts. {} as a starting point is any file of the outer find, so its own starting points stand for it.
 */
function findsInside(toks, sets) {
  const out = [];
  const isRoot = (v) => !/^(?:-.+|[(!),])$/.test(v);
  const rootsOf = (from) => {
    let i = 0;
    while (i < from.length && (/^-(?:[HLPEXdsx]+|O\d*|-)$/.test(from[i].v) || from[i].v === '-D')) i += from[i].v === '-D' ? 2 : 1;
    const at = i;
    while (i < from.length && isRoot(from[i].v)) i++;
    return { at, end: i };
  };
  const dot = { v: '.', raw: '.', open: false, dyn: false, slash: false };
  const outer = rootsOf(toks);
  const roots = toks.slice(outer.at, outer.end);
  if (!roots.length) roots.push(dot);
  let run = null; // the -exec whose command is being read
  let runAt = 0;
  for (let i = outer.end; i < toks.length; i++) {
    const { v } = toks[i];
    if (EXEC.has(v)) {
      run = v;
      runAt = i;
      // Any other program that -execdir runs: its text, and the highest folders it can run in.
      if (/dir$/.test(v)) {
        let to = i + 1;
        while (to < toks.length && toks[to].v !== ';' && !(toks[to].v === '+' && toks[to - 1].v === '{}')) to++;
        const cmd = toks.slice(i + 1, to);
        if (cmd.length && !cmd.some((t) => FIND_PROGRAM_RE.test(t.v.split(/[\\/]/).pop()))) {
          if (out.length >= 50) { out.push({ lost: true }); return out; }
          out.push({ runs: cmd.map(written).join(' '), folders: [...roots, ...roots.flatMap(folderOf)].map((t) => t.v) });
        }
      }
      continue;
    }
    if (!run) continue;
    if (v === ';' || (v === '+' && toks[i - 1].v === '{}')) { run = null; continue; }
    if (!FIND_PROGRAM_RE.test(v.split(/[\\/]/).pop())) continue;
    if (out.length >= 50 || toks.slice(runAt + 1, i).some((t) => t.dyn || /^(?:-[CD]|--chdir)/.test(t.v) || /^(?:xargs|parallel)$/.test(baseName(t.v)))) { out.push({ lost: true }); return out; }
    let to = i + 1;
    while (to < toks.length && toks[to].v !== ';') to++;
    const inner = toks.slice(i + 1, to);
    const own = rootsOf(inner);
    const given = inner.slice(own.at, own.end);
    // {}/.. from a project is the folder above it: each outer start is put in the place of {}. It stands for all that is under it too.
    let starts = given.flatMap((t) => {
      if (!t.v.includes('{}')) return [t];
      const v = t.v.replace(/^\.\/(?=\{\})/, '');
      const up = /(?:^|\/)\.\.(?:\/|$)/.test(v);
      return v === '{}' ? roots : [...roots.map((x) => ({ ...x, up: up || x.up, v: v.split('{}').join(x.v), raw: v.split('{}').join(x.raw) })), ...roots];
    });
    if (starts.length > 500 || starts.some((t) => t.v.length > 5000)) { out.push({ lost: true }); return out; }
    // -execdir runs in the folder that holds the match: the one above an outer start when the start itself matches, or any one below it.
    if (/dir$/.test(run)) {
      const relative = (given.length ? given : [dot]).filter((t) => !/^[/~]/.test(t.v) && !t.v.includes('{}'));
      const folders = relative.length ? [...roots, ...roots.flatMap(folderOf)] : [];
      starts = [...starts, ...relative.flatMap((t) => folders.map((x) => ({ ...x, up: true, open: x.open || t.open, dyn: x.dyn || t.dyn, v: t.v === '.' ? x.v : x.v + '/' + t.v, raw: t.v === '.' ? x.raw : x.raw + '/' + t.raw })))];
    }
    if (starts.length > 500 || starts.some((t) => t.v.length > 5000)) { out.push({ lost: true }); return out; }
    // The start put there is the highest one. With .. a lower match gives a lower start, so a depth counted from this one says nothing.
    const depthless = starts.some((t) => t.up);
    const tests = inner.slice(own.end).map((t, n, list) => (depthless && n && list[n - 1].v === '-maxdepth' && /^\d+$/.test(t.v) ? { ...t, v: '99999', raw: '99999' } : t));
    const all = [...inner.slice(0, own.at), ...starts, ...tests];
    out.push({ words: all.map((t) => t.v), standIn: depthless, here: emptyStart(all), unread: (known) => unreadWords(all, sets, (t) => known(t.v)) });
    roots.push(...starts.filter((t) => !roots.includes(t)));
    run = null;
  }
  return out;
}

/** Whether every starting point is a variable without quotes, which may hold nothing. */
function emptyStart(toks) {
  let i = 0;
  while (i < toks.length && /^-(?:[HLPEXdsx]+|O\d*|-)$/.test(toks[i].v)) i++;
  const from = i;
  while (i < toks.length && toks[i].open && /^\$(?:\w+|\{\w+\})$/.test(toks[i].v)) i++;
  return i > from && (i === toks.length || /^(?:-.+|[(!),])$/.test(toks[i].v));
}

/** The words after `find`, as { roots, expr }. expr is a tree of { op, kids } and { test, arg } nodes. */
function parseFind(words, shadow = null) {
  let i = 0;
  const roots = [];
  for (; i < words.length; i++) {
    const w = words[i];
    if (/^-(?:[HLPEXdsx]+|O\d*)$/.test(w)) continue;
    if (w === '-D') { i++; continue; }
    if (w === '-f') { if (words[i + 1] !== undefined) roots.push(words[++i]); continue; }
    if (w === '--') continue;
    break;
  }
  for (; i < words.length && !/^(?:-.+|[(!),])$/.test(words[i]); i++) roots.push(words[i]);
  const from = { roots, unknownRoots: false, maxdepth: Infinity, depthFirst: false, explicit: false, prunes: false, wholePath: false };
  const list = (nest) => {
    if (nest > NEST_MAX) throw new Unreadable('nested');
    const items = [];
    do { items.push(either(nest)); } while (words[i] === ',' && ++i);
    return items.length === 1 ? items[0] : { op: ',', kids: items };
  };
  const either = (nest) => {
    const kids = [all(nest)];
    while (words[i] === '-o' || words[i] === '-or') { i++; kids.push(all(nest)); }
    return kids.length === 1 ? kids[0] : { op: 'or', kids };
  };
  const all = (nest) => {
    const kids = [];
    while (i < words.length && !['-o', '-or', ',', ')'].includes(words[i])) {
      if (words[i] === '-a' || words[i] === '-and') { i++; continue; }
      let not = false;
      while (words[i] === '!' || words[i] === '-not') { not = !not; i++; }
      if (i >= words.length) break;
      const node = one(nest);
      kids.push(not ? { op: 'not', kids: [node] } : node);
    }
    return { op: 'and', kids };
  };
  const one = (nest) => {
    const w = words[i++];
    if (w === '(') {
      const inner = list(nest + 1);
      if (words[i] === ')') i++;
      return inner;
    }
    if (EXEC.has(w)) {
      const cmd = [];
      while (i < words.length && words[i] !== ';' && !(words[i] === '+' && words[i - 1] === '{}')) cmd.push(words[i++]);
      i++;
      from.explicit = true;
      const kind = commandKind(cmd, 'args', shadow);
      return { test: 'act', arg: w === '-exec' || kind === 'change' ? kind : 'other', folders: takesFolders(cmd), into: kind === 'read' ? goesInto(cmd, baseName(cmd[programAt(cmd)])) : null };
    }
    if (w === '-delete') { from.explicit = true; from.depthFirst = true; return { test: 'act', arg: 'delete' }; }
    if (w in OUTPUT_ARGS) { i += OUTPUT_ARGS[w]; from.explicit = true; return { test: 'act', arg: w.startsWith('-f') ? 'other' : 'print' }; }
    if (w === '-depth' || w === '-d') from.depthFirst = true;
    if (w === '-maxdepth') { const n = words[i++] || ''; from.maxdepth = /^\d+$/.test(n) ? Number(n) : Infinity; return { test: 'yes' }; } // the last one counts
    if (w === '-files0-from') from.unknownRoots = true;
    if (ALWAYS.has(w)) return { test: 'yes' };
    if (w === '-false') return { test: 'no' };
    if (w === '-prune') from.prunes = true;
    if (w === '-prune' || w === '-empty') return { test: w };
    if (w === '-regex' || w === '-iregex' || (w in NAME_TESTS && NAME_TESTS[w][0])) from.wholePath = true;
    if (w in NAME_TESTS || w === '-regex' || w === '-iregex' || w === '-type' || w === '-size') return { test: w, arg: words[i++] || '' };
    if (ONE_ARG.has(w) || /^-newer[aBcm][aBcmt]$/.test(w)) i++;
    return { test: 'maybe' };
  };
  const parts = [];
  // A closing bracket with no opening one: find refuses it; zn reads on so nothing after it is left out.
  while (i < words.length) { parts.push(list(0)); if (words[i] === ')') i++; }
  from.expr = parts.length === 1 ? parts[0] : { op: ',', kids: parts };
  return from;
}

// A pattern that matches all of these says nothing about zn's files (-name '*'); one that matches the last is a kind of file.
const ANY_NAMES = ['q7', 'Makefile', 'main.c', 'package.json'];

/** Evaluates the expression on one file. `see(kind, named, own, folders)` is called for every action that may run on it. */
function evaluate(expr, file, see, work) {
  let named = false;
  let own = false;
  let pruned = false;
  // file.standIn: the start is written in another way than the real one, so a test on the whole path may be true or not.
  const leaf = (n, sure, inNot) => {
    if (n.test === 'yes') return YES;
    if (n.test === 'no') return NO;
    if (n.test === 'act') { see(n.arg, named, own, n.folders, n.into); return n.arg === 'print' || n.arg === 'delete' ? YES : MAYBE; }
    if (n.test === '-prune') { if (sure && !file.standIn) pruned = true; return YES; }
    if (n.test === '-empty') return file.type === 'd' ? NO : MAYBE; // zn's folders hold something; a file may be new
    if (n.test === '-size') return /^0[bcwkMG]?$/.test(n.arg) ? NO : MAYBE;
    if (n.test === '-type') return /[$`]/.test(n.arg) ? MAYBE : (n.arg.split(',').includes(file.type) ? YES : NO);
    if (n.test in NAME_TESTS) {
      const [whole, fold] = NAME_TESTS[n.test];
      if (n.glob === undefined) {
        n.glob = compileGlob(n.arg, fold, work);
        const fits = ANY_NAMES.map((x) => runGlob(n.glob, whole ? '/' + x : x, fold, work) !== NO);
        n.picky = fits.includes(false);
        n.own = !fits[fits.length - 1];
      }
      const r = whole && file.standIn ? MAYBE : runGlob(n.glob, whole ? file.shown : file.name, fold, work);
      if (r !== NO && !inNot) { named = named || n.picky; own = own || n.own; }
      return r;
    }
    if (n.test === '-regex' || n.test === '-iregex') {
      if (n.regex === undefined) {
        n.regex = compileRegex(n.arg, work);
        // Two letters in a row, or a set and then another: worked out once, in one pass.
        work.use(n.arg.length);
        const set = n.arg.indexOf(']', n.arg.indexOf('['));
        n.own = /[a-z]{2}/i.test(n.arg) || (n.arg.includes('[') && set >= 0 && n.arg.indexOf('[', set) >= 0);
      }
      const r = file.standIn ? MAYBE : runRegex(n.regex, file.shown, work);
      if (r !== NO && !inNot && n.own) named = own = true;
      return r;
    }
    return MAYBE;
  };
  const walk = (n, sure, inNot) => {
    work.use(1);
    if (n.test) return leaf(n, sure, inNot);
    if (n.op === 'not') return YES - walk(n.kids[0], sure, !inNot);
    if (n.op === ',') { let last = YES; for (const k of n.kids) last = walk(k, sure, inNot); return last; }
    const stop = n.op === 'and' ? NO : YES;
    let value = YES - stop;
    for (const k of n.kids) {
      const r = walk(k, sure && value === YES - stop, inNot);
      if (r === stop) return stop;
      if (r === MAYBE) value = MAYBE;
    }
    return value;
  };
  const value = walk(expr, true, false);
  return { value, pruned, named, own };
}

/**
 * What a find does to zn's own files. `words`: the words after `find`. `place(root)`: the absolute folders (with forward
 * slashes) a starting point may be, or null when zn cannot tell. `folders`: zn's folders, in the same form; `key`: how a
 * path is compared; `work`: the steps left for this command. Returns null when it reaches none of them, { slow } when there is
 * too much to work out, or { change, read, print, printNamed, printKey }.
 */
function reachOf(words, where) {
  try { return reach(words, where); } catch (err) {
    if (err instanceof Unreadable) return { change: true };
    if (err instanceof TooMuchWork) return { slow: true };
    throw err;
  }
}

function reach(words, { place, folders, key, standIn = false, work = newWork(), shadow = null, unread = () => null, here = () => false }) {
  work.use(words.length + 1);
  const q = parseFind(words, shadow);
  const out = { change: false, read: false, print: false, printNamed: false, printKey: false, printFolder: false, printKeyFolder: false };
  const starts = [];
  const seen = new Set();
  // The same folder written twice (/ / /./) is one starting point; how it is written only counts for a test on the whole path.
  const start = (abs, typed, sure) => {
    const id = JSON.stringify([abs, q.wholePath ? typed : '']);
    if (!seen.has(id)) { seen.add(id); starts.push({ abs, typed, sure }); }
  };
  for (const r of new Set(q.roots.length ? q.roots : ['.'])) {
    work.use(r.length + 50);
    const at = place(r, work);
    if (at) for (const abs of at.dirs) start(abs, at.typed, true);
    else start(null, r, false);
  }
  // find $X: with nothing in X it starts in the working folder.
  if (starts.length && starts.every((x) => x.abs === null) && here()) { const at = place('.', work); if (at) for (const abs of at.dirs) start(abs, '.', true); }
  if (q.unknownRoots) start(null, '.', false);
  for (const folder of folders) {
    // The folders above zn's hold it: a program that takes a whole folder takes zn's files with it.
    const above = folder.split('/').slice(0, -1).map((_, n, all) => all.slice(0, n + 1).join('/') || '/');
    const files = [...above.map((full) => ({ rel: null, type: 'd', full, is: key(full), below: key(full === '/' ? full : full + '/') })), ...ENTRIES.map(([rel, type]) => { const full = rel ? folder + '/' + rel : folder; return { rel, type, full, is: key(full), below: key(full + '/') }; })];
    for (const start of starts) {
      // A starting point zn cannot tell may be the folder that holds zn's own: only a name that points at zn's files counts there.
      const abs = start.abs === null ? folder.replace(/\/[^/]*$/, '') || '/' : start.abs;
      const top = abs.endsWith('/') ? abs : abs + '/';
      const absKey = key(abs);
      const topKey = key(top);
      for (const { rel, type, full, is, below } of files) {
        work.use(5);
        const inside = is === absKey ? '' : (below.startsWith(topKey) ? full.slice(top.length) : null);
        if (inside === null) continue;
        const blind = start.sure ? unread() : null;
        if (blind === 'text') { out.change = true; return out; }
        const steps = inside ? inside.split('/') : [];
        if (steps.length > q.maxdepth) continue;
        const shownAt = (n) => (n === 0 ? start.typed : start.typed.replace(/\/$/, '') + '/' + steps.slice(0, n).join('/'));
        const fileAt = (n, t) => ({ name: n === 0 ? abs.split('/').pop() : steps[n - 1], shown: shownAt(n), type: t, standIn });
        let skipped = false;
        for (let n = 0; q.prunes && n < steps.length && !skipped && !q.depthFirst; n++) skipped = evaluate(q.expr, fileAt(n, 'd'), () => {}, work).pruned;
        if (skipped) continue;
        // The folder holds zn's key files, or is above one that does.
        const holds = type === 'd' && (rel === null || KEY_FOLDERS.has(rel));
        const see = (kind, named, own, takes, into) => {
          if (!start.sure && !named) return;
          if (rel === null && !start.sure) return;
          if (kind !== 'delete' && holds) { out.printFolder = true; out.printKeyFolder = out.printKeyFolder || own; }
          if (kind === 'print') { out.print = true; out.printNamed = out.printNamed || (named && rel !== null); out.printKey = out.printKey || (own && KEY_FILE_RE.test(rel || '')); return; }
          // -exec grep -l, -exec echo: what they print is followed like the names the find prints.
          if (kind === 'list' || kind === 'read') {
            if (kind === 'read' && ((own && KEY_FILE_RE.test(rel || '')) || (holds && (into === 'inside' || (into === 'folder' && own))))) out.read = true;
            out.print = true;
            out.printKey = out.printKey || (own && KEY_FILE_RE.test(rel || ''));
            return;
          }
          // -delete leaves a folder that holds something.
          if (kind === 'delete' ? type !== 'd' : (rel !== null || takes)) out.change = true;
        };
        const end = evaluate(q.expr, fileAt(steps.length, type), see, work);
        if (blind && end.value !== NO) out.change = true;
        if (!q.explicit && end.value !== NO) see('print', end.named, end.own);
        if (out.change) return out;
      }
    }
  }
  return out.change || out.read || out.print ? out : null;
}

/** Whether a command runs what it is given as shell code: eval, source, or a shell with no script of its own (sh, bash -s, sh -c "$(...)"). */
function runsItsInput(words) {
  const k = words.findIndex((w) => !w.startsWith('-') && !/^[A-Za-z_]\w*=/.test(w) && !WRAPPERS.has(baseName(w)));
  if (k < 0) return false;
  const name = baseName(words[k]);
  if (name === 'eval' || name === 'source' || name === '.') return true;
  if (!/^(?:ba|da|z|k|a|fi)?sh$/.test(name)) return false;
  const rest = words.slice(k + 1).filter((w) => !/^[<>$]?\(?$/.test(w));
  return !rest.length || rest[0].startsWith('-');
}

const FLOW_NEST_MAX = 40;
const BLOCK_ENDS = new Set(['}', 'done', 'fi', 'esac']);

/** The simple commands of a shell text: a list of pipelines, each a list of { text, subs }; subs are its $( ), ` `, <( ), >( ) and ( ). */
function pipelinesOf(text) {
  let i = 0;
  const parse = (close, nest) => {
    if (nest > FLOW_NEST_MAX) throw new Unreadable('nested');
    const pipes = [];
    let cmd = { text: '', subs: [] };
    let pipe = [cmd];
    const next = () => { cmd = { text: '', subs: [] }; pipe.push(cmd); };
    const end = () => { pipes.push(pipe); cmd = { text: '', subs: [] }; pipe = [cmd]; };
    const inner = (kind, skip) => { i += skip; const from = i; const pipes = parse(kind === '`' ? '`' : ')', nest + 1); cmd.subs.push({ kind, pipes, raw: text.slice(from, i) }); cmd.text += '\u0001'; };
    let quoted = false;
    let fresh = true; // at the start of a word: only there does # begin a comment
    for (; i < text.length; i++) {
      const c = text[i];
      const two = c + (text[i + 1] || '');
      const first = fresh;
      if (c === '\\') { cmd.text += two; i++; fresh = first && two === '\\\n'; continue; }
      fresh = !quoted && /[\s;&|()]/.test(c);
      if (two === '$(' && text[i + 2] !== '(') { inner('$(', 2); fresh = false; continue; }
      if (c === '`') { if (close === '`') break; inner('`', 1); continue; }
      if (c === '"') { quoted = !quoted; cmd.text += c; continue; }
      if (quoted) { cmd.text += c; continue; }
      if (c === "'") { const to = text.indexOf("'", i + 1); const stop = to < 0 ? text.length : to; cmd.text += text.slice(i, stop + 1); i = stop; continue; }
      if (two === '<(' || two === '>(') { inner(two, 2); fresh = false; continue; }
      if (c === '(') { inner('(', 1); continue; }
      if (c === ')') { if (close === ')') break; end(); continue; }
      if (c === '#' && first) { while (i + 1 < text.length && text[i + 1] !== '\n') i++; continue; }
      if (c === '|') { if (two === '||') { i++; end(); } else { if (two === '|&') i++; next(); } continue; }
      if (c === '&' && (text[i + 1] === '>' || /[<>]$/.test(cmd.text))) { cmd.text += c; continue; }
      if (c === ';' || c === '&' || c === '\n') { end(); continue; }
      cmd.text += c;
    }
    end();
    return pipes;
  };
  const out = [];
  for (; i < text.length; i++) out.push(...parse('', 0));
  return out;
}

/**
 * The words of one simple command: { toks, writes }. A token has its value `v`, its text `raw`, and says whether the shell may make several words of it
 * (`open`), whether it holds an expansion (`dyn`), a brace list (`brace`) or a backslash (`slash`), or stands after a < (`input`). `writes`: its output goes to a file.
 */
function tokensOf(text) {
  const toks = [];
  let writes = false;
  let cur = null;
  let target = null; // the word after a >: 'file' or 'copy' (>&1)
  let input = false;
  const t = () => cur || (cur = { v: '', raw: '', open: false, dyn: false, brace: false, slash: false, input, list: 0 });
  const end = () => {
    if (!cur) return;
    if (cur.list === 3 && cur.v !== '{}') cur.open = cur.brace = true;
    if (target) { if (cur.v !== '/dev/null' && !(target === 'copy' && /^(?:\d+|-)$/.test(cur.v))) writes = true; target = null; } else toks.push(cur);
    cur = null;
    input = false;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const next = text[i + 1] || '';
    if (/\s/.test(c)) { end(); continue; }
    if (c === '\\') {
      if (next === '\n') { i++; continue; }
      t().slash = true; t().v += next; t().raw += c + next; i++;
      continue;
    }
    if (c === "'") { const to = text.indexOf("'", i + 1); const stop = to < 0 ? text.length : to; t().v += text.slice(i + 1, stop); i = stop; continue; }
    if (c === '"') {
      t();
      for (i++; i < text.length && text[i] !== '"'; i++) {
        if (text[i] === '\\' && /[$`"\\]/.test(text[i + 1] || '')) { cur.v += text[++i]; continue; }
        if (/[$`\u0001]/.test(text[i])) { cur.dyn = true; if (/^\$(?:@|\{@|\{\w{1,80}\[@)/.test(text.slice(i, i + 90))) cur.open = true; }
        cur.v += text[i]; cur.raw += text[i];
      }
      continue;
    }
    if (c === '>') {
      if (cur && /^(?:\d+|&)$/.test(cur.v)) cur = null; else end();
      while (text[i + 1] === '>') i++;
      target = 'file';
      if (text[i + 1] === '&') { i++; target = 'copy'; }
      continue;
    }
    if (c === '<') { if (cur && /^\d+$/.test(cur.v)) cur = null; else end(); while (/[<&]/.test(text[i + 1] || '')) i++; input = true; continue; }
    const k = t();
    if ((c === '$' && /[\w{(@*#?!$'-]/.test(next)) || c === '`' || c === '\u0001') k.dyn = k.open = true;
    if (c === '{') k.list |= 1;
    if (c === ',' || (c === '.' && next === '.')) k.list |= 2;
    if (c === '$' && next === '"') continue;
    k.v += c; k.raw += c;
  }
  end();
  return { toks, writes: writes || target !== null };
}
// What happens to the names a find prints, from the least to the most: shown, read, read with all a folder holds, read with a path glued to them, changed.
const EFFECTS = [null, 'read', 'folder', 'inside', 'change'];
const readCommand = (cmd) => cmd.read || (cmd.read = tokensOf(cmd.text));
const wordsOf = (cmd) => readCommand(cmd).toks.map((x) => x.v);

/**
 * For each find of a shell text, in order: `words`, those after the word find, each $( ) in one piece; `effect`, what happens to the names it
 * prints; `unread(known)`, see unreadWords. 'change': they do not end on the terminal or in a known reader (a file, a variable, a function,
 * another program); 'read': they are the arguments of a reader that prints files; null: they are only shown, filtered or counted.
 */
function printedGoesTo(text, shadow = shadowOf(text)) {
  const found = [];
  let sentAway = false; // exec > file: what every command prints from there on goes to it
  const worst = (a, b) => (a === 'change' || b === 'change' ? 'change' : (EFFECTS.indexOf(a) >= EFFECTS.indexOf(b) ? a : b));
  let bare = null;
  const sets = (name) => {
    if (!bare) { bare = new Set(); for (const m of text.matchAll(/(\$\{?)?([A-Za-z_]\w*)/g)) if (!m[1]) bare.add(m[2]); }
    return bare.has(name);
  };
  // One command that takes the names: { effect, stops }.
  const take = (cmd, how) => {
    const words = wordsOf(cmd);
    const { writes } = readCommand(cmd);
    if (how === '(' && !words.some((w) => w !== '\u0001')) return { effect: writes ? 'change' : null };
    // A block at the end of a pipe: what is in it may read the names too.
    if (how === '|' && SHELL_WORDS.has(words[0])) return { effect: 'change' };
    let k = 0;
    while (SHELL_WORDS.has(words[k]) || /^(?:LC_[A-Z]+|LANG)=[\w.-]*$/.test(words[k] || '')) k++;
    const name = String(words[k] || '').replace(/^\/(?:usr\/)?s?bin\//, '');
    if (how === '|' && name !== 'xargs') {
      const form = shadow.all || shadow.names.has(name) ? null : pipeForm(name, readCommand(cmd).toks.slice(k + 1));
      return { effect: form === null || (writes && form !== 'stops') ? 'change' : null, stops: form === 'stops' };
    }
    const asFiles = how === '$(' || how === '`' || name === 'xargs';
    const kind = commandKind(words, how === '$(' || how === '`' ? 'args' : 'text', shadow);
    if (kind === 'change' || kind === 'other') return { effect: 'change' };
    if (!asFiles && /^(?:wc|[ef]?grep)$/.test(name) && pipeForm(name, readCommand(cmd).toks.slice(k + 1).filter((x) => x.v !== '\u0001')) === 'stops') return { effect: null, stops: true };
    if (writes) return { effect: 'change' };
    return { effect: asFiles && kind === 'read' ? goesInto(words.slice(k + 1).filter((x) => x !== '-I{}'), baseName(words[k + programAt(words.slice(k))])) || 'read' : null };
  };
  // What the names of the command at `c` meet in the rest of its pipe, worked out once for the whole pipe, the last command first.
  const pipeEnds = new Map();
  const afterCommand = (pipe, c) => {
    let ends = pipeEnds.get(pipe);
    if (!ends) {
      ends = new Array(pipe.length);
      ends[pipe.length - 1] = { effect: null, stops: false };
      for (let n = pipe.length - 1; n > 0; n--) {
        const t = take(pipe[n], '|');
        ends[n - 1] = t.stops ? { effect: t.effect, stops: true } : { effect: worst(t.effect, ends[n].effect), stops: ends[n].stops };
      }
      pipeEnds.set(pipe, ends);
    }
    return ends[c];
  };
  // `after(effect so far)`: what the names meet once they leave this list of pipelines. `inFunction`: the list is in the body of a function.
  const walk = (pipes, after, inFunction) => {
    const blocks = [];
    pipes.forEach((pipe, p) => { if (BLOCK_ENDS.has(wordsOf(pipe[0])[0]) && (pipe.length > 1 || readCommand(pipe[0]).writes)) blocks.push([p, pipe]); });
    // What the pipe after each block does with what it is given, worked out once, the last one first.
    let worstAfter = null;
    const blockEffect = new Map();
    for (const [n, pipe] of blocks.reverse()) {
      if (readCommand(pipe[0]).writes) worstAfter = 'change';
      for (const next of pipe.slice(1)) { const t = take(next, '|'); worstAfter = worst(worstAfter, t.effect); if (t.stops) break; }
      blockEffect.set(n, worstAfter);
    }
    const closing = blocks.map(([n]) => n).reverse();
    let depth = 0; // open { of a function body
    let waits = false; // a function name whose body has not begun
    pipes.forEach((pipe, p) => {
      pipe.forEach((cmd, c) => {
        const words = wordsOf(cmd);
        const named = /^\s*function\s/.test(cmd.text) || (cmd.subs.length > 0 && cmd.subs[0].kind === '(' && !cmd.subs[0].raw.trim() && /^\s*[^\s\u0001'"$=]+\s*\u0001/.test(cmd.text));
        if (named) { depth = 0; waits = true; }
        const opens = named ? /\{(?=\s|$)/.test(cmd.text) : words[0] === '{';
        if (waits && opens) { waits = false; depth = 1; } else if (waits && !named) { waits = false; depth = Infinity; } else if (depth && opens) depth++;
        if (depth && words[0] === '}') depth--;
        if (words[0] === 'exec' && readCommand(cmd).writes) sentAway = true;
        const within = inFunction || sentAway || named || waits || depth > 0;
        const follow = () => {
          const rest = afterCommand(pipe, c);
          let effect = rest.effect;
          if (rest.stops) return effect;
          // { find ...; } | xargs rm: the block's own pipe takes them too.
          const n = closing.find((x) => x > p);
          if (n !== undefined) effect = worst(effect, blockEffect.get(n));
          return worst(effect, after());
        };
        const at = found.length;
        const program = /find|bfs/i.test(cmd.text) ? words.findIndex((w) => FIND_PROGRAM_RE.test(w.split(/[\/]/).pop())) : -1;
        if (program >= 0) {
          let n = words.slice(0, program + 1).join('').split('\u0001').length - 1;
          const filled = (w) => w.replace(/\u0001/g, () => { const x = cmd.subs[n++]; return x ? '$(' + x.raw + ')' : ''; });
          const { toks, writes } = readCommand(cmd);
          const own = toks.slice(program + 1).map((t) => ({ ...t, v: filled(t.v) }));
          const before = words.slice(0, program);
          // grep find ...: the word is not the program.
          const first = before.find((w) => !SHELL_WORDS.has(w) && !/^\w+=/.test(w));
          const isWord = first !== undefined && (LISTERS.has(first) || READERS.has(first) || FILTERS.has(first) || /^(?:git|man|which|type|whereis|alias)$/.test(first));
          const fed = before.some((w) => /^(?:xargs|parallel)$/.test(baseName(w)));
          found.push({
            effect: null, words: own.map((t) => t.v), here: emptyStart(own), nested: isWord ? [] : findsInside(own, sets),
            unread: (known) => (isWord ? null : (fed ? 'text' : unreadWords(own, sets, (t) => known(t.v)))),
          });
          let effect = within || writes || first === 'coproc' ? 'change' : follow();
          for (const x of cmd.subs) if (x.kind === '>(') effect = 'change';
          found[at].effect = effect;
        }
        for (const x of cmd.subs) {
          walk(x.pipes, () => {
            if (x.kind === '>(') return null;
            const t = take(cmd, x.kind);
            return t.stops ? t.effect : worst(t.effect, follow());
          }, within);
        }
      });
    });
  };
  try { walk(pipelinesOf(text), () => null, false); } catch (err) {
    if (err instanceof Unreadable) return [{ effect: 'change', words: null, here: true, nested: [], unread: () => 'text' }];
    throw err;
  }
  return found;
}

module.exports = { ENTRIES, FIND_PROGRAM_RE, reachOf, commandKind, runsItsInput, printedGoesTo, shadowOf, globMatch, regexMayMatch, newWork, _parseFind: parseFind };
