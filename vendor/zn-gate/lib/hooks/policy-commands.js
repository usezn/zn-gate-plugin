'use strict';
/*
 * The command checks of the hook policy: here-documents, command and process substitutions, and the decisions on a
 * shell or PowerShell command (bashDenial and the admin commands).
 *
 * Moved out of policy.js without changes, so that no file of the package reaches the 256 KiB limit of the plugin
 * directory. policy.js loads this module once, when it is loaded itself, and passes the helpers it uses (its own fs,
 * os and path modules included, so a test that loads policy.js with another path module gets it here too).
 */

const { levelReadings, foldersDown, holder, upsOf, plainFolders } = require('./level-readings');
const findReach = () => require('./find-reach'); // loaded only for a command that names find or bfs

// In parentheses, so Node.js compiles it with the file and the compile cache keeps it.
module.exports = (function policyCommands(deps) {
  const {
    fs, os, path, exists, leadsFar, farPlace, realOf, withLookups, outsideRel, loaderNameMentionedIn, shellDotenvWrite, OPAQUE_WRITE, znCommand, cliName, DIR_STACK_RE,
    expandHome, slash, GNUPG_DIR_REASON, GPG_FOLDER_PROGRAMS, gpgReadOnlyCall, gpgSecretExportDenial, keyOf,
    expandEnv, contextOf, protectedElsewhere, credentialAfterCd, CD_READ_EXTRA, CD_NOT_READ, winSpelled, pathReadings,
    bothReadings, UNRESOLVED_MESSAGE, resolvedOrDeny, joinTyped, linkedAfterCd, settingsLinksNamed, namesOnDisk, ruleNames, forCommand, placesOf, openedPlace, physicalDotDot, classifyPath, expandBraces, braceShellWords, globRegExp,
    classifyWordOnce, namesDotenv, readDenial, overBudget, keyFileDenial, credentialDenial, agentConfigDenial, unprovenEnvWriteDenial,
    dotenvxGetDenial, dotenvShellWriteDenial, writtenByProgram, commandWordAt, instructionWriteInWords, instructionWriteInPatch,
    scanFirstCommand, REDIRECT_OP_WORD_RE, redirectionsOf,
    dequoteFragment, SIMPLE_COMMANDS_MAX, commandName, READ_ONLY_CMDS, ENV_FILE_OPTION_PROGRAMS, DOTENV_RUNNERS,
    DOTENV_DEFAULT_FILE, DOTENV_CASCADE, cascadeFilesIn, DOTENVX_NO_LOAD_SUBS, DOTENVX_KEYS_SUBS, DOTENV_KEYS_FILE,
    DOTENVX_KNOWN_SUBS, DOTENV_VALUE_OPTIONS, PACKAGE_RUNNERS, PACKAGE_RUNNER_PAIRS, PACKAGE_RUNNER_PAIR_HEADS,
    PACKAGE_RUNNER_FLAGS, PLAIN_NAME_RE, dotenvReadOnlyWord, AGENT_CONFIG_MENTION_RE, agentsDirRiskyRe,
    AGENTS_DIR_ANY_RE, AGENTS_SEG_RE, MID_DOTDOT_RE, AGENTS_PROTECTED, mayRunCurl, mayHaveAtFiles, markLinkWords,
    RESERVED_WORDS, ASSIGNMENT_RE, ZN_NAME_RE, ZN_ADMIN_RE, npmExecInit, XARGS_AUDIT_RE, refreshCommand, SHELL_SCAN_CAP,
    vaultMessage, TOO_LONG_MESSAGE, CHECK_BUDGET_MS, TOO_MANY_MESSAGE, CHECK_BUDGET_DISK, TOO_SLOW_MESSAGE,
    shellPatchMessage, SHELL_CODE_DEPTH, TOO_NESTED_MESSAGE, SHELL_NAMES, programName, FALLBACK_LAUNCHERS,
    FALLBACK_HEAVY_MAX, launcherCodes, BRACE_LAUNCHERS, WIN_SEPARATOR_BEFORE_WILDCARD_RE, WIN_SEPARATOR_READING, thisMachine,
    egressSubstitutions,
  } = deps;

/* For each word, whether it belongs to an env or git command: one of its own, or (unless `own`) one that find -exec or xargs runs. */
function ofEnvOrGit(words, own = false) {
  let seq = null;
  let next = false; // the next word is the program that -exec runs
  let xargs = false;
  let inside = false;
  return words.map((x) => {
    if (x.seq !== seq) { seq = x.seq; next = xargs = inside = false; }
    const text = String(x.text);
    const name = text.slice(text.lastIndexOf('/') + 1);
    const isIt = /^(?:env|git)$/i.test(name);
    if ((next || xargs) && isIt) inside = !own;
    else if (/^\\?;$/.test(text)) inside = false;
    next = /^-(?:exec|ok)(?:dir)?$/.test(text);
    if (/^xargs$/i.test(name)) xargs = true;
    return inside || /^(?:env|git)$/i.test(bareHead(x.head));
  });
}

const CHDIR_OPTION_RE = /^(?:-C|--chdir(?:=.*)?)$/;
/* The words of the command that stand after a cd (or pushd, popd, env -C, git -C), as seq + text keys. */
function wordsAfterCd(readings) {
  const keys = new Set();
  for (const words of readings) {
    let seen = false;
    const elsewhere = words.some((x) => CHDIR_OPTION_RE.test(String(x.text))) ? ofEnvOrGit(words) : [];
    for (let k = 0; k < words.length; k++) {
      const x = words[k];
      if ((seen || x.afterCd) && typeof x.text === 'string') keys.add(x.seq + ':' + x.text);
      const word = String(x.text).replace(/^[({]+/, '').toLowerCase();
      if (CD_CMDS.has(word) || word === 'popd' || word === 'pop-location') seen = true;
      else if (elsewhere[k] && CHDIR_OPTION_RE.test(String(x.text))) seen = true;
    }
  }
  return keys;
}
/* The folder that each cd of one reading names, as seq + text keys: its first word that is not an option. */
function cdTargets(words) {
  const out = new Map();
  for (const w of words) {
    if (w.redirectTarget || w.input || out.has(w.seq) || !CD_CMDS.has(bareHead(w.head).toLowerCase()) || /^(?:-.+|\/d|)$/i.test(w.text) || CD_CMDS.has(bareHead(w.text).toLowerCase())) continue;
    out.set(w.seq, w.seq + ':' + w.text);
  }
  return [...out.values()];
}
let cdReadCmds = null;
/* Whether a word is a file operand of a command that reads it, and stands after a cd: only those are the file of the folder the cd
   leads to. The command's own name, a git subcommand (git config) and the arguments of echo or docker config are not. */
function cdCredentialOperand(w, text, afterCdKeys) {
  const head = bareHead(w.head || '').toLowerCase();
  if (!head || CD_CMDS.has(head) || !afterCdKeys.has(w.seq + ':' + w.text)) return false;
  if (text === w.head || text === head || (w.git && text === w.sub)) return false;
  if (w.redirectTarget || w.atFile) return true;
  if (!cdReadCmds) cdReadCmds = new Set([...READ_ONLY_CMDS].filter((c) => !CD_NOT_READ.includes(c)).concat(CD_READ_EXTRA));
  return cdReadCmds.has(head) || (w.git && /^(?:show|cat-file|diff|log|grep|blame|apply|archive)$/.test(String(w.sub || '')));
}
/* sort -oFILE, sort -uoFILE, gcc -Wl,-Map,FILE,-x: what can be a file name joined to an option of a program that can write, as words of their own:
   the text after each of the first eight letters, and from every place where the path of a settings file can begin, to the end of the word and to the
   next comma, and never past a space (a commit message in -m"..." is no path). They are judged only as the settings of zn or of an agent: most of
   them are no file at all. Not seen: a link to those settings with a name of its own, after a comma or after more than eight letters, and a
   path with a space after more than eight letters. */
const GLUED_START_RE = /[/\\~${]|\.(?=[^0-9])|settings|hooks|config|mcp_config|opencode|gemini-cli|github-copilot|copilot|antigravity|policy\.d|plugins?/gi;
// A piece without any of these cannot name those files: no name of theirs, and nothing that the shell turns into one.
const GLUED_NAME_RE = /[\\~${}*?[]|\.[^0-9./]|settings|hooks|config|opencode|gemini-cli|copilot|antigravity|policy\.d|plugin/i;
const GIT_MESSAGE_SUBS = new Set(['commit', 'tag', 'merge', 'stash', 'notes']);
const PATH_LONGEST = 4096; // no system opens a longer path, so the time does not grow with the square of the word
function gluedValues(words) {
  const out = [];
  for (const w of words) {
    if (!w.head || w.redirectTarget || w.input || READ_ONLY_CMDS.has(w.head) || !/^--?[A-Za-z0-9]/.test(w.text)) continue;
    if (w.git && GIT_MESSAGE_SUBS.has(w.sub) && /^-[A-Za-z]*m/.test(w.text)) continue; // git commit -m"..."
    const text = w.text;
    const values = new Set();
    // The commas outside braces, and the end of what can be a path.
    const cuts = [];
    const space = text.search(/\s/);
    const end = space < 0 ? text.length : space;
    for (let i = 0, depth = 0; i < end; i++) {
      if (text[i] === '{') depth++; else if (text[i] === '}' && depth) depth--; else if (text[i] === ',' && !depth) cuts.push(i);
    }
    const letters = text[1] === '-' || text.includes('=') ? 0 : /^-([A-Za-z0-9]{1,8})/.exec(text)[1].length;
    for (let i = 2; i <= letters + 1; i++) { values.add(text.slice(i)); if (cuts.length && cuts[0] > i) values.add(text.slice(i, cuts[0])); }
    const starts = (from, to, last) => {
      const part = text.slice(from, to);
      if (GLUED_NAME_RE.test(part)) for (const m of part.matchAll(GLUED_START_RE)) if (from + m.index > 1) values.add(text.slice(from + m.index, last || from + m.index + PATH_LONGEST));
    };
    let from = 0;
    for (const cut of cuts) { starts(Math.max(from, cut - PATH_LONGEST), cut, cut); from = cut + 1; }
    starts(Math.max(0, end - PATH_LONGEST), end);
    // A brace list can be longer than the path it stands for.
    const brace = end > PATH_LONGEST ? text.indexOf('{') : -1;
    if (brace > 1) for (const k of [brace, Math.max(2, text.slice(0, brace).search(/[^\s,=]*$/))]) values.add(text.slice(k));
    for (const v of values) if (v) out.push({ ...w, text: v, typed: text });
  }
  return out;
}
/* cp settings.json .gemini/, install, rsync, Copy-Item -Destination: the files that a copy, a move or a link leaves in its destination folder under the
   name they have, as words of their own (.gemini/settings.json). They are judged only as the settings of an agent, so only the names that such a
   file can have are kept, with the first .json name for the folders where every one counts. The names of a pattern, and those in a folder copied by
   its contents (x/.) or as the inner part of a settings folder (copilot into .github), are read from the disk. Not seen: names that come from
   another program (xargs, find -exec) or that are not on the disk yet, and a folder copied whole that has such settings inside it. */
const COPY_CMDS = new Set(['cp', 'gcp', 'mv', 'gmv', 'install', 'ginstall', 'rsync', 'ln', 'gln', 'copy', 'xcopy', 'robocopy', 'copy-item', 'cpi', 'move', 'move-item', 'mi']);
const COPY_PS = new Set(['copy', 'copy-item', 'cpi', 'cp', 'move', 'move-item', 'mi', 'mv']);
const LANDED_NAME_RE = /^(?:settings[^/]*|hooks|mcp_config|config)\.json$/i;
const LANDED_NAMES = ['settings.json', 'settings.local.json', 'hooks.json', 'mcp_config.json', 'config.json'];
// PowerShell and cmd.exe end the name of a folder with a backslash (copy a .gemini\ -Force), which a POSIX shell joins to what follows. In double
// quotes (".gemini\") only for a word that begins with the quote, so the \" inside a message stays as it is.
const ENDS_IN_BACKSLASH_RE = /\\(?=[\s;&|)}<>])/g;
const QUOTED_BACKSLASH_RE = /(?<![^\s=:,(])("[^"\n]*)\\"(?=[\s;&|)}<>]|$)/g;
// A } that is not quoted at the end of a word: the end of a PowerShell block ({ Copy-Item a .gemini }), or a letter of a name.
const ENDS_IN_BRACE_RE = /^[^{}'"]*\}+$/;
const CMD_COPY_RE = /^(?:.*[\\/])?(?:copy|xcopy|robocopy|move)(?:\.exe)?$/i;
const LANDED_INNER_RE = /^(?:copilot|hooks|antigravity|antigravity-cli|config|cli|policy\.d)$/i;
/* The folder in -tDIR, -vtDIR, --target-directory=DIR or a shorter spelling of it: ['', DIR], with '' for DIR when it is the next word. The letters
   that take a value (install -oroot) end the search. */
function targetOption(t) {
  const long = /^(--t[a-z-]*)(?:=(.*))?$/.exec(t);
  if (long) return '--target-directory'.startsWith(long[1]) ? [t, long[2] || ''] : null;
  return /^-[A-RT-Za-fh-lnp-su-z]*t(.*)$/.exec(t);
}
// The letters of each program that take no value and do not change what its operands are.
const PLAIN_LETTERS = { cp: 'abdfilLnPpRrsTuvx', mv: 'bfinTuv', install: 'bcCpsvT', ln: 'bdFfiLnPrsTv' };
/* cp settings.json backup/ -S .gemini: whether the last word can only be the suffix of a backup. It holds for a command that is nothing but one of
   these programs, letters of its list, plain names and one -S or --suffix with its value at the end, in the GNU programs, which read an option after
   the operands (not with POSIXLY_CORRECT). The value must not be a folder that is there, nor a link: a copy of several names needs one. */
function endsInSuffix(cmd, opts) {
  if (process.platform !== 'linux' && process.platform !== 'win32') return false;
  if (typeof cmd !== 'string' || cmd.length > 4096 || !/^[A-Za-z0-9_./ \t-]+$/.test(cmd)) return false;
  const cwd = opts.cwd;
  if (typeof cwd !== 'string' || !path.isAbsolute(cwd) || process.env.POSIXLY_CORRECT !== undefined || (opts.env && opts.env.POSIXLY_CORRECT !== undefined)) return false;
  const words = cmd.split(/[ \t]+/).filter(Boolean);
  const isSuffix = (w) => w === '-S' || w === '--suffix';
  const value = words[words.length - 1];
  if (words.length < 5 || !Object.hasOwn(PLAIN_LETTERS, words[0]) || !isSuffix(words[words.length - 2]) || !/^\.?[A-Za-z0-9_][A-Za-z0-9_-]*$/.test(value)) return false;
  let names = 0;
  for (const w of words.slice(1, -2)) {
    if (w[0] !== '-') names++;
    else if (w.length < 2 || [...w.slice(1)].some((c) => !PLAIN_LETTERS[words[0]].includes(c))) return false;
  }
  if (names < 2 || leadsFar(cwd) !== null) return false;
  try { const st = fs.lstatSync(cwd + path.sep + value); return !st.isDirectory() && !st.isSymbolicLink(); } catch (e) { return e.code === 'ENOENT'; }
}
function landedValues(readings, opts, cmd) {
  const out = [];
  const seen = new Set();
  const ctx = contextOf(opts);
  const bases = [...new Set([path.resolve(ctx.cwd), ...((opts.cdBases && opts.cdBases.dirs) || [])])];
  const onDisk = new Map();
  const namesIn = (pattern) => {
    if (!onDisk.has(pattern)) onDisk.set(pattern, bases.flatMap((b) => namesOnDisk(pattern, b, opts.budget)).map((n) => path.basename(n.path)));
    return onDisk.get(pattern);
  };
  const copy = (seg) => {
    const progs = seg.map((x) => x.text.split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, ''));
    const at = commandWordAt(seg, progs);
    if (at < 0 || !COPY_CMDS.has(progs[at])) return;
    const name = progs[at];
    const windows = /^(?:copy|xcopy|robocopy|move)$/.test(name);
    let dest = null; // { w, text }: the word that names the destination folder, and the folder
    let option = false; // the word before this one is an option, so this one can be its value
    const operands = [];
    for (let i = at + 1; i < seg.length; i++) {
      const w = seg[i];
      const t = w.text;
      if (!t || w.redirectTarget || w.input) continue;
      if (windows && /^\/[A-Za-z-]+(?::.*)?$/.test(t)) continue; // copy /y
      if (t[0] !== '-' || t === '-') { operands.push({ w, text: t, option }); option = false; continue; }
      option = true;
      const ps = COPY_PS.has(name) ? /^-des[a-z]*(?::(.*))?$/i.exec(t) : null;
      const psPath = COPY_PS.has(name) ? /^-(?:path|literalpath|lp):(.+)$/i.exec(t) : null;
      const dir = windows || name === 'rsync' || /-item$|^(?:cpi|mi)$/.test(name) ? null : targetOption(t);
      const value = ps ? ps[1] || '' : dir ? dir[1] : null;
      if (psPath) operands.push({ w, text: psPath[1] });
      else if (value) dest = { w, text: value };
      else if (value === '' && i + 1 < seg.length) { i++; dest = { w: seg[i], text: seg[i].text }; }
    }
    const named = operands.flatMap((o) => (expandBraces(o.text) || [o.text]).map((text) => ({ ...o, text })));
    let sources = named;
    if (name === 'robocopy') {
      // robocopy FROM TO [names]
      if (named.length < 2) return;
      dest = named[1];
      sources = named.length > 2 ? named.slice(2) : [{ w: named[0].w, text: named[0].text + '/*' }];
    } else if (!dest) {
      if (name === 'ln' && named.length === 1) dest = { w: named[0].w, text: '.' };
      else if (named.length < 2) return;
      else { dest = named[named.length - 1]; sources = named.slice(0, -1); }
      // cp a .gemini/ -S .bak: the last word can be the value of an option, and then the folder is the one before it.
      for (let k = named.length - 1, left = 64; k > 1 && named[k].option && left--; k--) into(name, named[k - 1], named.slice(0, k - 1));
    }
    into(name, dest, sources);
  };
  const into = (name, dest, sources) => {
    if (name === 'rsync' && /^[^\\/]{2,}:/.test(dest.text)) return; // to another computer
    const folder = dest.text.replace(/[\\/]+$/, '') || '/';
    const land = (n) => {
      const text = folder === '/' ? '/' + n : folder + '/' + n;
      const key = dest.w.seq + '\0' + text;
      if (!seen.has(key)) { seen.add(key); out.push({ ...dest.w, text, typed: dest.w.text }); }
    };
    let anyJson = false;
    const keep = (n, inner = '') => {
      if (LANDED_NAME_RE.test(n)) land(inner + n);
      else if (!anyJson && /\.json$/i.test(n) && !/^opencode\.json$/i.test(n)) { anyJson = true; land(inner + n); }
    };
    const done = new Set();
    for (const s of sources) {
      for (const one of COPY_PS.has(name) && s.text.includes(',') ? s.text.split(',') : [s.text]) {
        if (!one || done.has(one)) continue;
        done.add(one);
        const src = slash(expandEnv(expandHome(one, ctx.home), ctx.env).text);
        const contents = /(?:^|\/)\.{1,2}\/*$/.test(src) || (name === 'rsync' && src.endsWith('/'));
        const bare = src.replace(/\/+$/, '');
        const last = bare.slice(bare.lastIndexOf('/') + 1);
        if (contents) { for (const n of namesIn((bare || '/') + '/*')) keep(n); continue; }
        if (/[*?[]/.test(last)) {
          const re = globRegExp(keyOf(last));
          if (!anyJson || LANDED_NAMES.some((n) => re.test(n))) for (const n of namesIn(bare)) keep(n);
          continue;
        }
        keep(last);
        if (LANDED_INNER_RE.test(last)) for (const n of namesIn(bare + '/*')) keep(n, last + '/');
        if (name === 'xcopy') for (const n of namesIn(bare + '/*')) keep(n);
      }
    }
  };
  const spelled = cmd.replace(QUOTED_BACKSLASH_RE, '$1/"').replace(ENDS_IN_BACKSLASH_RE, '/');
  for (const reading of spelled === cmd ? readings : readings.concat([allWords(spelled, false), allWords(spelled, WIN_SEPARATOR_READING)])) {
    let i = 0;
    while (i < reading.length) {
      let j = i;
      while (j < reading.length && reading[j].seq === reading[i].seq) j++;
      const seg = reading.slice(i, j);
      // A word that begins with # is a comment, and the operands end there. In cmd.exe it is a name, so there both readings are
      // judged, and also where the words come from inside quotes and it is not known how they were typed.
      const typed = (x) => (x.raw === undefined ? x.text : x.raw);
      const note = seg.findIndex((x) => typed(x)[0] === '#');
      const cut = note < 0 ? seg : seg.slice(0, note);
      for (const words of note >= 0 && (process.platform === 'win32' || seg[note].raw === undefined || seg.some((x) => CMD_COPY_RE.test(x.text))) ? [cut, seg] : [cut]) {
        copy(opts.endsInSuffix ? words.slice(0, -2) : words);
        const end = words.findIndex((x) => ENDS_IN_BRACE_RE.test(typed(x)));
        if (end > 0) copy(words.slice(0, end).concat({ ...words[end], text: words[end].text.replace(/\}+$/, '') }).filter((x) => x.text));
      }
      i = j;
    }
  }
  return out;
}
function allWords(cmd, posix = false) {
  const out = [];
  let rest = String(cmd);
  let guard = 0;
  while (rest.length && guard++ < SIMPLE_COMMANDS_MAX) {
    const scan = scanFirstCommand(rest, posix);
    const head = commandName(scan.words);
    // git also runs behind sudo, env, command, xargs and the like.
    const gi = gitStart(scan.words);
    const sub = gi >= 0 ? gitSubcommand(scan.words.slice(gi)) : '';
    const gitArgs = sub ? scan.words.map((x) => x.text) : null;
    // What the last operator of the word before left open: its file is this word.
    let open = null;
    for (let k = 0; k < scan.words.length; k++) {
      const w = scan.words[k];
      const raw = rest.slice(w.start, w.end);
      const found = redirectionsOf(raw, posix === WIN_SEPARATOR_READING);
      // Written out, so that every word has the same shape: a copy by spread made each later look at a word slower on Node.js 18 and 20.
      const word = (text, redirectTarget, input, by = head) => ({ text, redirectTarget, head: by, seq: guard, sub, gitArgs, git: gi >= 0, opAfter: scan.operator, raw, input });
      // The file of a redirection. On Windows a drive path after `>` is taken as typed: its backslashes are separators, not escapes.
      const file = (piece, op) => {
        const typed = op.out && /^[A-Za-z]:\\/.test(piece) && !/['"]/.test(piece);
        out.push(word(typed ? piece : dequoteFragment(piece, posix), op.out, !op.out));
      };
      if (!found) {
        // A quoted operator (">x", or ">" before a word) counts as one too.
        const quoted = /^(?:[0-9]*|\*)(?:>\||>>?)./.test(w.text) || (k > 0 && REDIRECT_OP_WORD_RE.test(scan.words[k - 1].text));
        if (open && !quoted) file(raw, open);
        else out.push(word(/[<>]/.test(w.text) ? w.text.replace(/^(?:[0-9]*|\*)(?:>\||>>?)/, '').replace(/^(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})?<>?/, '') : w.text, quoted));
        open = null;
        continue;
      }
      // cat<file, tee x<file, cat x>&1, <in>out: the word before the first operator and every file are words of their own.
      if (found.before) {
        if (open) file(found.before, open);
        else out.push(word(dequoteFragment(found.before, posix), false, undefined, k === 0 ? commandName([{ text: dequoteFragment(found.before, posix) }]) : head));
      }
      for (const op of found.ops) if (op.target) file(op.target, op);
      const last = found.ops[found.ops.length - 1];
      open = last.target ? null : last;
    }
    // x>&file: the scanner stops at the &, and the file is the word after it. A number or - is a descriptor (2>&1).
    if (open && scan.operator === '&' && scan.words[scan.words.length - 1].end === scan.end && open.op === '>') {
      const next = scanFirstCommand(rest.slice(scan.end + 1), posix).words[0];
      const raw = next ? rest.slice(scan.end + 1 + next.start, scan.end + 1 + next.end) : '';
      const found = redirectionsOf(raw, posix === WIN_SEPARATOR_READING);
      const name = found ? found.before : raw;
      if (name && !/^[0-9]*-?$/.test(name)) out.push({ text: dequoteFragment(name, posix), redirectTarget: true, head, seq: guard, sub, gitArgs, git: gi >= 0, opAfter: undefined, raw: undefined, input: undefined });
    }
    rest = rest.slice(scan.end + 1);
  }
  // Simple commands past the limit were not read: the caller refuses the command rather than check only part of it.
  if (rest.length) out.truncated = true;
  return out;
}
/**
 * The words of a command that are the value of an env-file option: --env-file X or --env-file=X of node, bun, deno, docker or podman,
 * and -e / -f / --env-file X (or =X) of dotenv, dotenv-cli or dotenvx, before a `--`. Only a plain name that classifies as a watched
 * dotenv file counts. Returns a Map from the word to the name it reads. words is one reading of the command (see allWords): its
 * program word is the first word of each simple command that names the program, so a later word with the same text (npx w.js npx
 * dotenv ...) is an argument, not a new start.
 */
function envFileValueWords(words, opts) {
  const out = new Map();
  // Words that are the file of a dotenvx get: refused, but with the read message (get prints the values), not the write one.
  const getWords = new Set();
  const isDotenvName = (t) => PLAIN_NAME_RE.test(t) && namesDotenv(t, opts);
  let seq = null;
  let runner = false;
  // dotenvx: its -f / --env-file value is a read only for the run subcommand, which hands the values to the program it starts.
  // get prints decrypted values where the agent reads them; set, encrypt, decrypt and the rest rewrite the file.
  let dotenvx = false;
  let dxSub = null;
  let dxAfterOption = false;
  let optionBeforeStep = false; // an option came before the dotenvx step
  let fileGiven = false;
  let cascade = false;
  let cmdStarted = false; // the runner's own options are over: later words belong to the wrapped command
  let lastDash = false; // the previous word was an option (it may have taken this word as its value)
  let valueNext = false; // the previous word is an option known to take a value
  // dotenvx -f / --env-file takes several values (-f a.txt .env loads both): every word after it up to the next option or -- is a file.
  let variadic = false;
  // A dotenvx file value that names a watched file. run with no option before the step judges it as a read; get refuses it with the
  // read message (it prints the values); for every other step, or a step that follows an option, nothing is recorded here and the word
  // stays refused as an unproven write.
  const judgeFile = (word, name) => {
    if (dxSub === 'run' && !dxAfterOption) out.set(word, name);
    else if (dxSub === 'get' && !dxAfterOption) getWords.add(word);
  };
  let infoOnly = false; // --help / --version
  const defaults = new Set();
  const noteDefaults = () => {
    if (!runner || infoOnly || (dotenvx && DOTENVX_NO_LOAD_SUBS.has(dxSub))) return;
    if (dotenvx && (DOTENVX_KEYS_SUBS.has(dxSub) || !DOTENVX_KNOWN_SUBS.has(dxSub))) defaults.add(DOTENV_KEYS_FILE);
    // A cascade or convention also reads the files of the environment, whatever file options are given.
    if (cascade) defaults.add(DOTENV_CASCADE);
    if (fileGiven) return;
    defaults.add(DOTENV_DEFAULT_FILE);
  };
  let ended = false;
  let envProg = false;
  // launch: 'open' while the words so far are a launcher program word (plus its second word and value-less flags), 'pair' right after
  // the first word of a two-word launcher, null otherwise. Only an open launch makes the next dotenv runner the launched program.
  let launch = null;
  let launchHead = null;
  let seenProgram = false;
  let progWord = null;
  let loose = false;
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w.seq !== seq) {
      // The program of this simple command: the word after the wrappers (env, sudo, command, nice ...) that the hook reads
      // elsewhere (GIT_WRAPPERS, skipWrapper). When the chain is unsure, any dotenv runner word of the command counts as the program.
      const own = [];
      for (let j = i; j < words.length && words[j].seq === w.seq; j++) own.push(words[j]);
      let k = own.findIndex((x) => x.head !== '' && !x.redirectTarget && !ASSIGNMENT_RE.test(x.text));
      const chain = { unsure: false };
      for (let guard = 0; k >= 0 && k < own.length && guard < 16; guard++) {
        const name = programName(own[k].text);
        if (!Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) break;
        k = skipWrapper(own, k, name, chain);
      }
      progWord = k >= 0 && k < own.length ? own[k] : null;
      loose = chain.unsure;
    }
    if (w.seq !== seq) { noteDefaults(); seq = w.seq; runner = false; dotenvx = false; dxSub = null; dxAfterOption = false; optionBeforeStep = false; fileGiven = false; cascade = false; cmdStarted = false; lastDash = false; valueNext = false; variadic = false; infoOnly = false; ended = false; launch = null; seenProgram = false; envProg = ENV_FILE_OPTION_PROGRAMS.has(programName(w.head)); }
    if (w.head === '' || w.redirectTarget) continue;
    const t = w.text;
    // Only the first word that names the program starts it (wrappers such as sudo or env may come before it).
    // The word after the wrappers, or the first word that names the command's program (which also covers a wrapper the head resolver
    // knows and the wrapper list does not).
    const programWord = w === progWord || (loose && DOTENV_RUNNERS.has(programName(t))) || (!seenProgram && programName(t) === programName(w.head));
    if (programWord) seenProgram = true;
    const wasLaunch = launch;
    if (programWord) {
      const p = programName(t);
      launch = PACKAGE_RUNNERS.has(p) ? 'open' : PACKAGE_RUNNER_PAIR_HEADS.has(p) ? 'pair' : null;
      launchHead = p;
    } else if (launch === 'pair') {
      launch = PACKAGE_RUNNER_PAIRS.has(launchHead + ' ' + t) ? 'open' : null;
    } else if (launch === 'open' && !PACKAGE_RUNNER_FLAGS.has(t)) {
      launch = null;
    }
    if (t === '--') { ended = true; continue; }
    if (ended) continue;
    if (DOTENV_RUNNERS.has(programName(t))) {
      // Only the program itself, or the program a launcher runs, is a runner: node -e "..." dotenv -e .env is not.
      if (programWord || wasLaunch === 'open') { if (runner) noteDefaults(); runner = true; dotenvx = programName(t) === 'dotenvx'; dxSub = null; dxAfterOption = false; optionBeforeStep = false; fileGiven = false; cascade = false; cmdStarted = false; lastDash = false; valueNext = false; variadic = false; infoOnly = false; }
      continue;
    }
    if (runner && !cmdStarted) {
      const wasValue = valueNext;
      valueNext = false;
      if (t.startsWith('-')) {
        // Only dotenvx honours these, and only before a step (dotenv-cli: not assumed, so its -h and -V do not count).
        if (dotenvx && dxSub === null && /^(?:--help|--version|-h|-V)$/.test(t)) infoOnly = true;
        // For dotenvx, -e sets a variable and is not a file option; dotenv-cli has no -f / --env-file, only -e, so for it -f is not a file
        // given and the default .env is still checked.
        if (dotenvx ? (t === '-f' || t === '--env-file' || /^(?:-f|--env-file)=/.test(t)) : (t === '-e' || t.startsWith('-e='))) fileGiven = true;
        if (t === '--convention' || t === '-c' || t === '--cascade' || /^(?:--convention|-c|--cascade)=/.test(t)) cascade = true;
        if (dotenvx && dxSub === null) optionBeforeStep = true;
        valueNext = !t.includes('=') && DOTENV_VALUE_OPTIONS.has(t);
        variadic = dotenvx && /^(?:-f|--env-file)(?:=|$)/.test(t);
        lastDash = true;
      } else if (variadic) {
        // Another value of -f / --env-file, for every dotenvx step and also before the step or after an option that came before it
        // (the step may not be identified yet): a word that names a watched file goes through judgeFile; any other word is ignored.
        lastDash = false;
        if (isDotenvName(t)) {
          judgeFile(w, t);
          continue;
        }
        if (dxSub === null && !wasValue) variadic = false;
      } else if (wasValue) {
        lastDash = false;
      } else if (dotenvx && dxSub === null) {
        // The first word that is not an option is the step, unless an option before it may have taken it as its value
        // (dotenvx --log-level info run): then only a known step name counts, and an unknown word is skipped.
        if (DOTENVX_KNOWN_SUBS.has(t) || !lastDash) dxSub = t;
        // A step that follows an option is not certain (the option may take a different number of words): its -f value is not
        // taken as a read of the named file, which stays refused as an unproven write.
        dxAfterOption = optionBeforeStep;
        lastDash = false;
      } else {
        cmdStarted = true;
      }
    }
    const next = words[i + 1];
    const nextValue = () => next && next.seq === w.seq && !next.redirectTarget && next.head !== '' && isDotenvName(next.text);
    if (runner && dotenvx) {
      // The file value of a dotenvx -f / --env-file, glued (-f=X) or separate (-f X), goes through judgeFile (the same function as the
      // extra values above) at any step and before or after an option that came before the step.
      const gg = /^(?:-f|--env-file)=(.+)$/.exec(t);
      if (gg && isDotenvName(gg[1])) { judgeFile(w, gg[1]); continue; }
      if ((t === '-f' || t === '--env-file') && nextValue()) { judgeFile(next, next.text); i++; valueNext = false; lastDash = false; continue; }
    } else {
      const glued = envProg ? /^--env-file=(.+)$/.exec(t) : runner ? /^(?:-e|-f|--env-file)=(.+)$/.exec(t) : null;
      if (glued && isDotenvName(glued[1])) { out.set(w, glued[1]); continue; }
      const opt = (envProg && t === '--env-file') || (runner && (t === '-e' || t === '-f' || t === '--env-file'));
      if (opt && nextValue()) { out.set(next, next.text); i++; valueNext = false; lastDash = false; }
    }
  }
  noteDefaults();
  out.defaults = [...defaults];
  out.getWords = getWords;
  return out;
}

/** Whether a writing word touches the .agents hook folder (see the notes above); w.link comes from markLinkWords. */
function agentsDirRisky(t, w) {
  // The first pattern is quadratic on long input: a word longer than a path can be is refused unchecked.
  if (t.length > 4096) return /\.agents/i.test(t);
  if (agentsDirRiskyRe(t)) return true;
  if (!AGENTS_DIR_ANY_RE.test(t)) return false;
  return CD_CMDS.has(bareHead(w.head).toLowerCase()) || w.link === true;
}

/**
 * Marks (w.link) every word of a simple command that makes a link: ln, mklink, cp -s, New-Item with a link type,
 * after env, sudo, command, exec, nohup, time, busybox or xargs, with a path in front of the name or quotes in it.
 * The options are read only from that command's own words. A link made some other way (an interpreter) is not seen here;
 * a link that already exists is followed instead (physicalDotDot, cdBasesOf).
 */

const GOES_TO_RE = /(?:\b(?:cd|chdir|sl|pushd|set-location|push-location)\s+(?:\/d\s+)?(?:-\w+[\s:]+)?["']?|(?:^|[;&|\n("'])\s*)([a-z]:|[\\/]{2}[^\\/\s"']+[\\/][^\\/\s"';&|]+)/gi;

/**
 * The refusal for a command that puts a link where zn does not look (linkPlaces): a later call would read through it under a harmless name.
 * mv and cp put one there only when another of their operands is a link now.
 */
function farLinkDenial(words, opts, text) {
  const wanted = words.filter((x) => x.linkPlaces && x.linkPlaces.length);
  if (!wanted.length) return null;
  const from = new Set([opts.cwd || process.cwd(), ...((opts.cdBases && opts.cdBases.dirs) || [])]);
  // Also the drives and shares the text goes to in a way the readings lose: Z: alone, or cd Z:\; where the shell reading joins \ and ;
  for (const m of text.matchAll(GOES_TO_RE)) from.add(m[1] + '\\');
  const seen = new Set();
  for (const { linkPlaces: places } of wanted) {
    let link = places.moved ? null : true;
    for (const place of places) {
      if (seen.has(place) && !places.moved) continue;
      seen.add(place);
      if (overBudget(opts.budget, 0)) return TOO_SLOW_MESSAGE;
      // An unquoted \\host\share is read with one backslash at the front: the command says which one it was.
      const host = /^\\[^\\/]+/.exec(place);
      const deny = farPlaceDenial(host && text.includes('\\' + host[0]) ? '\\' + place : place, from, opts);
      if (!deny) continue;
      if (link === null) link = places.some((p) => isLink(p, from, opts));
      if (link) return deny;
    }
  }
  return null;
}

function farPlaceDenial(place, from, opts) {
  for (const cwd of from) {
    const deny = bothReadings(place, { ...opts, cwd }, (view) => {
      const r = resolvedOrDeny(place, view);
      const far = r.deny ? null : r.places.map(leadsFar).find((f) => f !== null) || null;
      if (far === null) return r.deny;
      return 'zn: this command puts a link on ' + farPlace(far) + '. zn does not look there before a call is approved, so it could not tell where the link leads when it is used.' +
        ' Make the link inside the project, or ask the user to run the command in their own terminal.';
    });
    if (deny) return deny;
  }
  return null;
}

/** Whether a word of the command names a link that is on the disk now, from any folder the command can be in. */
function isLink(word, from, opts) {
  for (const cwd of from) {
    const r = resolvedOrDeny(word, { ...opts, cwd });
    if (r.deny) continue;
    for (const abs of r.places) {
      if (leadsFar(path.dirname(abs)) !== null) continue;
      try { if (fs.lstatSync(abs).isSymbolicLink()) return true; } catch (_) { /* no such name there */ }
    }
  }
  return false;
}

/*
 * The curl and @file checks live in curl-files.js, loaded on the first command that can need them. They only act on a word
 * that names curl (programName lower-cases it, so a case-insensitive match is a superset), on a command with so many words
 * that the program of a group cannot be told (programOfGroup gives up after 64), or on a word atFileWords can read
 * something from.
 */
let curlFilesApi = null;
function curlFilesOf() {
  if (!curlFilesApi) {
    curlFilesApi = require('./curl-files')({ ASSIGNMENT_RE, CD_CMDS, DIR_STACK_RE, GIT_WRAPPERS, REDIRECT_OP_WORD_RE, bareHead, expandHome, placesOf, openedPlace, programName, skipWrapper, slash });
  }
  return curlFilesApi;
}

/**
 * The command as the shell reads its words: $'...' decoded, quotes and backslashes taken out, a backslash-newline joined (so
 * `zn audit --appr''ove`, `zn "audit" --approve` and `zn a\udit --approve` read as the command they run). Only for recognising
 * zn's own commands; an unbalanced quote leaves the rest as it was.
 */
function dequoteShell(text) {
  const src = /\$['"]/.test(text) ? decodeAnsiC(text) : text;
  let out = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === '\\') {
      const nx = src[i + 1];
      if (nx === undefined) break;
      if (nx === '\n') { i++; continue; }
      if (nx === '\r' && src[i + 2] === '\n') { i += 2; continue; }
      out += nx;
      i++;
    } else if (c === "'") {
      const j = src.indexOf("'", i + 1);
      if (j < 0) { out += src.slice(i + 1); break; }
      out += src.slice(i + 1, j);
      i = j;
    } else if (c === '"') {
      let j = i + 1;
      for (; j < src.length && src[j] !== '"'; j++) {
        if (src[j] === '\\' && '"\\$`'.includes(src[j + 1])) j++;
        out += src[j];
      }
      i = j;
    } else {
      out += c;
    }
  }
  return out;
}
/* The bodies of the $( ), backtick, <( ) and >( ) substitutions of a text, and of the substitutions inside them: each one is a
   command of its own, so it is judged like one. At most NESTED_BODIES_MAX bodies: past that, null (the caller refuses). */
const NESTED_BODIES_MAX = 128;
function nestedCommandBodies(text) {
  const out = [];
  const queue = [String(text)];
  const seen = new Set();
  while (queue.length) {
    const t = queue.shift();
    if (seen.has(t)) continue;
    seen.add(t);
    const found = egressSubstitutions(t);
    for (const m of t.matchAll(/[<>]\(/g)) {
      let depth = 1;
      let j = m.index + 2;
      for (; j < t.length && depth > 0; j++) {
        if (t[j] === '(') depth++;
        else if (t[j] === ')') depth--;
      }
      found.push(t.slice(m.index + 2, depth === 0 ? j - 1 : j));
    }
    for (const b of found) {
      if (out.length >= NESTED_BODIES_MAX) return null;
      out.push(b);
      queue.push(b);
    }
  }
  return out;
}
function adminCommand(cmd) {
  const text = String(cmd || '');
  const direct = adminCommandText(text);
  if (direct || !/\$\(|`|[<>]\(/.test(text) || text.length > 100 * 1024) return direct;
  const bodies = nestedCommandBodies(text);
  // More nested commands than zn reads: refused rather than read in part.
  if (bodies === null) return 'zn-gate package';
  for (const body of bodies) {
    const r = adminCommandText(body);
    if (r) return r;
  }
  return null;
}
function adminCommandText(cmd) {
  const text = String(cmd || '');
  for (const t of text.length <= 100 * 1024 ? [text, dequoteShell(text)] : [text]) {
    if (!ZN_NAME_RE.test(t)) continue;
    const m = ZN_ADMIN_RE.exec(t);
    if (m) return /^audit\b/i.test(m[4]) ? 'audit --approve' : m[4].replace(/\s+/g, ' ');
    if (XARGS_AUDIT_RE.test(t)) return 'audit --approve';
  }
  for (const t of text.length <= 100 * 1024 ? [text, dequoteShell(text)] : [text]) {
    const r = refreshCommand(t);
    if (r) return r;
  }
  return npmExecInit(text) ? 'init' : null;
}

/* The code strings that programs which run code from a string would run: sh -c, bash -lc, su -c, flock -c, env -S,
   pwsh -Command, cmd /c, eval, watch, and "git <args>" for PowerShell's Start-Process git -ArgumentList. Only these
   launchers (found through sudo, env, xargs and the other wrappers) are read this way: the -c of psql or grep is not code. */
function shellCodesOf(words, out = new Set()) {
  let start = 0;
  while (start < words.length) {
    let end = start;
    while (end < words.length && words[end].seq === words[start].seq) end++;
    codesOfCommand(words.slice(start, end), out);
    start = end;
  }
  return out;
}

function codesOfCommand(w, out) {
  for (let j = 1; j < w.length; j++) {
    if (!/^-arg/i.test(w[j - 1].text) || !w[j].text) continue;
    for (let i = j - 2; i >= 0; i--) if (wordIsGit(w[i].text)) { out.add('git ' + w[j].text.replace(/,/g, ' ')); break; }
  }
  const first = w.findIndex((x) => !ASSIGNMENT_RE.test(x.text));
  let k = first;
  let resolved = false;
  for (let guard = 0; k >= 0 && k < w.length && guard < 16; guard++) {
    // A brace list in the launcher or a wrapper is read as the words the shell makes of it ({env,bash} -c is env bash -c).
    // Too many to list: when an alternative is a launcher or a wrapper, the rest of the command is read as code.
    const t = w[k].text;
    if (t.indexOf('{') >= 0 && t.indexOf(',') >= 0) {
      const alts = braceShellWords(t);
      if (alts === null) {
        const names = expandBraces(t, 4096);
        if (names === null || names.some((a) => BRACE_LAUNCHERS.has(programName(a)) || FALLBACK_LAUNCHERS.has(programName(a)) ||
          Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, programName(a)))) out.add(w.slice(k).map((x) => x.text).join(' '));
        break;
      }
      if (alts.length !== 1 || alts[0] !== t) {
        w = w.slice(0, k).concat(alts.map((a) => ({ ...w[k], text: a })), w.slice(k + 1));
        continue;
      }
    }
    const name = programName(t);
    if (launcherCodes(w, k, name, out)) { resolved = true; break; }
    if (!Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) break;
    k = skipWrapper(w, k, name);
  }
  // The chain did not reach a launcher (an unknown wrapper, odd options): the first shell word counts as the launcher.
  if (!resolved && first >= 0) {
    // A shell word costs a look at the next few words; the launchers that read the whole rest are limited, and past
    // the limit the rest of the command is read as code (never skipped).
    let heavy = 0;
    for (let j = first; j < w.length; j++) {
      const name = programName(w[j].text);
      if (!FALLBACK_LAUNCHERS.has(name)) continue;
      if (!SHELL_NAMES.has(name) && ++heavy > FALLBACK_HEAVY_MAX) { out.add(w.slice(j).map((x) => x.text).join(' ')); break; }
      launcherCodes(w, j, name, out);
    }
  }
}

/* --------------------------- here-documents --------------------------- */

/*
 * The body of a here-document (`cat > f <<'EOF' ... EOF`) is data the shell
 * writes to a file or feeds to a program that reads it as data, not words of
 * the command line: a `*` in it names no file and a path in it is not read.
 * Such a body is dropped before the command is read, which also keeps a 100 KB
 * write cheap to check. A quoted delimiter (`<<'EOF'`, `<<"EOF"`, `<<\EOF`)
 * turns the expansions off, so the body is dropped whole. A bare delimiter
 * (`<<EOF`) still expands the body first, so its `$( )`, backticks and `$VAR`
 * are put back as words; dropping them would hide a substitution that reads a
 * secret file.
 *
 * Only the body of a plain data command is dropped: the command that holds the
 * operator must be a plain simple one (no pipe, no process substitution, no
 * group closed before it), its program must be a known data program (`cat`,
 * `tee`, `dd`, ...) and not empty, and the command must not run code after the
 * here-document. Every other body keeps the check it had, which is the safe side.
 */

// A here-document operator starts a redirect. `<<` glued to the end of a word
// (`x<<y`, an arithmetic shift) is left alone: missing one only means its body
// is checked as if it were code, which is the safe side.
const HEREDOC_START_RE = /[\s;&|(\n]/;
// Characters that end a run and are read by stripHeredocs: quotes, escapes, a
// comment, a line break, and every separator or group bracket of the command.
const HEREDOC_SPECIAL_RE = /[<>(){};&|`'"\\#\n]/g;

/** The here-document operator at `from` (`<<`, `<<-`) with its delimiter, or null. */
function heredocAt(s, from) {
  if (s[from] !== '<' || s[from + 1] !== '<' || s[from + 2] === '<') return null;
  if (from > 0 && !HEREDOC_START_RE.test(s[from - 1])) return null;
  let j = from + 2;
  const stripTabs = s[j] === '-';
  if (stripTabs) j++;
  let quoted = false;
  let delimiter = '';
  while (j < s.length) {
    const c = s[j];
    if (c === "'" || c === '"') {
      const close = s.indexOf(c, j + 1);
      if (close === -1) return null;
      quoted = true;
      delimiter += s.slice(j + 1, close);
      j = close + 1;
      continue;
    }
    if (c === '\\') {
      if (j + 1 >= s.length) return null;
      quoted = true;
      delimiter += s[j + 1];
      j += 2;
      continue;
    }
    if (/[\s;&|()<>]/.test(c)) break;
    delimiter += c;
    j++;
  }
  if (!delimiter) return null;
  return { doc: { delimiter, quoted, stripTabs }, end: j };
}

/** What an unquoted here-document body still runs, as words: its `$( )`, backticks and `$VAR`. */
function heredocExpansions(body) {
  let out = '';
  const add = (text) => { out += (out && !/\s$/.test(out) ? ' ' : '') + text; };
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '\\') { i++; continue; }
    if (ch === '`') {
      const end = body.indexOf('`', i + 1);
      const stop = end === -1 ? body.length : end + 1;
      add(body.slice(i, stop));
      i = stop - 1;
      continue;
    }
    if (ch !== '$') continue;
    const n = body[i + 1];
    if (n === '(') {
      let depth = 0;
      let j = i + 1;
      for (; j < body.length; j++) {
        if (body[j] === '(') depth++;
        else if (body[j] === ')' && --depth === 0) { j++; break; }
      }
      add(body.slice(i, j));
      i = j - 1;
    } else if (n === '{') {
      const end = body.indexOf('}', i + 2);
      const stop = end === -1 ? body.length : end + 1;
      add(body.slice(i, stop));
      i = stop - 1;
    } else {
      const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(body.slice(i + 1));
      if (name) { add('$' + name[0]); i += name[0].length; }
    }
  }
  return out;
}

/*
 * Drop the bodies of the pending here-documents from `s`, starting at the line
 * after their operator, and return the index to read on from. `keep` receives
 * what is left of each unquoted body. A delimiter with no closing line makes
 * the shell feed the rest of the input as the body (it is not run), so the rest
 * is dropped too.
 */
function skipHeredocBodies(s, from, pending, keep) {
  let cursor = from;
  for (const doc of pending) {
    const bodyStart = cursor;
    let termStart = -1;
    let pos = cursor;
    for (;;) {
      const nl = s.indexOf('\n', pos);
      const lineEnd = nl === -1 ? s.length : nl;
      let line = s.slice(pos, lineEnd);
      if (doc.stripTabs) line = line.replace(/^\t+/, '');
      if (line.replace(/\r$/, '') === doc.delimiter) { termStart = pos; break; }
      if (nl === -1) break;
      pos = nl + 1;
    }
    const bodyEnd = termStart === -1 ? s.length : termStart;
    if (!doc.quoted) keep(heredocExpansions(s.slice(bodyStart, bodyEnd)));
    if (termStart === -1) return s.length;
    const nl = s.indexOf('\n', termStart);
    cursor = nl === -1 ? s.length : nl + 1;
  }
  return cursor;
}

/**
 * The command with the bodies of its data here-documents removed (see above).
 * A body is kept when its command is not a plain simple command with a known
 * data program: a pipe, a process substitution or an open group (also one opened
 * on an earlier line) makes that command not simple, a command that writes a
 * file and then runs it or that redefines how a name resolves keeps the check,
 * and so does a program that runs code after the here-document. `budget` bounds
 * the work; past it the command is left whole.
 */
function stripHeredocs(cmd, budget) {
  const s = String(cmd);
  if (s.indexOf('<<') === -1) return s;
  const parts = [];
  let outLen = 0;
  const keep = (t) => { if (t) { parts.push(t); outLen += t.length; } };
  let quote = null;
  let pending = [];
  // State of the simple command that holds the operator. A body is data only in
  // a plain simple command: no pipe or process substitution, no group closed
  // before it, and a non-empty known data program.
  let segStart = 0;
  let segProgram; // the program of the segment, computed once
  let segPipe = false;
  let segClose = false;
  let parens = 0; // `(` and `)` open here; a `)` with no `(` is a `case` pattern
  let braces = 0; // `{` and `}` open here; both are kept across lines
  let hasData = false;
  let tailStart = -1; // output length just before the first data operator
  let i = 0;
  let ticks = 0;
  // A separator ends the command: the next one starts after it, plain again.
  const reset = (at) => { segStart = at; segProgram = undefined; segPipe = false; segClose = false; };
  // A pipe, a process substitution or a group after an operator makes its body code.
  const drop = () => { if (pending.length) pending = []; };
  while (i < s.length) {
    if ((++ticks & 4095) === 0 && overBudget(budget, 0)) return s;
    if (quote === "'") {
      const end = s.indexOf("'", i + 1);
      keep(s.slice(i, end === -1 ? s.length : end + 1));
      i = end === -1 ? s.length : end + 1;
      if (end !== -1) quote = null;
      continue;
    }
    if (quote === '"') {
      let j = i;
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      const stop = Math.min(j + 1, s.length);
      keep(s.slice(i, stop));
      i = stop;
      if (j < s.length) quote = null;
      continue;
    }
    HEREDOC_SPECIAL_RE.lastIndex = i;
    const m = HEREDOC_SPECIAL_RE.exec(s);
    if (!m) { keep(s.slice(i)); break; }
    if (m.index > i) { keep(s.slice(i, m.index)); i = m.index; }
    const ch = s[i];
    if (ch === "'" || ch === '"') { quote = ch; keep(ch); i++; continue; }
    if (ch === '\\') { keep(s.slice(i, i + 2)); i += 2; continue; }
    if (ch === '#' && (i === 0 || HEREDOC_START_RE.test(s[i - 1]))) {
      const nl = s.indexOf('\n', i);
      if (nl === -1) { keep(s.slice(i)); break; }
      keep(s.slice(i, nl));
      i = nl;
      continue;
    }
    if (ch === '\n') {
      keep('\n');
      i++;
      if (pending.length) { i = skipHeredocBodies(s, i, pending, keep); pending = []; }
      reset(i);
      continue;
    }
    if (ch === ';') { keep(ch); i++; reset(i); continue; }
    if (ch === '&') {
      // &> and &>> are redirects, as are >& and <& (a file-descriptor copy).
      if (s[i + 1] === '>' || s[i - 1] === '>' || s[i - 1] === '<') { keep(ch); i++; continue; }
      keep(ch); i++;
      if (s[i] === '&') { keep('&'); i++; } // && or the & of |&
      reset(i);
      continue;
    }
    if (ch === '|') {
      if (s[i + 1] === '|') { keep('||'); i += 2; reset(i); continue; } // || separates commands
      segPipe = true; drop(); // | or |&: a pipeline, not a simple command
      keep(ch); i++;
      if (s[i] === '&') { keep('&'); i++; }
      continue;
    }
    // A group or a substitution keeps the check on its bodies. The depth is kept
    // across lines, and each bracket only closes its own kind, so the `)` of a
    // `case` pattern does not close an open `{` group.
    if (ch === '{') { braces++; segClose = true; drop(); keep(ch); i++; continue; }
    if (ch === '}') { if (braces > 0) braces--; segClose = true; drop(); keep(ch); i++; continue; }
    if (ch === ')') { if (parens > 0) parens--; segClose = true; drop(); keep(ch); i++; continue; }
    if (ch === '<') {
      const h = heredocAt(s, i);
      if (h) {
        if (segProgram === undefined) segProgram = heredocConsumer(s.slice(segStart, Math.min(i, segStart + 512)));
        if (parens === 0 && braces === 0 && !segPipe && !segClose && segProgram && HEREDOC_DATA_CMDS.has(segProgram)) {
          if (tailStart === -1) tailStart = outLen;
          hasData = true;
          pending.push(h.doc);
        }
        keep(s.slice(i, h.end));
        i = h.end;
        continue;
      }
      if (s[i + 1] === '(') { segPipe = true; drop(); keep(ch); i++; continue; } // <( process substitution
      keep(ch); i++;
      continue;
    }
    if (ch === '>') {
      if (s[i + 1] === '(') { segPipe = true; drop(); keep(ch); i++; continue; } // >( process substitution
      keep(ch); i++;
      continue;
    }
    // Arithmetic (`$(( ))`, `(( ))`): a `<<` inside it is a shift, not a
    // here-document. The run is read once: closed it is kept whole, and unclosed
    // it is read to the end of its line, so a run of `(` stays linear.
    if (ch === '(' && s[i + 1] === '(') {
      let nesting = 0;
      let j = i;
      for (; j < s.length && s[j] !== '\n'; j++) {
        if ((++ticks & 4095) === 0 && overBudget(budget, 0)) return s;
        if (s[j] === '(') nesting++;
        else if (s[j] === ')' && --nesting === 0) { j++; break; }
      }
      keep(s.slice(i, j));
      i = j;
      segClose = true;
      drop();
      continue;
    }
    if (ch === '(') { parens++; segClose = true; drop(); keep(ch); i++; continue; }
    keep(ch);
    i++;
  }
  const out = parts.join('');
  if (!hasData) return out;
  const tail = out.slice(tailStart);
  // A command that writes a file and then runs it, redefines how a name resolves,
  // or pipes it on a later line, keeps the old check: the body is code that runs.
  if (HEREDOC_RUN_AFTER_RE.test(tail) || HEREDOC_DEFINES_RE.test(out) || runsCodeAfter(tail, writtenFiles(out))) return s;
  return out;
}

/*
 * A here-document whose body a program reads as plain data (`cat > f`, `tee`,
 * `dd`) cannot leak a secret by reading it, so its body is dropped before the
 * command is checked. A body a program runs as code (a shell, an interpreter,
 * apply_patch) still holds a command or a file pattern, so it keeps the check
 * it had. Only the data programs are listed: an unknown program keeps the
 * check, which is the safe side.
 */
const HEREDOC_DATA_CMDS = new Set(['cat', 'tac', 'tee', 'dd', 'tr', 'uniq', 'wc', 'head', 'tail', 'cut', 'paste',
  'join', 'grep', 'egrep', 'fgrep', 'rg', 'diff', 'cmp', 'comm', 'jq', 'base64', 'nl', 'od', 'xxd', 'hexdump',
  'sha256sum', 'sha1sum', 'sha512sum', 'md5sum', 'shasum', 'cksum', 'gzip', 'gunzip', 'zcat', 'bzip2', 'bunzip2',
  'xz', 'unxz', 'zstd', 'fold', 'expand', 'unexpand', 'fmt', 'column', 'rev']);

// `sort --compress-program` and `split --filter` run a program on the data, so
// neither is a plain data program. A command that defines a function or changes
// how a name resolves (`PATH`, `alias`, `hash`, `enable`) can do the same to any
// data program, so no body of it is data either.
const HEREDOC_DEFINES_RE = /(?:^|[^A-Za-z0-9_])(?:function\s+[A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*\{|PATH\s*=|alias\s|hash\s|enable\s)/;

// A pipe or a process substitution that appears after the first data body can
// run that body when a group or a substitution was opened on an earlier line
// (`( case x in a) ... ) | awk '{system($0)}'`), where the walk cannot tell a
// `case` pattern from a group close. A `||` is not a pipe.
const HEREDOC_RUN_AFTER_RE = /(?<!\|)\|&?(?!\|)|>\(|<\(/;

// A redirect operator and its target (`> f`, `2>> f`, `<< EOF`) and the glued
// forms (`>f`, `2>f`, `<<EOF`). Read by runsCodeAfter so a target is not read as
// the command.
const REDIRECT_OP_RE = /^[0-9]*(?:>>?\|?|<<?-?|<>|<&|>&|&>>?|<|>)$/;
const REDIRECT_GLUED_RE = /^[0-9]*(?:>>?|<<?-?|<>|<&|>&|&>>?|<|>)[^<>&\s]+$/;

// Wrappers that turn their input into arguments or commands: their body is code,
// not data, so they are not read through like `sudo` or `env`.
const HEREDOC_RUNS_STDIN = new Set(['xargs', 'parallel']);

/** The program a here-document feeds, read through assignments, reserved words and wrappers (`sudo cat`). */
function heredocConsumer(segment) {
  const words = segment.split(/\s+/).filter(Boolean).map((text) => ({ text }));
  let k = 0;
  while (k < words.length && (ASSIGNMENT_RE.test(words[k].text) || RESERVED_WORDS.has(words[k].text))) {
    const name = programName(words[k].text);
    if (HEREDOC_RUNS_STDIN.has(name)) return name; // xargs turns its input into a command
    k++;
  }
  for (let guard = 0; k < words.length && guard < 16; guard++) {
    const name = programName(words[k].text);
    if (HEREDOC_RUNS_STDIN.has(name)) return name;
    if (!Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) return name;
    k = skipWrapper(words, k, name);
  }
  return k < words.length ? programName(words[k].text) : '';
}

/**
 * The files a command line writes: the target of a `>` or `>>` redirect, the
 * positional arguments of `tee`, and the `of=` of `dd`. Used to keep the body
 * when the same command later runs the file it writes, also by an absolute path.
 */
function writtenFiles(text) {
  const files = new Set();
  const words = text.split(/\s+/).filter(Boolean);
  const unquote = (w) => w.replace(/^["']+|["']+$/g, '');
  for (let k = 0; k < words.length; k++) {
    const w = words[k];
    if (w === '>' || w === '>>' || w === '>|') { if (words[k + 1]) { files.add(unquote(words[k + 1])); k++; } continue; }
    if (/^>>?[^>]/.test(w)) { files.add(unquote(w.replace(/^>>?/, ''))); continue; }
    if (/^of=/.test(w)) files.add(unquote(w.slice(3)));
  }
  const tee = words.indexOf('tee');
  if (tee !== -1) {
    for (let k = tee + 1; k < words.length && !/[;&|]/.test(words[k]); k++) {
      if (!words[k].startsWith('-') && !/^[<>]/.test(words[k])) files.add(unquote(words[k]));
    }
  }
  return files;
}

/**
 * Whether the command runs code: a shell, an interpreter, `source`, a program
 * that turns its input into a command, a path run directly (`./x.sh`), or a
 * command that names a file the same command writes. Used to keep the body of a
 * here-document a command then runs.
 */
function runsCodeAfter(text, targets) {
  // Any word that is a shell, an interpreter or a stdin-to-command wrapper keeps
  // the check, wherever it sits (the safe side).
  for (const token of text.split(/[\s;&|(){}<>`"']+/)) {
    if (!token) continue;
    const name = programName(token);
    if (CODE_CMDS_RE.test(name) || name === 'source' || name === 'eval' || name === '.' || HEREDOC_RUNS_STDIN.has(name)) return true;
    if (token.startsWith('./') || token.startsWith('../')) return true;
  }
  if (!targets || !targets.size) return false;
  // A file the command writes and then runs is named in command position, also
  // behind a wrapper (`nohup x.sh`, `timeout 5 x.sh`, `exec x.sh`, `sudo x.sh`).
  // A redirect and its target are skipped (`cat <<EOF > f`), so the target is not
  // read as the command.
  for (const segment of text.split(/[\n;|&(){}`"']+/)) {
    const words = segment.split(/\s+/).filter(Boolean).map((text) => ({ text }));
    let k = 0;
    for (let guard = 0; k < words.length && guard < 32; guard++) {
      const w = words[k].text;
      if (ASSIGNMENT_RE.test(w)) { k++; continue; }
      if (REDIRECT_OP_RE.test(w)) { k += 2; continue; }
      if (REDIRECT_GLUED_RE.test(w)) { k++; continue; }
      const name = programName(w);
      if (!Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) break;
      k = skipWrapper(words, k, name);
    }
    if (k < words.length && targets.has(words[k].text.replace(/^["']+|["']+$/g, ''))) return true;
  }
  return false;
}

/*
 * zn keeps the API key of `zn-gate connect` and the vault identity in the
 * system keychain, under zn's own service name. A command that asks the
 * keychain for that entry is refused; the same tools stay free for any other
 * entry. The tools: macOS `security find-generic-password` /
 * `find-internet-password`, Linux `secret-tool lookup` / `search`, Windows
 * `cmdkey /list:` and PowerShell `Get-StoredCredential` / CredRead.
 */
const KEYCHAIN_MESSAGE = 'zn: this command would read a zn secret (the API key or the vault key) from the system keychain, which is protected. Ask the user to do it.';
// A command is refused when it holds BOTH a word that reads a keychain AND one of zn's own entry names (or loads
// zn's key code). No wrapper, quoting, interpreter or heredoc has to be understood: the words are enough, and
// searching for the names with rg, grep or git grep (no keychain word) stays allowed.
const KEYCHAIN_WORD_RE = /(?:(?<![A-Za-z0-9_.-])(?:security(?:\.exe)?(?=\s)|secret-tool|cmdkey|vaultcmd|Get-StoredCredential|CredRead|CredEnumerate|keyring|keytar|PasswordVault)(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])(?:getPassword|get_password)(?![A-Za-z0-9_-])|find-(?:generic|internet)-password)/i;
// The patterns below are matched one at a time, with no gap between parts: `security\s[^\n]*dump-keychain` takes time
// proportional to length times the number of candidates, and a bounded gap could be padded past its limit.
const KEYCHAIN_DUMP_RE = /\bdump-keychain\b/i;
const KEYCHAIN_SECURITY_RE = /(?<![A-Za-z0-9_.-])security(?:\.exe)?\s/i;
// zn's own modules, loaded to read the key.
const KEYCHAIN_LIB_LOAD_RE = /(?:require\s*\(|import\s*\(|\bimport\s|\bfrom\s)/;
// zn-gate's own client modules count only by their full path (node_modules, a global install or packages/zn-gate): a
// project's own lib/client is no business of ours. A relative ./lib/client inside zn-gate itself is not covered.
// Matching ignores case (macOS and Windows load ZN-GATE/LIB/CLIENT) and drops `/./` segments first.
const KEYCHAIN_LIB_NAME_RE = /(?:cloud-key(?![A-Za-z0-9_-])|vault[\\/]+keychain|zn-gate(?:@[A-Za-z0-9._+-]*){0,6}(?:[\\/]+[0-9][A-Za-z0-9._+-]*)?[\\/]+lib[\\/]+(?:vault[\\/]+)?client(?![A-Za-z0-9_-]))/i;
const KEYCHAIN_DOT_RE = /[\\/]\.(?=[\\/])/g;
// A name written with escapes (\x2f, \x2F, \u{2f}, \057) is the same name once the shell or the interpreter decodes
// it, so the name is also looked for in decoded copies. The decoded copies only add matches. One pass, no backtracking.
const KEYCHAIN_ESC_RE = /\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|u\{0*([0-9A-Fa-f]{1,6})\}|([0-7]{1,3}))/g;
// bash $'...', printf and echo -e also take \x with 1-2 digits, \u with 1-4, \U with 1-8 and \0nnn.
const KEYCHAIN_SH_ESC_RE = /\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|0?([0-7]{1,3}))/g;
function keychainUnescape(t, re = KEYCHAIN_ESC_RE) {
  return t.replace(re, (m, x, u, b, o) => {
    const cp = o !== undefined ? parseInt(o, 8) : parseInt(x || u || b, 16);
    return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
  });
}
// The shell drops quotes and line continuations before the interpreter decodes, so an escape split by them counts too.
const KEYCHAIN_SHELL_JOIN_RE = /\\\r?\n|['"]/g;
// A name that merely ends in zn-gate/lib/client (acme-zn-gate/lib/client) is refused on purpose: no left boundary, so a
// trick that leaves a letter before the name cannot get past the rule.
// A name built in the command is the same name: a `+` or `.concat(` between two quoted pieces ('zn-' + 'gate/lib/client'),
// and a `,` between two quoted pieces in path.join('zn-gate', 'lib', 'client') or ['zn-gate', 'lib', 'client'].join('/')
// (read as a separator, and also as nothing for .join('')). Any whitespace, line break, line continuation or escaped quote
// may sit between the pieces, also after the shell decodes \x27. A Bun or Deno cache folder with a version is the same
// module. Each pattern is anchored on a quote, so it runs in linear time.
// Not covered, on purpose: a comment or parentheses between the pieces, `${"..."}` interpolation, a name assembled from
// variables or with String.fromCharCode, a URL-encoded name (%2D; require does not decode it), fullwidth look-alike
// letters (require does not fold them) and Windows 8.3 short names. This is a barrier, not a boundary.
const KEYCHAIN_CONCAT_RE = /\\?['"`][\s\\]*(?:\+|\.concat\()[\s\\]*['"`]/g;
const KEYCHAIN_LIST_RE = /\\?['"`][\s\\]*,[\s\\]*['"`]/g;
const keychainLibName = (t) => {
  const sh = keychainUnescape(t, KEYCHAIN_SH_ESC_RE);
  const joins = [];
  for (const b of sh === t ? [t] : [t, sh]) {
    const c = b.replace(KEYCHAIN_CONCAT_RE, '');
    for (const x of [c.replace(KEYCHAIN_LIST_RE, '/'), c.replace(KEYCHAIN_LIST_RE, '')]) if (x !== t && !joins.includes(x)) joins.push(x);
  }
  const out = [t];
  for (const u of [t, ...joins]) {
    const j = u.replace(KEYCHAIN_SHELL_JOIN_RE, '');
    out.push(keychainUnescape(j), keychainUnescape(j, KEYCHAIN_SH_ESC_RE));
  }
  out.push(...joins);
  return out.some((x) => KEYCHAIN_LIB_NAME_RE.test(x.replace(KEYCHAIN_DOT_RE, '')));
};
const KEYCHAIN_LIB_USE_RE = /(?:loadStoredKey|resolveApiKey|\b_native\b|CLOUD_SLOT|loadIdentity|storeIdentity|\banalyze\b|\bisCloudEnabled\b)/;

/*
 * A single simple command that only writes or searches text: `git commit|grep|log|show`, `echo`, `printf`. Such a
 * command never reads the keychain, so a commit message or a search pattern may name zn's entries. Anything with a
 * second command, a pipe, a substitution or a newline is not exempt (the words are then checked as usual), and
 * neither is a git command that can run another program (-c, aliases, --open-files-in-pager, --exec).
 */
const TEXT_ONLY_GIT = new Set(['commit', 'grep', 'log', 'show']);
function textOnlyCommand(text) {
  if (/[;&|\n\r`]|\$\(|<\(|>\(/.test(text)) return false;
  const toks = text.trim().split(/\s+/).map((x) => x.replace(/^['"]+|['"]+$/g, ''));
  let i = 0;
  while (i < toks.length && (/^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(toks[i]) || ['env', 'command', 'nohup', 'time'].includes(programBase(toks[i])))) i++;
  const prog = programBase(toks[i]);
  if (prog === 'echo' || prog === 'printf') return true;
  if (prog !== 'git') return false;
  i++;
  while (i < toks.length && (toks[i] === '--no-pager' || (toks[i] === '-C' && toks[i + 1] !== undefined))) i += toks[i] === '-C' ? 2 : 1;
  if (!TEXT_ONLY_GIT.has(toks[i])) return false;
  return !toks.slice(i + 1).some((x) => /^(?:-O|--open-files-in-pager|--exec|--ext-diff|--textconv|-c)(?:=|$)/.test(x) || /^-O./.test(x));
}

function programBase(word) {
  return String(word || '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
}

function keychainQuery(cmd, env) {
  const text = String(cmd || '');
  if (text.length > SHELL_SCAN_CAP) return false;
  if (textOnlyCommand(text)) return false;
  // zn's entries can be picked by service, account or label.
  const names = ['zn-vault', 'zn-cloud', 'cloud-api-key', 'age-identity', 'zn-gate-cloud-api-key', 'zn-vault-identity', 'zn vault identity', 'zn-gate cloud API key'];
  const custom = env && env.ZN_KEYCHAIN_SERVICE;
  if (typeof custom === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(custom) && !names.includes(custom)) names.push(custom);
  const named = (t) => names.some((n) => new RegExp('(?<![A-Za-z0-9._-])' + n.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&') + '(?![A-Za-z0-9._-])', 'i').test(t));
  // Quotes, backslashes and backticks inside a name do not change what the tool sees.
  for (const t of [text, text.replace(/['"`\\^]/g, '')]) {
    // Dumping the keychain would include zn's entries whatever name is given.
    if (KEYCHAIN_DUMP_RE.test(t) && KEYCHAIN_SECURITY_RE.test(t)) return true;
    if (KEYCHAIN_WORD_RE.test(t) && named(t)) return true;
    if (keychainLibName(t) && KEYCHAIN_LIB_LOAD_RE.test(t) && KEYCHAIN_LIB_USE_RE.test(t)) return true;
  }
  return false;
}

/**
 * A deny message, or null. With `opts.instructionNotice` (an object the caller owns), a command that is allowed but writes
 * an agent memory or instruction file leaves the notice from instructionWriteNotice in `opts.instructionNotice.hit`.
 */
function bashDenial(cmd, opts = {}) {
  return withLookups(() => forCommand(() => bashDenialNow(cmd, opts)));
}

function bashDenialNow(cmd, given) {
  const opts = { ...given, endsInSuffix: endsInSuffix(cmd, given) };
  let found = bashDenialOf(cmd, opts) || levelDenial(cmd, opts);
  // A substitution zn cannot work out is judged last, so a command that is refused for another reason keeps that message.
  if (!found && /\$\(|`/.test(String(cmd || ''))) {
    found = suspectSubstitutionDenial(stripHeredocs(String(cmd), { until: Date.now() + CHECK_BUDGET_MS, disk: CHECK_BUDGET_DISK }));
  }
  const deny = shellPatchMessage(cmd, found, opts);
  const note = opts.instructionNotice;
  if (!deny && note && !note.hit) note.hit = instructionWriteInPatch(cmd, opts);
  return deny;
}

/* A path the command does not spell out ({}, $f) with .. after it: read again with that path at each depth (lib/hooks/level-readings.js). */
function levelDenial(cmd, opts) {
  if (typeof cmd !== 'string' || !/[$`{%]|xargs|~[\w+-]/.test(cmd) || cmd.length > SHELL_SCAN_CAP) return null;
  const until = Date.now() + CHECK_BUDGET_MS / 2;
  let text = stripHeredocs(cmd, { until, disk: CHECK_BUDGET_DISK });
  if (/\$['"]/.test(text)) text = decodeAnsiC(text);
  if (text.includes('\\\n') || text.includes('\\\r\n')) text = text.replace(/\\\r?\n/g, '');
  text = text.replace(/\$\( {0,9}\)|``/g, '');
  const env = opts.env || process.env;
  const home = opts.home || os.homedir();
  const renamed = plainFolders(text, home);
  // A=$PWD after a cd is the folder of that moment, which zn does not know where $A is used.
  const assigned = renamed === text ? text : text.replace(/\$(?:PWD\b|\{PWD\})|=~\+/g, (m) => (m[0] === '=' ? '=$(pwd)' : '$(pwd)'));
  const again = renamed === text ? [] : [renamed];
  text = renamed;
  const set = /[A-Za-z0-9_]=/.test(text) ? shellAssignments(assigned, opts).env || {} : {};
  // UP=../..; cat $f/$UP/x: the .. of a variable the command sets are written out.
  if (/=[^\s;|&]*\.\./.test(text)) {
    text = text.replace(/\$(?:\{(\w+)\}|(\w+))/g, (as, a, b) => (String(set[a || b] || '').includes('..') ? set[a || b] : as));
  }
  // A variable has a known value when the command sets it once to plain text, or leaves the one it has: every other mention of it could be a loop
  // or a read, which fill it with something zn does not know.
  const values = new Map();
  const stateOf = (name) => {
    if (!values.has(name)) {
      if (values.size >= 100) return 'filled';
      const named = text.match(new RegExp('(?<![\\w${.-])' + name + '(?![\\w-])|\\$\\{' + name + ':?=|-v' + name + '(?![\\w-])', 'g'));
      const plain = named && named.length === 1 && Object.hasOwn(set, name) && !/[$`]/.test(String(set[name]));
      values.set(name, named ? (plain ? 'known' : 'filled') : env[name] ? 'known' : 'unset');
    }
    return values.get(name);
  };
  const known = (name) => stateOf(name) === 'known';
  const filled = (name) => !/^\d/.test(name) && stateOf(name) === 'filled';
  const readings = levelReadings(text, { home, cwd: path.resolve(opts.cwd || process.cwd()), known, filled });
  if (!readings) return TOO_MANY_MESSAGE;
  for (const reading of [...again, ...readings]) {
    if (Date.now() > until) return TOO_SLOW_MESSAGE;
    const deny = bashDenialOf(reading, { ...opts, budget: undefined, instructionNotice: undefined });
    if (deny) return deny;
  }
  return null;
}

/* find ROOT ... -delete / -exec ...: a find that deletes, started at the home folder or above it, whose expression names
   zn's vault or an agent's plugin folders or state. The deny message, or null. */
const FIND_PROTECTED_NAME_RE = /^\.?(?:zn|gemini|zcode|claude|codex|cursor|agents)$|^(?:plugins|antigravity-cli|cli|config|installed_plugins\.json|known_marketplaces\.json|config\.json)$/i;
function findDeleteDenial(words, opts) {
  const ctx = opts.ctx || contextOf(opts);
  const home = opts.home || os.homedir();
  const env = opts.env || process.env;
  const cwd = path.resolve(opts.cwd || process.cwd());
  const homes = (ctx.agent && ctx.agent.homes) || [keyOf(slash(path.resolve(home)))];
  const bySeq = new Map();
  for (const w of words) {
    if (!bySeq.has(w.seq)) bySeq.set(w.seq, []);
    bySeq.get(w.seq).push(w);
  }
  for (const ws of bySeq.values()) {
    const texts = ws.map((w) => w.text.replace(/^["']|["']$/g, ''));
    const at = texts.findIndex((x) => /^find(?:\.exe)?$/i.test(path.basename(x)));
    if (at < 0) continue;
    const rest = texts.slice(at + 1);
    if (!rest.some((x) => /^-(?:delete|exec|execdir|ok|okdir)$/.test(x))) continue;
    const named = rest.some((x) => FIND_PROTECTED_NAME_RE.test(x.replace(/[*?[\]]/g, '').replace(/^\//, '')));
    if (!named) continue;
    for (const r of rest) {
      if (r.startsWith('-') || r === '(' || r === '!') break;
      const roots = placesOf(expandEnv(expandHome(r, home), env).text, cwd).map((p) => keyOf(slash(p)));
      if (/[$`]/.test(r) || roots.some((root) => homes.some((h) => h === root || h.startsWith(root.endsWith('/') ? root : root + '/')))) {
        return 'zn: this find deletes files under ' + r + ', which holds zn\'s vault (~/.zn) or an agent\'s plugins, and the ' +
          'names it matches include them, so it was blocked: an agent may not change how zn and its hooks run. Ask the user to make this change.';
      }
    }
  }
  return null;
}

/* find START ... with -delete, -exec or its names sent to another command (| xargs rm, a loop, rm $(find ...)), when the files it
   can match include zn's own: the vault, the settings or the audit log. lib/hooks/find-reach.js works out what it matches. */
const PRINTS_HOME_RE = /(?:^|[\s"'])~\/?(?=$|[\s"';&|])|\bHOME\b|^\s*cd\s*(?:$|[;&])/;
const PATH_PRINTER_RE = /^\s*(dirname|realpath|readlink)(?=\s)[^;&|]*?\s~\//;
/* The folder a substitution prints, when zn can tell: the home folder, or $(dirname ~/x), $(realpath ~/x). Null when it cannot.
   A form of those three that is not one plain path under ~/ counts as the home folder. */
function printedFolder(cmd) {
  if (PRINTS_HOME_RE.test(cmd)) return '~';
  const m = PATH_PRINTER_RE.exec(cmd);
  if (!m) return null;
  const one = /^\s*\w+\s+(?:-\w+\s+)?(?:--\s+)?~\/([^\s"'$`*?[\]{}\\<>]*)\s*$/.exec(cmd);
  if (!one) return '~';
  const named = one[1].replace(/\/+$/, '');
  if (m[1] !== 'dirname') return named ? '~/' + named : '~';
  if (!named) return '~/..';
  return named.includes('/') ? '~/' + named.replace(/\/+[^/]*$/, '') : '~';
}
const LOOP_WORD_RE = /(?:^|[\s;&|(])(?:while|for|until|mapfile|readarray)(?=\s)/;
/** One word as the shell reads it, without its quotes; null when a quote is left open or it is not one plain word. */
function unquoted(word) {
  let out = '';
  let open = '';
  for (let i = 0; i < word.length; i++) {
    const c = word[i];
    if (c === '\\' && open !== "'") {
      const next = word[++i];
      if (next === undefined) return null;
      if (next === '\n') continue;
      out += open && !/["\\$`]/.test(next) ? c + next : next;
    } else if (open) {
      if (c === open) open = ''; else out += c;
    } else if (c === '"' || c === "'") open = c;
    else out += c;
  }
  return open || !/^[\w./~+-]*$/.test(out) ? null : out;
}

/** fi"nd", 'f'in"d" and /usr/bin/f\ind are the word find to the shell: such a word is written plainly. */
function plainFindWord(text) {
  if (!/["'\\]/.test(text)) return text;
  let out = '';
  let done = 0;
  for (const m of text.matchAll(/f["'\\\n]*i["'\\\n]*n["'\\\n]*d(?![\w.-])|b["'\\\n]*f["'\\\n]*s(?![\w.-])/gi)) {
    const stop = m.index + m[0].length;
    let to = stop;
    while (to < text.length && to - stop < 8 && /["']/.test(text[to])) to++;
    let quoted = m.index;
    while (quoted > done && m.index - quoted < 8 && /["'\\]/.test(text[quoted - 1])) quoted--;
    let word = m.index;
    while (word > done && m.index - word < 200 && !/[\s;&|()`<>]/.test(text[word - 1])) word--;
    // The whole word first; then less of it: in sh -c "f''ind ~" the first quote belongs to the text around it.
    for (const [a, b] of [[word, to], [quoted, to], [word, stop], [quoted, stop], [m.index, stop]]) {
      const piece = text.slice(a, b);
      if (a < done || !/["'\\]/.test(piece)) continue;
      const plain = unquoted(piece);
      if (plain === null || !findReach().FIND_PROGRAM_RE.test(plain.split('/').pop())) continue;
      out += text.slice(done, a) + plain;
      done = b;
      break;
    }
  }
  return out + text.slice(done);
}

function findZnFilesDenial(words, text, opts) {
  // $'/home/x' is a plain word to the shell.
  const spelled = plainFindWord(/\$['"]/.test(text) ? decodeAnsiC(text) : text);
  return /find|bfs/i.test(spelled) ? findInZnFolders(words, text, spelled, opts) : null;
}

function findInZnFolders(words, text, spelled, opts) {
  const { FIND_PROGRAM_RE, reachOf, commandKind, runsItsInput, printedGoesTo, shadowOf, globMatch, newWork } = findReach();
  if (spelled !== text) { text = spelled; words = allWords(text, false); }
  const ctx = opts.ctx || contextOf(opts);
  const home = opts.home || os.homedir();
  const env = opts.env || process.env;
  const cwd = path.resolve(opts.cwd || process.cwd());
  // On Windows the root of a drive is kept as C:, which Windows itself reads as the current folder of that drive: rooted() gives C:/ back.
  const DRIVE_RE = /^[A-Za-z]:$/;
  const clean = (d) => (DRIVE_RE.test(d) ? d : slash(path.resolve(d)).replace(/(.)\/$/, '$1'));
  const rooted = (d) => (DRIVE_RE.test(d) ? d + '/' : d);
  // Where a path leads when links are followed. A path that is not there is taken as written.
  const realDirOf = (dir) => { const real = realOf(rooted(dir), fs.realpathSync.native); return real === null ? dir : real; };
  // zn's folder as written and where it really is: the home folder, or ~/.zn itself, may be a link.
  const folders = [...new Set([path.join(home, '.zn'), path.join(realDirOf(home), '.zn'), ...(ctx.znHome ? [ctx.znHome] : [])].flatMap((f) => [clean(f), clean(realDirOf(f))]))];
  const bases = opts.findBases || opts.cdBases || { dirs: [], unknown: false };
  // Variables set from a command that prints a folder zn can tell: X=$(echo ~), X=$(dirname ~/x).
  let homeVarsSet = null;
  const homeVars = () => {
    if (!homeVarsSet) {
      homeVarsSet = new Map();
      for (const m of text.slice(0, 100000).matchAll(ASSIGN_WORD_RE)) {
        const v = /^"?(?:\$\(([^()]*)\)|`([^`]*)`)"?$/.exec(m[2]);
        const printed = v && printedFolder(v[1] || v[2] || '');
        // Set twice: the one nearest to the home folder counts.
        if (printed && (!homeVarsSet.has(m[1]) || printed.length < homeVarsSet.get(m[1]).length)) homeVarsSet.set(m[1], printed);
      }
    }
    return homeVarsSet;
  };
  // The values of a loop variable over paths written out: for d in ~ /srv; do find "$d" ...
  let loopVars = null;
  const loopValues = (name) => {
    if (!loopVars) {
      loopVars = new Map();
      for (const m of text.slice(0, 100000).matchAll(/(?:^|[\s;&|({])for\s+([A-Za-z_]\w{0,63})\s+in\s([^;\n]{0,2000})/g)) {
        loopVars.set(m[1], [...(loopVars.get(m[1]) || []), ...m[2].split(/\s+/).map((w) => w.replace(/["']/g, '')).filter((w) => w && !/[*?[`(]/.test(w))].slice(0, 64));
      }
    }
    return loopVars.get(name);
  };
  // cd /proc/self/cwd/..: read before the .. is taken away, because the link leads elsewhere.
  const linked = /\/proc\//.test(text);
  let linkDirs = null;
  const linkedFolders = () => {
    if (!linkDirs) {
      linkDirs = [];
      for (const m of text.slice(0, 100000).matchAll(/(?:^|[\s;&|({])(?:cd|pushd)\s+(?:-\S+\s+)?["']?(\/proc\/[^\s;&|(){}"']+)/g)) { const p = behindLinks(m[1]); if (p) linkDirs.push(p); if (linkDirs.length > 64) break; }
    }
    return linkDirs;
  };
  // The folder that sudo -D or env -C enters before the find.
  let entered = null;
  const place = (word, work) => {
    const v = /^\$\{?([A-Za-z_]\w*)\}?(?=$|[\\/])/.exec(word);
    const values = v && loopValues(v[1]);
    if (!values || !values.length) {
      // ~name: this home folder, as the recursive delete rule reads it, and also the one beside it (~root/../home/me).
      const user = /^~([A-Za-z_][\w.-]*)(?=[\\/])/.exec(word);
      if (!user) return placeOne(word, work);
      const rest = word.slice(user[0].length);
      const at = ['~', slash(path.join(path.dirname(home), user[1])), ...(user[1] === 'root' ? ['/root'] : [])].map((x) => placeOne(x + rest, work)).filter(Boolean);
      return at.length ? { typed: at[0].typed, dirs: [...new Set(at.flatMap((x) => x.dirs))] } : null;
    }
    const at = values.map((x) => placeOne(x + word.slice(v[0].length), work)).filter(Boolean);
    return at.length ? { typed: at[0].typed, dirs: [...new Set(at.flatMap((x) => x.dirs))] } : null;
  };
  // The links of a process, also one behind another: its root folder and its working folder. Null for the working folder of another process.
  const PROC_LINK_RE = /^\/proc\/(self|thread-self|\d+|\$\$|\$\{?(?:PPID|BASHPID|\$)\}?)(?:\/task\/\d+)?\/(root|cwd)(?=\/|$)/;
  const behindLinks = (p) => {
    for (let n = 0; n < 40; n++) {
      const m = PROC_LINK_RE.exec(p);
      if (!m) return p;
      if (m[2] === 'cwd' && (/^\d/.test(m[1]) || /PPID/.test(m[1]))) return null;
      p = m[2] === 'root' ? (p.slice(m[0].length) || '/') : (p.slice(m[0].length) ? cwd + p.slice(m[0].length) : cwd);
      p = p.replace(/^\/{2,}/, '/');
    }
    return null;
  };
  const linkLists = new Map();
  const linksIn = (dir) => {
    if (!linkLists.has(dir)) {
      let names = [];
      if (require('../broker/files').leadsFar(rooted(dir)) === null) try { names = fs.readdirSync(rooted(dir), { withFileTypes: true }).slice(0, 5000).filter((e) => e.isSymbolicLink()).map((e) => e.name); } catch (_) { /* not there */ }
      linkLists.set(dir, names);
    }
    return linkLists.get(dir);
  };
  const placeOne = (word, work) => {
    let from = word;
    // The working folder by its variable, and a value printed by a command that prints the home folder.
    from = from.replace(/^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)(?=$|[\\/])/, '.');
    from = from.replace(/^\$\{?([A-Za-z_]\w*)\}?(?=$|[\\/])/, (m, v) => homeVars().get(v) || m);
    from = from.replace(/^(?:\$\(([^()]*)\)|`([^`]*)`)(?=$|[\\/])/, (m, a, b) => printedFolder(a || b || '') || m);
    // ~name is a home folder: the recursive delete rule reads it the same way.
    from = from.replace(/^~[A-Za-z_][\w.-]*(?=$|[\\/])/, '~');
    let typed = slash(expandEnv(expandHome(from, home), env).text);
    typed = behindLinks(typed);
    if (typed === null) return null;
    if (/[$`]/.test(typed) || /^~/.test(typed) || (opts.unknownVars && opts.unknownVars.size && /\$/.test(from))) return null;
    const relative = !path.isAbsolute(typed) && !/^[A-Za-z]:/.test(typed);
    if (relative && bases.unknown) return null;
    // On Windows /c/Users/me, /cygdrive/c/... and /mnt/c/... are C:/Users/me: read as written and as the drive.
    const drive = winSpelled(typed, opts);
    if (drive.unresolved) return null;
    const forms = [...new Set([typed, slash(drive.text)])];
    const dirs = (relative ? [cwd, ...bases.dirs.map((b) => behindLinks(slash(b)) || b), ...(entered ? entered.dirs : []), ...(linked ? linkedFolders() : [])] : [cwd]).flatMap((b) => forms.map((t) => clean(path.resolve(rooted(b), t))));
    if (!/[*?[{]/.test(typed)) {
      // Where links lead: up/ with up -> .. is the folder above. A link that find itself would not follow counts too.
      const real = new Set(dirs);
      const from = relative ? [cwd, ...bases.dirs] : [cwd];
      for (const d of dirs) real.add(realDirOf(d));
      if (/(?:^|\/)\.\.(?:\/|$)/.test(typed)) for (const b of from) { const d = physicalDotDot(typed, b); if (d) real.add(realDirOf(d)); }
      return { typed, dirs: [...real].map((d) => clean(d)) };
    }
    // The links a wildcard can name: u[p]/ with up -> .. is the folder above. One folder is listed, for its links only.
    for (let n = 0; n < dirs.length && n < 64; n++) {
      const cut = dirs[n].search(/[*?[{]/);
      if (cut < 0) continue;
      const from = dirs[n].lastIndexOf('/', cut);
      const [name, ...rest] = dirs[n].slice(from + 1).split('/');
      const parent = dirs[n].slice(0, from) || '/';
      const real = clean(realDirOf(parent));
      const under = (d) => { const full = clean([d, ...rest].join('/')); if (!dirs.includes(full)) dirs.push(full); };
      if (real !== parent && !dirs.includes(clean(real + '/' + [name, ...rest].join('/')))) dirs.push(clean(real + '/' + [name, ...rest].join('/')));
      for (const link of linksIn(parent)) if (/\{/.test(name) || globMatch(name, link, true, work)) under(clean(realDirOf(path.join(rooted(parent), link))));
    }
    // A starting point with a wildcard: each folder above (or at) zn's that it can name.
    const at = new Set();
    for (const f of folders) {
      const steps = f.split('/');
      for (let n = 1; n <= steps.length; n++) {
        const dir = steps.slice(0, n).join('/') || '/';
        if (dirs.some((d) => /\{/.test(d) || (d.split('/').length === dir.split('/').length && globMatch(d, dir, true, work)))) at.add(dir);
      }
    }
    return { typed, dirs: [...at] };
  };
  // The simple commands, each with the command a substitution hands its output to (rm $(find ...), rm "$(find ...)").
  const all = [];
  const owner = new Map();
  const split = (ws, from) => {
    const segments = new Map();
    for (const w of ws) {
      if (!segments.has(w.seq)) segments.set(w.seq, []);
      segments.get(w.seq).push(w.text);
    }
    let last = null;
    for (const seg of segments.values()) {
      all.push(seg);
      if (from) owner.set(seg, from);
      // bash <(find ...): the redirection sign is gone and an empty word is left in its place.
      else if (last && (/[$<>]$/.test(last[last.length - 1]) || (last[last.length - 1] === '' && /[<>]\(/.test(text)))) owner.set(seg, last);
      last = seg;
      for (const x of from ? [] : seg) {
        const m = /(?:\$\(|`)([\s\S]*)/.exec(x);
        if (m && /\s/.test(m[1]) && /find|bfs/i.test(m[1])) split(allWords(m[1].replace(/[)`]+$/, ''), false), seg);
      }
    }
  };
  split(words, null);
  const shadow = shadowOf(text);
  // Who can take the names a find prints, worked out once for the whole command.
  let takers = null;
  const takersOf = () => {
    if (takers) return takers;
    takers = { xargs: -1, shell: -1, loops: [] };
    const loop = LOOP_WORD_RE.test(text);
    all.forEach((x, n) => {
      const at = x.findIndex((y) => /^(?:xargs|parallel)$/i.test(programBase(y)));
      if (at >= 0 && commandKind(x.slice(at)) === 'change') takers.xargs = n;
      if (runsItsInput(x)) takers.shell = n;
      if (loop && takers.loops.length < 2 && x.some((y) => /\$/.test(y)) && commandKind(x) === 'change') takers.loops.push(x);
    });
    return takers;
  };
  // Where the names each find prints end up, in the order of the text; when the two readings differ, the worst of them counts.
  let ends = null;
  let anyEnd = null;
  const endOf = (nth, total) => {
    if (!ends) ends = printedGoesTo(text, shadow);
    if (ends.length === total) return ends[nth];
    if (anyEnd) return anyEnd;
    const worst = ['change', 'read'].find((e) => ends.some((x) => x.effect === e)) || null;
    let blind;
    return anyEnd = { effect: worst, words: null, here: ends.some((x) => x.here), nested: ends.flatMap((x) => x.nested), unread: (known) => (blind === undefined ? (blind = ends.map((x) => x.unread(known)).sort().find(Boolean) || null) : blind) };
  };
  const isFind = (seg) => seg.findIndex((x) => FIND_PROGRAM_RE.test(x.replace(/^(?:[<>$]?\(|`)+/, '').split(/[\\/]/).pop()));
  const total = all.filter((seg) => isFind(seg) >= 0).length;
  let nth = -1;
  const work = opts.budget ? (opts.budget.find = opts.budget.find || newWork()) : newWork();
  for (let n = 0; n < all.length; n++) {
    const seg = all[n];
    const at = isFind(seg);
    if (at < 0) continue;
    nth++;
    const inside = /^(?:[<>$]?\(|`)/.test(seg[at]);
    const expr = seg.slice(at + 1);
    // The bracket or backtick that closes $(find ...) stays on its last word.
    if (inside && expr.length) expr[expr.length - 1] = expr[expr.length - 1].replace(/[)`]+$/, '');
    if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
    // find $(echo ~) -delete: the shell words stop at the substitution, so the command is read whole.
    const whole = /[$`]/.test(text) && expr.some((x) => /^[$`]/.test(x)) ? endOf(nth, total) : null;
    if (whole && !whole.words) whole.words = expr.filter(Boolean);
    entered = null;
    for (let k = 0; k < at; k++) {
      const m = /^(?:-[DC]|--chdir)(?:=?(.*))$/.exec(seg[k]);
      if (m && seg.slice(0, k).some((x) => /^(?:sudo|env|doas)$/.test(programBase(x)))) entered = place(m[1] || seg[k + 1] || '', work) || entered;
    }
    let blind = null;
    let how = null;
    const known = (root) => place(root, work) !== null;
    const finds = [{ words: (whole && whole.words) || expr.filter(Boolean), unread: () => endOf(nth, total).unread(known), here: () => endOf(nth, total).here }];
    // find ... -exec find ...: each find it runs is judged on its own.
    if (expr.some((x) => /^-(?:exec|ok)dir$/.test(x)) || (expr.some((x) => /^-(?:exec|ok)$/.test(x)) && expr.some((x) => FIND_PROGRAM_RE.test(x.split(/[\\/]/).pop())))) {
      for (const x of endOf(nth, total).nested) {
        if (x.runs !== undefined) {
          // find ~/app -execdir rm -r .zn: read as the same command run in the folder above ~/app, and in the folders below when it goes up with ..
          const dirsOf = (f) => (place(f, work) || { dirs: [] }).dirs;
          const ups = upsOf(x.runs);
          const below = ups ? [...new Set(x.folders.map((f) => holder(f).folder))].flatMap(dirsOf).flatMap((d) => foldersDown(d, ups)) : [];
          const dirs = [...new Set([...x.folders.flatMap(dirsOf), ...below])].filter((d) => d !== clean(cwd));
          if (dirs.length > 64 || (opts.execdirDepth || 0) > 2) { how = 'delete or change'; blind = 'text'; break; }
          for (const dir of dirs) {
            if (overBudget(opts.budget, 5)) return TOO_SLOW_MESSAGE;
            const deny = bashDenialText(x.runs, { home: opts.home, env: opts.env, cwd: rooted(dir), execdirDepth: (opts.execdirDepth || 0) + 1 });
            if (deny) return deny;
          }
          continue;
        }
        if (x.lost) { how = 'delete or change'; blind = 'text'; break; }
        finds.push({ words: x.words, standIn: x.standIn, unread: () => x.unread(known), here: () => x.here });
      }
    }
    for (const find of finds) {
      if (how) break;
      let read;
      const hit = reachOf(find.words, { place, folders, standIn: find.standIn, key: (f) => keyOf(f), work, shadow, unread: () => (read === undefined ? (blind = read = find.unread()) : read), here: find.here });
      if (!hit) continue;
      if (hit.slow) return TOO_SLOW_MESSAGE;
      how = hit.change ? 'delete or change' : (hit.read ? 'read' : null);
      if (!how && hit.print) {
        const by = takersOf();
        // Through a pipe, or for a named file from a list too: xargs rm < <(find ...).
        const piped = by.xargs >= 0 && (hit.printNamed || (text.includes('|') && by.xargs > n));
        // What it prints is run: find ... -printf 'rm %p' | sh, eval "$(find ...)".
        const run = hit.printNamed && ((text.includes('|') && by.shell > n) || runsItsInput(inside ? seg.slice(0, at) : owner.get(seg) || []));
        let taker = inside ? seg.slice(0, at) : owner.get(seg);
        // xargs -a <(find ...) rm: the command comes after the list.
        if (taker && !inside && taker.some((y) => /^(?:xargs|parallel)$/i.test(programBase(y)))) taker = [...taker, ...(all[n + 1] || [])].filter(Boolean);
        const substituted = hit.printNamed && taker && commandKind(taker) === 'change';
        const looped = hit.printNamed && by.loops.some((x) => x !== seg);
        if (piped || run || substituted || looped) how = 'delete or change';
        if (!how) {
          const end = endOf(nth, total).effect;
          if (end === 'change') how = 'delete or change';
          else if ((end && hit.printKey) || (end === 'folder' && hit.printKeyFolder) || (end === 'inside' && hit.printFolder)) how = 'read';
        }
      }
    }
    if (how) {
      return 'zn: this find can ' + how + ' files in zn\'s own folder (~/.zn: the vault, the settings and the audit log), so it was blocked. ' +
        'Start it in the project folder, name the files it should match, or leave that folder out with -not -path "*/.zn/*" before the action. If those files must change, ask the user to do it.' +
        (blind ? ' zn could not read every word of this find: write its tests and its action out, without variables, brace lists or backslashes.' : '');
    }
  }
  return null;
}

/* NAME=value words of the command (also after export, set or declare), with ~ and the variables already known
   expanded, as an environment overlay: {NAME: value} or null. A name set twice keeps its first value; the cases a
   later value would matter are covered by the targets check (protectedElsewhere). */
const ASSIGN_WORD_RE = /(?:^|[\s;&|(){}])(?:(?:export|declare|typeset|local|readonly)\s+(?:-\w+\s+)*)?([A-Za-z_][A-Za-z0-9_]{0,63})=("[^"]*"|'[^']*'|(?:\$\([^)]*\)|`[^`]*`|[^\s;&|()<>`])*)/g;
function shellAssignments(cmd, opts) {
  const home = opts.home || os.homedir();
  const env = opts.env || process.env;
  const out = {};
  const unknown = new Set();
  let n = 0;
  let capped = false;
  for (const m of String(cmd).matchAll(ASSIGN_WORD_RE)) {
    const name = m[1];
    // Past the cap the names are not worked out: they are unknown, and the command is refused (see capped), never silently trusted.
    if (++n > 64) { unknown.add(name); capped = true; continue; }
    // A name set twice may hold either value when it is used: zn does not know which.
    if (name in out || unknown.has(name)) { delete out[name]; unknown.add(name); continue; }
    let v = m[2];
    if (/^(["']).*\1$/s.test(v)) v = v.slice(1, -1);
    // The output of a command, or a variable zn cannot resolve, may be the home folder.
    if (/\$\(|`/.test(v)) { unknown.add(name); continue; }
    v = expandEnv(expandHome(v, home), { ...env, ...out }).text;
    if (/\$\{?[A-Za-z_]|%[A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?%|![A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?!/.test(v)) { unknown.add(name); continue; }
    out[name] = v;
  }
  // printf -v NAME FORMAT ARGS sets NAME to what printf prints: worked out like a substitution, or unknown when it holds anything else.
  for (const m of String(cmd).matchAll(PRINTF_V_RE)) {
    const name = m[2];
    if (++n > 64) { unknown.add(name); capped = true; continue; }
    if (name in out || unknown.has(name)) { delete out[name]; unknown.add(name); continue; }
    const w = plainSubstitutionWords(m[3].trim());
    const printed = w && w.length ? printfSubstitutionOutput(w) : null;
    if (printed === null) { unknown.add(name); continue; }
    out[name] = printed;
  }
  return { env: Object.keys(out).length ? out : null, unknown, capped };
}
const PRINTF_V_RE = /(^|[\s;&|(){}])printf\s+-v\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s+([^;&|\n]*)/g;

/* Variables a loop or a read sets: `for a in .en notes; do cat ${a}v; done`, `select a in ...`, `for a; do`, `read a`. A loop
   whose words are all written out gives its variable each of them (a Map from the name to the list); a name set any
   other way (positional parameters, a substitution, a glob, `read`, a value zn cannot list) maps to null: unknown, like
   a variable set by a command substitution. A name that two loops set holds the values of both. */
const LOOP_IN_RE = /(?:^|[\s;&|(){}])(?:for|select)\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s+in\b([^;\n]*)/g;
const LOOP_BARE_RE = /(?:^|[\s;&|(){}])(?:for|select)\s+([A-Za-z_][A-Za-z0-9_]{0,63})\s*(?:;|\n|\bdo\b)/g;
const READ_RE = /(?:^|[\s;&|(){}])(?:read|mapfile|readarray)(?![\w-])([^;&|\n<>]*)/g;
const LOOP_MAX_VALUES = 16;
const LOOP_MAX_READINGS = 64;

/* The words of a `for NAME in WORDS` list, or null when one of them is not plain text zn can list. */
function loopWordList(text, opts) {
  const words = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    while (i < n && /\s/.test(text[i])) i++;
    if (i >= n) break;
    let w = '';
    let wild = false;
    while (i < n && !/\s/.test(text[i])) {
      const c = text[i];
      if (c === "'") {
        const e = text.indexOf("'", i + 1);
        if (e < 0) return null;
        w += text.slice(i + 1, e);
        i = e + 1;
      } else if (c === '"') {
        const e = text.indexOf('"', i + 1);
        if (e < 0) return null;
        const q = text.slice(i + 1, e);
        if (/[$`\\]/.test(q)) return null;
        w += q;
        i = e + 1;
      } else {
        if (/[$`\\*?[\]()<>|&]/.test(c)) return null;
        if (c === '{' || c === '}') wild = true;
        w += c;
        i++;
      }
    }
    if (wild) {
      const alts = expandBraces(w, LOOP_MAX_VALUES);
      if (alts === null) return null;
      for (const a of alts) words.push(a);
    } else {
      words.push(w);
    }
    if (words.length > LOOP_MAX_VALUES) return null;
  }
  if (!words.length) return null;
  const home = opts.home || os.homedir();
  return words.map((w) => expandHome(w, home));
}

function shellLoopVars(cmd, opts) {
  const out = new Map();
  const add = (name, values) => {
    if (!out.has(name)) { out.set(name, values); return; }
    const old = out.get(name);
    out.set(name, old === null || values === null ? null : Array.from(new Set(old.concat(values))));
  };
  const text = String(cmd);
  for (const m of text.matchAll(LOOP_IN_RE)) add(m[1], loopWordList(m[2].replace(/\bdo\b[\s\S]*$/, ''), opts));
  for (const m of text.matchAll(LOOP_BARE_RE)) add(m[1], null);
  for (const m of text.matchAll(READ_RE)) {
    // The words that are not options are the names (an option's argument may be taken for one: that only adds a name).
    const names = m[1].split(/\s+/).filter((w) => /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(w));
    for (const name of names.length ? names : ['REPLY']) add(name, null);
  }
  return out;
}

/* The command read as written, then with ${IFS}, $IFS and ${IFS:0:1} read as the spaces they stand for (tee${IFS}~/.zn/config.json). */
function bashDenialOf(cmd, opts = {}) {
  const found = bashDenialSpaces(cmd, opts);
  if (found || typeof cmd !== 'string' || !cmd.includes('IFS')) return found;
  const folded = require('../destructive').foldIfs(cmd);
  return folded === cmd ? found : bashDenialSpaces(folded, opts);
}

/* The command with the Unicode white space of the command check (UNICODE_SPACE_RE in lib/destructive.js) folded to a
   plain space, or null when it has none. PowerShell splits words on most of those characters, so a word written with
   one is still read as two words there. The quick test keeps lib/destructive.js unloaded for plain ASCII commands. */
const MAYBE_UNICODE_SPACE_RE = /[\r\u001c-\u001f\u0080-\uffff]/;
function foldedSpaces(cmd) {
  if (typeof cmd !== 'string' || !MAYBE_UNICODE_SPACE_RE.test(cmd)) return null;
  const folded = cmd.replace(require('../destructive').UNICODE_SPACE_RE, ' ');
  return folded === cmd ? null : folded;
}

/* The admin, keychain, protected path, secret file and destructive checks read the command as written and, when it
   holds Unicode white space, read the folded copy as well: either reading can deny, so the fold only adds denials and
   a command with plain spaces is read exactly as before. */
function bashDenialSpaces(cmd, opts = {}) {
  const deny = bashDenialText(cmd, opts);
  if (deny) return deny;
  // $(pwd)/name is read as $PWD/name too.
  const here = String(cmd).replace(/(?:\$\(pwd\)|`pwd`)(?=[\\/])/g, () => '$PWD');
  if (here !== String(cmd)) return bashDenialSpaces(here, opts);
  const folded = foldedSpaces(cmd);
  return folded === null ? null : bashDenialText(folded, opts);
}

function bashDenialText(cmd, opts = {}) {
  if (String(cmd || '').length > SHELL_SCAN_CAP) return TOO_LONG_MESSAGE;
  const admin = adminCommand(cmd);
  if (admin) return adminDenial(admin, opts, cmd);
  if (keychainQuery(cmd, opts.env || process.env)) return KEYCHAIN_MESSAGE;
  // $PWD is the folder the command runs in (not the hook's own); $OLDPWD is not known.
  if (!opts.pwdSet) {
    const env0 = { ...(opts.env || process.env), PWD: path.resolve(opts.cwd || process.cwd()) };
    delete env0.OLDPWD;
    opts = { ...opts, env: env0, pwdSet: true };
  }
  // Variables the command sets itself (X=$HOME; rm -rf $X/.zn, export D=~/.zn) are expanded like the environment's.
  // The value a loop gave its variable in this reading (see below) is known to the assignments that follow it.
  if (opts.loopPick) opts = { ...opts, env: { ...(opts.env || process.env), ...Object.fromEntries(opts.loopPick) } };
  const assigned = shellAssignments(cmd, opts);
  // More NAME=value words than zn works out: the later ones would go unread, so the command is refused.
  if (assigned.capped) return TOO_MANY_MESSAGE;
  // A loop variable (for a in .en notes; do cat ${a}v; done) holds each of its words in turn: the command is checked once
  // for each of them, and refused when any is. A variable set some other way too, or one zn cannot list, is unknown.
  const toPick = [];
  for (const [name, values] of shellLoopVars(cmd, opts)) {
    if (values === null || assigned.unknown.has(name) || (assigned.env && name in assigned.env)) {
      assigned.unknown.add(name);
      if (assigned.env) delete assigned.env[name];
    } else if (!(opts.loopPick && opts.loopPick.has(name))) {
      toPick.push([name, values]);
    }
  }
  if (toPick.length) {
    let total = 1;
    for (const [, values] of toPick) total *= values.length;
    if (total > LOOP_MAX_READINGS) {
      for (const [name] of toPick) assigned.unknown.add(name);
    } else {
      const idx = toPick.map(() => 0);
      for (let k = 0; k < total; k++) {
        const pick = new Map(toPick.map(([name, values], i) => [name, values[idx[i]]]));
        for (const [name, v] of opts.loopPick || []) pick.set(name, v);
        const deny = bashDenialText(cmd, { ...opts, loopPick: pick });
        if (deny) return deny;
        for (let i = idx.length - 1; i >= 0; i--) { if (++idx[i] < toPick[i][1].length) break; idx[i] = 0; }
      }
      return null;
    }
  }
  if (assigned.env || assigned.unknown.size) {
    const env = { ...(opts.env || process.env), ...(assigned.env || {}) };
    for (const name of assigned.unknown) delete env[name];
    opts = { ...opts, env, unknownVars: assigned.unknown };
  }
  // The context (home, project, agent directories) is built once per command.
  opts = { ...opts, ctx: contextOf(opts) };
  // The code of a shell inside the command (sh -c "...") is checked as a command of its own, with the same budget.
  const depth = opts.depth || 0;
  if (!depth || !opts.budget) opts.budget = { until: Date.now() + CHECK_BUDGET_MS, disk: CHECK_BUDGET_DISK };
  // The bodies of the here-documents read as data are data, not command-line words, and are dropped first.
  const text = stripHeredocs(cmd, opts.budget);
  // Destructive shell commands (see lib/destructive.js). The runner passes the rules from the user's settings; with no
  // list, the two default rules apply. The bodies of data here-documents are not shell code and are not read.
  {
    const rules = Array.isArray(opts.destructiveRules) ? opts.destructiveRules : require('./../destructive').DEFAULT_RULES;
    if (rules.length) {
      // Loaded only now, so a hook with the check off does not pay for it.
      const destructiveDeny = require('../destructive').denial(text, rules);
      if (destructiveDeny) return destructiveDeny;
    }
  }
  // The command is read three times: a backslash before a letter is a Windows
  // path separator or a bash escape, and a PowerShell backtick is an escape too.
  // A word protected in any reading is refused.
  const readings = [allWords(text, false), allWords(text, true), allWords(text.replace(/`(.)/gs, '$1'), false)];
  // Bash $'...' quoting spells characters as escapes ($'\x2eenv' is .env), and $"..." is a plain "...":
  // a fourth reading with them decoded.
  if (/\$['"]/.test(text)) readings.push(allWords(decodeAnsiC(text), true));
  // On Windows (and for the PowerShell tool) a backslash before a wildcard character is a path separator, and the
  // wildcard is still expanded: one more reading with it kept as one. A word protected there is refused too.
  if ((process.platform === 'win32' || opts.powershell === true) && WIN_SEPARATOR_BEFORE_WILDCARD_RE.test(text)) {
    readings.push(allWords(text, WIN_SEPARATOR_READING));
  }
  // And with the expansions that leave nothing (or a fixed word) taken out, the cmd variable units taken out, and cmd.exe's carets removed
  // after that (cmd expands % before it reads carets). The first two do not depend on the environment the hook sees.
  {
    const variants = new Set([text]);
    const add = (t) => { variants.add(t); };
    add(dropEmptyExpansions(text, opts.env || process.env));
    if (/[$`]/.test(text)) { add(stripExpansions(text, false)); add(stripExpansions(text, true)); }
    // A case pattern inside $( ) can end the unit early in the readings above: fallback readings take each $( case ... up to each `esac )` after it (16 and 16 at most).
    if (/\bcase\b/.test(text)) {
      const opens = [...text.matchAll(/\$\(\s*case\s/g)].slice(0, 16);
      for (const o of opens) {
        const tail = /\besac\s*\)/g;
        tail.lastIndex = o.index + o[0].length;
        let m;
        let n = 0;
        while ((m = tail.exec(text)) !== null && n++ < 16) add(text.slice(0, o.index) + text.slice(m.index + m[0].length));
      }
    }
    if (/[%!]/.test(text) && cmdContext(text)) for (const v of [...variants]) { add(stripCmdVars(v)); add(stripCmdVarsPerCommand(v)); add(stripCmdVarsNarrow(v)); }
    // With delayed expansion on, cmd removes a ! that has no partner (type .e!nv opens .env), so a reading without any ! is judged too.
    const delayed = text.indexOf('!') >= 0 && DELAYED_EXPANSION_RE.test(text) && cmdContext(text);
    if (delayed) for (const v of [...variants]) add(v.replace(/!/g, ''));
    // More substitutions than zn works out: the rest would be left unread, so the command is refused.
    if (/[$`]/.test(text) && /\$\(|`/.test(text) && substitutionCapReached(text)) return TOO_MANY_MESSAGE;
    if (/[$`]/.test(text) && /\$\(|`/.test(text)) add(substitutionOutputs(text));
    if (/[$`]/.test(text) && /\$\(|`/.test(text)) { add(resolveSubstitutions(text)); add(resolveSubstitutions(text, true)); }
    for (const v of [...variants]) if (v !== text) readings.push(allWords(v, false), allWords(v, true));
    if (/[$`%!]/.test(text)) {
      // Every expansion read as any text: refused when a path segment could be a protected name.
      const wild = wildText(text);
      if (wild !== text) {
        const wilds = [wild];
        if (cmdCaretsApply(wild)) wilds.push(dropCmdCarets(wild.replace(/(\/[ck]\s+)"([\s\S]*)"(\s*)$/i, '$1$2$3')));
        for (const w of wilds) {
          for (const r of [allWords(w, false), allWords(w, true)]) {
            if (r.truncated) return TOO_MANY_MESSAGE;
            for (const x of r) {
              if (typeof x.text === 'string' && WILD_ANY_RE.test(x.text) && !x.redirectTarget && wildWordProtected(x.text)) {
                return WILD_MESSAGE(x.text.replace(/[\u0001\u0002]/g, '*'));
              }
            }
          }
        }
      }
    }
    for (const v of [...variants]) {
      if (!cmdCaretsApply(v)) continue;
      const c = dropCmdCarets(v.replace(/(\/[ck]\s+)"([\s\S]*)"(\s*)$/i, '$1$2$3'));
      readings.push(allWords(c, false), allWords(c, true));
    }
  }
  // A variable this command sets to a value zn cannot know (a substitution, read, a loop over a list it cannot read) that is
  // followed by text that completes a protected name (`${X}v`, `${X}nv`) is refused as the name written out would be: one
  // literal character is enough here, where an expansion zn knows nothing about is allowed with fewer than two.
  // Known, accepted limit (maintainer decision): an unknown variable that is a whole word by itself (`cat $a`, `cat "$a"`)
  // stays allowed. Only text next to it that could complete a protected name is refused here; refusing every bare
  // unknown variable would block ordinary scripts.
  if (opts.unknownVars && opts.unknownVars.size && /\$/.test(text)) {
    const names = [...opts.unknownVars].filter((n) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(n));
    if (names.length) {
      const ref = new RegExp('\\$(?:\\{(?:' + names.join('|') + ')(?![A-Za-z0-9_])[^}]*\\}|(?:' + names.join('|') + ')(?![A-Za-z0-9_]))', 'g');
      const marked = text.replace(ref, WILD);
      if (marked !== text) {
        for (const r of [allWords(marked, false), allWords(marked, true)]) {
          if (r.truncated) return TOO_MANY_MESSAGE;
          for (const x of r) {
            if (typeof x.text === 'string' && WILD_ANY_RE.test(x.text) && !x.redirectTarget && wildWordProtected(x.text, 1)) {
              return WILD_MESSAGE(x.text.replace(/[\u0001\u0002]/g, '*'));
            }
          }
        }
      }
    }
  }
  // A reading that could not be split to the end is refused, not checked in part.
  if (readings.some((r) => r.truncated)) return TOO_MANY_MESSAGE;
  const words = readings.flat();
  const codes = new Set();
  for (const r of readings) shellCodesOf(r, codes);
  if (codes.size) {
    if (depth >= SHELL_CODE_DEPTH) return TOO_NESTED_MESSAGE;
    for (const code of codes) {
      if (overBudget(opts.budget, 5)) return TOO_SLOW_MESSAGE;
      const deny = bashDenialOf(code, { ...opts, depth: depth + 1 });
      if (deny) return deny;
    }
    // cd in; sh -c 'cat ../x' and env -C .. sh -c 'rm -r .zn': the code runs in the folder that the command enters.
    const entered = cdBasesOf(readings, opts);
    if (entered.full) return TOO_MANY_MESSAGE;
    if (entered.moved) {
      const here = path.resolve(opts.cwd || process.cwd());
      const dirs = entered.dirs.filter((d) => path.resolve(d) !== here);
      if (dirs.length > CD_BASES_FULL / 2) return TOO_MANY_MESSAGE;
      for (const cwd of dirs) {
        for (const code of codes) {
          if (overBudget(opts.budget, 5)) return TOO_SLOW_MESSAGE;
          const deny = bashDenialOf(code, { ...opts, ctx: undefined, cdBases: undefined, findBases: undefined, cwd, depth: depth + 1 });
          if (deny) return deny;
        }
      }
    }
  }
  // Inside $( ) or backticks the text is not split into simple commands, so
  // every word of it is checked on its own, as if it were a word of the command.
  // The same for the code an interpreter runs (python -c "open('.env')"), where a path sits inside quotes and brackets.
  // A program that is not read-only (awk 'BEGIN{print 1 > ".env"}', sed -n 'w .env') can name a dotenv file inside its own program text: its
  // words are split too.
  // Each reading is read on its own: its simple commands restart the program word (allWords numbers them from 1 in every reading).
  const envFileValues = new Map();
  const defaultEnvFiles = new Set();
  const dotenvxGetWords = new Set();
  for (const reading of readings) {
    const found = envFileValueWords(reading, opts);
    for (const [k, v] of found) envFileValues.set(k, v);
    for (const f of found.defaults) defaultEnvFiles.add(f);
    for (const k of found.getWords) dotenvxGetWords.add(k);
  }
  opts.envFileValues = envFileValues;
  opts.dotenvxGetWords = dotenvxGetWords;
  for (const w of [...words]) for (const t of programTextFiles(w)) words.push({ text: t, redirectTarget: false, head: '', seq: 0 });
  const runsCode = words.some((w) => CODE_CMDS_RE.test(bareHead(w.head).toLowerCase())) || readings.some((r) => codeBehindProgram(r, FED_RE.test(text)));
  if (/\$\(|`/.test(text) || runsCode ||
      (/\.env/i.test(text) && words.some((w) => w.head !== '' && !envFileValues.has(w) && !dotenvReadOnlyWord(w, codes.size > 0)))) {
    const split = [];
    // A plain word already judged read-only on its own (cat .env, source .env, --env-file=.env) is not judged again here: one split
    // token per such word is set aside. A name that also appears in program text (node -e "...'.env'...") is still split and judged.
    const SPLIT_RE = /[\s'"`$(){};|&<>=,]+/; // CODE_WORD_RE is the other side of it
    // Only the first reading is counted (the others repeat the same words), and nothing is set aside when a name printed by one
    // program can reach another (a pipe, $( ), xargs, find -exec, read, a loop): echo .env | xargs cp x {} writes .env.
    const accounted = new Map();
    const firstReading = Array.isArray(readings[0]) ? readings[0] : words;
    const namesCanFlow = /[|`]|\$\(|[<>]\(|<<<|(?:^|[\s;&(])(?:xargs|parallel|read|while|for|until|select)(?=$|[\s;&)])|\s-exec(?:dir)?\b|\s-ok\b/.test(text);
    // git checkout, restore, reset, stash and switch write stored content into the worktree without naming the file (git reset
    // --hard && cat .env): nothing is set aside then either.
    const gitWritesWorktree = words.some((w) => w.git && /^(?:checkout|restore|reset|stash|switch)$/.test(String(w.sub || '')));
    for (const w of namesCanFlow || gitWritesWorktree ? [] : firstReading) {
      if (w.head === '' || w.redirectTarget || !PLAIN_NAME_RE.test(w.text)) continue;
      if (!envFileValues.has(w) && !dotenvReadOnlyWord(w, codes.size > 0)) continue;
      for (const t of w.text.split(SPLIT_RE)) if (t) accounted.set(t, (accounted.get(t) || 0) + 1);
    }
    // A cd is one of the words set aside, so what stands after it is noted here: cd out && node -e "readFileSync('x')" opens out/x.
    let afterCd = false;
    const judge = (t, stands) => split.push({ text: t, redirectTarget: false, head: '', seq: 0, afterCd: stands });
    const homeFolder = opts.home || os.homedir(); // the hooks give no home: it is the one of the account
    const readCode = (code, first) => {
      const tokens = [...code.matchAll(CODE_WORD_RE)];
      const namesHome = CODE_HOME_RE.test(code);
      for (let k = 0; k < tokens.length; k++) {
        const t = tokens[k][0];
        const stands = afterCd;
        if (first && (/^(?:-C|--chdir|popd|pop-location)$/i.test(t) || CD_CMDS.has(t.toLowerCase()))) afterCd = true;
        if (!first && /[*?[\]]/.test(t)) continue;
        const n = first && accounted.get(t);
        if (n) { accounted.set(t, n - 1); continue; }
        judge(t, stands);
        // The backslash of an escaped quote stays on the name before it: python3 -c "open(\".env\")" leaves .env\ here.
        const bare = t.replace(/\\+$/, '');
        if (bare && bare !== t && !/[*?[\]]/.test(bare)) judge(bare, stands); // '\(.*[^/]\)' is a regular expression
        // The code writes the home folder apart: homedir() + '/.aws/credentials', join(homedir(), '.aws', 'credentials').
        for (const rest of pathsAfterHome(tokens, k, bare, namesHome, code)) judge(homeFolder + rest, stands);
      }
    };
    readCode(text, true);
    // The shell joins quoted pieces that touch ('open(".e''nv")') and undoes escapes: such a word is read as the program gets it.
    // A * in it is code or a regular expression there, not a pattern of the shell.
    const joined = new Set();
    for (const r of runsCode && /['"]{2}|\\/.test(text) ? readings.slice(0, 2) : []) for (const w of r) if (typeof w.text === 'string' && /['"(\s]/.test(w.text)) joined.add(w.text);
    // Code that stands in the text as it is was read above, word for word. It is read again
    // only next to a cd, the home folder or a word that was set aside.
    const placeCounts = afterCd || accounted.size > 0 || CODE_HOME_RE.test(text) || words.some((w) => CD_CMDS.has(bareHead(w.head).toLowerCase()));
    for (const code of joined) if (placeCounts || !standsIn(text, code)) readCode(code, false);
    words.push(...split);
    readings.push(split);
  }
  {
    const findDeny = findDeleteDenial(readings[0], opts);
    if (findDeny) return findDeny;
  }
  {
    const gpgDeny = gpgSecretExportDenial(words, text);
    if (gpgDeny) return gpgDeny;
  }
  // Where a relative .env path may be read from once the command has changed directory (cd app && cat .env).
  // Each reading is followed on its own, so a cd counts once.
  opts.cdBases = cdBasesOf(readings, opts);
  if (opts.cdBases.full) return TOO_MANY_MESSAGE;
  {
    // The folder of an env -C that -exec or xargs runs is not where the find starts.
    opts.findBases = /(?:env|git)/i.test(text) && /(?:-exec|-ok|xargs)/i.test(text) ? cdBasesOf(readings, opts, true) : null;
    const findDeny = findZnFilesDenial(readings[0], text, opts);
    if (findDeny) return findDeny;
  }
  opts.elsewhere = new Map();
  // A dotenv runner with no file option loads a file it does not name: judged as a read of that file (a missing file, or one with no
  // plain secret, is allowed), also in the folder a cd in the command leads to.
  for (const f of defaultEnvFiles) {
    if (f === DOTENV_CASCADE) {
      const dirs = new Set([path.resolve(opts.cwd || process.cwd()), ...((opts.cdBases && opts.cdBases.dirs) || []).map((d) => path.resolve(d))]);
      for (const dir of dirs) {
        const names = cascadeFilesIn(dir);
        if (names === null) {
          return 'zn: this command loads the .env.<environment> files of ' + slash(dir) + ', which zn cannot list, so it cannot check whether they hold secrets and it was blocked. ' +
            'Ask the user to fix the folder permissions, or to run it.';
        }
        for (const name of names) {
          if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
          const deny = readDenial(name, { ...opts, cwd: dir });
          if (deny) return deny;
        }
      }
      continue;
    }
    const deny = readDenial(f, opts) || dotenvElsewhereDenial(f, opts);
    if (deny) return deny;
  }
  if (defaultEnvFiles.has(DOTENV_CASCADE) && opts.cdBases && opts.cdBases.unknown) {
    const deny = dotenvElsewhereDenial(DOTENV_DEFAULT_FILE, opts);
    if (deny) return deny;
  }
  markLinkWords(readings);
  if (mayRunCurl(words)) {
    const curlFiles = curlFilesOf();
    curlFiles.markCurlWords(readings, opts, text);
    if (words.some((x) => x.curlConfigUnreadable)) return curlFiles.CURL_CONFIG_UNREADABLE_MESSAGE;
    if (words.some((x) => x.curlConfigExpansionWrite)) return curlFiles.CURL_CONFIG_EXPANSION_WRITE_MESSAGE;
  }
  // The content of a curl configuration file zn could read (-K file, ~/.curlrc) is read like a word of the command:
  // its upload-file, -T, data @file and form lines name files that are sent.
  for (const x of words.slice()) {
    for (const c of x.curlConfigContents || []) {
      words.push({ text: c.content, head: 'curl', redirectTarget: false, seq: x.seq, curl: true, configText: true });
      for (const it of c.items) {
        words.push({
          text: it.value, head: 'curl', redirectTarget: false, seq: x.seq, curl: true, configText: true,
          upload: it.name === 'upload-file', urlencode: curlFilesOf().CURL_NAME_AT_FILE_OPTS.has('--' + it.name),
        });
      }
    }
  }
  {
    // After a cd, $PWD is wherever the cd led: left as written, the path rules follow it there.
    const atEnv = { ...(opts.env || process.env) };
    if (opts.cdBases && opts.cdBases.moved) delete atEnv.PWD;
    const atWords = mayHaveAtFiles(words) ? curlFilesOf().atFileWords(words, atEnv) : [];
    if (atWords === null) return curlFilesOf().GLOB_TOO_LARGE_MESSAGE;
    if (atWords.refuse) return atWords.refuse;
    words.push(...atWords);
  }
  // ~1, ~+2, ~-1 (directory-stack entries other than the top): zn does not know which folder they are, so each is read
  // in every folder the command may be in (the working folder and every place a cd or pushd leads to).
  for (const x of words.slice()) {
    if (String(x.text).charCodeAt(0) !== 126) continue;
    const m = /^~[+-]?[1-9]\d*(?=$|[\\/])/.exec(String(x.text));
    if (!m) continue;
    const rest = String(x.text).slice(m[0].length).replace(/^[\\/]+/, '');
    const dirs = new Set([path.resolve(opts.cwd || process.cwd()), ...((opts.cdBases && opts.cdBases.dirs) || []).map((d) => path.resolve(d))]);
    for (const d of dirs) words.push({ text: joinTyped(d, rest), head: x.head, redirectTarget: x.redirectTarget, seq: x.seq });
  }
  const mentionsAgents = /\.agents/i.test(text);
  const makesLink = words.some((x) => x.link === true);
  const linkDeny = farLinkDenial(words, opts, text);
  if (linkDeny) return linkDeny;
  if (overBudget(opts.budget, 0)) return TOO_SLOW_MESSAGE;
  opts.cmdText = text;
  // A word is classified once per command: each classification resolves the path on disk, and a long command
  // often repeats the same words.
  const classified = new Map();
  // And so is its verdict, which may read the file (a .env, a .pem).
  const denied = new Map();
  // And whether a write target may still name ~/.zn or a plugin folder (protectedElsewhere).
  const elsewhereProt = new Map();
  // And whether a relative name reaches a credential file once the command has changed directory (credentialAfterCd).
  const cdCredential = new Map();
  // The words that stand after a cd of the command (a name before it is judged where it stands, not in the folder the cd leads to).
  const afterCdKeys = wordsAfterCd(readings);
  // The folder a cd names is entered, not read; a word of the text inside $( ) counts as one when the text has it only there. The file of a
  // redirection on a cd (cd . > x) is used like any other.
  const isCd = (w) => CD_CMDS.has(bareHead(w.head).toLowerCase());
  const timesOf = (list) => { const n = new Map(); for (const t of list) n.set(t, (n.get(t) || 0) + 1); return n; };
  let entered = null;
  const onlyEntered = (w) => {
    if (w.redirectTarget || (w.head !== '' && !isCd(w))) return false;
    entered = entered || { all: new Set(readings.flatMap(cdTargets)), cd: timesOf(cdTargets(readings[0]).map((k) => k.slice(k.indexOf(':') + 1))), text: timesOf(readings[readings.length - 1].map((x) => x.text)) };
    if (w.head !== '') return entered.all.has(w.seq + ':' + w.text);
    return (entered.cd.get(w.text) || 0) >= (entered.text.get(w.text) || 1);
  };
  // A word with * ? or [ can match a secret file; the message names a literal file when the command has one too.
  // The command is refused either way, so after a glob only a few more words are resolved on disk to find that file.
  const GLOB_NAME_LOOKAHEAD = 32;
  let globDeny = null;
  let afterGlob = 0;
  // A <rev>:<path> word is read as a git object in any command that runs git (echo HEAD:.env | xargs git show).
  const anyGit = words.some((x) => x.git || x.text === 'git' || x.text.endsWith('/git'));
  const listed = psListWords(words, opts, cmd);
  let dotenvWrite; // the verdict of shellDotenvWrite on this command, computed once
  // Whether every program of the command is a read-only or metadata-only one (see dotenvReadOnlyWord); the words with no program of
  // their own (the text inside quotes or $( ) that is split into words) are judged by this.
  const onlyReadOnly = words.every((x) => x.head === '' || (opts.envFileValues && opts.envFileValues.has(x)) || dotenvReadOnlyWord(x, codes.size > 0));
  // More distinct joined paths than zn judges (each adds two entries, backslash and slash forms, so 32 paths fill the 64-entry cap),
  // or a joined path too long to judge: refused, not checked in part.
  if (listed.over) return TOO_SLOW_MESSAGE;
  // Each word is judged with `view`, the options of one of its readings. On Windows a word such as /c/x names one place for Git
  // Bash and WSL and another for PowerShell and cmd (pathReadings): it comes back at the end of the list for its literal
  // reading, and either reading can refuse the command.
  const queue = withGluedDotenvReadings(withEqualsReadings(listed), opts).concat(gluedValues(listed), landedValues(readings, opts, text)).map((w) => ({ w, view: opts }));
  const linkedSeen = new Set();
  for (const { w, view, typed } of queue) {
    // --flag=value carries a path too (--kubeconfig=~/.kube/config).
    let text = w.text;
    if (w.atFile) {
      // A file named by @file and its kin (atFileWords): classified as it is.
    } else if (text.startsWith('-')) {
      const eq = text.indexOf('=');
      // git log -L<range>:<file> names a file after the colon.
      const lineRange = w.git ? /^-L[^:]*:(.+)$/.exec(text) : null;
      // curl -d@.env, -sd@.env, -Ff=@.env: the value is glued to the option letter.
      const glued = w.curl && eq < 0 && !text.startsWith('--') ? /^-[A-Za-z0-9#:]*?[dFTH](.+)$/.exec(text) : null;
      // PowerShell binds a value with a colon (gc -Path:.env, -LiteralPath:.env, -Lit:.env).
      const psValue = w.git ? null : PS_COLON_PARAM_RE.exec(text);
      if (lineRange) text = lineRange[1];
      else if (glued) text = glued[1];
      else if (psValue) text = psValue[1];
      else if (eq < 0) continue;
      else text = text.slice(eq + 1);
    } else if (NAME_VALUE_RE.test(text)) {
      // name=value carries a path too (dd if=.env, ENV_FILE=.env).
      text = text.slice(text.indexOf('=') + 1);
    }
    // curl -d @.env, --json @.env, -F f=@.env, -F f=<.env: the file is sent as the body of the request.
    if (w.curl && text && !w.atFile) {
      const file = curlFilesOf().curlFileOf(text, w.urlencode === true);
      if (file) text = file;
    }
    if (!text) continue;
    // A git pathspec with magic names the path after it.
    if (anyGit && text.charCodeAt(0) === 58) text = text.replace(PATHSPEC_MAGIC_RE, '') || text;
    const writing = !READ_ONLY_CMDS.has(w.head);
    // After a cd that leads, through a link, into .agents, a writing command works inside the hook folder.
    if (writing && opts.cdBases.agentsDir && !CD_CMDS.has(bareHead(w.head).toLowerCase())) return AGENTS_PROTECTED;
    if (typed) text = typed;
    else if (view === opts) {
      for (const o of pathReadings(text, opts)) if (o !== opts) queue.push({ w, view: o });
      if (text !== w.head && !linkedSeen.has(text) && afterCdKeys.has(w.seq + ':' + (w.typed || w.text)) && !onlyEntered(w)) {
        linkedSeen.add(text);
        for (const p of linkedAfterCd(text, opts, w.afterCd !== undefined)) queue.push({ w, view: opts, typed: p });
        if ((writing || w.redirectTarget) && !path.isAbsolute(text)) for (const p of settingsLinksNamed(text, opts)) queue.push({ w, view: opts, typed: p });
        if (overBudget(opts.budget, 0)) return TOO_SLOW_MESSAGE;
      }
    }
    const seenAs = (view.literal ? 'literal' : 'mapped') + '\0' + text;
    if (!classified.has(seenAs)) {
      if (globDeny && ++afterGlob > GLOB_NAME_LOOKAHEAD) return globDeny;
      if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
      classified.set(seenAs, classifyWordOnce(text, view));
    }
    let c = classified.get(seenAs);
    // The folder a cd names is not written to (where the cd leads is followed by cdBasesOf).
    if ((w.redirectTarget || (writing && !CD_CMDS.has(bareHead(w.head).toLowerCase()))) &&
        (!c || (c.kind !== 'zn_state' && c.kind !== 'agent_config'))) {
      if (!elsewhereProt.has(text)) {
        if (overBudget(opts.budget, (opts.cdBases && opts.cdBases.dirs.length) || 1)) return TOO_SLOW_MESSAGE;
        elsewhereProt.set(text, protectedElsewhere(text, opts));
      }
      const e = elsewhereProt.get(text);
      if (e) c = e;
    }
    if (w.typed && (!c || (c.kind !== 'zn_state' && c.kind !== 'agent_config'))) continue;
    if ((!c || c.kind === 'dotenv' || c.kind === 'keyfile') && (w.git || anyGit)) {
      // git show HEAD:.env, git cat-file -p :app/.env: a secret file read from the repository, not from disk.
      const deny = gitObjectDenial(text, opts) ||
        // git log -p -- .env, git checkout HEAD -- .env: its history, also once the file is gone from disk.
        (c && w.git && gitReadsContent(w.sub, w.gitArgs) ? gitHistoryDenial(text) : null);
      if (deny) return deny;
    }
    // A relative credential name after a cd (cd ~/.aws && cat credentials) is the file in the folder the cd leads to.
    if (!c && cdCredentialOperand(w, text, afterCdKeys)) {
      if (!cdCredential.has(text)) {
        if (overBudget(opts.budget, (opts.cdBases && opts.cdBases.dirs.length) || 1)) return TOO_SLOW_MESSAGE;
        cdCredential.set(text, credentialAfterCd(text, opts));
      }
      const found = cdCredential.get(text);
      if (found) {
        const cc = found.cls;
        // A bare config or config.json read after a cd zn cannot follow: the reason says why zn refuses it and how to go on.
        if (found.viaUnknown && !w.redirectTarget && /^(?:\.\/)?config(?:\.json)?$/i.test(text)) {
          return 'zn: ' + text + ' was not read because this command changes to a folder zn cannot follow, and zn could not tell which folder ' +
            'the cd leads to. The file could be a credential file such as ~/.aws/config or ~/.docker/config.json, and secret values never go ' +
            'to the model. Give the absolute path of the file, for example `cat /absolute/path/to/config`, or use a cd that zn can follow, ' +
            'for example `cd app && cat config`.';
        }
        const d = found.deny || denialOf(cc, text, view);
        if (/[*?[]/.test(text)) { globDeny = globDeny || d; continue; }
        // Nothing to refuse for this name: the words after it are still checked.
        if (d) return d;
      }
    }
    if (!c) {
      // Segments that are just "." name the same place (.agents/. is the folder itself).
      const t = slash(text).replace(/(?:\/\.)+(?=\/|$)/g, '');
      if ((writing && (AGENT_CONFIG_MENTION_RE.test(t) || agentsDirRisky(t, w))) ||
          ((writing || w.redirectTarget) && (mentionsAgents || makesLink) && MID_DOTDOT_RE.test(typed ? slash(w.text) : t))) { // ".." as written, not as zn joined it
        return AGENTS_PROTECTED;
      }
      continue;
    }
    if (c.kind === 'zn_state') return denialOf(c, text, view);
    // A device path that names no drive: refused for a read, a write and a redirection alike (fail closed).
    if (c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
    if (c.kind === 'agent_config') {
      if (w.redirectTarget || writing) return agentConfigDenial(text, c);
      continue; // reading the settings is allowed
    }
    // A redirection to a pattern that matches a .env file (echo x > .en?) writes that file when the pattern matches it.
    const dotenvPattern = w.redirectTarget && c.kind === 'credential' && c.reason === 'a pattern that matches a .env file';
    let unprovenWrite = false;
    if ((c.kind === 'dotenv' || dotenvPattern) && (w.redirectTarget || writing)) {
      // A shell write to a file the agent loads into its environment is refused whatever it writes (shellDotenvWrite in loader-env.js): the
      // shell can run a different echo, printf or cat than the command shows, so zn cannot see the text. The agent uses the editor tool,
      // which zn checks. A program that writes the file from elsewhere (cp, tee, sed -i, dd of=, Set-Content ...) is refused the same way.
      // Any other program that names the file is refused unless it is a read-only or metadata-only one (dotenvReadOnlyWord).
      let verdict;
      if (w.redirectTarget) {
        if (dotenvWrite === undefined) {
          dotenvWrite = shellDotenvWrite(cmd, (t) => !protectedElsewhere(t, opts) && namesDotenv(t, opts));
        }
        // This reading found a redirection to the file that the scan did not: the two readings disagree, so the write is refused too.
        verdict = dotenvWrite.verdict || loaderNameMentionedIn(cmd) || OPAQUE_WRITE;
      } else if (writtenByProgram(w, text, readings, opts)) {
        verdict = loaderNameMentionedIn(cmd) || OPAQUE_WRITE;
      } else {
        // Any program that names the file is refused unless it is proven read-only or metadata-only.
        const readOnly = (opts.envFileValues && opts.envFileValues.has(w)) || (w.head === '' ? onlyReadOnly : dotenvReadOnlyWord(w, codes.size > 0));
        verdict = loaderNameMentionedIn(cmd);
        // Not proven read-only: refused, but a read of a secret file keeps its own (earlier) refusal below.
        // A backslash path (.\.env) names the file only where a backslash is a separator: on Windows or in PowerShell.
        const backslashElsewhere = text.indexOf(String.fromCharCode(92)) >= 0 && process.platform !== 'win32' && opts.powershell !== true;
        // Whether .env is a folder when the command is checked does not matter: the program may remove the folder and write a file there
        // (check, then act), so a program that is not proven read-only is refused for a name that is watched.
        unprovenWrite = !verdict && !readOnly && !backslashElsewhere;
      }
      if (verdict) return dotenvShellWriteDenial(verdict, text);
    }
    if (unprovenWrite && !w.redirectTarget) {
      const read = c ? denialOf(c, text, view) : null;
      if (read) return read;
      if (opts.dotenvxGetWords && opts.dotenvxGetWords.has(w)) return dotenvxGetDenial(text);
      return unprovenEnvWriteDenial(text);
    }
    if (w.redirectTarget && !(typed && c.kind === 'credential')) continue; // appending to .env is a write, not a read
    // The gpg programs use their own home folder (gpg --homedir ~/.gnupg --list-keys); any other program naming it reads it.
    if (c.reason === GNUPG_DIR_REASON && GPG_FOLDER_PROGRAMS.has(programName(w.head)) && gpgReadOnlyCall(listed, w)) continue;
    let deny;
    if (denied.has(seenAs)) deny = denied.get(seenAs);
    else { deny = denialOf(c, text, view); denied.set(seenAs, deny); }
    if (!deny && (c.kind === 'dotenv' || c.kind === 'keyfile')) deny = dotenvElsewhereDenial(text, view, c.kind);
    if (deny && /[*?[]/.test(text)) { globDeny = globDeny || deny; continue; }
    if (deny) return deny;
  }
  if (!globDeny && opts.instructionNotice && !opts.instructionNotice.hit) opts.instructionNotice.hit = instructionWriteInWords(readings, opts);
  return globDeny;
}

const NAME_VALUE_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}=/;
/**
 * `-X:a=.env` is a PowerShell colon value ("a=.env") and also a --name=value word (".env"): the colon reading would hide the
 * second one, so the text after the first '=' is judged as a word of its own as well.
 */
// A sed substitution with the w flag and its file glued on: s<d>pattern<d>replacement<d>flags w file (any delimiter, escapes allowed).
const SED_SUBST_WRITE_RE = /^s([^\w\s\\])(?:\\.|(?!\1)[^\\])*\1(?:\\.|(?!\1)[^\\])*\1[gpiIeEmM0-9]*w(.+)$/;
// Programs whose volume or mount option names a host file inside a longer spec (-v ./.env:/app/e:rw, --mount source=./.env,target=/x).
const CONTAINER_HEADS = new Set(['docker', 'podman', 'nerdctl', 'docker-compose', 'podman-compose']);
/**
 * Extra readings of words that hold a watched dotenv name glued to something else, so the name gets the same checks as when it
 * stands alone: an option with its value attached (sort -o.env, -o./sub/.env), a sed write command with its file attached (w.env,
 * W./.env), and the parts of a container volume or mount spec (./.env:/app/e:rw, source=./.env,target=/x). A reading is added only
 * when the glued part classifies as a watched dotenv file.
 */
function withGluedDotenvReadings(words, opts) {
  let extra = null;
  const isDotenv = (t) => Boolean(t) && namesDotenv(t, opts);
  const add = (w, t) => { (extra || (extra = [])).push({ ...w, text: t }); };
  for (const w of words) {
    if (w.git || typeof w.text !== 'string' || w.text.length > 4096) continue;
    const t = w.text;
    const prog = programName(w.head);
    // -o.env, -O./sub/.env, --x./.env: an option of one or two dashes with a name glued to it (no = sign; that reading exists already).
    const opt = /^-{1,2}[A-Za-z][A-Za-z0-9]*?([.~\/\\].*)$/.exec(t);
    if (opt && t.indexOf('=') < 0 && isDotenv(opt[1])) add(w, opt[1]);
    // sed's w and W commands write the file named right after them, and so does the w flag of a substitution (s/a/b/w.env, s|a|b|gw.env).
    if (prog === 'sed' || prog === 'gsed' || w.head === '') {
      if (/^[wW]./.test(t) && isDotenv(t.slice(1))) add(w, t.slice(1));
      const sub = SED_SUBST_WRITE_RE.exec(t);
      if (sub && isDotenv(sub[2])) add(w, sub[2]);
    }
    // A container volume or mount spec: each part between : , and = is checked, after an attached short option (-v./.env:/app/e).
    if (CONTAINER_HEADS.has(prog) && /[:,=]/.test(t)) {
      const spec = /^-[A-Za-z]([^-].*)$/.exec(t);
      for (const src of spec ? [t, spec[1]] : [t]) {
        for (const part of src.split(/[:,=]/)) if (part !== t && isDotenv(part)) add(w, part);
      }
    }
  }
  return extra ? words.concat(extra) : words;
}

function withEqualsReadings(words) {
  let extra = null;
  for (const w of words) {
    if (w.git || !w.text.startsWith('-')) continue;
    const eq = w.text.indexOf('=');
    if (eq > 0 && PS_COLON_PARAM_RE.test(w.text)) (extra || (extra = [])).push({ ...w, text: w.text.slice(eq + 1) });
  }
  return extra ? words.concat(extra) : words;
}
// -Name:value, a PowerShell parameter with its value attached.
const PS_COLON_PARAM_RE = /^-[A-Za-z][A-Za-z0-9]{0,63}:(.+)$/s;

/* PowerShell reads every path of a comma list (cat a,b  gc 'a','b'  type @('a','b')); in bash, a,b is one file name.
   Readers that take such lists, and the ones that exist only in PowerShell (read as PowerShell in any tool). */
const PS_LIST_READERS = new Set(['cat', 'gc', 'type', 'get-content', 'select-string', 'sls', 'import-csv', 'ipcsv', 'more', 'get-item',
  'gi', 'get-childitem', 'gci', 'ls', 'dir', 'copy-item', 'cpi', 'copy', 'cp', 'import-clixml', 'convertfrom-json']);
const PS_ONLY_READERS = new Set(['gc', 'get-content', 'select-string', 'sls', 'import-csv', 'ipcsv', 'get-item', 'gi', 'get-childitem',
  'gci', 'copy-item', 'cpi', 'import-clixml']);
// The operand of a .NET file read written as a PowerShell expression ([IO.File]::ReadAllText('.\.env')), or of a cmdlet that turns a
// name into a path (Resolve-Path .\.env, as in gc (Resolve-Path .\.env)), is read as a PowerShell path too.
const PS_DOTNET_FILE_READ_RE = /\]::(?:read|open|copy|append|get)\w*$/i;
// A word with ${ }, $( ), @( ), a variable or a backtick can read a file or run a command, so it is judged with the slash reading too.
const PS_EXPANDS_RE = /[${}()@`&;|<>]/;
// A statement with a pipeline, chain, redirect, new line or expansion can bind a printed path to a reader (echo .\.env | gi | gc).
const PS_COMPOUND_RE = /[$(){}@`&;|<>\r\n]/;
const PS_PATH_HELPERS = new Set(['resolve-path', 'rvpa', 'convert-path', 'cvpa', 'join-path']);
function psPathOperand(h) {
  const head = String(h || '').toLowerCase();
  return PS_DOTNET_FILE_READ_RE.test(head) || PS_PATH_HELPERS.has(head);
}
/*
 * Join-Path splits a path across its operands (Join-Path ~\.aws credentials, Join-Path -Path ~ -ChildPath .kube -AdditionalChildPath config),
 * so no single operand names the protected file. The joined path is judged as a word of its own, with a backslash and with a slash.
 * Operands are the words after the cmdlet in the same simple command; named ones (-Path, -ChildPath, -AdditionalChildPath, also
 * abbreviated or attached with a colon) take their own place, the others fill the free places in order. The operands in the order
 * they are written are joined too.
 */
function psJoinedPaths(words) {
  const out = [];
  const seen = new Set();
  // Set when a joined path is not judged (too many joins, or one too long): the caller then refuses the command.
  out.over = false;
  const add = (w, parts) => {
    const clean = parts.filter((x) => typeof x === 'string' && x !== '');
    if (clean.length < 2) return;
    const joined = clean.join('\\');
    if (seen.has(joined)) return;
    // Each distinct joined path adds two entries (backslash and slash forms), so the 64-entry cap is 32 distinct joined paths.
    if (joined.length > 4096 || out.length >= 64) { out.over = true; return; }
    seen.add(joined);
    out.push({ ...w, text: joined, head: 'join-path', redirectTarget: false }, { ...w, text: slash(joined), head: 'join-path', redirectTarget: false });
  };
  const slotOf = (name) => {
    const n = name.toLowerCase();
    if (n.length && 'path'.startsWith(n)) return 'path';
    if (n.length && 'childpath'.startsWith(n)) return 'child';
    if (n.length && 'additionalchildpath'.startsWith(n)) return 'extra';
    return null;
  };
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (typeof w.text !== 'string' || w.text.toLowerCase() !== 'join-path') continue;
    const named = {};
    const positional = [];
    const written = [];
    let pending = null;
    for (let j = i + 1; j < words.length && words[j].seq === w.seq; j++) {
      const t = words[j].text;
      if (typeof t !== 'string') continue;
      const flag = /^-([A-Za-z]+)(?::(.*))?$/.exec(t);
      if (flag) {
        const slot = slotOf(flag[1]);
        if (flag[2] !== undefined && flag[2] !== '') { if (slot) named[slot] = flag[2]; written.push(flag[2]); pending = null; } else pending = slot;
        continue;
      }
      written.push(t);
      if (pending) { named[pending] = t; pending = null; } else positional.push(t);
    }
    const slots = { path: named.path, child: named.child, extra: named.extra };
    for (const k of ['path', 'child', 'extra']) if (slots[k] === undefined && positional.length) slots[k] = positional.shift();
    add(w, [slots.path, slots.child, ...String(slots.extra || '').split(',').map((x) => x.trim())]);
    add(w, written.flatMap((x) => x.split(',')).map((x) => x.trim()));
  }
  return out;
}
/* The words of a command, each comma list of a PowerShell reader followed by the paths inside it. cmd is the whole command of this call. */
function psListWords(words, opts, cmd) {
  const out = [];
  let prev = null;
  const readerOf = (h) => {
    const head = bareHead(h || '').toLowerCase().replace(/\.exe$/, '');
    return PS_LIST_READERS.has(head) && (opts.powershell === true || PS_ONLY_READERS.has(head));
  };
  // PowerShell on Windows takes a backslash as a path separator (gc .\.env), but on another host the file ".\.env" does not exist
  // and the read would be let through; the same word with "/" is judged too.
  // The commands (by sequence number) that name a reader somewhere, so the operand of `$x = gc .\.env` or of `gc (Resolve-Path .\.env)`
  // is a path too.
  const readerSeqs = new Set();
  for (const w of words) if (typeof w.text === 'string' && readerOf(w.text)) readerSeqs.add(w.seq);
  let lastWord = '';
  const push = (x, head) => {
    const backslash = typeof x.text === 'string' && x.text.indexOf('\\') >= 0;
    const reads = readerOf(head) || readerSeqs.has(x.seq) || psPathOperand(lastWord);
    out.push(x);
    const compound = opts.powershell === true && typeof cmd === 'string' && PS_COMPOUND_RE.test(cmd);
    // A word that expands ("$PWD\.env"), or any word of a compound PowerShell statement, is judged with the slash reading too.
    // A lone statement (Write-Output .\.env) has no such reading: it names the file only where a backslash is a separator.
    if (backslash && x.text.length <= 4096 && (reads || compound || PS_EXPANDS_RE.test(x.text))) out.push({ ...x, text: slash(x.text) });
  };
  for (const w of words) {
    push(w, w.head);
    lastWord = w.text;
    // @('a','b'): the opening bracket starts a new command, so the word after "@" takes the head of the "@".
    const lead = prev && prev.text === '@' ? prev : w;
    const before = prev;
    prev = w;
    if (typeof w.text !== 'string' || w.text.indexOf(',') < 0 || w.text.length > 4096) continue;
    // gc ('a','b') and gc -Path ('a','b'): the bracket starts a new command too, so the word has itself as head and the
    // reader is the word before it.
    if (!readerOf(lead.head) && !(before && typeof before.text === 'string' && readerOf(before.head))) continue;
    const inner = w.text.replace(/^@?\(/, '').replace(/\)$/, '');
    const parts = inner.split(',').map((x) => x.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
    // A word that starts or ends with a comma is part of a list that goes on in the next or the previous word (gc a ,b).
    const open = /^,|,$/.test(inner.trim());
    if (parts.length < 2 && !open) continue;
    for (const part of parts) push({ ...w, text: part }, w.head);
  }
  const joined = psJoinedPaths(words);
  for (const j of joined) out.push(j);
  if (joined.over) out.over = true;
  return out;
}
const ANSI_C_SIMPLE = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };

/**
 * Two more readings of a command, for words a shell or cmd.exe rewrites before the program sees them.
 *  - cmd.exe: `^` escapes the next character outside double quotes, and a `^` at the end of a line joins it to the next one,
 *    so `type .e^nv` opens `.env`. Read only where cmd.exe is in play (Windows, or the text names cmd or a batch file): in a
 *    POSIX shell `^` is an ordinary character, and `grep ^.env notes.md` must stay allowed.
 *  - Expansions that leave nothing: an unset or empty variable, `${VAR:0:0}`, `${VAR:-}`, `$@`, `$*` and an empty command
 *    substitution, so `.en${EMPTY}v` and `.e${HOME:0:0}nv` open `.env`. The variable values are the ones the hook sees.
 * The original text is still read as typed; these are extra readings, so a word protected in any of them is refused.
 */
// cmd /v:on (or /v), or setlocal enabledelayedexpansion.
const DELAYED_EXPANSION_RE = /\/v(?::on)?(?=[\s"'\/]|$)|enabledelayedexpansion/i;
const CMD_CONTEXT_RE = /(?:^|[;&|(\"'`])\s*(?:(?:sudo|env|call|start|exec|nohup|time|xargs|command|wine)\s+(?:-\S+\s+)*)*(?:\S*[\\/])?(?:cmd(?:\.exe)?|[^\s;&|()\"'`]*\.(?:bat|cmd))(?=\s|$|[\"'])/i;
function cmdContext(text) {
  return process.platform === 'win32' || CMD_CONTEXT_RE.test(text);
}
function cmdCaretsApply(text) {
  return text.indexOf('^') >= 0 && cmdContext(text);
}
// A caret outside double quotes escapes the next character (an escaped quote does not open a quote); inside double quotes it is literal.
function dropCmdCarets(text) {
  let out = '';
  let inQuote = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') { inQuote = !inQuote; out += c; continue; }
    if (c === '^' && !inQuote) {
      const nx = text[i + 1];
      if (nx === undefined) break;
      if (nx === '\r' && text[i + 2] === '\n') { i += 2; continue; }
      if (nx === '\n') { i++; continue; }
      out += nx;
      i++;
      continue;
    }
    out += c;
  }
  return out;
}
// Every cmd variable unit, with or without a modifier, taken out whole: its value is not known here (an undefined one is empty in a batch file).
// A cmd variable name is anything up to the next % or ! or colon: ProgramFiles(x86), =ExitCode, A.B and A-B are names too.
// Two readings, both judged: a name without spaces or cmd operators (the usual one: it cannot reach into the next command, so
// `echo a! & type .e!X!nv` is read per command), and a name that may hold spaces (`%A B%`), which can pair a % or ! with one of a later command.
const CMD_VAR_UNIT_RE = /%[^%!:\r\n]+(?::[^%!\r\n]*)?%|![^%!:\r\n]+(?::[^%!\r\n]*)?!/g;
const CMD_VAR_UNIT_NARROW_RE = /%[^%!:\s&|<>^"]+(?::[^%!\s&|<>"]*)?%|![^%!:\s&|<>^"]+(?::[^%!\s&|<>"]*)?!/g;
function stripCmdVars(text) {
  return text.replace(CMD_VAR_UNIT_RE, '');
}
// cmd expands a variable inside one command: the wide reading (a name may hold a space or a ^) is applied to each command on its own,
// split at & and | and at line breaks, so `echo a! & type .e!X Y!nv` reads `!X Y!` as one unit and not `! & type .e!`.
function stripCmdVarsPerCommand(text) {
  return text.split(/([&|\r\n]+)/).map((seg, i) => (i % 2 ? seg : stripCmdVars(seg))).join('');
}
function stripCmdVarsNarrow(text) {
  return text.replace(CMD_VAR_UNIT_NARROW_RE, '');
}
const UNIT_DEPTH = 64;
/** True when the word at `i` starts a command: at the start of the body or after ;  &  |  (  { or a line break (blanks skipped). */
function commandStart(text, i, from) {
  let j = i - 1;
  while (j >= from && (text[j] === ' ' || text[j] === '\t')) j--;
  return j < from || ';&|(\n{'.includes(text[j]);
}
/** The index after the esac that closes a case whose body starts at `from` (nested case counted), or -1. Quotes, comments and escapes hide words. */
function caseEnd(text, from) {
  let open = 1;
  let i = from;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '\\') { i += 2; continue; }
    if (c === "'" || c === '"') {
      let k = i + 1;
      while (k < n && text[k] !== c) k += c === '"' && text[k] === '\\' ? 2 : 1;
      i = k + 1;
      continue;
    }
    if (c === '#' && (i === from || /\s/.test(text[i - 1]))) {
      const k = text.indexOf('\n', i);
      if (k < 0) return -1;
      i = k + 1;
      continue;
    }
    if (/[A-Za-z_]/.test(c) && (i === 0 || !/[A-Za-z0-9_]/.test(text[i - 1]))) {
      let k = i;
      while (k < n && /[A-Za-z0-9_]/.test(text[k])) k++;
      const word = text.slice(i, k);
      // A reserved word only where a command starts: `my-esac` or `x esac` in an argument are words of the body.
      if ((word === 'case' || word === 'esac') && commandStart(text, i, from)) {
        if (word === 'case') open++;
        else if (--open === 0) return k;
      }
      i = k;
      continue;
    }
    i++;
  }
  return -1;
}
/**
 * The index after the bracket that closes a ${...} or $(...) whose content starts at `from`, or -1 when there is none (or it is nested
 * over UNIT_DEPTH levels). Bash honours quotes while it looks for the bracket: a `)` or `}` inside '...', "..." or after a backslash does
 * not close the unit, and nested ${ }, $( ) and backticks are units of their own; inside $( ) a bare ( nests too.
 */
function unitEnd(text, from, closer, depth) {
  if (depth > UNIT_DEPTH) return -1;
  const n = text.length;
  let j = from;
  while (j < n) {
    const ch = text[j];
    if (ch === '\\') { j += 2; continue; }
    if (ch === "'") {
      const k = text.indexOf("'", j + 1);
      if (k < 0) return -1;
      j = k + 1;
      continue;
    }
    if (ch === '`') {
      const k = text.indexOf('`', j + 1);
      if (k < 0) return -1;
      j = k + 1;
      continue;
    }
    if (ch === '"') {
      j++;
      for (;;) {
        if (j >= n) return -1;
        const q = text[j];
        if (q === '\\') { j += 2; continue; }
        if (q === '"') { j++; break; }
        if (q === '`') {
          const k = text.indexOf('`', j + 1);
          if (k < 0) return -1;
          j = k + 1;
          continue;
        }
        if (q === '$' && (text[j + 1] === '{' || text[j + 1] === '(')) {
          const e = unitEnd(text, j + 2, text[j + 1] === '{' ? '}' : ')', depth + 1);
          if (e < 0) return -1;
          j = e;
          continue;
        }
        j++;
      }
      continue;
    }
    if (ch === '$' && (text[j + 1] === '{' || text[j + 1] === '(')) {
      const e = unitEnd(text, j + 2, text[j + 1] === '{' ? '}' : ')', depth + 1);
      if (e < 0) return -1;
      j = e;
      continue;
    }
    if (closer === ')' && ch === 'c' && text.startsWith('case', j) && (j === from || /[\s;&|(]/.test(text[j - 1])) && /\s/.test(text[j + 4] || '')) {
      // a case pattern ends in a bare ): skip the whole case ... esac (nested ones counted; quoted words are not keywords)
      const e = caseEnd(text, j + 4);
      if (e < 0) return -1;
      j = e;
      continue;
    }
    if (ch === '(' && closer === ')') {
      const e = unitEnd(text, j + 1, ')', depth + 1);
      if (e < 0) return -1;
      j = e;
      continue;
    }
    if (ch === closer) return j + 1;
    j++;
  }
  return -1;
}
/**
 * The text with every shell expansion unit taken out whole, whatever the environment holds (a variable the hook sees may differ from the
 * agent's shell): balanced ${...} (any operator, nested), $NAME, $1, $@ $* $# $? $$ $!, balanced $(...) and backticks. With
 * `useDefaults`, ${NAME:-word}, ${NAME-word}, ${NAME:=word}, ${NAME=word}, ${NAME:+word} and ${NAME+word} become their word (quotes
 * removed, nested units read the same way). An unbalanced unit leaves the rest of the text as it was.
 */
function stripExpansions(text, useDefaults, mark = '', quotedMark = mark) {
  const n = text.length;
  let out = '';
  let i = 0;
  let sq = false;
  let dq = false;
  while (i < n) {
    const c = text[i];
    if (quotedMark !== mark) {
      // Track quoting so an expansion inside double quotes (no field splitting) gets its own mark.
      if (c === "'" && !dq) sq = !sq;
      else if (c === '"' && !sq) dq = !dq;
      else if (c === '\\' && !sq && text[i + 1] === '"') { out += c + '"'; i += 2; continue; }
    }
    const mk = dq ? quotedMark : mark;
    if (c === '`') {
      const j = text.indexOf('`', i + 1);
      if (j < 0) { out += text.slice(i); break; }
      out += mk;
      i = j + 1;
      continue;
    }
    if (c !== '$' || i + 1 >= n) { out += c; i++; continue; }
    const d = text[i + 1];
    if (d === '{' || d === '(') {
      const j = unitEnd(text, i + 2, d === '{' ? '}' : ')', 0);
      if (j < 0) { out += text.slice(i); break; }
      const content = text.slice(i + 2, j - 1);
      if (d === '{' && useDefaults) {
        const m = /^(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*])(:?[-=+])([\s\S]*)$/.exec(content);
        if (m) out += stripExpansions(m[2], true).replace(/["']/g, '');
        else out += mk;
      } else out += mk;
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(d)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(text[j])) j++;
      out += mk;
      i = j;
      continue;
    }
    if (/[0-9@*#?$!]/.test(d)) { out += mk; i += 2; continue; }
    out += c;
    i++;
  }
  return out;
}
// ${NAME}, ${NAME:-word}, ${NAME-word}, ${NAME:+word}, ${NAME+word}, ${NAME:off} and ${NAME:off:len} (offset and length without a sign: a
// negative one needs a space or parentheses, which this does not read), $@, $* and an empty command substitution.
const EMPTY_EXPANSION_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*|[@*])(?:(:?[-+])([^}$`"'\\]*)|:([0-9]+)(?::([0-9]+))?)?\}|\$[@*]|\$\(\s*(?:true|:)?\s*\)|`\s*(?:true|:)?\s*`/g;
// cmd.exe: %NAME:~off,len% and %NAME:old=new% (and the !NAME...! forms of delayed expansion) give a piece of the value or a replaced one.
const CMD_SLICE_RE = /%([^%!:\s&|<>^"]+):~([0-9]+)(?:,([0-9]+))?%|!([^%!:\s&|<>^"]+):~([0-9]+)(?:,([0-9]+))?!/g;
const CMD_REPLACE_RE = /%([^%!:\s&|<>^"]+):([^%!=~*\r\n][^%!=\r\n]*)=([^%!\r\n]*)%|!([^%!:\s&|<>^"]+):([^%!=~*\r\n][^%!=\r\n]*)=([^%!\r\n]*)!/g;
function dropCmdExpansions(text, env) {
  const val = (name) => {
    const k = Object.keys(env).find((e) => e.toUpperCase() === name.toUpperCase());   // cmd variable names ignore case
    return k !== undefined && env[k] != null ? String(env[k]) : '';
  };
  return text
    .replace(CMD_SLICE_RE, (m, n1, o1, l1, n2, o2, l2) => {
      const v = val(n1 || n2);
      const off = Number(n1 ? o1 : o2);
      const len = n1 ? l1 : l2;
      return len === undefined ? v.slice(off) : v.substr(off, Number(len));
    })
    .replace(CMD_REPLACE_RE, (m, n1, a1, b1, n2, a2, b2) => {
      const v = val(n1 || n2);
      const from = n1 ? a1 : a2;
      return v.replace(new RegExp(from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), () => (n1 ? b1 : b2));
    });
}
/**
 * Expansions read as "any text". The value of `$X`, `${X}`, `$(cmd)`, a backtick substitution, `%X%` or `!X!` is not in the command: an
 * earlier command, `read`, the program's output or an environment the hook does not see can set it to anything. So each unit is
 * replaced by a mark, and a path segment that holds a mark and at least two literal characters of a protected name (.env, .env.*, an SSH
 * private key name) in the right places is refused: `.e${X}v`, `${D}env`, `.e$(echo n)v` and `.e%X:~0,1%v` can all spell `.env`.
 * It does not depend on the environment. What it cannot see is a name that is wholly inside the unit (`cat $(printf .env)` is read
 * through the words of the substitution, `cat ${NAME}` with NAME=.env only through the assignments of the same command).
 * A segment with fewer than two literal characters of the name (`${X}v`, `${CI_ENV}`, `config/${ENV}.json`) is allowed; so is
 * `.example`, `.sample` and `.template` at its end.
 */
const WILD = '\u0001';
// An expansion inside double quotes: bash does not split its value into words there.
const WILDQ = '\u0002';
const WILD_ANY_RE = /[\u0001\u0002]/;
const WILD_NAMES = [
  { name: '.env', tail: false, core: 4 }, { name: '.env.', tail: true, core: 4 },
  ...['rsa', 'dsa', 'ecdsa', 'ed25519', 'xmss'].flatMap((k) => [{ name: 'id_' + k, tail: false, core: 3 + k.length }, { name: 'id_' + k + '_sk', tail: false, core: 6 + k.length }]),
];
const WILD_SAFE_END_RE = /\.(?:example|sample|template)$/;
const WILD_SEGMENT_MAX = 512;
// Can the segment (marks match any text) spell the name, with two or more of its literal characters inside the first `core` characters of the name?
function wildSegmentMatches(seg, t, minLit = 2) {
  const n = seg.length;
  const m = t.name.length;
  const memo = new Map();
  const f = (i, j, c) => {
    const key = (i * (m + 1) + j) * 3 + c;
    const hit = memo.get(key);
    if (hit !== undefined) return hit;
    let r;
    if (i === n) r = j === m && c >= minLit;
    else if (seg[i] === WILD || seg[i] === WILDQ) r = f(i + 1, j, c) || (j < m && f(i, j + 1, c));
    else if (j < m) r = seg[i] === t.name[j] && f(i + 1, j + 1, Math.min(2, c + (j < t.core ? 1 : 0)));
    else r = t.tail && f(i + 1, j, c);
    memo.set(key, r);
    return r;
  };
  return f(0, 0, 0);
}
// Names a glob in a piece can match. The shell globs each word after it splits, so `.e*`, `.en?`, `.en[v]` and `?env` cut off by an
// unquoted expansion can read `.env`. The glob engine is the one the words without expansions use (globRegExp); a mark is any text.
// Like the literal reading, a piece needs two literal characters (a bracket expression counts as one), so `*` or `${X}*` alone is not refused.
const WILD_GLOB_NAMES = ['.env', '.env.local', '.env.example', '.env.sample', '.env.template', ...['rsa', 'dsa', 'ecdsa', 'ed25519', 'xmss'].flatMap((k) => ['id_' + k, 'id_' + k + '_sk', 'id_' + k + '.pub'])];
function wildPieceGlobMatches(piece) {
  if (!/[*?[]/.test(piece)) return false;
  const lits = piece.replace(/\[[^\]]*\]/g, 'x').replace(/[*?]/g, '').length;
  if (lits < 2) return false;
  let re;
  try { re = globRegExp(piece.replace(/[]/g, '*')); } catch (e) { return true; }
  if (re.impossible) return false;
  return WILD_GLOB_NAMES.some((n) => re.test(n));
}
// Can some word the segment may become spell a protected name? An unquoted expansion splits its value into words when the value holds
// spaces, so the segment is also read piece by piece: the start up to the first splitting mark, each piece between two of them, and the
// rest after the last, each with "any text" kept on the cut side. The safe endings (.example ...) apply only to a piece that really ends
// the word, never to the whole segment, because splitting happens before them.
function wildSegmentProtected(seg, minLit = 2) {
  const check = (piece, safe) => {
    if (safe && WILD_SAFE_END_RE.test(piece)) return false;
    for (const t of WILD_NAMES) if (wildSegmentMatches(piece, t, minLit)) return true;
    return wildPieceGlobMatches(piece);
  };
  if (check(seg, true)) return true;
  if (seg.indexOf(WILD) < 0) return false;
  const parts = seg.split(WILD);
  const last = parts.length - 1;
  for (let i = 0; i <= last; i++) {
    if (parts[i] === '' ) continue;
    const piece = (i > 0 ? WILD : '') + parts[i] + (i < last ? WILD : '');
    if (check(piece, i === last)) return true;
  }
  return false;
}
function wildWordProtected(text, minLit = 2) {
  const parts = text.indexOf('=') >= 0 ? [text, text.slice(text.indexOf('=') + 1)] : [text];
  for (const part of parts) {
    let afterMark = false;
    for (const raw of part.split(/[\\/]/)) {
      if (!WILD_ANY_RE.test(raw)) {
        // A glob in a later segment of a word that carries an expansion still reaches the file: `$PWD/.e*`, `${DIR}/.e*`.
        if (afterMark && /[*?[]/.test(raw)) {
          const later = raw.toLowerCase().replace(/^["']+|["']+$/g, '');
          if (!WILD_SAFE_END_RE.test(later) && wildPieceGlobMatches(later)) return true;
        }
        continue;
      }
      afterMark = true;
      const seg = raw.toLowerCase().replace(/^["']+|["']+$/g, '');
      if (seg.length > WILD_SEGMENT_MAX) return true;   // too long to follow: refused, not checked in part
      if (wildSegmentProtected(seg, minLit)) return true;
    }
  }
  return false;
}
function wildText(text) {
  let t = /[$`]/.test(text) ? stripExpansions(text, false, WILD, WILDQ) : text;
  if (/[%!]/.test(t) && cmdContext(text)) t = t.replace(CMD_VAR_UNIT_RE, WILD);
  return t;
}
// The text of a substitution that only prints a word: `$(printf .en)v` and `$(echo .en)v` read as `.env`.
function substitutionOutputs(text) {
  return text.replace(/\$\(([^()]*)\)|`([^`]*)`/g, (m, a, b) => {
    const toks = (a !== undefined ? a : b).trim().split(/\s+/);
    return toks[toks.length - 1].replace(/^["']|["']$/g, '');
  });
}
/*
 * Command substitutions that print a name. `$(printf %s%s .e nv)`, `$(printf '\056env')`, `$(printf '\x2eenv')`, `$(echo .env)`,
 * `$(basename ./x/.env)` and `$(dirname ...)` are worked out the way the shell does it and the output replaces the substitution in a
 * reading of the command, so the name is judged like a name written out. Only a plain command is worked out: no pipe, no variable,
 * no glob, no nested substitution. Anything else is left as it is (see markSuspectSubstitutions for those).
 */
const SUBST_WORK_MAX = 64;
const SUBST_OUT_MAX = 4096;
const SUBST_BODY_MAX = 2048;
// The words of a plain command body, or null when it has anything the shell would expand or chain.
function plainSubstitutionWords(body) {
  if (body.length > SUBST_BODY_MAX) return null;
  const words = [];
  let cur = null;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === "'") {
      const j = body.indexOf("'", i + 1);
      if (j < 0) return null;
      cur = (cur || '') + body.slice(i + 1, j);
      i = j;
    } else if (c === '"') {
      let j = i + 1;
      let buf = '';
      for (; j < body.length && body[j] !== '"'; j++) {
        if (body[j] === '$' || body[j] === '`') return null;
        if (body[j] === '\\' && j + 1 < body.length && '\\"$`'.includes(body[j + 1])) { buf += body[j + 1]; j++; continue; }
        buf += body[j];
      }
      if (j >= body.length) return null;
      cur = (cur || '') + buf;
      i = j;
    } else if (c === '\\') {
      if (i + 1 >= body.length || body[i + 1] === '\n') return null;
      cur = (cur || '') + body[i + 1];
      i++;
    } else if (c === ' ' || c === '\t') {
      if (cur !== null) { words.push(cur); cur = null; }
    } else if ('\n\r|&;<>()$`*?[]{}~#!'.includes(c)) {
      return null;
    } else {
      cur = (cur || '') + c;
    }
  }
  if (cur !== null) words.push(cur);
  return words;
}
// Backslash escapes of printf formats, %b arguments and echo -e: \NNN and \0NNN (octal), \xHH, \uHHHH, \UHHHHHHHH and the one-letter ones.
// A printf FORMAT (format = true) takes at most three octal digits after the backslash, so '\0056' is \005 and a 6; \0NNN (a 0 and up
// to three digits) belongs to %b arguments and echo -e.
const ESCAPE_LETTERS = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', '\\': '\\', '"': '"', "'": "'", '?': '?' };
function decodeShellEscapes(t, format = false) {
  let out = '';
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c !== '\\') { out += c; continue; }
    const n = t[i + 1];
    if (n === undefined) { out += '\\'; break; }
    if (n === 'c') return { text: out, stop: true };
    if (Object.prototype.hasOwnProperty.call(ESCAPE_LETTERS, n)) { out += ESCAPE_LETTERS[n]; i++; continue; }
    let m;
    const rest = t.slice(i + 1, i + 12);
    if ((m = (format ? /^[0-7]{1,3}/ : /^0[0-7]{0,3}/).exec(rest)) || (m = /^[1-7][0-7]{0,2}/.exec(rest))) {
      out += String.fromCharCode(parseInt(m[0], 8) & 0xff);
      i += m[0].length;
    } else if ((m = /^x([0-9A-Fa-f]{1,2})/.exec(rest))) {
      out += String.fromCharCode(parseInt(m[1], 16));
      i += m[0].length;
    } else if ((m = /^u([0-9A-Fa-f]{1,4})/.exec(rest)) || (m = /^U([0-9A-Fa-f]{1,8})/.exec(rest))) {
      const cp = parseInt(m[1], 16);
      out += cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
      i += m[0].length;
    } else {
      out += '\\' + n;
      i++;
    }
  }
  return { text: out, stop: false };
}
// printf FORMAT ARGS...: %s %b %d %i %o %u %x %X %c and %%, no width or flags; the format is used again while arguments are left.
function printfSubstitutionOutput(args) {
  if (args[0] === '--') args = args.slice(1);
  if (!args.length || args[0][0] === '-') return null;
  const fmt = args[0];
  const rest = args.slice(1);
  const pieces = [];
  let lit = '';
  for (let i = 0; i < fmt.length; i++) {
    if (fmt[i] === '\\') { lit += fmt.slice(i, i + 2); i++; continue; }
    if (fmt[i] !== '%') { lit += fmt[i]; continue; }
    const k = fmt[i + 1];
    if (k === undefined || !/[%sbdiouxXc]/.test(k)) return null;
    if (lit) { pieces.push({ lit }); lit = ''; }
    pieces.push({ spec: k });
    i++;
  }
  if (lit) pieces.push({ lit });
  const takes = pieces.some((p) => p.spec && p.spec !== '%');
  let out = '';
  let ai = 0;
  for (let round = 0; round < 64; round++) {
    for (const p of pieces) {
      if (p.lit !== undefined) {
        const d = decodeShellEscapes(p.lit, true);
        out += d.text;
        if (d.stop) return out;
        continue;
      }
      if (p.spec === '%') { out += '%'; continue; }
      const arg = ai < rest.length ? rest[ai] : undefined;
      ai++;
      if (p.spec === 's') out += arg === undefined ? '' : arg;
      else if (p.spec === 'b') {
        const d = decodeShellEscapes(arg === undefined ? '' : arg);
        out += d.text;
        if (d.stop) return out;
      } else if (p.spec === 'c') out += arg === undefined ? '' : arg.slice(0, 1);
      else {
        const num = arg === undefined ? '0' : arg;
        if (!/^-?[0-9]{1,15}$/.test(num)) return null;
        const v = parseInt(num, 10);
        if (p.spec === 'd' || p.spec === 'i') out += String(v);
        else if (v < 0) return null;
        else out += p.spec === 'o' ? v.toString(8) : p.spec === 'u' ? String(v) : p.spec === 'X' ? v.toString(16).toUpperCase() : v.toString(16);
      }
      if (out.length > SUBST_OUT_MAX) return null;
    }
    if (!takes || ai >= rest.length) break;
  }
  return takes && ai < rest.length ? null : out;
}
// The text a plain printf, echo, basename or dirname substitution prints (without its trailing newlines), or null when it is not one of those.
function substitutionPrints(body, echoEscapes = false) {
  const w = plainSubstitutionWords(body);
  if (!w || !w.length) return null;
  const [prog, ...args] = w;
  let out = null;
  if (prog === 'printf') out = printfSubstitutionOutput(args);
  else if (prog === 'echo') {
    // zsh and dash decode backslash escapes in a plain echo (bash does not): with echoEscapes both readings are judged, and -E stays literal.
    let esc = echoEscapes;
    let i = 0;
    while (i < args.length && /^-[neE]+$/.test(args[i])) {
      if (args[i].includes('e')) esc = true;
      if (args[i].includes('E')) esc = false;
      i++;
    }
    out = args.slice(i).join(' ');
    if (esc) out = decodeShellEscapes(out).text;
  } else if (prog === 'basename' || prog === 'dirname') {
    const a = args[0] === '--' ? args.slice(1) : args;
    if (!a.length || a.length > (prog === 'basename' ? 2 : 1) || a.some((x) => x[0] === '-' && x !== '-')) return null;
    const p = a[0].replace(/\/+$/, '');
    if (prog === 'basename') {
      out = p === '' ? (a[0] === '' ? '' : '/') : p.slice(p.lastIndexOf('/') + 1);
      if (a[1] && out.length > a[1].length && out.endsWith(a[1])) out = out.slice(0, -a[1].length);
    } else {
      const cut = p.lastIndexOf('/');
      out = cut < 0 ? (a[0] === '' ? '' : '.') : cut === 0 ? '/' : p.slice(0, cut).replace(/\/+$/, '') || '/';
    }
  }
  if (out === null || out.length > SUBST_OUT_MAX) return null;
  return out.replace(/\n+$/, '');
}
// Calls fn(body) for each $( ) and backtick substitution outside single quotes (at most SUBST_WORK_MAX); a string it returns replaces the
// whole substitution, null keeps it. Nested substitutions stay inside their outer one. When one more substitution follows the last one
// examined, state.capped is set (a caller that cannot leave it unread refuses the command).
function replaceSubstitutions(text, fn, state) {
  let out = '';
  let last = 0;
  let quote = '';
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === "'") { if (ch === "'") quote = ''; continue; }
    if (ch === '\\') { i++; continue; }
    if (ch === '"') { quote = quote === '"' ? '' : '"'; continue; }
    if (ch === "'" && quote === '') { quote = "'"; continue; }
    let body = null;
    let end = i;
    if (ch === '`') {
      let j = i + 1;
      for (; j < text.length && text[j] !== '`'; j++) if (text[j] === '\\') j++;
      if (j >= text.length) continue;
      body = text.slice(i + 1, j);
      end = j;
    } else if (ch === '$' && text[i + 1] === '(' && text[i + 2] !== '(') {
      let depth = 1;
      let j = i + 2;
      for (; j < text.length && depth > 0; j++) {
        if (text[j] === '(') depth++;
        else if (text[j] === ')') depth--;
      }
      if (depth !== 0) continue;
      body = text.slice(i + 2, j - 1);
      end = j - 1;
    }
    if (body === null) continue;
    if (n >= SUBST_WORK_MAX) { if (state) state.capped = true; break; }
    n++;
    const r = fn(body);
    if (r !== null) { out += text.slice(last, i) + r; last = end + 1; }
    i = end;
  }
  return last === 0 ? text : out + text.slice(last);
}
// True when the text holds more substitutions than SUBST_WORK_MAX, so the ones after the cap were not examined.
function substitutionCapReached(text) {
  const state = { capped: false };
  replaceSubstitutions(text, () => null, state);
  return state.capped;
}
// The output as one word: left as it is when it only holds path characters, otherwise single-quoted.
function substitutionWord(out) {
  return /^[A-Za-z0-9_.\/~@%+=:,-]*$/.test(out) ? out : "'" + out.replace(/'/g, "'\\''") + "'";
}
function resolveSubstitutions(text, echoEscapes = false) {
  return replaceSubstitutions(text, (body) => {
    const out = substitutionPrints(body, echoEscapes);
    return out === null ? null : substitutionWord(out);
  });
}
// An output zn cannot work out: a filter or a listing in a file position. `$(echo .evn | tr v n)`, `$(ls -a | grep env)` and
// `cat $(ls .env*)` print a name the hook cannot see. Refused only when the body names something close to a protected file (a prefix of
// one, one with a letter changed, dropped or swapped, or one that holds it), so `$(git rev-parse --show-toplevel)`, `$(mktemp)`,
// `$(pwd)`, `$(date)`, `$(ls -t | head -1)` and `$(git ls-files)` stay allowed.
const SUSPECT_NAMES = ['.env', 'env', 'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'id_xmss', 'rsa', 'dsa', 'ecdsa', 'ed25519', 'xmss', 'credentials', '.netrc', 'netrc', '.npmrc', 'npmrc', '.pypirc', 'pypirc', '.pgpass', 'pgpass', 'secrets.age'];
const SUSPECT_MARK = '\u0003';
// True when a and b differ by one inserted, dropped, changed or swapped letter.
function nearName(a, b) {
  if (a === b) return true;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > 1) return false;
  let i = 0;
  while (i < la && i < lb && a[i] === b[i]) i++;
  if (la === lb) {
    if (a.slice(i + 1) === b.slice(i + 1)) return true;
    return a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
  }
  return la > lb ? a.slice(i + 1) === b.slice(i) : b.slice(i + 1) === a.slice(i);
}
function suspectSubstitutionBody(body) {
  const lower = body.toLowerCase();
  const joined = [];
  for (const stage of lower.split(/[|;&\n]+/)) {
    const toks = stage.split(/[\s<>()$`'"{}=,*?[\]\\]+/).filter(Boolean).slice(1, 65);
    for (let t of toks) {
      joined.push(t);
      t = t.slice(t.lastIndexOf('/') + 1).replace(/^-+/, '');
      if (t.length < 3 || WILD_SAFE_END_RE.test(t)) continue;
      for (const n of SUSPECT_NAMES) {
        if (n.startsWith(t) || (n.length >= 4 && (t.includes(n) || (t.length >= 4 && nearName(t, n))))) return true;
      }
    }
  }
  const all = joined.join('');
  return SUSPECT_NAMES.some((n) => n.length >= 4 && all.includes(n));
}
// A substitution that rewrites text with a filter (rev, base64 -d, tr, sed, cut, awk, xxd ...) after another command, or runs inline code
// (python3 -c, perl -e, node -e, sh -c, eval), can print any name, whatever its words say. A listing or a plain read (ls -t | head -1,
// git ls-files, find, cat list.txt, git rev-parse ...) is not one.
const SUBST_FILTERS = new Set(['rev', 'base64', 'base32', 'basenc', 'tr', 'sed', 'cut', 'awk', 'gawk', 'mawk', 'xxd', 'od', 'hexdump', 'iconv', 'openssl',
  'paste', 'fold', 'tac', 'fmt', 'nl', 'expand', 'unexpand', 'colrm', 'perl', 'python', 'python3', 'ruby', 'php', 'node', 'nodejs', 'lua']);
const SUBST_INTERPRETERS = new Set(['perl', 'python', 'python3', 'ruby', 'php', 'node', 'nodejs', 'lua', 'sh', 'bash', 'zsh', 'dash', 'ksh']);
const SUBST_WRAPPERS = new Set(['env', 'command', 'exec', 'nohup', 'time']);
function filterSubstitutionBody(body) {
  const stages = body.toLowerCase().split(/[|;&\n]+/);
  for (let i = 0; i < stages.length && i < 64; i++) {
    const toks = stages[i].trim().split(/\s+/).filter(Boolean);
    let k = 0;
    while (k < toks.length && (/^[a-z_][a-z0-9_]*=/.test(toks[k]) || SUBST_WRAPPERS.has(toks[k]))) k++;
    if (k >= toks.length) continue;
    const prog = toks[k].slice(toks[k].lastIndexOf('/') + 1);
    if (prog === 'eval') return true;
    const hereText = /<</.test(stages[i]);
    if (SUBST_FILTERS.has(prog) && (i > 0 || hereText)) return true;
    if (SUBST_INTERPRETERS.has(prog) && toks.slice(k + 1).some((x) => /^-[a-z]*[ce]$/.test(x))) return true;
  }
  return false;
}
function markSuspectSubstitutions(text) {
  return replaceSubstitutions(text, (body) => (substitutionPrints(body) === null && (filterSubstitutionBody(body) || suspectSubstitutionBody(body)) ? SUSPECT_MARK : null));
}
const SUSPECT_MESSAGE = (word) => 'zn: ' + word + ' was not read because a command substitution builds the file name from text close to a .env file or a credential file, ' +
  'and zn cannot tell what it prints. Write the file name out in full, or ask the user to run the command.';
function suspectSubstitutionDenial(text) {
  if (!/\$\(|`/.test(text)) return null;
  const marked = markSuspectSubstitutions(text);
  if (marked === text) return null;
  for (const r of [allWords(marked, false), allWords(marked, true)]) {
    if (r.truncated) return TOO_MANY_MESSAGE;
    for (const x of r) {
      if (typeof x.text !== 'string' || x.text.indexOf(SUSPECT_MARK) < 0) continue;
      // echo and printf only print their words; a redirect target is a file whatever the command. What they print can still reach a
      // reader (echo $(...) | xargs cat, echo $(...) > list; xargs cat < list), so a pipe after them, or a redirect on the same
      // command, keeps the word judged as a read.
      const prints = x.head === 'echo' || x.head === 'printf';
      const printsToReader = prints && (x.opAfter === '|' || r.some((y) => y.seq === x.seq && y.redirectTarget));
      if (!x.redirectTarget && !printsToReader && (prints || (x.git && x.sub === 'commit'))) continue;
      return SUSPECT_MESSAGE(x.text.replace(/\u0003/g, '$(...)'));
    }
  }
  return null;
}

const WILD_MESSAGE = (word) => 'zn: ' + word + ' was not read because a variable, a command substitution or a cmd variable makes up part of the name, ' +
  'and what is left could spell a .env file or an SSH private key. Write the file name out in full, or ask the user to run the command.';
function dropEmptyExpansions(text, env) {
  if (/[%!]/.test(text) && cmdContext(text)) text = dropCmdExpansions(text, env);
  if (!/[$`]/.test(text)) return text;
  return text.replace(EMPTY_EXPANSION_RE, (m, name, op, word, off, len) => {
    if (!name) return '';
    const isSet = Object.prototype.hasOwnProperty.call(env, name) && env[name] != null;
    const v = isSet ? String(env[name]) : '';
    if (op) {
      const set = op[0] === ':' ? v !== '' : isSet;
      return op.endsWith('-') ? (set ? v : word) : (set ? word : '');
    }
    if (off === undefined) return v;
    return len === undefined ? v.slice(Number(off)) : v.substr(Number(off), Number(len));
  });
}

/* The command with each bash $'...' word decoded and quoted again as a plain '...' word, and $"..." read as "...". */
function decodeAnsiC(cmd) {
  return cmd.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (m, body) => {
    const text = body.replace(/\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c[\s\S]|[\s\S])/g, (e, x) => {
      if (/^[xuU]/.test(x)) {
        const n = parseInt(x.slice(1), 16);
        return n <= 0x10ffff ? String.fromCodePoint(n) : '';
      }
      if (/^[0-7]/.test(x)) return String.fromCharCode(parseInt(x, 8) & 0xff);
      if (x[0] === 'c' && x.length === 2) return String.fromCharCode(x.charCodeAt(1) & 0x1f);
      return Object.prototype.hasOwnProperty.call(ANSI_C_SIMPLE, x) ? ANSI_C_SIMPLE[x] : '\\' + x;
    });
    // Bash ends the string at the first NUL character.
    return "'" + text.split('\0')[0].replace(/'/g, "'\\''") + "'";
  }).replace(/\$"/g, '"');
}

// <rev>:<path> and :<path> name a file as git stores it (HEAD:.env, main~2:app/.env, :0:.env).
const GIT_OBJECT_RE = /^[^\s:]*:(?:[0-3]:)?([^:\s]\S*)$/;
// git subcommands that print or restore a file's stored content or history.
const GIT_READ_SUBCMDS = new Set(['show', 'log', 'diff', 'grep', 'archive', 'checkout', 'restore', 'blame', 'annotate', 'cat-file',
  'whatchanged', 'format-patch', 'difftool', 'stash', 'cherry-pick', 'apply', 'am']);
const GIT_VALUE_OPTS = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--exec-path', '--super-prefix', '--config-env']);

function isGit(head) {
  return String(head || '').replace(/\.exe$/, '') === 'git';
}

// Programs that run the next command: git behind them is still git. For each, the short options that take a value
// (skipped with it); every other option is a flag. A wrapper not listed here, or a chain that does not resolve, falls
// back to the first word that is git (a refused command is the safe side).
const GIT_WRAPPERS = {
  sudo: 'ugphCDrtUTR', doas: 'uC', env: 'uCS', command: '', nohup: '', time: 'fo', builtin: '', exec: 'a', nice: 'n', timeout: 'sk',
  xargs: 'IinLPdEsa', setsid: '', ionice: 'cnpPu', stdbuf: 'ioe', busybox: '',
  chrt: 'TPD', taskset: 'c', chroot: 'ug', runuser: 'ugGsw', unbuffer: '', strace: 'eopsuEaOSbPIX', ltrace: 'eopsunal', nsenter: 'tSG', flock: 'wE',
  unshare: 'RwSG', setpriv: '', prlimit: 'po', numactl: 'NmiCpw', 'systemd-run': 'pEHMuD', pkexec: '', watch: 'n', parallel: 'jnNSaILlCdP',
  cpulimit: 'lpe', faketime: '', bwrap: '', firejail: '', gosu: '', 'su-exec': '', setarch: '', linux32: '', linux64: '', newgrp: '',
  'xvfb-run': 'efnpsw', torify: 'aPup', torsocks: 'aPup',
};
// Wrappers that take positional arguments before the command: chrt <priority>, taskset <mask> (not with -c), chroot <newroot>, flock <lock>.
const WRAPPER_POSITIONAL = { chrt: 1, taskset: 1, chroot: 1, flock: 1, faketime: 1, gosu: 1, 'su-exec': 1, setarch: 1, newgrp: 1 };
// Long options of each wrapper that take the next word as their value, from its own manual (--opt=value is one word either way).
// Per wrapper: a name is read the way that tool reads it, and a long option not listed for the wrapper is a flag (so the chain is
// unsure and the later words are read as commands too). sudo --shell and --login, nsenter --pid and --user are flags.
const WRAPPER_LONG_VALUE = {
  sudo: new Set(['--user', '--group', '--host', '--prompt', '--chdir', '--role', '--type', '--close-from', '--other-user', '--command-timeout', '--chroot']),
  env: new Set(['--unset', '--chdir', '--split-string', '--argv0']),
  time: new Set(['--format', '--output']),
  nice: new Set(['--adjustment']),
  timeout: new Set(['--signal', '--kill-after']),
  xargs: new Set(['--max-args', '--max-procs', '--delimiter', '--arg-file', '--max-lines', '--max-chars', '--process-slot-var']),
  ionice: new Set(['--class', '--classdata', '--pid', '--pgid', '--uid']),
  stdbuf: new Set(['--input', '--output', '--error']),
  chrt: new Set(['--sched-runtime', '--sched-period', '--sched-deadline']),
  chroot: new Set(['--userspec', '--groups']),
  runuser: new Set(['--user', '--group', '--supp-group', '--shell', '--command', '--whitelist-environment', '--session-command']),
  unshare: new Set(['--root', '--wd', '--setuid', '--setgid', '--propagation', '--map-user', '--map-group', '--map-users', '--map-groups', '--monotonic', '--boottime', '--setgroups']),
  setpriv: new Set(['--reuid', '--regid', '--ruid', '--rgid', '--euid', '--egid', '--groups', '--inh-caps', '--ambient-caps', '--bounding-set', '--securebits', '--pdeathsig', '--selinux-label', '--apparmor-profile', '--landlock-access', '--landlock-rule']),
  prlimit: new Set(['--pid', '--output']),
  numactl: new Set(['--cpunodebind', '--cpubind', '--membind', '--interleave', '--preferred', '--physcpubind', '--preferred-many', '--weighted-interleave']),
  'systemd-run': new Set(['--unit', '--description', '--slice', '--property', '--setenv', '--working-directory', '--uid', '--gid', '--nice', '--on-active', '--on-boot', '--on-startup', '--on-unit-active', '--on-unit-inactive', '--on-calendar', '--timer-property', '--service-type', '--host', '--machine', '--root']),
  pkexec: new Set(['--user']),
  watch: new Set(['--interval']),
  parallel: new Set(['--jobs', '--max-args', '--delimiter', '--arg-file', '--sshlogin', '--colsep', '--results', '--joblog', '--delay', '--timeout', '--retries', '--halt', '--workdir', '--wd', '--tmpdir', '--header', '--sshloginfile', '--slf', '--rpl']),
  cpulimit: new Set(['--limit', '--pid', '--exe']),
  bwrap: new Set(['--tmpfs', '--proc', '--dev', '--dir', '--chdir', '--unsetenv', '--uid', '--gid', '--hostname', '--perms', '--size', '--seccomp', '--args', '--sync-fd', '--userns', '--userns2', '--pidns', '--cap-add', '--cap-drop', '--lock-file', '--exec-label', '--file-label', '--block-fd', '--info-fd', '--json-status-fd', '--mqueue', '--remount-ro', '--userns-block-fd', '--add-seccomp-fd', '--tmp-overlay', '--ro-overlay', '--overlay-src']),
  'xvfb-run': new Set(['--error-file', '--server-num', '--auth-file', '--server-args', '--xauth-protocol', '--wait']),
  flock: new Set(['--timeout', '--wait', '--conflict-exit-code', '--command']),
  nsenter: new Set(['--target', '--setuid', '--setgid']),
};
// Long options that take more than one following word (bwrap --bind SRC DEST): the number of words each takes.
const WRAPPER_LONG_MULTI = {
  bwrap: { '--bind': 2, '--bind-try': 2, '--ro-bind': 2, '--ro-bind-try': 2, '--dev-bind': 2, '--dev-bind-try': 2, '--symlink': 2, '--file': 2,
    '--bind-data': 2, '--ro-bind-data': 2, '--setenv': 2, '--chmod': 2, '--overlay': 3 },
};
const NO_LONG_VALUE = new Set();
// A word taken as an option's value that names a program zn reads (rm, sh, find, curl ...) may really be the program, if the
// option was guessed wrong: the chain is then unsure, so that word and the later ones are read as commands too.
const SKIPPED_PROGRAM_RE = /^(?:rm|rmdir|del|erase|rd|ri|remove-item|shred|mkfs[a-z0-9.]*|mke2fs|mkswap|wipefs|blkdiscard|dd|find|chmod|chown|chgrp|setfacl|chattr|icacls|takeown|sgdisk|fdisk|cfdisk|gdisk|cgdisk|sfdisk|parted|cryptsetup|nvme|diskutil|sh|bash|zsh|dash|ksh|ash|mksh|rbash|fish|csh|tcsh|nu|su|eval|cmd|pwsh|powershell|python[0-9.]*|perl|ruby|node|curl|wget|wget2|iwr|irm|aria2c|fetch|http|https|xh|xhs|lynx|w3m|links|elinks|axel|lwp-request)$/i;
const skippedIsProgram = (t) => SKIPPED_PROGRAM_RE.test(String(t).replace(/^\(+/, '').split(/[\\/]/).pop());
// A word in command position that reads like an option value, not a program: a number or duration (10, +5, 1e3),
// a one-letter mode (stdbuf L), a user:group, a list or a format (%e).
const VALUE_LIKE_RE = /^[+-]?[0-9.]|^[A-Z]$|[:,%]/;

function wordIsGit(text) {
  return isGit(String(text).replace(/^\(+/, '').split(/[\\/]/).pop().toLowerCase());
}

/*
 * The index of the word after a wrapper and its options (and the values some take), env's assignments and timeout's duration.
 * With `info`, info.unsure is set when the chain may not end on the program: an option was read as a flag (it may take a
 * value zn does not know of, or be an abbreviation such as --adj, which GNU tools accept), or the word reached reads like an
 * option value. Callers then also read the later words as possible commands, so an unknown option cannot hide one.
 */
function skipWrapper(words, k, name, info) {
  const valueOpts = GIT_WRAPPERS[name];
  let sawC = false;
  let unsure = false;
  const textAt = (j) => (typeof words[j] === 'string' ? words[j] : words[j].text);
  k++;
  while (k < words.length) {
    const t = textAt(k);
    if (t === '--') { k++; break; }
    if (t.startsWith('--') && t.length > 2) {
      const multi = (WRAPPER_LONG_MULTI[name] || {})[t] || 0;
      const valued = !t.includes('=') && (multi > 0 || (WRAPPER_LONG_VALUE[name] || NO_LONG_VALUE).has(t));
      if (!valued && !t.includes('=')) unsure = true;
      if (valued && k + 1 < words.length && skippedIsProgram(textAt(k + 1))) unsure = true;
      k += valued ? 1 + (multi || 1) : 1;
      continue;
    }
    if (t.startsWith('-') && t.length > 1) {
      if (t === '-c') sawC = true;
      // -n, -E, -En: flags; a cluster ending in an option that takes a value (sudo -u root) takes the next word.
      const valued = /^-[A-Za-z]+$/.test(t) && valueOpts.includes(t[t.length - 1]);
      if (!valued) unsure = true;
      if (valued && k + 1 < words.length && skippedIsProgram(textAt(k + 1))) unsure = true;
      k += valued ? 2 : 1;
      continue;
    }
    if (name !== 'timeout' && ASSIGNMENT_RE.test(t)) { k++; continue; }
    break;
  }
  // timeout's first operand is the duration, whatever its spelling (5, 1.5m, inf, 1e3, +5, 0x10): GNU reads it with strtod.
  if (name === 'timeout' && k < words.length) k++;
  if (WRAPPER_POSITIONAL[name] && k < words.length && !(name === 'taskset' && sawC)) {
    // A positional that is a program zn reads (setarch rm -rf DIR: no architecture given) may be the command itself.
    if (skippedIsProgram(textAt(k))) unsure = true;
    k += WRAPPER_POSITIONAL[name];
  }
  if (info && (unsure || (k < words.length && VALUE_LIKE_RE.test(textAt(k))))) info.unsure = true;
  return k;
}

/* The index of the word that is git in a simple command, directly or behind wrappers; -1 when it is not git. */
function gitStart(words) {
  let k = words.findIndex((x) => !ASSIGNMENT_RE.test(x.text));
  if (k < 0) return -1;
  const first = k;
  for (let guard = 0; guard < 16; guard++) {
    if (wordIsGit(words[k].text)) return k;
    const name = String(words[k].text).replace(/^\(+/, '').split(/[\\/]/).pop().toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) break;
    k = skipWrapper(words, k, name);
    if (k >= words.length) break;
  }
  // The chain did not resolve to git: the first word that is git counts as the start, so nothing slips past.
  for (let j = first; j < words.length; j++) if (wordIsGit(words[j].text)) return j;
  return -1;
}

// A git pathspec starts with :(magic) or :/ ... before the path (':(top).env', ':/.env', ':(glob)**/.env').
const PATHSPEC_MAGIC_RE = /^:(?:\([^)]*\)|[\/!^])+(?=.)/;

/* The subcommand of a git command: the first word after git that is not a global option (git -C app -c k=v log). */
function gitSubcommand(words) {
  let k = words.findIndex((x) => !ASSIGNMENT_RE.test(x.text));
  for (k++; k < words.length; k++) {
    const t = words[k].text;
    if (GIT_VALUE_OPTS.has(t)) { k++; continue; }
    if (t.startsWith('-')) continue;
    return t.toLowerCase();
  }
  return '';
}

// log, diff and show print only names or counts with one of these options...
const GIT_SUMMARY_OPTS = new Set(['--stat', '--shortstat', '--numstat', '--name-only', '--name-status', '--summary', '--dirstat', '--compact-summary']);
// ...as long as every other option is one that cannot add file content (an allowlist: -U3, --binary or
// --patch-with-stat bring the patch back, and git has many such options).
const GIT_SAFE_OPTS_RE = /^(?:--(?:stat|shortstat|numstat|name-only|name-status|summary|dirstat|compact-summary)(?:=[\w,.%-]*)?|--oneline|--no-color|--color(?:=\w+)?|--decorate(?:=\w+)?|--no-decorate|--graph|--reverse|--all|--follow|--no-merges|--merges|--first-parent|--abbrev-commit|--no-abbrev-commit|--cached|--staged|--no-renames|--relative|--date=[\w:%.-]+|--(?:since|until|after|before|author|committer|grep)=[^\s]*|--max-count=\d+|-n|-\d+|--(?:format|pretty)=[^\s]*)$/;

/* Whether a git command prints or brings back a file's stored content. Steps that only clean up stay allowed:
   git restore --staged .env, git checkout -- .env (from the index to disk), git stash push -- .env, git log --stat -- .env. */
function gitReadsContent(sub, args) {
  if (!GIT_READ_SUBCMDS.has(sub)) return false;
  const a = args || [];
  const at = a.findIndex((x) => x.toLowerCase() === sub);
  const rest = at >= 0 ? a.slice(at + 1) : a;
  const dashdash = rest.indexOf('--');
  const before = dashdash >= 0 ? rest.slice(0, dashdash) : rest;
  const positional = before.filter((x) => !x.startsWith('-'));
  if (sub === 'stash') return positional[0] === 'show';
  if (sub === 'restore') return rest.some((x) => x.startsWith('-s') || x.startsWith('--source'));
  // checkout <rev> -- <file> (or checkout <rev> <file>) brings back a stored copy; checkout -- <file> uses the index.
  if (sub === 'checkout') return dashdash >= 0 ? positional.length > 0 : positional.length > 1;
  if (['log', 'diff', 'show', 'whatchanged'].includes(sub)) {
    const opts = before.filter((x) => x.startsWith('-'));
    const summary = opts.some((x) => GIT_SUMMARY_OPTS.has(x.split('=')[0]));
    // git log --oneline lists commits only; git show --oneline still prints the patch.
    const listOnly = sub === 'log' && opts.includes('--oneline');
    if ((summary || listOnly) && opts.every((x) => GIT_SAFE_OPTS_RE.test(x))) return false;
  }
  return true;
}

function gitHistoryDenial(text) {
  return 'zn: this git command reads the stored content or history of ' + path.basename(text) + ', which zn treats as holding secrets, ' +
    'so it was not run. If the repository holds real values in it, tell the user: they should be rotated and removed from the history.';
}

/* A git object word whose path is a .env or credential file. The stored copy cannot be checked for values without
   running git, and a .env kept in the repository with values is the case to stop, so it is refused. */
function gitObjectDenial(text, opts) {
  const m = GIT_OBJECT_RE.exec(text);
  if (!m || /^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return null;
  // git drops leading ./ from the path (HEAD:././.env is .env).
  const file = m[1].replace(/^(?:\.\/)+/, '');
  const c = bothReadings(file, opts, (o) => {
    const k = classifyPath(file, o) || classifyPath(path.basename(file), o);
    return k && k.kind !== 'agent_config' ? k : null;
  });
  if (!c) return null;
  return 'zn: ' + text + ' reads ' + path.basename(file) + ' from the git repository, and zn treats that file as holding secrets, ' +
    'so it was not read. If the repository holds real values in it, tell the user: they should be rotated and removed from the history.';
}

// Commands that change the directory the rest of the command runs in.
const CD_CMDS = new Set(['cd', 'chdir', 'pushd', 'sl', 'set-location', 'push-location']);
// Interpreters and shells whose code argument can name a file inside quotes or brackets.
/* Whether a program of the command starts an interpreter with code in its arguments: env node -e "...", uv run python -c "...". The
   interpreter is then a word and not the command's own name. Without an option that takes code (apt install python) nothing is run. */
function codeBehindProgram(words, fed) {
  let seq = null; // the command whose words follow an interpreter
  let bare = false; // no script after it yet: it reads its code from the input
  let input = false; // the input is named as the script (python3 - one two): the words after it are arguments
  let comment = null;
  for (const w of words) {
    if (typeof w.text !== 'string' || w.redirectTarget || w.input) continue;
    if (w.text.startsWith('#')) comment = w.seq; // #!/usr/bin/env bash
    if (w.seq === comment) continue;
    if (bare && w.seq !== seq) return true;
    if (w.head !== '' && w.text !== w.head && CODE_CMDS_RE.test(programName(w.text))) { seq = w.seq; bare = fed; input = false; }
    else if (seq !== null && w.seq === seq) {
      if (CODE_OPTION_RE.test(w.text)) return true;
      // An empty word is what is left of <(echo '...').
      if (fed && /^(?:|-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/.test(w.text)) input = true;
      if (!input && !w.text.startsWith('-') && w.text !== 'run') bare = false; // deno run -, bun run -
    }
  }
  return bare;
}
const FED_RE = /(?:^|[^|])\|(?!\|)|<<|<\(/; // a pipe, a here-document, a here-string or a process substitution
const CODE_WORD_RE = /[^\s'"`$(){};|&<>=,]+/g;
/* Whether the code is a part of the text that starts and ends where a word of CODE_WORD_RE can start and end. */
function standsIn(text, code) {
  const at = text.indexOf(code);
  if (at < 0) return false;
  const edge = (c) => c === '' || /[\s'"`$(){};|&<>=,]/.test(c);
  return edge(text.charAt(at - 1)) && edge(text.charAt(at + code.length));
}
/* What code adds to the home folder, from the word at k: the rest of a path as one word, or its parts as up to four words.
   A folder with another part after it is not judged alone: join(homedir(), '.config', 'app') is not the whole of ~/.config. That
   folder is never judged alone: ordinary code asks for it all the time, and what is protected in it has a name of its own. */
function pathsAfterHome(tokens, k, word, namesHome, code) {
  const whole = /^(?:HOME|%s)?(\/\.[A-Za-z].*)/.exec(word); // $HOME/.zn/config.json, '%s/.zn/config.json' % home
  const isConfig = /^\/?\.config\/?$/i.test(whole ? whole[1] : word);
  if (whole && !isConfig) return [whole[1]];
  if (/^HOME\/./.test(word) && !whole) return [word.slice(4)];
  if (!namesHome || !(whole || /^\.[A-Za-z]/.test(word))) return [];
  const start = tokens[k].index;
  // A name stands at the start of a string. p.parse_args().config, ",".join(x) and "a b .config" name no path.
  if (!whole && (!/(?:['"`]|\bq[qw]?[({])$/.test(code.slice(Math.max(0, start - 4), start)) || code[start + word.length] === '(')) return [];
  const out = [whole ? whole[1].replace(/\/$/, '') : `/${word.replace(/\/$/, '')}`];
  for (let n = k + 1; n < tokens.length && n < k + 12 && out.length < 4; n++) {
    const part = tokens[n][0].replace(/\\+$/, '');
    if (part && !/^[/+.]$/.test(part)) out.push(`${out[out.length - 1]}/${part}`);
    if (/^\.[A-Za-z]/.test(part)) break; // a file whose name starts with a dot, or the next name of a list, which is read on its own
  }
  const end = start + word.length;
  return isConfig || /^[\\'"]+\s*[,/]\s*[\\'"]+/.test(code.slice(end, end + 40)) ? out.slice(1) : out;
}
/* The files that the program text of awk or sed opens by itself: getline < "file", print > "file", system("cat file"), w file. */
function programTextFiles(w) {
  if (typeof w.text !== 'string' || !w.head || w.text.length > 4096) return [];
  const name = programName(w.head);
  const out = [];
  if (/^[gmn]?awk$/.test(name) && /\bgetline\b|\bsystem\s*\(|[|>]\s*["(]/.test(w.text)) {
    for (const m of w.text.matchAll(/"([^"\n]*)"/g)) out.push(...m[1].split(/[\s'\\]+/));
  } else if (/^g?sed$/.test(name)) {
    for (const m of w.text.matchAll(/(?:^|[\s;{}\/\d$])[wWrR]\s+([^\s;}]+)/g)) out.push(m[1]);
  }
  return out.filter((t) => /[./]/.test(t) && !/[*?[\]]/.test(t));
}
// The home folder, as code names it.
const CODE_HOME_RE = /homedir|expanduser|Path\.home|Dir\.home|\bHOME\b|USERPROFILE/;
// -c, -e, -ne, -pe, -lc, --eval, --print, eval, -Command, /c, also with the code glued to it (-c'...', --eval=...).
const CODE_OPTION_RE = /^(?:-[A-Za-z]*[ceEpr](?![A-Za-z]*$)|-[A-Za-z]{0,5}[ceEpr]$|--(?:eval|print|run|command|execute)(?:=|$)|eval$|-(?:command|encodedcommand)$|\/[ck]$)/;
const CODE_CMDS_RE = /^(?:(?:python|pypy|ipython|node|nodejs|ruby|perl|php|lua)[0-9.]*|py|deno|bun|tsx|ts-node(?:-[a-z]+)?|jruby|r|rscript|julia|osascript|pwsh(?:-preview)?|powershell|bash|sh|zsh|dash|ksh|fish|cmd|iex|invoke-expression)(?:\.exe)?$/;
const CD_BASES_MAX = 16; // above it, folders that are not on disk and lead to the same places are taken as one (oneOfEach)
const CD_BASES_FULL = 256; // above it, the command is refused
/* The most ".." a word can have once the shell has expanded it: no end when it has a variable whose value zn does not know, a substitution,
   or a pattern, a list, a quote or a backslash next to a "." (.{.,x} and .? can be ".."). */
function upsIn(w, opts) {
  let t = String(w.text);
  if (t.includes('$')) {
    const unknown = opts.unknownVars;
    if (!unknown || !unknown.size) t = expandEnv(t, opts.env || process.env).text.replace(/\$(?:PWD\b|\{PWD\})/g, '');
  }
  if (/[$`]/.test(t) || (t.includes('.') && /[{}*?[\]()'"\\]/.test(t.replace(/\\(?=\.\.(?:\\|$)|\w)/g, '/')))) return Infinity;
  return t.split('..').length - 1;
}
/* One folder of each group of folders that are not on disk and from which every name of the command leads to the same place: the same folder on
   disk above them, and as many missing names below it. What a missing folder is called counts only when a rule knows the name (.claude,
   hooks). No folder is left out without another that stands for it, so it does not matter which program of the command makes it.
   `ups` is how many ".." one word (or one simple command) still to come can have. With `steps` (more cd follow), the folder on disk and
   the first `ups` missing names below it are kept too: a cd that goes up from a deeper one leads to one of them, or stays as deep. */
function oneOfEach(dirs, ups, opts, there, steps = false) {
  const known = ruleNames(opts);
  const out = new Map();
  for (const d of dirs) {
    let key = d;
    const above = [];
    if (leadsFar(d) === null && !there(d)) {
      const names = [];
      let on = d;
      for (; !there(on) && path.dirname(on) !== on; on = path.dirname(on)) {
        if (steps && on !== d) above.push(on);
        names.unshift(keyOf(path.basename(on)));
      }
      const named = known(on, names);
      // Below more missing folders than there are ".." to come, no name comes back to the disk.
      const plain = !named.some(Boolean);
      key = on + '\0' + (plain ? Math.min(names.length, ups + 1) : named.join('/'));
      if (steps && plain) {
        if (!out.has(on)) out.set(on, on);
        above.reverse().slice(0, ups).forEach((a, i) => { const k = on + '\0' + (i + 1); if (!out.has(k)) out.set(k, a); });
      }
    }
    if (!out.has(key)) out.set(key, d);
  }
  return [...out.values()];
}

/* On Windows the `$` of a share name is part of the name, not a variable: the drive share of this machine (\\localhost\c$\...,
   \\127.0.0.1\c$\..., its own name or the ::1 literal; thisMachine) and the WSL file share (\\wsl$\...), in either separator and
   also with the one leading separator the Windows reading of an unquoted word keeps. Those `$` are taken out before a cd target
   is checked for a variable. A drive share of another machine and any other `$` ($VAR, ${...}, $(...)) still make the target
   one zn cannot follow. */
const SHARE_DOLLAR_RE = /^([\\/]{1,2})(?:(wsl)\$(?=[\\/]|$)|([^\\/$`]+)([\\/])([A-Za-z])\$(?=[\\/]|$))/i;
function withoutShareDollar(target, env) {
  if (process.platform !== 'win32') return target;
  return target.replace(SHARE_DOLLAR_RE, (m, lead, wsl, host, sep, drive) => {
    if (wsl) return lead + wsl;
    return thisMachine(host, env) ? lead + host + sep + drive : m;
  });
}

function bareHead(h) {
  const s = String(h || '');
  return s.charCodeAt(0) === 40 ? s.replace(/^\(+/, '') : s;
}

/* The directories a relative path in the command may be read from: the working directory and every place a cd in it
   may lead to (a cd that fails leaves the command where it was, so earlier places stay). `unknown` is set when a cd goes
   somewhere zn cannot follow (cd -, cd $DIR, cd $(...)): it may also fail, so the places before it stay and a later cd is followed
   from them. `moved` is set when the command has any cd at all, `full` when it can lead to more places than zn follows. */
function cdBasesOf(readings, opts, own = false) {
  const home = opts.home || os.homedir();
  const env = opts.env || process.env;
  const cwd = path.resolve(opts.cwd || process.cwd());
  const all = new Set([cwd]);
  let unknown = false;
  let moved = false;
  let agentsDir = false;
  let full = false;
  const looked = new Map(); // a folder -> whether it is on disk: looked up once for the whole command
  const there = (d) => { if (!looked.has(d)) { overBudget(opts.budget, 1); looked.set(d, exists(d)); } return looked.get(d); };
  // Where a cd to `target` leads from `b`: looked up on disk once for the whole command, each at the cost of one look.
  const known = new Map();
  const leadsTo = (b, target) => {
    const key = b + '\0' + target;
    if (known.has(key)) return known.get(key);
    overBudget(opts.budget, 1);
    const lex = path.resolve(b, target);
    // cd ag, cd -P ag/..: with ag a link into .agents, the real place is the hook folder.
    const pd = physicalDotDot(target, b);
    const to = { places: new Set([lex]), agents: false };
    if (pd) to.places.add(pd);
    for (const x of pd ? [lex, pd] : [lex]) {
      const real = realOf(x, process.platform === 'win32' ? fs.realpathSync : fs.realpathSync.native);
      if (real !== null) to.places.add(real);
    }
    for (const x of to.places) if (x !== lex && AGENTS_SEG_RE.test(slash(x)) && !AGENTS_SEG_RE.test(slash(lex))) to.agents = true;
    known.set(key, to);
    return to;
  };
  for (const words of readings) {
    if (full) break;
    let bases = [cwd];
    // The places before the last cd: cd - and popd lead back there (every place visited stays in `all`).
    let before = null;
    const elsewhere = ofEnvOrGit(words, own);
    let rest = null;
    const toCome = (k) => {
      if (!rest) { rest = new Array(words.length + 1).fill(0); for (let i = words.length - 1; i >= 0; i--) rest[i] = Math.max(rest[i + 1], upsIn(words[i], opts)); }
      return rest[k + 1];
    };
    // The home folder too: cd $(true) and cd $UNSET go there. It is only where a later cd starts from.
    const lost = (t) => { unknown = true; before = bases; if (/[$`]/.test(t) && !bases.includes(home)) bases = [...bases, home]; };
    for (let k = 0; k < words.length; k++) {
      // Found by its text, not by the command's head, so { cd x; ... } and if cd x; then ... count too.
      // env -C DIR, env --chdir=DIR and git -C DIR run the rest of the command in DIR, like a cd.
      let chdir = null;
      const word = words[k].text.replace(/^[({]+/, '').toLowerCase();
      // popd returns to the place before the last cd or pushd of this command; without one it leads where zn cannot see.
      if (word === 'popd' || word === 'pop-location') {
        moved = true;
        if (!before) { lost(''); continue; }
        const back = before;
        before = bases;
        bases = [...new Set([...bases, ...back])];
        continue;
      }
      if (!CD_CMDS.has(word)) {
        const opt = words[k].text;
        if (!elsewhere[k] || !/^(?:-C|--chdir(?:=.*)?)$/.test(opt)) continue;
        if (opt.startsWith('--chdir=')) chdir = opt.slice(8);
        else if (words[k + 1] && words[k + 1].seq === words[k].seq) chdir = words[k + 1].text;
        if (chdir === null || chdir === '') continue;
      }
      moved = true;
      // Past the budget, the rest cannot be followed (leadsTo spends it).
      if (overBudget(opts.budget, 1)) { full = true; break; }
      // The target: the next word of the same simple command that is not an option (cd -P dir, Set-Location -Path dir).
      let t = chdir !== null ? chdir.replace(/^["']|["']$/g, '') : '~';
      for (let j = k + 1; chdir === null && j < words.length && words[j].seq === words[k].seq; j++) {
        const bare = words[j].text.replace(/^["']|["']$/g, '');
        const x = /\{[^{}]*,[^{}]*\}$/.test(bare) ? bare : bare.replace(/[;)}]+$/, ''); // cd {a,b} keeps its braces
        if (!x || words[j].redirectTarget || words[j].input || (x.startsWith('-') && x !== '-')) continue; // cd <x in: x is no folder
        if (/^\/d$/i.test(x) && words[j + 1] && words[j + 1].seq === words[k].seq) continue; // cd /d DIR of cmd: an option, not drive D
        t = x;
        break;
      }
      // cd - returns to the place before the last cd of this command (the one before the command is not known).
      if (t === '-' && chdir === null && before) {
        const back = before;
        before = bases;
        bases = [...new Set([...bases, ...back])];
        continue;
      }
      const expandedTarget = t === '-' ? '-' : expandEnv(expandHome(t, home), env).text;
      // The $ of a local share name (c$ of \\localhost\c$, wsl$ of \\wsl$) is part of the name (withoutShareDollar): such a cd is
      // followed, so the place it leads to is judged. Any other $ is a folder zn cannot follow.
      const dollarless = withoutShareDollar(expandedTarget, env);
      if (expandedTarget === '-' || /[$`]/.test(dollarless)) { lost(dollarless); continue; }
      // cd d? and cd {a,b} enter what the shell makes of them, or fail: each folder they can name is followed from every place.
      let named = null;
      if (/[*?[{]/.test(dollarless)) {
        unknown = true;
        const lists = expandBraces(expandedTarget);
        if (!lists) { full = true; break; }
        named = lists.filter(Boolean).flatMap((x) => (/[*?[]/.test(x) ? bases.flatMap((b) => namesOnDisk(winSpelled(x).text, b, opts.budget, true).map((n) => n.path)) : [x]));
      }
      // A Windows spelling (/c/x, //c/x) is mapped to the drive form first. One that names no drive is a folder zn cannot follow.
      const spelledTarget = winSpelled(expandedTarget);
      if (spelledTarget.unresolved) { lost(''); continue; }
      // PowerShell and cmd enter `cd /c/x` literally (C:\c\x), Git Bash, Cygwin and WSL as C:\x: both places are bases.
      const targets = named || [spelledTarget.text];
      if (!named && process.platform === 'win32' && spelledTarget.text !== expandedTarget) targets.push(expandedTarget);
      let next = new Set(bases);
      for (const target of new Set(targets)) for (const b of path.isAbsolute(target) ? [cwd] : bases) {
        const to = leadsTo(b, target);
        for (const x of to.places) next.add(x);
        if (to.agents) agentsDir = true;
      }
      if (next.size > CD_BASES_MAX) {
        next = new Set(oneOfEach(next, toCome(k), opts, there, true));
        if (overBudget(opts.budget, 0)) { full = true; break; }
      }
      if (next.size > CD_BASES_FULL) { full = true; break; }
      before = bases;
      bases = [...next];
      for (const d of bases) all.add(d);
    }
  }
  let dirs = [...all];
  if (dirs.length > CD_BASES_MAX && !full) {
    if (overBudget(opts.budget, 0)) full = true;
    else {
      // Here each name is used from the folder it stands in: only the ".." of one simple command count.
      let ups = 0;
      for (const words of readings) {
        const bySeq = new Map();
        for (const w of words) bySeq.set(w.seq, (bySeq.get(w.seq) || 0) + upsIn(w, opts));
        ups = Math.max(ups, ...bySeq.values());
      }
      dirs = oneOfEach(dirs, ups, opts, there);
    }
  }
  return { dirs, unknown: unknown || full, moved, agentsDir, full };
}

/* A .env path the working directory alone does not settle: one built while the command runs ($DIR/.env, $(...)/.env),
   or one read after a cd. Refused when zn cannot rule out that it reaches a .env file with values.
   The answer is kept per word: the places a cd leads to are the same for the whole command. */
function dotenvElsewhereDenial(text, opts, kind = 'dotenv') {
  const key = kind + (opts.literal ? '\0literal\0' : '\0mapped\0') + text;
  if (opts.elsewhere && opts.elsewhere.has(key)) return opts.elsewhere.get(key);
  const deny = dotenvElsewhereOf(text, opts, kind);
  if (opts.elsewhere) opts.elsewhere.set(key, deny);
  return deny;
}

function dotenvElsewhereOf(text, opts, kind = 'dotenv') {
  const home = opts.home || os.homedir();
  const env = opts.env || process.env;
  const expanded = expandEnv(expandHome(text, home), env).text;
  const placed = resolvedOrDeny(text, opts);
  if (placed.deny) return placed.deny;
  const missing = !placed.places.some(exists);
  // $DIR/.env with a variable zn does not know, or a path whose start is the output of another command
  // (`cat $(echo app)/.env` leaves the word /.env right after the closing bracket).
  const cmdText = opts.cmdText || '';
  const afterSubstitution = /[()]/.test(text) || cmdText.includes(')' + text) || cmdText.includes('`' + text);
  // A path that starts at a Windows root or a network share (\\server\share\.env, \\?\C:\path\.env,
  // \folder\.env, //server/share/.env): zn cannot follow it, so a .env reached through it is refused.
  if (kind === 'dotenv' && (String(text).startsWith('\\') || String(text).startsWith('//'))) {
    return 'zn: this command reads ' + text + ' through a path zn cannot check (a Windows root or a network share), so it was blocked. ' +
      'Give the path from the current folder instead, for example `cat app/.env`.';
  }
  // A key file is judged by its content where the cd leads; only a .env is refused for a path built while the command runs.
  if (kind === 'dotenv' && (/[$`]|%[A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?%|![A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?!/.test(expanded) || (missing && afterSubstitution))) {
    return 'zn: this command builds the path of a .env file while it runs (' + text + '), so zn cannot check whether it holds secrets. ' +
      'Name the file directly, for example `cat app/.env`; if it holds values, ask the user to run `' + znCommand('env shadow .env', opts) + '` in that folder.';
  }
  const bases = opts.cdBases || { dirs: [], unknown: false, moved: false };
  if (!bases.moved) return null;
  // $PWD follows the cd; any other absolute path does not.
  const pwdRef = /\$\{?PWD\b/.test(text);
  if (path.isAbsolute(expanded) && !pwdRef) return null;
  const cwd = path.resolve(opts.cwd || process.cwd());
  for (const dir of bases.dirs) {
    if (dir === cwd) continue;
    if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
    const where2 = { ...opts, cwd: dir, env: pwdRef ? { ...env, PWD: dir } : env };
    const deny = kind === 'keyfile' ? keyFileDenial(text, { kind }, where2) : readDenial(text, where2);
    if (deny) {
      // The folder as the user would type it: relative below the current folder, absolute above it.
      const rel = path.relative(cwd, dir);
      const where = slash(rel && !outsideRel(rel) ? rel : dir);
      return 'zn: this command changes to ' + where + ' first. ' + deny.replace(/^zn: /, '');
    }
  }
  if (bases.unknown) {
    return 'zn: this command changes to a folder zn cannot follow and then reads ' + text + ', so zn cannot check whether it holds secrets. ' +
      'Give the path from the current folder instead, for example `' + (kind === 'keyfile' ? 'cat certs/server.pem' : 'cat app/.env') + '`.';
  }
  return null;
}

/* zn commands only the user may run: what the command does, why an agent may not, and the next step. */
function adminDenial(admin, opts = {}, cmd = '') {
  const run = (args) => 'Next step: ask the user to run `' + znCommand(args, opts) + '` in their own terminal.';
  const m = ZN_ADMIN_RE.exec(String(cmd));
  const words = m ? String(cmd).slice(m.index + m[0].length).trim().split(/[\s;&|]+/).slice(0, 8).map((w) => w.replace(/^["']|["']$/g, '')) : [];
  const next = words.find((w) => !w.startsWith('-')) || '';
  let arg = '';
  if (/^hooks/i.test(admin)) {
    arg = require('../agents').listAdapters().includes(next) ? next : '<agent>';
    // The fixed options of zn hooks install, so the user installs in the same place the agent asked for.
    for (const o of ['--project', '--no-mcp']) if (words.includes(o)) arg += ' ' + o;
  } else if (/^secret (set|get|rm|remove|reveal|allow|approve|link)$/i.test(admin)) {
    arg = /^[A-Z_][A-Z0-9_]{0,63}$/.test(next) ? next : 'NAME';
  } else if (/^env/i.test(admin)) {
    const base = path.basename(next);
    arg = /^[\w.-]{1,128}$/.test(base) && !/^\.+$/.test(base) ? base : '.env';
  }
  const full = arg ? admin + ' ' + arg : admin;
  if (admin === 'hooks refresh') {
    return 'zn blocked this: the hook launcher refresh of zn-gate records the files of the installed package as the ones your coding agents\' hooks trust, ' +
      'so running it is the user\'s decision and an agent may not. Next step: ask the user to run it in their own terminal, or to run `' + znCommand('hooks install <agent>', opts) + '` if the hooks need repairing.';
  }
  if (admin === 'zn-gate package') {
    return 'zn blocked this: installing, updating, rebuilding or linking the zn-gate package rewrites zn\'s hook launchers to trust the files it installs, ' +
      'so it is the user\'s decision and an agent may not run it. Next step: ask the user to run this command in their own terminal.';
  }
  if (/^audit/i.test(admin)) {
    return 'zn blocked this: `zn audit --approve` records the current MCP servers, hooks, permissions and install scripts of this project as the ones you accept, ' +
      'so approving them is the user\'s decision and an agent may not run it. ' + run('audit --approve');
  }
  if (/pins/i.test(admin)) {
    return 'zn blocked this: approving changed MCP tools is the user\'s decision, so an agent may not run `' + cliName('zn-gate') + ' pins approve`. ' + run('pins approve');
  }
  if (/^init$/i.test(admin)) {
    return 'zn blocked this: `' + cliName('zn-gate') + ' init` turns zn\'s protection on for coding agents, which is the user\'s decision. ' +
      'Next step: ask the user to run it in their own terminal (`' + cliName('npx') + ' -y zn-gate init`).';
  }
  if (/^hooks/i.test(admin)) {
    return 'zn blocked this: `' + znCommand(admin, opts) + '` turns zn\'s protection on or off for a coding agent, which is the user\'s decision. ' + run(full);
  }
  if (/^canary /i.test(admin)) {
    return 'zn blocked this: `' + znCommand(admin, opts) + '` sets up, shows or removes a check that only the user manages, so an agent may not run it. ' + run(admin);
  }
  if (/^vault reset$/i.test(admin)) {
    return 'zn blocked this: `' + znCommand(admin, opts) + '` replaces the secret vault with an empty one, which is the user\'s decision. ' + run(admin);
  }
  if (/^vault purge$/i.test(admin)) {
    return 'zn blocked this: `' + znCommand(admin, opts) + '` deletes the secret vault and its backups for good, which is the user\'s decision. ' + run(admin);
  }
  if (/^(un)?lock$/i.test(admin)) {
    return 'zn blocked this: locking or unlocking the secret vault is the user\'s decision, so an agent may not run `' + znCommand(admin, opts) + '`. ' + run(admin);
  }
  if (/^(dis)?connect$/i.test(admin)) {
    return 'zn blocked this: `' + znCommand(admin, opts) + '` turns the optional cloud check on or off and handles your zn API key, which is the user\'s decision. ' + run(admin);
  }
  if (/^stats/i.test(admin)) {
    return 'zn blocked this: only the user can turn on sharing of zn\'s usage statistics. ' + run('stats share on');
  }
  return 'zn blocked this: `' + znCommand(admin, opts) + '` reads or changes secret values, and secret values never go to the AI model. ' + run(full);
}

/** The deny message for a read or write classified by classifyWord. */
function denialOf(c, text, opts) {
  if (c.kind === 'zn_state') return vaultMessage(opts);
  if (c.kind === 'keyfile') return keyFileDenial(text, c, opts);
  if (c.kind === 'dotenv') return readDenial(text, opts);
  if (c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
  return credentialDenial(text, c);
}

  return {
    allWords, adminCommand, shellCodesOf, stripHeredocs, bashDenial, decodeAnsiC, GIT_WRAPPERS, SKIPPED_PROGRAM_RE,
    skipWrapper, gitStart, adminDenial, foldedSpaces,
  };
});
