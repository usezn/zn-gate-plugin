'use strict';
/*
 * The shell readers of the hook policy: how a shell command line and a PowerShell command line are split into words
 * and simple commands, the network and curl helpers they share, and the file read and write decisions (readDenial,
 * writeDenial) that use them.
 *
 * Moved out of policy.js without changes, so that no file of the package reaches the 256 KiB limit of the plugin
 * directory. policy.js loads this module once, when it is loaded itself, and passes the helpers it uses (its own fs,
 * os and path modules included, so a test that loads policy.js with another path module gets it here too).
 */

// In parentheses, so Node.js compiles it with the file and the compile cache keeps it.
module.exports = (function policyShell(deps) {
  const {
    fs, os, path, leadsFar, farPlace, outsideRel, dotenv, markers, znCommand, expandHome, slash, PRIVATE_KEY_RE, KEY_SCAN_BYTES,
    DOTENV_SCAN_BYTES, GPG_PROGRAMS, GPG_SECRET_EXPORT_RE, GPG_SECRET_EXPORT_MESSAGE, GPG_AGENT_WORD_RE,
    GPG_AGENT_HIDDEN_INPUT_RE, GPG_AGENT_RUN_OPTION_RE, GPG_AGENT_SAFE_CONTROL, GPG_AGENT_HIDDEN_INPUT_MESSAGE, keyOf,
    expandEnv, contextOf, homeRelClass, CD_READ_KINDS, ZN_STATE_NAME_RE, CRED_HOME_DIRS, winSpelled, bothReadings,
    UNRESOLVED_MESSAGE, resolvedOrDeny, joinTyped, placesOf, classifyPath, GLOB_RE, expandBraces, GLOB_WORK_MAX, globOnDisk, classifyWord,
    overBudget, NOT_A_FILE, readHead, credentialDenial, agentConfigDenial, instructionWriteNotice,
    INSTRUCTION_WRITERS, INSTRUCTION_DEST_LAST, commandWordAt, programWriteTargets, SHELL_PATCH_WRITES_RE,
    HOME_TOKEN_NAME_RE, globClass,
  } = deps;
function gpgSecretExportDenial(words, text) {
  // The program is found on the words as the shell reads them (quotes and escapes removed: gpg-connect-"agent"),
  // and in the raw text as well.
  const runsAgent = words.some((w) => programName(w.head || '') === 'gpg-connect-agent') ||
    (typeof text === 'string' && GPG_AGENT_WORD_RE.test(text));
  if (runsAgent && typeof text === 'string' && GPG_AGENT_HIDDEN_INPUT_RE.test(text)) return GPG_AGENT_HIDDEN_INPUT_MESSAGE;
  for (const w of words) {
    const prog = programName(w.head || '');
    if (!GPG_PROGRAMS.has(prog)) continue;
    if (prog === 'gpg-connect-agent') {
      const t = String(w.text).trim();
      if (programName(t) === 'gpg-connect-agent') continue; // the program word itself, with or without a path
      if (GPG_AGENT_RUN_OPTION_RE.test(t)) return GPG_AGENT_HIDDEN_INPUT_MESSAGE;
      const first = t.split(/\s+/)[0].toLowerCase();
      if (first.startsWith('/') && !GPG_AGENT_SAFE_CONTROL.has(first)) return GPG_AGENT_HIDDEN_INPUT_MESSAGE;
    }
    if (GPG_SECRET_EXPORT_RE.test(w.text)) return GPG_SECRET_EXPORT_MESSAGE;
    if (prog === 'gpg-connect-agent' && /(^|[^A-Za-z_])export_key([^A-Za-z_]|$)/i.test(w.text)) return GPG_SECRET_EXPORT_MESSAGE;
  }
  return null;
}
function credentialAfterCd(text, opts) {
  const bases = opts.cdBases;
  const t = slash(text);
  if (!bases || !bases.moved || path.isAbsolute(t) || /^[~$`%\\]/.test(t) || /^[A-Za-z]:/.test(t)) return null;
  const cwd = path.resolve(opts.cwd || process.cwd());
  const home = opts.home || os.homedir();
  const places = bases.dirs.filter((b) => b !== cwd);
  // A glob (cd ~/keys && cat priv*, cd ~/.aws && cat cred*) is expanded in the folder the cd leads to, exactly as the same
  // pattern written with that folder in front (globClass): a pattern too broad or too slow to check there is refused the same way.
  const glob = GLOB_RE.test(t);
  const classifyAt = (p) => (glob ? classifyWord(p, opts) : classifyPath(p, opts));
  // A folder zn followed is judged first: a match there does not depend on the cd zn cannot follow.
  for (const b of places) {
    const p = joinTyped(b, text);
    const c = classifyAt(p);
    if (!c || !CD_READ_KINDS.has(c.kind)) continue;
    // A key file is judged by what it holds in the folder the cd leads to (not in the folder the command starts in): a private key
    // there is refused with that reason, and a certificate or public key there lets the next folder be tried.
    if (c.kind === 'keyfile') {
      // A pattern is listed in that folder and named as typed in the refusal.
      const deny = glob ? keyFileDenial(text, c, { ...opts, cwd: b }) : keyFileDenial(p, c, opts);
      if (deny) return { cls: c, viaUnknown: false, deny };
      continue;
    }
    return { cls: c, viaUnknown: false };
  }
  // A cd zn cannot follow (cd $DIR, cd "$(dirname ...)") may lead into any credential folder of the home folder, to the home folder
  // itself (.npmrc, .pypirc) or into the folder of a file a credential environment variable names, so the name is judged there too,
  // a bare config or config.json included.
  if (!bases.unknown) return null;
  // The same cd may also lead to zn's own folder (config.json, vault.age), or to the home folder (.zn/config.json, .npmrc).
  const own = homeRelClass(t);
  if (own && own.kind === 'zn_state') return { cls: own, viaUnknown: true };
  if (ZN_STATE_NAME_RE.test(t)) {
    const znDirs = [path.join(home, '.zn')];
    const znHome = contextOf(opts).znHome;
    if (znHome) znDirs.push(znHome);
    for (const d of znDirs) {
      const c = classifyPath(joinTyped(d, text), opts);
      if (c && c.kind === 'zn_state') return { cls: c, viaUnknown: true };
    }
  }
  const guesses = CRED_HOME_DIRS.map((d) => path.join(home, d));
  if (HOME_TOKEN_NAME_RE.test(t)) guesses.push(home);
  const creds = contextOf(opts).creds;
  for (const f of creds.files) guesses.push(path.dirname(f));
  for (const d of creds.dirs) guesses.push(d);
  for (const b of guesses) {
    const c = classifyAt(joinTyped(b, text));
    if (c && c.kind === 'credential') return { cls: c, viaUnknown: true };
  }
  return null;
}

/**
 * Decide on a read of `p`. Returns null (allowed) or a deny message.
 * .env files are allowed once shadowed (only markers inside).
 */
function readDenial(p, opts = {}) {
  return bothReadings(p, opts, (o) => readDenialOnce(p, o));
}

function readDenialOnce(p, opts) {
  const c = classifyPath(p, opts);
  if (!c || c.kind === 'agent_config') return null;
  if (c.kind === 'dotenv') {
    const r = resolvedOrDeny(p, opts);
    if (r.deny) return r.deny;
    for (const abs of r.places) {
      const deny = dotenvContentDenial(abs, opts);
      if (deny) return deny;
    }
    return null;
  }
  if (c.kind === 'zn_state') return vaultMessage(opts);
  if (c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
  if (c.kind === 'keyfile') return keyFileDenial(p, c, opts);
  return credentialDenial(p, c);
}

/** The refusal for a .env file that holds a value (or cannot be checked whole), judged by what is in it. */
function dotenvContentDenial(abs, opts) {
  const head = readHead(abs, DOTENV_SCAN_BYTES);
  if (head === null) return null; // missing file: nothing to protect
  // Not a regular file (a FIFO), or too big to check whole: refused rather than read.
  let text = head === NOT_A_FILE ? null : Buffer.from(head, 'latin1').toString('utf8');
  if (text !== null && Buffer.byteLength(head, 'latin1') >= DOTENV_SCAN_BYTES) text = null;
  if (head === NOT_A_FILE && leadsFar(abs) !== null) return farFileDenial(abs) + ' (rule: secret-file:dotenv)';
  const plain = text === null ? [] : dotenv.plainSecretNames(text);
  if (text !== null && plain.length === 0) return null;
  const left = plain.length
    ? ' Still holding a value: ' + plain.slice(0, 10).join(', ') + (plain.length > 10 ? ' and ' + (plain.length - 10) + ' more' : '') + '.'
    : '';
  return 'zn: ' + path.basename(abs) + ' holds plain-text secrets, and secret values never go to the model (rule: secret-file:dotenv).' + left + ' Ask the user to run `' +
    znCommand('env shadow ' + path.basename(abs)) + '` in their terminal: it moves the values to the local vault and leaves __ZN_<NAME>__ markers you can read and use.' +
    (plain.length ? ' A value that is too short for that stays in the file: store it with `' + znCommand('secret set <NAME>') + '` and write __ZN_<NAME>__ in its place.' : '');
}

/** The refusal for a file on another computer whose name says it can hold a secret. */
function farFileDenial(abs) {
  return 'zn: ' + path.basename(abs) + ' is on ' + farPlace(leadsFar(abs)) + ', and zn does not look at a file there before the call is approved, so it cannot tell whether it holds a secret.' +
    ' Ask the user to copy it into the project if you need it.';
}

/* A .pem, .key or .p8 file: refused when it holds a private key, allowed when it is a certificate or a public key. */
function keyFileDenial(p, c, opts) {
  if (GLOB_RE.test(p)) {
    // A wildcard in a folder name can put the file inside a protected folder (a keyring, ~/.zn): judged as that path.
    const g = globClass(p, opts);
    if (g && g.kind === 'zn_state') return vaultMessage(opts);
    if (g && g.kind === 'credential') return credentialDenial(p, g);
    return keyFileGlobDenial(p, c, opts);
  }
  const r = resolvedOrDeny(p, opts);
  if (r.deny) return r.deny;
  for (const abs of r.places) {
    const text = readHead(abs, KEY_SCAN_BYTES);
    if (text === null) continue; // missing file: nothing to protect
    if (text === NOT_A_FILE && leadsFar(abs) !== null) return farFileDenial(abs) + ' (rule: secret-file:credential)';
    if (text === NOT_A_FILE || PRIVATE_KEY_RE.test(text)) return credentialDenial(p, c);
  }
  return null;
}

/* A glob or brace word that can name a key file: what it matches on the disk now is read with the command's budget,
   and the word is refused when any match holds a private key (or is not a regular file). */
function keyFileGlobDenial(p, c, opts) {
  const ctx = contextOf(opts);
  const broad = { kind: 'keyfile', reason: 'a pattern too broad to check' };
  const alts = expandBraces(p);
  if (alts === null) return credentialDenial(p, broad);
  if (alts.length * p.length > GLOB_WORK_MAX) return credentialDenial(p, broad);
  for (const alt of alts) {
    if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
    // A Windows spelling (/c/x/*.pem, //c/x/*.pem) is mapped to the drive form before the folder is listed.
    const spelledAlt = winSpelled(expandEnv(expandHome(alt, ctx.home), opts.env || ctx.env).text, opts);
    if (spelledAlt.unresolved) return credentialDenial(p, broad);
    const hits = [];
    for (const place of placesOf(spelledAlt.text, opts.cwd || ctx.cwd)) {
      const found = globOnDisk(slash(place), opts.budget);
      if (found === 'too-slow') return TOO_SLOW_MESSAGE;
      if (found === 'too-broad') return credentialDenial(p, broad);
      if (found) hits.push(...found);
    }
    for (const hit of hits) {
      const hc = classifyPath(hit, { ...opts, ctx });
      if (!hc || hc.kind !== 'keyfile') continue;
      if (overBudget(opts.budget, 1)) return TOO_SLOW_MESSAGE;
      const text = readHead(hit, KEY_SCAN_BYTES);
      if (text !== null && (text === NOT_A_FILE || PRIVATE_KEY_RE.test(text))) return credentialDenial(p, hc);
    }
  }
  return null;
}

/** Writes are only blocked for zn's own state and the agents' hook and plugin configuration. */
function writeDenial(p, opts = {}) {
  return bothReadings(p, opts, (o) => writeDenialOnce(p, o));
}

function writeDenialOnce(p, opts) {
  const c = classifyPath(p, opts);
  if (c && c.kind === 'zn_state') return vaultMessage(opts);
  if (c && c.kind === 'agent_config') return agentConfigDenial(p, c);
  if (c && c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
  return null;
}

/*
 * A path named in the arguments of an MCP tool: refused when it leads to the zn state folder, a credential file or a private key
 * file. On Windows the device and drive spellings are read as the drive path they name (\\?\C:\x is C:\x), and a device or volume
 * path that names no drive is refused, as for the other checks; elsewhere they are ordinary text. The tool's name is not trusted,
 * so a read and a write are judged the same. A .env file has its own check, and agent configuration is not judged here.
 */
function mcpPathDenial(p, opts = {}) {
  if (typeof p !== 'string' || !p.trim()) return null;
  const name = p.trim();
  return bothReadings(name, opts, (o) => {
    const c = classifyPath(name, o);
    if (c && c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
    if (!c || (c.kind !== 'zn_state' && c.kind !== 'credential' && c.kind !== 'keyfile')) return null;
    return readDenial(name, o);
  });
}

/**
 * Whether word `w` of a shell command is a file its program writes with content zn cannot see: a file that cp, mv, ln, rsync,
 * install, dd of=, curl -o or wget -O writes, the files of an in-place sed or perl, and every file word of tee, truncate, patch,
 * ex, ed, Set-Content, Add-Content, Out-File, New-Item and their aliases (also -Path:file). touch only changes times.
 */
function writtenByProgram(w, text, readings, opts) {
  const reading = readings.find((r) => r.includes(w));
  if (!reading) {
    const name = programName(w.head);
    return INSTRUCTION_WRITERS.has(name) && name !== 'touch';
  }
  const seg = reading.filter((x) => x.seq === w.seq);
  const progs = seg.map((x) => x.text.split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, ''));
  const at = commandWordAt(seg, progs);
  if (at < 0 || seg[at] === w) return false;
  const name = progs[at];
  if (name === 'touch') return false;
  const rest = seg.slice(at + 1).map((x) => x.text);
  // Writers that write every file they name: each dotenv word of theirs counts, whatever its form.
  if (INSTRUCTION_WRITERS.has(name) && name !== 'dd' && name !== 'sed' && name !== 'perl' && !INSTRUCTION_DEST_LAST.has(name)) return true;
  const targets = programWriteTargets(name, rest, opts);
  return targets.includes(text) || targets.includes(w.text);
}
function instructionWriteInPatch(cmd, opts) {
  if (!/^\s*apply_patch\b/.test(String(cmd))) return null;
  let seen = 0;
  for (const m of String(cmd).matchAll(SHELL_PATCH_WRITES_RE)) {
    if (++seen > SHELL_PATCH_FILES_NAMED) break;
    const n = instructionWriteNotice(m[1].trim(), opts);
    if (n) return n;
  }
  return null;
}

/* ------------------------------ shell ------------------------------ */

// Characters a backslash escapes in bash, outside and inside double quotes.
const ESCAPABLE = /[\\"'`$ \t;&|()<>\n#*?[\]{}~]/;
const DQ_ESCAPABLE = /["\\$`\n]/;
// The wildcard and brace characters a backslash may stand before as a path separator (WIN_SEPARATOR_READING).
const WILDCARD_AFTER_SEPARATOR = /[*?[\]{}~]/;
// A reading of the command in which every backslash outside quotes that stands before a letter, a dot or a wildcard
// character is a path separator, the way PowerShell and Windows programs read it. Passed as `posix`.
const WIN_SEPARATOR_READING = 'win-separator';
const WIN_SEPARATOR_BEFORE_WILDCARD_RE = /\\[*?[\]{}~]/;

/**
 * Split a shell command into top-level words of its first simple command.
 * Returns {end, words: [{text, start, end}], substitution, operator}
 *   end: index where the first simple command stops (first top-level
 *        ; & | newline ( ) or end of string)
 *   substitution: true if $( or ` appears inside the first command
 *   words[].text is the word with quotes removed (approximation of bash)
 *   words[].dollars (only when there is one) lists the offsets in text of each
 *        unquoted, unescaped $ (an expansion the shell splits into words)
 */
function scanFirstCommand(cmd, posix = false) {
  const winSep = posix === WIN_SEPARATOR_READING;
  if (winSep) posix = false;
  const s = String(cmd);
  const words = [];
  let i = 0;
  let cur = null;
  let substitution = false;
  let quote = null;
  const pushChar = (ch, at) => {
    if (!cur) cur = { text: '', start: at, end: at };
    cur.text += ch;
    cur.end = at + 1;
  };
  const endWord = () => {
    if (cur) words.push(cur);
    cur = null;
  };
  for (; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") { quote = null; cur.end = i + 1; } else pushChar(ch, i);
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < s.length) {
        if (!DQ_ESCAPABLE.test(s[i + 1])) { pushChar(ch, i); continue; }
        pushChar(s[i + 1], i);
        i++;
        continue;
      }
      if (ch === '"') { quote = null; cur.end = i + 1; continue; }
      if (ch === '`' || (ch === '$' && s[i + 1] === '(')) substitution = true;
      pushChar(ch, i);
      continue;
    }
    if (ch === '\\' && i + 1 < s.length) {
      if (s[i + 1] === '\n') { i++; continue; }
      // A backslash before a letter or a dot is kept: on Windows it is the path
      // separator (C:\Users\me\.aws\credentials), and the escape would eat it.
      // bashDenial scans both readings (posix: every backslash escapes).
      if (!posix && !ESCAPABLE.test(s[i + 1])) { pushChar(ch, i); continue; }
      // In the Windows separator reading, before a wildcard character too (C:\Users\me\*.txt, dir\[a]b.txt): PowerShell
      // reads the backslash as the separator and still expands the wildcard.
      if (winSep && WILDCARD_AFTER_SEPARATOR.test(s[i + 1])) { pushChar(ch, i); continue; }
      pushChar(s[i + 1], i);
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      if (!cur) cur = { text: '', start: i, end: i + 1 };
      continue;
    }
    if (ch === '`' || (ch === '$' && s[i + 1] === '(')) { substitution = true; pushChar(ch, i); continue; }
    // `>|` is one redirection (it overrides noclobber), not a `>` followed by a pipe.
    if (ch === '|' && s[i - 1] === '>' && cur && cur.end === i && !cur.text.endsWith('>>')) { pushChar(ch, i); continue; }
    if (ch === ';' || ch === '&' || ch === '|' || ch === '\n' || ch === '(' || ch === ')') {
      endWord();
      return { end: i, words, substitution, operator: ch, unterminated: false };
    }
    if (ch === ' ' || ch === '\t') { endWord(); continue; }
    if (ch === '$') {
      const at = cur ? cur.text.length : 0;
      pushChar(ch, i);
      (cur.dollars || (cur.dollars = [])).push(at);
      continue;
    }
    pushChar(ch, i);
  }
  endWord();
  return { end: s.length, words, substitution, operator: null, unterminated: quote !== null };
}

// `>` or `>>` as a word of its own, with an optional fd or `*` (PowerShell: all streams) in front.
const REDIRECT_OP_WORD_RE = /^(?:[0-9]*|\*)(?:>\||>>?)$/;
// What can stand in front of a redirect operator without being a word of its own: a file descriptor, `*` (PowerShell:
// all streams) or a bash `{name}` descriptor.
const REDIRECT_FD_PREFIX_RE = /^(?:[0-9]*|\*|\{[A-Za-z_][A-Za-z0-9_]*\})$/;
// A redirection operator, the longest one first. `out`: the word after it is a file that is written (<> opens it for both).
const REDIRECT_OP_RE = /<<<|<<-?|<>|<|>>|>\||>/y;
const WRITES_RE = /^(?:>>|>\||>|<>)$/;
/**
 * Every redirection operator of a raw word that is neither quoted nor escaped, in order: `cat<a>b`, `x 2>a<b`, `<<E>f`, `{fd}>f`.
 * Returns null when there is none, or { before, ops: [{ op, out, target }] }: the text before the first operator ('' when it is only a
 * descriptor), and the raw text up to the next operator ('' when the file is the next word). With `winSep` a backslash is a path
 * separator, as in PowerShell and cmd.exe, and escapes nothing.
 */
function redirectionsOf(raw, winSep = false) {
  if (!/[<>]/.test(raw)) return null;
  const ops = [];
  let before = '';
  let from = 0;
  let quote = null;
  const close = (at) => {
    const text = raw.slice(from, at);
    if (ops.length) ops[ops.length - 1].target = text; else before = REDIRECT_FD_PREFIX_RE.test(text) ? '' : text;
  };
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote === "'") { if (ch === "'") quote = null; continue; }
    if (ch === '\\' && !winSep) { i++; continue; }
    if (quote === '"') { if (ch === '"') quote = null; continue; }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch !== '<' && ch !== '>') continue;
    REDIRECT_OP_RE.lastIndex = i;
    const op = REDIRECT_OP_RE.exec(raw)[0];
    close(i);
    ops.push({ op, out: WRITES_RE.test(op), target: '' });
    from = i + op.length;
    i = from - 1;
  }
  if (!ops.length) return null;
  close(raw.length);
  return { before, ops };
}
// The text of a piece of a raw word, quotes removed the way the scanner removes them.
function dequoteFragment(frag, posix) {
  const w = scanFirstCommand(frag, posix).words;
  return w.length ? w[0].text : '';
}

/** Every word of the whole command (rough), with a flag for > / >> targets and the command name of its segment. */
// Enough simple commands for any command under SHELL_SCAN_CAP (each takes at least two characters).
const SIMPLE_COMMANDS_MAX = 50000;

/** Lower-case name of the program a simple command runs (after VAR=value assignments). */
function commandName(words) {
  const w = words.find((x) => !ASSIGNMENT_RE.test(x.text));
  return w ? w.text.split(/[\\/]/).pop().toLowerCase() : '';
}

// Commands that only read their arguments. Any other command may write them.
// (less and tree are not here: tree writes its output with -o, less can run commands.)
const READ_ONLY_CMDS = new Set(['cat', 'head', 'tail', 'more', 'grep', 'egrep', 'fgrep', 'rg', 'ls', 'stat', 'wc', 'diff',
  'file', 'bat', 'jq', 'type', 'gc', 'get-content', 'select-string', 'findstr', 'dir', 'pwd', 'echo']);
// What a command that names a watched dotenv file may be, apart from READ_ONLY_CMDS: metadata-only commands and read-only git
// subcommands. Any other program that names the file (python3 -c, node -e, perl, awk, sed w, curl -o, iwr -OutFile, an unknown tool)
// is refused: zn cannot see whether it writes the file. less is not here (it can run commands).
// Deleting a file, changing folder and printing a name write no content into it. A shell that runs code (sh -c, bash -lc, powershell
// -Command) is judged by that code, which is checked on its own (shellCodesOf); `join-path` words are the same words with a folder added.
const DOTENV_METADATA_CMDS = new Set(['touch', 'test', '[', '[[', 'rm', 'rmdir', 'del', 'erase', 'remove-item', 'cd', 'pushd', 'popd', 'chdir',
  'set-location', 'sl', 'write-output', 'write-host', 'join-path',
  // Commands that only print: they come up inside $( ) in a command that reads the file.
  'date', 'true', 'false', 'whoami', 'hostname', 'uname', 'id', 'basename', 'dirname', 'printf', 'seq', 'expr', 'realpath', 'readlink']);
const SHELL_HEADS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'powershell', 'pwsh', 'pwsh-preview', 'cmd']);
// Programs whose --env-file option only reads the file it names, and the dotenv runners whose -e / -f / --env-file option does.
// Only the option's value counts as read; the program as a whole is judged as before (node -e can still write .env).
const ENV_FILE_OPTION_PROGRAMS = new Set(['node', 'nodejs', 'bun', 'deno', 'docker', 'podman', 'docker-compose', 'podman-compose']);
const DOTENV_RUNNERS = new Set(['dotenv', 'dotenv-cli', 'dotenvx']);
// A dotenv runner given no file loads .env from the folder it runs in; with a convention (dotenvx) or a cascade (dotenv-cli) it also
// loads the .env.<environment> and .env*.local files. dotenvx steps that load the default file (get prints its values; set, encrypt,
// decrypt and rotate rewrite it) are judged like a read of that file, the same as when its name is typed. Anything zn cannot tell
// apart is treated as loading it: a dotenvx step that is not one of the known steps that load nothing, an option whose value may be
// the step name, and a file option that comes after the wrapped command started.
const DOTENV_DEFAULT_FILE = '.env';
// The environment name of a cascade comes from the command (-c staging) or from NODE_ENV, which zn cannot always know, so every
// .env.<name> file of the folder is checked (apart from the example, sample and template ones); the same for --convention.
const DOTENV_CASCADE = '.env.*';
const DOTENV_TEMPLATE_RE = /\.(?:example|sample|template)$/i;
// null when the folder cannot be listed (a folder that does not exist has no files).
function cascadeFilesIn(dir) {
  if (leadsFar(path.resolve(dir)) !== null) return null; // on another computer: not listed before the call is approved
  try {
    return fs.readdirSync(dir).filter((n) => /^\.env\..+/i.test(n) && !DOTENV_TEMPLATE_RE.test(n));
  } catch (e) { return e && (e.code === 'ENOENT' || e.code === 'ENOTDIR') ? [] : null; }
}
// Only steps that certainly print neither values nor keys and load nothing; every other step (keypair prints the private keys,
// ext runs sub-steps that read or decrypt files, precommit, prebuild, genexample and radar read the files) is checked.
const DOTENVX_NO_LOAD_SUBS = new Set(['help', 'ls', 'gitignore']);
// Steps that read or print the keys file as well.
const DOTENVX_KEYS_SUBS = new Set(['keypair', 'ext']);
const DOTENV_KEYS_FILE = '.env.keys';
const DOTENVX_KNOWN_SUBS = new Set([...DOTENVX_NO_LOAD_SUBS, 'run', 'get', 'set', 'encrypt', 'decrypt', 'rotate']);
// Runner options that take the next word as their value (so that word does not start the wrapped command).
const DOTENV_VALUE_OPTIONS = new Set(['-e', '-f', '--env-file', '-v', '-p', '--convention', '--log-level', '-l', '-fk', '--env-keys-file', '-c', '--cascade']);
// Launchers that run the program named right after them (npx dotenv ..., bunx dotenv ...), and the two-word ones (pnpm dlx, yarn dlx,
// npm exec, pnpm exec, bun x). A dotenv runner counts only as the program word, or as the program a launcher runs when the launcher is
// itself the program word; never as an argument of another program (node -e "..." npx dotenv -e .env is not launched).
const PACKAGE_RUNNERS = new Set(['npx', 'bunx', 'pnpx']);
const PACKAGE_RUNNER_PAIRS = new Set(['pnpm dlx', 'yarn dlx', 'npm exec', 'pnpm exec', 'bun x']);
const PACKAGE_RUNNER_PAIR_HEADS = new Set([...PACKAGE_RUNNER_PAIRS].map((p) => p.split(' ')[0]));
// Launcher options that take no value and may stand between the launcher and the program it runs (npx -y dotenv ...).
const PACKAGE_RUNNER_FLAGS = new Set(['-y', '--yes', '-q', '--quiet']);
// A word that is one plain name: no quote, expansion, bracket or separator that could hide more than a file name.
const PLAIN_NAME_RE = /^[^\s'"`$(){};|&<>]+$/;
// git steps that read, or that only change the index or the history (add, commit). checkout, restore, reset and stash are not here:
// they write stored content into the file in the worktree, which zn cannot see.
const GIT_READ_SUBS = new Set(['status', 'diff', 'log', 'show', 'ls-files', 'check-ignore', 'blame', 'rev-parse',
  'add', 'commit']);
function dotenvReadOnlyWord(w, shellChecked) {
  // source and . are not here: they run the file as shell code, which can write the file itself.
  if (READ_ONLY_CMDS.has(w.head) || DOTENV_METADATA_CMDS.has(w.head)) return true;
  if (shellChecked && SHELL_HEADS.has(w.head)) return true;
  if (w.head !== 'git') return false;
  const args = w.gitArgs || [];
  if (args.some((x) => /^--output(=|$)/.test(x))) return false;
  if (GIT_READ_SUBS.has(w.sub)) return true;
  // git rm --cached .env only changes the index.
  return w.sub === 'rm' && args.includes('--cached');
}

const AGENT_CONFIG_MENTION_RE = /\.claude\/settings|\.codex\/|\.cursor\/hooks|\.gemini\/config\/hooks|\.copilot\/(?:hooks|settings|config)|\.github\/hooks|\.github\/copilot\/settings|github-copilot\/policy\.d|\.gemini\/settings|gemini-cli\/settings|\.zcode\/(?:cli\/)?config|antigravity-cli\/settings|\.gemini\/(?:config|antigravity)\/mcp_config|\.agents\/mcp_config|opencode\.jsonc?|\.opencode\/|\.config\/opencode\//i;
// .agents is shared with other tools (Codex reads .agents/skills; Antigravity keeps rules and workflows there), so
// only the folder itself, its hooks file, globs or ".." inside it, and changing into it count as touching the hook.
// Written as three linear pieces (the one pattern it replaces retried the whole rest of a word at every `.agents/` in it):
// the folder named on its own, a start `.agents/`, and what may follow a start (names, then hooks.json, `..` or a glob).
const AGENTS_BARE_RE = /(?<=^|[\/\s"'=:])\.agents\/*(?=$|[\s"';&|)])/i;
const AGENTS_START_RE = /(?<=^|[\/\s"'=:])\.agents\//gi;
const AGENTS_TAIL_RE = /^(?:[^\s"'\/]*\/)*(?:hooks\.json|\.\.(?=$|[\/\s"';&|)])|[^\s"'\/]*[*?[{$`])/i;
const AGENTS_BREAK_RE = /[\s"']/g;
/** Same answer as the single pattern the three above replace, in time linear in the word. */
function agentsDirRiskyRe(t) {
  if (AGENTS_BARE_RE.test(t)) return true;
  AGENTS_START_RE.lastIndex = 0;
  let m;
  while ((m = AGENTS_START_RE.exec(t)) !== null) {
    const from = m.index + m[0].length;
    if (AGENTS_TAIL_RE.test(t.slice(from))) return true;
    // The tail of a start covers the rest of its word, so later starts in the same word cannot do better: go on after it.
    AGENTS_BREAK_RE.lastIndex = from;
    const brk = AGENTS_BREAK_RE.exec(t);
    if (!brk) break;
    AGENTS_START_RE.lastIndex = brk.index;
  }
  return false;
}
const AGENTS_DIR_ANY_RE = /(?:^|[\/\s"'=:])\.agents(?:\/|$|[\s"';&|)])/i;
// Commands that make a link: through a link, ".." no longer means what it says, so any mention of .agents counts.
const LINK_CMDS = new Set(['ln', 'gln', 'link', 'mklink']);

const AGENTS_SEG_RE = /(^|\/)\.agents(\/|$)/i;
// A word like ag/../hooks.json: ".." after a name, which a link can turn into a path outside the folder it seems to be in.
const MID_DOTDOT_RE = /[^\/\\\s]\/\.\.(?:[\/\\]|$)/;
const AGENTS_PROTECTED = 'zn: this command would change agent hook or plugin settings, which is protected. Ask the user to make this change.';

const LINK_WRAPPERS = new Set(['env', 'sudo', 'doas', 'command', 'exec', 'nohup', 'time', 'busybox', 'xargs', 'nice', 'builtin', 'stdbuf', 'timeout', '!', '{', 'then', 'do', 'else']);
const CURL_WORD_RE = /curl/i;
const CURL_GROUP_WORDS = 64;
function mayRunCurl(words) {
  return words.length >= CURL_GROUP_WORDS || words.some((w) => CURL_WORD_RE.test(String(w.text)));
}
// An upload option, an @file or < value, a variable or assignment, a {a,b} list, a space, a backslash escape: what
// atFileWords reads a file name out of. A word with none of them, and none of curl's marks, adds nothing.
const AT_FILE_WORD_RE = /[=$@<{\\\s]|upload-file/;
function mayHaveAtFiles(words) {
  return words.some((w) => {
    if (w.curl || w.upload || w.expandOpt) return true;
    const t = String(w.text);
    // -T, the short upload option (a dash and a T), tested with includes so a long word costs one pass each.
    return AT_FILE_WORD_RE.test(t) || (t.includes('T') && t.includes('-'));
  });
}

/**
 * Where a command that makes a link puts it, from the words after the program: the last operand or the -t folder of ln and cp, the first
 * operand of mklink, every word of New-Item that is not the target. '.' when the words name no place. A drive letter that subst or net use
 * gives to a folder of this computer is such a place too: what is on the letter is then a protected folder under another name.
 */
// The parameters of New-Item that take a value which is no place (-Target, -Value, -ItemType, -Type, -Name and the common ones).
const NEW_ITEM_VALUE_RE = /^(?:ta\w*|va\w*|i\w*|ty\w*|n\w*|cr\w*|er\w*|ea|ev|o\w*|warningv\w*|warninga\w*|wa|wv|pi\w*|pv)$/i;
const NEW_ITEM_LINK_RE = /symboliclink|junction|hardlink/i;
// Programs that put a link that exists somewhere else: every operand is returned, and it is a link's place when another one is a link.
const MOVE_CMDS = new Set(['mv', 'gmv', 'move', 'move-item', 'mi', 'cp', 'gcp', 'rsync', 'copy-item', 'cpi']);
// Programs that give a drive letter to a share, and a share that is a folder of this computer.
const MAP_CMDS = new Set(['net', 'new-psdrive', 'ndr', 'new-smbmapping']);
const OWN_SHARE_RE = /^[\\/]{1,2}(?:localhost(?![\w.-])|127\.\d|[^\\/]+[\\/][a-z]\$)/i;
const GOES_TO_CMDS = new Set(['cd', 'chdir', 'sl', 'pushd', 'set-location', 'push-location']);
function linkPlaces(head, rest) {
  if (head === 'cmd') {
    const at = rest.findIndex((x) => /^(?:mklink|subst|move)$/i.test(x));
    return at < 0 ? [] : linkPlaces(rest[at].toLowerCase(), rest.slice(at + 1));
  }
  // cd Z:\; New-Item ... and cd "Z:\"; New-Item ...: a shell reading joins \ and what follows, so the second command is found in the words of the cd.
  if (GOES_TO_CMDS.has(head)) {
    rest = rest.join(' ').split(/[\s;"']+/);
    for (let i = 0; i < rest.length; i++) {
      const m = /(?:^|[:\\/])(new-item|ni|mklink|subst)$/i.exec(rest[i]);
      if (m && (!/^n/i.test(m[1]) || NEW_ITEM_LINK_RE.test(rest.join(' ')))) return linkPlaces(m[1].toLowerCase(), rest.slice(i + 1));
    }
    return [];
  }
  if (MOVE_CMDS.has(head)) {
    const operands = rest.map((x) => x.replace(/^--?[a-z-]+[:=]/i, '')).filter((x) => x && !/^(?:-|\/[a-z]+$)/i.test(x));
    return Object.assign(operands, { moved: true });
  }
  if (head === 'mklink') return rest.filter((x) => !/^\/[dhj]$/i.test(x)).slice(0, 1);
  if (head === 'subst') return rest.length > 1 && !/^\/d$/i.test(rest[1]) ? [rest[0]] : [];
  if (MAP_CMDS.has(head)) {
    const letter = rest.find((x) => /^[a-z]:?$/i.test(x));
    return letter && rest.some((x) => OWN_SHARE_RE.test(x)) && (head !== 'net' || /^use$/i.test(rest[0])) ? [letter[0] + ':'] : [];
  }
  if (head === 'fsutil') return /^hardlink$/i.test(rest[0] || '') ? rest.slice(2, 3) : [];
  if (head === 'new-item' || head === 'ni') {
    const places = [];
    for (let i = 0; i < rest.length; i++) {
      const named = /^-([a-z]+)(?::(.*))?$/i.exec(rest[i]);
      if (!named) { places.push(...rest[i].split(',')); continue; }
      const isPath = /^pat?h?$/i.test(named[1]);
      if (!isPath && !NEW_ITEM_VALUE_RE.test(named[1])) continue; // a switch: the next word is a place
      const value = named[2] !== undefined ? named[2] : rest[++i];
      if (isPath && value) places.push(...value.split(','));
    }
    return places.length ? places : ['.'];
  }
  const operands = [];
  for (let i = 0; i < rest.length; i++) {
    const dir = /^(?:--target-directory=|-[a-z]*t)(.*)$/.exec(rest[i]);
    if (dir && dir[1]) return [dir[1]];
    if (dir || rest[i] === '--target-directory') return rest.slice(i + 1, i + 2);
    if (!rest[i].startsWith('-') && rest[i]) operands.push(rest[i]);
  }
  return operands.length > 1 ? operands.slice(-1) : ['.'];
}

function markLinkWords(readings) {
  for (const r of readings) {
    let i = 0;
    while (i < r.length) {
      let j = i;
      while (j < r.length && r[j].seq === r[i].seq) j++;
      const clean = r.slice(i, j).map((x) => String(x.text).replace(/['"]/g, '').replace(/^\(+|[;)}]+$/g, ''));
      let k = 0;
      let head = '';
      for (; k < clean.length; k++) {
        const x = clean[k];
        if (!x || x.startsWith('-') || ASSIGNMENT_RE.test(x)) continue;
        const base = path.basename(slash(x)).toLowerCase().replace(/\.exe$/, '');
        if (LINK_WRAPPERS.has(base)) continue;
        head = base;
        break;
      }
      const rest = clean.slice(k + 1);
      const link = LINK_CMDS.has(head) ||
        ((head === 'cp' || head === 'gcp') && rest.some((x) => /^-[A-Za-z]*[sl][A-Za-z]*$/.test(x) || x === '--symbolic-link' || x === '--link')) ||
        ((head === 'new-item' || head === 'ni') && rest.some((x) => NEW_ITEM_LINK_RE.test(x))) ||
        (head === 'cmd' && rest.some((x) => LINK_CMDS.has(x.toLowerCase())));
      if (link) for (let m = i; m < j; m++) r[m].link = true;
      if (link || GOES_TO_CMDS.has(head) || MOVE_CMDS.has(head) || MAP_CMDS.has(head) || /^(?:subst|fsutil|cmd)$/.test(head)) r[i].linkPlaces = linkPlaces(link && head !== 'cmd' && /p$/.test(head) ? 'ln' : head, rest);
      i = j;
    }
  }
}

const RESERVED_WORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'for', 'while', 'until', 'do', 'done', 'case', 'esac', 'function', '{', '}', '!', '[[', 'time', 'coproc', 'select', 'eval', 'exec', 'source', '.', 'sudo', 'doas', 'env', 'xargs', 'nohup', 'command', 'builtin', 'export', 'declare', 'local', 'readonly', 'typeset', 'alias', 'set', 'unset', 'let']);
const ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*\+?=/;   // NAME=value and NAME+=value

/* What a person reads after a refused marker: what the marker is, and one command to run in their own terminal. The command
 * comes from znCommand, so it names the version that is installed and never a fixed one. */
const MARKER_EXPLAINED = ' A secret marker is a stand-in (like __ZN_NAME__) for a secret stored in zn.';
function markerGuidance(webNote) {
  return ' Next step: give the program the secret as an environment variable: ask the user to run `' + znCommand('run --secrets NAME -- <command>') +
    '` in their own terminal, and have the program read it from there (for example psql reads PGPASSWORD). ' + webNote;
}

/**
 * Commands with named markers. A marker in a command's arguments is never
 * filled in (the value would show in the process list and in command-line
 * logs), so such a command is refused with the way to pass the secret as an
 * environment variable instead. A command the agent already started with
 * `zn run` is left to the broker, which applies the same rule.
 * Returns {ok: true, command} or {ok: false, reason}.
 */
function wrapWithZnRun(cmd, znRunPrefix) {
  const s = String(cmd);
  const named = markers.findNamedMarkers(s);
  if (named.length === 0) return { ok: true, command: s, wrapped: false };
  const scan = scanFirstCommand(s);
  const tail = s.slice(scan.end);
  const guidance = markerGuidance('For web requests, use the secrets_http_request tool of the zn "secrets" MCP server.');
  if (scan.unterminated) return { ok: false, reason: 'zn: this command has a quote that is not closed, so zn cannot read it. Close the quote and try again.' };
  if (markers.findNamedMarkers(tail).length > 0) {
    return { ok: false, reason: 'zn: this command uses a secret after its first command.' + guidance };
  }
  if (scan.substitution) {
    return { ok: false, reason: 'zn: a secret cannot be used in a command that also has $( ) or backticks.' + guidance };
  }
  let k = 0;
  while (k < scan.words.length && ASSIGNMENT_RE.test(scan.words[k].text)) k++;
  if (k >= scan.words.length) {
    return { ok: false, reason: 'zn: putting a secret in a shell variable would store only its placeholder, not the value. ' +
      'To give a program a secret as an environment variable, use `' + znCommand('run --secrets NAME -- <command>') + '`.' };
  }
  for (let j = 0; j < k; j++) {
    if (markers.findNamedMarkers(scan.words[j].text).length) {
      return { ok: false, reason: 'zn: a secret in a VAR=__ZN_NAME__ assignment before a command cannot be filled in, so the command was blocked. ' +
        'Next step: give it to the program with `' + znCommand('run --secrets NAME -- <command>') + '` instead.' };
    }
  }
  const first = scan.words[k];
  if (RESERVED_WORDS.has(first.text)) {
    return { ok: false, reason: 'zn: a secret cannot be used with `' + first.text + '`, because it is a shell keyword, not a program zn can hand the value to.' + guidance };
  }
  // Already wrapped by the agent or a previous hook: leave it alone, zn run applies policy.
  if (/(^|[\\/])(zn|zn-gate)(\.js|\.cmd)?$/.test(first.text) && scan.words[k + 1] && scan.words[k + 1].text === 'run') {
    return { ok: true, command: s, wrapped: false };
  }
  return { ok: false, reason: 'zn: a secret marker in the arguments of a command is not filled in, because the value would show in the process list and in command-line logs.' + MARKER_EXPLAINED + guidance };
}

/* ---------------------------- PowerShell ---------------------------- */

// Aliases that Windows PowerShell maps to cmdlets (curl and wget are
// Invoke-WebRequest there): never treated as native commands.
const PS_ALIASES = new Set(['curl', 'wget', 'iwr', 'irm', 'iex', 'icm', 'cat', 'gc', 'type', 'echo', 'write', 'ls', 'dir', 'gci',
  'cp', 'copy', 'mv', 'move', 'rm', 'del', 'erase', 'ri', 'sc', 'ac', 'set', 'sv', 'sl', 'cd', 'chdir', 'pushd', 'popd',
  'start', 'saps', 'sajb', 'foreach', 'where', '%', '?', 'select', 'sort', 'measure', 'tee', 'ni', 'md', 'mkdir', 'sleep',
  'kill', 'spps', 'ps', 'gps', 'history', 'h', 'r', 'clear', 'cls', 'man', 'help', 'ipmo', 'ise', 'nal', 'sal']);
const PS_META = new Set([';', '|', '&', '(', ')', '{', '}', '@', '$', '`', '<', '>', ',', '\n', '\r']);

/**
 * Tokenize a PowerShell command line conservatively. Returns
 * {words: [{text, start, end}], simple} where simple is false when the line
 * has anything beyond one native command with plain arguments: pipelines,
 * statements, script blocks, variables, subexpressions, splatting,
 * redirection, or double-quoted strings that would expand.
 */
function scanPowerShell(cmd) {
  const s = String(cmd);
  const words = [];
  let cur = null;
  let simple = true;
  let quote = null;
  const push = (ch, at) => {
    if (!cur) cur = { text: '', start: at, end: at };
    cur.text += ch;
    cur.end = at + 1;
  };
  // PowerShell also treats typographic quotes (and dashes) as quote and
  // operator characters; zn does not model them, so they make a line non-simple.
  if (/[‘-‟–-―]/.test(s)) simple = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'" && s[i + 1] === "'") { push("'", i); i++; continue; }
      if (ch === "'") { quote = null; cur.end = i + 1; continue; }
      push(ch, i);
      continue;
    }
    if (quote === '"') {
      if (ch === '"') { quote = null; cur.end = i + 1; continue; }
      if (ch === '$' || ch === '`') simple = false;
      push(ch, i);
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      if (!cur) cur = { text: '', start: i, end: i + 1 };
      continue;
    }
    if (ch === ' ' || ch === '\t') {
      if (cur) words.push(cur);
      cur = null;
      continue;
    }
    if (PS_META.has(ch)) simple = false;
    push(ch, i);
  }
  if (cur) words.push(cur);
  if (quote) simple = false;
  return { words, simple };
}

/**
 * PowerShell counterpart of wrapWithZnRun. A command with named markers is
 * refused, with the way to pass the secret as an environment variable
 * instead; a command already started with `zn run` is left to the broker.
 * opts: {nodePath, runJs, agent} (kept for callers; nothing is rewritten)
 */
function wrapPowerShell(cmd, opts) {
  const s = String(cmd);
  const named = markers.findNamedMarkers(s);
  if (named.length === 0) return { ok: true, command: s, wrapped: false };
  const guidance = markerGuidance('For web requests, use the secrets_http_request tool of the zn "secrets" MCP server instead.');
  const scan = scanPowerShell(s);
  if (!scan.simple || scan.words.length === 0) {
    return { ok: false, reason: 'zn: this PowerShell command uses a pipeline, a variable or a script block, so zn cannot safely put a secret into it.' + guidance };
  }
  const first = scan.words[0].text;
  const base = path.basename(first.replace(/\\/g, '/')).toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '');
  // zn-gate has the Verb-Noun shape of a cmdlet but is the zn program itself.
  if ((/^[a-z]+-[a-z]+$/i.test(first) && base !== 'zn-gate') || PS_ALIASES.has(first.toLowerCase())) {
    return { ok: false, reason: 'zn: "' + first + '" is a PowerShell command, not a program, so zn cannot pass a secret to it.' + guidance };
  }
  if (/\.ps1$/i.test(first)) {
    return { ok: false, reason: 'zn: this runs a PowerShell script (.ps1), and zn cannot pass secrets into scripts.' + guidance };
  }
  if (!/^[A-Za-z0-9_.\-\\/:]+$/.test(first)) {
    return { ok: false, reason: 'zn: this command does not start with a plain program name, so zn cannot tell which program to run.' + guidance };
  }
  if ((base === 'zn' || base === 'zn-gate') && scan.words[1] && scan.words[1].text === 'run') {
    return { ok: true, command: s, wrapped: false };
  }
  return { ok: false, reason: 'zn: a secret marker in the arguments of a command is not filled in, because the value would show in the process list and in command-line logs.' + MARKER_EXPLAINED + guidance };
}

const NETWORK_RE = /(^|[\s;&|(`$'"])(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|tftp|http|https|httpie|xh|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?=$|[\s;&|)'"])|\bgit\s+(push|fetch|pull|clone|remote|ls-remote)\b|\b(npm|pnpm|yarn)\s+publish\b|\b(docker|podman)\s+(push|login)\b|\bhttps?:\/\/|\/dev\/(tcp|udp)\//i;

function hasNetworkSignals(cmd) {
  const s = String(cmd || '');
  if (NETWORK_RE.test(s)) return true;
  // Same heuristic as the engine's restore policy (network commands, URLs,
  // sockets and HTTP libraries in inline code).
  try { return require('../scrub/engine').isNetworkCommand(s); } catch (_) { return false; }
}

// The program is zn, zn-gate (also with a version: npx -y zn-gate@1.6.0, pnpm dlx zn-gate@latest) or the bin file.
// Every pattern of zn's own commands needs one of these names: without it the long ones are not tried (nor compiled).
const ZN_NAME_RE = /zn|cli\.js/i;
const ZN_ADMIN_RE = /(^|[\s;&|(`$'"\\\/])((?:zn|zn-gate(?:@[^\s"'`;&|]+)?|cli\.js))(\.cmd|\.js|\.ps1)?["']?\s+(?:--\s+)?(secret\s+(set|get|rm|remove|import|adopt|approve|allow|reveal|link)|env\s+(shadow|unshadow)|unlock|lock|uninstall|vault\s+(?:reset|purge)|canary\s+(?:create|remove|status)|connect|disconnect|hooks\s+(install|uninstall)|init(?![^\n;&|#`$()'"<>\\]{0,512}[ \t]--(?:wrap-mcp|dry-run|revert|shadow)(?=[ \t\n]|$))|stats(?:\s+(?:-{1,2}[^\s-]\S*|\d+))*\s+share\s+on|["']?pins["']?\s+["']?approve|audit\b[^\n;&|]{0,512}?[ \t]--approve)\b/i;

// `npm exec` (and `npm x`) keeps the options after the package for itself unless a `--` comes first, so
// `npm exec zn-gate init --dry-run` runs the guided init: the options do not count there. Checked per simple
// command, in one pass, with no length limit (padding the command must not hide it).
const NPM_EXEC_RE = /(?:^|[\s(`$'"\/\\])npm(?:-cli\.js|\.cmd|\.ps1)?["']?(?:\s+-\S+(?:\s+[^-\s]\S*)?)*\s+(?:exec|exe|x)(?=\s)/i;
const ZN_INIT_RE = /[\s\/\\'"](?:zn-gate|zn|cli\.js)(?:@[^\s"'`;&|]+)?["']?\s+["']?init(?=\s|$|["'])/i;
function npmExecInit(text) {
  if (!ZN_NAME_RE.test(text)) return false;
  for (const part of text.split(/[\n;&|]/)) {
    const e = NPM_EXEC_RE.exec(part);
    if (!e) continue;
    const rest = part.slice(e.index + e[0].length);
    const z = ZN_INIT_RE.exec(rest);
    if (z && !/(?:^|\s)--(?=\s|$)/.test(rest.slice(0, z.index))) return true;
  }
  return false;
}
// `xargs zn audit` hands zn the --approve it reads from its input, which no text of the command shows.
const XARGS_AUDIT_RE = /(?:^|[\s;&|(`$'"\\/])xargs\b[^\n;&|]*[\s\/\\'"](?:zn|zn-gate(?:@[^\s"'`;&|]+)?|cli\.js)(?:\.cmd|\.js|\.ps1)?["']?\s+(?:--\s+)?audit\b/i;
/*
 * Commands that rewrite zn's hook launchers with the files of the installed zn-gate package. Each launcher runs the hook
 * only while the package's files match the digest it recorded; rewriting it records whatever the package holds now, also
 * files an agent changed. So, like `zn hooks install`, they are the user's to run:
 *  - running the package's launcher refresh (lib/agents/refresh.js, the postinstall step) or its launcher writer
 *    (lib/agents/launcher.js) with Node.js, Bun or Deno, or loading either from inline code (node -e). The path is read
 *    the way the file system would: ./ and ../ segments are resolved, case is ignored, and a cd, pushd or Set-Location
 *    earlier in the same command counts (cd <prefix>/lib/agents && node refresh.js);
 *  - a package manager that installs, updates, rebuilds or links zn-gate (npm i -g zn-gate, npm rebuild -g zn-gate,
 *    yarn global add zn-gate@1.0.0, npm i -g ./zn-gate-1.16.0.tgz, npm --prefix <...>/node_modules/zn-gate run postinstall,
 *    npm explore -g zn-gate -- ...), also after a cd into an installed zn-gate folder. Removing it (npm uninstall -g
 *    zn-gate) stays allowed: it runs no install script, and the launchers then block.
 * Reading the files (cat, grep), other package commands (npm test, npm install lodash, npm ls zn-gate) and text that only
 * names such a command (git commit -m "npm i -g zn-gate") stay allowed. Not seen here: a script file the agent wrote, a
 * cd made in an earlier tool call, and a link or copy of the file under another name (see the threat model). Each check is
 * one pass over the words, so a long command costs linear time.
 */
const REFRESH_HINT_RE = /refresh|launcher/i;
// The file, after normalizePathText: <anything>/lib/agents/refresh.js (or launcher, with .js, .cjs or no extension).
const REFRESH_FILE_RE = /(?:^|\/)lib\/agents\/(?:refresh|launcher)(?:\.c?js)?$/;
const JS_RUNNER_RE = /^(?:.*[\/\\])?(?:node|nodejs|bun|deno)(?:\.exe|\.cmd)?$/i;
const JS_EVAL_RE = /^(?:-e|-p|-pe|--eval|--print)(?:=|$)/;
const CD_WORD_RE = /^(?:cd|pushd|chdir|set-location|sl|push-location)$/i;
const PM_WORD_RE = /^(?:.*[\/\\])?(?:npm|pnpm|yarn|bun|cnpm|volta)(?:-cli\.js|\.cmd|\.ps1|\.exe)?$/i;
const PM_VERBS = new Set(['install', 'i', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'isntall', 'add', 'ci', 'clean-install',
  'ic', 'install-clean', 'isntall-clean', 'install-ci-test', 'cit', 'install-test', 'it', 'rebuild', 'rb', 'update', 'up', 'upgrade', 'udpate',
  'link', 'ln', 'explore']);
const PM_LIFECYCLE = new Set(['install', 'preinstall', 'postinstall', 'prepare']);
const PM_RUN_VERBS = new Set(['run', 'run-script', 'rum', 'urn']);
// Words after which the next program name is a command too: wrappers that run the rest (sudo npm ..., npx npm ...,
// xargs node ...) and the shell keywords that start a command (then npm ...).
const CMD_WRAPPERS = new Set(['sudo', 'doas', 'env', 'command', 'builtin', 'exec', 'nice', 'nohup', 'time', 'timeout', 'xargs', 'npx', 'corepack',
  'start-process', 'start', 'call', 'cmd', 'cmd.exe', '/c', 'then', 'do', 'else', '!', '{', 'stdbuf', 'ionice', 'setsid', 'script', 'watch']);
// zn-gate as a package spec or path: zn-gate, zn-gate@1.16.0, x@npm:zn-gate, ./zn-gate-1.16.0.tgz, <prefix>/node_modules/zn-gate.
const ZN_PKG_RE = /(?:^|[=:\/\\@])zn-gate(?:@[^\s\/\\]*|-\d[^\s\/\\]*\.tgz)?[\/\\]*$/i;
// An installed zn-gate folder named anywhere in the command (a cd into it, --prefix, -C).
const ZN_INSTALLED_DIR_RE = /node_modules[\/\\]+zn-gate(?=$|[\/\\\s"'\x60;&|)])/i;
const bareWord = (w) => w.replace(/^(?:\$\(|[("'\x60])+|["'\x60)]+$/g, '');

/* The words of each simple command of the (dequoted) text. */
function simpleCommands(text) {
  return text.split(/[\n;&|]+/).map((p) => p.trim().split(/\s+/).filter(Boolean)).filter((w) => w.length);
}
/* The index of the first word that matches `re` where a command starts: the first word after variable assignments, or any
   word after a wrapper (sudo, env, npx, xargs, then ...). -1 when there is none. */
function refreshProgramAt(words, re) {
  let wrapped = false;
  for (let i = 0; i < words.length; i++) {
    const w = bareWord(words[i]);
    if (re.test(w)) return i;
    if (CMD_WRAPPERS.has(w.toLowerCase())) wrapped = true;
    else if (!wrapped && !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) return -1;
  }
  return -1;
}
/* A path as the file system reads it, in lower case with / separators: \ becomes /, repeated slashes and ./ segments go,
   and each ../ removes the segment before it. A relative path is read from `base` (a folder from an earlier cd) when known. */
function normalizePathText(p, base) {
  let s = String(p).replace(/\\/g, '/');
  if (base && !/^(?:\/|[A-Za-z]:\/|~)/.test(s)) s = base + '/' + s;
  const out = [];
  for (const seg of s.split('/')) {
    if (seg === '') { if (!out.length) out.push(''); continue; }
    if (seg === '.') continue;
    if (seg === '..') {
      const top = out[out.length - 1];
      if (out.length && top !== '..' && !(out.length === 1 && (top === '' || /^[A-Za-z]:$/.test(top)))) out.pop();
      else if (!out.length || top === '..') out.push('..');
      continue;
    }
    out.push(seg);
  }
  return out.join('/').toLowerCase();
}
/* The pieces of a word that can be a path: split at quotes, parentheses, commas, semicolons and = (--require=<path>). */
const pathPieces = (w) => w.split(/["'\x60(),;=]+/).filter(Boolean);
const isRefreshFile = (piece, base) => REFRESH_HINT_RE.test(piece) && REFRESH_FILE_RE.test(normalizePathText(piece, base));
/* True when the words after a package manager install, update, rebuild, link or explore a package, or run an install script. */
function pmMutates(rest) {
  let prev = '';
  for (const word of rest) {
    if (word.startsWith('-')) continue;
    const w = bareWord(word).toLowerCase();
    if (PM_VERBS.has(w) || (PM_RUN_VERBS.has(prev) && PM_LIFECYCLE.has(w))) return true;
    prev = w;
  }
  return false;
}
function refreshCommand(text) {
  const parts = simpleCommands(text);
  if (REFRESH_HINT_RE.test(text)) {
    let cwd = null; // the folder of the last cd, pushd or Set-Location in this command; null: the agent's own folder
    let inline = false; // a node -e earlier in the command: its code can span several simple commands
    for (const words of parts) {
      const at = refreshProgramAt(words, JS_RUNNER_RE);
      if (at >= 0) {
        // node [options] <...>/lib/agents/refresh.js, node -r <...>/launcher.js -e 0, node -e "require('./refresh')" after a cd
        for (let j = at + 1; j < words.length; j++) {
          if (JS_EVAL_RE.test(words[j])) inline = true;
          for (const piece of pathPieces(words[j])) if (isRefreshFile(piece, cwd)) return 'hooks refresh';
        }
      } else if (inline) {
        // The rest of inline code after a ; inside it: a require/import of the file.
        for (let j = 0; j < words.length; j++) {
          if (!/\b(?:require|import|from)\b/.test(words[j]) && !(j > 0 && /\b(?:require|import|from)\b/.test(words[j - 1]))) continue;
          for (const piece of pathPieces(words[j])) if (isRefreshFile(piece, cwd)) return 'hooks refresh';
        }
      }
      const c = refreshProgramAt(words, CD_WORD_RE);
      if (c >= 0) {
        const args = words.slice(c + 1).map(bareWord).filter((w) => w && !w.startsWith('-') && w.toLowerCase() !== '/d');
        const target = args[args.length - 1];
        cwd = !target || target === '-' ? null : normalizePathText(target, cwd);
        // A folder name longer than any real path is not followed (it keeps each step of a long chain of cd's short).
        if (cwd && cwd.length > 4096) cwd = null;
      }
    }
  }
  const installedDir = ZN_INSTALLED_DIR_RE.test(text);
  for (const words of parts) {
    const at = refreshProgramAt(words, PM_WORD_RE);
    if (at < 0) continue;
    const rest = words.slice(at + 1);
    if (pmMutates(rest) && (installedDir || rest.some((w) => ZN_PKG_RE.test(bareWord(w))))) return 'zn-gate package';
  }
  return null;
}

// Shell, PowerShell and Monitor commands longer than this are refused before
// any parsing, like the 1 MB limit for MCP calls: checking them could take
// longer than the agent waits for the hook, and a hook that times out lets the
// command run unchecked.
const SHELL_SCAN_CAP = 100 * 1024; // characters
/* The folder named in the vault message: ~/.zn, or the ZN_HOME folder (with ~ for the home folder) when it moves zn's
   folder and is protected, that is, it is not empty, a file system root or a home folder. */
function vaultFolder(opts) {
  const env = opts.env || process.env;
  if (!env.ZN_HOME) return '~/.zn';
  const home = opts.home || os.homedir();
  const zh = path.resolve(env.ZN_HOME);
  const same = (a, b) => keyOf(slash(a)).replace(/\/+$/, '') === keyOf(slash(b)).replace(/\/+$/, '');
  if (same(zh, path.parse(zh).root) || same(zh, home)) return '~/.zn';
  const rel = path.relative(home, zh);
  const shown = rel && !outsideRel(rel) ? '~/' + rel.split(path.sep).join('/') : slash(zh);
  return shown + ' (set by ZN_HOME; ~/.zn is protected too)';
}
function vaultMessage(opts = {}) {
  return 'zn blocked this: ' + vaultFolder(opts) + ' is where zn keeps your secrets, so agents may not read or change it. ' +
    'Next step: to use a secret in a command, run it with `' + znCommand('run --secrets NAME -- <command>', opts) + '` so the program gets the value as an environment variable; ' +
    'for a web request, use the secrets_http_request tool with __ZN_NAME__ where the value goes; to add a secret, ask the user to run `' +
    znCommand('secret set NAME', opts) + '` in their own terminal.';
}
const TOO_LONG_MESSAGE = 'zn: this command is too long for zn to check (over 100 KB), so it was blocked (rule: size:command-too-long). Unchecked, it could read a secret or a protected file. ' +
  'Next step: tell the user; do not resend it in parts. Only the user can run it, in their own terminal.';
// The agent runs a command unchecked when the hook times out (15 s in Claude Code), so checking a command has its
// own limits, well below that: a time budget and a number of looks on disk. Past either, the command is refused.
const CHECK_BUDGET_MS = 3000;
const TOO_MANY_MESSAGE = 'zn: this command chains more commands than zn checks at once, so it was blocked. Next step: run it as several shorter commands, or tell the user.';
const CHECK_BUDGET_DISK = 20000;
const TOO_SLOW_MESSAGE = 'zn: this command has too many paths for zn to check in time, so it was blocked. Next step: run it as several shorter commands, or tell the user.';

/**
 * Bash commands that read credential files or touch ~/.zn.
 * Returns null or a deny message.
 */
/*
 * Codex applies `apply_patch <<'PATCH' ... PATCH` itself when a model sends it as a shell command. When zn refuses
 * such a command, say which file the patch writes, instead of the first word that looked like a secret file.
 * Only the message changes: the decision is the one bashDenial made.
 */
const SHELL_PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$/gm;
// Each file name is resolved on disk, so a long patch is named by its first files only; the decision is already made.
const SHELL_PATCH_FILES_NAMED = 32;
function shellPatchMessage(cmd, deny, opts) {
  // Only a refused command that is a patch (apply_patch with *** lines); a too-long command keeps its own message.
  if (!deny || deny === TOO_LONG_MESSAGE || !/^\s*apply_patch\b/.test(String(cmd)) || !/^\*\*\* /m.test(String(cmd))) return deny;
  let seen = 0;
  for (const m of String(cmd).matchAll(SHELL_PATCH_FILE_RE)) {
    if (++seen > SHELL_PATCH_FILES_NAMED) break;
    const f = m[1].trim();
    const c = classifyPath(f, opts);
    // The name comes from the agent: no control characters, and short, in a message the user reads.
    const shown = f.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
    const name = shown.length > 120 ? shown.slice(0, 119) + '\u2026' : shown;
    if (!c || c.kind === 'agent_config' || c.kind === 'zn_state') continue;
    return 'zn: this patch was blocked because it writes to ' + name + ', which zn treats as holding secrets (' + c.reason + '). ' +
      'Next step: ask the user to make this change in that file.';
  }
  // Its *** lines read as file patterns that can match secret files, so zn refuses any patch in this form.
  return 'zn: this patch was blocked because it was sent as a shell command, which zn cannot check file by file ' +
    '(its *** lines look like file patterns that can match secret files). Next step: use the apply_patch tool, or write the file another way.';
}

// How deep sh -c "sh -c '...'" is followed; deeper is refused.
const SHELL_CODE_DEPTH = 3;
const TOO_NESTED_MESSAGE = 'zn: this command nests shell code (sh -c "sh -c ...") deeper than zn checks, so it was blocked. Next step: run the inner command directly, or tell the user.';
const SHELL_NAMES = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'mksh', 'fish', 'csh', 'tcsh', 'rbash']);
const SHELL_C_FLAG_RE = /^-[A-Za-z]*c[A-Za-z]*$/;

// Called several times for each word of a command, so it makes no list of the parts.
function programName(text) {
  let s = String(text);
  if (s.charCodeAt(0) === 40) s = s.replace(/^\(+/, '');
  s = s.slice(Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\')) + 1).toLowerCase();
  return s.endsWith('.exe') ? s.slice(0, -4) : s;
}

// Shells, PowerShell and cmd: when a wrapper chain does not resolve, the first of these words followed by code still counts.
const FALLBACK_LAUNCHERS = new Set([...SHELL_NAMES, 'busybox', 'pwsh', 'pwsh-preview', 'powershell', 'cmd', 'su', 'sg', 'runuser', 'script', 'flock']);
// Options of bash and zsh that take a value, which may sit between the shell and -c.
const SHELL_VALUE_OPTS = new Set(['-O', '+O', '-o', '+o', '--rcfile', '--init-file', '--init-command']);
const FALLBACK_HEAVY_MAX = 16;
const POWERSHELL_PARAM_RE = /^[-\/]([A-Za-z]+)$/;

/* The code strings a launcher at w[k] runs from a string; true when `name` is a launcher that was read (the rest of the
   command is then what it runs). env only reports its -S string and lets the wrapper chain go on. */
function launcherCodes(w, k, name, out) {
  const join = (from) => w.slice(from).map((x) => x.text).join(' ');
  if (name === 'eval' || name === 'iex' || name === 'invoke-expression') { out.add(join(k + 1)); return true; }
  if (name === 'watch') {
    let j = k + 1;
    while (j < w.length && w[j].text.startsWith('-')) j += w[j].text === '-n' || w[j].text === '--interval' ? 2 : 1;
    if (j < w.length) out.add(join(j));
    return true;
  }
  if (SHELL_NAMES.has(name)) {
    for (let j = k + 1; j < w.length; j++) {
      const t = w[j].text;
      if (t === '--' || !/^[-+]/.test(t)) break;
      if (SHELL_VALUE_OPTS.has(t)) { j++; continue; }
      if (name === 'fish' && (t === '-C' || t === '--init-command') && w[j + 1]) { out.add(w[j + 1].text); j++; continue; }
      if (SHELL_C_FLAG_RE.test(t)) { if (w[j + 1]) out.add(w[j + 1].text); break; }
    }
    return true;
  }
  if (name === 'su' || name === 'sg' || name === 'runuser' || name === 'script' || name === 'flock') {
    for (let j = k + 1; j < w.length; j++) {
      const t = w[j].text;
      if (t.startsWith('--command=')) out.add(t.slice(10));
      else if (t === '--command' || t === '-c' || (name !== 'flock' && SHELL_C_FLAG_RE.test(t))) { if (w[j + 1]) out.add(w[j + 1].text); }
    }
    // runuser -u user -- command goes on through the wrapper chain; the others are done.
    return name !== 'runuser';
  }
  if (name === 'pwsh' || name === 'pwsh-preview' || name === 'powershell') {
    let first = -1;
    for (let j = k + 1; j < w.length; j++) {
      const t = w[j].text;
      const m = POWERSHELL_PARAM_RE.exec(t);
      if (!m) { if (first < 0) first = j; continue; }
      // Any unambiguous prefix of the parameter name works in PowerShell (-c, -com, /Command, -en, -EncodedCom).
      const n = m[1].toLowerCase();
      if ('command'.startsWith(n)) { out.add(join(j + 1)); return true; }
      if (n === 'e' || n === 'ec' || 'encodedcommand'.startsWith(n)) {
        // Base64 of UTF-16 text: decoded and read as code.
        if (w[j + 1]) out.add(Buffer.from(w[j + 1].text, 'base64').toString('utf16le'));
        return true;
      }
    }
    // Windows PowerShell reads the first argument that is not a parameter as the command.
    if (first >= 0) out.add(join(first));
    return true;
  }
  if (name === 'cmd') {
    for (let j = k + 1; j < w.length; j++) if (/^\/[ckr]$/i.test(w[j].text)) { out.add(join(j + 1)); return true; }
    return true;
  }
  if (name === 'env') {
    for (let j = k + 1; j < w.length && w[j].text.startsWith('-'); j++) {
      const t = w[j].text;
      if (t === '-S' || t === '--split-string') { if (w[j + 1]) out.add(w[j + 1].text); }
      else if (t.startsWith('--split-string=')) out.add(t.slice(15));
      else if (t.startsWith('-S')) out.add(t.slice(2));
    }
  }
  return false;
}

// The launchers launcherCodes() reads that FALLBACK_LAUNCHERS does not list.
const BRACE_LAUNCHERS = new Set(['eval', 'iex', 'invoke-expression', 'watch', 'env']);

  return {
    gpgSecretExportDenial, credentialAfterCd, readDenial, keyFileDenial, writeDenial, mcpPathDenial, writtenByProgram,
    instructionWriteInPatch, scanFirstCommand, REDIRECT_OP_WORD_RE,
    redirectionsOf, dequoteFragment, SIMPLE_COMMANDS_MAX, commandName, READ_ONLY_CMDS, ENV_FILE_OPTION_PROGRAMS,
    DOTENV_RUNNERS, DOTENV_DEFAULT_FILE, DOTENV_CASCADE, cascadeFilesIn, DOTENVX_NO_LOAD_SUBS, DOTENVX_KEYS_SUBS,
    DOTENV_KEYS_FILE, DOTENVX_KNOWN_SUBS, DOTENV_VALUE_OPTIONS, PACKAGE_RUNNERS, PACKAGE_RUNNER_PAIRS,
    PACKAGE_RUNNER_PAIR_HEADS, PACKAGE_RUNNER_FLAGS, PLAIN_NAME_RE, dotenvReadOnlyWord, AGENT_CONFIG_MENTION_RE,
    agentsDirRiskyRe, AGENTS_DIR_ANY_RE, AGENTS_SEG_RE, MID_DOTDOT_RE, AGENTS_PROTECTED, mayRunCurl, mayHaveAtFiles,
    markLinkWords, linkPlaces, RESERVED_WORDS, ASSIGNMENT_RE, wrapWithZnRun, scanPowerShell, wrapPowerShell, hasNetworkSignals,
    ZN_NAME_RE, ZN_ADMIN_RE, npmExecInit, XARGS_AUDIT_RE, refreshCommand, SHELL_SCAN_CAP, vaultMessage, TOO_LONG_MESSAGE,
    CHECK_BUDGET_MS, TOO_MANY_MESSAGE, CHECK_BUDGET_DISK, TOO_SLOW_MESSAGE, shellPatchMessage, SHELL_CODE_DEPTH,
    TOO_NESTED_MESSAGE, SHELL_NAMES, programName, FALLBACK_LAUNCHERS, FALLBACK_HEAVY_MAX, launcherCodes,
    BRACE_LAUNCHERS, WIN_SEPARATOR_BEFORE_WILDCARD_RE, WIN_SEPARATOR_READING,
  };
});
