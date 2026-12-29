'use strict';

/**
 * Experimental, off by default: skip the permission prompt for the few commands that are certainly read-only.
 *
 * Claude Code runs the PermissionRequest hook only when it is about to ask the person. zn answers "allow" there when
 *   1. the person turned this on (`"hooks": {"autoAllow": true}` in the account's ~/.zn/config.json; never an
 *      environment variable and never a project file, because both can be set by the project the agent works in),
 *   2. the zn rules passed the call as they do for PreToolUse (no block, no question, no rewrite, no notice), and
 *   3. the call is a single `Bash` command from the short read-only list below, with plain arguments.
 * Anything else (another tool, an unknown program, a pipe, a redirect, a substitution, a quote that could expand, an
 * absolute or parent path, a hidden or secret-looking name, a file that cat, head, tail, diff or grep would read whose name is not a known
 * ordinary source, text or project file, an option that is not on the program's list, a recursive
 * search, a call that would read standard input or follow a growing file, a path that leads out of the project through
 * a symlink, a file operand that is not a regular file, a bare program name, an extra field in the call, an error) gets
 * no answer, so Claude Code asks as it always does.
 *
 * The program must be written as /bin/<name> or /usr/bin/<name>, and that file must exist outside the project folder. The hook
 * cannot know the PATH of the shell Claude Code runs the command in (shell snapshot, profile, settings env, session start
 * scripts), nor its functions and aliases, so a bare `ls` could run a program the project controls. A full path bypasses all
 * of that, and the allow never depends on a PATH the hook cannot see. This module never denies and never rewrites a call.
 *
 * The list is narrower than the read-only programs the rules know: a program is here only if every option it is
 * allowed to have neither writes a file, nor starts another program, nor reads a file the person did not name, nor
 * walks a folder tree. Options are checked against a per-program list, so a path cannot hide inside one (`-f/etc/x`,
 * `--file=/x`): the only option values allowed are plain numbers.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { readRegularText } = require('../read-regular');

// For each program: short flags (no value), short options that take a number, long flags, long options that take a number,
// and the least number of file names it must be given (so it never reads standard input).
const SPECS = {
  ls: { short: 'bcdFghiklmnopqrstuxX1CGLHSUv', num: '', long: ['human-readable', 'classify', 'directory', 'reverse', 'size', 'inode', 'no-group', 'numeric-uid-gid', 'group-directories-first', 'color'], longNum: [], min: 0 },
  pwd: { short: 'LP', num: '', long: [], longNum: [], min: 0 },
  cat: { short: 'AbeEnstTuv', num: '', long: ['number', 'number-nonblank', 'show-all', 'show-ends', 'show-tabs', 'squeeze-blank'], longNum: [], min: 1 },
  head: { short: 'qvz', num: 'nc', long: ['quiet', 'silent', 'verbose'], longNum: ['lines', 'bytes'], min: 1, digits: true },
  tail: { short: 'qvz', num: 'nc', long: ['quiet', 'silent', 'verbose'], longNum: ['lines', 'bytes'], min: 1, digits: true },
  wc: { short: 'clmwL', num: '', long: ['lines', 'words', 'bytes', 'chars', 'max-line-length'], longNum: [], min: 1 },
  // No -f, -t, -c, --format or --printf: their arity differs between GNU and BSD stat, so the next word could be a file or a value.
  stat: { short: 'L', num: '', long: ['dereference'], longNum: [], min: 1 },
  diff: { short: 'qsuiEbwBacyN', num: 'UC', long: ['brief', 'report-identical-files', 'ignore-case', 'ignore-all-space', 'ignore-space-change', 'ignore-blank-lines', 'text', 'side-by-side', 'new-file'], longNum: ['unified', 'context'], min: 2 },
  grep: null,
  echo: { short: 'neE', num: '', long: [], longNum: [], min: 0, noPaths: true },
};
// grep: the pattern counts as one of the two words. egrep and fgrep are not listed: many systems ship them as shell scripts
// that start grep by its bare name, and `grep -E` and `grep -F` do the same job. No -e, -f, -d, -D, -r, -R and no --include and the like:
// a search never walks a folder, never takes its patterns from a file and never reads standard input.
SPECS.grep = {
  short: 'iIvwxcLlonqsbHhTEFGaz', num: 'ABCm',
  long: ['ignore-case', 'no-ignore-case', 'invert-match', 'word-regexp', 'line-regexp', 'count', 'files-without-match', 'files-with-matches', 'only-matching', 'quiet', 'silent',
    'no-messages', 'byte-offset', 'with-filename', 'no-filename', 'line-number', 'initial-tab', 'text', 'extended-regexp', 'fixed-strings', 'basic-regexp', 'color'],
  longNum: ['max-count', 'after-context', 'before-context', 'context'], min: 2,
};

const PROGRAMS = new Set(Object.keys(SPECS));
// Fields Claude Code puts in a Bash call. Any other field (dangerouslyDisableSandbox, a future one) means no auto-allow.
const BASH_FIELDS = new Set(['command', 'description', 'timeout', 'run_in_background']);
// A word: bare characters, a '...' without a backslash, or a "..." without $, backtick, backslash or ! (nothing expands).
const WORD_RE = /(?:[A-Za-z0-9_.\/:@=,%+-]+|'[^'\\\n\r]*'|"[^"\\\n\r$`!]*")+/y;
const HIDDEN_RE = /(^|[\/=])\.[^\/.]/;
const SENSITIVE_RE = /secret|credential|passw|token|private|\.pem|\.key|\.p12|\.pfx|id_(?:rsa|dsa|ecdsa|ed25519)|\.ssh|\.aws|\.gnupg|\.npmrc|\.netrc|\.env|tfstate|tfvars|service[-_ ]?account|adminsdk|key[^\/]*\.(?:json|jsonc|json5|ya?ml|toml|xml)$|wallet|kubeconfig|\.kube|htpasswd|wp-config|pgpass|my\.cnf|dump|backup|\.sql\.gz|\.jks|keystore|\.kdbx|\.kdb|\.opvault|\.1pif|\.agilekeychain|\.keychain/i;
const NUMBER_RE = /^[+-]?[0-9]{1,9}$/;

// Allowlist for the programs that read file CONTENT (cat, head, tail, diff, grep). SENSITIVE_RE only knows the names
// somebody thought of, so a content reader is also limited to names known to be ordinary source, text or project metadata:
// anything else (an unknown extension, a name with no extension that is not on the short list, a backup or dump, a
// `.conf`/`.ini`/`.properties`/`.log`/`.csv`/`.db` file, a double extension such as `x.json.bak`) gets no auto-allow and Claude
// Code asks. Only the last extension counts, so `app.js.enc` is judged as `.enc`. Names that start with a dot never get here:
// HIDDEN_RE already refuses them, and so it does for any folder on the path that starts with a dot. SENSITIVE_RE stays as a
// second guard and wins over the allowlist (`secrets.json` still asks). ls, stat, wc, pwd and echo show names or sizes, not
// content, so only the deny guard applies to them.
const CONTENT_PROGRAMS = new Set(['cat', 'head', 'tail', 'diff', 'grep']);
const ALLOWED_EXTENSIONS = new Set([
  // source
  'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx', 'py', 'pyi', 'rs', 'go', 'java', 'kt', 'kts', 'scala', 'groovy', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'hh', 'cs',
  'fs', 'vb', 'rb', 'php', 'swift', 'dart', 'lua', 'pl', 'pm', 'r', 'jl', 'ex', 'exs', 'erl', 'hs', 'clj', 'zig', 'nim', 'sh', 'bash', 'zsh', 'ps1', 'bat', 'cmd',
  'tf', 'hcl', 'proto', 'graphql', 'gql', 'prisma', 'wasm', 'wat',
  // web
  'html', 'htm', 'css', 'scss', 'sass', 'less', 'vue', 'svelte', 'astro', 'svg',
  // docs and text
  'md', 'mdx', 'markdown', 'rst', 'txt', 'adoc', 'tex', 'diff', 'patch',
  // build files (a secret-looking name still asks)
  'gradle', 'cmake', 'mk',
  // lockfiles and checksums
  'lock', 'sum', 'mod',
]);
const ALLOWED_BARE_NAMES = new Set([
  'readme', 'license', 'licence', 'notice', 'copying', 'authors', 'contributors', 'maintainers', 'changelog', 'changes', 'history', 'todo', 'codeowners',
  'makefile', 'gnumakefile', 'dockerfile', 'containerfile', 'procfile', 'gemfile', 'rakefile', 'justfile', 'brewfile',
]);

// Settings-style files (json, yaml, toml, xml...) are where service-account keys, cloud credentials and app secrets usually live under
// any name at all (`my-project-firebase-adminsdk-abc12.json`), so a content reader gets them only under these well-known project
// file names. Any other file with one of these extensions asks. Short on purpose: each name is a standard tool manifest or config.
const CONFIG_EXTENSIONS = new Set(['json', 'jsonc', 'json5', 'yaml', 'yml', 'toml', 'xml']);
const SAFE_CONFIG_NAMES = new Set([
  'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'composer.json', 'deno.json', 'deno.jsonc', 'jsconfig.json', 'turbo.json', 'renovate.json',
  'cargo.toml', 'pyproject.toml', 'rustfmt.toml', 'pnpm-workspace.yaml',
  'pom.xml', 'mkdocs.yml',
]);
// Framework settings files in PHP hold database passwords; ordinary .php source stays allowed.
const PHP_CONFIG_RE = /^(?:config|configuration|settings|local|parameters|database|db|env|app|secrets?)(?:[._-][a-z0-9._-]*)?\.php$/;
const SAFE_CONFIG_RE = /^tsconfig(?:\.[a-z0-9-]+)?\.json$/;
/** True when the last part of a path is a name known to be ordinary source, text or project metadata. */
function plainFileName(v) {
  const base = String(v).split('/').pop().toLowerCase();
  if (!base || base.startsWith('.')) return false;
  const dot = base.lastIndexOf('.');
  if (dot === -1) return ALLOWED_BARE_NAMES.has(base);
  const ext = base.slice(dot + 1);
  if (CONFIG_EXTENSIONS.has(ext)) return dot > 0 && (SAFE_CONFIG_NAMES.has(base) || SAFE_CONFIG_RE.test(base));
  if (ext === 'php' && PHP_CONFIG_RE.test(base)) return false;
  return dot > 0 && ALLOWED_EXTENSIONS.has(ext);
}
const MAX_COMMAND = 2000;
const MAX_WORDS = 40;
const MAX_SESSIONS = 200;

/** The value of a word with its quotes taken off. */
function unquote(word) {
  return word.replace(/'([^']*)'|"([^"]*)"/g, (_, a, b) => (a !== undefined ? a : b));
}

/** The words of a command, or null when it is anything but plain words separated by spaces. */
function wordsOf(command) {
  if (typeof command !== 'string' || !command || command.length > MAX_COMMAND) return null;
  const out = [];
  let i = 0;
  while (i < command.length) {
    if (command[i] === ' ' || command[i] === '\t') { i++; continue; }
    WORD_RE.lastIndex = i;
    const m = WORD_RE.exec(command);
    if (!m || m.index !== i) return null;
    i += m[0].length;
    // A word ends at a space, a tab or the end: a glued operator, glob or expansion character makes the command unread.
    if (i < command.length && command[i] !== ' ' && command[i] !== '\t') return null;
    out.push(m[0]);
    if (out.length > MAX_WORDS) return null;
  }
  return out;
}

/** True when a name or path is hidden, secret-looking, absolute, in the home folder or goes up a folder. */
function badName(v) {
  return v.startsWith('/') || v.startsWith('~') || v.includes('..') || v.includes('\\') || HIDDEN_RE.test(v) || SENSITIVE_RE.test(v);
}

/**
 * Reads the arguments of one program against its list. Returns the file names (and the pattern of a grep), or null when any
 * option is not on the list, an option value is not a plain number, or an option is glued to anything else.
 */
function operandsOf(program, args) {
  const spec = SPECS[program];
  const operands = [];
  for (let i = 0; i < args.length; i++) {
    const v = unquote(args[i]);
    if (v === '--' || v === '-') return null;
    if (v.startsWith('--')) {
      const eq = v.indexOf('=');
      const name = eq === -1 ? v.slice(2) : v.slice(2, eq);
      if (eq === -1) {
        if (!spec.long.includes(name)) return null;
      } else if (!spec.longNum.includes(name) || !NUMBER_RE.test(v.slice(eq + 1))) return null;
      continue;
    }
    if (v.startsWith('-')) {
      const cluster = v.slice(1);
      // head -5, tail -20: a bare number.
      if (spec.digits && /^[0-9]{1,9}$/.test(cluster)) continue;
      if (spec.num.includes('A') && /^[0-9]{1,9}$/.test(cluster)) continue;
      for (let j = 0; j < cluster.length; j++) {
        const c = cluster[j];
        if (spec.short.includes(c)) continue;
        if (!spec.num.includes(c)) return null;
        // An option with a number: the rest of the word, or the next word. It ends the cluster.
        const rest = cluster.slice(j + 1);
        if (rest) { if (!NUMBER_RE.test(rest)) return null; } else {
          const next = args[++i] === undefined ? null : unquote(args[i]);
          if (next === null || !NUMBER_RE.test(next)) return null;
        }
        break;
      }
      continue;
    }
    operands.push(v);
  }
  return operands;
}

/** realpath of an existing path, or null when it does not exist (a command on a missing file only fails) or is on another computer. */
function realOrNull(p) {
  const { leadsFar, realPath } = require('../broker/files');
  if (leadsFar(p) !== null) return null;
  try { return realPath(p); } catch (_) { return null; }
}

/** True when some part of the path (inside cwd) is a symbolic link whose target does not exist: it could be created later. */
function hasDanglingLink(cwd, operand) {
  let cur = path.resolve(cwd);
  for (const seg of operand.split('/')) {
    if (!seg || seg === '.') continue;
    cur = path.join(cur, seg);
    let st;
    try { st = fs.lstatSync(cur); } catch (_) { return false; }
    if (st.isSymbolicLink() && realOrNull(cur) === null) return true;
  }
  return false;
}

function inside(root, p) {
  return p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
}

/** The home folders of the account, as given and with symbolic links followed. Empty when the system reports none. */
function homeFolders() {
  const out = [];
  const add = (h) => {
    if (typeof h !== 'string' || !h) return;
    const abs = path.resolve(h);
    if (!out.includes(abs)) out.push(abs);
    const real = realOrNull(abs);
    if (real && !out.includes(real)) out.push(real);
  };
  try { add(path.dirname(require('../stats').userHome())); } catch (_) { /* none */ }
  try { add(require('os').homedir()); } catch (_) { /* none */ }
  return out;
}

/**
 * True when the session folder is the home folder or one of its ancestors (/, /home, ...). From there every secret of the account
 * is "inside the project", and the name check cannot know them all. Fails closed: when no home folder is known, so it is.
 */
function isHomeOrAncestor(cwd) {
  const homes = homeFolders();
  if (!homes.length) return true;
  const roots = [path.resolve(cwd)];
  const real = realOrNull(cwd);
  if (real) roots.push(real);
  return roots.some((r) => homes.some((h) => inside(r, h)));
}

/** The program name of /bin/<name> or /usr/bin/<name> for a listed program, else null. A bare or quoted name is null. */
function systemProgram(word) {
  const m = /^\/(?:usr\/)?bin\/([a-z]+)$/.exec(word);
  return m && PROGRAMS.has(m[1]) ? m[1] : null;
}

/** True when the file starts with "#!": a script, which starts other programs by names it looks up itself. Throws when it cannot be read. */
function isScript(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  try {
    const head = Buffer.alloc(2);
    return fs.readSync(fd, head, 0, 2, 0) === 2 && head.toString('latin1') === '#!';
  } finally {
    try { fs.closeSync(fd); } catch (_) { /* closed */ }
  }
}

/** True when the program file exists, is a regular file after symlinks, is not a script, and is not inside the project folder. */
function trustedBinary(word, cwd) {
  const real = realOrNull(word);
  if (!real) return false;
  try { if (!fs.statSync(real).isFile() || isScript(real)) return false; } catch (_) { return false; }
  if (typeof cwd === 'string' && cwd) {
    const roots = [path.resolve(cwd)];
    const realRoot = realOrNull(cwd);
    if (realRoot) roots.push(realRoot);
    if (roots.some((r) => inside(r, real) || inside(r, word))) return false;
  }
  return true;
}

/**
 * True when the command is one plain call of a read-only program by its full system path. Every file name is also followed
 * through symlinks: the real file must stay inside the project folder (cwd), must not be hidden or secret-looking itself, and
 * must be a regular file. Without a project folder nothing can be checked, so it is false (fail closed).
 */
function isReadOnlyCommand(command, cwd) {
  if (typeof cwd !== 'string' || !cwd) return false;
  const words = wordsOf(command);
  if (!words || !words.length) return false;
  const program = systemProgram(words[0]);
  if (!program || !trustedBinary(words[0], cwd)) return false;
  // Folders that hold the whole account are never a project: ask there for everything.
  if (typeof cwd === 'string' && cwd && isHomeOrAncestor(cwd)) return false;
  const spec = SPECS[program];
  const operands = operandsOf(program, words.slice(1));
  if (!operands || operands.length < spec.min) return false;
  if (operands.some(badName)) return false;
  if (spec.noPaths || program === 'pwd') return true;
  // grep's first operand is the pattern, not a file.
  const files = program === 'grep' ? operands.slice(1) : operands;
  const content = CONTENT_PROGRAMS.has(program);
  if (content && !files.every(plainFileName)) return false;
  if (cwd) {
    const root = realOrNull(cwd);
    if (!root) return false;
    for (const f of files) {
      // A link to a file that is not there yet is no "missing file": whatever is put there later would be read.
      if (hasDanglingLink(cwd, f)) return false;
      const real = realOrNull(path.resolve(cwd, f));
      if (real === null) continue;
      if (!inside(root, real)) return false;
      // A file-reading program gets regular files only: a folder (diff . sub, cat .), a device, a fifo or a socket is a no.
      if (program !== 'ls') { try { if (!fs.statSync(real).isFile()) return false; } catch (_) { return false; } }
      // A file with more than one hard link may be the same file as a secret that has another name outside this check.
      try { const st = fs.statSync(real); if (st.isFile() && st.nlink > 1) return false; } catch (_) { return false; }
      const rel = path.relative(root, real);
      if (rel && badName(rel.split(path.sep).join('/'))) return false;
      // The real file behind a symbolic link must be an ordinary name too.
      if (content && rel && !plainFileName(rel.split(path.sep).join('/'))) return false;
    }
  }
  return true;
}

// Variables that change what even a full-path read-only program does: loader and shell startup variables, interpreter startup
// options, pagers and git configuration injection. A name on this list, or starting with one of the prefixes, in the `env` object of
// the agent's settings refuses the auto-allow. The values are never judged.
const STARTUP_ENV_NAMES = new Set([
  'PATH',
  'BASH_ENV', 'ENV', 'PROMPT_COMMAND', 'PS0', 'PS1', 'PS2', 'PS3', 'PS4', 'SHELLOPTS', 'BASHOPTS', 'IFS', 'CDPATH', 'GLOBIGNORE', 'ZDOTDIR',
  'NODE_OPTIONS', 'PYTHONSTARTUP', 'PYTHONPATH', 'PYTHONHOME', 'PERL5OPT', 'PERL5LIB', 'RUBYOPT', 'RUBYLIB',
  'GCONV_PATH', 'LOCPATH', 'NLSPATH', 'HOSTALIASES', 'RESOLV_HOST_CONF',
  'PAGER', 'MANPAGER', 'LESSOPEN', 'LESSCLOSE', 'LESSSECURE',
  'GIT_EXEC_PATH', 'GIT_PAGER', 'GIT_EDITOR', 'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_ASKPASS', 'GIT_PROXY_COMMAND', 'GIT_EXTERNAL_DIFF',
]);
const STARTUP_ENV_PREFIXES = ['LD_', 'DYLD_', 'GIT_CONFIG', 'BASH_FUNC_'];

/** The first variable name in an `env` object that is on the startup list, or null. */
function startupEnvName(env) {
  for (const key of Object.keys(env)) {
    const k = key.toUpperCase();
    if (STARTUP_ENV_NAMES.has(k) || STARTUP_ENV_PREFIXES.some((p) => k.startsWith(p))) return key;
  }
  return null;
}

/**
 * Why auto-allow must not answer, or null. Static reads of the settings files Claude Code takes its `env` from: the account's
 * (~/.claude/settings.json, or the folder CLAUDE_CONFIG_DIR names) and, in the session folder and every folder above it, .claude/settings.json
 * and .claude/settings.local.json. A missing file is fine; a file that cannot be read or parsed, or an `env` that is not an object, is a
 * refusal (fail closed). Nothing is executed.
 */
function startupEnvRefusal(cwd, home) {
  // Without the session folder the project settings files cannot be found, so nothing says the startup variables are clean.
  if (typeof cwd !== 'string' || !cwd) return 'the request names no project folder, so zn cannot read the project settings for startup variables';
  const files = [];
  const config = process.env.CLAUDE_CONFIG_DIR;
  if (config) files.push(path.join(config, 'settings.json'));
  if (home) files.push(path.join(home, '.claude', 'settings.json'));
  let dir = path.resolve(cwd);
  for (let i = 0; i < 64; i++) {
    files.push(path.join(dir, '.claude', 'settings.json'), path.join(dir, '.claude', 'settings.local.json'));
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  for (const file of [...new Set(files)]) {
    let text;
    try { text = readRegularText(file); } catch (e) {
      if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) continue;
      return 'the agent settings file ' + file + ' could not be read, so zn cannot tell whether it sets startup variables';
    }
    let parsed;
    try { parsed = JSON.parse(text.replace(/^﻿/, '')); } catch (_) {
      return 'the agent settings file ' + file + ' could not be parsed, so zn cannot tell whether it sets startup variables';
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return 'the agent settings file ' + file + ' is not a JSON object';
    if (parsed.env === undefined) continue;
    if (!parsed.env || typeof parsed.env !== 'object' || Array.isArray(parsed.env)) return 'the "env" of the agent settings file ' + file + ' is not an object';
    const name = startupEnvName(parsed.env);
    if (name) return 'the agent settings file ' + file + ' sets ' + name + ', which changes how even a read-only program starts';
  }
  return null;
}

/**
 * Whether the event (a normalized Claude Code Bash call, already passed by the zn rules) may be allowed without a prompt.
 * Never throws: a problem is a "no".
 */
function isSafeCall(ev) {
  try {
    // Programs are trusted only by their /bin or /usr/bin path, which Windows does not have: never an allow there.
    if (process.platform === 'win32') return false;
    if (!ev || ev.tool !== 'bash' || ev.toolName !== 'Bash' || !ev.input) return false;
    const ti = ev.raw && ev.raw.tool_input;
    if (!ti || typeof ti !== 'object' || Array.isArray(ti)) return false;
    if (Object.keys(ti).some((k) => !BASH_FIELDS.has(k))) return false;
    // Only a missing or false run_in_background is a plain foreground call: any other value ("true", 1, null ...) asks.
    if (ti.run_in_background !== undefined && ti.run_in_background !== false) return false;
    if (typeof ev.cwd !== 'string' || !ev.cwd) return false;
    return isReadOnlyCommand(ti.command, ev.cwd);
  } catch (_) {
    return false;
  }
}

/**
 * The zn folder of the account: where the config that turns auto-allow on is read from and where the counter goes. With home
 * (tests and callers that name it) it is <home>/.zn; otherwise the account's own .zn (never the folder ZN_HOME or HOME names,
 * which a project can set), or stats.znHome() when the system reports no account home.
 */
function znFolder(home) {
  if (home) return path.join(home, '.zn');
  const stats = require('../stats');
  return stats.userHome() || stats.znHome();
}

/** Whether the account turned auto-allow on. Only the literal true counts. */
function enabledIn(hooksConfig) {
  return !!hooksConfig && typeof hooksConfig === 'object' && hooksConfig.autoAllow === true;
}

/**
 * Counts one auto-allowed call for the session, in <zn folder>/auto-allow.json: {sessions: {<hash of the session id>: n}}.
 * Local only, nothing is sent. Best effort: a problem never changes the answer. ZN_STATS=off turns the counting off too,
 * whichever folder is given.
 */
function countAllowed(sessionId, znDir, now = Date.now()) {
  try {
    if (String(process.env.ZN_STATS || '').toLowerCase() === 'off') return false;
    const dir = znDir || znFolder();
    const file = path.join(dir, 'auto-allow.json');
    let data = { sessions: {} };
    try {
      const parsed = JSON.parse(readRegularText(file));
      if (parsed && typeof parsed.sessions === 'object' && parsed.sessions !== null && !Array.isArray(parsed.sessions)) data = parsed;
    } catch (_) { /* none yet, or unreadable: start again */ }
    const key = crypto.createHash('sha256').update(String(sessionId || 'unknown')).digest('hex').slice(0, 16);
    const cur = data.sessions[key] && typeof data.sessions[key].n === 'number' ? data.sessions[key] : { n: 0 };
    data.sessions[key] = { n: cur.n + 1, last: now };
    const keys = Object.keys(data.sessions);
    if (keys.length > MAX_SESSIONS) {
      keys.sort((a, b) => (data.sessions[a].last || 0) - (data.sessions[b].last || 0));
      for (const k of keys.slice(0, keys.length - MAX_SESSIONS)) delete data.sessions[k];
    }
    fs.mkdirSync(dir, { recursive: true });
    require('../broker/files').writeFileAtomic(file, JSON.stringify(data), 0o600);
    return true;
  } catch (_) {
    return false;
  }
}

/** The rule id of the evidence entry written for every auto-allowed call. */
const EVIDENCE_RULE = 'auto-allow-read-only';

/**
 * Records one auto-allowed call in the evidence log (the same hash-chained ledger as the other hook records), so the person can
 * see what was allowed without a prompt: tool name, the command as the agent sent it (secret values replaced, cut to the ledger's
 * 120-character preview), the rule id, the time (the record's timestamp) and the project folder. It never holds file contents
 * or environment values. With home (tests and callers that name it) the log is <home>/.zn/evidence.jsonl; otherwise the same
 * folder the other hook records use (ZN_HOME or ~/.zn). Best effort: a problem with the log never changes the answer.
 */
function recordAllowed(ev, agentId, home) {
  try {
    const evidence = require('../evidence');
    const { redactSecrets } = require('../rules');
    const command = ev && ev.input && typeof ev.input.command === 'string' ? ev.input.command : '';
    const project = String(redactSecrets(typeof ev.cwd === 'string' ? ev.cwd : '').sanitized || '').slice(0, 200);
    const file = home ? path.join(home, '.zn', 'evidence.jsonl') : undefined;
    evidence.logEvidence({
      agent: agentId,
      phase: 'permission-request',
      tool_name: ev.toolName || 'Bash',
      payload: command,
      verdict: 'allow',
      rule: EVIDENCE_RULE,
      reason: 'auto-allowed: a plain read-only command, answered without a prompt (project: ' + project + ')',
      engine: 'zn-hook',
    }, file, { lockWaitMs: 500, noStats: true });
    return true;
  } catch (_) {
    return false;
  }
}

module.exports = { PROGRAMS, trustedBinary, plainFileName, isReadOnlyCommand, isSafeCall, znFolder, enabledIn, countAllowed, recordAllowed, EVIDENCE_RULE, wordsOf, startupEnvRefusal };
