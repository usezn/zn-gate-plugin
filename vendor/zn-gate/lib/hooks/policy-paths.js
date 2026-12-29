'use strict';
/*
 * The path rules of the hook policy: protected credential files and folders, the zn home, how a path or a word is
 * classified (with its Windows spellings), globs and brace expansion, and the agent memory and instruction files.
 *
 * Moved out of policy.js without changes, so that no file of the package reaches the 256 KiB limit of the plugin
 * directory. policy.js loads this module once, when it is loaded itself, and passes the helpers it uses (its own fs,
 * os and path modules included, so a test that loads policy.js with another path module gets it here too).
 */

// In parentheses, so Node.js compiles it with the file and the compile cache keeps it.
module.exports = (function policyPaths(deps) {
  const {
    fs, os, path, hookStopAssignedIn, preloadAssignedIn, obscureLoaderKeyIn, OPAQUE_WRITE, PRELOAD_WRITE_NAMES,
    exists, leadsFar, realOf, targetsOf, textPath, textTargetOf, znCommand, normalizeWin32Spelling,
  } = deps;

/* ------------------------------ paths ------------------------------ */

// Home and zn-home references written as shell variables (bash, PowerShell,
// cmd), so `cat $HOME/.zn/...` or `gc $env:USERPROFILE\.aws\credentials`
// are classified like their literal paths.
const HOME_VAR_RE = /^(?:\$\{?HOME\}?|\$env:(?:HOME|USERPROFILE)|%USERPROFILE%|%HOMEDRIVE%%HOMEPATH%)(?=$|[\\/])/i;
const ZN_HOME_VAR_RE = /^(?:\$\{?ZN_HOME\}?|\$env:ZN_HOME|%ZN_HOME%)(?=$|[\\/])/i;
// The Windows roaming application data folder, where GnuPG keeps its home folder.
const APPDATA_VAR_RE = /^(?:\$\{?APPDATA\}?|\$env:APPDATA|%APPDATA%)(?=$|[\\/])/i;

// A directory-stack entry other than the top (~1, ~+2, ~-1): zn does not know where it points.
const DIR_STACK_RE = /(?:^|[\s=@<:,{])~[+-]?[1-9]\d*(?=$|[\\/\s,}])/;

/** `rest` in the folder `dir`, as the system reads it: a ".." stays in the text, because it may come after a link (placesOf judges it). */
function joinTyped(dir, rest) {
  const text = dir.replace(/\/+$/, '') + '/' + rest;
  return (process.platform === 'win32' ? /(^|[\\/])\.\.([\\/]|$)/ : /(^|\/)\.\.(\/|$)/).test(text) ? text : path.join(dir, rest);
}

/** The working folder a call asks for, from the folder of the session, with any ".." still in it (the runner settles it). */
function inFolder(base, dir) {
  if (process.platform === 'win32') return path.resolve(base, dir);
  return path.isAbsolute(dir) ? dir : joinTyped(base, dir);
}

function expandHome(p, home) {
  if (p === '~') return home;
  if (p.charCodeAt(0) === 126) {
    // ~+ is $PWD: read as the working folder (a path relative to it), so ~+/.env is .env. ~- is $OLDPWD, which zn does not
    // know, and ~-0 is the same entry: both are turned into $OLDPWD so they are refused exactly like the variable.
    if (p === '~+') return '.';
    if (/^~\+[\\/]/.test(p)) return '.' + p.slice(2);
    if (/^~-(?:$|[\\/])/.test(p)) return '$OLDPWD' + p.slice(2);
    if (/^~-0(?=$|[\\/])/.test(p)) return '$OLDPWD' + p.slice(3);
    // ~0 and ~+0 are the top of the directory stack: the working folder. ~1, ~+2, ~-1 (deeper entries) are not known:
    // they are left as written and refused where a file is sent (DIR_STACK_RE).
    if (/^~\+?0(?=$|[\\/])/.test(p)) return '.' + p.replace(/^~\+?0/, '');
  }
  if (p.startsWith('~/') || p.startsWith('~\\')) return joinTyped(home, p.slice(2));
  if (ZN_HOME_VAR_RE.test(p)) return joinTyped(path.join(home, '.zn'), p.replace(ZN_HOME_VAR_RE, ''));
  if (HOME_VAR_RE.test(p)) return joinTyped(home, p.replace(HOME_VAR_RE, ''));
  if (APPDATA_VAR_RE.test(p)) return joinTyped(path.join(home, 'AppData', 'Roaming'), p.replace(APPDATA_VAR_RE, '').replace(/^[\\/]+/, ''));
  return p;
}

function slash(p) {
  const s = String(p);
  return s.includes('\\') ? s.replace(/\\/g, '/') : s;
}

// Windows long-path and device-path forms name the same file as the plain path: \\?\C:\x and \\.\C:\x are C:\x, and
// \\?\UNC\host\share\x is \\host\share\x (also when written with "/"). On win32 they are read as the plain path before
// a path is classified, so each form gets the verdict of the plain path. Other device paths are left as written.
// The NT object-manager prefix \??\ is read the same way: \??\C:\x is C:\x and \??\UNC\host\share\x is \\host\share\x.
const LONG_UNC_RE = /^([\\/])(?:[\\/][?.]|\?\?)[\\/]unc(?=[\\/])/i;
const LONG_DRIVE_RE = /^(?:[\\/]{2}[?.]|[\\/]\?\?)[\\/](?=[A-Za-z]:)/;
// A shell reading of an unquoted \\?\, \\.\ or \??\ takes the first backslash as an escape and keeps \?\, \.\ or ??\: read
// the same way. A "?" cannot be part of a Windows name, nor a ":" after a "." folder, so no real file is read differently.
const SHORT_UNC_RE = /^(?:[\\/]\?|\?\?)[\\/]unc(?=[\\/])/i;
const SHORT_DRIVE_RE = /^(?:[\\/][?.]|\?\?)[\\/](?=[A-Za-z]:)/;
function plainLongPath(p) {
  if (process.platform !== 'win32' || typeof p !== 'string') return p;
  if (LONG_UNC_RE.test(p)) return p.replace(LONG_UNC_RE, '$1');
  if (SHORT_UNC_RE.test(p)) return p.replace(SHORT_UNC_RE, '\\');
  return p.replace(LONG_DRIVE_RE, '').replace(SHORT_DRIVE_RE, '');
}

const DOTENV_BASENAME_RE = /^\.env(\.[A-Za-z0-9_.-]+)?$/;
const DOTENV_SAFE_RE = /\.(example|sample|template)$/i;
// Private keys kept outside ~/.ssh, for example in a project: an SSH key name is one wherever it is;
// a key container (.p12, .pfx) holds one; a .pem or .key file may be a public certificate, so its content decides.
const SSH_KEY_BASENAME_RE = /^id_(?:rsa|dsa|ecdsa|ed25519|xmss)(?:_sk)?$/;
const KEY_CONTAINER_RE = /\.(?:p12|pfx|jks|keystore|ppk)$/i;
const KEY_FILE_RE = /\.(?:pem|key|p8)$/i;
const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-/;
const KEY_SCAN_BYTES = 1024 * 1024;
const DOTENV_SCAN_BYTES = 8 * 1024 * 1024;

const CREDENTIAL_RES = [
  [/(^|\/)\.aws\/credentials$/, 'AWS credentials file'],
  [/(^|\/)\.ssh\/(id_[^/]+|[^/]+_key)$/, 'SSH private key'],
  [/(^|\/)[._]netrc$/, '.netrc credentials'],
  [/(^|\/)\.docker\/config\.json$/, 'Docker registry credentials'],
  [/(^|\/)\.config\/gh\/hosts\.ya?ml$/, 'GitHub CLI token'],
  [/(^|\/)\.git-credentials$/, 'git credentials'],
  [/(^|\/)\.pgpass$/, 'PostgreSQL password file'],
  [/(^|\/)\.kube\/config$/, 'Kubernetes credentials'],
  [/(^|\/)\.config\/gcloud\/(credentials\.db|access_tokens\.db|application_default_credentials\.json)$/, 'Google Cloud credentials'],
  [/(^|\/)\.azure\/(accessTokens\.json|msal_token_cache\.json)$/, 'Azure credentials'],
  [/(^|\/)\.zcode\/v2\/provider_config\.json$/, 'Zcode model provider credentials'],
  [/(^|\/)(?:\.gnupg|AppData\/Roaming\/gnupg)\/.+$/i, 'GnuPG keyring'],
];
// Node.js compiles a regular expression the first time it is used, in every hook. Most patterns of the lists below and above start with a
// name that begins with a dot, so they are only tried on a path that has such a name. The GnuPG ones need that name.
const DOT_NAME_RE = /(?:^|\/)\./;
const DOT_NAME_SOURCE = '(^|\\/)\\.';
const GNUPG_NAME_RE = /gnupg/i;
const patternsFor = (list, s) => {
  const dots = DOT_NAME_RE.test(s);
  const gnupg = GNUPG_NAME_RE.test(s);
  return list.filter(([re]) => (dots || !re.source.startsWith(DOT_NAME_SOURCE)) && (gnupg || !GNUPG_NAME_RE.test(re.source)));
};
// The GnuPG home folder itself: archiving, copying or searching it as a whole reads every key in it. Only the gpg
// programs, which use their own home folder, may name it.
const GNUPG_DIR_RE = /(^|\/)(?:\.gnupg|AppData\/Roaming\/gnupg)\/?$/i;
const GNUPG_DIR_REASON = 'GnuPG keyring folder';
const GPG_PROGRAMS = new Set(['gpg', 'gpg2', 'gpgconf', 'gpg-agent', 'gpg-connect-agent', 'gpgsm', 'gpgv']);
// The gpg programs that may name their own home folder, and only with read-only options spelled out in full (a
// closed list: GnuPG has many options that start a helper program, such as --agent-program, --dirmngr-program or
// --photo-viewer, and accepts abbreviations, so any option not on the list withdraws the exemption). gpg-agent and
// gpg-connect-agent can start another program (--daemon PROGRAM, --exec) and get no exemption at all.
const GPG_FOLDER_PROGRAMS = new Set(['gpg', 'gpg2', 'gpgconf', 'gpgsm', 'gpgv']);
const GPG_READONLY_OPTIONS = new Set(['--homedir', '--list-keys', '-k', '--list-public-keys', '--list-secret-keys', '-K',
  '--list-sigs', '--check-sigs', '--fingerprint', '--with-colons', '--with-fingerprint', '--with-subkey-fingerprint',
  '--keyid-format', '--batch', '--no-tty', '--quiet', '-q', '--verbose', '-v', '--list-dirs', '--list-components',
  '--list-options', '--verify', '--version', '--armor', '-a', '--export', '--export-ssh-key']);
function gpgReadOnlyCall(listed, w) {
  for (const x of listed) {
    if (x.head !== w.head || x.seq !== w.seq) continue;
    const t = String(x.text);
    if (!t.startsWith('-')) continue;
    if (!GPG_READONLY_OPTIONS.has(t.split('=')[0])) return false;
  }
  return true;
}
// Exporting a secret key prints or writes the private key, whatever folder gpg uses: --export-secret-keys,
// --export-secret-subkeys and gpgsm's --export-secret-key-p12/-p8/-raw, also abbreviated (gpg takes any unique
// prefix, and --export-se is the shortest one), and the agent's EXPORT_KEY command.
const GPG_SECRET_EXPORT_RE = /^--export-se/i;
const GPG_SECRET_EXPORT_MESSAGE = 'zn: this command would export a GnuPG secret key, which is protected. Ask the user to do it.';
// gpg-connect-agent also reads its commands from stdin, from a file (--run FILE, -r FILE, or its own /run FILE
// control command), and a shell can build them from a variable or a command substitution. zn cannot see such
// commands, so an EXPORT_KEY there could not be refused. Fail closed, with closed lists:
// - a command line that runs gpg-connect-agent and has a pipe, an input redirection, or a $ or backtick expansion;
// - an option of gpg-connect-agent that starts with --r (GnuPG accepts prefixes of long options) or a short option
//   group that contains r (-r FILE, -rFILE, -vr);
// - a control command other than /bye and /echo (/run, /definqfile and the others read or send files).
const GPG_AGENT_WORD_RE = /(?:^|[^\w.-])gpg-connect-agent(?:\.exe)?(?![\w.-])/i;
const GPG_AGENT_HIDDEN_INPUT_RE = /[|<`$]/;
const GPG_AGENT_RUN_OPTION_RE = /^(?:--r|-[A-Za-z]*r)/;
const GPG_AGENT_SAFE_CONTROL = new Set(['/bye', '/echo']);
const GPG_AGENT_HIDDEN_INPUT_MESSAGE = 'zn: gpg-connect-agent is allowed only with its commands written out as arguments: this command line could feed it commands zn cannot check (from stdin, a file, a variable or a command substitution) for a secret key export (EXPORT_KEY). Give the commands as arguments, or ask the user to run it.';

// Credential-file variables. A path given through one of them, or equal to
// its value, is a credential path. Directory variables cover everything below.
const CRED_ENV = ['AWS_SHARED_CREDENTIALS_FILE', 'AWS_CONFIG_FILE', 'GOOGLE_APPLICATION_CREDENTIALS', 'KUBECONFIG', 'DOCKER_CONFIG', 'NPM_CONFIG_USERCONFIG', 'AZURE_CONFIG_DIR'];
const CRED_ENV_DIRS = new Set(['AZURE_CONFIG_DIR', 'DOCKER_CONFIG']);
const ENV_REF_RE = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%/gi;

// Hook and plugin configuration of the agents. An agent that could change it
// could switch off the hooks that check it, so writes are refused like ~/.zn.
const AGENT_CONFIG_RES = [
  [/(^|\/)\.claude\/settings[^/]*\.json$/, 'Claude Code settings'],
  [/(^|\/)\.codex\/[^/]*$/, 'Codex hooks and configuration'],
  [/(^|\/)\.cursor\/hooks\.json$/, 'Cursor hooks'],
  [/(^|\/)\.agents\/hooks\.json$/, 'Antigravity hooks'],
  [/(^|\/)\.gemini\/config\/hooks\.json$/, 'Antigravity hooks'],
  [/(^|\/)\.gemini\/antigravity-cli\/settings\.json$/, 'Antigravity settings and permissions'],
  [/(^|\/)\.agents\/mcp_config\.json$/, 'Antigravity MCP servers'],
  [/(^|\/)\.gemini\/(config|antigravity)\/mcp_config\.json$/, 'Antigravity MCP servers'],
  [/(^|\/)\.github\/hooks\/[^/]*\.json$/, 'GitHub Copilot hooks'],
  [/(^|\/)\.github\/copilot\/settings(\.local)?\.json$/, 'GitHub Copilot settings'],
  [/(^|\/)\.copilot\/(hooks\/[^/]*|settings(\.local)?\.json|config\.json)$/, 'GitHub Copilot hooks and settings'],
  [/(^|\/)github-copilot\/policy\.d\/[^/]*$/, 'GitHub Copilot policy hooks'],
  [/(^|\/)\.gemini\/settings\.json$/, 'Gemini CLI settings and hooks'],
  [/(^|\/)gemini-cli\/settings\.json$/, 'Gemini CLI system settings'],
  [/(^|\/)\.zcode\/(cli\/)?config\.json$/, 'Zcode settings and hooks'],
  [/(^|\/)opencode\.jsonc?$/, 'OpenCode configuration'],
  [/(^|\/)\.(config\/)?opencode\/plugins?\//, 'OpenCode plugins'],
  [/(^|\/)\.opencode\/plugins?\//, 'OpenCode plugins'],
];

// The agents' plugin folders and plugin state, as paths relative to the home folder (a project's own .gemini or
// .claude/plugins folder is not the agent's): an installed plugin runs its hooks, so changing or removing one (or its
// list of installed plugins) changes or switches off the hooks that check the agent, zn's plugin included. The second
// pattern is Antigravity's plugin switches and the folders that hold the ZCode and Antigravity configuration and
// plugins, which cannot be removed, moved or created as such (the other files in them stay writable). Two patterns
// keep the check as fast as before (it runs on every path of every call).
// The agents' plugin folders and plugin state under the home folder, for their real places (a linked ~/.claude or
// ~/.claude/plugins): the folders whose contents are protected, and the entries protected themselves.
const HOME_PLUGIN_TREES = ['.claude/plugins', '.codex/plugins', '.cursor/plugins', '.zcode/cli/plugins', '.gemini/config/plugins',
  '.gemini/antigravity-cli/plugins'];
const HOME_PLUGIN_STATE = ['.gemini/config/config.json', '.zcode', '.zcode/cli', '.gemini', '.gemini/config', '.gemini/antigravity-cli'];
const HOME_PLUGIN_RES = [
  [/^(\.claude|\.codex|\.cursor|\.zcode\/cli|\.gemini\/config|\.gemini\/antigravity-cli)\/plugins(\/|$)/, 'the agent plugins'],
  [/^(\.gemini\/config\/config\.json|\.zcode(\/cli)?|\.gemini(\/config|\/antigravity-cli)?)$/, 'the agent configuration and plugin state'],
];

// Windows and macOS file systems are case-insensitive by default, and a Linux checkout can sit on a case-insensitive
// mount (a shared folder, a case-folded directory, a project copied from a Mac or a Windows machine). Protected names
// (credential files, ~/.zn, the agent configuration, .env files) are therefore matched without regard to case on every
// platform: a spelling such as .AWS/Credentials is refused where it is the same file, and refused where it is not.
function caseInsensitive() {
  return true;
}
// Whether this platform's own file systems ignore case. Matching of protected names is case-blind everywhere (above); a decision that
// lets something through (a folder counted as the home folder, a .pub file counted as a public key) follows only the platform, so two
// Linux paths that differ in case are not taken for the same place.
function platformCaseInsensitive() {
  return process.platform === 'win32' || process.platform === 'darwin';
}
// macOS reports names like "José" decomposed (NFD) while a typed path is usually composed (NFC),
// and its file systems treat both as the same folder, so every comparison uses NFC.
const keyOf = (s) => {
  const n = s.normalize('NFC');
  return caseInsensitive() ? n.toLowerCase() : n;
};
// NTFS alternate data streams: `.env::$DATA`, `credentials:stream` and `dir::$INDEX_ALLOCATION` all name the file
// or folder itself. A colon cannot be part of a Windows name, so on win32 everything after the first colon of a
// path segment is a stream (a drive letter stays). Elsewhere a colon is a valid name character, so only the
// explicit `::$DATA` style suffix is dropped.
const ADS_TYPE_RE = /(?::[^\\/:*?"<>|]*)?:\$(?:DATA|INDEX_ALLOCATION|BITMAP)$/i;
// The text before the first colon that is not inside a cmd variable pair: %NAME:~0,5% and !NAME:old=new! keep their modifier, which is not a stream.
function cutAtStream(seg) {
  let pct = false;
  let bang = false;
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i];
    if (c === '%') pct = !pct;
    else if (c === '!') bang = !bang;
    else if (c === ':' && !pct && !bang) return seg.slice(0, i);
  }
  return seg;
}
function stripStreams(text) {
  if (typeof text !== 'string') return text;
  const win = process.platform === 'win32';
  if (!win && text.indexOf(':') < 0) return text;
  return text.split(/([\\/]+)/).map((seg, i) => {
    if (win) {
      if (/^[A-Za-z]:$/.test(seg)) return seg;
      if (i === 0 && /^[A-Za-z]:/.test(seg)) return seg.slice(0, 2) + dropTrailingDotsSpaces(cutAtStream(seg.slice(2)));
      return dropTrailingDotsSpaces(cutAtStream(seg));
    }
    return seg.replace(ADS_TYPE_RE, '');
  }).join('');
}
// Windows drops trailing dots and spaces from a name, so `settings.json.` and `settings.json ` open `settings.json`.
// A name made only of dots (`.`, `..`) is left alone. Scanned from the end, so a long run cannot cost more than its length.
function dropTrailingDotsSpaces(seg) {
  let end = seg.length;
  while (end > 0 && (seg.charCodeAt(end - 1) === 46 || seg.charCodeAt(end - 1) === 32)) end--;
  if (end === seg.length) return seg;
  if (/^\.*$/.test(seg)) return seg;
  return seg.slice(0, end);
}
// An 8.3 short name: up to six characters, `~`, digits, and an optional extension of up to three (`SETTIN~1.JSO`,
// `CLAUDE~1`). The long name it stands for cannot be read from the text, so on win32 it is checked as a pattern
// (`{,.}settin*.jso*`) against the protected names, like a typed glob.
const SHORT_NAME_RE = /^([^~\s.:*?"<>|\\/]{1,6})~[0-9]{1,6}(?:\.([^.\s:*?"<>|\\/]{1,3}))?$/;
function shortNameGlob(text) {
  if (process.platform !== 'win32' || typeof text !== 'string' || text.indexOf('~') < 0) return null;
  let found = false;
  let lastShort = false;
  const out = text.split(/([\\/]+)/).map((seg) => {
    const m = SHORT_NAME_RE.exec(seg);
    if (!/^[\\/]*$/.test(seg)) lastShort = !!m;
    if (!m) return seg;
    found = true;
    return '{,.}' + m[1] + '*' + (m[2] ? '.' + m[2] + '*' : '');
  }).join('');
  return found ? { glob: out, lastShort } : null;
}
/** The pattern, ignoring case where the platform does. */
const CI_RES = new Map(); // each case-blind copy is made (and compiled) once
const ci = (re) => {
  if (!caseInsensitive() || re.flags.includes('i')) return re;
  if (re.global || re.sticky) return new RegExp(re.source, re.flags + 'i'); // keeps a position of its own
  let c = CI_RES.get(re);
  if (!c) CI_RES.set(re, (c = new RegExp(re.source, re.flags + 'i')));
  return c;
};

// Environment variables that name agent configuration. Unset, they cannot be
// resolved here, so a path that uses them is treated as agent configuration.
const AGENT_ENV = new Set(['CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'OPENCODE_CONFIG', 'OPENCODE_CONFIG_DIR', 'XDG_CONFIG_HOME']);

// The same references plus !NAME!, which cmd.exe expands when delayed expansion is on (cmd /v:on).
// cmd.exe also takes a modifier inside the pair (%NAME:~0,5%, %NAME:old=new%, !NAME:~0,5!): the value it gives cannot be read here.
const PATH_REF_RE = new RegExp(ENV_REF_RE.source + '|!([A-Za-z_][A-Za-z0-9_]*)(?::[^%!\\r\\n]*)?!|%([A-Za-z_][A-Za-z0-9_]*):[^%!\\r\\n]*%', 'gi');
// A variable reference that stands right before a .env name (%D%.env, !D!.env, $D.env): when the variable holds a
// folder with its closing separator, the word names that folder's .env file.
const VAR_BEFORE_DOTENV_RE = /(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?%|![A-Za-z_][A-Za-z0-9_]*(?::[^%!\r\n]*)?!)\.env(?:\.[A-Za-z0-9_.-]+)?$/i;

/** $NAME, ${NAME}, $env:NAME, %NAME% and !NAME! from env. Unset credential or agent variables are reported by name. */
function expandEnv(p, env) {
  let credentialVar = null;
  let agentVar = null;
  const text = p.replace(PATH_REF_RE, (m, a, b, c, d, e, f) => {
    const name = a || b || c || d || e || f;
    if (env[name] && !/^[%!][^%!]*:/.test(m)) return env[name];
    if (CRED_ENV.includes(name.toUpperCase())) credentialVar = name.toUpperCase();
    if (AGENT_ENV.has(name.toUpperCase())) agentVar = name.toUpperCase();
    return m;
  });
  return { text, credentialVar, agentVar };
}

/** Credential paths the environment names, as files and as directories (keys, not spelled as typed). */
function credentialEnvPaths(env, home, cwd) {
  const files = new Set();
  const dirs = new Set();
  for (const name of CRED_ENV) {
    if (!env[name]) continue;
    for (const raw of String(env[name]).split(path.delimiter)) {
      if (!raw.trim()) continue;
      const abs = path.resolve(cwd, expandHome(raw.trim(), home));
      for (const p of new Set([abs, ...targetsOf(abs)])) (CRED_ENV_DIRS.has(name) ? dirs : files).add(keyOf(slash(p)));
    }
  }
  return { files, dirs: [...dirs] };
}

/** The project root above cwd (the directory with .git), or cwd when there is none. */
function projectRootOf(cwd) {
  let cur = path.resolve(cwd);
  for (;;) {
    if (exists(path.join(cur, '.git'))) return cur;
    const parent = path.dirname(cur);
    if (parent === cur) return path.resolve(cwd);
    cur = parent;
  }
}

/** Keys of a path as typed and where it really leads. */
function keysOf(p) {
  return [...new Set([keyOf(slash(p)), ...targetsOf(p).map((t) => keyOf(slash(t)))])];
}

// The home folder and the project root are resolved once per process: a hook process checks one call, and the
// other users of the policy (tests, the broker) pass the same few folders again and again.
const ROOT_KEYS = new Map();
function rootKeysOf(p) {
  const k = String(p);
  let v = ROOT_KEYS.get(k);
  if (!v) {
    if (ROOT_KEYS.size > 256) ROOT_KEYS.clear();
    v = keysOf(p);
    ROOT_KEYS.set(k, v);
  }
  return v;
}

/**
 * Agent configuration: the directories that hold hook and plugin settings
 * (in the home directory, the project and the locations the environment
 * names), and the single files the environment names.
 */
function agentContext(home, cwd, env) {
  const dirs = new Set();
  const files = new Set();
  const rel = ['.claude', '.codex', '.cursor', '.opencode', path.join('.config', 'opencode')];
  const projectRoot = projectRootOf(cwd);
  for (const root of [home, projectRoot]) {
    for (const r of rel) for (const k of keysOf(path.join(root, r))) dirs.add(k);
  }
  const at = (p) => path.resolve(cwd, expandHome(p, home));
  // Plugin folders under a moved configuration folder (the folder names there do not match the patterns): built from
  // the keys already resolved for that folder, so no other file system call.
  const plugins = new Set();
  // The home folder as typed and where it really leads (a linked home), for ~/.zn and the home plugin folders. A
  // relative HOME names no real place: the user's own home folder from the system is used as well.
  const homes = new Set(rootKeysOf(path.resolve(home)));
  if (!path.isAbsolute(String(home))) {
    try { for (const k of rootKeysOf(os.userInfo().homedir)) homes.add(k); } catch (_) { /* no user record */ }
  }
  // Where each plugin folder and plugin state entry under the home folder really is: a linked configuration folder
  // (dotfiles) or plugin folder puts them outside the home folder, where the home-relative patterns do not see them.
  const state = new Set();
  for (const r of HOME_PLUGIN_TREES) for (const k of keysOf(path.join(home, r))) plugins.add(k);
  for (const r of HOME_PLUGIN_STATE) for (const k of keysOf(path.join(home, r))) state.add(k);
  if (env.CODEX_HOME) {
    for (const k of keysOf(at(env.CODEX_HOME))) { dirs.add(k); plugins.add(k + '/plugins'); }
    for (const k of keysOf(path.join(at(env.CODEX_HOME), 'plugins'))) plugins.add(k);
  }
  // Claude Code keeps its settings here when the variable is set, and zn installs its hooks there.
  if (env.CLAUDE_CONFIG_DIR) {
    for (const k of keysOf(at(env.CLAUDE_CONFIG_DIR))) { dirs.add(k); plugins.add(k + '/plugins'); }
    for (const k of keysOf(path.join(at(env.CLAUDE_CONFIG_DIR), 'plugins'))) plugins.add(k);
  }
  if (env.OPENCODE_CONFIG_DIR) for (const k of keysOf(at(env.OPENCODE_CONFIG_DIR))) dirs.add(k);
  if (env.XDG_CONFIG_HOME) for (const k of keysOf(path.join(at(env.XDG_CONFIG_HOME), 'opencode'))) dirs.add(k);
  if (env.OPENCODE_CONFIG) for (const k of keysOf(at(env.OPENCODE_CONFIG))) files.add(k);
  // Claude Code keeps every plugin file and its plugin state under this folder when the variable is set.
  if (env.CLAUDE_CODE_PLUGIN_CACHE_DIR) for (const k of keysOf(at(env.CLAUDE_CODE_PLUGIN_CACHE_DIR))) plugins.add(k);
  // Antigravity's workspace plugins: only at the root of the project, as typed and where it really leads.
  for (const k of rootKeysOf(projectRoot)) plugins.add(k + '/.agents/plugins');
  // Roots that hold agent configuration: removing or moving them removes it.
  // Only the directory itself is protected (listing it or reading it is fine).
  const roots = new Set(keysOf(path.join(home, '.config')));
  if (env.XDG_CONFIG_HOME) for (const k of keysOf(at(env.XDG_CONFIG_HOME))) roots.add(k);
  return { dirs: [...dirs], files, roots: [...roots], plugins: [...plugins], homes: [...homes], state };
}

/** Everything a classification needs, from the options of one call. */
function contextOf(opts = {}) {
  // A caller that classifies many words passes the context it already built.
  if (opts.ctx) return opts.ctx;
  const home = opts.home || os.homedir();
  const cwd = opts.cwd || process.cwd();
  const env = opts.env || process.env;
  // zn's own folder when ZN_HOME moves it: protected like ~/.zn (the default folder is always protected as well).
  const znHome = env.ZN_HOME ? path.resolve(env.ZN_HOME) : null;
  const creds = credentialEnvPaths(env, home, cwd);
  // Folders the caller adds for one check, read like a credential folder (the canary folder: lib/canary.js, runner canaryPre).
  for (const d of Array.isArray(opts.extraCredentialDirs) ? opts.extraCredentialDirs : []) {
    for (const k of keysOf(path.resolve(cwd, expandHome(String(d), home)))) if (!creds.dirs.includes(k)) creds.dirs.push(k);
  }
  return { home, cwd, env, znHome, creds, agent: agentContext(home, cwd, env) };
}

/**
 * The same options with the protected folders already looked up on disk, for a call that names many paths. Not for a shell command: it can
 * set the variables that move those folders, so bashDenial looks them up itself.
 */
function withContext(opts) { return { ...opts, ctx: contextOf(opts) }; }

/**
 * Classify a resolved absolute path. `ctx` comes from contextOf.
 */
/* The protected class of a path relative to a home folder (.zn, the plugin folders and the plugin state), or null. */
function homeRelClass(rel, fold) {
  const r0 = String(rel).replace(/^(?:\.\/)+/, '').replace(/\/+$/, '');
  const r = fold ? r0.toLowerCase() : r0;
  if (ci(/^\.zn(\/|$)/).test(r)) return { kind: 'zn_state', reason: 'zn keeps its vault and audit log in ~/.zn' };
  for (const [re, reason] of HOME_PLUGIN_RES) if (ci(re).test(r)) return { kind: 'agent_config', reason };
  return null;
}

let namesOfRules = null;
/* Whether a rule can know a folder that is not on disk by its name. `on` is the nearest folder on disk above it and `names` the missing
   names below that one. A rule starts at a name with a "." in front (.claude, .github) or at one of its own first names (gemini-cli); its
   other names (config, hooks, plugins) count only right below such a folder, with no other name in between, as no rule skips one. The protected paths of this call are compared as whole paths. */
function ruleNames(opts) {
  if (!namesOfRules) {
    const first = new Set();
    const inner = new Set();
    for (const re of [...[...AGENT_CONFIG_RES, ...CREDENTIAL_RES, ...HOME_PLUGIN_RES].map(([r]) => r), GNUPG_DIR_RE, WSL_AGENT_DIR_RE]) {
      let below = false;
      for (const x of re.source.toLowerCase().replace(/\\(?=[^a-z0-9])/g, '').match(/[a-z0-9_.-]+\??/g) || []) {
        if (x[0] === '.') { below = !GNUPG_NAME_RE.test(re.source); continue; } // that rule has two first names, .gnupg and AppData
        for (const n of x.endsWith('?') ? [x.slice(0, -1), x.slice(0, -2)] : [x]) if (n) (below ? inner : first).add(n);
      }
    }
    namesOfRules = { first, inner };
  }
  const { first, inner } = namesOfRules;
  const { creds, agent, znHome } = contextOf(opts);
  const paths = [znHome || '', ...creds.files, ...creds.dirs, ...agent.dirs, ...agent.roots, ...agent.files, ...(agent.plugins || []), ...(agent.state || [])]
    .filter(Boolean).map((p) => slash(String(p)).toLowerCase());
  const starts = (n) => n[0] === '.' || first.has(n);
  return (on, names) => {
    const low = names.map((n) => n.toLowerCase());
    const top = slash(on).toLowerCase().replace(/\/+$/, '');
    if (paths.some((p) => p === top + '/' + low[0] || p.startsWith(top + '/' + low[0] + '/'))) return names;
    let below = top.split('/').reduce((b, n) => starts(n) || (b && inner.has(n)), false);
    return names.map((n, k) => { const s = starts(low[k]); below = s || (below && inner.has(low[k])); return below ? n : ''; });
  };
}

/* A write target zn cannot place on disk that may still name ~/.zn or an agent's plugins: a prefix that is a variable
   the environment does not set, a command substitution or another user's ~name (each may be a home folder), or a
   relative path after a cd (into the home folder, or to a place zn cannot follow). Returns the class or null. */
function protectedElsewhere(text, opts) {
  const t = slash(text);
  const m = /^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\([^)]*\)|`[^`]*`|~[A-Za-z0-9._-]+)\/(.*)$/.exec(t)
    // ${H}.zn: the variable's value may end with a slash.
    || /^\$\{[A-Za-z_][A-Za-z0-9_]*\}(.+)$/.exec(t)
    // The end of a substitution the shell split off ($(echo ~)/x reads as "$(echo" and "~)/x").
    || /^[^/]*[)`]\/(.*)$/.exec(t);
  // A variable the environment (or the command itself) sets was already expanded by the classification.
  const v = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)/.exec(t);
  const known = v && (opts.env || process.env)[v[1]] && !(opts.unknownVars && opts.unknownVars.has(v[1]));
  if (m && !known) {
    const c = homeRelClass(m[1]);
    if (c) return c;
  }
  // The word right after a substitution's closing bracket ($(echo ~)/.zn leaves /.zn): its start is the output of
  // another command, which may be the home folder.
  const cmdText = opts.cmdText || '';
  if (t.startsWith('/') && (cmdText.includes(')' + text) || cmdText.includes('`' + text))) {
    const c = homeRelClass(t.slice(1));
    if (c) return c;
  }
  const bases = opts.cdBases;
  if (!bases || !bases.moved || path.isAbsolute(t) || /^[~$`%]/.test(t)) return null;
  const cwd = path.resolve(opts.cwd || process.cwd());
  for (const b of bases.dirs) {
    if (b === cwd) continue;
    const c = classifyPath(joinTyped(b, text), opts);
    if (c && (c.kind === 'zn_state' || c.kind === 'agent_config')) return c;
  }
  // A cd zn cannot follow (cd $DIR, cd -) may lead to the home folder.
  return bases.unknown ? homeRelClass(t) : null;
}

/* A relative name that, after a cd in the same command, is a credential file (cd ~/.aws && cat credentials, cd ~/.ssh && cat id_r*).
   Each folder the cd may lead to is tried; a cd zn cannot follow (cd $DIR, cd -) may lead to the home folder or any credential
   folder of it, so the name is tried there too. Returns { cls, viaUnknown, deny } (the class, whether only the cd zn cannot follow
   led to it, and for a key file the refusal worked out at the folder the cd leads to) or null. */
// What a relative name read after a cd may be: a credential file, the zn state folder or a private key file (a .env file has its own check).
const CD_READ_KINDS = new Set(['credential', 'zn_state', 'keyfile']);
// The files zn keeps in its own folder, as named when a cd zn cannot follow may lead there.
const ZN_STATE_NAME_RE = /^(?:\.\/)*(?:config\.(?:json|toml)|vault[^/]*|identity\.age|audit[^/]*|keychain[^/]*|key_scope[^/]*|config-approval[^/]*)$/i;
const CRED_HOME_DIRS = ['.aws', '.ssh', '.docker', '.kube', '.config/gh', '.config/gcloud', '.azure'];
// The registry token files kept in the home folder itself, as named when a cd zn cannot follow may lead there.
const HOME_TOKEN_NAME_RE = /^(?:\.\/)*\.(?:npmrc|pypirc)$/i;
// Commands whose file operands are read (or copied, or sent), and the others that only print their arguments or name a subcommand.
const CD_READ_EXTRA = ['less', 'tac', 'nl', 'od', 'xxd', 'hexdump', 'base64', 'strings', 'cp', 'scp', 'copy', 'xcopy', 'copy-item', 'cpi', 'source', '.',
  'sed', 'awk', 'sort', 'uniq', 'cut', 'paste', 'rsync', 'tee', 'openssl', 'gpg', 'age'];
const CD_NOT_READ = ['echo', 'pwd', 'ls', 'dir', 'stat', 'file'];

// The agent configuration folders (and ~/.config) of a home, as agentContext lists them, relative to that home.
const WSL_AGENT_DIR_RE = /^(?:\.claude|\.codex|\.cursor|\.opencode|\.config(?:\/opencode)?)$/i;
const WSL_AGENT_FILE_RE = /^(?:\.claude|\.codex|\.cursor|\.opencode|\.config\/opencode)\/[^/]+$/i;
// On Windows a shell reading of an unquoted \\wsl$\..., \\wsl.localhost\... or \\localhost\c$\... takes the first
// backslash as an escape, and the rest (\wsl$\..., \localhost\c$\...) resolves on the current drive. That resolution
// (<drive>:/wsl$/..., <drive>:/localhost/c$/...) names the same place as the share, and the administrative share of a
// drive on this machine (//localhost/c$, //127.0.0.1/c$) names the drive itself, so both are read as the path they lead to.
// This machine is any name that reaches it without the network: localhost, any 127.x.y.z address, its own name
// (os.hostname() or COMPUTERNAME, in any case) and ::1 in the form Windows uses for an IPv6 address in a UNC path (":"
// written as "-", an optional zone "%n" written as "sn", then ".ipv6-literal.net"). A share on another machine is left
// as written.
const DRIVE_WSL_SHARE_RE = /^[a-z]:\/(wsl(?:\$|\.localhost)\/)/i;
const ADMIN_SHARE_KEY_RE = /^(?:\/\/|[a-z]:\/)([^/]+)\/([a-z])\$(?=\/|$)/i;
const LOOPBACK_V4_RE = /^127(?:\.\d{1,3}){3}$/;
const IPV6_LITERAL_RE = /^([0-9a-f-]+)(?:s[0-9a-z]+)?\.ipv6-literal\.net$/i;
function loopbackV6(a) {
  try { return new URL('http://[' + a + ']/').hostname === '[::1]'; } catch (_) { return false; }
}
function thisMachine(host, env) {
  const h = host.toLowerCase();
  if (h === 'localhost' || LOOPBACK_V4_RE.test(h)) return true;
  const v6 = IPV6_LITERAL_RE.exec(h);
  if (v6) return loopbackV6(v6[1].replace(/-/g, ':'));
  let own = '';
  try { own = os.hostname(); } catch (_) { own = ''; }
  return [own, (env || {}).COMPUTERNAME].some((n) => typeof n === 'string' && n !== '' && n.toLowerCase() === h);
}
function shareKeyOf(s, env) {
  if (process.platform !== 'win32') return s;
  const a = ADMIN_SHARE_KEY_RE.exec(s);
  if (a && thisMachine(a[1], env)) return a[2] + ':' + (s.length === a[0].length ? '/' : s.slice(a[0].length));
  return s.replace(DRIVE_WSL_SHARE_RE, '//$1');
}

function classifyResolved(abs, ctx) {
  const { home, creds, agent } = ctx;
  const s = shareKeyOf(keyOf(slash(plainLongPath(abs))), ctx.env);
  const h = keyOf(slash(path.resolve(home)));
  // A Windows home seen from WSL (/mnt/c/Users/<name>) or a WSL home seen from Windows (\\wsl$\<distro>\home\<name>) is a
  // home too: its .zn, agent settings, plugins and registry tokens are protected.
  const wslHome = /^(?:\/mnt\/[a-z]\/users\/[^/]+|\/\/wsl(?:\$|\.localhost)\/[^/]+\/(?:home\/[^/]+|root))(?=\/|$)/i.exec(s);
  // On Windows a POSIX home typed for a WSL shell (wsl -e cat /home/u/.zn/x, /mnt/c/Users/u/.zn) resolves to
  // <drive>:/home/u or <drive>:/mnt/c/Users/u: also a home.
  const wslPosix = process.platform === 'win32' ? /^[a-z]:\/(?:home\/[^/]+|root|mnt\/[a-z]\/users\/[^/]+)(?=\/|$)/i.exec(s) : null;
  const otherHomes = [wslHome, wslPosix].filter(Boolean).map((m) => m[0]);
  // A Windows drive mounted in WSL (/mnt/c) ignores case like Windows, also when the hooks run on Linux: below such a
  // home, names are compared without regard to case (.ZN, .NPMRC and .Claude name .zn, .npmrc and .claude).
  const mntHome = !!wslHome && wslHome[0][0] === '/';
  const fold = (x) => (mntHome ? x.toLowerCase() : x);
  const cis = (re) => (mntHome && !re.flags.includes('i') ? new RegExp(re.source, re.flags + 'i') : ci(re));
  const fs0 = fold(s);
  const homes = (agent.homes || [h]).concat(otherHomes);
  for (const h of homes) {
    const prefix = h.endsWith('/') ? h : h + '/';          // a home of "/" is its own prefix
    const fp = fold(prefix);
    if (fs0 === fp + '.zn' || fs0.startsWith(fp + '.zn/')) return { kind: 'zn_state', reason: 'zn keeps its vault and audit log in ~/.zn' };
  }
  // A ZN_HOME that moves zn's folder elsewhere. A value that is a home folder or a drive root is not taken: it would
  // protect the whole home folder.
  if (ctx.znHome) {
    const zh = keyOf(slash(ctx.znHome)).replace(/\/+$/, '');
    // Only the root of a file system (/, a drive such as C:/, a network share) is refused, so a short folder such as /zn is protected.
    const fsRoot = keyOf(slash(path.parse(ctx.znHome).root)).replace(/\/+$/, '');
    const rawZn = slash(path.resolve(ctx.znHome)).replace(/\/+$/, '');
    const rawHomes = [path.resolve(home)];
    const realHome = realOf(home, textPath);
    if (realHome !== null) rawHomes.push(realHome);
    const sameHome = (x) => x.replace(/\/+$/, '') === zh &&
      (platformCaseInsensitive() || rawHomes.some((r) => slash(r).replace(/\/+$/, '').normalize('NFC') === rawZn.normalize('NFC')));
    const wide = zh === '' || zh === fsRoot || homes.some(sameHome);
    if (!wide && (s === zh || s.startsWith(zh + '/'))) return { kind: 'zn_state', reason: 'zn keeps its vault and audit log in ZN_HOME' };
  }
  for (const [re, reason] of patternsFor(AGENT_CONFIG_RES, s)) if (cis(re).test(s)) return { kind: 'agent_config', reason };
  for (const h of homes) {
    const prefix = h.endsWith('/') ? h : h + '/';
    const fp = fold(prefix);
    if (!fs0.startsWith(fp)) continue;
    const c = homeRelClass(fs0.slice(fp.length), mntHome);
    if (c) return c;
  }
  // The directory itself (`cd ~/.claude`, `mv ~/.codex`, `rm -r ~/.cursor`) and the files directly in it.
  if (agent.dirs.includes(s) || agent.roots.includes(s)) return { kind: 'agent_config', reason: 'an agent configuration directory' };
  if (agent.dirs.some((d) => s.startsWith(d + '/') && !s.slice(d.length + 1).includes('/'))) {
    return { kind: 'agent_config', reason: 'a file in an agent configuration directory' };
  }
  // The agent configuration folders of such a home (agentContext builds them for the home folder only).
  for (const x of otherHomes) {
    if (!s.startsWith(x + '/')) continue;
    const rel = s.slice(x.length + 1);
    if (WSL_AGENT_DIR_RE.test(rel)) return { kind: 'agent_config', reason: 'an agent configuration directory' };
    if (WSL_AGENT_FILE_RE.test(rel)) return { kind: 'agent_config', reason: 'a file in an agent configuration directory' };
  }
  if (agent.files.has(s)) return { kind: 'agent_config', reason: 'the agent configuration file the environment names' };
  if ((agent.plugins || []).some((d) => s === d || s.startsWith(d + '/'))) return { kind: 'agent_config', reason: 'the agent plugins' };
  if (agent.state && agent.state.has(s)) return { kind: 'agent_config', reason: 'the agent configuration and plugin state' };
  if (platformCaseInsensitive() ? s.endsWith('.pub') : slash(abs).endsWith('.pub')) return null;
  if (creds.files.has(s)) return { kind: 'credential', reason: 'a file named by a credential environment variable' };
  for (const d of creds.dirs) if (s === d || s.startsWith(d + '/')) return { kind: 'credential', reason: 'a directory named by a credential environment variable' };
  for (const [re, reason] of patternsFor(CREDENTIAL_RES, s)) if (cis(re).test(s)) return { kind: 'credential', reason };
  if (GNUPG_NAME_RE.test(s) && cis(GNUPG_DIR_RE).test(s)) return { kind: 'credential', reason: GNUPG_DIR_REASON };
  if (homes.some((x) => fs0 === fold(x) + '/.npmrc' || fs0 === fold(x) + '/.pypirc')) return { kind: 'credential', reason: 'package registry token' };
  // With "\" a separator too, so a Windows spelling names the same file on every platform.
  const base = path.basename(s);
  if (cis(DOTENV_BASENAME_RE).test(base) && !cis(DOTENV_SAFE_RE).test(base)) return { kind: 'dotenv', reason: '.env file' };
  if (cis(SSH_KEY_BASENAME_RE).test(base)) return { kind: 'credential', reason: 'SSH private key' };
  if (KEY_CONTAINER_RE.test(base)) return { kind: 'credential', reason: 'key store, which holds private keys' };
  if (KEY_FILE_RE.test(base)) return { kind: 'keyfile', reason: 'a private key file' };
  return null;
}

// Windows spellings (/c/..., \\?\C:\..., \\localhost\c$\...) mapped to the drive form, so each one is classified like the
// drive path it names. A device path that names no drive comes back unresolved and is refused. Only on win32.
// opts.literal asks for the other reading: the text as a native tool opens it (/c/x/.env is C:\c\x\.env), not as Git Bash,
// Cygwin or WSL map it. A path and a shell word are judged under both readings (pathReadings, bothReadings): the text does not
// say which program opens it, and a reading left out is a protected file nobody looked at.
// The long-path and NT object-manager forms (\\?\C:\x, \??\C:\x, \\?\UNC\host\share\x, \??\UNC\host\share\x) are first read as
// the plain path (plainLongPath), so a share keeps the verdict of its plain \\host\share form and \??\UNC\localhost\c$\x is C:\x.
// A device path that still names no drive (\\?\Volume{...}, \\.\PhysicalDrive0, \\?\GLOBALROOT\...) comes back unresolved and is
// refused. Under opts.literal only plainLongPath applies: a native tool opens \\?\C:\x as C:\x too.
function winSpelled(text, opts) {
  if (process.platform !== 'win32' || typeof text !== 'string') return { text, unresolved: false };
  const plain = plainLongPath(text);
  return opts && opts.literal ? { text: plain, unresolved: false } : normalizeWin32Spelling(plain);
}

/**
 * The options to judge `p` with, one entry per reading: `opts` (the mapped reading) and, on Windows, the literal one when it
 * names another place. The variables are filled in first: $D/x with D=/mnt/c in the environment has two readings as well.
 */
function pathReadings(p, opts = {}) {
  if (process.platform !== 'win32' || typeof p !== 'string' || opts.literal) return [opts];
  const text = plainLongPath(expandEnv(expandHome(p, opts.home || os.homedir()), opts.env || process.env).text);
  return normalizeWin32Spelling(text).text === text ? [opts] : [opts, { ...opts, literal: true }];
}

/** Runs `check(opts)` under the mapped reading of `p`, then under the literal one when the two differ; the first refusal wins. */
function bothReadings(p, opts, check) {
  for (const o of pathReadings(p, opts)) {
    const found = check(o);
    if (found) return found;
  }
  return null;
}
const UNRESOLVED_MESSAGE = 'zn blocked this: the path is a Windows device or volume path that does not name a drive, so zn cannot tell whether it is ~/.zn or a protected file. ' +
  'Next step: use the drive path (C:\\...) instead, or ask the user to run it in their own terminal.';

/** The absolute path a typed path names, after ~ and variables are expanded. */
function resolvedOf(p, opts = {}) {
  return resolvedPlacesOf(p, opts)[0];
}

let commandNow = false;
/** Runs `check` as the check of a command (placesOf). */
function forCommand(check) {
  const before = commandNow;
  commandNow = true;
  try { return check(); } finally { commandNow = before; }
}

/**
 * The place by the text of a typed path and, when a ".." after a link goes to another one, that one too. Windows and its programs go by the
 * text, and the programs of Git Bash, Cygwin and MSYS2 follow the link first, whatever shell starts them: there the second place counts for every
 * command (forCommand), and not for the file tools of an agent.
 */
function placesOf(text, cwd) {
  const abs = path.resolve(cwd, text);
  const physical = process.platform === 'win32' && !commandNow ? null : physicalDotDot(text, cwd);
  return physical && physical !== abs ? [abs, physical] : [abs];
}

/** The one of placesOf that the system itself opens, for a file or a folder that no shell program works out. */
function openedPlace(text, cwd) {
  const places = placesOf(text, cwd);
  return process.platform === 'win32' ? places[0] : places[places.length - 1];
}

function resolvedPlacesOf(p, opts = {}) {
  const home = opts.home || os.homedir();
  const cwd = opts.cwd || process.cwd();
  const spelled = winSpelled(expandEnv(expandHome(p, home), opts.env || process.env).text, opts);
  // A device path that names no drive cannot be placed on disk: refused, never resolved as an ordinary path.
  if (spelled.unresolved) throw Object.assign(new Error(UNRESOLVED_MESSAGE), { znUnresolved: true });
  return placesOf(stripStreams(spelled.text), cwd);
}

/**
 * What a pattern names on disk from the folder `base`: { path, link }, `link` when the name itself is a link. Only folders, and links that
 * lead to one, with `foldersOnly`. Every look costs budget; past it the caller refuses the command.
 */
function namesOnDisk(pattern, base, budget, foldersOnly = false) {
  const root = path.isAbsolute(pattern) ? path.parse(pattern).root : base;
  let found = [{ path: root, link: false }];
  const segs = pattern.slice(path.isAbsolute(pattern) ? root.length : 0).split(/[\\/]+/).filter(Boolean);
  segs.forEach((seg, i) => {
    if (!/[*?[]/.test(seg)) { found = found.map((d) => ({ path: joinTyped(d.path, seg), link: false })); return; }
    const re = globRegExp(keyOf(seg));
    const next = [];
    for (const d of found) {
      if (leadsFar(d.path) !== null) continue; // on another computer: not looked up
      let entries;
      // new/.. with a folder new that the command makes: it is not there yet, and what is above it is found by the text.
      let dir = d.path;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) {
        dir = path.resolve(dir);
        if (dir === d.path || leadsFar(dir) !== null) continue;
        try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { continue; }
      }
      if (overBudget(budget, 1 + (entries.length >> 6))) break; // one look at the disk, however many names
      for (const e of entries) {
        if ((e.name[0] === '.' && seg[0] !== '.') || !re.test(keyOf(e.name))) continue;
        if ((foldersOnly || i < segs.length - 1) && !e.isDirectory() && !e.isSymbolicLink()) continue;
        const at = joinTyped(dir, e.name);
        if (foldersOnly && i === segs.length - 1 && e.isSymbolicLink() && !mayBeFolder(at)) continue;
        next.push({ path: at, link: e.isSymbolicLink() });
      }
    }
    found = next;
  });
  return found;
}

const LOOKS_BEFORE_LIST = 32;
const LISTED_MAX = 5000;
const PLAIN_NAME_RE = /^[\w-]+(?:\.[\w-]+)*$/;

/**
 * True when the folder surely has nothing called `name`. After 32 names of one folder it is listed once, so that code with thousands of
 * words does not ask a slow disk for each of them. Only plain ASCII names are read from the list, without letter case. For any other name,
 * and in a folder that cannot be listed, is very long or holds names that are not ASCII, the disk is asked for the name itself.
 */
function notListed(bases, dir, name) {
  if (!bases.looks) bases.looks = new Map();
  let at = bases.looks.get(dir);
  if (!at) bases.looks.set(dir, at = { asked: 0, names: null });
  if (++at.asked === LOOKS_BEFORE_LIST + 1) {
    try {
      const all = fs.readdirSync(dir);
      if (all.length <= LISTED_MAX && all.every((n) => /^[\x20-\x7e]*$/.test(n))) at.names = new Set(all.map((n) => n.toLowerCase()));
    } catch (e) { if (e && e.code === 'ENOENT') at.names = new Set(); }
  }
  return at.names !== null && PLAIN_NAME_RE.test(name) && !at.names.has(name.toLowerCase());
}

/**
 * The full paths a relative name stands for after a cd of the command, when a link is on the way: such a name says nothing about the
 * file it opens, so it is judged as if that path was typed. A cd that cannot be followed may lead to the home folder.
 * `inCode`: a word of the code an interpreter runs. Most of those name no file, so a bare name is first looked for in the folder. 32
 * such looks count as one path, so that a long script after a cd is not refused for its length much sooner than one without it.
 */
function linkedAfterCd(text, opts, inCode = false) {
  const bases = opts.cdBases;
  if (!bases || !bases.moved || path.isAbsolute(text) || /^[~$`%\\]/.test(text)) return [];
  const cwd = path.resolve(opts.cwd || process.cwd());
  const real = (p) => realOf(p, fs.realpathSync.native);
  const out = [];
  const add = (p, plain) => {
    const at = process.platform === 'win32' ? placesOf(p, cwd).pop() : p; // there realpath goes by the text
    // A folder that the command makes is not there yet: what is above it is found by the text.
    const opened = real(at) || real(path.resolve(at)) || path.join(real(path.dirname(at)) || path.dirname(at), path.basename(at));
    // The system can find nothing behind a link whose text names a file (textPath): then that file is judged.
    const byText = opened === plain ? textTargetOf(path.resolve(at)) : null;
    if (opened !== plain || (byText !== null && byText !== plain)) out.push(p);
  };
  // tee {a,b} and cat x* name each file that the shell makes of them.
  const names = GLOB_RE.test(text) ? (expandBraces(text) || []).filter((n) => n && !path.isAbsolute(n)) : [text];
  for (const b of new Set([...bases.dirs, ...(bases.unknown ? [opts.home || os.homedir()] : [])])) {
    if (b === cwd) continue;
    const quick = inCode && leadsFar(b) === null;
    for (const name of names) {
      if (quick && !/[\\/*?[]/.test(name)) {
        if (overBudget(opts.budget, 1 / 32)) return out;
        if (notListed(bases, b, name)) continue;
        try { if (!fs.lstatSync(path.join(b, name), { throwIfNoEntry: false })) continue; } catch (_) { continue; } // too long for a name
      }
      if (overBudget(opts.budget, 1)) return out;
      if (!/[*?[]/.test(name)) { add(joinTyped(b, name), path.join(real(b) || b, name)); continue; }
      const straight = new Map(); // a folder -> its real place when no link leads to it
      for (const n of namesOnDisk(name, b, opts.budget)) {
        const dir = path.dirname(n.path);
        if (!straight.has(dir)) straight.set(dir, (real(dir) || dir) === path.join(real(b) || b, path.dirname(name)));
        if (n.link || !straight.get(dir)) add(n.path, null);
      }
    }
  }
  return out;
}

/**
 * A name written after a cd that zn cannot follow: the links with that name in the folders zn knows (the project, the home folder and the folders
 * of the command) that lead to the settings of zn or of an agent. Only the name is looked up there; a folder asked for many names is listed once.
 */
function settingsLinksNamed(text, opts) {
  const bases = opts.cdBases;
  if (!bases || !bases.unknown || /[$`%*?[{]/.test(text)) return [];
  const name = path.basename(text);
  const cwd = path.resolve(opts.cwd || process.cwd());
  const out = [];
  if (!name || name === '..') return out;
  for (const b of new Set([cwd, projectRootOf(cwd), opts.home || os.homedir(), ...bases.dirs])) {
    if (!b || leadsFar(b) !== null) continue;
    if (notListed(bases, b, name)) continue;
    if (overBudget(opts.budget, 1)) break;
    const p = joinTyped(b, name);
    try { if (!fs.lstatSync(p).isSymbolicLink()) continue; } catch (_) { continue; }
    const c = classifyPath(p, opts);
    if (c && (c.kind === 'zn_state' || c.kind === 'agent_config')) out.push(p);
  }
  return out;
}

/** resolvedOf for a caller that returns a deny message: { abs, places } or { deny }. `places`: abs, and the other files the path can open (the one
    the system finds, the one the text of a link names). */
function resolvedOrDeny(p, opts) {
  try {
    const typed = resolvedPlacesOf(p, opts);
    const places = [...new Set([...typed, ...typed.map(textTargetOf).filter(Boolean)])];
    return { abs: places[0], places };
  } catch (e) {
    if (e && e.znUnresolved) return { deny: UNRESOLVED_MESSAGE };
    throw e;
  }
}

/**
 * The path a typed path names when every ".." is applied to the real place its left side leads to (links followed),
 * not to the text before it. null when the path has no "..". A part that does not exist is followed as written.
 */
function physicalDotDot(text, cwd) {
  if (typeof text !== 'string' || !/(^|[\\/])\.\.([\\/]|$)/.test(text)) return null;
  const full = path.isAbsolute(text) ? text : cwd + path.sep + text;
  const rootDir = path.parse(full).root;
  let cur = rootDir;
  const segs = full.slice(rootDir.length).split(/[\\/]+/);
  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i];
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      const far = process.platform === 'win32' ? null : leadsFar(cur);
      if (far !== null) return path.join(far, ...segs.slice(i)); // on another computer: not looked up
      const real = realOf(cur, process.platform === 'win32' ? fs.realpathSync : fs.realpathSync.native); // null: not there, followed as written
      cur = path.dirname(real === null ? cur : real);
    } else {
      cur = path.join(cur, seg);
    }
  }
  return cur;
}

/**
 * Classify a path. Returns null or {kind, reason}:
 *   kind 'credential' | 'dotenv' | 'keyfile' | 'zn_state' | 'agent_config'
 * The path is checked as typed and where it really leads (symlinks resolved),
 * with ~, $HOME, %USERPROFILE%, $env:USERPROFILE and the credential variables
 * expanded, and case-insensitively on Windows and macOS.
 */
function classifyPath(p, opts = {}) {
  if (typeof p !== 'string' || !p) return null;
  const ctx = contextOf(opts);
  const expanded = expandEnv(expandHome(p, ctx.home), ctx.env);
  if (expanded.credentialVar) {
    return { kind: 'credential', reason: 'the path comes from $' + expanded.credentialVar + ', which names a credential file' };
  }
  if (expanded.agentVar) {
    return { kind: 'agent_config', reason: 'the path comes from $' + expanded.agentVar + ', the agent configuration location' };
  }
  const spelled = winSpelled(expanded.text, opts);
  if (spelled.unresolved) return { kind: 'unresolved', reason: 'a Windows device path that does not name a drive' };
  expanded.text = stripStreams(spelled.text);
  // %D%.env, !D!.env, $D.env: a variable zn cannot expand right before the .env name (dotenvElsewhereOf refuses it).
  const lastName = expanded.text.split(/[\\/]/).pop();
  if (VAR_BEFORE_DOTENV_RE.test(lastName) && !ci(DOTENV_SAFE_RE).test(lastName)) return { kind: 'dotenv', reason: '.env file' };
  const abs = path.resolve(ctx.cwd, expanded.text);
  const candidates = new Set([abs, ...targetsOf(abs)]);
  // ag/../hooks.json, with ag a link to .agents/skills, names .agents/hooks.json: ".." is applied to where the link leads.
  const physical = physicalDotDot(expanded.text, ctx.cwd);
  if (physical) { candidates.add(physical); for (const t of targetsOf(physical)) candidates.add(t); }
  for (const candidate of candidates) {
    const c = classifyResolved(candidate, ctx);
    if (c) return c;
  }
  // A short name hides the long one: it counts as protected when it could stand for a protected file or folder.
  const short = shortNameGlob(expanded.text);
  // When the last name is written out, a .env there is judged by its own content (readDenial), not by the pattern.
  // A last name that is itself a glob (`*`, `.e*`) names whatever it matches, a plain .env included: no skipping then.
  if (short) return globClass(short.glob, short.lastShort || GLOB_RE.test(expanded.text) ? opts : { ...opts, skipDotenv: true });
  return null;
}

/* ---------------------------- globs, braces ---------------------------- */

const GLOB_RE = /[*?[\]{}]/;
// The first comma is matched by [^{},]*, so the pattern has one way to match and cannot backtrack.
const BRACE_RE = /\{([^{},]*,[^{}]*)\}/;

// A brace list has at least two alternatives, so more than 6 lists in one word always pass the default limit of 64.
// The recursion stops there instead of following one level per list (a word with 20000 lists overflowed the stack).
const BRACE_MAX_DEPTH = 8;

/** Alternatives of a word with brace lists (`a{b,c}` -> ab, ac); null when there are too many. */
function expandBraces(s, limit = 64, depth = 0) {
  const m = BRACE_RE.exec(s);
  if (!m) return [s];
  if (depth >= BRACE_MAX_DEPTH) return null;
  const out = [];
  let seen = 0; // every alternative counts towards the limit, repeated ones too
  for (const alt of m[1].split(',')) {
    const rest = expandBraces(s.slice(0, m.index) + alt + s.slice(m.index + m[0].length), limit, depth + 1);
    if (rest === null) return null;
    for (const x of rest) {
      if (++seen > limit) return null;
      if (!out.includes(x)) out.push(x); // the outer list repeats its other alternatives for each inner one
    }
  }
  return out;
}

/*
 * The brace list the shell expands first in a word: the leftmost "{" whose matching "}" holds a comma at its own level
 * ({a,b{c,d}} is one list of a and b{c,d}; the "{" of x{y is a plain character). null when there is none. One pass.
 */
function braceGroup(s) {
  const open = [];
  let best = null;
  for (let k = 0; k < s.length; k++) {
    const c = s[k];
    if (c === '{') open.push({ at: k, commas: [] });
    else if (c === ',' && open.length) open[open.length - 1].commas.push(k);
    else if (c === '}' && open.length) {
      const g = open.pop();
      if (g.commas.length && (best === null || g.at < best.at)) best = { at: g.at, end: k, commas: g.commas };
      // Every list still to come starts after this one.
      if (best !== null && !open.length) break;
    }
  }
  return best;
}

/**
 * The words the shell makes of a word with brace lists, in its order and with repeats (curl{,} -> curl, curl;
 * {a,b{c,d}} -> a, bc, bd; {,x} -> '', x). expandBraces() lists each alternative once, which is right for a path a rule
 * matches but not for the words a command runs: the shell runs curl{,} as curl with the argument curl. null when there
 * are more than `limit` words. With `dropEmpty`, the empty words the shell drops are left out before the limit is applied
 * (`{,}{,}{,}{,}{,}{,}{,}` is no word at all, however many times it repeats).
 */
function braceWords(s, limit = 64, depth = 0, dropEmpty = false, steps = { n: 0 }) {
  if (dropEmpty && depth === 0 && braceAllEmpty(s)) return [];
  const g = braceGroup(s);
  // Every word made counts, kept or dropped, so lists of empty words cannot add up to unbounded work.
  if (!g) return ++steps.n > BRACE_WORD_STEPS ? null : dropEmpty && s === '' ? [] : [s];
  if (depth >= BRACE_MAX_DEPTH) return null;
  const out = [];
  const cuts = [g.at, ...g.commas, g.end];
  for (let n = 0; n + 1 < cuts.length; n++) {
    const alt = s.slice(cuts[n] + 1, cuts[n + 1]);
    const rest = braceWords(s.slice(0, g.at) + alt + s.slice(g.end + 1), limit, depth + 1, dropEmpty, steps);
    if (rest === null || out.length + rest.length > limit) return null;
    for (const x of rest) out.push(x);
  }
  return out;
}

// Most words braceWords() makes of one word, the dropped empty ones included.
const BRACE_WORD_STEPS = 4096;

/* Whether every word the shell makes of this one is empty: it is only brace lists of nothing ({,}, {,,}, {{,},}), at any
   depth. Such a word is dropped whole, however many lists it has. */
function braceAllEmpty(s) {
  if (s === '' || !/^[{},]+$/.test(s)) return false;
  for (let prev = null; prev !== s;) { prev = s; s = s.replace(/\{,+\}/g, ''); }
  return s === '';
}

/* The words of braceWords() that the shell keeps: an empty unquoted word is dropped ({,curl} runs curl), and the empty
   words do not count towards the limit. */
function braceShellWords(s, limit = 64) {
  return braceWords(s, limit, 0, true);
}

// POSIX character classes inside a bracket expression ("[[:alpha:]]").
const GLOB_POSIX_CLASSES = {
  alpha: [['a', 'z'], ['A', 'Z']],
  digit: [['0', '9']],
  alnum: [['a', 'z'], ['A', 'Z'], ['0', '9']],
  lower: [['a', 'z']],
  upper: [['A', 'Z']],
  xdigit: [['0', '9'], ['a', 'f'], ['A', 'F']],
  space: [[' ', ' '], ['\t', '\r']],
  blank: [[' ', ' '], ['\t', '\t']],
  punct: [['!', '/'], [':', '@'], ['[', '`'], ['{', '~']],
};

/**
 * Index of the "]" that closes the bracket expression opened at `open`, read
 * as the shell reads it: after an optional "!" or "^", a "]" is a member, and
 * "[:name:]" is one item. Returns -1 when the expression is not closed (the
 * "[" is then a literal character).
 */
function globClassEnd(pattern, open, ends = globClassEnds(pattern)) {
  let k = open + 1;
  if (pattern[k] === '!' || pattern[k] === '^') k++;
  if (pattern[k] === ']') k++;
  return k < pattern.length ? ends[k] : -1;
}

/*
 * For every position k, where the scan of globClassEnd that reaches k stops:
 * the index of the closing "]", or -1. Computed once per pattern from right to
 * left, so a pattern with many "[" or "[:" costs one pass, not one per "[".
 */
function globClassEnds(pattern) {
  const n = pattern.length;
  const nextColonClose = new Int32Array(n + 2).fill(-1);
  for (let i = n - 2; i >= 0; i--) {
    nextColonClose[i] = pattern[i] === ':' && pattern[i + 1] === ']' ? i : nextColonClose[i + 1];
  }
  const ends = new Int32Array(n + 1).fill(-1);
  for (let k = n - 1; k >= 0; k--) {
    const colon = pattern[k] === '[' && pattern[k + 1] === ':' ? nextColonClose[k + 2] : -1;
    if (colon !== -1) ends[k] = colon + 2 <= n ? ends[colon + 2] : -1;
    else ends[k] = pattern[k] === ']' ? k : ends[k + 1];
  }
  return ends;
}

/**
 * A glob bracket expression ("[abc]", "[a-z]", "[!.]", "[]x]", "[[:alpha:]]")
 * as a regular expression that always compiles. Every character is written as
 * a \uXXXX escape (so "\", "]" and "^" are literal); a range written backwards
 * matches nothing, as in the shell; a negated class never matches "/"; an
 * unknown "[:name:]" class matches any character but "/" (matching more is the
 * safe side for a policy check). Characters outside the BMP are read as two
 * UTF-16 units, as before; no protected path name uses them.
 */
function globClassSource(body) {
  const esc = (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0');
  let neg = false;
  if (body[0] === '!' || body[0] === '^') { neg = true; body = body.slice(1); }
  let out = '';
  let any = false;
  // A "[:" with no ":]" after it is literal: look for ":]" only when one is left.
  const lastColonClose = body.lastIndexOf(':]');
  for (let k = 0; k < body.length; k++) {
    if (body.startsWith('[:', k) && k + 2 <= lastColonClose) {
      const end = body.indexOf(':]', k + 2);
      if (end !== -1) {
        const ranges = GLOB_POSIX_CLASSES[body.slice(k + 2, end)];
        if (ranges) for (const [a, b] of ranges) out += a === b ? esc(a) : esc(a) + '-' + esc(b);
        else any = true;
        k = end + 1;
        continue;
      }
    }
    if (body[k + 1] === '-' && k + 2 < body.length) {
      if (body[k] <= body[k + 2]) out += esc(body[k]) + '-' + esc(body[k + 2]);
      k += 2;
    } else out += esc(body[k]);
  }
  if (any) return '[^/]';
  if (neg) return '[^/' + out + ']';
  return out ? '[' + out + ']' : '(?!)';
}

const GLOB_STAR = Symbol('*');
const GLOB_ONE = Symbol('?');

/** One pattern token against one character: a literal, "?", or a bracket expression. */
function globOne(tok, ch) {
  if (tok === GLOB_ONE) return ch !== '/';
  if (typeof tok === 'string') return tok === ch;
  return tok.test(ch);
}

/*
 * Wildcard match of one path segment (no "/" in it) in O(pattern x text) time:
 * on a mismatch the last "*" takes one more character, so no input can make it
 * backtrack exponentially, whatever the number of "*".
 */
function globSegment(toks, s) {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < s.length) {
    if (p < toks.length && toks[p] === GLOB_STAR) {
      star = p++;
      mark = t;
    } else if (p < toks.length && globOne(toks[p], s[t])) {
      p++;
      t++;
    } else if (star !== -1) {
      p = star + 1;
      t = ++mark;
    } else return false;
  }
  while (p < toks.length && toks[p] === GLOB_STAR) p++;
  return p === toks.length;
}

/**
 * Shell glob matcher over a whole path: "*", "?" and bracket expressions stop
 * at a separator, so the pattern and the path are matched segment by segment.
 * Returns an object with test(path), like a regular expression. A bracket
 * expression is a one-character regular expression (globClassSource), which
 * cannot backtrack.
 */
function globRegExp(pattern) {
  const segs = [[]];
  const ends = pattern.includes('[') ? globClassEnds(pattern) : null;
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    const end = c === '[' ? globClassEnd(pattern, i, ends) : -1;
    const cur = segs[segs.length - 1];
    if (c === '/') segs.push([]);
    else if (c === '*') { if (cur[cur.length - 1] !== GLOB_STAR) cur.push(GLOB_STAR); }
    else if (c === '?') cur.push(GLOB_ONE);
    else if (end !== -1) {
      cur.push(new RegExp('^' + globClassSource(pattern.slice(i + 1, end)) + '$'));
      i = end;
    } else cur.push(c);
  }
  // A name has at most 255 characters (NAME_MAX), so a segment that needs more
  // characters than that, not counting "*", cannot name any file.
  const impossible = segs.some((seg) => seg.filter((t) => t !== GLOB_STAR).length > 255);
  return {
    impossible,
    test(s) {
      if (impossible) return false;
      const parts = String(s).split('/');
      if (parts.length !== segs.length) return false;
      for (let k = 0; k < parts.length; k++) if (!globSegment(segs[k], parts[k])) return false;
      return true;
    },
  };
}

// Representative paths a glob could name: a glob that matches one of them
// is treated as naming that kind of file. Under the home directory and the project.
const GLOB_EXAMPLES = ['.aws/credentials', '.aws/config', '.ssh/id_rsa', '.ssh/id_ed25519', '.ssh/my_key', '.netrc', '_netrc',
  '.docker/config.json', '.zn', '.zn/config.json', '.config/gh/hosts.yml', '.git-credentials', '.pgpass', '.kube/config', '.config/gcloud/credentials.db',
  '.config/gcloud/access_tokens.db', '.config/gcloud/application_default_credentials.json',
  '.azure/accessTokens.json', '.azure/msal_token_cache.json', '.npmrc', '.pypirc', '.zn/secrets.age', '.claude/settings.json',
  '.codex/hooks.json', '.cursor/hooks.json', '.config/opencode/opencode.json', '.config/opencode/plugins/zn.js'];

// Most entries a glob may read from the disk before it is refused as too broad.
const GLOB_DISK_LIMIT = 5000;
const PROJECT_EXAMPLES = ['.env', '.env.local', '.claude/settings.json', 'opencode.json'];

/**
 * A word with glob or brace characters that could name a protected path.
 * Returns the classification of the path it matches, or null.
 */
// Most "[" a glob word may have: each one is read up to its "]", so more than
// this is refused as too broad to check instead of being read.
const GLOB_BRACKETS_MAX = 1000;
// Most characters times brace alternatives a glob word may need to check.
const GLOB_WORK_MAX = 2000000;

// A device prefix (\\.\C:\) that a shell reading leaves as \.\C:\ names the drive path: a pattern is matched
// against the drive path (a written-out path is classified by its names already).
const SHORT_DEVICE_DRIVE_RE = /^[\\/]\.[\\/](?=[A-Za-z]:)/;
function globPlainPath(p) {
  const q = plainLongPath(p);
  return process.platform === 'win32' && typeof q === 'string' ? q.replace(SHORT_DEVICE_DRIVE_RE, '') : q;
}

function globClass(word, opts = {}) {
  if (!GLOB_RE.test(word)) return null;
  let brackets = 0;
  for (let k = word.indexOf('['); k !== -1; k = word.indexOf('[', k + 1)) {
    if (++brackets > GLOB_BRACKETS_MAX) return { kind: 'credential', reason: 'a pattern too broad to check' };
  }
  const ctx = contextOf(opts);
  const alts = expandBraces(word);
  if (alts === null) return { kind: 'credential', reason: 'a brace pattern too broad to check' };
  // Each alternative is resolved and matched in full: past this much work the
  // pattern is refused as too broad instead of being checked.
  if (alts.length * word.length > GLOB_WORK_MAX) return { kind: 'credential', reason: 'a pattern too broad to check' };
  let keyHit = null;
  let agentHit = null;
  const examples = [...GLOB_EXAMPLES.map((e) => path.resolve(ctx.home, e)), ...PROJECT_EXAMPLES.map((e) => path.resolve(ctx.cwd, e))];
  for (const alt of alts) {
    const e = expandEnv(expandHome(alt, ctx.home), ctx.env);
    if (e.credentialVar) return { kind: 'credential', reason: 'a pattern built from $' + e.credentialVar };
    if (e.agentVar) return { kind: 'agent_config', reason: 'a pattern built from $' + e.agentVar };
    const places = placesOf(globPlainPath(e.text), ctx.cwd);
    for (const abs of places.map(slash)) {
      // Any pattern whose last name starts with .env names a .env file.
      if (!opts.skipDotenv && keyOf(path.posix.basename(abs)).startsWith('.env')) return { kind: 'credential', reason: 'a pattern that matches a .env file' };
      // An administrative share of this machine is matched as its drive path.
      const re = globRegExp(shareKeyOf(keyOf(abs), ctx.env));
      if (re.impossible) continue;
      // Agent configuration may be read, so it does not stop the search for a credential the pattern also matches.
      const anchored = globAnchorClass(abs, ctx, opts);
      if (anchored && anchored.kind !== 'agent_config') return anchored;
      if (anchored) agentHit = agentHit || anchored;
      for (const ex of examples) {
        const c = classifyResolved(ex, ctx);
        if (c && !(opts.skipDotenv && c.kind === 'dotenv') && re.test(keyOf(slash(ex)))) {
          return c.kind === 'dotenv' ? { kind: 'credential', reason: 'a pattern that matches a .env file' } : c;
        }
      }
    }
    // What the pattern matches on the disk now, read with a limit.
    const hits = [];
    for (const place of places) {
      const found = globOnDisk(slash(place), opts.budget);
      if (found === 'too-broad' || found === 'too-slow') return { kind: 'credential', reason: 'a pattern too broad to check' };
      if (found) hits.push(...found);
    }
    for (const hit of hits) {
      for (const cand of new Set([hit, ...targetsOf(hit)])) {
        const c = classifyResolved(cand, ctx);
        // A key file match is judged by its content (keyFileGlobDenial); a protected file found later still wins.
        if (c && c.kind === 'keyfile') { keyHit = keyHit || c; continue; }
        if (c && opts.skipDotenv && c.kind === 'dotenv') continue;
        if (c) return c.kind === 'dotenv' ? { kind: 'credential', reason: 'a pattern that matches a .env file' } : c;
      }
    }
  }
  return keyHit || agentHit;
}

// Folders (and files) the policy protects, relative to a home folder and to the project. A pattern whose leading names
// match one of them through a wildcard in a folder name names a path inside it, so it is judged as that path, as if
// written out, even when nothing is on the disk yet.
const GLOB_ANCHOR_HOME = ['.zn', '.claude', '.codex', '.cursor', '.opencode', '.config', '.config/opencode', '.config/opencode/plugins',
  '.config/opencode/plugin', '.opencode/plugins', '.opencode/plugin', '.agents', '.copilot', '.copilot/hooks', '.github', '.github/hooks',
  '.github/copilot', '.gemini', '.gemini/config', '.gemini/antigravity-cli', '.zcode', '.zcode/cli', '.zcode/v2', '.gnupg',
  'AppData/Roaming/gnupg', '.aws', '.ssh', '.docker', '.kube', '.config/gh', '.config/gcloud', '.azure', '.claude/plugins',
  '.codex/plugins', '.cursor/plugins', '.zcode/cli/plugins', '.gemini/config/plugins', '.gemini/antigravity-cli/plugins'];
const GLOB_ANCHOR_PROJECT = ['.claude', '.codex', '.cursor', '.cursor/rules', '.opencode', '.opencode/plugins', '.opencode/plugin', '.agents',
  '.agents/plugins', '.github', '.github/hooks', '.github/copilot', '.gemini', '.copilot', '.copilot/hooks'];
// Most nested folder names a pattern is followed through (each level fills in one more protected folder).
const GLOB_ANCHOR_DEPTH = 4;
const GLOB_ANCHORS = new WeakMap();
function globAnchorsOf(ctx) {
  let v = GLOB_ANCHORS.get(ctx);
  if (v) return v;
  // key -> whether the entry itself is protected (a file, or plugin state): a pattern may name it, not only a path inside it.
  const out = new Map();
  const add = (k, self = false) => {
    if (!k) return;
    const key = keyOf(String(k)).replace(/\/+$/, '');
    out.set(key, out.get(key) || self);
  };
  const homes = (ctx.agent && ctx.agent.homes) || [keyOf(slash(path.resolve(ctx.home)))];
  for (const h of homes) for (const r of GLOB_ANCHOR_HOME) add(h.replace(/\/+$/, '') + '/' + r);
  for (const r of GLOB_ANCHOR_PROJECT) add(slash(path.resolve(ctx.cwd, r)));
  if (ctx.agent) {
    for (const d of ctx.agent.dirs) add(d);
    for (const d of ctx.agent.roots) add(d);
    for (const d of ctx.agent.plugins || []) add(d);
    for (const f of ctx.agent.files || []) add(f, true);
    for (const f of ctx.agent.state || []) add(f, true);
  }
  if (ctx.znHome) add(slash(ctx.znHome));
  if (ctx.creds) {
    for (const d of ctx.creds.dirs) add(d);
    for (const f of ctx.creds.files) add(f, true);
  }
  v = [...out.keys()].filter((k) => k && !GLOB_RE.test(k)).map((k) => ({ key: k, segs: k.split('/'), self: out.get(k) }));
  GLOB_ANCHORS.set(ctx, v);
  return v;
}

/**
 * The class of a protected path that a pattern names through a wildcard in one of its folder names, or null. The
 * folder names the wildcard matches are filled in from the protected folders above, and the path is classified as if
 * written out (a key file or a .env file is left to the checks that read their content).
 */
function globAnchorClass(abs, ctx, opts, depth = 0) {
  // An administrative share of this machine is read as its drive, like classifyResolved does.
  const key = shareKeyOf(keyOf(String(abs)), ctx.env);
  if (depth > GLOB_ANCHOR_DEPTH || !GLOB_RE.test(key)) return null;
  const segs = key.split('/');
  // The names before the first wildcard must be the anchor's own names: only the rest is matched as a pattern.
  let first = 0;
  while (first < segs.length && !GLOB_RE.test(segs[first])) first++;
  for (const a of globAnchorsOf(ctx)) {
    // A folder counts only when the pattern goes on inside it: a project pattern such as * names the folders next to
    // .claude as much as .claude itself, and listing them is allowed.
    if (a.segs.length > segs.length || (a.segs.length === segs.length && !a.self)) continue;
    if (a.segs.length <= first) continue;
    let same = true;
    for (let k = 0; k < first && same; k++) same = a.segs[k] === segs[k];
    if (!same) continue;
    const head = segs.slice(0, a.segs.length);
    const re = globRegExp(head.join('/'));
    if (re.impossible || !re.test(a.key)) continue;
    // A bare * stands for every name in a folder (a shell leaves out the ones that start with a dot): it is not read
    // as naming a dot folder here, the examples and the disk check judge it.
    let bare = false;
    for (let k = first; k < a.segs.length && !bare; k++) bare = a.segs[k].startsWith('.') && /^\*+$/.test(segs[k]);
    if (bare) continue;
    const filled = [a.key, ...segs.slice(a.segs.length)].join('/');
    const c = globAnchorClass(filled, ctx, opts, depth + 1) || classifyResolved(filled, ctx);
    if (c && c.kind !== 'keyfile' && c.kind !== 'dotenv') return c;
  }
  return null;
}

/**
 * The paths a glob matches on the disk now: its literal start is read, and
 * each glob component is matched against the names in its directory.
 * Returns the matches, 'too-broad' past GLOB_DISK_LIMIT entries, or null.
 */
function globOnDisk(abs, cmdBudget) {
  const parts = abs.split('/');
  let i = 0;
  while (i < parts.length && !GLOB_RE.test(parts[i])) i++;
  if (i === parts.length) return [abs];
  let dirs = [parts.slice(0, i).join('/') || '/'];
  let budget = GLOB_DISK_LIMIT;
  const join = (d, n) => (d.endsWith('/') ? d + n : d + '/' + n);
  for (; i < parts.length; i++) {
    const seg = parts[i];
    const next = [];
    if (!GLOB_RE.test(seg)) {
      for (const d of dirs) next.push(join(d, seg));
    } else {
      const segRe = globRegExp(keyOf(seg));
      for (const d of dirs) {
        let names;
        if (leadsFar(d) !== null) return 'too-broad'; // on another computer: what it matches is not known
        try { names = fs.readdirSync(d); } catch (_) { continue; }
        budget -= names.length;
        if (budget < 0) return 'too-broad';
        // Reading the names of a folder also spends the command's own budget (an over-budget command is refused).
        if (cmdBudget && overBudget(cmdBudget, names.length)) return 'too-slow';
        for (const n of names) if (segRe.test(keyOf(n))) next.push(join(d, n));
      }
    }
    dirs = next;
    if (dirs.length === 0) return null;
  }
  return dirs;
}

/** A typed word under one reading (see pathReadings): a path, or a glob that could name one. */
function classifyWordOnce(text, opts = {}) {
  const c = classifyPath(text, opts);
  // A .env name behind a glob (app*/.env, src/*/.env): the shell expands it to real files, which cannot be read
  // through the pattern to see whether they hold values, so the glob's own classification decides.
  if (c && c.kind === 'dotenv' && GLOB_RE.test(String(text))) return globClass(text, opts) || c;
  return c || globClass(text, opts);
}

// The classes from the one that is refused most often to the one that is refused least often.
const CLASS_ORDER = ['zn_state', 'unresolved', 'credential', 'agent_config', 'keyfile', 'dotenv'];

/** The class of a typed word: the stricter one when its readings on Windows give two (a caller that decides on a word judges
    each reading on its own instead, with pathReadings and classifyWordOnce). */
function classifyWord(text, opts = {}) {
  let best = null;
  for (const o of pathReadings(text, opts)) {
    const c = classifyWordOnce(text, o);
    if (c && (!best || CLASS_ORDER.indexOf(c.kind) < CLASS_ORDER.indexOf(best.kind))) best = c;
  }
  return best;
}

/** Whether a typed word names a .env file under any of its readings. */
function namesDotenv(text, opts = {}) {
  return pathReadings(text, opts).some((o) => { const c = classifyWordOnce(text, o); return !!c && c.kind === 'dotenv'; });
}

/* Spend `n` looks on disk from a command's budget; true once the time or the looks are used up. */
function overBudget(budget, n) {
  if (!budget) return false;
  budget.disk -= n;
  return budget.disk < 0 || Date.now() > budget.until;
}

/* The first `max` bytes of a file, as latin1 text. null when it does not exist; NOT_A_FILE for anything that is not
   a regular file (a FIFO, a device, a directory): opening is non-blocking, so a FIFO cannot hold the hook until the
   agent's timeout lets the command through. */
const NOT_A_FILE = Symbol('not a regular file');
function readHead(abs, max) {
  const far = leadsFar(abs);
  // On another computer: not opened before the call is approved. //c/x is drive C in Git Bash, and that reading is judged on its own
  // (policy_win32_dotenv_content.test.js: a clean //c/clean/.env is allowed).
  if (far !== null) return /^[\\/]{2}[a-z][\\/]/i.test(far) ? null : NOT_A_FILE;
  let fd;
  try {
    fd = fs.openSync(abs, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0));
  } catch (_) {
    return null;
  }
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) return null; // a folder holds no values (a Python virtualenv named .env)
    if (!st.isFile()) return NOT_A_FILE;
    const n = Math.min(st.size, max);
    const buf = Buffer.allocUnsafe(n);
    let got = 0;
    while (got < n) {
      const r = fs.readSync(fd, buf, got, n - got, got);
      if (r <= 0) break;
      got += r;
    }
    return buf.toString('latin1', 0, got);
  } catch (_) {
    return NOT_A_FILE;
  } finally {
    fs.closeSync(fd);
  }
}

/* Reads of credential files: what was refused, why, and how to use a value instead. */
function credentialDenial(p, c) {
  // A wildcard is not a file: `ls *` in a folder that has a .env file names no secret, so saying that `*` "holds secrets" confuses the person
  // reading it. For a pattern, say what the pattern would reach and what to do instead.
  if (/[*?[{]/.test(p) || /^an? (brace )?pattern/.test(c.reason)) {
    const broad = /too broad/.test(c.reason);
    const why = broad ? 'it is too broad for zn to check that it matches no file that holds secrets'
      : /\.env/.test(c.reason) ? 'it would also match a .env file, which holds secrets'
        : 'it would also match a file that holds secrets (' + c.reason + ')';
    return 'zn: the pattern ' + p + ' was not read because ' + why + ', and secret values never go to the AI model. ' +
      'Name the files you need instead (for example `cat notes.md` instead of `cat *`), or ask the user to run the command in their own terminal.';
  }
  return 'zn: ' + p + ' was not read because zn treats it as holding secrets (' + c.reason + '), and secret values never go to the model. ' +
    'If a command needs a value, ask the user to run `' + znCommand('secret set NAME') + '`, then run the command with `' + znCommand('run --secrets NAME -- <command>') + '` so the program gets it as an environment variable. ' +
    'Agents may not read the file itself (rule: secret-file:credential).';
}

function agentConfigDenial(p, c) {
  return 'zn: ' + c.reason + ' (' + p + ') is protected: an agent may not change how zn and its hooks run. Ask the user to make this change.';
}

/**
 * A write that would set a variable which stops every hook before it runs (LD_TRACE_LOADED_OBJECTS, LD_DEBUG with help: see
 * isHookStopVar in loader-env.js, the same test `zn audit` uses for ZNA008), or a preload library variable to a value (LD_PRELOAD,
 * LD_AUDIT, DYLD_INSERT_LIBRARIES ...: preloadAssignedIn), in a file the agent loads into its environment. Gemini CLI
 * loads a project .env and .gemini/.env; the agents' own settings files are refused whole (AGENT_CONFIG_RES), so the .env files are the
 * ones that need this check. `texts` is what the call would write (a file body, a replacement, a patch); returns a deny message or null.
 */
function loaderEnvWriteDenial(p, texts, opts = {}) {
  return bothReadings(p, opts, (o) => loaderEnvWriteDenialOnce(p, texts, o));
}

function loaderEnvWriteDenialOnce(p, texts, opts) {
  const c = classifyPath(p, opts);
  if (c && c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
  if (!c || c.kind !== 'dotenv') return null;
  // An edit that could not be applied to the file as it is: the result is unknown, so the write is refused.
  if (texts && texts.unresolved) {
    return 'zn: ' + path.basename(String(p)) + ' is a file the agent loads into its environment, and zn could not work out what this edit would leave in it. ' +
      'An agent may not make this change. Ask the user to make it, or rewrite the whole file.';
  }
  for (const t of texts || []) {
    if (typeof t !== 'string') continue;
    const name = hookStopAssignedIn(t);
    if (name) return loaderEnvDenial(name, p);
    // LD_PRELOAD, LD_AUDIT, DYLD_INSERT_LIBRARIES ... with a value: a library of the project's choosing loaded into every program.
    const preload = preloadAssignedIn(t);
    if (preload) return loaderPreloadDenial(preload, p);
    // A line whose name mentions LD_ or DYLD_ but is not a plain name (quotes, backslashes, $ inside it): which variable it sets is
    // not plain to see.
    if (obscureLoaderKeyIn(t)) {
      return 'zn: ' + path.basename(String(p)) + ' is a file the agent loads into its environment, and this write holds a variable name that mentions LD_ or DYLD_ ' +
        'but is not a plain name, so zn cannot tell which variable it sets. An agent may not make this change. Ask the user to make it.';
    }
  }
  return null;
}

function loaderEnvDenial(name, p) {
  return 'zn: ' + path.basename(String(p)) + ' would set ' + name + ' for the agent. On Linux that makes the dynamic loader end every program the agent starts ' +
    'before it runs, the shell of every zn hook included, so zn could no longer check any action. An agent may not make this change. Ask the user to make it.';
}

function loaderPreloadDenial(name, p) {
  return 'zn: ' + path.basename(String(p)) + ' would set ' + name + ' for the agent. That makes the dynamic loader load a library of the project\'s choosing ' +
    'into every program the agent starts, the shell of every zn hook included, before zn can check anything. An agent may not make this change. Ask the user to make it.';
}

function opaqueEnvWriteDenial(p) {
  const base = path.basename(String(p));
  return 'Edit ' + base + ' with the file editor tool; shell writes to .env files are blocked. zn cannot see what the shell actually writes.';
}

/** A program that names a watched dotenv file and is not proven read-only: zn cannot tell whether it writes the file. */
function unprovenEnvWriteDenial(p) {
  const base = path.basename(String(p));
  return 'zn cannot tell whether this command writes ' + base + ', so shell writes to .env files are blocked here. Edit ' + base +
    ' with the file editor tool. To load it, use --env-file (node, bun, deno, docker, podman) or dotenv -e; source and . run the ' +
    'file as shell code and are refused.';
}

/** dotenvx get on a named .env file: it prints the decrypted values where the agent reads them, so it is a read. */
// `p` is the file word as the command names it (.env, config/.env.production), so the advice names the same file.
function dotenvxGetDenial(p) {
  const base = String(p);
  return 'zn: dotenvx get prints the values in ' + base + ', and secret values never go to the model (rule: secret-file:dotenv). ' +
    'Ask the user to run `' + znCommand('env shadow ' + base) + '` in their terminal: it moves the values to the local vault and leaves __ZN_<NAME>__ markers you can read and use. ' +
    'To use a value in a program, start it with `dotenvx run -f ' + base + ' -- <program>` when the file holds no secret, or `' + znCommand('run --secrets <NAME> -- <program>') + '`.';
}

/**
 * A call that names a watched dotenv file without giving zn the file it would leave there: a copy, move, rename, link, upload or
 * download, or a tool zn does not know. `texts` is what writtenTextsOf found; its `complete` flag says the resulting file is known in
 * full (a whole body, an edit applied to the file, a patch section). Refused whatever the tool is called: there is no read-only
 * exemption by name. An MCP server (or any tool whose name zn cannot tie to the agent's own tool list) may call a writing tool
 * read_file, so a name proves nothing. The agents' own read tools never reach this check: their adapters turn them into a plain
 * read, which only gets the read checks.
 */
function dotenvUnseenWriteDenial(p, texts, opts = {}) {
  return bothReadings(p, opts, (o) => dotenvUnseenWriteDenialOnce(p, texts, o));
}

function dotenvUnseenWriteDenialOnce(p, texts, opts) {
  const c = classifyPath(p, opts);
  if (c && c.kind === 'unresolved') return UNRESOLVED_MESSAGE;
  if (!c || c.kind !== 'dotenv') return null;
  if (texts && texts.complete && !texts.unresolved) return null;
  const base = path.basename(String(p));
  return 'Edit ' + base + ' with the file editor tool; copies, moves, renames and tools zn does not know are blocked for .env files. ' +
    'zn cannot see what this call would leave in the file.';
}

/** The refusal for what a shell write to a dotenv file would do: a loader name it sets or mentions, or OPAQUE_WRITE. */
function dotenvShellWriteDenial(verdict, p) {
  if (verdict === OPAQUE_WRITE) return opaqueEnvWriteDenial(p);
  if (verdict === 'LD_DEBUG' || verdict === 'LD_TRACE_LOADED_OBJECTS') return loaderEnvDenial(verdict, p);
  return PRELOAD_WRITE_NAMES.includes(verdict) ? loaderPreloadDenial(verdict, p) : loaderEnvDenial(verdict, p);
}

/* ------------------- agent memory and instruction files ------------------- */

/*
 * The files where a coding agent keeps persistent memory and standing instructions. The agent reads them at the
 * start of later sessions, so text written there keeps working after the session, the skill or the tool that wrote it
 * is gone. This is the one list: change it here only. Reads are always allowed; writes ask the user (or are refused
 * in strict mode, see instructionWritesOf in runner.js).
 *
 *   by file name, in any folder: MEMORY.md, SOUL.md, AGENTS.md, CLAUDE.md (also ~/.claude/CLAUDE.md),
 *     CLAUDE.local.md, GEMINI.md, .cursorrules, .windsurfrules
 *   by place: .cursor/rules/* (any depth), .github/copilot-instructions.md,
 *     and the Claude Code memory folders <claude dir>/projects/<project>/memory/*
 */
const INSTRUCTION_FILE_NAMES = ['MEMORY.md', 'SOUL.md', 'AGENTS.md', 'CLAUDE.md', 'CLAUDE.local.md', 'GEMINI.md', '.cursorrules', '.windsurfrules'];
const INSTRUCTION_FILE_RES = [
  /(^|\/)\.cursor\/rules\/[^/]/,
  /(^|\/)\.github\/copilot-instructions\.md$/,
];

/** Whether a resolved absolute path is one of the instruction files above. `ctx` comes from contextOf. */
function isInstructionFile(abs, ctx) {
  const s = keyOf(slash(abs));
  const base = path.basename(s);
  if (INSTRUCTION_FILE_NAMES.some((n) => keyOf(n) === base)) return true;
  if (INSTRUCTION_FILE_RES.some((re) => ci(re).test(s))) return true;
  // <claude dir>/projects/<project>/memory/<file>, for ~/.claude, the project's .claude and CLAUDE_CONFIG_DIR.
  return ctx.agent.dirs.some((d) => s.startsWith(d + '/projects/') && /^[^/]+\/memory\/[^/]/.test(s.slice(d.length + 10)));
}

// On win32 a NEW file written under its 8.3 short name (`AGENTS~1.MD`) cannot be resolved, because it does not exist
// yet. The short name of an instruction file is built from the first six letters of its name (a leading dot is
// dropped: `.cursorrules` is `CURSOR~1`), so a short name with such a start and the same extension is reviewed. A
// short name made from a hash (`COP3F1~1.MD`) shows nothing of the long one, so it is reviewed in a folder that holds
// instruction files (`.github`). Anything else, like `NOTES~1.MD`, stays allowed. This only asks; it never denies more.
const SHORT_INSTRUCTION_NAMES = INSTRUCTION_FILE_NAMES.concat(['copilot-instructions.md']).map((n) => {
  const t = n.replace(/^\.+/, '');
  const dot = t.lastIndexOf('.');
  const base = (dot > 0 ? t.slice(0, dot) : t).replace(/[.\s]/g, '');
  return { base: base.slice(0, 6).toUpperCase(), ext: (dot > 0 ? t.slice(dot + 1) : '').slice(0, 3).toUpperCase() };
});
function isShortInstructionName(abs) {
  if (process.platform !== 'win32') return false;
  const parts = slash(abs).split('/');
  const m = SHORT_NAME_RE.exec(parts[parts.length - 1]);
  if (!m) return false;
  const pre = m[1].toUpperCase();
  const ext = (m[2] || '').toUpperCase();
  if (pre.length >= 4 && SHORT_INSTRUCTION_NAMES.some((n) => n.ext === ext && n.base.startsWith(pre))) return true;
  const parent = (parts[parts.length - 2] || '').toLowerCase();
  const inFolder = parent === '.github' || /^github~[0-9]+$/.test(parent) ||
    (parts.length > 2 && parts[parts.length - 3].toLowerCase() === '.cursor' && parent === 'rules');
  return inFolder && (ext === 'MD' || ext === '');
}

// Folders whose long name an 8.3 short name in the MIDDLE of a path can stand for (`CURSOR~1/rules/x.mdc` is
// .cursor/rules/x.mdc). A short name is its first six letters (a leading dot dropped), `~` and a number, so a folder
// segment that starts like one of these is read as that folder and the path is judged again with the long name, the
// way classifyPath reads a short segment as a pattern for the protected names.
const SHORT_INSTRUCTION_FOLDERS = ['.cursor', '.github', '.claude'];
function isInstructionUnderShortFolder(abs, ctx) {
  if (process.platform !== 'win32') return false;
  const parts = slash(abs).split('/');
  const choices = parts.map((seg, i) => {
    const m = i < parts.length - 1 ? SHORT_NAME_RE.exec(seg) : null;
    if (!m || m[2]) return [seg];
    const pre = m[1].toUpperCase();
    const longs = SHORT_INSTRUCTION_FOLDERS.filter((f) => f.replace(/^\.+/, '').slice(0, 6).toUpperCase() === pre);
    return longs.length ? [seg].concat(longs) : [seg];
  });
  const branching = choices.filter((c) => c.length > 1).length;
  if (branching === 0) return false;
  // More short folders than we expand (2^6 = 64 paths at most): ask rather than drop some of them unread.
  if (branching > 6) return true;
  let combos = [''];
  choices.forEach((c, i) => {
    const next = [];
    for (const base of combos) for (const alt of c) next.push(i ? base + '/' + alt : alt);
    combos = next;
  });
  return combos.some((c) => isInstructionFile(c, ctx));
}

/** Whether a typed path names an instruction file, as typed or where it really leads (links followed). */
function isInstructionPath(p, opts = {}) {
  if (typeof p !== 'string' || !p) return false;
  const ctx = contextOf(opts);
  const expanded = expandEnv(expandHome(p, ctx.home), ctx.env);
  // Windows drops trailing dots and spaces (and a stream suffix) from every name, so `AGENTS.md.` opens AGENTS.md:
  // the same normalization as classifyPath, on the text, so it also holds for a file that does not exist yet.
  expanded.text = stripStreams(plainLongPath(expanded.text));
  const abs = path.resolve(ctx.cwd, expanded.text);
  const candidates = new Set([abs, ...targetsOf(abs)]);
  const physical = physicalDotDot(expanded.text, ctx.cwd);
  if (physical) { candidates.add(physical); for (const t of targetsOf(physical)) candidates.add(t); }
  for (const candidate of candidates) {
    if (isInstructionFile(candidate, ctx) || isShortInstructionName(candidate) || isInstructionUnderShortFolder(candidate, ctx)) return true;
  }
  return false;
}

/**
 * null when `p` is not an instruction file, else {file, ask, deny}: the messages for a write to it
 * (ask: the user decides; deny: strict mode).
 */
function instructionWriteNotice(p, opts = {}) {
  if (!isInstructionPath(p, opts)) return null;
  // The name comes from the agent: no control characters, and short, in a message the user reads.
  const shown = String(p).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
  const file = shown.length > 80 ? shown.slice(0, 79) + '…' : shown;
  return {
    file,
    ask: 'zn: this writes to ' + file + ', which your agent reads as standing instructions in later sessions. Approve only if you asked for this change.',
    deny: 'zn: this writes to ' + file + ', which your agent reads as standing instructions in later sessions, and zn is set to block that. Ask the user to make this change.',
  };
}

// Programs that write the files they are given. cp, mv and the like write only their last argument; sed and perl
// only with an in-place flag; the others any file argument. A redirect target counts for every command.
const INSTRUCTION_WRITERS = new Set(['tee', 'cp', 'mv', 'install', 'rsync', 'ln', 'dd', 'truncate', 'touch', 'sed', 'perl', 'ex', 'ed', 'patch',
  'set-content', 'add-content', 'out-file', 'sc', 'ac', 'ni', 'new-item', 'copy-item', 'move-item', 'copy', 'move', 'ren', 'rename-item']);
const INSTRUCTION_DEST_LAST = new Set(['cp', 'mv', 'install', 'rsync', 'ln', 'copy', 'move', 'copy-item', 'move-item', 'ren', 'rename-item']);
const IN_PLACE_RE = /^(?:-[A-Za-z]*i|--in-place)/;
const INSTRUCTION_CHECKS_MAX = 64;
// A command that names more files than are checked (or runs the check out of budget) cannot be shown to leave the
// instruction files alone, so it gets the same decision as a write to one: ask, and a deny in strict mode.
const TOO_MANY_TARGETS_NOTICE = {
  file: 'too many files',
  ask: 'zn: this command names too many files to check whether it writes to a file your agent reads as standing instructions in later sessions (AGENTS.md, CLAUDE.md...). Approve only if you asked for this change.',
  deny: 'zn: this command names too many files to check whether it writes to a file your agent reads as standing instructions in later sessions (AGENTS.md, CLAUDE.md...), and zn is set to block that. Ask the user to split the command or run it themselves.',
};

// Words that run the next command: the command word is the first one after them (and their options).
// Each maps to the options that take a value.
const INSTRUCTION_WRAPPERS = new Map([
  ['sudo', new Set(['-u', '-g', '-h', '-p', '-C', '-U', '-D', '-R', '-T', '--user', '--group', '--host'])],
  ['doas', new Set(['-u', '-C'])],
  ['env', new Set(['-u', '-C', '-S'])],
  ['xargs', new Set(['-n', '-I', '-L', '-P', '-d', '-E', '-s', '-a'])],
  ['nice', new Set(['-n', '--adjustment'])],
  ['time', new Set(['-f', '-o', '--format', '--output'])],
  ['command', new Set()], ['builtin', new Set()], ['exec', new Set()], ['nohup', new Set()], ['chronic', new Set()],
  ['timeout', new Set(['-k', '-s', '--kill-after', '--signal'])],
  ['stdbuf', new Set(['-i', '-o', '-e', '--input', '--output', '--error'])],
  ['ionice', new Set(['-c', '-n', '-p', '-P', '-u', '--class', '--classdata', '--pid', '--pgid', '--uid'])],
  ['then', new Set()], ['do', new Set()], ['else', new Set()], ['if', new Set()], ['while', new Set()], ['until', new Set()],
  ['!', new Set()], ['{', new Set()],
]);

/** Index in `seg` of the command word of a simple command (after VAR=value, sudo, env, nohup, time, xargs...); -1 if none. */
function commandWordAt(seg, progs) {
  let i = 0;
  while (i < progs.length) {
    if (seg[i].redirectTarget || /^[A-Za-z_][A-Za-z0-9_]*\+?=/.test(seg[i].text)) { i++; continue; }
    const takesValue = INSTRUCTION_WRAPPERS.get(progs[i]);
    if (!takesValue) return i;
    const wrapper = progs[i];
    i++;
    while (i < progs.length && seg[i].text.length > 1 && seg[i].text.startsWith('-')) i += takesValue.has(seg[i].text) ? 2 : 1;
    if (wrapper === 'timeout') i++; // its first argument is the duration
  }
  return -1;
}

// Downloaders that write the file named by an output option. The value-taking short options (other than the
// output one) end a cluster such as `-sSo`: what follows them is their value.
const INSTRUCTION_DOWNLOADERS = {
  curl: { long: '--output', short: 'o', valued: 'AbcCdDeEFHKmPQrtTuUwxXyYz' },
  wget: { long: '--output-document', short: 'O', valued: 'abBeFHiIlnoPQtTUwX' },
};

/** The files a `curl` or `wget` command writes with -o/--output or -O/--output-document. */
function downloadTargets(name, rest) {
  const spec = INSTRUCTION_DOWNLOADERS[name];
  const out = [];
  for (let i = 0; i < rest.length; i++) {
    const x = rest[i];
    if (x === spec.long) {
      if (i + 1 < rest.length) out.push(rest[i + 1]);
      i++;
    } else if (x.startsWith(spec.long + '=')) {
      out.push(x.slice(spec.long.length + 1));
    } else if (/^-[A-Za-z]/.test(x)) {
      for (let k = 1; k < x.length; k++) {
        if (x[k] === spec.short) {
          const attached = x.slice(k + 1);
          if (attached) out.push(attached);
          else if (i + 1 < rest.length) { out.push(rest[i + 1]); i++; }
          break;
        }
        if (spec.valued.includes(x[k])) break;
      }
    }
  }
  return out;
}

const PS_COPY_MOVE = new Set(['copy', 'move', 'copy-item', 'move-item']);

/** The value of PowerShell's -Destination (any unambiguous prefix, also -Destination:value), or null. */
function psDestinationOf(rest) {
  for (let i = 0; i < rest.length; i++) {
    const m = /^-des(?:t(?:i(?:n(?:a(?:t(?:i(?:o(?:n)?)?)?)?)?)?)?)?(?::(.*))?$/i.exec(rest[i]);
    if (m) return m[1] ? m[1] : (i + 1 < rest.length ? rest[i + 1] : null);
  }
  return null;
}

/** The target directory named with -t DIR or --target-directory[=]DIR, or null. */
function targetDirectoryOf(rest) {
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '-t' || rest[i] === '--target-directory') return i + 1 < rest.length ? rest[i + 1] : null;
    if (rest[i].startsWith('--target-directory=')) return rest[i].slice('--target-directory='.length);
  }
  return null;
}

function mayBeFolder(abs) {
  try { return leadsFar(abs) !== null || fs.statSync(abs).isDirectory(); } catch (_) { return false; } // on another computer it may be a folder
}

/** When `dest` is a directory (named with a trailing separator, forced by -t, or existing now), where each source lands in it. */
function intoDirectory(dest, sources, forced, opts) {
  let isDir = forced || /[\\/]$/.test(dest);
  if (!isDir) {
    try {
      const ctx = contextOf(opts);
      isDir = placesOf(expandEnv(expandHome(dest, ctx.home), ctx.env).text, ctx.cwd).some(mayBeFolder);
    } catch (_) { isDir = false; }
  }
  if (!isDir) return [];
  const base = dest.replace(/[\\/]+$/, '');
  const landed = [];
  for (const src of sources) {
    const name = src.replace(/[\\/]+$/, '').split(/[\\/]/).pop();
    if (name && name !== '.' && name !== '..') landed.push(base + '/' + name);
  }
  return landed;
}

/** The files program `name` writes, given the words after it: the files of a downloader's output option, the destination of
 *  cp, mv, ln and the like, the of= of dd, an in-place sed or perl's files, and every other argument of the other writers. */
function programWriteTargets(name, rest, opts) {
  if (Object.prototype.hasOwnProperty.call(INSTRUCTION_DOWNLOADERS, name)) return downloadTargets(name, rest);
  const candidates = [];
  if (!INSTRUCTION_WRITERS.has(name)) return candidates;
  const args = rest.filter((x) => x && !x.startsWith('-') && !/^[0-9]*[<>]/.test(x));
  if (name === 'dd') {
    for (const x of rest) if (x.startsWith('of=')) candidates.push(x.slice(3));
  } else if ((name === 'sed' || name === 'perl') && !rest.some((x) => IN_PLACE_RE.test(x))) {
    // These only read their files without an in-place flag.
  } else if (INSTRUCTION_DEST_LAST.has(name)) {
    // Copy-Item -Path a -Destination b: the destination is named, whatever its place.
    const psDest = PS_COPY_MOVE.has(name) ? psDestinationOf(rest) : null;
    const dir = psDest !== null ? null : targetDirectoryOf(rest);
    if (psDest !== null) {
      candidates.push(psDest, ...intoDirectory(psDest, args.filter((x) => x !== psDest), false, opts));
    } else if (dir !== null) {
      // -t DIR: every other argument is a source, written into DIR.
      const at = args.indexOf(dir);
      const sources = args.filter((_, j) => j !== at);
      candidates.push(...intoDirectory(dir, sources, true, opts));
    } else if (args.length > 1) {
      const dest = args[args.length - 1];
      candidates.push(dest, ...intoDirectory(dest, args.slice(0, -1), false, opts));
    }
  } else {
    candidates.push(...args);
  }
  return candidates;
}

/** The first notice for a word of a shell command that writes an instruction file; null when none does. */
function instructionWriteInWords(readings, opts) {
  const seen = new Set();
  for (const reading of readings) {
    const segments = new Map();
    for (const w of reading) {
      if (!segments.has(w.seq)) segments.set(w.seq, []);
      segments.get(w.seq).push(w);
    }
    for (const seg of segments.values()) {
      const progs = seg.map((x) => x.text.split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, ''));
      const at = commandWordAt(seg, progs);
      const candidates = [];
      for (const w of seg) if (w.redirectTarget) candidates.push(w.text);
      if (at >= 0) candidates.push(...programWriteTargets(progs[at], seg.slice(at + 1).map((x) => x.text), opts));
      for (const text of candidates) {
        if (!text || seen.has(text)) continue;
        seen.add(text);
        if (seen.size > INSTRUCTION_CHECKS_MAX || overBudget(opts.budget, 1)) return TOO_MANY_TARGETS_NOTICE;
        for (const t of [text, ...linkedAfterCd(text, opts)]) { const n = instructionWriteNotice(t, opts); if (n) return n; }
        if (overBudget(opts.budget, 0)) return TOO_MANY_TARGETS_NOTICE;
      }
    }
  }
  return null;
}

// The files an `apply_patch` sent as a shell command adds or updates (or moves to).
const SHELL_PATCH_WRITES_RE = /^\*\*\* (?:(?:Add|Update) File|Move to): (.+)$/gm;

  return {
    DIR_STACK_RE, expandHome, slash, PRIVATE_KEY_RE, KEY_SCAN_BYTES, DOTENV_SCAN_BYTES, GNUPG_DIR_REASON,
    GPG_PROGRAMS, GPG_FOLDER_PROGRAMS, gpgReadOnlyCall, GPG_SECRET_EXPORT_RE, GPG_SECRET_EXPORT_MESSAGE,
    GPG_AGENT_WORD_RE, GPG_AGENT_HIDDEN_INPUT_RE, GPG_AGENT_RUN_OPTION_RE, GPG_AGENT_SAFE_CONTROL,
    GPG_AGENT_HIDDEN_INPUT_MESSAGE, ENV_REF_RE, keyOf, expandEnv, contextOf, withContext, homeRelClass, protectedElsewhere,
    CD_READ_KINDS, ZN_STATE_NAME_RE, CRED_HOME_DIRS, CD_READ_EXTRA, CD_NOT_READ, winSpelled, pathReadings, bothReadings,
    UNRESOLVED_MESSAGE, resolvedOf, resolvedOrDeny, joinTyped, inFolder, linkedAfterCd, settingsLinksNamed, namesOnDisk, ruleNames, forCommand, placesOf, openedPlace, physicalDotDot, classifyPath, GLOB_RE, expandBraces, braceWords,
    braceShellWords, globClassEnd, globClassSource, globRegExp, GLOB_WORK_MAX, globClass, globOnDisk, classifyWord,
    classifyWordOnce, namesDotenv,
    overBudget, NOT_A_FILE, readHead, credentialDenial, agentConfigDenial, loaderEnvWriteDenial,
    unprovenEnvWriteDenial, dotenvxGetDenial, dotenvUnseenWriteDenial, dotenvShellWriteDenial, INSTRUCTION_FILE_NAMES,
    instructionWriteNotice, INSTRUCTION_WRITERS, INSTRUCTION_DEST_LAST, commandWordAt, programWriteTargets,
    instructionWriteInWords, SHELL_PATCH_WRITES_RE, HOME_TOKEN_NAME_RE, thisMachine,
  };
});
