'use strict';

/**
 * Agent-independent policy used by the hook runner.
 *
 *  - Credential files: reads are denied (except .env files that only hold
 *    __ZN_ markers, see `zn env shadow`).
 *  - zn's own state (~/.zn) is off limits to agents, for reads and writes.
 *  - Commands that manage secrets (`zn secret set`, `zn env shadow`, ...)
 *    must be run by the user, never by an agent.
 *  - Bash commands with named markers in their arguments are refused with
 *    guidance: an argument is visible in the process list, so the secret goes
 *    to the program as an environment variable (`zn run --secrets NAME --`),
 *    which applies allowCommands, first-use approval and output masking.
 *
 * Hooks are a guardrail, not a sandbox: a determined process can always
 * find another way to read a file. The goal is that secret values never
 * reach the model through the normal tool paths.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { outsideRel } = require('../path-outside');
const dotenv = require('../broker/dotenv');
const { hookStopAssignedIn, preloadAssignedIn, obscureLoaderKeyIn, loaderNameMentionedIn, shellDotenvWrite, OPAQUE_WRITE, PRELOAD_WRITE_NAMES } = require('../loader-env');
const markers = require('../broker/markers');
const { exists, leadsFar, farPlace, realOf, targetsOf, textPath, textTargetOf, withLookups } = require('../broker/files');
const { znCommand, cliName } = require('../zn-command');

// Version of the policy rules (credential paths, zn home, secret commands,
// command wrapping). Bump it when a rule changes; see CONTRIBUTING.md.
const shellVars = require('../shell-vars');
const { normalizeWin32Spelling } = require('../win-path');
const POLICY_RULES_VERSION = '2026-12-27.8';

// The rest of the policy lives in these modules, loaded here in this order (each one uses only the ones above it).
const {
  DIR_STACK_RE, expandHome, slash, PRIVATE_KEY_RE, KEY_SCAN_BYTES, DOTENV_SCAN_BYTES, GNUPG_DIR_REASON, GPG_PROGRAMS,
  GPG_FOLDER_PROGRAMS, gpgReadOnlyCall, GPG_SECRET_EXPORT_RE, GPG_SECRET_EXPORT_MESSAGE, GPG_AGENT_WORD_RE,
  GPG_AGENT_HIDDEN_INPUT_RE, GPG_AGENT_RUN_OPTION_RE, GPG_AGENT_SAFE_CONTROL, GPG_AGENT_HIDDEN_INPUT_MESSAGE,
  ENV_REF_RE, keyOf, expandEnv, contextOf, withContext, homeRelClass, protectedElsewhere, CD_READ_KINDS, ZN_STATE_NAME_RE,
  CRED_HOME_DIRS, CD_READ_EXTRA, CD_NOT_READ, winSpelled, pathReadings, bothReadings, UNRESOLVED_MESSAGE, resolvedOf,
  resolvedOrDeny, joinTyped, inFolder, linkedAfterCd, settingsLinksNamed, namesOnDisk, ruleNames, forCommand, placesOf, openedPlace, physicalDotDot, classifyPath, GLOB_RE, expandBraces, braceWords, braceShellWords, globClassEnd,
  globClassSource, globRegExp, GLOB_WORK_MAX, globClass, globOnDisk, classifyWord, classifyWordOnce, namesDotenv,
  overBudget, NOT_A_FILE, readHead,
  credentialDenial, agentConfigDenial, loaderEnvWriteDenial, unprovenEnvWriteDenial, dotenvxGetDenial,
  dotenvUnseenWriteDenial, dotenvShellWriteDenial, INSTRUCTION_FILE_NAMES, instructionWriteNotice,
  INSTRUCTION_WRITERS, INSTRUCTION_DEST_LAST, commandWordAt, programWriteTargets, instructionWriteInWords,
  SHELL_PATCH_WRITES_RE, HOME_TOKEN_NAME_RE, thisMachine,
} = require('./policy-paths')({
  fs, os, path, hookStopAssignedIn, preloadAssignedIn, obscureLoaderKeyIn, OPAQUE_WRITE, PRELOAD_WRITE_NAMES,
  exists, leadsFar, realOf, targetsOf, textPath, textTargetOf, znCommand, normalizeWin32Spelling,
});
const {
  gpgSecretExportDenial, credentialAfterCd, readDenial, keyFileDenial, writeDenial, mcpPathDenial, writtenByProgram,
  instructionWriteInPatch, scanFirstCommand, REDIRECT_OP_WORD_RE,
  redirectionsOf, dequoteFragment, SIMPLE_COMMANDS_MAX, commandName, READ_ONLY_CMDS, ENV_FILE_OPTION_PROGRAMS,
  DOTENV_RUNNERS, DOTENV_DEFAULT_FILE, DOTENV_CASCADE, cascadeFilesIn, DOTENVX_NO_LOAD_SUBS, DOTENVX_KEYS_SUBS,
  DOTENV_KEYS_FILE, DOTENVX_KNOWN_SUBS, DOTENV_VALUE_OPTIONS, PACKAGE_RUNNERS, PACKAGE_RUNNER_PAIRS,
  PACKAGE_RUNNER_PAIR_HEADS, PACKAGE_RUNNER_FLAGS, PLAIN_NAME_RE, dotenvReadOnlyWord, AGENT_CONFIG_MENTION_RE,
  agentsDirRiskyRe, AGENTS_DIR_ANY_RE, AGENTS_SEG_RE, MID_DOTDOT_RE, AGENTS_PROTECTED, mayRunCurl, mayHaveAtFiles,
  markLinkWords, RESERVED_WORDS, ASSIGNMENT_RE, wrapWithZnRun, scanPowerShell, wrapPowerShell, hasNetworkSignals,
  ZN_NAME_RE, ZN_ADMIN_RE, npmExecInit, XARGS_AUDIT_RE, refreshCommand, SHELL_SCAN_CAP, vaultMessage, TOO_LONG_MESSAGE,
  CHECK_BUDGET_MS, TOO_MANY_MESSAGE, CHECK_BUDGET_DISK, TOO_SLOW_MESSAGE, shellPatchMessage, SHELL_CODE_DEPTH,
  TOO_NESTED_MESSAGE, SHELL_NAMES, programName, FALLBACK_LAUNCHERS, FALLBACK_HEAVY_MAX, launcherCodes,
  BRACE_LAUNCHERS, WIN_SEPARATOR_BEFORE_WILDCARD_RE, WIN_SEPARATOR_READING,
} = require('./policy-shell')({
  fs, os, path, leadsFar, farPlace, outsideRel, dotenv, markers, znCommand, expandHome, slash, PRIVATE_KEY_RE, KEY_SCAN_BYTES,
  DOTENV_SCAN_BYTES, GPG_PROGRAMS, GPG_SECRET_EXPORT_RE, GPG_SECRET_EXPORT_MESSAGE, GPG_AGENT_WORD_RE,
  GPG_AGENT_HIDDEN_INPUT_RE, GPG_AGENT_RUN_OPTION_RE, GPG_AGENT_SAFE_CONTROL, GPG_AGENT_HIDDEN_INPUT_MESSAGE, keyOf,
  expandEnv, contextOf, homeRelClass, CD_READ_KINDS, ZN_STATE_NAME_RE, CRED_HOME_DIRS, winSpelled, bothReadings,
  UNRESOLVED_MESSAGE, resolvedOrDeny, joinTyped, placesOf, classifyPath, GLOB_RE, expandBraces, GLOB_WORK_MAX, globOnDisk, classifyWord,
  overBudget, NOT_A_FILE, readHead, credentialDenial, agentConfigDenial, instructionWriteNotice, INSTRUCTION_WRITERS,
  INSTRUCTION_DEST_LAST, commandWordAt, programWriteTargets, SHELL_PATCH_WRITES_RE,
  HOME_TOKEN_NAME_RE, globClass,
});
const {
  allWords, adminCommand, shellCodesOf, stripHeredocs, bashDenial, decodeAnsiC, GIT_WRAPPERS, SKIPPED_PROGRAM_RE,
  skipWrapper, gitStart, adminDenial, foldedSpaces,
} = require('./policy-commands')({
  fs, os, path, exists, leadsFar, farPlace, realOf, withLookups, outsideRel, loaderNameMentionedIn, shellDotenvWrite, OPAQUE_WRITE, znCommand, cliName, DIR_STACK_RE,
  expandHome, slash, GNUPG_DIR_REASON, GPG_FOLDER_PROGRAMS, gpgReadOnlyCall, gpgSecretExportDenial, keyOf, expandEnv,
  contextOf, protectedElsewhere, credentialAfterCd, CD_READ_EXTRA, CD_NOT_READ, winSpelled, pathReadings, bothReadings,
  UNRESOLVED_MESSAGE, resolvedOrDeny, joinTyped, linkedAfterCd, settingsLinksNamed, namesOnDisk, ruleNames, forCommand, placesOf, openedPlace, physicalDotDot, classifyPath, expandBraces, braceShellWords, globRegExp,
  classifyWordOnce, namesDotenv, readDenial,
  overBudget, keyFileDenial, credentialDenial, agentConfigDenial, unprovenEnvWriteDenial, dotenvxGetDenial,
  dotenvShellWriteDenial, writtenByProgram, commandWordAt, instructionWriteInWords, instructionWriteInPatch, scanFirstCommand,
  REDIRECT_OP_WORD_RE, redirectionsOf, dequoteFragment,
  SIMPLE_COMMANDS_MAX, commandName, READ_ONLY_CMDS, ENV_FILE_OPTION_PROGRAMS, DOTENV_RUNNERS, DOTENV_DEFAULT_FILE,
  DOTENV_CASCADE, cascadeFilesIn, DOTENVX_NO_LOAD_SUBS, DOTENVX_KEYS_SUBS, DOTENV_KEYS_FILE, DOTENVX_KNOWN_SUBS,
  DOTENV_VALUE_OPTIONS, PACKAGE_RUNNERS, PACKAGE_RUNNER_PAIRS, PACKAGE_RUNNER_PAIR_HEADS, PACKAGE_RUNNER_FLAGS,
  PLAIN_NAME_RE, dotenvReadOnlyWord, AGENT_CONFIG_MENTION_RE, agentsDirRiskyRe, AGENTS_DIR_ANY_RE, AGENTS_SEG_RE,
  MID_DOTDOT_RE, AGENTS_PROTECTED, mayRunCurl, mayHaveAtFiles, markLinkWords, RESERVED_WORDS, ASSIGNMENT_RE,
  ZN_NAME_RE, ZN_ADMIN_RE, npmExecInit, XARGS_AUDIT_RE, refreshCommand, SHELL_SCAN_CAP, vaultMessage, TOO_LONG_MESSAGE,
  CHECK_BUDGET_MS, TOO_MANY_MESSAGE, CHECK_BUDGET_DISK, TOO_SLOW_MESSAGE, shellPatchMessage, SHELL_CODE_DEPTH,
  TOO_NESTED_MESSAGE, SHELL_NAMES, programName, FALLBACK_LAUNCHERS, FALLBACK_HEAVY_MAX, launcherCodes,
  BRACE_LAUNCHERS, WIN_SEPARATOR_BEFORE_WILDCARD_RE, WIN_SEPARATOR_READING, thisMachine,
  egressSubstitutions,
});

/* ------------------------------ egress ------------------------------ */

/*
 * Network requests written in a command (curl, wget, Invoke-WebRequest and its aliases, inline python or node code that
 * opens a URL), in a WebFetch URL or in the arguments of an MCP call. egressParts() returns the places where data leaves
 * the computer (headers, credentials, query string, body, inline code) as plain text; the hook runner scans that text with
 * the scrubber engine for personal data and literal secrets. Values read from the environment ($TOKEN, ${API_KEY},
 * $env:TOKEN, %TOKEN%) and command substitutions are removed first: that is the safe way to pass a secret, and only
 * literal values are reported. A request whose hosts are all local (localhost, 127.0.0.1, ::1) or on the user's
 * allow-list (hooks.egressAllowHosts) is not checked.
 */
const EGRESS_URL_SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const EGRESS_URL_LIKE_RE = /^(?:localhost|\$|\[|[\w${}-]+(?:\.[\w${}-]+)+|[\w.${}-]+:\d+)(?:[:/?#]|$)/i;
const EGRESS_URLS_IN_TEXT_RE = /\b[a-z][a-z0-9+.-]*:\/\/[^\s'"`)}\]>]+/gi;
const EGRESS_PROGRAMS = new Set(['curl', 'wget']);
// Words that start a command without being one. The wrappers themselves are one list, GIT_WRAPPERS, that the
// download-and-run rule (destructive.js) shares.
const EGRESS_KEYWORDS = new Set(['then', 'do', 'else', '!', '{']);
const EGRESS_INTERPRETER_RE = /^(?:python[0-9.]*|py|node|nodejs|deno|bun)$/;
const EGRESS_CODE_NET_RE = /\b(?:requests|httpx|urllib[0-9]?|urlopen|aiohttp|pycurl|http\.client|https?\.(?:get|request)|axios|undici|node-fetch|XMLHttpRequest|WebClient|socket)\b|\bfetch\s*\(|\bhttps?:\/\//i;
// Options that take a value, by tool. The kind says where the value goes; skip lists the others, so their value is not read as a URL.
const CURL_OPTIONS = {
  long: { header: 'header', user: 'credentials', cookie: 'header', 'proxy-header': 'header', 'proxy-user': 'credentials', 'oauth2-bearer': 'credentials', 'user-agent': 'header',
    referer: 'header', pass: 'credentials', data: 'body', 'data-raw': 'body', 'data-binary': 'body', 'data-ascii': 'body', 'data-urlencode': 'body', json: 'body',
    form: 'body', 'form-string': 'body', 'url-query': 'query', url: 'host', proxy: 'url', preproxy: 'url' },
  short: { H: 'header', u: 'credentials', b: 'header', A: 'header', e: 'header', d: 'body', F: 'body', x: 'url' },
  skip: new Set(['output', 'request', 'max-time', 'connect-timeout', 'retry', 'retry-delay', 'retry-max-time', 'write-out', 'cacert', 'cert', 'key', 'resolve', 'limit-rate',
    'max-redirs', 'range', 'time-cond', 'upload-file', 'config', 'dump-header', 'trace', 'trace-ascii', 'output-dir', 'connect-to', 'interface', 'local-port',
    'dns-servers', 'pinnedpubkey', 'capath', 'cert-type', 'key-type', 'unix-socket', 'cookie-jar', 'continue-at', 'max-filesize', 'speed-limit', 'speed-time',
    'stderr', 'variable', 'ciphers', 'curves', 'doh-url', 'hsts', 'alt-svc', 'noproxy', 'proxy-cacert', 'proxy-cert', 'proxy-key']),
  shortSkip: new Set('cCDEKmoPQrTwXyYzt'.split('')),
};
const WGET_OPTIONS = {
  long: { header: 'header', user: 'credentials', password: 'credentials', 'http-user': 'credentials', 'http-password': 'credentials', 'ftp-user': 'credentials', 'ftp-password': 'credentials',
    'proxy-user': 'credentials', 'proxy-password': 'credentials', 'user-agent': 'header', referer: 'header', 'post-data': 'body', 'body-data': 'body' },
  short: { U: 'header' },
  skip: new Set(['output-document', 'output-file', 'append-output', 'directory-prefix', 'tries', 'timeout', 'wait', 'waitretry', 'read-timeout', 'dns-timeout',
    'connect-timeout', 'limit-rate', 'quota', 'post-file', 'body-file', 'load-cookies', 'save-cookies', 'input-file', 'base', 'execute', 'bind-address',
    'ca-certificate', 'certificate', 'private-key', 'level', 'accept', 'reject', 'domains', 'exclude-domains', 'include-directories', 'exclude-directories',
    'default-page', 'method', 'config']),
  shortSkip: new Set('OPoaiBtTwQlARDIXe'.split('')),
};

/* The program a command word names, read as a shell would: 'curl', 'wget', an interpreter name, or '' when it is none
   of them. A glob that can only mean curl or wget (/usr/bin/cu?l, c*l) counts. */
function egressProgramOf(name) {
  if (EGRESS_PROGRAMS.has(name) || EGRESS_INTERPRETER_RE.test(name)) return name;
  if (name.length > 64 || !/[?*[]/.test(name) || name.replace(/[?*[\]]/g, '').length < 2) return '';
  const g = globRegExp(name);
  for (const p of EGRESS_PROGRAMS) if (g.test(p)) return p;
  return '';
}

// $(echo curl) and `echo curl` name a program as plain text: the same text without the substitution.
const EGRESS_ECHO_SUBST_RE = /\$\([ \t]{0,16}(?:echo|printf)[ \t]{1,16}(?:-[a-zA-Z]{1,3}[ \t]{1,16})?(?:(?:'%s'|"%s"|%s)[ \t]{1,16})?['"]?([A-Za-z0-9_.\/-]{1,64})['"]?[ \t]{0,16}\)|`[ \t]{0,16}(?:echo|printf)[ \t]{1,16}(?:-[a-zA-Z]{1,3}[ \t]{1,16})?(?:(?:'%s'|"%s"|%s)[ \t]{1,16})?['"]?([A-Za-z0-9_.\/-]{1,64})['"]?[ \t]{0,16}`/g;

/* The bodies of the $(...) and `...` substitutions of a text, as command text (single-quoted text is data).
   At most EGRESS_SUBST_MAX bodies; one pass. */
const EGRESS_SUBST_MAX = 64;
function egressSubstitutions(text) {
  const bodies = [];
  let quote = '';
  for (let i = 0; i < text.length && bodies.length < EGRESS_SUBST_MAX; i++) {
    const ch = text[i];
    if (quote === "'") { if (ch === "'") quote = ''; continue; }
    if (ch === '\\') { i++; continue; }
    if (ch === '"') { quote = quote === '"' ? '' : '"'; continue; }
    if (ch === "'" && quote === '') { quote = "'"; continue; }
    if (ch === '`') {
      let j = i + 1;
      for (; j < text.length && text[j] !== '`'; j++) if (text[j] === '\\') j++;
      bodies.push(text.slice(i + 1, j));
      i = j;
    } else if (ch === '$' && text[i + 1] === '(' && text[i + 2] !== '(') {
      let depth = 1;
      let j = i + 2;
      for (; j < text.length && depth > 0; j++) {
        if (text[j] === '(') depth++;
        else if (text[j] === ')') depth--;
      }
      bodies.push(text.slice(i + 2, depth === 0 ? j - 1 : j));
      // The nested substitutions are read when the body is read as a command: do not walk it again here.
      i = j - 1;
    }
  }
  return bodies;
}

/** Text with the values read from the environment, and command substitutions, removed. */
function egressStripEnv(text) {
  return String(text).replace(ENV_REF_RE, '').replace(/\$\([^()]*\)/g, '');
}

/** Lower-case host of a URL (scheme, user information, port and path removed); '' when there is none. */
function egressHostOf(raw) {
  let s = String(raw).trim().replace(EGRESS_URL_SCHEME_RE, '');
  s = s.split(/[/?#\\]/, 1)[0];
  s = s.slice(s.lastIndexOf('@') + 1);
  if (s[0] === '[') {
    const end = s.indexOf(']');
    return (end > 0 ? s.slice(1, end) : s).toLowerCase();
  }
  if (s.split(':').length === 2) s = s.slice(0, s.indexOf(':'));
  return s.toLowerCase();
}

/** True for a host that stays on this computer, or one the user listed ("example.com" or "*.example.com"). */
function egressHostAllowed(host, allow) {
  if (!host) return false;
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.endsWith('.localhost')) return true;
  for (const a of Array.isArray(allow) ? allow : []) {
    const h = String(a).toLowerCase();
    if (h === host || (h.startsWith('*.') && host.endsWith(h.slice(1)))) return true;
  }
  return false;
}

/** Splits the options of curl or wget. Returns {parts, urls}: the places data goes, and the URLs named. */
function egressOptions(words, spec) {
  const parts = [];
  const urls = [];
  const put = (kind, value) => {
    if (typeof value !== 'string' || value === '') return;
    if (kind === 'host') { urls.push(value); parts.push({ where: 'url', text: value }); }
    else if (kind === 'url') parts.push({ where: 'url', text: value });
    else if (value.startsWith('@')) return; // @file is a file read, not a literal value
    else {
      parts.push({ where: kind, text: value });
      // user:password is read like the credentials of a URL, so the detector of passwords in URLs applies to it.
      if (kind === 'credentials' && value.includes(':')) parts.push({ where: 'url', text: 'https://' + value + '@host.invalid/' });
    }
  };
  let restUrls = false;
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (restUrls || w === '-' || w[0] !== '-') {
      if (restUrls || EGRESS_URL_SCHEME_RE.test(w) || EGRESS_URL_LIKE_RE.test(w)) put('host', w);
      continue;
    }
    if (w === '--') { restUrls = true; continue; }
    if (w.startsWith('--')) {
      const eq = w.indexOf('=');
      const name = (eq > 0 ? w.slice(2, eq) : w.slice(2)).toLowerCase();
      const known = Object.prototype.hasOwnProperty.call(spec.long, name);
      if (!known && !spec.skip.has(name)) continue;
      const value = eq > 0 ? w.slice(eq + 1) : words[++i];
      if (known) put(spec.long[name], value);
      continue;
    }
    for (let j = 1; j < w.length; j++) {
      const c = w[j];
      const known = Object.prototype.hasOwnProperty.call(spec.short, c);
      if (!known && !spec.shortSkip.has(c)) continue;
      let value = w.slice(j + 1);
      if (!value) value = words[++i];
      if (known) put(spec.short[c], value);
      break;
    }
  }
  return { parts, urls };
}

// PowerShell: the cmdlet's arguments are read as one text, up to the end of its line or pipeline.
function egressPowerShell(text, powershell, found) {
  const re = powershell
    ? /(?:^|[\s;|&(])(invoke-webrequest|invoke-restmethod|iwr|irm|curl|wget)(?=\s)/gi
    : /(?:^|[\s;|&(])(invoke-webrequest|invoke-restmethod|iwr|irm)(?=\s)/gi;
  let m;
  while ((m = re.exec(text)) !== null) {
    // A backtick at the end of a line continues the command on the next one: join those lines before the cut.
    let rest = text.slice(m.index + m[0].length).replace(/`[ \t]*\r?\n/g, ' ');
    const cut = rest.search(/\r?\n|\s\|\s|&&/);
    if (cut >= 0) rest = rest.slice(0, cut);
    found.push({ urls: rest.match(EGRESS_URLS_IN_TEXT_RE) || [], parts: [{ where: 'ps', text: rest }] });
  }
}

// python -c, node -e, deno eval and python - <<EOF: the code is read as one text when it opens a URL.
function egressInterpreter(words, k, text, found) {
  const rest = words.slice(k + 1);
  let code = null;
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i].text;
    if (/^-[A-Za-z]*[cep]$/.test(t) || t === '--eval' || t === '--print' || (i === 0 && t === 'eval')) { code = rest[i + 1] ? rest[i + 1].text : null; break; }
  }
  if (code === null) {
    const h = /<<-?\s*['"]?[A-Za-z_]\w*/.exec(text);
    if (h && !rest.some((r) => /\.(?:py|js|mjs|cjs|ts)$/i.test(r.text))) code = text.slice(h.index);
  }
  if (!code || !EGRESS_CODE_NET_RE.test(code)) return;
  found.push({ urls: code.match(EGRESS_URLS_IN_TEXT_RE) || [], parts: [{ where: 'code', text: code }] });
}

/* Whether a brace word too large to list word by word may still stand for a network program, a wrapper, a keyword or an
   assignment: each alternative is looked at once (true when even that is too many). */
function braceMayRequest(t) {
  const alts = expandBraces(t, 4096);
  return alts === null || alts.some((a) => {
    const n = programName(a);
    return Boolean(egressProgramOf(n)) || ASSIGNMENT_RE.test(a) || EGRESS_KEYWORDS.has(n) || Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, n);
  });
}

/* A command with a brace word too large to list that may start a request: the whole command is scanned as what it
   sends, with no host to allow, so a secret anywhere in it is still found (the shell may send any of its words). */
function braceOverRequest(cmd) {
  return { urls: [], parts: [{ where: 'code', text: 'a command whose brace lists make too many words for zn to check' }, { where: 'code', text: String(cmd) }] };
}

/* The folder of credential files (~/.ssh, ~/.aws, ...) that a word names, as the label to show, or '' (the folder itself, or a path in it). */
const CREDENTIAL_FOLDER_RE = /^(?:~|\$\{?HOME\}?|\/home\/[^/]+|\/Users\/[^/]+|\/root)\/(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config\/gh|\.config\/gcloud)(?:\/|$)/;
function credentialFolderOf(word) {
  let w = String(word);
  const home = os.homedir();
  if (home && w.startsWith(home + '/')) w = '~' + w.slice(home.length);
  const m = CREDENTIAL_FOLDER_RE.exec(w);
  return m ? '~/' + m[1] : '';
}
// The names of those folders as a segment of a relative path (.ssh, x/.aws/config).
const CREDENTIAL_FOLDER_SEG_RE = /(?:^|\/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config\/gh|\.config\/gcloud)(?:\/|$)/;
// A folder that holds every folder of credential files: the home folder, the folder of all home folders, and the root.
const HOME_HOLDER_RE = /^(?:~|\/home(?:\/[^/]+)?|\/Users(?:\/[^/]+)?|\/root|\/)$/;
const HOME_LABEL = 'the home folder';
// The places a line may be in after its cd and pushd commands, kept at most.
const FOLDER_BASES_MAX = 16;
const LONG_DIRECTORY_RE = /^--dir(?:e(?:c(?:t(?:o(?:r(?:y)?)?)?)?)?)?(?:=|$)/;
/* A word that names a place on its own: an absolute path, ~ or $HOME (with or without a path after it). */
function isRootedWord(w) {
  const home = os.homedir();
  return /^(?:\/|~(?:\/|$)|\$(?:HOME|\{HOME\})(?:\/|$))/.test(w) || Boolean(home && home !== '/' && (w === home || w.startsWith(home + '/')));
}
/* A path as the shell reaches it, for the folder checks: the home folder ($HOME, ${HOME} or its real path) written as ~, ./
   and ../ segments resolved (../ above ~ is the folder of all home folders), trailing slashes dropped. Case is kept. */
function folderPathOf(p) {
  let s = String(p);
  const home = os.homedir();
  if (home && home !== '/' && (s === home || s.startsWith(home + '/'))) s = '~' + s.slice(home.length);
  s = s.replace(/^\$(?:HOME|\{HOME\})(?=\/|$)/, '~');
  let root = s.startsWith('/') ? '/' : (s === '~' || s.startsWith('~/') ? '~' : '');
  const out = [];
  for (const seg of (root === '~' ? s.slice(1) : s).split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (out.length && out[out.length - 1] !== '..') out.pop();
      else if (root === '~') { root = '/'; out.push('home'); }
      else if (!root) out.push('..');
      continue;
    }
    out.push(seg);
  }
  if (root === '~') return out.length ? '~/' + out.join('/') : '~';
  if (root === '/') return '/' + out.join('/');
  return out.join('/') || '.';
}
/* What an upload source names: a folder of credential files (its label), the home folder or a folder that holds it, or ''. */
function credentialOrHomeOf(p) {
  return credentialFolderOf(p) || (HOME_HOLDER_RE.test(p) ? HOME_LABEL : '');
}
/* The first credential folder one simple command names: a word that names it or the home folder (or a folder that holds it),
   or a word relative to the folder an option like tar -C / --directory changes to (tar -C /home/me -czf - .ssh,
   tar --directory=/home/me/.ssh -czf - ., tar -cvzC ~ .ssh), or relative to a place an earlier cd or pushd on the line
   may have led to (`place`: {bases, unknown}). '' when none. */
function credentialFolderOfCommand(words, place) {
  // The agent's own folder (when the hook knows it) stays a place the line may be in: a cd before may have failed.
  const lineBases = !place ? [] : place.cwd && !place.bases.includes(place.cwd) ? place.bases.concat([place.cwd]) : place.bases;
  const unknown = Boolean(place && place.unknown);
  let bases = lineBases;
  let tar = false;
  for (const w of words) if (/^(?:.*\/)?g?tar$/.test(String(w))) { tar = true; break; }
  for (let i = 0; i < words.length; i++) {
    const w = String(words[i]);
    let dir = null;
    if (w === '-C' || (LONG_DIRECTORY_RE.test(w) && w.indexOf('=') < 0)) dir = i + 1 < words.length ? String(words[++i]) : '';
    else if (LONG_DIRECTORY_RE.test(w)) dir = w.slice(w.indexOf('=') + 1);
    else if (w.length > 2 && w.startsWith('-C') && w[2] !== '-') dir = w.slice(2);
    else if (tar && /^-[A-Za-z]{2,}$/.test(w)) {
      // In a group of short options the first one that takes a value takes the rest of the word, or else the next word.
      const at = w.slice(1).search(/[bCfFgHIKLNTVX]/);
      if (at >= 0 && w[at + 1] === 'C') dir = at + 2 < w.length ? w.slice(at + 2) : (i + 1 < words.length ? String(words[++i]) : '');
    }
    if (dir !== null) {
      const d = dir.replace(/\/+$/, '') || '/';
      bases = isRootedWord(d) ? [folderPathOf(d)] : lineBases.map((b) => folderPathOf(b + '/' + d));
      for (const b of bases) { const f = credentialFolderOf(b); if (f) return f; }
      const m = unknown && !isRootedWord(d) ? CREDENTIAL_FOLDER_SEG_RE.exec(d) : null;
      if (m) return '~/' + m[1];
      continue;
    }
    if (w[0] === '-') continue;
    if (isRootedWord(w)) {
      const f = credentialOrHomeOf(folderPathOf(w));
      if (f) return f;
      continue;
    }
    if (w[0] === '$') continue;
    for (const b of bases) { const f = credentialOrHomeOf(folderPathOf(b + '/' + w)); if (f) return f; }
    const m = unknown ? CREDENTIAL_FOLDER_SEG_RE.exec(w) : null;
    if (m) return '~/' + m[1];
  }
  return '';
}
// The words in front of a cd that do not change what it does.
const FOLDER_CHANGE_LEAD = new Set(['{', '(', '!', 'time', '-p', 'then', 'do', 'else', 'elif', 'if', 'while', 'until', 'builtin', 'command']);
/* The folder a cd, chdir, pushd or popd moves to: { target } with the word, target null when it goes back to a place named
   before (cd -, popd, a bare pushd, pushd +N), or null when the command is not one of those. */
function folderChangeOf(words) {
  let i = 0;
  while (i < words.length && FOLDER_CHANGE_LEAD.has(String(words[i]))) i++;
  const head = String(words[i] || '').replace(/^.*\//, '');
  if (!/^(?:cd|chdir|pushd|popd)$/.test(head)) return null;
  if (head === 'popd') return { target: null };
  for (let j = i + 1; j < words.length; j++) {
    const a = String(words[j]);
    if (a === '--') return { target: j + 1 < words.length ? String(words[j + 1]) : (head === 'pushd' ? null : '~') };
    if (a === '-') return { target: null };
    if (/^[-+]/.test(a)) continue;
    return { target: a };
  }
  return { target: head === 'pushd' ? null : '~' };
}
/* Records a cd or pushd in `place` ({bases, unknown}): every place the line may now be in is kept (a cd that fails leaves the
   line where it was, and a cd in a subshell is counted for the rest of the line too). A target zn cannot follow ($DIR, a
   pattern, ../ from the agent's folder) sets unknown. Returns the credential folder the new place is in, or ''. */
function moveFolder(place, change) {
  const t = change.target;
  if (t === null) return '';
  if (/[`*?[]/.test(t) || /\$(?!(?:HOME|\{HOME\})(?:\/|$))/.test(t)) { place.unknown = true; return ''; }
  let next;
  if (isRootedWord(t)) next = [folderPathOf(t)];
  else if (place.bases.length) next = place.bases.map((b) => folderPathOf(b + '/' + t));
  else {
    // From the agent's own folder when the hook does not know it: cd .ssh is read as the one in the home folder.
    const m = CREDENTIAL_FOLDER_SEG_RE.exec(t);
    if (/^\.\.(?:\/|$)/.test(t)) place.unknown = true;
    next = m ? [folderPathOf('~/' + t.slice(m.index + (t[m.index] === '/' ? 1 : 0)))] : [];
  }
  // When it does know it, the target is also read from there (cd .ssh with the agent in the home folder).
  if (place.cwd && !isRootedWord(t)) next = next.concat([folderPathOf(place.cwd + '/' + t)]);
  for (const n of next) if (!place.bases.includes(n)) place.bases.push(n);
  if (place.bases.length > FOLDER_BASES_MAX) { place.bases.length = FOLDER_BASES_MAX; place.unknown = true; }
  for (const n of next) { const f = credentialFolderOf(n); if (f) return f; }
  return '';
}
const GROUP_DEPTH_MAX = 64;
/* The agent's folder as the folder checks write it (~ for the home folder), or '' when the hook did not pass an absolute one.
   Windows folders count too: a drive letter (C:/Users/me, with either slash), a share (//server/share) or either behind the
   long-path prefix. They are compared with the home folder without regard to case, and a drive letter outside it is dropped,
   the way the folder checks write paths (C:/Users/other/.ssh is read as /Users/other/.ssh). */
function windowsFolderOf(p) {
  const s = p.replace(/\\/g, '/');
  const m = /^\/\/[?.]\/(UNC\/)?(.*)$/i.exec(s);
  if (!m) return s;
  return m[1] ? '//' + m[2] : m[2];
}
function agentFolderOf(opts) {
  let c = typeof opts.cwd === 'string' ? windowsFolderOf(opts.cwd) : '';
  const drive = /^[A-Za-z]:\//.test(c);
  const windows = drive || c.startsWith('//');
  if (!c.startsWith('/') && !drive) return '';
  const home = typeof opts.home === 'string' ? windowsFolderOf(opts.home).replace(/\/+$/, '') : '';
  const same = (a, b) => (windows ? a.toLowerCase() === b.toLowerCase() : a === b);
  if (home && (same(c, home) || same(c.slice(0, home.length + 1), home + '/'))) c = '~' + c.slice(home.length);
  else if (drive) c = c.slice(2);
  return folderPathOf(c);
}
// An if, while, until, for or select block is one stage of a pipe, like a { } group: what is piped into it reaches every
// command of its body (tar czf - ~/.ssh | while read -r f; do curl -T - URL; done), and its fi or done closes it.
const EGRESS_BLOCK_OPEN = new Set(['if', 'while', 'until', 'for', 'select']);
const EGRESS_BLOCK_CLOSE = new Set(['fi', 'done']);
const EGRESS_BLOCK_LEADERS = new Set(['then', 'do', 'else', 'elif', '{', '!', 'time', 'if', 'while', 'until']);
/* The names under which a program reads its standard input as a file. */
const STDIN_FILE_NAMES = new Set(['-', '/dev/stdin', '/dev/fd/0', '/proc/self/fd/0']);
/* curl options that can read their value from a file, and the short spellings of them. upload-file names the file itself
   ('.' is standard input too); form takes name=@file or name=<file (then ;type=...); the others take @file or name@file. */
const CURL_STDIN_LONG = new Set(['upload-file', 'data', 'data-ascii', 'data-binary', 'data-raw', 'data-urlencode', 'json', 'form', 'url-query', 'variable']);
const CURL_STDIN_SHORT = { T: 'upload-file', d: 'data', F: 'form' };
function curlValueReadsStdin(name, value) {
  const v = String(value === undefined ? '' : value);
  let file = null;
  if (name === 'upload-file') file = v === '.' ? '-' : v;
  else if (name === 'form') {
    const m = /^[^=]*=[@<](.*)$/.exec(v);
    if (m) file = m[1].startsWith('"') ? m[1].slice(1).split('"')[0] : m[1].split(';')[0];
  } else if (v.indexOf('@') >= 0) file = v.slice(v.indexOf('@') + 1);
  return file !== null && STDIN_FILE_NAMES.has(file);
}
/* Whether the words of a curl command send a body read from standard input: -T -, -T-, --upload-file -, -d @-, -d@-,
   --data-ascii @-, --data-urlencode name@-, --json @-, -F f=@-, -F 'f=<-', and the same with /dev/stdin. Short options are
   read as curl reads them: several in one word (-sST-), the value glued to the option or in the next word. */
function curlSendsStdin(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    if (a === '--') break;
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = (eq > 0 ? a.slice(2, eq) : a.slice(2)).toLowerCase();
      const takes = CURL_STDIN_LONG.has(name) || Object.prototype.hasOwnProperty.call(CURL_OPTIONS.long, name) || CURL_OPTIONS.skip.has(name);
      if (!takes) continue;
      const value = eq > 0 ? a.slice(eq + 1) : args[++i];
      if (CURL_STDIN_LONG.has(name) && curlValueReadsStdin(name, value)) return true;
      continue;
    }
    if (a[0] !== '-' || a.length < 2) continue;
    for (let j = 1; j < a.length; j++) {
      const c = a[j];
      const own = Object.prototype.hasOwnProperty.call(CURL_STDIN_SHORT, c);
      if (!own && !Object.prototype.hasOwnProperty.call(CURL_OPTIONS.short, c) && !CURL_OPTIONS.shortSkip.has(c)) continue;
      const value = j + 1 < a.length ? a.slice(j + 1) : args[++i];
      if (own && curlValueReadsStdin(CURL_STDIN_SHORT[c], value)) return true;
      break;
    }
  }
  return false;
}
/* The same for wget: --post-file and --body-file name the file the body is read from. */
function wgetSendsStdin(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    if (a === '--') break;
    const m = /^--(post-file|body-file)(?:=(.*))?$/.exec(a);
    if (!m) continue;
    const value = m[2] !== undefined ? m[2] : args[++i];
    if (STDIN_FILE_NAMES.has(String(value === undefined ? '' : value))) return true;
  }
  return false;
}

// One reading of the command text: the requests it makes go to `found`. `raw` is the command as written (for heredocs).
function egressCollectText(raw, text, opts, depth, found) {
  const vars = shellVars.newScope();
  egressPowerShell(text, opts.powershell === true, found);
  let rest = text;
  let guard = 0;
  let pipeFolder = ''; // the first credential folder the commands piped into the one being read take files from
  const groups = []; // the open groups ( ... ) and { ... }: the folder each reads, and the one piped into it
  let tooDeep = 0; // the open groups past the depth limit
  let closedGroup = ''; // the folder the group a ")" just closed read: a pipe right after it carries it
  // Where the cd and pushd commands met so far may have led, and the agent's own folder the line starts in.
  const place = { bases: [], unknown: false, cwd: agentFolderOf(opts) };
  let lineNamed = ''; // the first credential folder (or home folder) a command earlier on the line named
  let fedByPipe = false; // the command being read has a pipe as its standard input
  while (rest.length && guard++ < SIMPLE_COMMANDS_MAX) {
    const scan = scanFirstCommand(rest, false);
    let op = scan.operator;
    if ((op === '&' || op === '|') && rest[scan.end + 1] === op) op += op;
    // |& is a pipe that also carries standard error: the & belongs to the operator, not to the next command.
    const pipeAmp = op === '|' && rest[scan.end + 1] === '&';
    const scanWords = scan.words.map((w) => w.text);
    // A group is one stage of the pipe: a "(" or a "{" word opens one, a ")" or a "}" word closes it, and a pipe after it
    // carries what any command inside it read ({ tar czf - ~/.ssh; } | curl -T - URL).
    const inGroup = groups.length ? groups[groups.length - 1] : null;
    const pipedIn = pipeFolder || (inGroup ? inGroup.piped : '');
    const fed = fedByPipe || Boolean(inGroup && inGroup.fed);
    // An upload fed by a pipe after a credential folder (or the home folder) was named earlier on the line asks, whatever
    // stands between them (time { ...; }, if ...; fi, for ...; done, a cd before the archive).
    const askFolder = pipedIn || (fed ? lineNamed : '');
    const change = folderChangeOf(scanWords);
    const here = change ? moveFolder(place, change) : credentialFolderOfCommand(scanWords, place);
    let carried = here || closedGroup;
    closedGroup = '';
    let opens = 0;
    while (scanWords[opens] === '{') opens++;
    if (op === '(' && !scan.substitution) opens++;
    for (let i = 0; i < scanWords.length; i++) {
      if ((i === 0 || EGRESS_BLOCK_LEADERS.has(scanWords[i - 1])) && EGRESS_BLOCK_OPEN.has(scanWords[i])) opens++;
    }
    // Groups nested deeper than GROUP_DEPTH_MAX are counted, and read as part of the innermost one kept.
    for (let n = 0; n < opens; n++) { if (groups.length < GROUP_DEPTH_MAX) groups.push({ read: '', piped: pipedIn, fed }); else tooDeep++; }
    if (groups.length && !groups[groups.length - 1].read) groups[groups.length - 1].read = here;
    const closesBrace = (scanWords[0] === '}' || EGRESS_BLOCK_CLOSE.has(scanWords[0])) && groups.length > 0;
    if (closesBrace || (op === ')' && !scan.substitution && groups.length > 0)) {
      const g = tooDeep > 0 ? groups[groups.length - 1] : groups.pop();
      if (tooDeep > 0) tooDeep--;
      else if (groups.length && !groups[groups.length - 1].read) groups[groups.length - 1].read = g.read;
      // What was piped into the group may come out of it again (cat x | { gzip; } | curl -T - URL).
      if (closesBrace) carried = carried || g.read || g.piped; else closedGroup = g.read || g.piped;
    }
    pipeFolder = op === '|' ? pipeFolder || carried : (op === '(' ? pipeFolder : '');
    fedByPipe = op === '|' ? true : (op === '(' ? fedByPipe : false);
    lineNamed = lineNamed || here;
    // Literal variables assigned earlier on the line are filled in (X=curl; $X ...). A variable an assignment may not have
    // changed (after &&, in an if, ...) holds each of its values: every reading is looked at.
    const readings = shellVars.applyVariants(vars, scan.words.map((w) => w.text), op, 0);
    // Past the variable limits (too many possible values or combinations, or too much substituted text) the readings are
    // incomplete: refuse rather than check only some of them (the same marker as a command too nested to check).
    if (vars.overflow) {
      found.push({ urls: [], parts: [{ where: 'code', text: 'a command whose variables have too many possible values or too much text for zn to check' }] });
      return;
    }
    readings: for (const filled of readings) {
      let words = scan.words;
      if (filled.length !== words.length || filled.some((t, i) => t !== words[i].text)) words = filled.map((t) => ({ text: t }));
      let k = -1;
      let prog = '';
      const chain = {};
      let i = 0;
      let chainAt = -1;
      while (i < words.length) {
        const t = words[i].text;
        // The shell puts each alternative of a brace list in its place as a word of its own, repeats included:
        // {curl,-H,x,URL} is curl -H x URL, curl{,} is curl curl, {env,curl} is env curl. Too many words to list are
        // refused, like too many variable values. An assignment (X={a,b}) is not expanded by the shell.
        if (t.indexOf('{') >= 0 && t.indexOf(',') >= 0 && !ASSIGNMENT_RE.test(t)) {
          const alts = braceShellWords(t);
          if (alts === null) {
            // Unless none of its alternatives could start a request (echo{,}{,}{,}{,}{,}{,}{,} is only ever echo).
            if (!braceMayRequest(t)) break;
            // This command only: the commands after it on the line (and the shell code and substitutions of the text) are
            // still read, so a secret in a later request is not hidden behind it.
            found.push(braceOverRequest(rest.slice(0, scan.end)));
            continue readings;
          }
          if (alts.length !== 1 || alts[0] !== t) {
            words = words.slice(0, i).concat(alts.map((a) => ({ text: a })), words.slice(i + 1));
            continue;
          }
        }
        const name = programName(t);
        prog = egressProgramOf(name);
        if (prog) { k = i; break; }
        if (ASSIGNMENT_RE.test(t) || EGRESS_KEYWORDS.has(name)) { i++; continue; }
        if (Object.prototype.hasOwnProperty.call(GIT_WRAPPERS, name)) { if (chainAt < 0) chainAt = i; i = skipWrapper(words, i, name, chain); continue; }
        break;
      }
      // The wrappers did not end on a plausible program (an option zn does not know may have taken the next word): the
      // first later word that is a network program counts, so the request is not hidden behind the option.
      // The words an option may have taken are read too (from the first wrapper on), so a wrong skip cannot hide the request.
      if (k < 0 && chain.unsure) {
        for (let j = Math.max(chainAt, 0); j < words.length; j++) {
          prog = egressProgramOf(programName(words[j].text));
          if (prog) { k = j; break; }
        }
      }
      if (k >= 0) {
        if (EGRESS_INTERPRETER_RE.test(prog)) egressInterpreter(words, k, raw, found);
        // In the PowerShell tool, curl and wget are Invoke-WebRequest, read above; curl.exe is the real program.
        else if (!(opts.powershell === true && !/\.exe$/i.test(words[k].text))) {
          const args = words.slice(k + 1).map((w) => w.text);
          const r = egressOptions(args, prog === 'curl' ? CURL_OPTIONS : WGET_OPTIONS);
          // A body read from standard input of a pipe that starts with a credential folder (tar czf - ~/.ssh | curl -T - URL, { tar czf - ~/.ssh; } | curl -T - URL).
          if (askFolder && (prog === 'curl' ? curlSendsStdin(args) : wgetSendsStdin(args))) r.parts.push({ where: 'body', text: '', credentialFolder: askFolder });
          if (r.parts.length) found.push(r);
        }
      }
    }
    rest = rest.slice(scan.end + (pipeAmp ? 2 : 1));
  }
  if (depth >= SHELL_CODE_DEPTH) return;
  // sh -c "curl ...": the code of a shell inside the command is a command of its own.
  if (/\b(?:sh|bash|zsh|dash|ksh|ash|eval|su|pwsh|powershell|cmd|watch|flock|xargs|busybox)\b/.test(text)) {
    for (const code of shellCodesOf(allWords(text, false))) found.push(...egressCollect(code, opts, depth + 1));
  }
  // echo "$(curl ...)" and R=`curl ...`: a command substitution runs its text as commands, quoted or not.
  if (text.indexOf('$(') >= 0 || text.indexOf('`') >= 0) {
    for (const body of egressSubstitutions(text)) found.push(...egressCollect(body, opts, depth + 1));
  }
}

// One shared amount of work for the whole egressCollect tree of a command (calls and text read): past it the
// answer fails closed, a request to nowhere that is always reported.
const EGRESS_WORK_MAX = 2000000;
function egressCollect(raw, opts, depth) {
  const found = [];
  if (!opts._work) opts._work = { left: EGRESS_WORK_MAX, over: false };
  const work = opts._work;
  work.left -= raw.length + 64;
  if (work.left < 0) {
    if (!work.over) { work.over = true; found.push({ urls: [], parts: [{ where: 'code', text: 'a command too nested for zn to check' }] }); }
    return found;
  }
  const text = stripHeredocs(raw, { until: Date.now() + CHECK_BUDGET_MS, disk: 0 });
  // The text as written, with $'curl' read as bash does, and with $(echo curl) read as the plain word.
  const readings = new Set([text]);
  const decoded = text.indexOf("$'") >= 0 ? decodeAnsiC(text) : text;
  readings.add(decoded);
  if (decoded.indexOf('$(') >= 0 || decoded.indexOf('`') >= 0) readings.add(decoded.replace(EGRESS_ECHO_SUBST_RE, (m, a, b) => a || b));
  for (const t of readings) egressCollectText(raw, t, opts, depth, found);
  if (found.length < 2) return found;
  // The readings and the substitution bodies overlap: one request is reported once.
  const seen = new Set();
  return found.filter((r) => { const key = JSON.stringify([r.urls, r.parts]); if (seen.has(key)) return false; seen.add(key); return true; });
}

function egressResult(found, allowOrFn) {
  const out = [];
  if (!found.length) return out;
  // The allow-list may be a function, read from the settings only when a request was found.
  const allow = typeof allowOrFn === 'function' ? allowOrFn() : allowOrFn;
  for (const r of found) {
    const hosts = r.urls.map(egressHostOf);
    if (hosts.length && hosts.every((h) => egressHostAllowed(h, allow))) continue;
    out.push({ hosts: [...new Set(hosts.filter(Boolean))], parts: r.parts.map((p) => (p.credentialFolder ? { where: p.where, text: '', credentialFolder: p.credentialFolder } : { where: p.where, text: egressStripEnv(p.text) })) });
  }
  return out;
}

/*
 * The places in a shell command where data leaves the computer through a network request that is not local or
 * allow-listed. Returns [{hosts: [string], parts: [{where, text}]}], one entry per request. where: 'header',
 * 'body', 'query', 'url' (a URL as written), 'ps' (PowerShell arguments) or 'code' (inline code);
 * egressLabel() turns a detection inside a part into what a person reads.
 * opts: powershell (the PowerShell tool), allow (host allow-list, or a function that returns it).
 */
function egressParts(cmd, opts = {}) {
  const raw = String(cmd || '');
  const parts = egressPartsRead(raw, opts);
  // The same added reading as bashDenialOf: with Unicode white space, the folded copy is read as well.
  const folded = foldedSpaces(raw);
  if (folded === null) return parts;
  const seen = new Set(parts.map((p) => JSON.stringify(p)));
  return parts.concat(egressPartsRead(folded, opts).filter((p) => !seen.has(JSON.stringify(p))));
}

function egressPartsRead(raw, opts) {
  if (!raw || raw.length > SHELL_SCAN_CAP) return [];
  if (!/curl|wget|invoke-|iwr|irm|python|py\b|node|deno|bun|https?:\/\/|\$|`|[?*{]/i.test(raw)) return [];
  return egressResult(egressCollect(raw, Object.assign({}, opts), 0), opts.allow);
}

/*
 * Percent-decoded copies of a text, for the scan: "%40" is how an email address is written in a URL or a form body, and
 * "+" is a space in a query or form. Returns [] when the text has no "%", else up to three distinct copies (decoded,
 * decoded with "+" as a space, and the first decoded once more for double encoding). Invalid sequences are left as
 * they are, nothing throws, and the work is linear in the text.
 */
function egressDecode(text) {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (seq) => {
    try { return decodeURIComponent(seq); } catch (e) { return seq; }
  });
}
// "Authorization:Bearer-<token>": a scheme name joined to its value by a dash, underscore, colon or equals sign (a brace word cannot
// hold a space) reads as the scheme and a space, so a token written that way is still found.
const EGRESS_GLUED_SCHEME_RE = /\b(bearer|basic|token|digest)[-_:=](?=\S)/gi;
function egressDecodedCopies(text) {
  if (typeof text !== 'string') return [];
  const glued = text.replace(EGRESS_GLUED_SCHEME_RE, '$1 ');
  if (text.indexOf('%') < 0) return glued !== text ? [glued] : [];
  const out = new Set();
  if (glued !== text) out.add(glued);
  const once = egressDecode(text);
  out.add(once);
  if (text.indexOf('+') >= 0) out.add(egressDecode(text.replace(/\+/g, ' ')));
  if (once.indexOf('%') >= 0) out.add(egressDecode(once));
  out.delete(text);
  return [...out];
}

/** The URL of a WebFetch call, in the shape egressParts returns ([] when its host is local or allow-listed). */
function egressUrlParts(url, opts = {}) {
  const u = String(url || '');
  if (!u) return [];
  return egressResult([{ urls: [u], parts: [{ where: 'url', text: u }] }], opts.allow);
}

const EGRESS_HEADER_KEY_RE = /(?:^|[_.-])(?:headers?|cookies?|authorization|auth|credentials?|bearer|token)(?:$|[_.-])/i;
const EGRESS_BODY_KEY_RE = /^(?:body|data|json|payload|form|params|query|variables)$/i;
const EGRESS_URL_KEY_RE = /^(?:url|uri|endpoint|href|webhook(?:_?url)?|base_?url)$/i;

/** The same for the arguments of an MCP call: only a call that has a URL or headers is a request. */
function egressMcpCollect(args) {
  const urls = [];
  const parts = [];
  let request = false;
  let leaves = 0;
  // complete: the walk reached every text in the arguments (depth and leaf limits not hit), so the parts cover all of it.
  let complete = true;
  const walk = (value, key, where, depth) => {
    if (depth > 6 || leaves > 2000) { complete = false; return; }
    if (typeof value === 'string') {
      leaves++;
      if (/^https?:\/\//i.test(value.trim()) || EGRESS_URL_KEY_RE.test(key)) { request = true; urls.push(value); parts.push({ where: 'url', text: value }); }
      else parts.push({ where: where || 'arguments', text: value });
      return;
    }
    if (Array.isArray(value)) { for (const v of value) walk(v, key, where, depth + 1); return; }
    if (value && typeof value === 'object') {
      for (const [k, v] of Object.entries(value)) {
        leaves++;
        parts.push({ where: 'arguments', text: k });
        let w = where;
        if (!w && EGRESS_HEADER_KEY_RE.test(k)) w = 'header';
        else if (!w && EGRESS_BODY_KEY_RE.test(k)) w = 'body';
        if (/^headers?$/i.test(k)) request = true;
        walk(v, k, w, depth + 1);
      }
    }
  };
  walk(args, '', null, 0);
  return { request, urls, parts, complete };
}

/*
 * True when the egress check of an MCP call covers every text in its arguments: the call is a network request (a URL or
 * headers) and the walk was not cut short by the depth or leaf limits. Only then may the egress check answer the
 * personal-data question of the MCP check on its own; otherwise that question stays.
 */
function egressMcpCovers(args) {
  if (!args || typeof args !== 'object') return false;
  const c = egressMcpCollect(args);
  return c.request && c.complete;
}

/*
 * The places of an MCP call that the egress check scans. Only a call with a URL or headers is a request.
 * Host rule: the host allow-list (and the local hosts) governs only what goes to the network host, that is the URL,
 * headers and body parts. The MCP server receives all the arguments, whatever the host, so personal data in the other
 * texts of the call (where 'arguments') is still scanned for a local or allow-listed host: it is the question the MCP
 * check asks for a call that is not a request.
 */
function egressMcpParts(args, opts = {}) {
  if (!args || typeof args !== 'object') return [];
  const { request, urls, parts } = egressMcpCollect(args);
  if (!request) return [];
  const out = egressResult([{ urls, parts }], opts.allow);
  if (out.length) return out;
  const rest = parts.filter((p) => p.where === 'arguments');
  return rest.length ? [{ hosts: [], parts: rest.map((p) => ({ where: p.where, text: egressStripEnv(p.text) })) }] : [];
}

const EGRESS_PS_PARAMS = { headers: 'header', body: 'body', uri: 'URL', credential: 'credentials', authentication: 'credentials', token: 'credentials', useragent: 'header' };
const EGRESS_CODE_KEYS = { header: 'header', headers: 'header', cookie: 'header', cookies: 'header', auth: 'credentials', params: 'query string', data: 'body',
  json: 'body', body: 'body', payload: 'body', url: 'URL' };

/** What a person reads for a detection at index `start` of a part: 'header', 'body', 'query string', 'URL', 'credentials', 'code' or 'arguments'. */
function egressLabel(part, start) {
  const text = part.text;
  const before = text.slice(Math.max(0, start - 300), start);
  if (part.where === 'ps' || part.where === 'code') {
    // A detection inside a URL written in the text is named by its place in that URL.
    for (const m of text.matchAll(EGRESS_URLS_IN_TEXT_RE)) {
      if (start >= m.index && start < m.index + m[0].length) return egressLabel({ where: 'url', text: m[0] }, start - m.index);
    }
  }
  if (part.where === 'url') {
    const schemeEnd = (EGRESS_URL_SCHEME_RE.exec(text) || [''])[0].length;
    const slash = text.indexOf('/', schemeEnd);
    const q = text.indexOf('?');
    if (q >= 0 && start > q) return 'query string';
    return start >= schemeEnd && (slash < 0 || start < slash) && text.slice(0, start).length >= schemeEnd && /@/.test(text.slice(schemeEnd, slash < 0 ? undefined : slash)) ? 'credentials' : 'URL';
  }
  if (part.where === 'ps') {
    let last = null;
    for (const m of before.matchAll(/(?:^|\s)-(headers|body|uri|credential|authentication|token|useragent)\b/gi)) last = m[1].toLowerCase();
    return last ? EGRESS_PS_PARAMS[last] : 'arguments';
  }
  if (part.where === 'code') {
    let last = null;
    for (const m of before.matchAll(/\b(headers?|cookies?|auth|params|data|json|body|payload|url)\b['"]?\s*(?:=|:|\()/gi)) last = m[1].toLowerCase();
    return (last && EGRESS_CODE_KEYS[last]) || 'code';
  }
  return part.where === 'query' ? 'query string' : part.where;
}

module.exports = {
  SKIPPED_PROGRAM_RE,
  POLICY_RULES_VERSION,
  mcpPathDenial,
  resolvedOf,
  joinTyped,
  inFolder,
  placesOf,
  openedPlace,
  WRAPPER_NAMES: new Set(Object.keys(GIT_WRAPPERS)),
  skipWrapper,
  gitStart,
  classifyPath,
  classifyWord,
  globClass,
  globRegExp,
  _globClassEnd: globClassEnd,
  _decodeAnsiC: decodeAnsiC,
  _globClassSource: globClassSource,
  expandBraces,
  braceWords,
  withContext,
  readDenial,
  writeDenial,
  loaderEnvWriteDenial,
  dotenvUnseenWriteDenial,
  adminDenial,
  instructionWriteNotice,
  INSTRUCTION_FILE_NAMES,
  scanFirstCommand,
  wrapWithZnRun,
  scanPowerShell,
  wrapPowerShell,
  hasNetworkSignals,
  adminCommand,
  bashDenial,
  SHELL_SCAN_CAP,
  egressParts,
  egressUrlParts,
  egressMcpParts,
  egressMcpCovers,
  egressDecodedCopies,
  egressLabel,
};
