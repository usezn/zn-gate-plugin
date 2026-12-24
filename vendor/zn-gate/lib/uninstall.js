'use strict';

/**
 * zn-gate uninstall: take zn-gate out of this computer in one step.
 *
 * It finds what is set up with the same code that `zn-gate check`, `zn hooks`
 * and `zn-gate init` use, prints the plan, and (only for a person in a
 * terminal, exactly like `zn hooks install`) removes it:
 *   - the zn-gate plugin of Claude Code;
 *   - zn's hooks of every agent, for your user and for the current project;
 *   - zn's hooks in the other projects recorded by `zn hooks install --project` (see lib/project-registry.js);
 *   - MCP servers wrapped by `zn-gate init --wrap-mcp` (the saved copy is put back);
 *   - the vault, only after a second, separate confirmation (default no).
 * .env files that `zn env shadow` filled with markers are never edited: the
 * values live in the vault, and `zn env unshadow` is what puts them back.
 * It ends with `zn-gate check`.
 *
 * `--dry-run` prints the plan and changes nothing.
 */

const fs = require('fs');
const path = require('path');

const USAGE = 'usage: zn-gate uninstall [--dry-run]';
const PLUGIN_ID = 'zn-gate@usezn';

function out(io, line) { io.stdout.write(line + '\n'); }

/* What is in one agent's project hooks file: { state: 'ours', file } (zn's hooks are there), { state: 'none' } (zn
   knows there are none: no file, or a file without zn's hooks) or { state: 'unknown', why } (the file is there but
   zn cannot tell: it cannot be read, is not a plain file, or is not valid JSON). Reuses the detection of zn-gate check. */
function inspectProjectHooks(spec, cwd, userFile) {
  const chk = require('./check')._internal;
  const file = spec.project(cwd);
  if (path.resolve(file) === path.resolve(userFile)) return { state: 'none' };
  let text = '';
  try {
    if (!fs.lstatSync(file).isFile()) return { state: 'unknown', why: file + ' is not a plain file' };
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return { state: 'none' };
    return { state: 'unknown', why: file + ' cannot be read (' + ((err && err.code) || 'error') + ')' };
  }
  if (spec.id === 'opencode') return require('./agents/opencode').isOurs(file) ? { state: 'ours', file } : { state: 'none' };
  if (!text.trim()) return { state: 'none' };
  let tree = null;
  try { tree = JSON.parse(text.replace(/^\uFEFF/, '')); } catch (_) { return { state: 'unknown', why: file + ' is not valid JSON' }; }
  return chk.hookEntries(tree, spec.id).some((e) => chk.parseCommand(e.command, spec.id)) ? { state: 'ours', file } : { state: 'none' };
}

/* Where zn's hooks sit in one agent's project folder, or null. */
function projectHooks(spec, cwd, userFile) {
  const r = inspectProjectHooks(spec, cwd, userFile);
  return r.state === 'ours' ? r.file : null;
}

/* The projects recorded by `zn hooks install --project`, other than the current folder: those that still hold zn's
   hooks (to clean), those whose folder is gone (reported), those that cannot be inspected (reported, kept in the list,
   and they make uninstall exit 1), and the entries with nothing left to do (forgotten). Only a confirmed absence is
   ever forgotten: a folder or file that zn cannot look at (no permission, damaged file) may still hold zn's hooks. */
function recordedProjects(opts) {
  const { getAdapter } = require('./agents');
  const zc = require('./check');
  const registry = require('./project-registry');
  const here = path.resolve(opts.cwd);
  const found = { others: [], unreachable: [], unchecked: [], forget: [] };
  for (const e of registry.list({ home: opts.home, env: opts.env })) {
    const spec = zc.AGENTS.find((a) => a.id === e.agent);
    if (!spec) { found.forget.push(e); continue; }
    if (path.resolve(e.dir) === here) continue; // the current folder is handled with the user's hooks
    let isDir = false;
    try { isDir = fs.statSync(e.dir).isDirectory(); } catch (err) {
      // Only "not there" means gone. EACCES on a parent folder and the like say nothing about the folder itself.
      if (!err || (err.code !== 'ENOENT' && err.code !== 'ENOTDIR')) {
        found.unchecked.push({ ...e, name: spec.name, why: 'the folder cannot be checked (' + ((err && err.code) || 'error') + ')' });
        continue;
      }
    }
    if (!isDir) { found.unreachable.push({ ...e, name: spec.name, why: 'the folder does not exist any more' }); continue; }
    let r;
    try { r = inspectProjectHooks(spec, e.dir, spec.file(getAdapter(e.agent), { home: opts.home, env: opts.env })); } catch (err) {
      r = { state: 'unknown', why: 'zn could not look for its hooks there (' + ((err && err.message) || 'error') + ')' };
    }
    if (r.state === 'ours') found.others.push({ ...e, name: spec.name, file: r.file });
    else if (r.state === 'unknown') found.unchecked.push({ ...e, name: spec.name, why: r.why });
    else found.forget.push(e);
  }
  return found;
}

/* .env style files of the project folder that hold zn markers (names only). */
function shadowedFiles(cwd) {
  const found = [];
  let names = [];
  try { names = fs.readdirSync(cwd); } catch (_) { return found; }
  for (const n of names) {
    if (!/^\.env(\..+)?$/.test(n)) continue;
    const f = path.join(cwd, n);
    try {
      if (!fs.lstatSync(f).isFile() || fs.statSync(f).size > 1024 * 1024) continue;
      if (/__ZN_[A-Z0-9_]+__/.test(fs.readFileSync(f, 'utf8'))) found.push(f);
    } catch (_) { /* unreadable: skip */ }
  }
  return found;
}

/* MCP configs with servers wrapped by `zn-gate init --wrap-mcp`, and the saved copy to put back. */
function wrappedConfigs(envList) {
  const init = require('./init');
  const list = [];
  for (const e of init.scanEnvironments(envList || null)) {
    if (!e.exists) continue;
    // zn's own "secrets" server also names zn-gate; only a server wrapped with `shield` counts.
    const wrapped = e.servers.filter((s) => s.shielded && !s.error && /\bshield\b/.test([s.command || '', ...(s.args || [])].join(' ')));
    if (!wrapped.length) continue;
    // Same pick and same safety checks as the restore itself (init.latestBackup / resolveConfig):
    // the file named in the plan is the file that is put back; an unsafe config is not offered.
    const unsafe = init.resolveConfig(e.filePath, e.scope).reason || null;
    const backup = unsafe ? null : init.latestBackup(e.filePath, e.scope);
    list.push({ env: e, name: e.name, file: e.filePath, servers: wrapped.length, backup, unsafe });
  }
  return list;
}

/**
 * What is set up: {agents, wrapped, shadowed, vault}. Read only.
 * opts: home, env, cwd, envList (tests).
 */
async function plan(opts = {}) {
  const home = opts.home || require('os').homedir();
  const env = opts.env || process.env;
  const cwd = opts.cwd || process.cwd();
  const zc = require('./check');
  const { getAdapter } = require('./agents');
  // Setup only: nothing is run, and the Node.js version the plugin needs is not asked here.
  const res = await zc.check({ home, env, cwd, live: false, pluginNode: { ok: true, unknown: false } });
  const agents = [];
  for (const r of res.results) {
    const spec = zc.AGENTS.find((a) => a.id === r.id);
    const userFile = spec.file(getAdapter(r.id), { home, env });
    const a = { id: r.id, name: r.name, userHooks: null, projectHooks: null, plugin: null };
    if (r.via === 'hooks' || r.via === 'both') a.userHooks = userFile;
    // The OpenCode plugin is removed only when it is zn's own (the file starts with zn's mark).
    if (r.id === 'opencode' && a.userHooks && !getAdapter('opencode').isOurs(userFile)) a.userHooks = null;
    if (r.id === 'claude-code') {
      const p = zc._internal.claudePlugin(home, env);
      if (p.root) a.plugin = p.root;
    }
    a.projectHooks = projectHooks(spec, cwd, userFile);
    if (a.userHooks || a.projectHooks || a.plugin) agents.push(a);
  }
  // Launcher scripts that zn wrote for hooks: listed for every agent, also when its hooks are already gone.
  const launcher = require('./agents/launcher');
  const launchers = [];
  for (const id of launcher.LAUNCHER_AGENTS) {
    const file = launcher.launcherFile(id, { home, env });
    if (!launcher.isOurLauncher(file)) continue;
    // A launcher that some hooks file of the user still names stays unless those hooks are removed in this run.
    const listed = agents.some((x) => x.id === id && x.userHooks);
    const spec = zc.AGENTS.find((x) => x.id === id);
    let named = false;
    try { named = fs.readFileSync(spec.file(getAdapter(id), { home, env }), 'utf8').includes(path.basename(file)); } catch (_) { /* no file */ }
    if (named && !listed) continue;
    launchers.push({ id, file });
  }
  const vaultOpts = env.ZN_HOME ? { home: env.ZN_HOME } : (opts.home ? { home: path.join(home, '.zn') } : {});
  const store = require('./vault/store');
  const purge = require('./vault/purge');
  const found = purge.targets(vaultOpts);
  const recorded = recordedProjects({ home, env, cwd });
  return {
    agents,
    otherProjects: recorded.others,
    unreachable: recorded.unreachable,
    unchecked: recorded.unchecked,
    forget: recorded.forget,
    wrapped: wrappedConfigs(opts.envList),
    shadowed: shadowedFiles(cwd),
    canary: canaryRecorded(vaultOpts, opts, home),
    vault: { exists: found.files.length > 0, home: store.paths(vaultOpts).home, lines: purge.describe(found, vaultOpts) },
    vaultOpts,
    launchers,
  };
}

/* Whether a canary credentials record exists. Uninstall leaves it (and its file) alone: `canary remove` needs the program. */
function canaryRecorded(vaultOpts, opts, home) {
  try {
    const canary = require('./canary');
    const reg = canary.readRegistry(opts.home ? canary.dirFor(home) : canary.dirFor());
    return { exists: reg !== null };
  } catch (_) { return { exists: false }; }
}

function isEmpty(p) {
  return !p.agents.length && !(p.otherProjects || []).length && !(p.unreachable || []).length && !(p.unchecked || []).length && !p.wrapped.length && !p.launchers.length && !p.vault.exists && !p.shadowed.length && !(p.canary && p.canary.exists);
}

function printPlan(p, io) {
  out(io, '');
  out(io, 'zn-gate uninstall: what zn-gate set up on this computer');
  out(io, '');
  if (isEmpty(p)) {
    out(io, 'Nothing from zn-gate was found for your user or this folder.');
    return;
  }
  if (p.agents.length || (p.otherProjects || []).length || p.wrapped.length || p.launchers.length) out(io, 'Will be removed:');
  for (const a of p.agents) {
    out(io, '  ' + a.name);
    if (a.plugin) out(io, '    - the zn-gate plugin (' + a.plugin + ')');
    if (a.id === 'opencode') {
      if (a.userHooks) out(io, '    - zn\'s plugin for your user: ' + a.userHooks);
      if (a.projectHooks) out(io, '    - zn\'s plugin for this project: ' + a.projectHooks);
      continue;
    }
    if (a.userHooks) out(io, '    - zn\'s hooks for your user (and its "secrets" MCP server, if listed): ' + a.userHooks);
    if (a.projectHooks) out(io, '    - zn\'s hooks for this project: ' + a.projectHooks);
  }
  if ((p.otherProjects || []).length) {
    out(io, '  zn\'s hooks in other projects (recorded when `zn hooks install --project` was run there)');
    for (const o of p.otherProjects || []) out(io, '    - ' + o.name + ', project ' + o.dir + ': ' + o.file);
  }
  if (p.launchers.length) {
    out(io, '  zn\'s hook launcher scripts (and their folder, if it ends up empty)');
    for (const l of p.launchers) out(io, '    - ' + l.file);
  }
  if (p.wrapped.length) {
    out(io, '  MCP servers wrapped by zn-gate init --wrap-mcp');
    for (const w of p.wrapped) {
      out(io, '    - ' + w.name + ' (' + w.servers + ' wrapped): ' + (w.backup
        ? w.file + ' goes back to the copy saved before wrapping (' + w.backup + '); changes made to that file since are lost'
        : w.file + (w.unsafe ? ' cannot be restored safely (' + w.unsafe + '), so it is left as it is' : ' has no saved copy, so it is left as it is') + ': remove the "zn-gate shield" wrapping by hand'));
    }
  }
  if ((p.unreachable || []).length || (p.unchecked || []).length) {
    out(io, 'Cannot be cleaned (do this yourself if the folder still has zn hooks):');
    for (const u of [...(p.unreachable || []), ...(p.unchecked || [])]) out(io, '  - could not clean: ' + u.dir + ' (' + u.name + '): ' + u.why + '. ' + manualProject(u.agent));
  }
  if (p.vault.exists) {
    out(io, 'Asked separately at the end (default no):');
    out(io, '  The vault in ' + p.vault.home + ': your stored secrets. Deleting it cannot be undone.');
    out(io, '  If you say yes, all of this is deleted:');
    for (const l of p.vault.lines) out(io, '    - ' + l);
  }
  if (p.canary && p.canary.exists) {
    out(io, 'Not removed by uninstall:');
    out(io, '  - the canary credentials file and its record. Run `zn-gate canary remove` first (it needs zn-gate), or the file stays where it is.');
  }
  if (p.shadowed.length) {
    out(io, 'Left alone:');
    for (const f of p.shadowed) out(io, '  - ' + f + ' holds zn markers instead of values. The values are in the vault; run `zn env unshadow` first if you want them back in the file.');
  }
}

/* The manual way to clean one project, while zn-gate is still installed. */
function manualProject(agent) {
  return 'To clean it, open a terminal in that folder and run `zn hooks uninstall ' + agent + ' --project`.';
}

/* Where each agent keeps zn's hooks inside a project folder (relative names), for the notice about older installs. */
function projectHookNames() {
  const names = [];
  for (const spec of require('./check').AGENTS) {
    if (spec.id === 'zcode') continue; // ZCode runs no project hooks
    try {
      const rel = path.relative(path.resolve('p'), spec.project(path.resolve('p'))).split(path.sep).join('/');
      if (rel && !rel.startsWith('..') && !names.includes(rel)) names.push(rel);
    } catch (_) { /* no project file for this agent */ }
  }
  return names;
}

function pluginStep(io) {
  const ig = require('./init-guide')._internal;
  const claude = io.claude !== undefined ? io.claude : ig.findProgram('claude', io.env);
  return claude
    ? { run: [claude, ['plugin', 'uninstall', PLUGIN_ID]], manual: 'claude plugin uninstall ' + PLUGIN_ID, exec: ig.runStep }
    : { run: null, manual: 'in Claude Code, type /plugin uninstall ' + PLUGIN_ID, exec: ig.runStep };
}

async function removeVault(p, io) {
  const daemon = require('./vault/daemon');
  const policy = require('./team/policy');
  const o = p.vaultOpts;
  if (policy.onTeamMachine(o)) {
    out(io, 'The vault was kept: this computer belongs to a zn Team organization and its controls are kept inside the vault. Ask your administrator.');
    return 'failed';
  }
  if (await daemon.isRunning(o)) {
    out(io, 'The vault was kept: it is unlocked. Run `zn lock`, then `zn-gate uninstall` again.');
    return 'failed';
  }
  // Files first, the key last: if a file cannot be removed, the key stays and what is left still opens.
  // Every backup, token map and session file goes too, and a second look checks that none is left.
  const purge = require('./vault/purge');
  const r = await purge.removeAll(o);
  if (r.left.length) {
    out(io, 'The vault was not fully deleted. These files could not be removed:');
    for (const f of r.left) out(io, '  - ' + f);
    out(io, 'The vault key in your system keychain was kept, so what is left of the vault can still be opened. Delete those files by hand (or fix their permissions) and run `zn-gate uninstall` again.');
    return 'failed';
  }
  const problem = purge.keyProblem(r);
  if (problem) {
    out(io, 'The vault files are gone, but ' + problem.charAt(0).toLowerCase() + problem.slice(1));
    return 'failed';
  }
  out(io, 'Vault deleted.');
  const note = purge.keyNote(r);
  if (note) out(io, note);
  return true;
}

/**
 * Returns the exit code. io: stdin, stdout, stderr, env, cwd, home, confirm(question), human,
 * claude (path or null), run(step, env), envList (tests).
 */
async function run(args, io) {
  let dryRun = false;
  const deps = require('./deps');
  for (const a of args) {
    if (a === '--dry-run') dryRun = true;
    else throw deps.znError('ZN_USAGE', (a.startsWith('-') ? 'unknown option ' + a.slice(0, 40).replace(/[^\x20-\x7e]/g, '?') : 'unexpected argument') + '. ' + USAGE);
  }
  process.env.ZN_STATS = 'off';
  const p = await plan({ home: io.home, env: io.env, cwd: io.cwd, envList: io.envList });
  printPlan(p, io);
  if (isEmpty(p)) return 0;
  if (dryRun) { out(io, ''); out(io, 'This was a dry run: nothing was changed.'); return 0; }
  out(io, '');
  // Same rule as `zn hooks install`: a person at a terminal, never an agent or a script.
  const tty = require('./broker/tty');
  if (!io.human) tty.requireHuman('zn-gate uninstall', io);
  let failed = 0;
  const ask = io.confirm || ((q) => tty.confirm(q, { stdin: io.stdin, stderr: io.stderr }));
  const forgetProjects = (list) => {
    const registry = require('./project-registry');
    for (const e of list) registry.remove(e.dir, e.agent, { home: io.home, env: io.env });
  };
  // A project zn could not inspect may still hold its hooks: it stays recorded and uninstall exits 1.
  const unchecked = p.unchecked || [];
  const uncleaned = p.unreachable.concat(unchecked);
  failed += unchecked.length;
  if (p.agents.length || (p.otherProjects || []).length || p.wrapped.length || p.launchers.length) {
    if (!(await ask('Remove what is listed above?'))) { out(io, 'Nothing was changed.'); return 1; }
    // Wrapped MCP first: putting a saved copy back must not undo the hook removal that follows.
    const withBackup = p.wrapped.filter((w) => w.backup);
    if (withBackup.length) {
      const r = require('./init').configureEnvironments({ revert: true, envList: withBackup.map((w) => w.env) });
      for (const act of r.actions) {
        out(io, '  ' + act.env + ': ' + (act.status === 'reverted' ? 'put back from ' + act.from : act.status));
        if (act.status !== 'reverted') failed++;
      }
    }
    const { getAdapter } = require('./agents');
    // Agents whose hooks (user or project) could not be removed: their launcher stays, a hook may still call it.
    const failedHooks = new Set();
    for (const a of p.agents) {
      const adapter = getAdapter(a.id);
      for (const scope of ['user', 'project']) {
        if (!(scope === 'user' ? a.userHooks : a.projectHooks)) continue;
        try {
          const rep = adapter.uninstall({ scope, projectDir: io.cwd, home: io.home, env: io.env, mcp: true, removeLauncher: false });
          out(io, '  ' + a.name + ': removed zn\'s hooks (' + scope + ') in ' + rep.settings + (rep.backup ? ' (copy saved: ' + rep.backup + ')' : ''));
          if (scope === 'project') forgetProjects([{ dir: io.cwd, agent: a.id }]);
        } catch (err) {
          out(io, '  ' + a.name + ': could not remove the ' + scope + ' hooks: ' + (err && err.message ? err.message : err));
          failed++;
          failedHooks.add(a.id);
        }
      }
      if (a.plugin) {
        const s = pluginStep(io);
        if (!s.run) { out(io, '  ' + a.name + ': do this yourself: ' + s.manual); failed++; }
        else if ((io.run || s.exec)(s, io.env)) out(io, '  ' + a.name + ': plugin removed');
        else { out(io, '  ' + a.name + ': the plugin was not removed. Run it yourself: ' + s.manual); failed++; }
      }
    }
    // Other projects recorded by `zn hooks install --project`: only zn's own entries are removed, as for this folder.
    for (const o of p.otherProjects || []) {
      try {
        const rep = getAdapter(o.agent).uninstall({ scope: 'project', projectDir: o.dir, home: io.home, env: io.env, mcp: true, removeLauncher: false });
        out(io, '  ' + o.name + ': removed zn\'s hooks (project ' + o.dir + ') in ' + rep.settings + (rep.backup ? ' (copy saved: ' + rep.backup + ')' : ''));
        forgetProjects([o]);
      } catch (err) {
        out(io, '  could not clean: ' + o.dir + ' (' + o.name + '): ' + (err && err.message ? err.message : err) + '. ' + manualProject(o.agent));
        uncleaned.push({ dir: o.dir, agent: o.agent, name: o.name });
        failed++;
      }
    }
    // Launcher scripts last, once the hooks that call them are gone. One whose hooks could not be removed stays, and so
    // does one that a hooks file (the user's, or this folder's) still names. The hooks zn writes into a project call
    // `zn` from the PATH, not this script, so the other projects do not need it.
    const launcher = require('./agents/launcher');
    const { AGENTS } = require('./check');
    for (const l of p.launchers) {
      const spec = AGENTS.find((x) => x.id === l.id);
      const base = path.basename(l.file);
      // Three answers: true (names the launcher), false (does not: the file is absent or has no mention) and null (cannot
      // tell: any other read error). Only a clear false lets the launcher go; null keeps it (fail closed).
      // ENOTDIR (a folder on the path is really a file) means "does not exist" only when the parent is confirmed not to be
      // a folder; if that cannot be confirmed either, it stays "cannot tell".
      const notAFolder = (f) => {
        try { return !fs.statSync(path.dirname(f)).isDirectory(); } catch (_) { return false; }
      };
      const names = (f) => {
        try { return fs.readFileSync(f, 'utf8').includes(base); } catch (e) {
          if (e && e.code === 'ENOENT') return false;
          if (e && e.code === 'ENOTDIR' && notAFolder(f)) return false;
          return null;
        }
      };
      let keep = failedHooks.has(l.id);
      let why = 'a hooks file may still use it';
      if (!keep && spec) {
        // Every AGENTS entry has file() and project(); a missing or failing one keeps the launcher (fail safe).
        let files;
        try {
          files = [spec.file(getAdapter(l.id), { home: io.home, env: io.env }), spec.project(io.cwd)];
        } catch (_) {
          files = null;
        }
        if (!files) { keep = true; files = []; }
        if (l.id === 'claude-code') {
          const profiles = claudeProfileSettings(io.home);
          files.push(...profiles.files);
          if (profiles.unknown) { keep = true; why = 'a Claude Code profile could not be checked'; }
        }
        if (!keep) {
          const answers = files.map(names);
          if (answers.includes(null)) { keep = true; why = 'a hooks file could not be read'; }
          else keep = answers.includes(true);
        }
      }
      // The Claude Code launcher is shared by every profile (every CLAUDE_CONFIG_DIR). With a profile folder set, zn
      // cannot see the other profiles, so it keeps the launcher rather than break their hooks.
      if (!keep && l.id === 'claude-code' && io.env && io.env.CLAUDE_CONFIG_DIR) {
        keep = true;
        why = 'other Claude Code profiles may still use it';
      }
      if (keep) {
        out(io, '  launcher script kept (' + why + '): ' + l.file + '. Once nothing uses it, delete that file yourself.');
        continue;
      }
      launcher.removeLauncher(l.id, { home: io.home, env: io.env });
      if (fs.existsSync(l.file)) { out(io, '  launcher script not removed: ' + l.file); failed++; }
      else out(io, '  launcher script removed: ' + l.file);
    }
    // Look again: a config wrapped twice, or one with no saved copy, is still wrapped.
    const still = wrappedConfigs(io.envList);
    if (still.length) {
      out(io, '');
      out(io, 'Still wrapped by zn-gate shield (do this yourself):');
      for (const w of still) out(io, '  - ' + w.name + ' (' + w.servers + ' server' + (w.servers === 1 ? '' : 's') + ') in ' + w.file + ': open the file and put the original command of each server back in place of the zn-gate shield wrapper.');
      failed++;
    }
  }
  if (p.vault.exists) {
    out(io, '');
    out(io, 'Your vault still holds your secrets (' + p.vault.home + ').' + (p.shadowed.length ? ' The .env files with markers need it.' : ''));
    out(io, 'If you answer yes, all of this is deleted for good:');
    for (const l of p.vault.lines) out(io, '  - ' + l);
    if (await ask('Delete the vault too? Every secret in it is lost for good.')) { if ((await removeVault(p, io)) === 'failed') failed++; }
    else out(io, 'The vault was kept.');
  }
  // Entries with nothing left to clean are dropped from zn's list of projects without a question of their own: hooks
  // confirmed gone, a folder confirmed gone (ENOENT/ENOTDIR only), an agent zn does not know. That is bookkeeping, it
  // removes nothing from any project, and a person who answered no above has already returned. A project zn could not
  // inspect is never in these lists: it stays recorded.
  forgetProjects(p.forget);
  forgetProjects(p.unreachable);
  out(io, '');
  const zc = require('./check');
  zc.report(await zc.check({ home: io.home, env: io.env, cwd: io.cwd }), (s) => io.stdout.write(s));
  out(io, '');
  if (uncleaned.length) {
    out(io, 'Projects that could not be cleaned (their hooks stay and, once zn-gate is removed, block every tool call of the agent there):');
    for (const u of uncleaned) out(io, '  - could not clean: ' + u.dir + ' (' + u.name + '). ' + manualProject(u.agent));
  }
  // zn only knows the projects it recorded. Earlier installs left no record: say how to find them, before the program goes.
  out(io, 'Projects where you ran `zn hooks install <agent> --project` before zn recorded them are not known to zn, and zn-gate did not look for them. Their hooks are still in the project folder and, once zn-gate is removed, block every tool call of the agent there. Before the last step below, open a terminal in each such project and run `zn hooks uninstall <agent> --project` (the files to look for: ' + projectHookNames().join(', ') + ').');
  if (failed) out(io, 'Not everything was removed: ' + failed + (failed === 1 ? ' step' : ' steps') + ' did not finish (see above). Exit code 1.');
  out(io, 'Last step, to remove the program itself: npm uninstall -g zn-gate');
  return failed ? 1 : 0;
}


/* The settings files of the Claude Code profiles in the home folder: ~/.claude and every ~/.claude* folder (for
   example one per CLAUDE_CONFIG_DIR). Only folders are profiles: ~/.claude.json and its backups are plain files that
   Claude Code keeps next to them. A link to a folder is a profile; a link that cannot be followed is not known to be
   anything, so (like a home folder that cannot be listed) it makes `unknown` true: the caller must not assume there are
   no other profiles. */
function claudeProfileSettings(home) {
  const files = [];
  let entries;
  try { entries = fs.readdirSync(home, { withFileTypes: true }); } catch (_) { return { files, unknown: true }; }
  let unknown = false;
  for (const e of entries) {
    const n = e.name;
    if (!/^\.claude/.test(n)) continue;
    let isDir = e.isDirectory();
    if (!isDir && !e.isFile()) {
      // A link (or an entry whose type the listing did not give): follow it to see what it is.
      try { isDir = fs.statSync(path.join(home, n)).isDirectory(); } catch (_) { unknown = true; continue; }
    }
    if (isDir) files.push(path.join(home, n, 'settings.json'));
  }
  return { files, unknown };
}

module.exports = { run, plan, printPlan, USAGE };
