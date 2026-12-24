'use strict';
/**
 * zn Team operations of the vault daemon.
 *
 * The install token, the organization's pinned public key and the last
 * accepted policy live in the encrypted vault (secrets.team), so only an
 * unlocked daemon can fetch the policy or upload the audit log, the token
 * never leaves this process, and editing or deleting files under ~/.zn does
 * not remove the organization's restrictions. ~/.zn/team.json and
 * ~/.zn/org-policy.json are readable copies, without the token, for the
 * hooks and `zn team status`.
 *
 * Joining and leaving are confirmed on the daemon's own channel: an agent
 * that runs `zn team join <token>` could otherwise send this machine's audit
 * records to an organization of its choosing, and `zn team leave` would drop
 * the organization's restrictions.
 */

const crypto = require('crypto');
const policy = require('./policy');
const audit = require('../vault/audit');
const { effective, approvalKey, detectorsOf } = require('./effective');
const changes = require('./changes');
const { createApi, checkBase } = require('./api');
const { uploadPending } = require('./upload');
const { syncOutcome } = require('./sync-outcome');
const statusReport = require('./status-report');
const { CODES, znError } = require('../errors');
const messages = require('../messages');
const { INVISIBLE_ANY_RE } = require('../vault/confirm');

const VERSION = require('../../package.json').version;
const DEFAULT_API = 'https://api.usezn.com';
const JOIN_TOKEN_RE = /^znj_[A-Za-z0-9]{32,64}$/;
const AGENT_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
const ALERT_EVERY_MS = 6 * 3600 * 1000; // a sync that keeps failing leaves one local alert every 6 hours
const REVOCATION_GIVE_UP_MS = 30 * 24 * 3600 * 1000; // a revocation the server never confirms is dropped after 30 days
const MAX_PENDING_REVOCATIONS = 8;
const STATUS_UNSUPPORTED_RETRY_MS = 24 * 3600 * 1000; // a server without the status endpoint is asked again after a day (or with a new zn-gate version)
// What the status report holds, in the words of the join dialog and of the one-time acceptance.
const STATUS_REPORT_TEXT = 'zn-gate version, OS, the version and state of the organization policy (active, expired, refused or none), and which agents have zn hooks (ok, stale or broken). No paths, no names. Sent after each sync, every 15 minutes while the vault is unlocked.';

const osName = () => (['linux', 'darwin', 'win32'].includes(process.platform) ? process.platform : 'other');
/* Text from the server shown in dialogs and in `zn team status`: printable only (same invisible set as the dialogs). */
const printable = (s, max) => (typeof s === 'string' ? Array.from(s.replace(INVISIBLE_ANY_RE, '').trim()).slice(0, max).join('') : null);

function makeTeamOps(ctx) {
  const { state, writeAudit, confirmOutOfBand } = ctx;
  const verifyChain = typeof ctx.verifyChain === 'function' ? ctx.verifyChain : null;
  const fetchImpl = ctx.fetchImpl;
  const isClosed = typeof ctx.isClosed === 'function' ? ctx.isClosed : () => false;
  const files = () => policy.paths(state.opts);

  async function team() {
    const secrets = await state.loadSecrets();
    return secrets.team && typeof secrets.team === 'object' ? secrets.team : null;
  }

  /* Policy state from the copy held in the vault, verified with the pinned key. */
  async function policyState(now) {
    const t = await team();
    if (!t) return { state: 'none', policy: null };
    const held = t.policy && t.policy.envelope;
    if (!held) return { state: 'none', policy: null, org: t.org };
    const v = policy.verifyEnvelope(held, t.pin, { now, org: t.org, allowExpired: true });
    if (!v.ok) return { state: 'invalid', policy: null, org: t.org, error: v.error };
    return {
      state: v.expired ? 'expired' : 'active', clock: v.clock || undefined, policy: v.policy, org: t.org, version: v.policy.version,
      expires_at: v.policy.expires_at, etag: t.policy.etag || null, fetched_at: t.policy.fetched_at || null,
    };
  }

  function apiFor(t) {
    return createApi({ base: t.api_base, token: t.install_token, fetchImpl, userAgent: 'zn-gate/' + VERSION });
  }

  const teamRecord = (t) => ({
    org: t.org, org_name: t.org_name || null, api_base: t.api_base, install_id: t.install_id,
    policy_public_key: t.pin, joined_at: t.joined_at, upload_after_seq: Number.isInteger(t.upload_after_seq) ? t.upload_after_seq : 0,
  });
  /* Options for the readable policy copy: the date it was fetched and what it lifted, as held in the vault. */
  const cacheOpts = (t) => Object.assign({}, state.opts, { now: Date.parse(t.policy.fetched_at) || undefined, change: t.policy.change || undefined });
  const sameJson = (a, b) => { try { return policy.canonicalJson(a) === policy.canonicalJson(b); } catch (err) { return false; } };

  function mirror(t) {
    policy.writeTeam(teamRecord(t), state.opts);
    if (t.policy && t.policy.envelope) policy.writeCache(t.policy.envelope, t.policy.etag || null, cacheOpts(t));
  }

  /* Put back the readable copies (~/.zn/team.json and org-policy.json) from the vault when one was
   * deleted or edited: the hooks read them, and a missing team.json would leave the organization's
   * custom detectors off. Best effort (strict = throw, used by the sync); the vault stays the source of truth.
   * It runs in the serialised section and only while `m` (a membership snapshot) is still the current one, so a
   * request that started before a leave or a join of another organization cannot bring a copy back (false). */
  async function ensureCopies(m, strict) {
    try {
      return await state.serial(async () => {
        const cur = await team();
        if (!sameMembership(cur, m)) return false;
        writeCopies(cur, strict);
        return true;
      });
    } catch (err) {
      if (strict) throw err;
      return false; // best effort: the vault closed meanwhile, nothing to put back
    }
  }

  /* The membership marker in keychain.json (org id, no secret): readable with the vault locked, so the reset,
   * purge and uninstall guards do not depend on the two readable copies. Best effort; healed by writeCopies. */
  function markMembership(org) {
    try {
      const keychain = require('../vault/keychain');
      const m = keychain.readMeta(state.opts);
      if (!m || (m.team_org || null) === (org || null)) return;
      const next = Object.assign({}, m);
      if (org) next.team_org = org; else delete next.team_org;
      keychain.writeMeta(next, state.opts);
    } catch (err) { /* the marker is a second guard, not the source of truth */ }
  }

  function writeCopies(t, strict) {
    markMembership(t.org);
    try {
      const disk = policy.readTeam(state.opts);
      if (!disk || !sameJson(disk, Object.assign({ v: 1 }, teamRecord(t)))) policy.writeTeam(teamRecord(t), state.opts);
      if (t.policy && t.policy.envelope) {
        const c = policy.readCache(state.opts);
        if (!c || !sameJson(c.envelope, t.policy.envelope) || !sameJson(c.change || null, t.policy.change || null)) {
          policy.writeCache(t.policy.envelope, t.policy.etag || null, cacheOpts(t));
        }
      }
    } catch (err) { if (strict) throw err; /* the copies are not the source of truth */ }
  }

  /* Deletes the readable copies, the upload state and the upload lock; returns the paths that are still there. */
  function removeLocalCopies() {
    const f = files();
    return ['teamFile', 'policyFile', 'uploadState', 'uploadLock'].map((k) => f[k]).filter((file) => !policy.removeFile(file));
  }

  /* When the server last said this organization has no active Team subscription (null: it did not, or answered fine since). */
  function inactiveSince(t) {
    const s = t && t.subscription_inactive;
    return s && typeof s === 'object' && typeof s.seen_at === 'string' && Number.isFinite(Date.parse(s.seen_at)) ? printable(s.seen_at, 40) : null;
  }

  /* The last sync result as `zn team status` shows it: printable text only. */
  function lastSyncOf(t) {
    const l = t.last_sync;
    if (!l || typeof l !== 'object') return null;
    return {
      at: typeof l.at === 'string' ? l.at : null, ok: l.ok === true,
      last_ok_at: typeof l.last_ok_at === 'string' ? l.last_ok_at : null,
      problems: Array.isArray(l.problems) ? l.problems.map((p) => printable(String(p), 200)).filter(Boolean) : [],
    };
  }

  /*
   * The status report as `zn team status` shows it: whether it is on, and the exact body and time of the last attempt.
   * It is on only when the person accepted it (the join dialog, or `zn team status-report accept` on a machine that
   * joined before status reports existed); a record without the flag never sends.
   */
  function statusReportView(t) {
    const sr = t.status_report && typeof t.status_report === 'object' ? t.status_report : null;
    const on = Boolean(sr && sr.accepted === true);
    const l = on && sr.last && typeof sr.last === 'object' ? sr.last : null;
    const body = l && statusReport.isAllowedBody(l.body) ? l.body : null;
    return {
      on,
      accepted_at: on ? printable(sr.accepted_at, 40) || null : null,
      via: on && (sr.via === 'join' || sr.via === 'accept') ? sr.via : null,
      last: l ? { at: printable(l.at, 40) || null, ok: l.ok === true, body, error: l.ok === true ? null : printable(l.error, 200) || null, last_ok_at: printable(l.last_ok_at, 40) || null } : null,
      unsupported: Boolean(on && sr.unsupported && Number.isFinite(Date.parse(sr.unsupported.at))),
    };
  }

  /*
   * Send the status report once, after the policy step of a sync. Only for the membership that ran the sync and only
   * with the acceptance flag; never throws and never changes what the sync reports. The last attempt (exact body,
   * time, result) is kept in the vault for `zn team status`. A server without the endpoint (404/405) is asked
   * again after a day or with a new zn-gate version, not at every sync.
   */
  async function sendStatusReport(snap, api) {
    try {
      const cur = await team();
      if (!sameMembership(cur, snap)) return;
      const sr = cur.status_report;
      if (!sr || sr.accepted !== true) return;
      const un = sr.unsupported;
      if (un && un.version === VERSION && Date.now() - Date.parse(un.at) < STATUS_UNSUPPORTED_RETRY_MS) return;
      const st = await policyState();
      let hooks = null;
      try { hooks = (ctx.listHooks || require('../hooks-list').listHooks)({}); } catch (err) { hooks = null; /* no hook information: the report goes without agents */ }
      const body = statusReport.buildStatusBody({ version: VERSION, os: osName(), policyState: st.state, policyVersion: st.version, hooks });
      if (!body || !statusReport.isAllowedBody(body)) return;
      if (isClosed()) return;
      // Consent can be withdrawn (stop, leave, removal) while the body was built: look again right before sending.
      const again = await team();
      if (!sameMembership(again, snap) || !again.status_report || again.status_report.accepted !== true) return;
      const r = await api.reportStatus(body);
      const at = new Date().toISOString();
      await updateTeam((tt) => {
        const prev = tt.status_report && typeof tt.status_report === 'object' ? tt.status_report : null;
        if (!prev || prev.accepted !== true) return; // stopped meanwhile: nothing is written
        const last = { at, ok: r.done === true, body, last_ok_at: r.done === true ? at : (prev.last && prev.last.last_ok_at) || null };
        if (!r.done) last.error = printable(r.error, 200) || 'unknown';
        prev.last = last;
        if (r.unsupported) prev.unsupported = { at, version: VERSION }; else delete prev.unsupported;
      }, snap);
    } catch (err) { /* a status report never fails a sync */ }
  }

  /*
   * One last report before `status-report stop` turns the report off, so the organization has the current state at the
   * moment it goes quiet. The body keeps the closed schema of every other report (no new field or word); a failure
   * never blocks the stop (it is the person's decision). Returns {sent, error}.
   */
  async function sendFinalStatusReport(snap) {
    try {
      const st = await policyState();
      let hooks = null;
      try { hooks = (ctx.listHooks || require('../hooks-list').listHooks)({}); } catch (err) { hooks = null; }
      const body = statusReport.buildStatusBody({ version: VERSION, os: osName(), policyState: st.state, policyVersion: st.version, hooks });
      if (!body || !statusReport.isAllowedBody(body)) return { sent: false, error: 'no report could be built' };
      // The confirmation can take a while: a leave, a rejoin or a withdrawn consent in between means nothing is sent.
      const cur = await team();
      if (!sameMembership(cur, snap) || !cur.status_report || cur.status_report.accepted !== true) return { sent: false, error: 'the membership changed before the report was sent' };
      const r = await apiFor(cur).reportStatus(body);
      return r.done === true ? { sent: true } : { sent: false, error: printable(r.error, 200) || 'unknown' };
    } catch (err) {
      return { sent: false, error: 'the final report could not be sent' };
    }
  }

  /* What a new policy has to beat: the version held and its canonical digest (same version, other content = refused). */
  function heldFloor(p) {
    if (!p) return { minVersion: 0, heldDigest: null, heldExpiresAt: null };
    const pol = p.envelope && p.envelope.policy;
    let heldDigest = typeof p.digest === 'string' ? p.digest : null;
    let heldExpiresAt = null;
    try {
      if (pol && pol.version === p.version) {
        heldDigest = policy.digestOf(pol);
        heldExpiresAt = Date.parse(pol.expires_at);
      }
    } catch (err) { /* keep the stored digest */ }
    return { minVersion: Number(p.version) || 0, heldDigest, heldExpiresAt: Number.isFinite(heldExpiresAt) ? heldExpiresAt : null };
  }

  /*
   * Membership generation. s.teamGen lives in the vault next to s.team but
   * outlives it: joining and leaving each add one, so a sync that started
   * under an earlier membership can never be mistaken for the current one.
   */
  const membership = (t) => ({ org: t.org, install_id: t.install_id, token: t.install_token, gen: Number.isInteger(t.gen) ? t.gen : 0 });
  const sameMembership = (t, m) => !!t && t.org === m.org && t.install_id === m.install_id && t.install_token === m.token &&
    (Number.isInteger(t.gen) ? t.gen : 0) === m.gen;

  /*
   * Runs fn on the team record inside the serialised section; with `snap`, only if the membership is still the one
   * that was snapshotted. Returns false when nothing was applied, else {value: what fn returned}. `after(team, value)`
   * runs in the same section once the vault is saved (the readable copies go there).
   */
  /**
   * recordVersions(tt) -> bool: write the audit record of the policy versions applied while the log could not be
   * written (`tt.unrecorded`), oldest first. False while any is still waiting.
   */
  function recordVersions(tt) {
    const list = Array.isArray(tt.unrecorded) ? tt.unrecorded.filter((n) => Number.isSafeInteger(n) && n > 0) : [];
    while (list.length) {
      try { writeAudit({ mode: 'set', decision: 'allow', reason: 'org_policy_v' + list[0] }); } catch { break; }
      list.shift();
    }
    if (list.length) tt.unrecorded = list; else delete tt.unrecorded;
    return list.length === 0;
  }

  async function updateTeam(fn, snap, after) {
    return state.serial(async () => {
      const s = await state.loadSecrets();
      if (!s.team || (snap && !sameMembership(s.team, snap))) return false;
      const value = fn(s.team);
      await state.saveSecrets();
      if (after) after(s.team, value);
      return { value };
    });
  }

  /* fn runs in the serialised section only while the membership is still the snapshotted one: {stale: true} otherwise. */
  const guardedBy = (snap) => (fn) => state.serial(async () => {
    if (!sameMembership(await team(), snap)) return { stale: true };
    return { value: fn() };
  });

  /*
   * Revocations still to be told to the server. `zn team leave` calls POST /v1/org/install/leave with the
   * installation's own token before it deletes anything. When the server cannot be told (offline, 5xx, 429, an older
   * server without the endpoint), the machine still stops being a member at once; this record (s.pendingRevocations,
   * in the vault) keeps only what the retry needs: the token, the organization, the API base and the time. It is
   * not a membership: no policy, no uploads, no detectors. Each record is retried with its own token only, on every
   * sync, and dropped on 200, on 401 (nothing is left to revoke with that token) or after REVOCATION_GIVE_UP_MS.
   */
  const pendingList = (s) => (Array.isArray(s.pendingRevocations) ? s.pendingRevocations : []);
  const sameRevocation = (a, b) => a.install_id === b.install_id && a.install_token === b.install_token;

  async function askServerToRevoke(rec) {
    try {
      return await createApi({ base: rec.api_base, token: rec.install_token, fetchImpl, userAgent: 'zn-gate/' + VERSION }).leaveInstall();
    } catch (err) {
      return { done: false, error: 'could not ask the server (' + printable(String((err && err.message) || err), 80) + ')' };
    }
  }

  /* Runs fn(list) in the serialised section on the pending list and saves it. */
  function updatePending(fn) {
    return state.serial(async () => {
      const s = await state.loadSecrets();
      const list = pendingList(s).slice();
      const r = fn(list, s);
      if (list.length) s.pendingRevocations = list; else delete s.pendingRevocations;
      await state.saveSecrets();
      return r;
    });
  }

  /* What `zn team status` shows: no token. */
  function revocationsView(s) {
    return pendingList(s).map((r) => ({
      org: printable(r.org, 40), org_name: printable(r.org_name, 100) || null, install_id: printable(r.install_id, 64),
      since: printable(r.since, 40), last_try_at: printable(r.last_try_at, 40) || null,
      last_error: printable(r.last_error, 200) || null, tries: Number.isInteger(r.tries) ? r.tries : 0,
      next_try_at: printable(r.next_try_at, 40) || null,
      give_up_at: Number.isFinite(Date.parse(r.since)) ? new Date(Date.parse(r.since) + REVOCATION_GIVE_UP_MS).toISOString() : null,
    }));
  }

  /* Warning for `zn team status`: pending revocations that were dropped for lack of room (kept for 30 days). Never a token. */
  function droppedView(s) {
    const d = s.revocationsDropped;
    if (!d || !Number.isInteger(d.count) || d.count < 1 || !Number.isFinite(Date.parse(d.last_at)) || Date.now() - Date.parse(d.last_at) > REVOCATION_GIVE_UP_MS) return null;
    return { count: d.count, last_at: printable(d.last_at, 40), last_org: printable(d.last_org, 40) || null, last_install_id: printable(d.last_install_id, 64) || null };
  }

  /*
   * Tell the server about every pending revocation that is due. {tried, done, pending, abandoned}. Network calls
   * are made outside the serialised section. `skip` is a record that was just tried.
   */
  async function retryRevocations(skip) {
    const sum = { tried: 0, done: 0, pending: 0, abandoned: 0 };
    const s0 = await state.loadSecrets();
    for (const rec of pendingList(s0).map((r) => ({ ...r }))) {
      if (isClosed()) break;
      const now = Date.now();
      const since = Date.parse(rec.since);
      if (!Number.isFinite(since) || now - since > REVOCATION_GIVE_UP_MS) {
        await updatePending((list) => {
          const i = list.findIndex((r) => sameRevocation(r, rec));
          if (i >= 0) { list.splice(i, 1); writeAudit({ mode: 'remove', decision: 'error', reason: 'team_revocation_abandoned' }); }
        });
        sum.abandoned += 1;
        continue;
      }
      if ((skip && sameRevocation(skip, rec)) || (Date.parse(rec.next_try_at) > now)) { sum.pending += 1; continue; }
      const r = await askServerToRevoke(rec);
      sum.tried += 1;
      await updatePending((list) => {
        const i = list.findIndex((x) => sameRevocation(x, rec));
        if (i < 0) return;
        if (r.done) {
          list.splice(i, 1);
          writeAudit({ mode: 'remove', decision: 'allow', reason: 'team_revocation_done' });
        } else {
          list[i] = {
            ...list[i], last_try_at: new Date(now).toISOString(), last_error: printable(r.error, 200) || 'unknown', tries: (Number.isInteger(list[i].tries) ? list[i].tries : 0) + 1,
            next_try_at: r.retryAfterSeconds ? new Date(now + r.retryAfterSeconds * 1000).toISOString() : null,
          };
        }
      });
      if (r.done) sum.done += 1; else sum.pending += 1;
    }
    return sum;
  }

  const retrySafe = () => retryRevocations().catch(() => null);
  const worthSaying = (sum) => Boolean(sum && (sum.done || sum.pending || sum.abandoned));

  const ops = {
    /**
     * teamJoin({join_token, api_base, agent}) -> {org, org_name, install_id, api_base}
     * Registers this installation with the organization of the join token.
     */
    async teamJoin(args) {
      const a = args && typeof args === 'object' ? args : {};
      const joinToken = String(a.join_token || '');
      if (!JOIN_TOKEN_RE.test(joinToken)) throw znError(CODES.POLICY_DENIED, messages.TEAM_INVALID_JOIN_TOKEN);
      let base;
      try { base = checkBase(a.api_base || DEFAULT_API); } catch (err) { throw znError(CODES.POLICY_DENIED, 'invalid API address: ' + String(err.message).slice(0, 120)); }
      const agent = a.agent && AGENT_RE.test(String(a.agent)) ? String(a.agent) : undefined;
      const current = await team();
      if (current && current.api_base !== base) throw znError(CODES.POLICY_DENIED, 'this machine is already in organization ' + current.org + '; run `zn team leave` first');
      const host = new URL(base).host;
      const warnings = [];
      if (base !== DEFAULT_API) warnings.push('This is not the zn service (api.usezn.com). Only continue if your organization runs its own server at ' + host + '.');
      const api = createApi({ base, fetchImpl, userAgent: 'zn-gate/' + VERSION });
      // Which organization the token is for, shown in the dialog before anything is shared.
      // The preview does not use up the token; an unusable token stops here, without a dialog.
      // Only against the zn service, and only after the user agreed to the lookup above; another
      // server gets the token only after the user confirms the join.
      if (base === DEFAULT_API) {
        // The token leaves this machine only after the user agrees: ask first, on the vault's own
        // channel (it refuses when there is none), and only then look the organization up.
        await confirmOutOfBand({
          kind: 'team',
          title: 'look up the organization for this join token?',
          warnings: [],
          fields: [
            ['Server', host],
            ['Join token', 'ends in ' + joinToken.slice(-6) + ' (check it against the one your administrator sent you)'],
            ['Sends', 'the join token, to ' + host + ', to find out which organization it is for. This does not use up the token and does not connect this machine.'],
          ],
          footer: 'If you did not just run `zn team join` yourself with a token from your administrator, choose Deny.',
        }, { mode: 'set', reason: 'team_join_lookup' });
      }
      const pv = base === DEFAULT_API ? await api.preview(joinToken) : { ok: false, reason: 'unavailable', detail: 'not checked on a server other than api.usezn.com' };
      if (!pv.ok && (pv.reason === 'invalid' || pv.reason === 'no_subscription')) {
        writeAudit({ mode: 'set', decision: 'deny', reason: 'team_join_failed' });
        throw znError(CODES.POLICY_DENIED, pv.reason === 'invalid' ? messages.TEAM_JOIN_TOKEN_REJECTED
          : messages.teamJoinNoSubscription());
      }
      const previewOrg = pv.ok ? printable(pv.org_name, 100) || null : null;
      const previewBy = pv.ok ? printable(pv.invited_by, 60) || null : null;
      if (!previewOrg) {
        const why = pv.ok ? 'the server sent an empty name' : printable(String(pv.detail || ''), 80);
        warnings.push('Could not check which organization this token is for (' + why + '); its name appears after joining.');
      }
      const orgFields = previewOrg
        ? [['Organization', previewOrg + ' (as reported by ' + host + ')'], ['Invited by', previewBy ? previewBy + ' (their display name)' : 'not shown (no display name set)']]
        : [];
      // Audit records written before joining stay on this machine unless the user asks, in this dialog, to send them too.
      if (current && a.include_history === true && current.upload_history === 'since_join') {
        throw znError(CODES.POLICY_DENIED, 'this machine joined without its earlier audit records, and the audit chain on the server has moved on, so they cannot be added now. Run `zn team leave` and join again with --include-history.');
      }
      const history = a.include_history === true ? 'included' : current ? (current.upload_history || 'all') : 'since_join';
      if (history === 'included') warnings.push('You asked to send the audit records already on this machine too (written before you joined). Choose Deny if you did not ask for that.');
      const shares = history === 'since_join'
        ? 'audit records written from now on: secret names, agents, tools, commands, hosts and decisions. Never secret values. The records already on this machine stay here.'
        : 'audit records, including the ones already on this machine: secret names, agents, tools, commands, hosts and decisions. Never secret values.';
      await confirmOutOfBand({
        kind: 'team',
        title: current
          ? 'reconnect this machine to organization ' + (previewOrg || current.org) + '?'
          : previewOrg ? 'connect this machine to ' + previewOrg + '?' : 'connect this machine to a zn organization?',
        warnings,
        fields: [
          ...orgFields,
          ['Server', host],
          ['Join token', 'ends in ' + joinToken.slice(-6) + ' (check it against the one your administrator sent you)'],
          ['Shares', shares],
          ['Status', STATUS_REPORT_TEXT],
          ['Applies', "the organization's signed policy for secrets (it can restrict; a new host for a secret asks you first)"],
        ],
        footer: 'If you did not just run `zn team join` yourself with a token from your administrator, choose Deny.',
      }, { mode: 'set', reason: 'team_join' });

      // "Since joining": the records up to here never leave this machine. Read before anything is sent, so an unreadable log stops the join cleanly.
      let afterSeq = 0;
      if (history === 'since_join') {
        if (current) {
          afterSeq = Number.isInteger(current.upload_after_seq) ? current.upload_after_seq : 0;
        } else {
          try {
            const last = audit.lastRecord(state.paths.auditFile);
            afterSeq = last ? last.seq : 0;
          } catch (err) {
            throw znError(CODES.POLICY_DENIED, 'join refused: zn could not read the local audit log, so it cannot tell which records came before you joined. This machine was not connected.');
          }
        }
      }

      const secrets = await state.loadSecrets();
      const installId = current ? current.install_id : crypto.randomUUID();
      let res;
      try {
        res = await api.join({ join_token: joinToken, install_id: installId, audit_key: secrets.auditKey, agent, zn_gate_version: VERSION, os: osName() });
      } catch (err) {
        const why = err && err.status ? 'HTTP ' + err.status + (err.body && err.body.error ? ': ' + printable(String(err.body.error), 160) : '') : (err && err.code) || 'network error';
        writeAudit({ mode: 'set', decision: 'deny', reason: 'team_join_failed' });
        // The user can only get a new invitation (rejected token) or fix the connection: say that, with the technical cause on a details line.
        if (err && [401, 403, 404, 410].includes(err.status)) throw znError(CODES.POLICY_DENIED, messages.teamJoinTokenRejected(why));
        if (err && err.status === 402) throw znError(CODES.POLICY_DENIED, messages.teamJoinNoSubscription(why));
        if (err && (err.code === 'ZN_TEAM_NETWORK' || err.code === 'ZN_TEAM_TIMEOUT')) throw znError(CODES.POLICY_DENIED, messages.teamJoinNoNetwork(why));
        throw znError(CODES.POLICY_DENIED, messages.teamJoinFailed(why));
      }
      if (current && res.org !== current.org) throw znError(CODES.POLICY_DENIED, 'the token is for another organization; run `zn team leave` first');
      if (!policy.checkPin(res.policy_public_key)) throw znError(CODES.POLICY_DENIED, messages.TEAM_INVALID_ORG_KEY);
      if (current && current.pin.kid !== res.policy_public_key.kid) throw znError(CODES.POLICY_DENIED, "the organization's signing key changed; run `zn team leave` and join again to accept the new key");
      const orgName = printable(res.org_name, 100) || null;
      // The organization joined must be the one shown in the dialog.
      if (previewOrg && orgName !== previewOrg) {
        writeAudit({ mode: 'set', decision: 'deny', reason: 'team_join_failed' });
        throw znError(CODES.POLICY_DENIED, 'join refused: the server joined a different organization than the one you confirmed; this machine was not connected. Ask your administrator.');
      }
      return state.serial(async () => {
        const s = await state.loadSecrets();
        // The audit record comes first: a refused append leaves the vault as it was.
        writeAudit({ mode: 'set', decision: 'allow', reason: current ? 'team_rejoined' : 'team_joined' });
        s.teamGen = (Number.isInteger(s.teamGen) ? s.teamGen : 0) + 1;
        s.team = {
          gen: s.teamGen,
          org: res.org, org_name: orgName, api_base: base, install_id: installId,
          install_token: res.install_token, pin: res.policy_public_key,
          joined_at: current ? current.joined_at : new Date().toISOString(), revoked_at: null,
          policy: current && current.policy ? current.policy : null,
          // Records up to this sequence number are never uploaded (0: everything may be).
          upload_after_seq: afterSeq,
          upload_history: history,
          // The join dialog listed the status report: that is the consent for it (see ops.teamStatusReport for older joins).
          status_report: { accepted: true, accepted_at: new Date().toISOString(), via: 'join' },
        };
        await state.saveSecrets();
        markMembership(s.team.org);
        mirror(s.team);
        return { org: res.org, org_name: orgName, install_id: installId, api_base: base };
      });
    },

    /**
     * teamLeave() -> {left: org | null, install_id, pending_files: [paths still on disk], revocation?}. Confirmed: it removes
     * the organization's restrictions. The server is told first, with this installation's own token
     * (revocation: {status: 'done', reason} or {status: 'pending', since, error}); the vault entry is then deleted and
     * every local copy is deleted and checked one by one. A revocation the server could not take stays pending in the
     * vault and is retried (see retryRevocations); it never keeps the machine in the organization.
     */
    async teamLeave() {
      const t = await team();
      if (!t) {
        const stuck = removeLocalCopies();
        await retrySafe();
        const s = await state.loadSecrets();
        return pendingList(s).length ? { left: null, pending_files: stuck, revocations: revocationsView(s) } : { left: null, pending_files: stuck };
      }
      await confirmOutOfBand({
        kind: 'team',
        title: 'disconnect this machine from organization ' + t.org + '?',
        warnings: ["The organization's policy stops applying here, and your administrators will see this machine stop reporting."],
        fields: [['Organization', t.org_name ? t.org_name + ' (' + t.org + ')' : t.org]],
        footer: 'If you did not just run `zn team leave` yourself, choose Deny.',
      }, { mode: 'set', reason: 'team_leave' });
      const snap = membership(t);
      const told = await askServerToRevoke({ api_base: t.api_base, install_token: t.install_token });
      const res = await state.serial(async () => {
        const s = await state.loadSecrets();
        if (!s.team) return { left: null, pending_files: removeLocalCopies() };
        if (!sameMembership(s.team, snap)) throw znError(CODES.POLICY_DENIED, 'the organization membership changed while leaving; run `zn team leave` again');
        let revocation = { status: 'done', reason: told.done ? told.reason : null };
        let rec = null;
        let list = null;
        let dropped = [];
        const at = new Date().toISOString();
        if (!told.done) {
          rec = {
            org: t.org, org_name: t.org_name || null, install_id: t.install_id, api_base: t.api_base, install_token: t.install_token,
            since: at, last_try_at: at, last_error: printable(told.error, 200) || 'unknown', tries: 1,
            next_try_at: told.retryAfterSeconds ? new Date(Date.now() + told.retryAfterSeconds * 1000).toISOString() : null,
          };
          list = pendingList(s).filter((r) => !sameRevocation(r, rec));
          list.push(rec);
          // The oldest records beyond the limit are dropped, but never silently: one audit record each, and a
          // warning in `zn team status` (revocations_dropped) for as long as a retry could have lasted.
          dropped = list.length > MAX_PENDING_REVOCATIONS ? list.splice(0, list.length - MAX_PENDING_REVOCATIONS) : [];
          revocation = { status: 'pending', since: at, error: rec.last_error, give_up_at: new Date(Date.parse(at) + REVOCATION_GIVE_UP_MS).toISOString() };
        }
        // The audit records come first, in one write: a refused append leaves the vault and the log as they were.
        writeAudit(
          { mode: 'remove', decision: 'allow', reason: 'team_left' },
          ...dropped.map(() => ({ mode: 'remove', decision: 'error', reason: 'team_revocation_dropped' })),
          ...(rec ? [{ mode: 'set', decision: 'error', reason: 'team_revocation_pending' }] : []),
        );
        delete s.team;
        markMembership(null);
        s.teamGen = (Number.isInteger(s.teamGen) ? s.teamGen : 0) + 1;
        delete s.orgApprovals;
        if (rec) {
          s.pendingRevocations = list;
          if (dropped.length) {
            const prev = s.revocationsDropped && Number.isInteger(s.revocationsDropped.count) && Number.isFinite(Date.parse(s.revocationsDropped.last_at)) &&
              Date.now() - Date.parse(s.revocationsDropped.last_at) <= REVOCATION_GIVE_UP_MS ? s.revocationsDropped.count : 0;
            const last = dropped[dropped.length - 1];
            s.revocationsDropped = { count: prev + dropped.length, last_at: at, last_org: last.org || null, last_install_id: last.install_id || null };
          }
        }
        await state.saveSecrets();
        return { rec, out: { left: t.org, install_id: t.install_id, pending_files: removeLocalCopies(), revocation } };
      });
      if (!res.out) return res;
      // Revocations of earlier memberships that are still pending get their turn too (not the one just tried).
      await retryRevocations(res.rec).catch(() => null);
      return res.out;
    },

    /**
     * teamStatusReport({action}) -> {on, org, ...}. For a machine that joined before status reports existed (the join
     * dialog now lists them, which covers a new join): `accept` turns the report on after a dialog on the vault's own
     * channel, once; `stop` turns it off again after the same kind of dialog (an injected agent must not be able to
     * silence the report before it breaks the hooks), and sends one last report first so the organization sees the
     * current state. Without the acceptance nothing is sent.
     */
    async teamStatusReport(args) {
      const action = args && typeof args === 'object' ? args.action : undefined;
      if (action !== 'accept' && action !== 'stop') throw znError(CODES.POLICY_DENIED, messages.TEAM_INVALID_REQUEST);
      const t = await team();
      if (!t) throw znError(CODES.NOT_FOUND, 'this machine is not in an organization (zn team join <token>)');
      const snap = membership(t); // taken before any confirmation: what the person confirmed is this membership
      const orgLabel = t.org_name ? t.org_name + ' (' + t.org + ')' : t.org;
      if (action === 'accept') {
        if (t.status_report && t.status_report.accepted === true) return { on: true, already: true, org: t.org, org_name: t.org_name || null };
        await confirmOutOfBand({
          kind: 'team',
          title: 'send a status report to organization ' + t.org + '?',
          warnings: [],
          fields: [
            ['Organization', orgLabel],
            ['Server', new URL(t.api_base).host],
            ['Sends', STATUS_REPORT_TEXT],
            ['Stop', 'run `zn team status-report stop`, or `zn team leave`'],
          ],
          footer: 'If you did not just run `zn team status-report accept` yourself, choose Deny.',
        }, { mode: 'set', reason: 'team_status_report' });
      }
      let finalReport = null;
      if (action === 'stop') {
        if (!(t.status_report && t.status_report.accepted === true)) return { on: false, already: true, org: t.org, org_name: t.org_name || null };
        await confirmOutOfBand({
          kind: 'team',
          title: 'stop the status report to organization ' + t.org + '?',
          warnings: ['Your administrators will no longer see the state of zn-gate on this machine, and will see it stop reporting.'],
          fields: [['Organization', orgLabel]],
          footer: 'If you did not just run `zn team status-report stop` yourself, choose Deny.',
        }, { mode: 'set', reason: 'team_status_report_stop' });
        finalReport = await sendFinalStatusReport(snap);
      }
      const r = await updateTeam((tt) => {
        // The audit record comes first: a refused append leaves the vault as it was.
        writeAudit({ mode: 'set', decision: 'allow', reason: action === 'accept' ? 'team_status_report_on' : 'team_status_report_off' });
        if (action === 'accept') tt.status_report = { accepted: true, accepted_at: new Date().toISOString(), via: 'accept' };
        else delete tt.status_report;
      }, snap);
      if (!r) throw znError(CODES.POLICY_DENIED, 'the organization membership changed meanwhile; run the command again');
      return { on: action === 'accept', org: t.org, org_name: t.org_name || null, ...(finalReport ? { final_report: finalReport } : {}) };
    },

    /** teamInfo() -> what `zn team status` shows. Never the token. */
    async teamInfo() {
      const t = await team();
      const secrets0 = await state.loadSecrets();
      const dropped = droppedView(secrets0);
      if (!t) {
        return {
          joined: false,
          ...(pendingList(secrets0).length ? { revocations: revocationsView(secrets0) } : {}),
          ...(dropped ? { revocations_dropped: dropped } : {}),
        };
      }
      const st = await policyState();
      await ensureCopies(membership(t));
      return {
        joined: true, org: t.org, org_name: t.org_name, install_id: t.install_id, api_base: t.api_base,
        joined_at: t.joined_at, revoked_at: t.revoked_at || null, kid: t.pin.kid,
        policy: {
          state: st.state, version: st.version || null, expires_at: st.expires_at || null, fetched_at: st.fetched_at || null, error: st.error || null,
          change: changes.cleanChange(t.policy && t.policy.change),
          subscription_inactive_at: inactiveSince(t),
        },
        // The join is pending until a valid policy has been applied.
        join_pending: st.state === 'none' || st.state === 'invalid',
        upload_after_seq: Number.isInteger(t.upload_after_seq) ? t.upload_after_seq : 0,
        last_sync: lastSyncOf(t),
        status_report: statusReportView(t),
        ...(pendingList(secrets0).length ? { revocations: revocationsView(secrets0) } : {}),
        ...(dropped ? { revocations_dropped: dropped } : {}),
      };
    },

    /**
     * teamHookInfo() -> what a hook needs when its readable copies are missing or do not verify:
     * the custom detectors of the policy held in the vault, and what the last version lifted.
     * It also puts the copies back. Never the token.
     */
    async teamHookInfo(args) {
      const t = await team();
      if (!t) return { joined: false };
      // The hook says which pinned key id its readable team.json carries. The pin held in the vault is the
      // one that counts: a different one means team.json was replaced, and that is written to the audit log.
      const seen = args && typeof args === 'object' && typeof args.seen_kid === 'string' ? args.seen_kid.slice(0, 64) : null;
      const pinMismatch = seen !== null && seen !== t.pin.kid;
      if (pinMismatch) writeAudit({ mode: 'set', decision: 'error', reason: 'team_pin_mismatch' });
      await ensureCopies(membership(t));
      const st = await policyState();
      const shown = t.policy && Number.isSafeInteger(t.policy.change_shown) ? t.policy.change_shown : null;
      return {
        joined: true, org: t.org, kid: t.pin.kid, state: st.state, version: st.version || null,
        detectors: detectorsOf(st), change: changes.cleanChange(t.policy && t.policy.change),
        change_shown: shown, pin_mismatch: pinMismatch,
      };
    },

    /**
     * teamChangeShown(to) -> true when recorded. The hook showed the person the "your organization lifted a
     * restriction" line for the policy change that ends at version `to`; the vault remembers it, so a file in
     * ~/.zn cannot mark a change as already shown.
     */
    async teamChangeShown(to) {
      if (!Number.isSafeInteger(to)) return false;
      const r = await updateTeam((tt) => {
        if (!tt.policy || !tt.policy.change || tt.policy.change.to !== to) return false;
        tt.policy.change_shown = to;
        return true;
      });
      return Boolean(r && r.value);
    },

    /**
     * teamSync({upload}) -> {policy: {status, version?, error?}, upload: {...}}
     * Downloads the policy (ETag) and uploads pending audit records.
     */
    async teamSyncNow(args, onSnapshot) {
      const a = args && typeof args === 'object' ? args : {};
      const t = await team();
      if (!t) throw znError(CODES.NOT_FOUND, 'this machine is not in an organization (zn team join <token>)');
      const api = apiFor(t);
      const snap = membership(t);
      if (typeof onSnapshot === 'function') onSnapshot(snap);
      const isCurrent = async () => sameMembership(await team(), snap);
      const guard = guardedBy(snap);
      const stale = () => ({ policy: { status: 'stale' }, upload: null });
      const out = { policy: null, upload: null };
      const held = await policyState();
      let unrecorded = false;
      try {
        const r = await api.getPolicy({ etag: held.state === 'active' ? held.etag : undefined });
        if (isClosed()) return { policy: { status: 'stopped' }, upload: null };
        // A server answer that is not a 402: the organization has an active subscription again (or still has one).
        if (t.subscription_inactive && !(await updateTeam((tt) => { delete tt.subscription_inactive; }, snap))) return stale();
        // The answer belongs to the membership that asked; if this machine left, rejoined or changed token meanwhile, drop it.
        if (!(await isCurrent())) return stale();
        if (r.status === 304) {
          if (!(await updateTeam((tt) => { if (tt.policy) tt.policy.fetched_at = new Date().toISOString(); unrecorded = !recordVersions(tt); }, snap, () => policy.touchCache(state.opts)))) return stale();
          out.policy = { status: 'current', version: held.version };
        } else if (r.status === 404) {
          out.policy = { status: 'none' };
        } else {
          // The rollback floor is the version held in the vault, not a file.
          let v = policy.verifyEnvelope(r.body, t.pin, { org: t.org, ...heldFloor(t.policy) });
          let applied = false;
          let rec = null;
          let lifted = null;
          if (v.ok) {
            rec = { envelope: r.body, etag: typeof r.etag === 'string' && r.etag.length <= 200 ? r.etag : null, version: v.policy.version, digest: policy.digestOf(v.policy), fetched_at: new Date().toISOString() };
            // One serialized write, only while this is still the membership that started the sync. Inside it the
            // version and digest are checked again against what the vault holds now (the policy held may have
            // changed since the download began) and what this version removes or loosens is computed against
            // that same held policy. The same version again keeps what was recorded for it. The readable copy is
            // written in the same section.
            const w = await updateTeam((tt) => {
              const again = policy.verifyEnvelope(r.body, tt.pin, { org: tt.org, ...heldFloor(tt.policy) });
              if (!again.ok) return { error: again.error };
              const prev = tt.policy && tt.policy.envelope ? policy.verifyEnvelope(tt.policy.envelope, tt.pin, { org: tt.org, allowExpired: true }) : null;
              const prevPolicy = prev && prev.ok ? prev.policy : null;
              const isNew = !prevPolicy || prevPolicy.version !== v.policy.version;
              const change = isNew ? (prevPolicy ? changes.changeRecord(prevPolicy, v.policy, rec.fetched_at) : null) : ((tt.policy && tt.policy.change) || null);
              if (change) rec.change = change; else delete rec.change;
              if (!isNew && tt.policy && Number.isSafeInteger(tt.policy.change_shown)) rec.change_shown = tt.policy.change_shown;
              if (isNew) {
                // A version that lifts something, or that replaces a held policy that does not verify (every secret is
                // blocked then), applies only once its audit records are written, together: a refused append leaves the vault as
                // it was, and the next sync downloads the version again. Any other version applies at once, and a
                // record that cannot be written now is written by a later sync.
                if (change || (tt.policy && !prevPolicy)) {
                  try {
                    writeAudit(
                      { mode: 'set', decision: 'allow', reason: 'org_policy_v' + v.policy.version },
                      ...(change ? [{ mode: 'set', decision: 'allow', reason: 'org_policy_lifted:v' + change.from + '-v' + change.to + ':n' + change.count }] : []),
                    );
                  } catch {
                    return { error: 'the audit log could not be written, so version ' + v.policy.version + ' was not applied and the policy this machine already had stays' };
                  }
                } else {
                  tt.unrecorded = (Array.isArray(tt.unrecorded) ? tt.unrecorded : []).concat(v.policy.version);
                }
              }
              unrecorded = !recordVersions(tt);
              tt.policy = rec;
              return { ok: true, lifted: isNew ? change : null };
            }, snap, (tt, res) => {
              if (res && res.ok) policy.writeCache(rec.envelope, rec.etag, Object.assign({}, state.opts, { change: rec.change }));
            });
            if (!w) return stale();
            if (w.value && w.value.ok) { applied = true; lifted = w.value.lifted; } else v = { ok: false, error: (w.value && w.value.error) || 'the policy could not be applied' };
          }
          if (applied) {
            out.policy = { status: 'updated', version: v.policy.version };
            if (lifted) out.policy.lifted = lifted.count;
          } else {
            out.policy = { status: 'rejected', error: v.error };
            // The refusal stands whether or not it can be recorded.
            try { writeAudit({ mode: 'set', decision: 'deny', reason: 'policy:rejected' }); } catch { /* reported in the sync result */ }
          }
        }
        if (unrecorded && out.policy.status !== 'rejected') out.policy.unrecorded = true;
        if (t.revoked_at) await updateTeam((tt) => { tt.revoked_at = null; }, snap);
      } catch (err) {
        if (err && err.status === 402) {
          // The organization has no active Team subscription. Never read as "no restrictions": the policy held keeps
          // applying until it expires, then strict mode, exactly as when the server cannot be reached. The time is
          // remembered (not a secret) so `zn team status` and the block messages can say why.
          if (!(await isCurrent())) return stale();
          const seen = new Date().toISOString();
          if (!(await updateTeam((tt) => { tt.subscription_inactive = { seen_at: seen }; }, snap))) return stale();
          out.policy = { status: 'no_subscription' };
        } else if (err && err.status === 401) {
          if (!(await isCurrent())) return stale();
          out.policy = { status: 'revoked' };
          if (!t.revoked_at) await updateTeam((tt) => { tt.revoked_at = new Date().toISOString(); }, snap);
        } else {
          out.policy = { status: 'offline', error: (err && err.code) || 'error' };
        }
      }
      // Keep the readable copy in line with the vault (it may have been edited or deleted).
      // Keep the readable copy in line with the vault (it may have been edited or deleted), only while this is still
      // the membership that started the sync. A copy that cannot be written fails the sync.
      if (!(await ensureCopies(snap, true))) return stale();
      // The status report follows the policy step and does not depend on the audit upload. Not when the policy step
      // found the machine removed or the server unreachable (the report would only time out too).
      // No report when the machine is cut off or the organization has no active subscription (402): nothing to report to.
      if (!['revoked', 'offline', 'no_subscription'].includes(out.policy.status) && !isClosed()) await sendStatusReport(snap, api);
      if (a.upload !== false && out.policy.status !== 'revoked' && !isClosed()) {
        const f = files();
        // The log is checked before anything leaves the machine; one that does not verify is never sent.
        const chain = verifyChain ? verifyChain() : { ok: true };
        if (!chain.ok) {
          // A log that could not be read is a read error, never reported as tampering.
          out.upload = { status: chain.readError ? 'error' : 'tampered', uploaded: 0, pending: -1, error: chain.error };
          return out;
        }
        out.upload = await uploadPending({
          auditFile: state.paths.auditFile, stateFile: f.uploadState, lockFile: f.uploadLock,
          api, installId: t.install_id, version: VERSION,
          startAfterSeq: Number.isInteger(t.upload_after_seq) ? t.upload_after_seq : 0,
          // Nothing is sent or written once this machine left, rejoined or changed token: every write, the upload lock included, goes through guard.
          shouldStop: async () => isClosed() || !(await isCurrent()), isCurrent, guard,
        });
      }
      return out;
    },

    /**
     * confirmOrgOpening(secret, 'host', value, agent, agentTrusted) -> true
     * The user approves, on this machine, a host the organization's policy
     * opens for a secret. Only openings the current policy asks for, for an
     * agent zn can identify, can be approved.
     */
    async confirmOrgOpening(secret, kind, value, agent, agentTrusted) {
      const name = String(secret || '');
      if (!NAME_RE.test(name) || kind !== 'host' || typeof value !== 'string' || value.length > 253) throw znError(CODES.POLICY_DENIED, messages.TEAM_INVALID_REQUEST);
      const t = await team();
      const st = await policyState();
      const secrets = await state.loadSecrets();
      const local = secrets.secrets[name];
      if (!t || !local) throw znError(CODES.NOT_FOUND, messages.TEAM_NOTHING_TO_APPROVE);
      const eff = effective(name, local, { policy: st.policy, state: st.state, org: t.org, agent: agent || null, agentTrusted: agentTrusted === true, approvals: secrets.orgApprovals });
      if (!eff.pending.some((p) => p.kind === kind && p.value === value)) throw znError(CODES.POLICY_DENIED, messages.TEAM_NOT_ASKED);
      const warnings = ["Your organization's policy (version " + st.version + ') allows this, but this machine never did. It applies only after you approve it here.'];
      if (value.startsWith('*.')) warnings.push('This is a wildcard: it allows every host that ends in ' + value.slice(1) + ', not only the one being used now.');
      await confirmOutOfBand({
        kind: 'policy',
        title: 'let organization ' + t.org + ' send secret ' + name + ' to ' + value + '?',
        warnings,
        fields: [['Secret', name], ['New host', value], ['Agent', agent || 'unknown'], ['Organization', t.org_name ? t.org_name + ' (' + t.org + ')' : t.org]],
        footer: 'If you do not expect your organization to need this, choose Deny.',
      }, { secret: name, mode: 'set', reason: 'org_open' });
      return state.serial(async () => {
        const s = await state.loadSecrets();
        // The audit record comes first: a refused append leaves the vault as it was.
        writeAudit({ secret: name, mode: 'set', decision: 'ask:yes', reason: 'org_open_host' });
        if (!s.orgApprovals || typeof s.orgApprovals !== 'object') s.orgApprovals = {};
        s.orgApprovals[approvalKey(t.org, name, kind, value)] = { ts: new Date().toISOString(), version: st.version };
        await state.saveSecrets();
        return true;
      });
    },

    /**
     * effectiveList(list, agent, agentTrusted) -> list with the organization
     * policy applied: each entry gets the settings to enforce, `deny`,
     * `warn` (with the rule's `warnReason`, printable only) and
     * `orgPending`. In a team, no policy yet leaves the local settings; a policy
     * that does not verify blocks every secret (strict mode) until a sync brings a valid one.
     */
    async effectiveList(list, agent, agentTrusted) {
      const t = await team();
      if (!t) return list;
      const st = await policyState();
      if (st.state === 'none') return list;
      const secrets = await state.loadSecrets();
      return list.map((entry) => {
        const eff = effective(entry.name, entry, { policy: st.policy, state: st.state, org: t.org, agent: agent || null, agentTrusted: agentTrusted === true, approvals: secrets.orgApprovals });
        return Object.assign({}, entry, eff.meta, {
          name: entry.name,
          deny: eff.deny,
          denyReason: eff.deny ? eff.reason : undefined,
          warn: eff.warn === true,
          warnReason: eff.warn ? printable(eff.warnReason, 200) || undefined : undefined,
          orgPending: eff.pending.length ? eff.pending : undefined,
          orgPolicy: Object.assign({ version: st.version, state: st.state }, inactiveSince(t) ? { subscription_inactive: true } : {}),
        });
      });
    },
  };

  /**
   * teamSync({upload}) -> {policy: {status, version?, error?}, upload: {...}}
   * Runs the sync and keeps its outcome in the vault (`last_sync`, shown by
   * `zn team status`). An exception is recorded too, then thrown again, so
   * the periodic job (which has nobody to tell) leaves a trace of every failure.
   */
  ops.teamSync = async function teamSync(args) {
    let out;
    let snap = null;
    try {
      out = await ops.teamSyncNow(args, (m) => { snap = m; });
    } catch (err) {
      if (snap) await noteSync(['sync failed: ' + printable(String((err && err.message) || (err && err.code) || err), 160)], snap).catch(() => {});
      // Not in an organization (any more): the revocation of the installation left earlier is still retried here.
      const sum = await retrySafe();
      if (!snap && worthSaying(sum) && err && typeof err.message === 'string') {
        const s = await state.loadSecrets().catch(() => ({}));
        const left = pendingList(s)[0];
        err.message += '. ' + (sum.pending
          ? 'The server has not yet been told that installation ' + (left ? left.install_id : '') + ' left (retried now, still pending; see zn team status)'
          : sum.done ? 'The revocation of the installation left earlier was completed'
            : 'zn stopped retrying the revocation of the installation left earlier (30 days): ask an organization admin to remove it from the dashboard');
      }
      throw err;
    }
    if (snap && !(out.policy && out.policy.status === 'stopped')) await noteSync(syncOutcome(out).problems, snap).catch(() => {});
    const sum = isClosed() ? null : await retrySafe();
    if (worthSaying(sum)) out.revocations = sum;
    return out;
  };

  /* Record how the last sync went. A failure leaves one local alert (an audit record), then at most one more every ALERT_EVERY_MS. */
  async function noteSync(problems, snap) {
    const ok = problems.length === 0;
    const at = new Date().toISOString();
    // Only for the membership that ran the sync: after a leave or a join of another organization nothing is written.
    await updateTeam((tt) => {
      const prev = tt.last_sync && typeof tt.last_sync === 'object' ? tt.last_sync : null;
      const next = { at, ok, problems: problems.slice(0, 5), last_ok_at: ok ? at : (prev && prev.last_ok_at) || null };
      if (!ok) {
        const lastAlert = prev && prev.alerted_at ? Date.parse(prev.alerted_at) : 0;
        if (!prev || prev.ok || !(Date.now() - lastAlert < ALERT_EVERY_MS)) {
          // Without its record the alert is tried again on the next failure; the problems are kept either way.
          next.alerted_at = null;
          try { writeAudit({ mode: 'set', decision: 'error', reason: 'team_sync_failed' }); next.alerted_at = at; } catch { /* kept in last_sync */ }
        } else {
          next.alerted_at = prev.alerted_at;
        }
      }
      tt.last_sync = next;
    }, snap);
  }

  return ops;
}

module.exports = { makeTeamOps, DEFAULT_API, printable };
