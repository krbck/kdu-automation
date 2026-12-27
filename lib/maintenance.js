// Periodic work, run as BullMQ repeatable jobs (job schedulers with fixed ids) so that exactly one
// execution happens per tick across both pods. Every action here is idempotent anyway.
const { listAllUsers } = require('./authList');
const { selectStaleAccounts, findNewFallbackEntries } = require('./cleanup');
const { decideSweep, applySweep, decidePurgeFailed } = require('./stuckRequests');
const { createSignupVerificationSync } = require('./signupVerification');
const allowlist = require('../rules/allowlist.json');

const bool = (v) => String(v || '').toLowerCase() === 'true';

function createMaintenance({ db, auth, env = process.env, log = console, now = () => Date.now(), reofferStranded = null, sendReminders = null, otpReconcile = null, loginReconcile = null, loginSweep = null }) {
  /** Write ONESIGNAL_FALLBACK_REST_API_KEY to system/notify_fallback/key only if it differs. */
  async function syncFallbackKey() {
    const key = env.ONESIGNAL_FALLBACK_REST_API_KEY;
    if (!key) return { skipped: true };
    const res = await db.ref('system/notify_fallback/key').transaction((cur) => (cur === key ? undefined : key));
    if (res.committed) log.log('[fallback-key] system/notify_fallback/key updated (rotation is MANUAL: change the secret, redeploy, key is re-synced here)');
    return { updated: !!res.committed };
  }

  /** Alert (once, via watermark transaction) on notify_fallback_log entries newer than the watermark. */
  async function reconcileFallbackLog() {
    const wmRef = db.ref('system/notify_fallback/lastReconciledAt');
    const since = (await wmRef.once('value')).val() || 0;
    const entries = findNewFallbackEntries((await db.ref('notify_fallback_log').once('value')).val(), since);
    if (!entries.length) return { alerted: 0 };
    const newMax = entries[entries.length - 1].sentAt;
    // Only the pod that actually advances the watermark raises the alert (no duplicate lines).
    const res = await wmRef.transaction((cur) => ((cur || 0) < newMax ? newMax : undefined));
    if (!res.committed) return { alerted: 0 };
    const list = entries.map((e) => `${e.taskId}/${e.eventId}@${new Date(e.sentAt).toISOString()} by=${e.by}`).join(' ; ');
    log.error(
      `[ALERT] notify_fallback_used count=${entries.length} since=${since}: the mobile fallback sent ` +
      `notifications, so the server notifier missed them. Key rotation is MANUAL for now ` +
      `(rotate ONESIGNAL_FALLBACK_REST_API_KEY by hand). Entries: ${list}`
    );
    return { alerted: entries.length };
  }

  async function keySyncJob() {
    const k = await syncFallbackKey();
    const r = await reconcileFallbackLog();
    return { ...k, ...r };
  }

  /** Delete stale unverified accounts. CLEANUP_ENABLED=true to really delete (default dry-run). */
  async function cleanupUnverifiedUsers() {
    const enabled = bool(env.CLEANUP_ENABLED);
    const max = parseInt(env.CLEANUP_MAX_PER_RUN || '50', 10);
    const users = await listAllUsers(auth);
    const adminsVal = (await db.ref('admins').once('value')).val() || {};
    const protectedUids = Object.keys(adminsVal).filter((k) => adminsVal[k]);
    const sel = selectStaleAccounts(users, allowlist, now(), { minAgeDays: 7, protectedUids });
    if (sel.skippedNoEmail.length) log.log(`[cleanup] skipped ${sel.skippedNoEmail.length} unverified accounts without an email`);
    const batch = sel.delete.slice(0, max);
    if (sel.delete.length > max) log.warn(`[cleanup] ${sel.delete.length} candidates, capped at ${max} per run`);
    let deleted = 0;
    for (const u of batch) {
      const line = `uid=${u.uid} email=${u.email} created=${u.creationTime}`;
      if (!enabled) { log.log(`[cleanup] DRY-RUN would delete ${line}`); continue; }
      try { await auth.deleteUser(u.uid); deleted++; log.log(`[cleanup] DELETED ${line}`); }
      catch (e) { log.error(`[cleanup] delete failed ${line}: ${e.message}`); }
    }
    log.log(`[cleanup] done enabled=${enabled} candidates=${sel.delete.length} deleted=${deleted}`);
    return { enabled, candidates: sel.delete.length, deleted };
  }

  /** Reset admin_requests stuck in processing:* (pod died mid-way) to pending, max 3 times, then fail. */
  async function sweepStuckRequests() {
    const reqsRef = db.ref('admin_requests');
    const all = (await reqsRef.orderByChild('status').startAt('processing:').endAt('processing:\uf8ff').once('value')).val();
    const decisions = decideSweep(all, now());
    let reset = 0; let failed = 0;
    for (const d of decisions) {
      const ref = reqsRef.child(d.reqId);
      const keep = () => {};
      ref.on('value', keep);
      try {
        await ref.once('value'); // cache the node so the transaction does not start from null
        const res = await ref.transaction((cur) => (cur ? applySweep(cur, d, now()) : undefined), undefined, false);
        if (!res.committed) continue;
        if (d.action === 'fail') {
          failed++;
          log.error(`[ALERT] admin_request_stuck reqId=${d.reqId} was ${d.status}, ${d.attempts} resets used: marked failed, manual action needed`);
        } else {
          reset++;
          log.warn(`[admin_requests] stuck ${d.reqId} (${d.status}) reset to pending, attempt ${d.attempts}`);
        }
      } catch (e) { log.error(`[admin_requests] sweep failed reqId=${d.reqId}: ${e.message}`); }
      finally { ref.off('value', keep); }
    }
    // Retention: failed requests older than 7 days are deleted.
    let purged = 0;
    try {
      const failedAll = (await reqsRef.orderByChild('status').equalTo('failed').once('value')).val();
      for (const reqId of decidePurgeFailed(failedAll, now())) {
        try {
          await reqsRef.child(reqId).remove();
          purged++;
          log.log(`[admin_requests] purged failed request ${reqId} (older than 7 days)`);
        } catch (e) { log.error(`[admin_requests] purge failed reqId=${reqId}: ${e.message}`); }
      }
    } catch (e) { log.error(`[admin_requests] failed-request purge error: ${e.message}`); }
    return { reset, failed, purged };
  }

  /** Re-offer notify events stuck in 'queued' (failed queue.add); jobId dedups. */
  async function reofferStrandedEvents() {
    if (!reofferStranded) return { skipped: true };
    return reofferStranded();
  }

  /** Push reminder for tasks waiting on their assignees (weekly, once a task is 45 days old). */
  async function remindWaitingTasks() {
    if (!sendReminders) return { skipped: true };
    return sendReminders();
  }

  /** Device OTP: expire stale 'sent' requests, fail abandoned claims, make sure terminal requests get deleted. */
  async function reconcileOtp() {
    if (!otpReconcile) return { skipped: true };
    return otpReconcile();
  }

  /** Passwordless login: same reconcile for login_requests (stale claims, expiry, deletion jobs). */
  async function reconcileLoginOtp() {
    if (!loginReconcile) return { skipped: true };
    return loginReconcile();
  }

  /** Passwordless login: delete forgotten anonymous Auth users (older than LOGIN_OTP_ANON_MAX_AGE_MS, default 24 h). */
  async function sweepAnonymousUsers() {
    if (!loginSweep) return { skipped: true };
    return loginSweep();
  }

  /** Mirror Auth emailVerified into signup_requests for the admin approval screen. */
  const syncSignupVerification = createSignupVerificationSync({ db, auth, log });

  const jobs = { 'remind-waiting-tasks': remindWaitingTasks, 'sync-signup-verification': syncSignupVerification, 'login-otp-reconcile': reconcileLoginOtp, 'sweep-anonymous-users': sweepAnonymousUsers, 'otp-reconcile': reconcileOtp, 'reoffer-stranded-events': reofferStrandedEvents, 'fallback-key-sync': keySyncJob, 'cleanup-unverified-users': cleanupUnverifiedUsers, 'sweep-stuck-requests': sweepStuckRequests };
  return { remindWaitingTasks, syncSignupVerification, reconcileLoginOtp, sweepAnonymousUsers, reconcileOtp, reofferStrandedEvents, syncFallbackKey, reconcileFallbackLog, keySyncJob, cleanupUnverifiedUsers, sweepStuckRequests, jobs };
}

module.exports = { createMaintenance };
