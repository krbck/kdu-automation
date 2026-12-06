// I/O side of the web device-registration OTP (Admin SDK + Redis + SMTP + BullMQ).
// Decisions live in otp.js, texts/SMTP in otpMail.js, Redis keys in otpStore.js.
//
// Active-active (2 pods, no leader lock), every side effect is claimed first:
//   new request   : RTDB transaction on the node (no status, no claimedBy -> claimedBy=POD). The winner
//                   validates, rate-limits, issues the code, sends ONE mail, writes status 'sent'.
//   attempt       : RTDB transaction on the node writes attemptClaim {by, at, value}. Only that pod counts
//                   the attempt (Redis INCR), compares, and finishes with ONE atomic node write
//                   (status/attemptsLeft/message + removal of `attempt`). A claim older than 30 s may be
//                   taken over (pod died). Chosen over a Redis lock because the claim lives in the same
//                   node as the data it protects and needs no TTL tuning.
//   revocation    : deleting devices/{uid}/{deviceId} (console / future admin action) makes the web client sign
//                   out; nothing to do on the server.
//   expiry/delete : BullMQ delayed jobs with deterministic ids (restart-safe), guarded transactions.
const { Queue, Worker } = require('bullmq');
const { ServerValue } = require('firebase-admin/database');
const O = require('./otp');
const { buildOtpEmail, buildNewDeviceEmail } = require('./otpMail');

const QUEUE_NAME = 'otp-queue';
const shortErr = (e) => String((e && (e.code || e.message)) || e).slice(0, 200);

function createOtpService({
  db, auth, store, mailer, connection, hmacKey, allowlist = [], log = console, pod,
  env = process.env, now = () => Date.now(), onCodeIssued = null, // onCodeIssued: in-process TEST hook only
}) {
  const ttlSec = parseInt(env.OTP_TTL_SECONDS || '', 10) || O.DEFAULT_TTL_SEC;
  const deleteDelayMs = env.OTP_DELETE_DELAY_MS !== undefined && env.OTP_DELETE_DELAY_MS !== ''
    ? parseInt(env.OTP_DELETE_DELAY_MS, 10) : O.DEFAULT_DELETE_DELAY_MS;
  const ttlMin = O.ttlMinutes(ttlSec);

  const queue = new Queue(QUEUE_NAME, {
    connection,
    defaultJobOptions: {
      attempts: 5, backoff: { type: 'exponential', delay: 2000 },
      removeOnComplete: { age: 3600 }, removeOnFail: { age: 7 * 24 * 3600 },
    },
  });
  queue.on('error', (e) => log.error('[otp-queue] error', e.message));

  const reqRef = (uid, deviceId) => db.ref(`device_requests/${uid}/${deviceId}`);

  /** Transaction on a whole node; a temporary 'value' listener keeps it cached (see claimTx.js). */
  async function txn(ref, fn) {
    const keep = () => {};
    ref.on('value', keep);
    try {
      await ref.once('value');
      return await ref.transaction(fn, undefined, false);
    } finally { ref.off('value', keep); }
  }

  // ---- delayed jobs ---------------------------------------------------------------------------
  async function scheduleDelete(uid, deviceId, createdAt, statusAt) {
    const delay = typeof statusAt === 'number' ? Math.max(0, statusAt + deleteDelayMs - now()) : deleteDelayMs;
    await queue.add('otp-delete', { uid, deviceId, createdAt }, { jobId: O.jobIdFor('del', uid, deviceId, createdAt), delay });
  }
  async function scheduleExpire(uid, deviceId, createdAt) {
    await queue.add('otp-expire', { uid, deviceId, createdAt }, { jobId: O.jobIdFor('exp', uid, deviceId, createdAt), delay: ttlSec * 1000 });
  }
  const safe = async (what, fn) => { try { await fn(); } catch (e) { log.error(`[otp] ${what} failed (reconcile will retry): ${shortErr(e)}`); } };

  // ---- new request ----------------------------------------------------------------------------
  async function writeNewOutcome(uid, deviceId, outcome) {
    const res = await txn(reqRef(uid, deviceId), (cur) => O.decideNewOutcome(cur, pod, outcome, ServerValue.TIMESTAMP));
    if (!res.committed) { log.warn(`[otp] ${uid}/${deviceId}: ${outcome.status} not written (node changed/removed)`); return null; }
    const v = res.snapshot.val();
    log.log(`[otp] ${uid}/${deviceId}: status=${outcome.status}`);
    if (O.isTerminal(outcome.status)) await safe('schedule delete', () => scheduleDelete(uid, deviceId, v.createdAt, v.statusAt));
    return v;
  }

  async function getUserOrNull(uid) {
    try { return await auth.getUser(uid); }
    catch (e) { if (e && e.code === 'auth/user-not-found') return null; throw e; }
  }

  async function processNew(uid, deviceId) {
    const ref = reqRef(uid, deviceId);
    let claimed;
    try { claimed = await txn(ref, (cur) => O.decideClaimNew(cur, pod, ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[otp] claim failed ${uid}/${deviceId}: ${shortErr(e)}`); return; }
    if (!claimed.committed) { log.log(`[otp] ${uid}/${deviceId} claimed by another pod, skipping`); return; }
    const node = claimed.snapshot.val();
    const label = O.sanitizeLabel(node.label);
    const ua = O.sanitizeUa(node.ua);
    try {
      if (O.isOlderThan(node.createdAt, ttlSec, now())) { await writeNewOutcome(uid, deviceId, { status: O.STATUS.EXPIRED, message: O.MESSAGES.expired, attemptsLeft: 0 }); return; }

      const user = await getUserOrNull(uid);
      const elig = O.checkEligibility(user, allowlist);
      if (!elig.ok) {
        log.warn(`[otp] ${uid}/${deviceId}: not eligible (${elig.reason}), no mail sent`);
        await writeNewOutcome(uid, deviceId, { status: O.STATUS.ERROR, message: O.MESSAGES.error_user });
        return;
      }
      if (!mailer.configured) {
        log.error(`[ALERT] otp_mail_failed uid=${uid} reason=SMTP_NOT_CONFIGURED`);
        await writeNewOutcome(uid, deviceId, { status: O.STATUS.ERROR, message: O.MESSAGES.error_mail });
        return;
      }
      const count = await store.countIssue(uid, O.RATE_WINDOW_SEC);
      if (!O.decideRate(count).allowed) {
        log.warn(`[otp] ${uid}/${deviceId}: rate limited (count=${count})`);
        // retryAt = server clock + remaining TTL of the hourly counter: the client keeps no lock state of its own.
        const ttlMs = await store.rateTtlMs(uid).catch(() => 0);
        await writeNewOutcome(uid, deviceId, {
          status: O.STATUS.RATE_LIMITED, message: O.MESSAGES.rate_limited, attemptsLeft: 0, ...(ttlMs > 0 ? { retryAt: now() + ttlMs } : {}),
        });
        return;
      }

      const code = O.generateCode();
      await store.putCode(uid, deviceId, O.hashCode({ code, uid, deviceId, key: hmacKey.key }), ttlSec);
      if (onCodeIssued) onCodeIssued({ uid, deviceId, code });
      try {
        const info = await mailer.send(elig.email, buildOtpEmail({ code, label, ua, ttlMin }));
        log.log(`[otp] ${uid}/${deviceId}: code mail accepted messageId=${info.messageId}`);
      } catch (e) {
        log.error(`[ALERT] otp_mail_failed uid=${uid} deviceId=${deviceId} err=${shortErr(e)}`);
        await safe('clear keys', () => store.clear(uid, deviceId));
        await writeNewOutcome(uid, deviceId, { status: O.STATUS.ERROR, message: O.MESSAGES.error_mail });
        return;
      }
      const v = await writeNewOutcome(uid, deviceId, { status: O.STATUS.SENT, attemptsLeft: O.MAX_ATTEMPTS, message: O.MESSAGES.sent(ttlMin) });
      if (v) await safe('schedule expire', () => scheduleExpire(uid, deviceId, v.createdAt));
    } catch (e) {
      log.error(`[otp] processing ${uid}/${deviceId} failed: ${shortErr(e)}`);
      await safe('clear keys', () => store.clear(uid, deviceId));
      await safe('error status', () => writeNewOutcome(uid, deviceId, { status: O.STATUS.ERROR, message: O.MESSAGES.error_internal }));
    }
  }

  // ---- attempt --------------------------------------------------------------------------------
  async function processAttempt(uid, deviceId) {
    const ref = reqRef(uid, deviceId);
    let claimed;
    try { claimed = await txn(ref, (cur) => O.decideAttemptClaim(cur, pod, now(), ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[otp] attempt claim failed ${uid}/${deviceId}: ${shortErr(e)}`); return; }
    const cv = claimed.snapshot.val();
    if (!claimed.committed || !cv || !cv.attemptClaim || cv.attemptClaim.by !== pod) return;

    let outcome;
    try {
      const stored = await store.getCode(uid, deviceId);
      let count = 0; let match = false;
      if (stored) {
        count = await store.countAttempt(uid, deviceId, ttlSec);
        match = count <= O.MAX_ATTEMPTS && O.verifyCode({ stored, code: cv.attemptClaim.value, uid, deviceId, key: hmacKey.key });
      }
      outcome = O.decideAttemptOutcome({ stored, count, match });
      if (outcome.status === O.STATUS.VERIFIED) {
        await db.ref(`devices/${uid}/${deviceId}`).set({
          trusted: true, label: O.sanitizeLabel(cv.label), ua: O.sanitizeUa(cv.ua), verifiedAt: ServerValue.TIMESTAMP,
        });
      }
    } catch (e) {
      log.error(`[otp] attempt ${uid}/${deviceId} failed: ${shortErr(e)}`);
      outcome = { status: O.STATUS.SENT, message: O.MESSAGES.error_internal }; // keep attemptsLeft, drop the attempt
    }

    let res;
    try { res = await txn(ref, (cur) => O.decideAttemptFinish(cur, pod, outcome, ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[otp] attempt finish failed ${uid}/${deviceId}: ${shortErr(e)}`); return; }
    if (!res.committed) { log.warn(`[otp] ${uid}/${deviceId}: attempt result not written (claim lost)`); return; }
    const v = res.snapshot.val();
    log.log(`[otp] ${uid}/${deviceId}: attempt -> status=${outcome.status} attemptsLeft=${outcome.attemptsLeft}`);

    if (O.isTerminal(outcome.status)) {
      await safe('clear keys', () => store.clear(uid, deviceId));
      await safe('schedule delete', () => scheduleDelete(uid, deviceId, v.createdAt, v.statusAt));
      if (outcome.status === O.STATUS.VERIFIED) {
        await safe('device mail', async () => {
          const user = await getUserOrNull(uid);
          if (!user || !user.email) return;
          const info = await mailer.send(user.email, buildNewDeviceEmail({ label: v.label, ua: v.ua, at: now() }));
          log.log(`[otp] ${uid}/${deviceId}: new-device mail accepted messageId=${info.messageId}`);
        });
      }
    } else if (/^[0-9]{6}$/.test(String(v.attempt))) {
      await processAttempt(uid, deviceId); // the client submitted a newer code meanwhile
    }
  }

  // ---- expiry / stale handling ------------------------------------------------------------------
  async function expireSent(uid, deviceId, createdAt) {
    const res = await txn(reqRef(uid, deviceId), (cur) => O.decideExpire(cur, ServerValue.TIMESTAMP, createdAt));
    if (!res.committed) return false;
    const v = res.snapshot.val();
    log.log(`[otp] ${uid}/${deviceId}: status=expired`);
    await safe('clear keys', () => store.clear(uid, deviceId));
    await safe('schedule delete', () => scheduleDelete(uid, deviceId, v.createdAt, v.statusAt));
    return true;
  }

  async function failStale(uid, deviceId) {
    const res = await txn(reqRef(uid, deviceId), (cur) => (
      O.classifyNode(cur, { now: now() }) === 'stale-claim'
        ? O.decideStaleFail(cur, ServerValue.TIMESTAMP, { status: O.STATUS.ERROR, message: O.MESSAGES.error_internal }) : undefined));
    if (!res.committed) return;
    const v = res.snapshot.val();
    log.error(`[otp] ${uid}/${deviceId}: claim by ${v.claimedBy} never finished, marked error`);
    await safe('clear keys', () => store.clear(uid, deviceId));
    await safe('schedule delete', () => scheduleDelete(uid, deviceId, v.createdAt, v.statusAt));
  }

  // ---- dispatch ---------------------------------------------------------------------------------
  /** source 'event' = Firebase listener, 'reconcile' = startup / periodic sweep (also does the Redis checks). */
  async function handleNode(uid, deviceId, node, source = 'event') {
    const action = O.classifyNode(node, { now: now() });
    if (action === 'new') return processNew(uid, deviceId);
    if (action === 'attempt') return processAttempt(uid, deviceId);
    if (action === 'schedule-delete') return safe('schedule delete', () => scheduleDelete(uid, deviceId, node.createdAt, node.statusAt));
    if (source !== 'reconcile') return undefined;
    if (action === 'stale-claim') return failStale(uid, deviceId);
    if (action === 'check-expiry') {
      const since = typeof node.statusAt === 'number' ? node.statusAt : node.createdAt;
      if (O.isOlderThan(since, ttlSec, now()) || !(await store.hasCode(uid, deviceId))) return expireSent(uid, deviceId, node.createdAt);
    }
    return undefined;
  }

  // Per-request in-process serialisation (cross-pod safety comes from the transactions).
  const chains = new Map();
  function serial(key, fn) {
    const prev = chains.get(key) || Promise.resolve();
    const p = prev.then(fn).catch((e) => log.error(`[otp] handler error ${key}: ${shortErr(e)}`));
    chains.set(key, p);
    p.then(() => { if (chains.get(key) === p) chains.delete(key); });
    return p;
  }
  const dispatch = (uid, snap, source) => serial(`${uid}/${snap.key}`, () => handleNode(uid, snap.key, snap.val(), source));

  async function reconcile() {
    const all = (await db.ref('device_requests').once('value')).val() || {};
    let n = 0;
    for (const [uid, devs] of Object.entries(all)) {
      for (const [deviceId, node] of Object.entries(devs || {})) {
        n++;
        await serial(`${uid}/${deviceId}`, () => handleNode(uid, deviceId, node, 'reconcile'));
      }
    }
    return { scanned: n };
  }

  // ---- listeners: root child_added(uid) -> per-uid child_added/child_changed ---------------------
  const perUid = new Map(); // uid -> {ref, added, changed}
  let rootRef = null; let rootAdded = null; let rootRemoved = null;
  function attach(uid) {
    if (perUid.has(uid)) return;
    const ref = db.ref(`device_requests/${uid}`);
    const added = (s) => dispatch(uid, s, 'event');
    const changed = (s) => dispatch(uid, s, 'event');
    ref.on('child_added', added);
    ref.on('child_changed', changed);
    perUid.set(uid, { ref, added, changed });
  }
  function detachUid(uid) {
    const p = perUid.get(uid);
    if (!p) return;
    p.ref.off('child_added', p.added);
    p.ref.off('child_changed', p.changed);
    perUid.delete(uid);
  }
  function start() {
    rootRef = db.ref('device_requests');
    rootAdded = (s) => attach(s.key);
    rootRemoved = (s) => detachUid(s.key);
    rootRef.on('child_added', rootAdded);
    rootRef.on('child_removed', rootRemoved);
    log.log(`[otp] listening (pod=${pod}) ttl=${ttlSec}s deleteDelay=${deleteDelayMs}ms mail=${mailer.describe()} hmac=${hmacKey.source}`);
    if (!mailer.configured) log.error('[ALERT] otp_mail_failed SMTP_USER/SMTP_APP_PASSWORD not set: device requests will be answered with status=error');
    if (hmacKey.source === 'none') log.warn('[otp] no OTP_HMAC_SECRET and no service-account key: codes are only salted-HMAC with an empty key (weak against Redis read access)');
    reconcile().then((r) => log.log(`[otp] startup reconcile scanned=${r.scanned}`))
      .catch((e) => log.error(`[otp] startup reconcile failed: ${shortErr(e)}`));
  }
  function detach() {
    if (rootRef) { rootRef.off('child_added', rootAdded); rootRef.off('child_removed', rootRemoved); rootRef = null; }
    for (const uid of [...perUid.keys()]) detachUid(uid);
  }

  // ---- worker ---------------------------------------------------------------------------------
  const jobs = {
    'otp-expire': async ({ uid, deviceId, createdAt }) => { await expireSent(uid, deviceId, createdAt); },
    'otp-delete': async ({ uid, deviceId, createdAt }) => {
      const res = await txn(reqRef(uid, deviceId), (cur) => O.decideDelete(cur, createdAt));
      if (res.committed) log.log(`[otp] ${uid}/${deviceId}: request node deleted`);
      await safe('clear keys', () => store.clear(uid, deviceId));
    },
  };
  const worker = new Worker(QUEUE_NAME, async (job) => {
    const fn = jobs[job.name];
    if (!fn) throw new Error(`unknown otp job ${job.name}`);
    return fn(job.data);
  }, { connection, concurrency: 2 });
  worker.on('error', (e) => log.error('[otp-worker] error:', e.message));
  worker.on('failed', (job, e) => log.error(`[otp] job ${job && job.name} failed: ${e.message}`));

  return { start, detach, reconcile, handleNode, worker, queue, jobs, _internal: { ttlSec, deleteDelayMs } };
}

module.exports = { createOtpService, QUEUE_NAME };
