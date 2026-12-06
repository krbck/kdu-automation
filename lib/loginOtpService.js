// I/O side of the passwordless WEB LOGIN (Admin SDK + Redis + SMTP + BullMQ). Decisions live in loginOtp.js
// (pure), Redis keys in loginOtpStore.js, generic node transitions and code hashing in otp.js.
//
// Flow (see rules/build.js `login_requests` for the client contract):
//   1. browser: signInAnonymously, write login_requests/{anonUid} {email, deviceId, label, ua, createdAt}
//   2. server (processNew): claim -> limits -> look the user up by e-mail -> create a code for EVERY request
//      (eligible or not), mail it only to an eligible account -> after a random 1.5-3 s write the identical
//      {status:'sent', attemptsLeft:5, message:'Kayıtlıysa e-posta adresine bir kod gönderildi.'}
//   3. browser writes `attempt`; server (processAttempt): attempt claim -> count -> HMAC compare -> on success
//      re-check the user, createCustomToken(uid) (NO developer claims), trust the device, write
//      {status:'verified', token, statusAt} in ONE transaction
//   4. browser reads the token, DELETES the node, signInWithCustomToken. The server deletes the node after
//      60 s anyway and deleteUser(anonUid) after 5 min; a sweeper removes forgotten anonymous users after 24 h (LOGIN_OTP_ANON_MAX_AGE_MS).
//
// Active-active (2 pods, no leader lock): same claim-transaction pattern as otpService.js; BullMQ jobs have
// deterministic ids. Never logs a code, a token or a plain e-mail (uid / 12-char emailHash only).
const { Queue, Worker } = require('bullmq');
const { ServerValue } = require('firebase-admin/database');
const O = require('./otp');
const L = require('./loginOtp');
const { buildLoginOtpEmail, buildNewDeviceEmail } = require('./otpMail');

const QUEUE_NAME = 'login-otp-queue';
const shortErr = (e) => String((e && (e.code || e.message)) || e).slice(0, 200);
const DEVICE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const defaultSleep = (ms) => new Promise((r) => setTimeout(r, ms));

function createLoginOtpService({
  db, auth, store, mailer, connection, hmacKey, allowlist = [], log = console, pod,
  env = process.env, now = () => Date.now(), sleep = defaultSleep, rand = Math.random,
  onCodeIssued = null, // in-process TEST hook only
}) {
  const cfg = L.loadConfig(env);
  const ttlMin = O.ttlMinutes(cfg.ttlSec);
  const sweepEnabled = String(env.LOGIN_OTP_ANON_SWEEP_ENABLED === undefined ? 'true' : env.LOGIN_OTP_ANON_SWEEP_ENABLED).toLowerCase() !== 'false';

  const queue = new Queue(QUEUE_NAME, {
    connection,
    defaultJobOptions: {
      attempts: 5, backoff: { type: 'exponential', delay: 2000 },
      removeOnComplete: { age: 3600 }, removeOnFail: { age: 7 * 24 * 3600 },
    },
  });
  queue.on('error', (e) => log.error('[login-queue] error', e.message));

  const reqRef = (anonUid) => db.ref(`login_requests/${anonUid}`);
  const safe = async (what, fn) => { try { await fn(); } catch (e) { log.error(`[login-otp] ${what} failed (reconcile will retry): ${shortErr(e)}`); } };

  /** Transaction on a whole node; a temporary 'value' listener keeps it cached (see claimTx.js). */
  async function txn(ref, fn) {
    const keep = () => {};
    ref.on('value', keep);
    try {
      await ref.once('value');
      return await ref.transaction(fn, undefined, false);
    } finally { ref.off('value', keep); }
  }

  async function getUserByEmailOrNull(email) {
    try { return await auth.getUserByEmail(email); }
    catch (e) { if (e && e.code === 'auth/user-not-found') return null; throw e; }
  }

  // ---- delayed jobs ---------------------------------------------------------------------------------
  async function scheduleDelete(anonUid, createdAt, statusAt) {
    const delay = typeof statusAt === 'number' ? Math.max(0, statusAt + cfg.deleteDelayMs - now()) : cfg.deleteDelayMs;
    await queue.add('login-delete', { anonUid, createdAt }, { jobId: L.jobId('del', anonUid, createdAt), delay });
  }
  async function scheduleExpire(anonUid, createdAt) {
    await queue.add('login-expire', { anonUid, createdAt }, { jobId: L.jobId('exp', anonUid, createdAt), delay: cfg.ttlSec * 1000 });
  }
  async function scheduleAnonDelete(anonUid) {
    await queue.add('login-anon-delete', { anonUid }, { jobId: L.anonDeleteJobId(anonUid), delay: cfg.anonDeleteDelayMs });
  }

  // ---- first outcome ----------------------------------------------------------------------------------
  async function writeNewOutcome(anonUid, outcome) {
    const res = await txn(reqRef(anonUid), (cur) => O.decideNewOutcome(cur, pod, outcome, ServerValue.TIMESTAMP));
    if (!res.committed) { log.warn(`[login-otp] ${anonUid}: ${outcome.status} not written (node changed/removed)`); return null; }
    const v = res.snapshot.val();
    log.log(`[login-otp] ${anonUid}: status=${outcome.status}`);
    if (O.isTerminal(outcome.status)) await safe('schedule delete', () => scheduleDelete(anonUid, v.createdAt, v.statusAt));
    return v;
  }

  /** Adds `retryAt` (server clock + longest PTTL of the blocking keys) to a limit outcome. Never throws. */
  async function withRetryAt(outcome, reasons, ctx) {
    try {
      const at = L.retryAtFor(now(), await store.blockMs(reasons, ctx));
      return at ? { ...outcome, retryAt: at } : outcome;
    } catch (e) { log.warn(`[login-otp] retryAt unavailable: ${shortErr(e)}`); return outcome; }
  }

  async function circuitAlert(extra) {
    if (await store.claimGlobalAlert().catch(() => true)) log.error(`[ALERT] login_otp_circuit_open ${extra}`);
  }

  // ---- new request -------------------------------------------------------------------------------------
  async function processNew(anonUid) {
    const ref = reqRef(anonUid);
    let claimed;
    try { claimed = await txn(ref, (cur) => O.decideClaimNew(cur, pod, ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[login-otp] claim failed ${anonUid}: ${shortErr(e)}`); return; }
    if (!claimed.committed) { log.log(`[login-otp] ${anonUid} claimed by another pod, skipping`); return; }
    const node = claimed.snapshot.val();
    const t0 = now();
    let sha = null;
    try {
      const email = L.normalizeEmail(node.email);
      const deviceId = typeof node.deviceId === 'string' && DEVICE_ID_RE.test(node.deviceId) ? node.deviceId : null;
      if (!email || !deviceId) {
        await writeNewOutcome(anonUid, { status: O.STATUS.ERROR, message: L.MESSAGES.error_invalid });
        return;
      }
      if (O.isOlderThan(node.createdAt, cfg.ttlSec, now())) {
        await writeNewOutcome(anonUid, { status: O.STATUS.EXPIRED, message: O.MESSAGES.expired, attemptsLeft: 0 });
        return;
      }
      sha = L.emailSha(email);
      const h = L.emailHash(email);

      // Limits: identical for every address (registered or not), so they never reveal eligibility.
      const anonCount = await store.countAnon(anonUid);
      const dec = L.decideRequestLimits({ anonCount, email: await store.peekEmail(sha) }, cfg, anonUid);
      if (!dec.ok) {
        log.warn(`[login-otp] ${anonUid}: limited reasons=${dec.reasons.join(',')} emailHash=${h}`);
        await writeNewOutcome(anonUid, await withRetryAt(dec, dec.reasons, { sha, anonUid }));
        return;
      }
      const pg = await store.peekGlobal();
      if (L.circuitOpen(pg, cfg)) {
        await circuitAlert(`hour=${pg.hour} day=${pg.day}`);
        await writeNewOutcome(anonUid, await withRetryAt({ status: O.STATUS.ERROR, message: L.MESSAGES.error_circuit }, L.circuitReasons(pg, cfg), { sha, anonUid }));
        return;
      }
      const gate = await store.reserveEmail(sha, anonUid, cfg);
      if (!gate.ok) {
        log.warn(`[login-otp] ${anonUid}: limited reasons=${gate.reason} emailHash=${h}`);
        await writeNewOutcome(anonUid, await withRetryAt(L.limitOutcome(gate.reason), [gate.reason], { sha, anonUid }));
        return;
      }

      // From here on the work is identical for every address; only the mail differs.
      const user = await getUserByEmailOrNull(email);
      const elig = L.checkEligibility(user, allowlist);
      const code = O.generateCode();
      await store.putCode(anonUid, L.hashLoginCode({ code, anonUid, createdAt: node.createdAt, email, key: hmacKey.key }), cfg.ttlSec);
      if (onCodeIssued) onCodeIssued({ anonUid, email, code, eligible: elig.ok });
      if (!elig.ok) {
        log.log(`[login-otp] ${anonUid}: no mail (not eligible: ${elig.reason}) emailHash=${h}`);
      } else if (!mailer.configured) {
        log.error(`[ALERT] login_otp_mail_failed emailHash=${h} reason=SMTP_NOT_CONFIGURED`);
      } else {
        // Not awaited: SMTP latency must not stretch the answer for eligible addresses (timing side channel).
        // The answer below is written after the same randomised delay for every address.
        void (async () => {
          try {
            const g = await store.countGlobal();
            if (g.hour > cfg.globalPerHour || g.day > cfg.globalPerDay) {
              await circuitAlert(`hour=${g.hour} day=${g.day}`); // answered like any other request, but no mail goes out
              return;
            }
            const info = await mailer.send(elig.email, buildLoginOtpEmail({ code, label: O.sanitizeLabel(node.label), ua: O.sanitizeUa(node.ua), ttlMin }));
            log.log(`[login-otp] ${anonUid}: code mail accepted emailHash=${h} messageId=${info.messageId}`);
          } catch (e) {
            // Answered with the generic 'sent' on purpose: an error here would reveal that the address is registered.
            log.error(`[ALERT] login_otp_mail_failed emailHash=${h} err=${shortErr(e)}`);
          }
        })();
      }
      // Timing equalisation: one randomised moment (measured from the claim) for every address.
      const wait = L.pickDelay(cfg, rand) - (now() - t0);
      if (wait > 0) await sleep(wait);
      const v = await writeNewOutcome(anonUid, L.sentOutcome());
      if (v) await safe('schedule expire', () => scheduleExpire(anonUid, v.createdAt));
    } catch (e) {
      log.error(`[login-otp] processing ${anonUid} failed: ${shortErr(e)}`);
      await safe('clear keys', () => store.clear(anonUid, sha));
      await safe('error status', () => writeNewOutcome(anonUid, { status: O.STATUS.ERROR, message: L.MESSAGES.error_internal }));
    }
  }

  // ---- attempt -------------------------------------------------------------------------------------------
  async function processAttempt(anonUid) {
    const ref = reqRef(anonUid);
    let claimed;
    try { claimed = await txn(ref, (cur) => O.decideAttemptClaim(cur, pod, now(), ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[login-otp] attempt claim failed ${anonUid}: ${shortErr(e)}`); return; }
    const cv = claimed.snapshot.val();
    if (!claimed.committed || !cv || !cv.attemptClaim || cv.attemptClaim.by !== pod) return;

    const email = L.normalizeEmail(cv.email);
    const sha = email ? L.emailSha(email) : null;
    const h = email ? L.emailHash(email) : 'invalid';
    let outcome; let trustedBefore = false; let verifiedUid = null;
    try {
      const stored = email ? await store.getCode(anonUid) : null;
      if (!stored) {
        outcome = O.decideAttemptOutcome({ stored: null, count: 0, match: false });
      } else if (await store.isLocked(sha)) {
        outcome = await withRetryAt({ status: O.STATUS.LOCKED, attemptsLeft: 0, message: L.MESSAGES.locked_email }, ['email_locked'], { sha, anonUid });
      } else {
        const count = await store.countAttempt(anonUid, cfg.ttlSec);
        let match = count <= O.MAX_ATTEMPTS && L.verifyLoginCode({ stored, code: cv.attemptClaim.value, anonUid, createdAt: cv.createdAt, email, key: hmacKey.key });
        let user = null;
        if (match) {
          // Re-check at the moment of success: a code for a non-eligible (decoy) or meanwhile disabled account must fail like a wrong code.
          user = await getUserByEmailOrNull(email);
          const elig = L.checkEligibility(user, allowlist);
          if (!elig.ok) { log.warn(`[login-otp] ${anonUid}: matching code but not eligible (${elig.reason}) emailHash=${h}`); match = false; }
        }
        outcome = O.decideAttemptOutcome({ stored, count, match });
        if (!match && outcome.status !== O.STATUS.EXPIRED) {
          const wrongToday = await store.countWrong(sha);
          if (L.shouldLock(wrongToday, cfg)) {
            if (await store.lock(sha, cfg.lockSec)) log.error(`[ALERT] login_otp_lock emailHash=${h} wrong=${wrongToday}`);
            outcome = await withRetryAt({ status: O.STATUS.LOCKED, attemptsLeft: 0, message: L.MESSAGES.locked_email }, ['email_locked'], { sha, anonUid });
          }
        }
        if (outcome.status === O.STATUS.VERIFIED) {
          verifiedUid = user.uid;
          const devRef = db.ref(`devices/${user.uid}/${cv.deviceId}`);
          trustedBefore = ((await devRef.once('value')).val() || {}).trusted === true;
          // Trust the device BEFORE publishing the token: the client's gate reads devices/{uid}/{deviceId} right after sign-in.
          await devRef.set({ trusted: true, label: O.sanitizeLabel(cv.label), ua: O.sanitizeUa(cv.ua), verifiedAt: ServerValue.TIMESTAMP });
          outcome = { status: O.STATUS.VERIFIED, token: await auth.createCustomToken(user.uid) }; // NO developer claims
        }
      }
    } catch (e) {
      log.error(`[login-otp] attempt ${anonUid} failed: ${shortErr(e)}`);
      outcome = { status: O.STATUS.SENT, message: L.MESSAGES.error_internal }; // keep attemptsLeft, drop the attempt
      verifiedUid = null;
    }

    let res;
    try { res = await txn(ref, (cur) => L.decideLoginFinish(cur, pod, outcome, ServerValue.TIMESTAMP)); }
    catch (e) { log.error(`[login-otp] attempt finish failed ${anonUid}: ${shortErr(e)}`); return; }
    if (!res.committed) { log.warn(`[login-otp] ${anonUid}: attempt result not written (claim lost)`); return; }
    const v = res.snapshot.val();
    log.log(`[login-otp] ${anonUid}: attempt -> status=${outcome.status}${outcome.attemptsLeft !== undefined ? ` attemptsLeft=${outcome.attemptsLeft}` : ''}`);

    if (O.isTerminal(outcome.status)) {
      await safe('clear keys', () => store.clear(anonUid, sha));
      await safe('schedule delete', () => scheduleDelete(anonUid, v.createdAt, v.statusAt));
      if (outcome.status === O.STATUS.VERIFIED) {
        log.log(`[login-otp] ${anonUid}: login ok uid=${verifiedUid} emailHash=${h} newDevice=${!trustedBefore}`);
        await safe('clear wrong counter', () => store.clearWrong(sha));
        await safe('schedule anon delete', () => scheduleAnonDelete(anonUid));
        if (!trustedBefore) {
          await safe('new-device mail', async () => {
            const info = await mailer.send(email, buildNewDeviceEmail({ label: v.label, ua: v.ua, at: now() }));
            log.log(`[login-otp] ${anonUid}: new-device mail accepted messageId=${info.messageId}`);
          });
        }
      }
    } else if (/^[0-9]{6}$/.test(String(v.attempt))) {
      await processAttempt(anonUid); // a newer code was submitted meanwhile
    }
  }

  // ---- expiry / stale handling -----------------------------------------------------------------------------
  async function expireSent(anonUid, createdAt) {
    const res = await txn(reqRef(anonUid), (cur) => O.decideExpire(cur, ServerValue.TIMESTAMP, createdAt));
    if (!res.committed) return false;
    const v = res.snapshot.val();
    log.log(`[login-otp] ${anonUid}: status=expired`);
    const email = L.normalizeEmail(v.email);
    await safe('clear keys', () => store.clear(anonUid, email ? L.emailSha(email) : null));
    await safe('schedule delete', () => scheduleDelete(anonUid, v.createdAt, v.statusAt));
    return true;
  }

  async function failStale(anonUid) {
    const res = await txn(reqRef(anonUid), (cur) => (
      O.classifyNode(cur, { now: now() }) === 'stale-claim'
        ? O.decideStaleFail(cur, ServerValue.TIMESTAMP, { status: O.STATUS.ERROR, message: L.MESSAGES.error_internal }) : undefined));
    if (!res.committed) return;
    const v = res.snapshot.val();
    log.error(`[login-otp] ${anonUid}: claim by ${v.claimedBy} never finished, marked error`);
    const email = L.normalizeEmail(v.email);
    await safe('clear keys', () => store.clear(anonUid, email ? L.emailSha(email) : null));
    await safe('schedule delete', () => scheduleDelete(anonUid, v.createdAt, v.statusAt));
  }

  // ---- dispatch -----------------------------------------------------------------------------------------------
  /** source 'event' = Firebase listener, 'reconcile' = startup / periodic sweep (also does the Redis checks). */
  async function handleNode(anonUid, node, source = 'event') {
    const action = O.classifyNode(node, { now: now() });
    if (action === 'new') return processNew(anonUid);
    if (action === 'attempt') return processAttempt(anonUid);
    if (action === 'schedule-delete') return safe('schedule delete', () => scheduleDelete(anonUid, node.createdAt, node.statusAt));
    if (source !== 'reconcile') return undefined;
    if (action === 'stale-claim') return failStale(anonUid);
    if (action === 'check-expiry') {
      const since = typeof node.statusAt === 'number' ? node.statusAt : node.createdAt;
      if (O.isOlderThan(since, cfg.ttlSec, now()) || !(await store.hasCode(anonUid))) return expireSent(anonUid, node.createdAt);
    }
    return undefined;
  }

  // Per-request in-process serialisation (cross-pod safety comes from the transactions).
  const chains = new Map();
  function serial(key, fn) {
    const prev = chains.get(key) || Promise.resolve();
    const p = prev.then(fn).catch((e) => log.error(`[login-otp] handler error ${key}: ${shortErr(e)}`));
    chains.set(key, p);
    p.then(() => { if (chains.get(key) === p) chains.delete(key); });
    return p;
  }
  const dispatch = (snap, source) => serial(snap.key, () => handleNode(snap.key, snap.val(), source));

  async function reconcile() {
    const all = (await db.ref('login_requests').once('value')).val() || {};
    let n = 0;
    for (const [anonUid, node] of Object.entries(all)) {
      n++;
      await serial(anonUid, () => handleNode(anonUid, node, 'reconcile'));
    }
    return { scanned: n };
  }

  // ---- sweeper: forgotten anonymous users ---------------------------------------------------------------------
  /** Deletes anonymous users (no provider/e-mail/phone/claims) older than LOGIN_OTP_ANON_MAX_AGE_MS (24 h). Idempotent. */
  async function sweepAnonymousUsers() {
    const adminsVal = (await db.ref('admins').once('value')).val() || {};
    const protectedUids = Object.keys(adminsVal).filter((x) => adminsVal[x]);
    let pageToken; let scanned = 0; const doomed = [];
    do {
      const res = await auth.listUsers(1000, pageToken);
      scanned += res.users.length;
      doomed.push(...L.selectStaleAnonymous(res.users, now(), { maxAgeMs: cfg.anonMaxAgeMs, protectedUids, max: cfg.sweepMaxPerRun - doomed.length }));
      pageToken = doomed.length >= cfg.sweepMaxPerRun ? undefined : res.pageToken;
    } while (pageToken);
    let deleted = 0;
    if (doomed.length && sweepEnabled) {
      for (let i = 0; i < doomed.length; i += 1000) {
        const r = await auth.deleteUsers(doomed.slice(i, i + 1000));
        deleted += r.successCount;
        if (r.failureCount) log.error(`[login-otp] anonymous sweep: ${r.failureCount} deletions failed`);
      }
    }
    log.log(`[login-otp] anonymous sweep scanned=${scanned} stale=${doomed.length} deleted=${deleted} enabled=${sweepEnabled}`);
    return { scanned, stale: doomed.length, deleted };
  }

  // ---- listeners ----------------------------------------------------------------------------------------------
  let rootRef = null; let onAdded = null; let onChanged = null;
  function start() {
    rootRef = db.ref('login_requests');
    onAdded = (s) => dispatch(s, 'event');
    onChanged = (s) => dispatch(s, 'event');
    rootRef.on('child_added', onAdded);
    rootRef.on('child_changed', onChanged);
    log.log(`[login-otp] listening (pod=${pod}) ttl=${cfg.ttlSec}s deleteDelay=${cfg.deleteDelayMs}ms mail=${mailer.describe()} hmac=${hmacKey.source} sweep=${sweepEnabled}`);
    if (!mailer.configured) log.error('[ALERT] login_otp_mail_failed SMTP_USER/SMTP_APP_PASSWORD not set: nobody can log in on the web');
    reconcile().then((r) => log.log(`[login-otp] startup reconcile scanned=${r.scanned}`))
      .catch((e) => log.error(`[login-otp] startup reconcile failed: ${shortErr(e)}`));
  }
  function detach() {
    if (rootRef) { rootRef.off('child_added', onAdded); rootRef.off('child_changed', onChanged); rootRef = null; }
  }

  // ---- worker ---------------------------------------------------------------------------------------------------
  const jobs = {
    'login-expire': async ({ anonUid, createdAt }) => { await expireSent(anonUid, createdAt); },
    'login-delete': async ({ anonUid, createdAt }) => {
      const res = await txn(reqRef(anonUid), (cur) => L.decideDelete(cur, createdAt));
      // No Redis cleanup here on purpose: the keys were already dropped when the node became terminal, and a
      // NEWER request of the same anonymous uid (re-created after the client deleted the old node) may own them now.
      if (res.committed) log.log(`[login-otp] ${anonUid}: request node deleted`);
    },
    'login-anon-delete': async ({ anonUid }) => {
      let u;
      try { u = await auth.getUser(anonUid); } catch (e) { if (e && e.code === 'auth/user-not-found') return; throw e; }
      // Only ever an anonymous account (never a real user, whatever the job data says).
      if ((u.providerData || []).length > 0 || u.email || u.phoneNumber) { log.warn(`[login-otp] ${anonUid}: not anonymous, not deleted`); return; }
      await auth.deleteUser(anonUid);
      log.log(`[login-otp] ${anonUid}: anonymous user deleted`);
    },
  };
  const worker = new Worker(QUEUE_NAME, async (job) => {
    const fn = jobs[job.name];
    if (!fn) throw new Error(`unknown login-otp job ${job.name}`);
    return fn(job.data);
  }, { connection, concurrency: 2 });
  worker.on('error', (e) => log.error('[login-otp-worker] error:', e.message));
  worker.on('failed', (job, e) => log.error(`[login-otp] job ${job && job.name} failed: ${e.message}`));

  return { start, detach, reconcile, sweepAnonymousUsers, handleNode, worker, queue, jobs, config: cfg };
}

module.exports = { createLoginOtpService, QUEUE_NAME };
