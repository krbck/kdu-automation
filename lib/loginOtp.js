// Pure logic of the passwordless WEB LOGIN (no I/O). Reuses the generic building blocks of the device OTP
// (otp.js: statuses, claim/attempt/expire/delete node transitions, HMAC code hashing, classification).
//
// login_requests/{anonUid} contract (client: email, deviceId, label, ua, createdAt, attempt; server the rest):
//   status: 'sent' | 'verified' | 'locked' | 'expired' | 'rate_limited' | 'error'
//   statusAt (TIMESTAMP), attemptsLeft, message (Turkish), token (ONLY with status 'verified')
//   retryAt (epoch ms) with rate_limited / locked (limits) and the circuit-open 'error': server clock + PTTL of the
//   Redis key that blocks (the LAST one to expire). The client keeps NO lock state: it shows a countdown from retryAt,
//   and after a reload simply asks again; the server answers the same retryAt at once (deleting the key unlocks).
//   server-only bookkeeping: claimedBy, claimedAt, attemptClaim {by, at, value}
//
// ENUMERATION RESISTANCE: the server answers an eligible and a non-eligible e-mail with the SAME status,
// the SAME message and the SAME attemptsLeft after a randomised delay. A code (and its Redis state) is
// created in BOTH cases; only for an eligible user it is also mailed. Attempts on a non-eligible e-mail
// therefore count down and lock exactly like real ones, and can never succeed (eligibility is re-checked
// when a code matches).
const crypto = require('node:crypto');
const O = require('./otp');

const STATUS = O.STATUS;

// ---- messages -----------------------------------------------------------------------------------
const MESSAGES = Object.freeze({
  // Generic on purpose: identical for registered and unregistered addresses.
  sent: 'Kayıtlıysa e-posta adresine bir kod gönderildi.',
  rate_limited_request: 'Çok fazla kod istediniz. Lütfen bir saat sonra tekrar deneyin.',
  rate_limited_email: 'Bu e-posta adresi için kısa süre önce kod istendi. Lütfen bir süre bekleyip tekrar deneyin.',
  rate_limited_code_exists: 'Bu e-posta adresi için zaten geçerli bir kod var. Gelen kutunuzu kontrol edin veya birkaç dakika bekleyin.',
  locked_email: 'Bu e-posta adresi için çok fazla hatalı deneme yapıldı. Lütfen 24 saat sonra tekrar deneyin.',
  error_circuit: 'Giriş kodu servisi şu anda kullanılamıyor. Lütfen daha sonra tekrar deneyin.',
  error_invalid: 'Geçersiz istek.',
  error_internal: O.MESSAGES.error_internal,
});

// ---- configuration (env-overridable) ----------------------------------------------------------------
const DEFAULTS = Object.freeze({
  ttlSec: 600,
  deleteDelayMs: 60000, // node deletion after a terminal status (token only lives this long)
  anonDeleteDelayMs: 5 * 60000, // deleteUser(anonUid) after a successful login
  delayMinMs: 1500, delayMaxMs: 3000, // timing equalisation of the first answer
  anonPerHour: 3,
  emailGapSec: 60, emailPerHour: 3, emailPerDay: 8,
  wrongPerDay: 15, lockSec: 24 * 3600,
  globalPerHour: 40, globalPerDay: 150,
  anonMaxAgeMs: 86400000, // sweeper: anonymous users older than 24 h are deleted (shorter would burn the per-IP sign-up quota for returning browsers)
  sweepMaxPerRun: 500,
});

const num = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) && n >= 0 ? n : d; };

/** Reads every limit from env (LOGIN_OTP_*), falling back to the documented defaults. */
function loadConfig(env = process.env) {
  const e = (k) => env[`LOGIN_OTP_${k}`];
  const c = {
    ttlSec: num(e('TTL_SECONDS'), DEFAULTS.ttlSec) || DEFAULTS.ttlSec,
    deleteDelayMs: num(e('DELETE_DELAY_MS'), DEFAULTS.deleteDelayMs),
    anonDeleteDelayMs: num(e('ANON_DELETE_DELAY_MS'), DEFAULTS.anonDeleteDelayMs),
    delayMinMs: num(e('DELAY_MIN_MS'), DEFAULTS.delayMinMs),
    delayMaxMs: num(e('DELAY_MAX_MS'), DEFAULTS.delayMaxMs),
    anonPerHour: num(e('ANON_PER_HOUR'), DEFAULTS.anonPerHour),
    emailGapSec: num(e('EMAIL_GAP_SECONDS'), DEFAULTS.emailGapSec),
    emailPerHour: num(e('EMAIL_PER_HOUR'), DEFAULTS.emailPerHour),
    emailPerDay: num(e('EMAIL_PER_DAY'), DEFAULTS.emailPerDay),
    wrongPerDay: num(e('WRONG_PER_DAY'), DEFAULTS.wrongPerDay),
    lockSec: num(e('LOCK_SECONDS'), DEFAULTS.lockSec),
    globalPerHour: num(e('GLOBAL_PER_HOUR'), DEFAULTS.globalPerHour),
    globalPerDay: num(e('GLOBAL_PER_DAY'), DEFAULTS.globalPerDay),
    anonMaxAgeMs: num(e('ANON_MAX_AGE_MS'), DEFAULTS.anonMaxAgeMs),
    sweepMaxPerRun: num(e('SWEEP_MAX_PER_RUN'), DEFAULTS.sweepMaxPerRun),
  };
  if (c.delayMaxMs < c.delayMinMs) c.delayMaxMs = c.delayMinMs;
  return c;
}

// ---- e-mail normalisation & hashing ---------------------------------------------------------------------
const EMAIL_RE = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/; // same as the RTDB rule (database.rules.json)

/** trim + lower-case; returns null when it is not a plausible address (the rules already enforce this for clients). */
function normalizeEmail(raw) {
  if (typeof raw !== 'string') return null;
  const e = raw.trim().toLowerCase();
  return e.length >= 3 && e.length <= 254 && EMAIL_RE.test(e) ? e : null;
}
const emailSha = (email) => crypto.createHash('sha256').update(email).digest('hex');
/** 12-char identifier that may be logged (never the e-mail itself). */
const emailHash = (email) => emailSha(email).slice(0, 12);

// ---- eligibility (identical rule for the device OTP) -----------------------------------------------------
/** exists, enabled, emailVerified, (claim kdu === true OR allowlisted). The `reason` is for LOGS only. */
const checkEligibility = O.checkEligibility;

// ---- code binding ---------------------------------------------------------------------------------------
// The HMAC input binds the code to this very request: anonUid + createdAt + sha256(email). A code for one
// request can therefore never verify another (other anonymous uid, other attempt of the same uid, other e-mail).
const bindUid = (anonUid) => `login:${anonUid}`;
const bindCtx = (createdAt, email) => `${createdAt}:${emailSha(email)}`;
const hashLoginCode = ({ code, anonUid, createdAt, email, key, salt }) =>
  O.hashCode({ code, uid: bindUid(anonUid), deviceId: bindCtx(createdAt, email), key, salt });
const verifyLoginCode = ({ stored, code, anonUid, createdAt, email, key }) =>
  O.verifyCode({ stored, code, uid: bindUid(anonUid), deviceId: bindCtx(createdAt, email), key });

// ---- limits ---------------------------------------------------------------------------------------------
/**
 * Decision for a NEW request, from the Redis snapshot (see loginOtpStore.peek*). Order matters; all of these
 * are independent of whether the address is registered (limits apply to every address alike), so a limit
 * answer never reveals eligibility.
 *  anon:   {count}            per anonymous uid, INCR count (this request included)
 *  email:  {locked, gapActive, codeOwner, hourCount, dayCount}   BEFORE this request
 */
function blockingReasons({ anonCount, email }, cfg, anonUid) {
  const r = [];
  if (anonCount > cfg.anonPerHour) r.push('anon_hour');
  if (email.locked) r.push('email_locked');
  if (email.codeOwner && email.codeOwner !== anonUid) r.push('code_exists');
  if (email.gapActive) r.push('email_gap');
  if (email.hourCount >= cfg.emailPerHour) r.push('email_hour');
  if (email.dayCount >= cfg.emailPerDay) r.push('email_day');
  return r;
}

/** First blocking reason decides status/message; `reasons` (all of them) decide `retryAt` (the LAST one to expire). */
function decideRequestLimits(input, cfg, anonUid) {
  const reasons = blockingReasons(input, cfg, anonUid);
  return reasons.length ? { ...limitOutcome(reasons[0]), reasons } : { ok: true };
}

/** Epoch ms at which the blocking Redis key(s) expire, from a PTTL in ms (<= 0: key gone/no TTL -> no retryAt). */
const retryAtFor = (nowMs, pttlMs) => (Number.isFinite(pttlMs) && pttlMs > 0 ? nowMs + Math.ceil(pttlMs) : undefined);

/** Maps a limit reason (peek decision or the store's atomic gate) to what the client is told. */
function limitOutcome(reason) {
  switch (reason) {
    case 'anon_hour': return { ok: false, reason, status: STATUS.RATE_LIMITED, message: MESSAGES.rate_limited_request, attemptsLeft: 0 };
    case 'email_locked': return { ok: false, reason, status: STATUS.LOCKED, message: MESSAGES.locked_email, attemptsLeft: 0 };
    case 'code_exists': return { ok: false, reason, status: STATUS.RATE_LIMITED, message: MESSAGES.rate_limited_code_exists, attemptsLeft: 0 };
    default: return { ok: false, reason, status: STATUS.RATE_LIMITED, message: MESSAGES.rate_limited_email, attemptsLeft: 0 }; // gap / hour / day
  }
}

/** Global mail budget (real mails only). `peek` = counters BEFORE this mail. */
const circuitReasons = (peek, cfg) => [
  ...(peek.hour >= cfg.globalPerHour ? ['global_hour'] : []),
  ...(peek.day >= cfg.globalPerDay ? ['global_day'] : []),
];
const circuitOpen = (peek, cfg) => circuitReasons(peek, cfg).length > 0;

/** Wrong-attempt accounting per e-mail: lock when the daily budget is used up. */
const shouldLock = (wrongToday, cfg) => wrongToday >= cfg.wrongPerDay;

/** Random delay in [min, max] ms; `rand` injectable (0 <= r < 1). */
const pickDelay = (cfg, rand = Math.random) => cfg.delayMinMs + Math.floor(rand() * (cfg.delayMaxMs - cfg.delayMinMs + 1));

/** What the client sees for an accepted request, eligible or not. Single source => equality is testable. */
function sentOutcome() {
  return { status: STATUS.SENT, attemptsLeft: O.MAX_ATTEMPTS, message: MESSAGES.sent };
}

// ---- node transitions (pure transaction functions; undefined = abort) -----------------------------------------
const isNode = (cur) => cur && typeof cur === 'object';
const without = (o, keys) => { const r = { ...o }; for (const k of keys) delete r[k]; return r; };

/**
 * Finish an attempt. Same as otp.decideAttemptFinish but a 'verified' outcome carries the custom token and
 * is written in ONE update {status, token, statusAt} (attemptsLeft/message are removed so a verified node
 * has exactly these fields). The consumed `attempt` is dropped, a newer one is kept.
 */
function decideLoginFinish(cur, pod, outcome, stamp) {
  if (!isNode(cur) || !cur.attemptClaim || cur.attemptClaim.by !== pod) return undefined;
  const drop = ['attemptClaim'];
  if (cur.attempt === cur.attemptClaim.value) drop.push('attempt');
  const base = without(cur, drop);
  if (outcome.status === STATUS.VERIFIED) {
    if (!outcome.token) return undefined;
    return { ...without(base, ['attemptsLeft', 'message', 'retryAt']), status: STATUS.VERIFIED, token: outcome.token, statusAt: stamp };
  }
  const next = { ...base, status: outcome.status, statusAt: stamp };
  if (outcome.attemptsLeft !== undefined) next.attemptsLeft = outcome.attemptsLeft;
  if (typeof outcome.retryAt === 'number') next.retryAt = outcome.retryAt; else delete next.retryAt;
  if (outcome.message === undefined) delete next.message; else next.message = outcome.message;
  return next;
}

/** Deletion: a terminal node of THE SAME request only (never an unrelated newer one). */
const decideDelete = O.decideDelete;

// ---- sweeper ----------------------------------------------------------------------------------------------
/**
 * Anonymous users older than maxAgeMs. Strict on purpose, because it deletes accounts: no provider, no e-mail,
 * no phone, no custom claims, not disabled-by-an-admin, not an admin. `users` = UserRecord-like list.
 */
function selectStaleAnonymous(users, nowMs, { maxAgeMs = DEFAULTS.anonMaxAgeMs, protectedUids = [], max = DEFAULTS.sweepMaxPerRun } = {}) {
  const prot = new Set(protectedUids);
  const out = [];
  for (const u of users) {
    if (out.length >= max) break;
    if (!u || (u.providerData && u.providerData.length > 0)) continue;
    if (u.email || u.phoneNumber) continue;
    if (u.customClaims && Object.keys(u.customClaims).length > 0) continue;
    if (u.disabled || prot.has(u.uid)) continue;
    const created = Date.parse(u.metadata && u.metadata.creationTime);
    if (!Number.isFinite(created) || nowMs - created < maxAgeMs) continue;
    out.push(u.uid);
  }
  return out;
}

/** Deterministic, colon-free BullMQ job id (anonUid + createdAt identify the request instance). */
const jobId = (kind, anonUid, createdAt) =>
  `login-${kind}-${crypto.createHash('sha256').update(`${anonUid}\n${createdAt}`).digest('hex').slice(0, 40)}`;
const anonDeleteJobId = (anonUid) => `login-anon-${crypto.createHash('sha256').update(anonUid).digest('hex').slice(0, 40)}`;

module.exports = {
  STATUS, MESSAGES, DEFAULTS, loadConfig, normalizeEmail, emailSha, emailHash, checkEligibility,
  hashLoginCode, verifyLoginCode, blockingReasons, decideRequestLimits, limitOutcome, retryAtFor, circuitReasons, circuitOpen, shouldLock, pickDelay, sentOutcome,
  decideLoginFinish, decideDelete, selectStaleAnonymous, jobId, anonDeleteJobId, EMAIL_RE,
};
