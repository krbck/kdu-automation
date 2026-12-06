// Pure logic of the web "device registration OTP" (no I/O): statuses, messages, rate/attempt
// decisions, code hashing, RTDB node transitions (used inside transactions) and node classification.
//
// device_requests/{uid}/{deviceId} contract (client writes createdAt/label/ua/attempt, server the rest):
//   status: 'sent' | 'verified' | 'locked' | 'expired' | 'rate_limited' | 'error'
//   statusAt (TIMESTAMP), attemptsLeft (number), message (Turkish, optional)
//   retryAt (epoch ms, only with 'rate_limited': server clock + Redis key PTTL; the client shows the countdown)
//   server-only bookkeeping: claimedBy, claimedAt, attemptClaim {by, at, value}
const crypto = require('node:crypto');

const STATUS = Object.freeze({
  SENT: 'sent', VERIFIED: 'verified', LOCKED: 'locked', EXPIRED: 'expired', RATE_LIMITED: 'rate_limited', ERROR: 'error',
});
const TERMINAL = new Set(['verified', 'locked', 'expired', 'rate_limited', 'error']);
const isTerminal = (s) => TERMINAL.has(s);

const MAX_ATTEMPTS = 5;
const RATE_MAX = 3;
const RATE_WINDOW_SEC = 3600;
const DEFAULT_TTL_SEC = 600;
const DEFAULT_DELETE_DELAY_MS = 60000;
const NEW_CLAIM_STALE_MS = 120000; // claimed, no status yet: the claiming pod most likely died
const ATTEMPT_CLAIM_STALE_MS = 30000;
const LABEL_MAX = 64;
const UA_MAX = 256;

/** Whole minutes shown to the user for a TTL in seconds (min 1). Shared by the status message and the mail. */
const ttlMinutes = (ttlSec) => Math.max(1, Math.round(ttlSec / 60));

const MESSAGES = Object.freeze({
  sent: (ttlMin) => `Doğrulama kodu e-posta adresinize gönderildi. Kod ${ttlMin} dakika geçerlidir.`,
  verified: 'Cihaz doğrulandı.',
  locked: 'Çok fazla hatalı deneme yaptınız. Lütfen yeni bir kod isteyin.',
  expired: 'Kodun süresi doldu. Lütfen yeni bir kod isteyin.',
  rate_limited: 'Çok fazla kod istediniz. Lütfen bir saat sonra tekrar deneyin.',
  error_user: 'Bu hesap için cihaz doğrulaması yapılamıyor.',
  error_mail: 'Doğrulama e-postası gönderilemedi. Lütfen daha sonra tekrar deneyin.',
  error_internal: 'Bir hata oluştu. Lütfen daha sonra tekrar deneyin.',
  wrong: (left) => `Kod hatalı. Kalan deneme hakkı: ${left}.`,
});

// ---- text sanitising ----------------------------------------------------------------------
/** Client-supplied label/ua end up in e-mails and in devices/: strip control chars, collapse spaces, cap length. */
function sanitizeText(s, max) {
  if (typeof s !== 'string') return '';
  // eslint-disable-next-line no-control-regex
  const t = s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > max ? t.slice(0, max).trimEnd() : t;
}
const sanitizeLabel = (s) => sanitizeText(s, LABEL_MAX) || 'Bilinmeyen cihaz';
const sanitizeUa = (s) => sanitizeText(s, UA_MAX) || 'Bilinmiyor';

// ---- eligibility --------------------------------------------------------------------------
/** uid must exist in Auth, be enabled, emailVerified and carry kdu === true (or be on the transitional allowlist). */
function checkEligibility(user, allowlist = []) {
  if (!user) return { ok: false, reason: 'user_not_found' };
  if (user.disabled) return { ok: false, reason: 'user_disabled' };
  if (user.emailVerified !== true) return { ok: false, reason: 'email_not_verified' };
  if (!user.email) return { ok: false, reason: 'no_email' };
  const claim = !!(user.customClaims && user.customClaims.kdu === true);
  const email = String(user.email).toLowerCase();
  const listed = allowlist.some((e) => String(e).toLowerCase() === email);
  if (!claim && !listed) return { ok: false, reason: 'not_authorized' };
  return { ok: true, email: user.email };
}

// ---- rate limit & attempts ------------------------------------------------------------------
/** `count` = value of the Redis INCR counter AFTER counting this request. */
function decideRate(count, max = RATE_MAX) {
  return { allowed: count <= max, remaining: Math.max(0, max - count) };
}

/**
 * Outcome of one submitted code. `stored` = Redis hash value or null (expired),
 * `count` = attempt counter after counting this attempt, `match` = code matched.
 */
function decideAttemptOutcome({ stored, count, match, max = MAX_ATTEMPTS }) {
  if (!stored) return { status: STATUS.EXPIRED, message: MESSAGES.expired };
  if (count > max) return { status: STATUS.LOCKED, attemptsLeft: 0, message: MESSAGES.locked };
  if (match) return { status: STATUS.VERIFIED, attemptsLeft: Math.max(0, max - count), message: MESSAGES.verified };
  const left = max - count;
  if (left <= 0) return { status: STATUS.LOCKED, attemptsLeft: 0, message: MESSAGES.locked };
  return { status: STATUS.SENT, attemptsLeft: left, message: MESSAGES.wrong(left), wrong: true };
}

// ---- code & hash ------------------------------------------------------------------------------
const generateCode = (randomInt = crypto.randomInt) => String(randomInt(0, 1000000)).padStart(6, '0');

/**
 * HMAC key. A 6-digit code has only 10^6 values, so a plain or merely salted hash is brute-forced
 * in milliseconds by anyone who can read Redis. A SERVER-SIDE KEY (never stored in Redis) prevents
 * that. Order: OTP_HMAC_SECRET (optional) -> derived from the Firebase service-account private key
 * (same on every pod, never in Redis) -> none (random salt only, loud warning).
 */
function resolveHmacKey(env = process.env, serviceAccountPrivateKey = '') {
  if (env.OTP_HMAC_SECRET) return { key: Buffer.from(env.OTP_HMAC_SECRET), source: 'OTP_HMAC_SECRET' };
  if (serviceAccountPrivateKey) {
    const key = crypto.createHmac('sha256', 'kdu-otp-hmac-v1').update(serviceAccountPrivateKey).digest();
    return { key, source: 'service-account-derived' };
  }
  return { key: Buffer.alloc(0), source: 'none' };
}

const hmacHex = (key, salt, uid, deviceId, code) =>
  crypto.createHmac('sha256', key).update(`${salt}\n${uid}\n${deviceId}\n${code}`).digest('hex');

/** Stored value: `salt:hmac`. The per-code salt makes equal codes differ; uid/deviceId bind the hash to the request. */
function hashCode({ code, uid, deviceId, key, salt = crypto.randomBytes(16).toString('hex') }) {
  return `${salt}:${hmacHex(key, salt, uid, deviceId, code)}`;
}

function verifyCode({ stored, code, uid, deviceId, key }) {
  if (typeof stored !== 'string' || typeof code !== 'string') return false;
  const i = stored.indexOf(':');
  if (i < 1) return false;
  const salt = stored.slice(0, i);
  const want = Buffer.from(stored.slice(i + 1), 'hex');
  const got = Buffer.from(hmacHex(key, salt, uid, deviceId, code), 'hex');
  if (want.length !== got.length || got.length === 0) return false;
  return crypto.timingSafeEqual(want, got);
}

// ---- RTDB node transitions (pure transaction functions; undefined = abort) ------------------
const isNode = (cur) => cur && typeof cur === 'object';
const withoutKeys = (o, keys) => { const r = { ...o }; for (const k of keys) delete r[k]; return r; };

/** First claim of a fresh request: no status and nobody claimed it yet. */
function decideClaimNew(cur, pod, stamp) {
  if (!isNode(cur) || cur.status || cur.claimedBy) return undefined;
  return { ...cur, claimedBy: pod, claimedAt: stamp };
}

/** Write the first status (sent / error / expired / rate_limited): only the claiming pod, only while status is unset. */
function decideNewOutcome(cur, pod, outcome, stamp) {
  if (!isNode(cur) || cur.status || cur.claimedBy !== pod) return undefined;
  return { ...cur, ...pickOutcome(outcome), statusAt: stamp };
}

const pickOutcome = (o) => {
  const r = { status: o.status };
  if (o.attemptsLeft !== undefined) r.attemptsLeft = o.attemptsLeft;
  if (o.message) r.message = o.message;
  if (typeof o.retryAt === 'number') r.retryAt = o.retryAt;
  return r;
};

/** Take ownership of the submitted `attempt` (status 'sent'); a stale foreign claim may be taken over. */
function decideAttemptClaim(cur, pod, now, stamp, staleMs = ATTEMPT_CLAIM_STALE_MS) {
  if (!isNode(cur) || cur.status !== STATUS.SENT || !/^[0-9]{6}$/.test(String(cur.attempt))) return undefined;
  const c = cur.attemptClaim;
  if (c && typeof c.at === 'number' && now - c.at <= staleMs) return undefined;
  if (c && typeof c.at !== 'number' && c.by) return undefined; // claim time not resolved yet: still fresh
  return { ...cur, attemptClaim: { by: pod, at: stamp, value: cur.attempt } };
}

/** Apply the verified outcome atomically: drop attemptClaim, drop the consumed attempt (keep a newer one). */
function decideAttemptFinish(cur, pod, outcome, stamp) {
  if (!isNode(cur) || !cur.attemptClaim || cur.attemptClaim.by !== pod) return undefined;
  const drop = ['attemptClaim'];
  if (cur.attempt === cur.attemptClaim.value) drop.push('attempt');
  const next = { ...withoutKeys(cur, drop), ...pickOutcome(outcome), statusAt: stamp };
  if (outcome.message === undefined) delete next.message;
  return next;
}

/** 'sent' -> 'expired' (guarded: a verified/locked request is never overwritten). */
function decideExpire(cur, stamp, createdAt) {
  if (!isNode(cur) || cur.status !== STATUS.SENT) return undefined;
  if (createdAt !== undefined && cur.createdAt !== createdAt) return undefined; // a newer request, not ours
  return { ...cur, status: STATUS.EXPIRED, message: MESSAGES.expired, statusAt: stamp, attemptsLeft: 0 };
}

/** Request with no status that nobody finished (claim older than the stale window, or never claimed and too old). */
function decideStaleFail(cur, stamp, outcome) {
  if (!isNode(cur) || cur.status) return undefined;
  return { ...cur, ...pickOutcome(outcome), statusAt: stamp };
}

/** Deletion transaction: only a terminal node of THE SAME request (createdAt) is removed. null = delete. */
function decideDelete(cur, createdAt) {
  if (!isNode(cur) || !isTerminal(cur.status)) return undefined;
  if (createdAt !== undefined && cur.createdAt !== createdAt) return undefined;
  return null;
}

// ---- classification (what should a pod do with a node it sees?) ----------------------------
/**
 * @returns one of 'new' | 'stale-claim' | 'attempt' | 'check-expiry' | 'schedule-delete' | 'none'
 *  new            no status, nobody claimed it: try to claim and process
 *  stale-claim    claimed but never finished (pod died): mark error
 *  attempt        status sent + a well-formed attempt present
 *  check-expiry   status sent, no attempt (reconcile: is the Redis hash gone / TTL passed?)
 *  schedule-delete  terminal status: make sure a deletion job exists
 */
function classifyNode(node, { now = Date.now(), staleClaimMs = NEW_CLAIM_STALE_MS } = {}) {
  if (!isNode(node)) return 'none';
  if (!node.status) {
    if (!node.claimedBy) return 'new';
    const at = typeof node.claimedAt === 'number' ? node.claimedAt : now;
    return now - at > staleClaimMs ? 'stale-claim' : 'none';
  }
  if (node.status === STATUS.SENT) return /^[0-9]{6}$/.test(String(node.attempt)) ? 'attempt' : 'check-expiry';
  if (isTerminal(node.status)) return 'schedule-delete';
  return 'none';
}

/** Is the request older than the OTP validity? (createdAt = server timestamp number) */
const isOlderThan = (createdAt, ttlSec, now = Date.now()) => typeof createdAt === 'number' && now - createdAt > ttlSec * 1000;

/** Deterministic, colon-free BullMQ job id for a request instance (createdAt makes recreations distinct). */
const jobIdFor = (kind, uid, deviceId, createdAt) =>
  `otp-${kind}-${crypto.createHash('sha256').update(`${uid}\n${deviceId}\n${createdAt}`).digest('hex').slice(0, 40)}`;

module.exports = {
  STATUS, TERMINAL, isTerminal, MESSAGES, ttlMinutes, MAX_ATTEMPTS, RATE_MAX, RATE_WINDOW_SEC, DEFAULT_TTL_SEC,
  DEFAULT_DELETE_DELAY_MS, NEW_CLAIM_STALE_MS, ATTEMPT_CLAIM_STALE_MS, LABEL_MAX, UA_MAX,
  sanitizeText, sanitizeLabel, sanitizeUa, checkEligibility, decideRate, decideAttemptOutcome,
  generateCode, resolveHmacKey, hashCode, verifyCode,
  decideClaimNew, decideNewOutcome, decideAttemptClaim, decideAttemptFinish, decideExpire,
  decideStaleFail, decideDelete, classifyNode, isOlderThan, jobIdFor,
};
