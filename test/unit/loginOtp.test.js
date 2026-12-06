const test = require('node:test');
const assert = require('node:assert/strict');
const L = require('../../lib/loginOtp');
const O = require('../../lib/otp');
const { buildLoginOtpEmail, LOGIN_OTP_SUBJECT } = require('../../lib/otpMail');

const cfg = L.loadConfig({});
const key = Buffer.from('test-key');
const okEmail = { locked: false, codeOwner: null, gapActive: false, hourCount: 0, dayCount: 0 };

// ---- e-mail normalisation / hashing ------------------------------------------------------------
test('normalizeEmail: trims, lower-cases, rejects junk', () => {
  assert.equal(L.normalizeEmail('  User@Example.TEST '), 'user@example.test');
  for (const bad of ['', 'x', 'a b@c.de', 'a@b', 'a@b.c', 42, null, undefined, `${'a'.repeat(250)}@b.cc`]) assert.equal(L.normalizeEmail(bad), null, String(bad));
});
test('emailHash is 12 hex chars and never contains the address', () => {
  const h = L.emailHash('user@example.test');
  assert.match(h, /^[0-9a-f]{12}$/);
  assert.equal(h, L.emailHash('user@example.test'));
  assert.notEqual(h, L.emailHash('other@example.test'));
  assert.equal(L.emailSha('a@b.cc').length, 64);
});

// ---- eligibility ---------------------------------------------------------------------------------------
const user = (over = {}) => ({ uid: 'u1', email: 'u@example.test', emailVerified: true, disabled: false, customClaims: { kdu: true }, ...over });
test('eligibility: exists, enabled, verified, (kdu claim or allowlist)', () => {
  assert.equal(L.checkEligibility(user(), []).ok, true);
  assert.equal(L.checkEligibility(null, []).ok, false);
  assert.equal(L.checkEligibility(user({ disabled: true }), []).reason, 'user_disabled');
  assert.equal(L.checkEligibility(user({ emailVerified: false }), []).reason, 'email_not_verified');
  assert.equal(L.checkEligibility(user({ customClaims: {} }), []).reason, 'not_authorized');
  assert.equal(L.checkEligibility(user({ customClaims: { kdu: 'true' } }), []).ok, false);
  assert.equal(L.checkEligibility(user({ customClaims: null }), ['U@example.test']).ok, true, 'allowlist is case-insensitive');
});

// ---- message equality (anti-enumeration) -----------------------------------------------------------------
test('the accepted-request answer is ONE value shared by eligible and non-eligible addresses', () => {
  const a = L.sentOutcome(); const b = L.sentOutcome();
  assert.deepEqual(a, b);
  assert.deepEqual(a, { status: 'sent', attemptsLeft: 5, message: 'Kayıtlıysa e-posta adresine bir kod gönderildi.' });
  assert.equal(L.MESSAGES.sent, 'Kayıtlıysa e-posta adresine bir kod gönderildi.');
  assert.doesNotMatch(L.MESSAGES.sent, /\d/); // no TTL etc. that could differ
});
test('the generic message and every limit message never mention eligibility', () => {
  for (const m of Object.values(L.MESSAGES)) assert.doesNotMatch(m, /kayıtlı değil|bulunamadı|yetkisiz|onaylanmadı|devre dışı/i);
});

// ---- limits ------------------------------------------------------------------------------------------------------
test('config defaults match the approved design', () => {
  assert.deepEqual({ ...cfg }, {
    ttlSec: 600, deleteDelayMs: 60000, anonDeleteDelayMs: 300000, delayMinMs: 1500, delayMaxMs: 3000, anonPerHour: 3,
    emailGapSec: 60, emailPerHour: 3, emailPerDay: 8, wrongPerDay: 15, lockSec: 86400, globalPerHour: 40, globalPerDay: 150,
    anonMaxAgeMs: 86400000, sweepMaxPerRun: 500,
  });
});
test('config is env-overridable; garbage falls back; max delay never below min', () => {
  const c = L.loadConfig({ LOGIN_OTP_EMAIL_PER_HOUR: '5', LOGIN_OTP_GLOBAL_PER_DAY: 'x', LOGIN_OTP_DELAY_MIN_MS: '10', LOGIN_OTP_DELAY_MAX_MS: '5', LOGIN_OTP_TTL_SECONDS: '0' });
  assert.equal(c.emailPerHour, 5);
  assert.equal(c.globalPerDay, 150);
  assert.equal(c.delayMaxMs, 10);
  assert.equal(c.ttlSec, 600);
});
test('request limits: per anonymous uid 3/hour', () => {
  assert.equal(L.decideRequestLimits({ anonCount: 3, email: okEmail }, cfg, 'a').ok, true);
  const d = L.decideRequestLimits({ anonCount: 4, email: okEmail }, cfg, 'a');
  assert.deepEqual([d.ok, d.status, d.reason], [false, 'rate_limited', 'anon_hour']);
});
test('request limits: e-mail lock, valid code of ANOTHER uid, 60 s gap, 3/hour, 8/day', () => {
  const dec = (email, uid = 'a') => L.decideRequestLimits({ anonCount: 1, email: { ...okEmail, ...email } }, cfg, uid);
  assert.equal(dec({ locked: true }).status, 'locked');
  assert.equal(dec({ codeOwner: 'someoneElse' }).reason, 'code_exists');
  assert.equal(dec({ codeOwner: 'a' }).ok, true, 'the same anonymous uid may resend (its old code is replaced)');
  assert.equal(dec({ gapActive: true }).reason, 'email_gap');
  assert.equal(dec({ hourCount: 2 }).ok, true);
  assert.equal(dec({ hourCount: 3 }).reason, 'email_hour');
  assert.equal(dec({ dayCount: 7 }).ok, true);
  assert.equal(dec({ dayCount: 8 }).reason, 'email_day');
  for (const r of ['email_gap', 'email_hour', 'email_day', 'code_exists', 'anon_hour', 'email_locked']) {
    const o = L.limitOutcome(r);
    assert.equal(o.ok, false); assert.ok(o.message); assert.equal(o.attemptsLeft, 0);
  }
});
test('blocking reasons: ALL blockers are reported (first decides the message, all decide retryAt)', () => {
  const input = { anonCount: 1, email: { ...okEmail, gapActive: true, hourCount: 3, dayCount: 8 } };
  assert.deepEqual(L.blockingReasons(input, cfg, 'a'), ['email_gap', 'email_hour', 'email_day']);
  const d = L.decideRequestLimits(input, cfg, 'a');
  assert.equal(d.reason, 'email_gap');
  assert.deepEqual(d.reasons, ['email_gap', 'email_hour', 'email_day']);
  assert.deepEqual(L.blockingReasons({ anonCount: 1, email: okEmail }, cfg, 'a'), []);
});
test('retryAt = server clock + PTTL; no TTL / missing key -> no retryAt', () => {
  assert.equal(L.retryAtFor(1_000_000, 60_000), 1_060_000);
  assert.equal(L.retryAtFor(1_000_000, 59_999.2), 1_060_000);
  for (const bad of [0, -1, -2, NaN, undefined, null]) assert.equal(L.retryAtFor(1_000_000, bad), undefined, String(bad));
});
test('circuit reasons name the exceeded global budgets', () => {
  assert.deepEqual(L.circuitReasons({ hour: 40, day: 10 }, cfg), ['global_hour']);
  assert.deepEqual(L.circuitReasons({ hour: 1, day: 150 }, cfg), ['global_day']);
  assert.deepEqual(L.circuitReasons({ hour: 41, day: 151 }, cfg), ['global_hour', 'global_day']);
  assert.deepEqual(L.circuitReasons({ hour: 1, day: 1 }, cfg), []);
});
test('limit decisions depend only on counters, never on the account (same inputs, same answer)', () => {
  const a = L.decideRequestLimits({ anonCount: 1, email: { ...okEmail, hourCount: 3 } }, cfg, 'x');
  const b = L.decideRequestLimits({ anonCount: 1, email: { ...okEmail, hourCount: 3 } }, cfg, 'x');
  assert.deepEqual(a, b);
});
test('global circuit breaker: 40/hour or 150/day; wrong-attempt lock at 15/day', () => {
  assert.equal(L.circuitOpen({ hour: 39, day: 149 }, cfg), false);
  assert.equal(L.circuitOpen({ hour: 40, day: 0 }, cfg), true);
  assert.equal(L.circuitOpen({ hour: 0, day: 150 }, cfg), true);
  assert.equal(L.shouldLock(14, cfg), false);
  assert.equal(L.shouldLock(15, cfg), true);
});
test('pickDelay stays inside [1.5 s, 3 s]', () => {
  assert.equal(L.pickDelay(cfg, () => 0), 1500);
  assert.equal(L.pickDelay(cfg, () => 0.999999), 3000);
  for (let i = 0; i < 200; i++) { const d = L.pickDelay(cfg); assert.ok(d >= 1500 && d <= 3000); }
});

// ---- code binding --------------------------------------------------------------------------------------------------
test('a login code verifies only for its own anonUid, createdAt and e-mail', () => {
  const base = { code: '123456', anonUid: 'anonA', createdAt: 1700000000000, email: 'u@example.test', key };
  const stored = L.hashLoginCode(base);
  assert.match(stored, /^[0-9a-f]{32}:[0-9a-f]{64}$/);
  assert.equal(stored.includes('123456'), false);
  assert.equal(L.verifyLoginCode({ ...base, stored }), true);
  assert.equal(L.verifyLoginCode({ ...base, stored, code: '123457' }), false);
  assert.equal(L.verifyLoginCode({ ...base, stored, anonUid: 'anonB' }), false);
  assert.equal(L.verifyLoginCode({ ...base, stored, createdAt: 1700000000001 }), false);
  assert.equal(L.verifyLoginCode({ ...base, stored, email: 'v@example.test' }), false);
  assert.equal(L.verifyLoginCode({ ...base, stored, key: Buffer.from('other') }), false);
  // not interchangeable with a DEVICE otp hash of the same uid/code
  const dev = O.hashCode({ code: '123456', uid: 'anonA', deviceId: '1700000000000', key });
  assert.equal(L.verifyLoginCode({ ...base, stored: dev }), false);
});

// ---- node transitions ------------------------------------------------------------------------------------------------
const claimed = (extra = {}) => ({ email: 'u@example.test', deviceId: 'd', label: 'l', ua: 'u', createdAt: 5, status: 'sent', attemptsLeft: 5, message: 'm', statusAt: 6, attempt: '123456', attemptClaim: { by: 'pod-a', at: 7, value: '123456' }, ...extra });
test('decideLoginFinish: verified = ONE update {status, token, statusAt}; attempt/claim/attemptsLeft/message dropped', () => {
  const next = L.decideLoginFinish(claimed(), 'pod-a', { status: 'verified', token: 'T' }, 'STAMP');
  assert.equal(next.status, 'verified'); assert.equal(next.token, 'T'); assert.equal(next.statusAt, 'STAMP');
  for (const k of ['attempt', 'attemptClaim', 'attemptsLeft', 'message']) assert.equal(next[k], undefined, k);
  assert.equal(next.email, 'u@example.test');
});
test('decideLoginFinish: refuses a verified outcome without token, a foreign claim, a missing claim', () => {
  assert.equal(L.decideLoginFinish(claimed(), 'pod-a', { status: 'verified' }, 'S'), undefined);
  assert.equal(L.decideLoginFinish(claimed(), 'pod-b', { status: 'verified', token: 'T' }, 'S'), undefined);
  assert.equal(L.decideLoginFinish(claimed({ attemptClaim: undefined }), 'pod-a', { status: 'verified', token: 'T' }, 'S'), undefined);
  assert.equal(L.decideLoginFinish(null, 'pod-a', { status: 'locked' }, 'S'), undefined);
});
test('decideLoginFinish: wrong attempt keeps status sent, never carries a token, keeps a newer attempt', () => {
  const o = O.decideAttemptOutcome({ stored: 'x', count: 1, match: false });
  const next = L.decideLoginFinish(claimed({ attempt: '999999' }), 'pod-a', { ...o, token: 'LEAK' }, 'S');
  assert.equal(next.status, 'sent'); assert.equal(next.attemptsLeft, 4); assert.equal(next.token, undefined);
  assert.equal(next.attempt, '999999');
  assert.equal(next.attemptClaim, undefined);
});
test('decideLoginFinish: a lock outcome carries retryAt, a verified node never does', () => {
  const locked = L.decideLoginFinish(claimed(), 'pod-a', { status: 'locked', attemptsLeft: 0, message: 'x', retryAt: 1900000000000 }, 'S');
  assert.equal(locked.retryAt, 1900000000000);
  const ok = L.decideLoginFinish(claimed({ retryAt: 5 }), 'pod-a', { status: 'verified', token: 'T' }, 'S');
  assert.equal(ok.retryAt, undefined);
  const wrong = L.decideLoginFinish(claimed(), 'pod-a', { status: 'sent', attemptsLeft: 3, message: 'm' }, 'S');
  assert.equal(wrong.retryAt, undefined);
});
test('decideNewOutcome (shared with the device OTP) writes retryAt only when it is a number', () => {
  const cur = { createdAt: 1, claimedBy: 'p' };
  assert.equal(O.decideNewOutcome(cur, 'p', { status: 'rate_limited', message: 'm', retryAt: 1900000000000 }, 'S').retryAt, 1900000000000);
  assert.equal(O.decideNewOutcome(cur, 'p', { status: 'rate_limited', message: 'm', retryAt: 'x' }, 'S').retryAt, undefined);
  assert.equal(O.decideNewOutcome(cur, 'p', { status: 'sent', attemptsLeft: 5 }, 'S').retryAt, undefined);
});
test('decideDelete only removes a terminal node of the same request', () => {
  assert.equal(L.decideDelete({ status: 'verified', createdAt: 5 }, 5), null);
  assert.equal(L.decideDelete({ status: 'verified', createdAt: 6 }, 5), undefined);
  assert.equal(L.decideDelete({ status: 'sent', createdAt: 5 }, 5), undefined);
});

// ---- sweeper ----------------------------------------------------------------------------------------------------------
const NOW = Date.parse('2026-12-06T12:00:00Z');
const au = (uid, minAgo, over = {}) => ({ uid, providerData: [], metadata: { creationTime: new Date(NOW - minAgo * 60000).toUTCString() }, customClaims: undefined, ...over });
test('sweeper selects only anonymous users older than maxAgeMs (1 h here); default is 24 h', () => {
  const users = [
    au('old', 90), au('young', 30), au('exact', 60),
    au('withProvider', 500, { providerData: [{ providerId: 'password' }] }),
    au('withEmail', 500, { email: 'a@b.cc' }), au('withPhone', 500, { phoneNumber: '+9055' }),
    au('withClaims', 500, { customClaims: { kdu: true } }), au('disabled', 500, { disabled: true }),
    au('adm', 500), au('badDate', 1, { metadata: { creationTime: 'garbage' } }),
  ];
  assert.deepEqual(L.selectStaleAnonymous(users, NOW, { maxAgeMs: 3600000, protectedUids: ['adm'] }), ['old', 'exact']);
  assert.deepEqual(L.selectStaleAnonymous([au('a', 99), au('b', 99), au('c', 99)], NOW, { maxAgeMs: 3600000, max: 2 }), ['a', 'b']);
});

test('job ids are deterministic and colon-free', () => {
  assert.equal(L.jobId('del', 'a', 5), L.jobId('del', 'a', 5));
  assert.notEqual(L.jobId('del', 'a', 5), L.jobId('del', 'a', 6));
  assert.notEqual(L.jobId('del', 'a', 5), L.jobId('exp', 'a', 5));
  assert.match(L.jobId('exp', 'a', 5), /^login-exp-[0-9a-f]{40}$/);
  assert.match(L.anonDeleteJobId('a'), /^login-anon-[0-9a-f]{40}$/);
});

// ---- mail ---------------------------------------------------------------------------------------------------------------
test('login mail: Turkish subject, code once, escaped HTML, mentions not sharing', () => {
  const m = buildLoginOtpEmail({ code: '654321', label: '<b>x</b>\r\nBcc: a@b.c', ua: 'UA', ttlMin: 10 });
  assert.equal(m.subject, LOGIN_OTP_SUBJECT);
  assert.match(m.text, /Giriş kodunuz: 654321/);
  assert.match(m.text, /10 dakika/);
  assert.match(m.text, /paylaşmayın/);
  assert.equal(/<b>x/.test(m.html), false, 'label escaped in html');
  assert.equal(m.text.includes('\r'), false);
});

test('sweeper default age is 24 h', () => {
  assert.deepEqual(L.selectStaleAnonymous([au('h2', 120), au('d2', 2 * 24 * 60)], NOW), ['d2']);
});
