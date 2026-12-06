const test = require('node:test');
const assert = require('node:assert/strict');
const O = require('../../lib/otp');

const KEY = Buffer.from('k');
const TS = { '.sv': 'timestamp' };

test('sanitize: control chars, whitespace, length, fallbacks', () => {
  assert.equal(O.sanitizeLabel('Chrome\r\non\tWindows\u0000'), 'Chrome on Windows');
  assert.equal(O.sanitizeLabel('x'.repeat(100)).length, 64);
  assert.equal(O.sanitizeUa('u'.repeat(300)).length, 256);
  assert.equal(O.sanitizeLabel(undefined), 'Bilinmeyen cihaz');
  assert.equal(O.sanitizeLabel('   '), 'Bilinmeyen cihaz');
  assert.equal(O.sanitizeUa(42), 'Bilinmiyor');
});

test('eligibility: verified + kdu claim, or allowlist bridge; everything else refused', () => {
  const u = (o) => ({ uid: 'u', email: 'a@x.test', emailVerified: true, customClaims: { kdu: true }, ...o });
  assert.equal(O.checkEligibility(u(), []).ok, true);
  assert.equal(O.checkEligibility(null, []).reason, 'user_not_found');
  assert.equal(O.checkEligibility(u({ emailVerified: false }), []).reason, 'email_not_verified');
  assert.equal(O.checkEligibility(u({ disabled: true }), []).reason, 'user_disabled');
  assert.equal(O.checkEligibility(u({ customClaims: {} }), []).reason, 'not_authorized');
  assert.equal(O.checkEligibility(u({ customClaims: { kdu: 'true' } }), []).reason, 'not_authorized');
  assert.equal(O.checkEligibility(u({ customClaims: undefined }), ['A@X.test']).ok, true); // allowlist bridge
  assert.equal(O.checkEligibility(u({ email: undefined }), []).reason, 'no_email');
});

test('rate: 3 per window, the 4th is refused', () => {
  assert.deepEqual([1, 2, 3, 4].map((n) => O.decideRate(n).allowed), [true, true, true, false]);
  assert.equal(O.decideRate(3).remaining, 0);
});

test('code: always 6 digits, zero padded', () => {
  assert.equal(O.generateCode(() => 7), '000007');
  assert.equal(O.generateCode(() => 999999), '999999');
  for (let i = 0; i < 200; i++) assert.match(O.generateCode(), /^[0-9]{6}$/);
});

test('hash: verifies only the right code/uid/deviceId/key; per-code salt; never contains the code', () => {
  const a = O.hashCode({ code: '123456', uid: 'u', deviceId: 'd', key: KEY });
  const b = O.hashCode({ code: '123456', uid: 'u', deviceId: 'd', key: KEY });
  assert.notEqual(a, b);
  assert.equal(a.includes('123456'), false);
  assert.equal(O.verifyCode({ stored: a, code: '123456', uid: 'u', deviceId: 'd', key: KEY }), true);
  assert.equal(O.verifyCode({ stored: a, code: '123457', uid: 'u', deviceId: 'd', key: KEY }), false);
  assert.equal(O.verifyCode({ stored: a, code: '123456', uid: 'u2', deviceId: 'd', key: KEY }), false);
  assert.equal(O.verifyCode({ stored: a, code: '123456', uid: 'u', deviceId: 'd2', key: KEY }), false);
  assert.equal(O.verifyCode({ stored: a, code: '123456', uid: 'u', deviceId: 'd', key: Buffer.from('other') }), false);
  for (const bad of [null, '', 'nocolon', ':abc', 'salt:zz', 'salt:']) {
    assert.equal(O.verifyCode({ stored: bad, code: '123456', uid: 'u', deviceId: 'd', key: KEY }), false);
  }
  // empty key (last-resort fallback) still works consistently
  const e = O.hashCode({ code: '000000', uid: 'u', deviceId: 'd', key: Buffer.alloc(0) });
  assert.equal(O.verifyCode({ stored: e, code: '000000', uid: 'u', deviceId: 'd', key: Buffer.alloc(0) }), true);
});

test('hmac key: env secret > service-account derived > none; derived is stable', () => {
  assert.equal(O.resolveHmacKey({ OTP_HMAC_SECRET: 's' }, 'pk').source, 'OTP_HMAC_SECRET');
  const d1 = O.resolveHmacKey({}, 'pk'); const d2 = O.resolveHmacKey({}, 'pk');
  assert.equal(d1.source, 'service-account-derived');
  assert.deepEqual(d1.key, d2.key);
  assert.notDeepEqual(d1.key, O.resolveHmacKey({}, 'pk2').key);
  assert.equal(O.resolveHmacKey({}, '').source, 'none');
});

test('attempt outcome: wrong decrements, 5th wrong locks, right verifies, missing hash expires', () => {
  const d = (count, match, stored = 'h') => O.decideAttemptOutcome({ stored, count, match });
  assert.deepEqual([d(1, false).status, d(1, false).attemptsLeft], ['sent', 4]);
  assert.equal(d(4, false).attemptsLeft, 1);
  assert.equal(d(5, false).status, 'locked');
  assert.equal(d(6, false).status, 'locked');
  assert.equal(d(6, true).status, 'locked'); // beyond the limit even a right code is refused
  assert.equal(d(3, true).status, 'verified');
  assert.equal(d(5, true).status, 'verified'); // 5th attempt right = success
  assert.equal(d(1, false, null).status, 'expired');
  assert.match(d(1, false).message, /4/);
});

test('claimNew: only a node with no status and no claimedBy', () => {
  assert.deepEqual(O.decideClaimNew({ label: 'l' }, 'p1', TS), { label: 'l', claimedBy: 'p1', claimedAt: TS });
  assert.equal(O.decideClaimNew({ claimedBy: 'p2' }, 'p1', TS), undefined);
  assert.equal(O.decideClaimNew({ status: 'sent' }, 'p1', TS), undefined);
  assert.equal(O.decideClaimNew(null, 'p1', TS), undefined); // never creates a stray node
});

test('newOutcome: only the claimer, only while status unset, keeps a pending attempt', () => {
  const cur = { claimedBy: 'p1', attempt: '111111', createdAt: 1 };
  const next = O.decideNewOutcome(cur, 'p1', { status: 'sent', attemptsLeft: 5, message: 'm' }, TS);
  assert.deepEqual(next, { ...cur, status: 'sent', attemptsLeft: 5, message: 'm', statusAt: TS });
  assert.equal(O.decideNewOutcome(cur, 'p2', { status: 'sent' }, TS), undefined);
  assert.equal(O.decideNewOutcome({ ...cur, status: 'sent' }, 'p1', { status: 'error' }, TS), undefined);
});

test('attemptClaim: needs status sent + 6-digit attempt; fresh foreign claim blocks, stale one is taken over', () => {
  const base = { status: 'sent', attempt: '123456' };
  const c = O.decideAttemptClaim(base, 'p1', 1000, TS);
  assert.deepEqual(c.attemptClaim, { by: 'p1', at: TS, value: '123456' });
  assert.equal(O.decideAttemptClaim({ ...base, attemptClaim: { by: 'p2', at: 990, value: '123456' } }, 'p1', 1000, TS), undefined);
  assert.equal(O.decideAttemptClaim({ ...base, attemptClaim: { by: 'p2', at: 1000 - 31000, value: 'x' } }, 'p1', 1000, TS).attemptClaim.by, 'p1');
  assert.equal(O.decideAttemptClaim({ status: 'verified', attempt: '123456' }, 'p1', 1, TS), undefined);
  assert.equal(O.decideAttemptClaim({ status: 'sent' }, 'p1', 1, TS), undefined);
  assert.equal(O.decideAttemptClaim({ status: 'sent', attempt: 'abc' }, 'p1', 1, TS), undefined);
  assert.equal(O.decideAttemptClaim(null, 'p1', 1, TS), undefined);
});

test('attemptFinish: removes claim + consumed attempt atomically; a newer attempt survives; foreign claim aborts', () => {
  const cur = { status: 'sent', attemptsLeft: 5, attempt: '111111', message: 'old', attemptClaim: { by: 'p1', at: 1, value: '111111' } };
  const wrong = O.decideAttemptFinish(cur, 'p1', { status: 'sent', attemptsLeft: 4, message: 'Kod hatalı' }, TS);
  assert.deepEqual(wrong, { status: 'sent', attemptsLeft: 4, message: 'Kod hatalı', statusAt: TS });
  const ok = O.decideAttemptFinish(cur, 'p1', { status: 'verified', attemptsLeft: 4, message: 'ok' }, TS);
  assert.equal(ok.status, 'verified');
  assert.equal('attempt' in ok, false);
  assert.equal('attemptClaim' in ok, false);
  const newer = O.decideAttemptFinish({ ...cur, attempt: '222222' }, 'p1', { status: 'sent', attemptsLeft: 4 }, TS);
  assert.equal(newer.attempt, '222222');
  assert.equal('message' in newer, false);
  assert.equal(O.decideAttemptFinish(cur, 'p2', { status: 'sent' }, TS), undefined);
  assert.equal(O.decideAttemptFinish({ status: 'sent' }, 'p1', { status: 'sent' }, TS), undefined);
});

test('expire: only sent, only the same request; never overwrites a terminal state', () => {
  assert.equal(O.decideExpire({ status: 'sent', createdAt: 5 }, TS, 5).status, 'expired');
  assert.equal(O.decideExpire({ status: 'sent', createdAt: 6 }, TS, 5), undefined);
  assert.equal(O.decideExpire({ status: 'verified', createdAt: 5 }, TS, 5), undefined);
  assert.equal(O.decideExpire({ status: 'locked' }, TS), undefined);
  assert.equal(O.decideExpire(null, TS), undefined);
});

test('delete: only a terminal node of the same request; null means remove', () => {
  for (const s of ['verified', 'locked', 'expired', 'rate_limited', 'error']) assert.equal(O.decideDelete({ status: s, createdAt: 1 }, 1), null);
  assert.equal(O.decideDelete({ status: 'sent', createdAt: 1 }, 1), undefined);
  assert.equal(O.decideDelete({ createdAt: 1 }, 1), undefined);
  assert.equal(O.decideDelete({ status: 'error', createdAt: 2 }, 1), undefined); // a recreated request
  assert.equal(O.decideDelete(null, 1), undefined);
});

test('staleFail: only while no status', () => {
  assert.equal(O.decideStaleFail({ claimedBy: 'p' }, TS, { status: 'error', message: 'm' }).status, 'error');
  assert.equal(O.decideStaleFail({ status: 'sent' }, TS, { status: 'error' }), undefined);
});

test('classifyNode: what a pod does with a node', () => {
  const now = 1000000;
  const c = (n) => O.classifyNode(n, { now });
  assert.equal(c({ label: 'l' }), 'new');
  assert.equal(c({ claimedBy: 'p', claimedAt: now - 1000 }), 'none');
  assert.equal(c({ claimedBy: 'p', claimedAt: now - 130000 }), 'stale-claim');
  assert.equal(c({ status: 'sent', attempt: '123456' }), 'attempt');
  assert.equal(c({ status: 'sent' }), 'check-expiry');
  assert.equal(c({ status: 'sent', attempt: 'bad' }), 'check-expiry');
  for (const s of ['verified', 'locked', 'expired', 'rate_limited', 'error']) assert.equal(c({ status: s, attempt: '123456' }), 'schedule-delete');
  assert.equal(c({ status: 'weird' }), 'none');
  assert.equal(c(null), 'none');
});

test('isOlderThan / jobIdFor', () => {
  assert.equal(O.isOlderThan(0, 600, 601000), true);
  assert.equal(O.isOlderThan(1000, 600, 600999), false);
  assert.equal(O.isOlderThan(undefined, 600, 1e12), false);
  const id = O.jobIdFor('del', 'u', 'd', 5);
  assert.equal(id, O.jobIdFor('del', 'u', 'd', 5));
  assert.notEqual(id, O.jobIdFor('del', 'u', 'd', 6)); // recreated request = new job
  assert.notEqual(id, O.jobIdFor('exp', 'u', 'd', 5));
  assert.equal(id.includes(':'), false);
});

test('sent status message derives the minutes from the TTL (same value as the mail text)', () => {
  assert.equal(O.ttlMinutes(O.DEFAULT_TTL_SEC), 10);
  assert.equal(O.ttlMinutes(300), 5);
  assert.equal(O.ttlMinutes(900), 15);
  assert.equal(O.ttlMinutes(90), 2); // rounds
  assert.equal(O.ttlMinutes(10), 1); // never below 1 minute
  assert.match(O.MESSAGES.sent(O.ttlMinutes(O.DEFAULT_TTL_SEC)), /Kod 10 dakika geçerlidir\./);
  assert.match(O.MESSAGES.sent(O.ttlMinutes(300)), /Kod 5 dakika geçerlidir\./);
  assert.doesNotMatch(O.MESSAGES.sent(O.ttlMinutes(300)), /10 dakika/);
});
