const test = require('node:test');
const assert = require('node:assert/strict');
const { selectStaleAccounts, findNewFallbackEntries } = require('../../lib/cleanup');

const NOW = Date.parse('2026-12-06T00:00:00Z');
const DAYS = (n) => new Date(NOW - n * 86400000).toUTCString();
const u = (over) => ({ uid: 'u', email: 'x@x.com', emailVerified: false, customClaims: null, creationTime: DAYS(10), ...over });

test('selects only: unverified, no kdu claim, not allowlisted, older than 7 days', () => {
  const users = [
    u({ uid: 'old' }),
    u({ uid: 'young', creationTime: DAYS(3) }),
    u({ uid: 'exactly7', creationTime: DAYS(7) }),
    u({ uid: 'verified', emailVerified: true }),
    u({ uid: 'kdu', customClaims: { kdu: true } }),
    u({ uid: 'kdufalse', customClaims: { kdu: false } }),
    u({ uid: 'allow', email: 'Keep@X.com' }),
    u({ uid: 'admin' }),
    u({ uid: 'noemail', email: undefined }),
    u({ uid: 'badtime', creationTime: 'garbage' }),
  ];
  const r = selectStaleAccounts(users, ['keep@x.com'], NOW, { protectedUids: ['admin'] });
  assert.deepEqual(r.delete.map((x) => x.uid).sort(), ['kdufalse', 'old']);
  assert.deepEqual(r.skippedNoEmail.map((x) => x.uid), ['noemail']);
});

test('findNewFallbackEntries: only entries newer than watermark, sorted', () => {
  const log = { t1: { e1: { sentAt: 100, by: 'a' }, e2: { sentAt: 300, by: 'b' } }, t2: { e3: { sentAt: 200, by: 'c' } } };
  assert.deepEqual(findNewFallbackEntries(log, 150).map((e) => e.eventId), ['e3', 'e2']);
  assert.deepEqual(findNewFallbackEntries(log, 300), []);
  assert.equal(findNewFallbackEntries(null, 0).length, 0);
  assert.equal(findNewFallbackEntries(log, 0).length, 3);
});
