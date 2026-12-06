const test = require('node:test');
const assert = require('node:assert/strict');
const { decideSweep, applySweep, STALE_MS } = require('../../lib/stuckRequests');

const NOW = 10_000_000;
const old = NOW - STALE_MS - 1;

test('only processing:* older than 5 min is swept; claimedAt wins over timestamp', () => {
  const reqs = {
    pend: { status: 'pending', timestamp: 1 },
    fresh: { status: 'processing:a', claimedAt: NOW - 1000, timestamp: 1 },
    stuck: { status: 'processing:a', claimedAt: old, timestamp: NOW },
    legacy: { status: 'processing:b', timestamp: old },
    done: { status: 'failed', timestamp: 1 },
    junk: null,
  };
  assert.deepEqual(decideSweep(reqs, NOW).map((d) => [d.reqId, d.action, d.attempts]),
    [['stuck', 'reset', 1], ['legacy', 'reset', 1]]);
  assert.deepEqual(decideSweep(null, NOW), []);
});

test('after 3 resets the request fails', () => {
  const mk = (n) => ({ r: { status: 'processing:a', claimedAt: old, claimAttempts: n } });
  assert.equal(decideSweep(mk(2), NOW)[0].action, 'reset');
  assert.equal(decideSweep(mk(2), NOW)[0].attempts, 3);
  assert.equal(decideSweep(mk(3), NOW)[0].action, 'fail');
});

test('applySweep: reset -> pending (claimedAt removed, attempts+1); stale decision is aborted', () => {
  const cur = { status: 'processing:a', claimedAt: old, claimAttempts: 1, uid: 'u' };
  const d = decideSweep({ r: cur }, NOW)[0];
  assert.deepEqual(applySweep(cur, d, NOW), { status: 'pending', claimAttempts: 2, uid: 'u' });
  assert.equal(applySweep({ ...cur, status: 'pending' }, d, NOW), undefined); // someone else already handled it
  assert.equal(applySweep({ ...cur, claimedAt: NOW }, d, NOW), undefined);    // re-claimed meanwhile
  const f = { status: 'processing:a', claimedAt: old, claimAttempts: 3 };
  const df = decideSweep({ r: f }, NOW)[0];
  assert.equal(applySweep(f, df, NOW).status, 'failed');
});

test('decidePurgeFailed: only failed requests older than 7 days (failedAt, else timestamp)', () => {
  const { decidePurgeFailed, FAILED_RETENTION_MS } = require('../../lib/stuckRequests');
  const reqs = {
    oldFailedAt: { status: 'failed', failedAt: NOW - FAILED_RETENTION_MS - 1, timestamp: NOW },
    oldTs: { status: 'failed', timestamp: NOW - FAILED_RETENTION_MS },
    recent: { status: 'failed', failedAt: NOW - 1000 },
    noAge: { status: 'failed' },
    pending: { status: 'pending', timestamp: 1 },
    junk: null,
  };
  assert.deepEqual(decidePurgeFailed(reqs, NOW), ['oldFailedAt', 'oldTs']);
  assert.deepEqual(decidePurgeFailed(null, NOW), []);
});
