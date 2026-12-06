const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateHealth } = require('../../lib/health');
const { createShutdown } = require('../../lib/shutdown');
const { autoClientKey, createClientIfAbsent } = require('../../lib/clientKey');
const { planUserAccessMigration } = require('../../lib/userAccessMigration');

const okW = { name: 'w', running: true, paused: false, closing: false };
const base = { redisOk: true, firebaseConnected: true, workers: [okW], oldestActiveAgeMs: 0, maxActiveAgeMs: 600000 };

test('health: ok only when redis, firebase, workers and active jobs are all fine', () => {
  assert.deepEqual(evaluateHealth(base), { ok: true, reasons: [] });
  assert.equal(evaluateHealth({ ...base, redisOk: false }).ok, false);
  assert.equal(evaluateHealth({ ...base, firebaseConnected: false }).ok, false);
  assert.equal(evaluateHealth({ ...base, workers: [{ ...okW, paused: true }] }).ok, false);
  assert.equal(evaluateHealth({ ...base, workers: [{ ...okW, closing: true }] }).ok, false);
  assert.equal(evaluateHealth({ ...base, workers: [{ ...okW, running: false }] }).ok, false);
  assert.match(evaluateHealth({ ...base, oldestActiveAgeMs: 700000 }).reasons[0], /stuck active job/);
});

test('shutdown: runs steps in order, continues after a failure, exits non-zero then; idempotent', async () => {
  const order = []; let code;
  const s = createShutdown({ log: () => {}, exit: (c) => { code = c; } });
  s.add('a', async () => order.push('a'));
  s.add('b', async () => { throw new Error('boom'); });
  s.add('c', async () => order.push('c'));
  assert.equal(s.isShuttingDown(), false);
  await Promise.all([s.run('SIGTERM'), s.run('SIGINT')]);
  assert.deepEqual(order, ['a', 'c']);
  assert.equal(code, 1);
  assert.equal(s.isShuttingDown(), true);
});

test('auto client key is deterministic and create-if-absent never overwrites', () => {
  assert.equal(autoClientKey('-Nabc'), 'auto_-Nabc');
  assert.deepEqual(createClientIfAbsent(null, { name: 'A' }), { name: 'A' });
  assert.equal(createClientIfAbsent({ name: 'old' }, { name: 'A' }), undefined);
});

test('user_access migration plan: copies isAuthorized/appVersion, idempotent', () => {
  const users = { u1: { isAuthorized: true, appVersion: '1.2.0' }, u2: { isAuthorized: false }, u3: { name: 'x' } };
  const p = planUserAccessMigration(users, {}, 5);
  assert.deepEqual(p.writes, [
    { path: 'user_access/u1/isAuthorized', value: true },
    { path: 'app_versions/u1', value: { version: '1.2.0', updatedAt: 5 } },
    { path: 'user_access/u2/isAuthorized', value: false },
  ]);
  assert.equal(p.stats.noData, 1);
  const again = planUserAccessMigration(users, { userAccess: { u1: { isAuthorized: true }, u2: { isAuthorized: false } }, appVersions: { u1: { version: '1.2.0', updatedAt: 1 } } }, 9);
  assert.equal(again.writes.length, 0);
});

test('closeWorkers: a hanging close is bounded and forced', async () => {
  const { closeWorkers } = require('../../lib/shutdown');
  const calls = [];
  const hang = { name: 'h', close: (f) => { calls.push(f ? 'force' : 'soft'); return f ? Promise.resolve() : new Promise(() => {}); } };
  const ok = { name: 'ok', close: () => Promise.resolve() };
  const t0 = Date.now();
  await closeWorkers([hang, ok], { timeoutMs: 50, log: () => {} });
  assert.deepEqual(calls, ['soft', 'force']);
  assert.ok(Date.now() - t0 < 2000);
});
