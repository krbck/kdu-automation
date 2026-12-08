const test = require('node:test');
const assert = require('node:assert/strict');
const { createKumaPush } = require('../../lib/kumaPush');
const { createHealth } = require('../../lib/heartbeat');

const quiet = () => ({ log() {}, warn() {}, error() {} });
const tick = () => new Promise((r) => setImmediate(r));

function makeHealth({ redisOk = true, connected = true, kumaPush }) {
  const sets = [];
  const db = { ref: (path) => ({
    on: (_e, cb) => { if (path === '.info/connected') cb({ val: () => connected }); },
    off() {},
    set: async (v) => { sets.push(path); return v; },
  }) };
  const queues = [{
    getJobCounts: async () => { if (!redisOk) throw new Error('down'); return {}; },
    getActive: async () => [],
  }];
  const workers = [{ name: 'w', isRunning: () => true, isPaused: () => false, closing: false }];
  const h = createHealth({ db, queues, workers, log: quiet(), kumaPush });
  return { h, sets };
}

test('kuma: healthy heartbeat pushes status=up', async () => {
  const calls = [];
  const kuma = createKumaPush({ url: 'http://kuma/api/push/tok', fetchFn: async (u, o) => { calls.push([u, o]); return { ok: true }; }, log: quiet() });
  const { h, sets } = makeHealth({ kumaPush: kuma });
  h.startHeartbeat(1e6);
  await tick(); await tick();
  h.stop();
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'http://kuma/api/push/tok?status=up&msg=OK&ping=');
  assert.ok(calls[0][1].signal);
  assert.deepEqual(sets, ['system/notifier/heartbeat']);
});

test('kuma: unhealthy heartbeat pushes nothing', async () => {
  let n = 0;
  const kuma = createKumaPush({ url: 'http://kuma/x', fetchFn: async () => { n++; return { ok: true }; }, log: quiet() });
  const { h, sets } = makeHealth({ redisOk: false, kumaPush: kuma });
  h.startHeartbeat(1e6);
  await tick(); await tick();
  h.stop();
  assert.equal(n, 0);
  assert.deepEqual(sets, []);
});

test('kuma: URL unset is a no-op and logs once', () => {
  let n = 0; const logs = [];
  const kuma = createKumaPush({ url: '', fetchFn: async () => { n++; }, log: { log: (m) => logs.push(m), error() {} } });
  kuma.push(); kuma.push();
  assert.equal(kuma.enabled, false);
  assert.equal(n, 0);
  assert.equal(logs.length, 1);
});

test('kuma: fetch rejecting or throwing never breaks the heartbeat write', async () => {
  for (const fetchFn of [
    () => Promise.reject(Object.assign(new Error('t'), { name: 'TimeoutError' })),
    () => { throw new Error('sync boom'); },
  ]) {
    const kuma = createKumaPush({ url: 'http://kuma/x', fetchFn, log: quiet() });
    const { h, sets } = makeHealth({ kumaPush: kuma });
    h.startHeartbeat(1e6);
    await tick(); await tick();
    h.stop();
    assert.deepEqual(sets, ['system/notifier/heartbeat']);
  }
});

test('kuma: error logs are rate limited, recovery logged, URL never logged', async () => {
  let t = 0; let fail = true; const errs = []; const infos = [];
  const kuma = createKumaPush({
    url: 'http://kuma/api/push/SECRET', now: () => t,
    fetchFn: async () => (fail ? Promise.reject(new Error('SECRET http://kuma/api/push/SECRET')) : { ok: true }),
    log: { log: (m) => infos.push(m), error: (m) => errs.push(m) },
  });
  kuma.push(); await tick(); await tick();
  t = 60_000; kuma.push(); await tick(); await tick();
  assert.equal(errs.length, 1);
  t = 11 * 60_000; kuma.push(); await tick(); await tick();
  assert.equal(errs.length, 2);
  fail = false; kuma.push(); await tick(); await tick();
  assert.ok(infos.some((m) => /recovered/.test(m)));
  assert.ok(![...errs, ...infos].some((m) => /SECRET/.test(m)));
});

test('kuma: stop() leaves no heartbeat timer behind', async () => {
  const { h } = makeHealth({ kumaPush: createKumaPush({ url: '', log: quiet() }) });
  h.startHeartbeat(1e6);
  h.stop();
  // if a ref'd interval remained, node:test would hang; reaching here and exiting proves it is cleared
  assert.ok(true);
});
