// Gathers health facts and (a) serves /healthz readiness, (b) writes system/notifier/heartbeat.
// Heartbeat meaning: "this pod's notifier is healthy". Both pods write; readers want "at least one".
const { ServerValue } = require('firebase-admin/database');
const { evaluateHealth } = require('./health');

const withTimeout = (p, ms, what) => Promise.race([
  p, new Promise((_, rej) => setTimeout(() => rej(new Error(`${what} timeout`)), ms)),
]);

function createHealth({ db, queues, workers, log = console, maxActiveAgeMs = 10 * 60 * 1000, kumaPush = null }) {
  let firebaseConnected = false;
  let beatFn = null;
  let infoCb = null;
  const infoRef = db ? db.ref('.info/connected') : null;
  if (infoRef) { infoCb = (s) => {
      const was = firebaseConnected;
      firebaseConnected = s.val() === true;
      if (firebaseConnected && !was && beatFn) beatFn(); // first beat as soon as Firebase is connected
    }; infoRef.on('value', infoCb); }

  // Redis round trip through a public BullMQ call (BullMQ 6 hides the raw client).
  async function redisOk() {
    try {
      await withTimeout(queues[0].getJobCounts('active'), 3000, 'redis');
      return true;
    } catch { return false; }
  }

  async function oldestActiveAgeMs() {
    try {
      const active = await withTimeout(queues[0].getActive(0, 50), 3000, 'getActive');
      const ts = active.map((j) => j.processedOn).filter(Boolean);
      return ts.length ? Date.now() - Math.min(...ts) : 0;
    } catch { return 0; } // redis problems are reported by redisOk
  }

  async function check() {
    const [ok, age] = await Promise.all([redisOk(), oldestActiveAgeMs()]);
    return evaluateHealth({
      redisOk: ok, firebaseConnected,
      workers: workers.map((w) => ({
        name: w.name, running: w.isRunning(), paused: w.isPaused(), closing: !!w.closing,
      })),
      oldestActiveAgeMs: age, maxActiveAgeMs,
    });
  }

  let timer = null;
  function startHeartbeat(everyMs = 30000) {
    const beat = async () => {
      try {
        const h = await check();
        if (h.ok) {
          if (kumaPush) kumaPush.push(); // fire-and-forget, never throws; unhealthy => silence (see kumaPush.js)
          await db.ref('system/notifier/heartbeat').set(ServerValue.TIMESTAMP);
        } else log.warn(`[heartbeat] NOT written: ${h.reasons.join(', ')}`);
      } catch (e) { log.error('[heartbeat] error', e.message); }
    };
    beatFn = beat;
    timer = setInterval(beat, everyMs);
    if (firebaseConnected) beat(); // else the .info/connected callback fires it
  }
  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    beatFn = null;
    if (infoRef && infoCb) infoRef.off('value', infoCb);
  }

  return { check, startHeartbeat, stop, isFirebaseConnected: () => firebaseConnected, redisOk };
}

module.exports = { createHealth };
