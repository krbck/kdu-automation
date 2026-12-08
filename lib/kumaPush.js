// Uptime Kuma push heartbeat. Fire-and-forget: push() never throws and never blocks the caller.
//
// Only "up" is ever pushed. There are 2 active-active replicas sharing ONE push token; if a sick
// replica pushed status=down, Kuma would flap against the healthy one. So an unhealthy replica
// simply stays silent: Kuma marks the monitor DOWN only when BOTH replicas are sick or gone and
// no push arrives within interval * (maxretries + 1).
// The URL contains the token, so it is never logged.
function createKumaPush({
  url = process.env.KUMA_PUSH_URL,
  fetchFn = globalThis.fetch,
  log = console,
  now = Date.now,
  timeoutMs = 5000,
  errorLogEveryMs = 10 * 60 * 1000,
} = {}) {
  const enabled = !!(url && String(url).trim() && typeof fetchFn === 'function');
  if (!enabled) log.log('[kuma] KUMA_PUSH_URL not set, push heartbeat disabled');
  const base = enabled ? String(url).trim() : '';
  const target = enabled ? `${base}${base.includes('?') ? '&' : '?'}status=up&msg=OK&ping=` : null;

  let failing = false;
  let lastErrLog = 0;

  const fail = (reason) => {
    const t = now();
    if (!failing || t - lastErrLog >= errorLogEveryMs) {
      log.error(`[kuma] push failed: ${reason}`);
      lastErrLog = t;
    }
    failing = true;
  };

  function push() {
    if (!enabled) return;
    try {
      Promise.resolve(fetchFn(target, { signal: AbortSignal.timeout(timeoutMs) })).then((res) => {
        if (res && res.ok === false) return fail(`HTTP ${res.status}`);
        if (failing) { failing = false; log.log('[kuma] push recovered'); }
      }, (e) => fail((e && e.name) || 'error'));
    } catch (e) { fail((e && e.name) || 'error'); }
  }

  return { enabled, push };
}

module.exports = { createKumaPush };
