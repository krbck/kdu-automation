// Ordered graceful shutdown. Steps run sequentially; a failing step never blocks the rest.
function createShutdown({ log = console.log, exit = process.exit, timeoutMs = 25000 } = {}) {
  const steps = [];
  let running = null;
  return {
    add(name, fn) { steps.push({ name, fn }); },
    isShuttingDown() { return running !== null; },
    run(signal) {
      if (running) return running;
      log(`[shutdown] ${signal} received, shutting down (${steps.length} steps)`);
      const timer = setTimeout(() => { log('[shutdown] timeout, forcing exit'); exit(1); }, timeoutMs);
      timer.unref();
      running = (async () => {
        let failed = false;
        for (const { name, fn } of steps) {
          try { await fn(); log(`[shutdown] ${name}: ok`); }
          catch (e) { failed = true; log(`[shutdown] ${name}: FAILED ${e && e.message}`); }
        }
        clearTimeout(timer);
        log('[shutdown] done');
        exit(failed ? 1 : 0);
      })();
      return running;
    },
  };
}

// Close BullMQ workers in parallel; each close is bounded (a close hangs forever when Redis is
// unreachable). On timeout fall back to worker.close(true) (force, does not wait for active jobs).
async function closeWorkers(workers, { timeoutMs = 10000, log = console.log } = {}) {
  const TIMEOUT = Symbol('timeout');
  await Promise.all(workers.map(async (w) => {
    let t;
    const timeout = new Promise((r) => { t = setTimeout(() => r(TIMEOUT), timeoutMs); });
    try {
      const r = await Promise.race([w.close(), timeout]);
      if (r !== TIMEOUT) return;
    } catch (e) { log(`[shutdown] worker close error: ${e && e.message}`); return; }
    finally { clearTimeout(t); }
    log(`[shutdown] worker ${w.name} close timed out after ${timeoutMs}ms, forcing`);
    try {
      await Promise.race([w.close(true), new Promise((r) => setTimeout(r, 3000).unref())]);
    } catch (e) { log(`[shutdown] worker ${w.name} force close failed: ${e && e.message}`); }
  }));
}

module.exports = { createShutdown, closeWorkers };
