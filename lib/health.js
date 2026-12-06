// Pure health evaluation for the heartbeat (no I/O). The caller gathers the facts.
/**
 * @param {{redisOk:boolean, firebaseConnected:boolean,
 *          workers:{name:string,running:boolean,paused:boolean,closing:boolean}[],
 *          oldestActiveAgeMs:number, maxActiveAgeMs:number}} f
 */
function evaluateHealth(f) {
  const reasons = [];
  if (!f.redisOk) reasons.push('redis ping failed');
  if (!f.firebaseConnected) reasons.push('firebase not connected');
  for (const w of f.workers || []) {
    if (w.closing) reasons.push(`worker ${w.name} closing`);
    else if (w.paused) reasons.push(`worker ${w.name} paused`);
    else if (!w.running) reasons.push(`worker ${w.name} not running`);
  }
  if (f.oldestActiveAgeMs > f.maxActiveAgeMs) {
    reasons.push(`stuck active job (${Math.round(f.oldestActiveAgeMs / 1000)}s > ${Math.round(f.maxActiveAgeMs / 1000)}s)`);
  }
  return { ok: reasons.length === 0, reasons };
}
module.exports = { evaluateHealth };
