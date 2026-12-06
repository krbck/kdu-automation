// Pure decision logic for the stuck admin_requests sweeper (no Firebase access).
// A request is stuck when status is processing:* and its claim is older than STALE_MS.
const STALE_MS = 5 * 60 * 1000;
const MAX_RESETS = 3;

/**
 * @param {object|null} requests admin_requests value ({reqId: {status, claimedAt?, timestamp?, claimAttempts?}})
 * @returns {Array<{reqId:string, action:'reset'|'fail', attempts:number, status:string}>}
 *   reset: claimAttempts < MAX_RESETS -> back to 'pending' with attempts+1.
 *   fail:  MAX_RESETS resets already used -> 'failed' (caller raises the alert).
 */
function decideSweep(requests, now, { staleMs = STALE_MS, maxResets = MAX_RESETS } = {}) {
  const out = [];
  for (const [reqId, r] of Object.entries(requests || {})) {
    if (!r || typeof r !== 'object' || typeof r.status !== 'string' || !r.status.startsWith('processing:')) continue;
    const since = typeof r.claimedAt === 'number' ? r.claimedAt : r.timestamp;
    if (typeof since !== 'number' || now - since < staleMs) continue;
    const attempts = Number.isInteger(r.claimAttempts) ? r.claimAttempts : 0;
    out.push(attempts >= maxResets
      ? { reqId, action: 'fail', attempts, status: r.status }
      : { reqId, action: 'reset', attempts: attempts + 1, status: r.status });
  }
  return out;
}

/** Transaction function for one request: re-checks it is still the same stuck claim. */
function applySweep(cur, decision, now, opts = {}) {
  const [d] = decideSweep({ [decision.reqId]: cur }, now, opts);
  if (!d || d.action !== decision.action || d.status !== cur.status) return undefined;
  if (d.action === 'fail') return { ...cur, status: 'failed', failedAt: now };
  const { claimedAt, ...rest } = cur;
  return { ...rest, status: 'pending', claimAttempts: d.attempts };
}

const FAILED_RETENTION_MS = 7 * 24 * 3600 * 1000;

/** Ids of `failed` requests older than maxAgeMs (failedAt, else request timestamp). Unknown age = kept. */
function decidePurgeFailed(requests, now, { maxAgeMs = FAILED_RETENTION_MS } = {}) {
  const out = [];
  for (const [reqId, r] of Object.entries(requests || {})) {
    if (!r || typeof r !== 'object' || r.status !== 'failed') continue;
    const since = typeof r.failedAt === 'number' ? r.failedAt : r.timestamp;
    if (typeof since === 'number' && now - since >= maxAgeMs) out.push(reqId);
  }
  return out;
}

module.exports = { decideSweep, applySweep, decidePurgeFailed, STALE_MS, MAX_RESETS, FAILED_RETENTION_MS };
