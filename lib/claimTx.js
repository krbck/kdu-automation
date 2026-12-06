// admin_requests claim: 'pending' -> 'processing:{POD}' via RTDB transaction (active-active safe).
const os = require('os');
const { ServerValue } = require('firebase-admin/database');

const podName = () => process.env.POD_NAME || os.hostname();
const claimValue = (pod) => `processing:${pod}`;

/** Pure transaction function. Returns undefined (abort) unless the status is exactly 'pending'.
 *  NOTE: null (data not cached locally / request removed) also aborts: never create a stray node. */
function decideClaim(currentStatus, pod) {
  return currentStatus === 'pending' ? claimValue(pod) : undefined;
}

/** Node-level claim transaction function: flips status and stamps claimedAt (server time) atomically.
 *  Aborts (undefined) unless the node exists and status is exactly 'pending'. */
function decideClaimNode(cur, pod, stamp = ServerValue.TIMESTAMP) {
  if (!cur || typeof cur !== 'object' || cur.status !== 'pending') return undefined;
  return { ...cur, status: claimValue(pod), claimedAt: stamp };
}

/**
 * Wins the claim or returns false. `reqRef` is admin_requests/{reqId} (the whole node, so status and
 * claimedAt change in one atomic step). A temporary 'value' listener keeps the node cached so the
 * first transaction run sees the real value instead of null (which would abort).
 */
async function claimRequest(reqRef, pod) {
  const keep = () => {};
  reqRef.on('value', keep);
  try {
    await reqRef.once('value');
    const res = await reqRef.transaction((cur) => decideClaimNode(cur, pod), undefined, false);
    const val = res.snapshot.val();
    return !!(res.committed && val && val.status === claimValue(pod));
  } finally {
    reqRef.off('value', keep);
  }
}

module.exports = { decideClaim, decideClaimNode, claimRequest, claimValue, podName };
