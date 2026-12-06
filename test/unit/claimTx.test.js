const test = require('node:test');
const assert = require('node:assert/strict');
const { decideClaim, decideClaimNode, claimValue, claimRequest } = require('../../lib/claimTx');

test('claim wins only from exactly "pending"', () => {
  assert.equal(decideClaim('pending', 'pod-a'), 'processing:pod-a');
  assert.equal(decideClaim('processing:pod-b', 'pod-a'), undefined);
  assert.equal(decideClaim('processing:pod-a', 'pod-a'), undefined); // no re-claim by self
  assert.equal(decideClaim(null, 'pod-a'), undefined); // removed/uncached: never create a stray node
  assert.equal(decideClaim(undefined, 'pod-a'), undefined);
});

// Minimal in-memory ref to prove exactly one of two racing pods wins.
function fakeRef(initial) {
  let value = initial;
  return {
    on() {}, off() {}, once: async () => ({ val: () => value }),
    transaction: async (fn) => {
      const next = fn(value);
      if (next === undefined) return { committed: false, snapshot: { val: () => value } };
      value = next;
      return { committed: true, snapshot: { val: () => value } };
    },
  };
}

test('two pods race: exactly one wins', async () => {
  const ref = fakeRef({ status: 'pending', action: 'X' });
  const [a, b] = await Promise.all([claimRequest(ref, 'pod-a'), claimRequest(ref, 'pod-b')]);
  assert.equal([a, b].filter(Boolean).length, 1);
  const st = (await ref.once()).val().status;
  assert.ok(st === claimValue('pod-a') || st === claimValue('pod-b'));
  assert.ok((await ref.once()).val().claimedAt, 'claimedAt stamped in the same transaction');
});

test('node claim: only from pending, keeps other fields, never creates a stray node', () => {
  const r = decideClaimNode({ status: 'pending', uid: 'u' }, 'pod-a', 123);
  assert.deepEqual(r, { status: 'processing:pod-a', uid: 'u', claimedAt: 123 });
  assert.equal(decideClaimNode({ status: 'processing:pod-b' }, 'pod-a', 1), undefined);
  assert.equal(decideClaimNode(null, 'pod-a', 1), undefined);
});
