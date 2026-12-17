const test = require('node:test');
const assert = require('node:assert/strict');
const { createSignupVerificationSync } = require('../../lib/signupVerification');

/** Minimal RTDB/Auth fakes. The transaction callback first sees null (cold cache), like the real SDK. */
function setup(signups, authUsers, { onLookup } = {}) {
  const store = structuredClone(signups);
  const writes = [];
  const lookups = [];
  const db = {
    ref: (path) => ({
      once: async () => ({ val: () => (Object.keys(store).length ? structuredClone(store) : null) }),
      transaction: async (fn) => {
        const uid = path.split('/')[1];
        fn(null);
        const next = fn(store[uid] ? structuredClone(store[uid]) : null);
        if (next) { store[uid] = next; writes.push(uid); }
        return { committed: next !== undefined, snapshot: { exists: () => !!next } };
      },
    }),
  };
  const auth = {
    getUsers: async (ids) => {
      lookups.push(ids.length);
      if (onLookup) onLookup(store);
      return { users: ids.filter(({ uid }) => uid in authUsers).map(({ uid }) => ({ uid, emailVerified: authUsers[uid] })) };
    },
  };
  return { store, writes, lookups, sync: createSignupVerificationSync({ db, auth, log: { error() {} } }) };
}

const node = (over = {}) => ({ email: 'a@x.test', displayName: 'A', createdAt: 1, ...over });

test('writes the flag and keeps the other fields; a deleted account counts as not verified', async () => {
  const s = setup({ yes: node(), no: node(), gone: node() }, { yes: true, no: false });
  assert.deepEqual(await s.sync(), { pending: 3, updated: 3 });
  assert.deepEqual(s.store, {
    yes: node({ emailVerified: true }), no: node({ emailVerified: false }), gone: node({ emailVerified: false }),
  });
});

test('writes only on change, and picks up a later verification', async () => {
  const s = setup({ a: node({ emailVerified: false }), b: node({ emailVerified: true }) }, { a: true, b: true });
  assert.equal((await s.sync()).updated, 1);
  assert.deepEqual(s.writes, ['a']);
  assert.equal((await s.sync()).updated, 0);
});

test('a request processed during the lookup is not resurrected', async () => {
  const s = setup({ a: node() }, { a: true }, { onLookup: (store) => { delete store.a; } });
  assert.deepEqual(await s.sync(), { pending: 1, updated: 0 });
  assert.deepEqual(s.store, {});
});

test('no pending requests -> no Auth lookup; lookups are chunked by 100', async () => {
  const empty = setup({}, {});
  assert.deepEqual(await empty.sync(), { pending: 0, updated: 0 });
  assert.deepEqual(empty.lookups, []);
  const many = setup(Object.fromEntries(Array.from({ length: 150 }, (_, i) => [`u${i}`, node()])), {});
  await many.sync();
  assert.deepEqual(many.lookups, [100, 50]);
});
