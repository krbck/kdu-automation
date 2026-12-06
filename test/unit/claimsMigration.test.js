const test = require('node:test');
const assert = require('node:assert');
const { planMigration } = require('../../lib/claimsMigration');

const allow = ['A@x.com', 'b@x.com', 'c@x.com'];

test('plans verify + merged claims + sync for fresh allowlisted user', () => {
  const p = planMigration([{ uid: '1', email: 'a@x.com', emailVerified: false, customClaims: { role: 'r' } }], allow);
  assert.deepStrictEqual(p.allowed[0].actions.map((a) => a.type), ['verifyEmail', 'setClaims', 'claimsSync']);
  assert.deepStrictEqual(p.allowed[0].actions[1].claims, { role: 'r', kdu: true });
});

test('idempotent: already migrated user has no actions', () => {
  const p = planMigration([{ uid: '2', email: 'b@x.com', emailVerified: true, customClaims: { kdu: true } }], allow);
  assert.deepStrictEqual(p.allowed[0].actions, []);
});

test('reports missing and non-allowlisted, never plans actions for them', () => {
  const p = planMigration([{ uid: '3', email: 'zzz@x.com', emailVerified: false }, { uid: '4', email: 'b@x.com', emailVerified: true, customClaims: { kdu: true } }], allow);
  assert.deepStrictEqual(p.missing.sort(), ['a@x.com', 'c@x.com']);
  assert.strictEqual(p.notAllowed.length, 1);
  assert.strictEqual(p.allowed.length, 1);
});
