const test = require('node:test');
const assert = require('node:assert/strict');
const { validateAdminRequest, ALLOWED_TABLES } = require('../../lib/adminRequest');

const base = (over = {}) => ({
  action: 'UPDATE_RECORD',
  table: 'clients',
  recordKey: '-Nabc_123',
  newData: { name: 'ACME' },
  requestedBy: 'uid123',
  status: 'pending',
  ...over,
});

const rejected = (data, isAdmin, re) => {
  const r = validateAdminRequest(data, isAdmin);
  assert.equal(r.ok, false, JSON.stringify(r));
  if (re) assert.match(r.reason, re);
  return r;
};

test('valid UPDATE_RECORD by admin passes', () => {
  const r = validateAdminRequest(base(), true);
  assert.equal(r.ok, true);
  assert.deepEqual(r.newData, { name: 'ACME' });
  assert.equal(r.table, 'clients');
});

test('valid DELETE_RECORD by admin passes (no newData needed)', () => {
  const r = validateAdminRequest(base({ action: 'DELETE_RECORD', newData: undefined }), true);
  assert.equal(r.ok, true);
  assert.equal(r.recordKey, '-Nabc_123');
});

test('every whitelisted table is accepted', () => {
  for (const table of ['tasks', 'orders', 'clients', 'inventory', 'products', 'users']) {
    assert.ok(ALLOWED_TABLES.includes(table));
    assert.equal(validateAdminRequest(base({ table }), true).ok, true, table);
  }
  assert.equal(ALLOWED_TABLES.length, 7);
});

test('non-admin is rejected', () => {
  rejected(base(), false, /not an admin/);
  rejected(base(), undefined, /not an admin/);
  rejected(base(), null, /not an admin/);
});

test('missing / empty / non-string requestedBy is rejected', () => {
  rejected(base({ requestedBy: undefined }), true, /requestedBy/);
  rejected(base({ requestedBy: '' }), true, /requestedBy/);
  rejected(base({ requestedBy: 123 }), true, /requestedBy/);
  rejected(base({ requestedBy: { a: 1 } }), true, /requestedBy/);
});

test('forbidden tables are rejected even for admins', () => {
  for (const table of [
    'admins', 'system', 'notify_state', 'notify_fallback_log', 'signup_requests',
    'device_requests', 'devices', 'claims_sync', 'admin_requests', 'memories', 'inventory_config',
    '', 'Tasks', 'tasks/x', '/', undefined, null, 5, ['tasks'],
  ]) {
    rejected(base({ table }), true, /table not allowed/);
  }
});

test('unknown / missing action is rejected', () => {
  rejected(base({ action: 'APPROVE_ALL' }), true, /action/);
  rejected(base({ action: 'update_record' }), true, /action/);
  rejected(base({ action: undefined }), true, /action/);
});

test('unsafe recordKey is rejected', () => {
  const bad = [
    '', undefined, null, 5, 'a/b', '../admins', 'a.b', 'a$b', 'a#b', 'a[b', 'a]b', 'a b', 'a\nb',
    '/', 'admins/uid1', 'x'.repeat(129), ['a'], { a: 1 },
  ];
  for (const recordKey of bad) rejected(base({ recordKey }), true, /recordKey/);
  assert.equal(validateAdminRequest(base({ recordKey: 'x'.repeat(128) }), true).ok, true);
  assert.equal(validateAdminRequest(base({ recordKey: 'Az09_-' }), true).ok, true);
});

test('unsafe recordKey is also rejected for DELETE_RECORD', () => {
  rejected(base({ action: 'DELETE_RECORD', recordKey: 'a/b' }), true, /recordKey/);
});

test('newData keys with / . $ # [ ] are rejected (multi-path update hole)', () => {
  for (const k of ['a/b', '/admins/uid1', '../x', 'a.b', 'a$', 'a#', 'a[0]', '', 'a b']) {
    rejected(base({ newData: { name: 'ok', [k]: true } }), true, /newData key/);
  }
});

test('one bad key rejects the whole request, nothing is partially returned', () => {
  const r = rejected(base({ newData: { good: 1, 'bad/key': 2 } }), true);
  assert.equal(r.newData, undefined);
});

test('uid fields are stripped from newData, case-insensitively', () => {
  const r = validateAdminRequest(base({ newData: { uid: 'x', UID: 'y', Uid: 'z', name: 'n' } }), true);
  assert.equal(r.ok, true);
  assert.deepEqual(r.newData, { name: 'n' });
});

test('uid-only newData is valid but empty (handler treats it as a no-op)', () => {
  const r = validateAdminRequest(base({ newData: { uid: 'x' } }), true);
  assert.equal(r.ok, true);
  assert.deepEqual(r.newData, {});
});

test('newData must be a plain object for UPDATE_RECORD', () => {
  for (const newData of [undefined, null, 'x', 5, ['a']]) rejected(base({ newData }), true, /newData/);
});

test('does not mutate the input', () => {
  const data = base({ newData: { uid: 'x', name: 'n' } });
  const copy = JSON.parse(JSON.stringify(data));
  validateAdminRequest(data, true);
  assert.deepEqual(data, copy);
});

test('non-object input is rejected', () => {
  for (const d of [null, undefined, 'x', 5, [], true]) rejected(d, true);
});

test('nested object values are allowed (only top-level keys are path-relevant)', () => {
  const r = validateAdminRequest(base({ newData: { notes: { n1: { text: 'hi' } } } }), true);
  assert.equal(r.ok, true);
});
