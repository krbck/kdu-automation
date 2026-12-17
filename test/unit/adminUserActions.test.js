const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateAdminRequest, checkApproveTarget, checkRejectTarget, checkAccessTarget, buildAccessPaths,
  buildUpdatePaths, ALLOWED_TABLES,
} = require('../../lib/adminRequest');

const req = (over = {}) => ({ action: 'APPROVE_USER', uid: 'uidTarget1', requestedBy: 'adminUid', status: 'pending', ...over });

test('APPROVE_USER / REJECT_USER carry uid, no table/recordKey needed', () => {
  assert.deepEqual(validateAdminRequest(req(), true), { ok: true, action: 'APPROVE_USER', uid: 'uidTarget1' });
  assert.deepEqual(validateAdminRequest(req({ action: 'REJECT_USER' }), true), { ok: true, action: 'REJECT_USER', uid: 'uidTarget1' });
});

test('user actions: requester must be admin, uid must be a safe key', () => {
  assert.match(validateAdminRequest(req(), false).reason, /not an admin/);
  for (const uid of [undefined, '', 'a/b', 'a.b', '$x', '../x', 5, 'x'.repeat(129)]) {
    const r = validateAdminRequest(req({ uid }), true);
    assert.equal(r.ok, false, String(uid));
    assert.match(r.reason, /uid/);
  }
});

test('approve target: must exist and have a verified email', () => {
  assert.equal(checkApproveTarget(null).ok, false);
  assert.match(checkApproveTarget(null).reason, /does not exist/);
  assert.match(checkApproveTarget({ uid: 'u', emailVerified: false }).reason, /not verified/);
  assert.match(checkApproveTarget({ uid: 'u', emailVerified: undefined }).reason, /not verified/);
  assert.equal(checkApproveTarget({ uid: 'u', emailVerified: true }).ok, true);
});

test('reject target: gone = idempotent ok; refuses self, admins, allowlisted', () => {
  const ctx = { requestedBy: 'adminUid', targetIsAdmin: false, allowlist: ['Keep@x.com'] };
  assert.deepEqual(checkRejectTarget(null, ctx), { ok: true, alreadyGone: true });
  assert.equal(checkRejectTarget({ uid: 'u1', email: 'z@x.com' }, ctx).ok, true);
  assert.match(checkRejectTarget({ uid: 'adminUid', email: 'z@x.com' }, ctx).reason, /yourself/);
  assert.match(checkRejectTarget({ uid: 'u1', email: 'z@x.com' }, { ...ctx, targetIsAdmin: true }).reason, /admin/);
  assert.match(checkRejectTarget({ uid: 'u1', email: ' keep@X.com' }, ctx).reason, /allowlisted/);
  assert.match(checkRejectTarget({ uid: 'u1', email: 'z@x.com', customClaims: { kdu: true } }, ctx).reason, /already approved/);
});

test('user_access is a whitelisted table; old actions still validated', () => {
  assert.ok(ALLOWED_TABLES.includes('user_access'));
  assert.equal(ALLOWED_TABLES.length, 7);
  const r = validateAdminRequest({ action: 'UPDATE_RECORD', table: 'user_access', recordKey: 'u1', newData: { isAuthorized: true }, requestedBy: 'a' }, true);
  assert.equal(r.ok, true);
});

test('UPDATE users.isAuthorized is mirrored to user_access (booleans only)', () => {
  assert.deepEqual(
    buildUpdatePaths({ table: 'users', recordKey: 'u1', newData: { isAuthorized: true, name: 'A' } }),
    { 'users/u1/isAuthorized': true, 'users/u1/name': 'A', 'user_access/u1/isAuthorized': true }
  );
  assert.deepEqual(buildUpdatePaths({ table: 'users', recordKey: 'u1', newData: { isAuthorized: 'yes' } }), { 'users/u1/isAuthorized': 'yes' });
  assert.deepEqual(buildUpdatePaths({ table: 'clients', recordKey: 'c1', newData: { isAuthorized: true } }), { 'clients/c1/isAuthorized': true });
});

test('DELETE_RECORD users also removes user_access and app_versions atomically; others only the record', () => {
  const { buildDeletePaths } = require('../../lib/adminRequest');
  assert.deepEqual(buildDeletePaths({ table: 'users', recordKey: 'u1' }), {
    'users/u1': null, 'user_access/u1': null, 'app_versions/u1': null,
  });
  assert.deepEqual(buildDeletePaths({ table: 'clients', recordKey: 'c1' }), { 'clients/c1': null });
  assert.deepEqual(buildDeletePaths({ table: 'user_access', recordKey: 'u1' }), { 'user_access/u1': null });
});

const setReq = (over = {}) => req({ action: 'SET_USER_ACCESS', ...over });

test('user manager: only user actions, never records or the userManager flag', () => {
  for (const r of [req(), req({ isAuthorized: true }), req({ action: 'REJECT_USER' }), setReq({ isAuthorized: false })]) {
    assert.equal(validateAdminRequest(r, false, true).ok, true, JSON.stringify(r));
    assert.match(validateAdminRequest(r, false, false).reason, /not an admin/);
  }
  for (const action of ['UPDATE_RECORD', 'DELETE_RECORD']) {
    const r = { action, table: 'user_access', recordKey: 'u1', newData: { userManager: true }, requestedBy: 'm' };
    assert.match(validateAdminRequest(r, false, true).reason, /not an admin/);
  }
  assert.match(validateAdminRequest(setReq({ userManager: true }), false, true).reason, /only an admin/);
  assert.match(validateAdminRequest(setReq({ isAuthorized: true, userManager: false }), false, true).reason, /only an admin/);
  assert.match(validateAdminRequest(req(), false, 'true').reason, /not an admin/); // strictly boolean true
});

test('access flags: booleans only, and only on the actions that take them', () => {
  assert.deepEqual(validateAdminRequest(setReq({ isAuthorized: true, userManager: false }), true),
    { ok: true, action: 'SET_USER_ACCESS', uid: 'uidTarget1', isAuthorized: true, userManager: false });
  for (const bad of [setReq(), setReq({ isAuthorized: 'true' }), setReq({ userManager: 1 }),
    req({ userManager: true }), req({ action: 'REJECT_USER', isAuthorized: true })]) {
    assert.equal(validateAdminRequest(bad, true).ok, false, JSON.stringify(bad));
  }
});

test('access target: approved users only; a manager cannot touch themselves or an admin', () => {
  const user = { uid: 'u1', email: 'z@x.com', customClaims: { kdu: true } };
  const mgr = { requestedBy: 'm1', requesterIsAdmin: false, targetIsAdmin: false, allowlist: ['keep@x.com'] };
  assert.equal(checkAccessTarget(user, mgr).ok, true);
  assert.equal(checkAccessTarget({ uid: 'u2', email: 'Keep@x.com' }, mgr).ok, true);
  assert.match(checkAccessTarget(null, mgr).reason, /does not exist/);
  assert.match(checkAccessTarget({ ...user, customClaims: null }, mgr).reason, /not approved/);
  assert.match(checkAccessTarget({ ...user, uid: 'm1' }, mgr).reason, /your own/);
  assert.match(checkAccessTarget(user, { ...mgr, targetIsAdmin: true }).reason, /admin/);
  assert.equal(checkAccessTarget(user, { ...mgr, requestedBy: 'u1', requesterIsAdmin: true, targetIsAdmin: true }).ok, true);
});

test('access paths: isAuthorized goes to both readers; profile only when missing', () => {
  assert.deepEqual(buildAccessPaths({ uid: 'u1', isAuthorized: true }), { 'users/u1/isAuthorized': true, 'user_access/u1/isAuthorized': true });
  assert.deepEqual(buildAccessPaths({ uid: 'u1', userManager: false }), { 'user_access/u1/userManager': false });
  assert.deepEqual(buildAccessPaths({ uid: 'u1', profile: { email: 'a@x', uid: 'u1' } }), { 'users/u1/email': 'a@x', 'users/u1/uid': 'u1' });
  assert.deepEqual(buildAccessPaths({ uid: 'u1' }), {});
});
