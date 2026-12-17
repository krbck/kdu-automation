// RTDB security rules tests. Run with: npm run test:rules (starts the database emulator).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { initializeTestEnvironment, assertFails, assertSucceeds } = require('@firebase/rules-unit-testing');
const { serverTimestamp } = require('firebase/database');

const ALLOWLIST = require('../../rules/allowlist.json');
const TS = serverTimestamp();

// users is owner-write only (see the users tests), so generic write loops skip it for kdu.
const BUSINESS = ['tasks', 'clients', 'products', 'inventory', 'inventory_config', 'orders', 'users', 'memories'];
let env;

test.before(async () => {
  const [host, port] = (process.env.FIREBASE_DATABASE_EMULATOR_HOST || '127.0.0.1:9000').split(':');
  env = await initializeTestEnvironment({
    projectId: 'demo-kdu-rules',
    database: {
      host,
      port: Number(port),
      rules: fs.readFileSync(path.join(__dirname, '..', '..', 'database.rules.json'), 'utf8'),
    },
  });
});
test.after(async () => { await env.cleanup(); });
test.beforeEach(async () => { await env.clearDatabase(); });

const anon = () => env.unauthenticatedContext().database();
// verified user carrying the kdu claim, not on the allowlist
const kdu = (uid = 'kduUser') =>
  env.authenticatedContext(uid, { email: `${uid}@example.test`, email_verified: true, kdu: true }).database();
// verified, no claim, not on the allowlist (e.g. a freshly signed-up pending user)
const pending = (uid = 'pendingUser') =>
  env.authenticatedContext(uid, { email: `${uid}@example.test`, email_verified: true }).database();
const allowlisted = (verified = true, uid = 'legacyUser') =>
  env.authenticatedContext(uid, { email: ALLOWLIST[0], email_verified: verified }).database();
const claimButUnverified = () =>
  env.authenticatedContext('kduUnverified', { email: 'u@example.test', email_verified: false, kdu: true }).database();

const seed = (data) => env.withSecurityRulesDisabled((ctx) => ctx.database().ref().update(data));
const read = (db, p) => db.ref(p).get();
const write = (db, p, v) => db.ref(p).set(v);

test('allowlist is the expected 7 entries (galaxya9 removed)', () => {
  assert.equal(ALLOWLIST.length, 7);
});

test('no root-level read or write for anyone', async () => {
  for (const db of [anon(), pending(), kdu(), allowlisted()]) {
    await assertFails(read(db, '/'));
    await assertFails(write(db, '/', { x: 1 }));
  }
});

test('unauthenticated user is denied everywhere', async () => {
  await seed({ tasks: { t1: { title: 'x' } } });
  const db = anon();
  const paths = [
    ...BUSINESS, 'admins', 'admin_requests', 'notify_state', 'system', 'system/notifier/heartbeat',
    'system/notify_fallback/key', 'notify_fallback_log', 'signup_requests', 'signup_requests/u1',
    'devices/u1', 'claims_sync/u1', 'device_requests/u1', 'tasks/t1', 'somethingelse',
  ];
  for (const p of paths) {
    await assertFails(read(db, p));
    await assertFails(write(db, `${p}/probe`, 'x'));
  }
  await assertFails(write(db, 'signup_requests/u1', { email: 'a@b.c', displayName: 'a', createdAt: TS }));
});

test('authenticated user without claim and not allowlisted is denied on business nodes', async () => {
  await seed({ tasks: { t1: { title: 'x' } }, users: { someone: { email: 'x' } } });
  const db = pending();
  for (const n of BUSINESS) {
    await assertFails(read(db, n));
    await assertFails(write(db, `${n}/probe`, { a: 1 }));
  }
  await assertFails(read(db, 'tasks/t1'));
  await assertFails(read(db, 'admins'));
  await assertFails(read(db, 'system/notifier/heartbeat'));
});

test('allowlisted user with email_verified=false is denied', async () => {
  const db = allowlisted(false);
  for (const n of BUSINESS) {
    await assertFails(read(db, n));
    await assertFails(write(db, `${n}/probe`, { a: 1 }));
  }
});

test('kdu claim without email_verified is denied', async () => {
  const db = claimButUnverified();
  for (const n of BUSINESS) {
    await assertFails(read(db, n));
    await assertFails(write(db, `${n}/probe`, { a: 1 }));
  }
});

test('verified allowlisted user (legacy path) is allowed on business nodes', async () => {
  const db = allowlisted(true);
  for (const n of BUSINESS) {
    if (n !== 'users') await assertSucceeds(write(db, `${n}/probe`, { a: 1 }));
    await assertSucceeds(read(db, n));
  }
});

test('verified kdu=true user is allowed on business nodes', async () => {
  const db = kdu();
  for (const n of BUSINESS) {
    if (n !== 'users') await assertSucceeds(write(db, `${n}/probe`, { a: 1 }));
    await assertSucceeds(read(db, n));
  }
  // nested paths used by the app
  await assertSucceeds(write(db, 'clients/c1/tasks/t1', { timestamp: 1 }));
  await assertSucceeds(write(db, 'inventory/i1/notes/n1', { text: 'x' }));
  await assertSucceeds(write(db, 'inventory_config/lastNumericId', 5));
  await assertSucceeds(db.ref('users/kduUser').update({ appVersion: '1.2.3' }));
});

test('kdu=false claim is not enough', async () => {
  const db = env.authenticatedContext('x', { email: 'x@example.test', email_verified: true, kdu: false }).database();
  await assertFails(read(db, 'tasks'));
});

test('kdu may read admins, nobody can write it', async () => {
  await seed({ admins: { adminUid: true } });
  await assertSucceeds(read(kdu(), 'admins'));
  await assertSucceeds(read(kdu(), 'admins/adminUid'));
  for (const db of [anon(), pending(), kdu(), allowlisted(), kdu('adminUid')]) {
    await assertFails(write(db, 'admins/kduUser', true));
    await assertFails(write(db, 'admins/adminUid', null));
    await assertFails(db.ref('admins').update({ evil: true }));
  }
  await assertFails(read(pending(), 'admins'));
});

test('nobody can write notify_state, system/**, devices/**, claims_sync/**', async () => {
  const targets = [
    'notify_state', 'notify_state/k', 'system', 'system/notifier', 'system/notifier/heartbeat',
    'system/notify_fallback', 'system/notify_fallback/key', 'system/other',
    'devices/kduUser', 'devices/kduUser/dev1', 'devices/kduUser/dev1/trusted',
    'claims_sync/kduUser', 'claims_sync/kduUser/refreshedAt',
  ];
  for (const db of [anon(), pending('kduUser'), kdu('kduUser'), allowlisted()]) {
    for (const p of targets) await assertFails(write(db, p, 'x'));
  }
  // multi-path update from the root or from a parent cannot reach them either
  await assertFails(kdu().ref().update({ 'system/notifier/heartbeat': 1 }));
});

test('users/{uid} is owner-writable, so nothing the server trusts may live under it', async () => {
  // Documents the cascading constraint: this succeeds, which is exactly why device trust and
  // the claims signal live in top-level devices/ and claims_sync/ instead of users/{uid}/.
  const db = kdu('kduUser');
  await assertSucceeds(write(db, 'users/kduUser/devices/dev1', { trusted: true }));
  await assertFails(write(db, 'devices/kduUser/dev1', { trusted: true }));
  await assertFails(write(db, 'claims_sync/kduUser', { at: 1 }));
});

test('notify_state is not readable by clients either', async () => {
  await seed({ notify_state: { a: 1 }, system: { x: 1 } });
  await assertFails(read(kdu(), 'notify_state'));
  await assertFails(read(kdu(), 'system'));
});

test('heartbeat is readable by kdu only', async () => {
  await seed({ system: { notifier: { heartbeat: Date.now() } } });
  await assertSucceeds(read(kdu(), 'system/notifier/heartbeat'));
  await assertFails(read(pending(), 'system/notifier/heartbeat'));
  await assertFails(read(anon(), 'system/notifier/heartbeat'));
  await assertFails(read(kdu(), 'system/notifier'));
});

test('fallback key: readable only when the heartbeat is stale', async () => {
  await seed({ system: { notifier: { heartbeat: Date.now() - 10 * 1000 }, notify_fallback: { key: 'secret' } } });
  await assertFails(read(kdu(), 'system/notify_fallback/key'));
  await assertFails(read(kdu(), 'system/notify_fallback'));

  await seed({ system: { notifier: { heartbeat: Date.now() - 179 * 1000 }, notify_fallback: { key: 'secret' } } });
  await assertFails(read(kdu(), 'system/notify_fallback/key'));

  await seed({ system: { notifier: { heartbeat: Date.now() - 181 * 1000 }, notify_fallback: { key: 'secret' } } });
  const snap = await assertSucceeds(read(kdu(), 'system/notify_fallback/key'));
  assert.equal(snap.val(), 'secret');
  // still needs kdu()
  await assertFails(read(pending(), 'system/notify_fallback/key'));
  await assertFails(read(anon(), 'system/notify_fallback/key'));
  await assertFails(read(claimButUnverified(), 'system/notify_fallback/key'));
});

test('fallback key: not readable when there is no heartbeat at all (documented behaviour)', async () => {
  await seed({ system: { notify_fallback: { key: 'secret' } } });
  await assertFails(read(kdu(), 'system/notify_fallback/key'));
});

test('admin_requests: kdu may create its own pending request', async () => {
  const db = kdu('kduUser');
  await assertSucceeds(write(db, 'admin_requests/r1', {
    action: 'UPDATE_RECORD', table: 'clients', recordKey: 'c1', newData: { name: 'x' },
    requestedBy: 'kduUser', timestamp: Date.now(), status: 'pending',
  }));
  await assertSucceeds(db.ref('admin_requests').push({
    action: 'DELETE_RECORD', table: 'clients', recordKey: 'c1',
    requestedBy: 'kduUser', timestamp: Date.now(), status: 'pending',
  }));
});

test('admin_requests: foreign requestedBy is denied', async () => {
  const db = kdu('kduUser');
  await assertFails(write(db, 'admin_requests/r1', {
    action: 'UPDATE_RECORD', table: 'clients', recordKey: 'c1', newData: { name: 'x' },
    requestedBy: 'someoneElse', timestamp: 1, status: 'pending',
  }));
  await assertFails(write(db, 'admin_requests/r2', {
    action: 'UPDATE_RECORD', table: 'clients', recordKey: 'c1', newData: { name: 'x' },
    timestamp: 1, status: 'pending',
  }));
});

test('admin_requests: APPROVE_USER / REJECT_USER shape', async () => {
  const db = kdu('kduUser');
  const ok = { action: 'APPROVE_USER', uid: 'targetUid_1', requestedBy: 'kduUser', timestamp: Date.now(), status: 'pending' };
  await assertSucceeds(write(db, 'admin_requests/a1', ok));
  await assertSucceeds(write(db, 'admin_requests/a2', { ...ok, action: 'REJECT_USER' }));
  await assertFails(write(db, 'admin_requests/a3', { ...ok, table: 'users' }));
  await assertFails(write(db, 'admin_requests/a4', { ...ok, recordKey: 'x' }));
  await assertFails(write(db, 'admin_requests/a5', { ...ok, newData: { a: 1 } }));
  const { uid, ...noUid } = ok;
  await assertFails(write(db, 'admin_requests/a6', noUid));
  await assertFails(write(db, 'admin_requests/a7', { ...ok, uid: 'a/b' }));
  await assertFails(write(db, 'admin_requests/a8', { ...ok, uid: '' }));
  await assertFails(write(db, 'admin_requests/a9', { ...ok, uid: 'x'.repeat(129) }));
  await assertFails(write(db, 'admin_requests/a10', { ...ok, uid: 5 }));
  await assertFails(write(db, 'admin_requests/a11', { ...ok, requestedBy: 'someoneElse' }));
  await assertFails(write(db, 'admin_requests/a12', { ...ok, status: 'processing:x' }));
  await assertFails(write(db, 'admin_requests/a13', { ...ok, extra: 1 }));
  // record actions must not carry uid; user_access table is allowed
  await assertFails(write(db, 'admin_requests/a14', { action: 'DELETE_RECORD', table: 'clients', recordKey: 'c', uid: 'u1', requestedBy: 'kduUser', timestamp: 1, status: 'pending' }));
  await assertSucceeds(write(db, 'admin_requests/a15', { action: 'DELETE_RECORD', table: 'user_access', recordKey: 'c', requestedBy: 'kduUser', timestamp: 1, status: 'pending' }));
  // server-written fields cannot be set by clients
  await assertFails(write(db, 'admin_requests/a16', { ...ok, claimAttempts: 0 }));
  await assertFails(write(db, 'admin_requests/a17', { ...ok, claimedAt: 1 }));
});

test('admin_requests: bad shape, non-pending status, extras, no auth, no claim are denied', async () => {
  const good = {
    action: 'UPDATE_RECORD', table: 'clients', recordKey: 'c1', newData: { name: 'x' },
    requestedBy: 'kduUser', timestamp: 1, status: 'pending',
  };
  const db = kdu('kduUser');
  await assertFails(write(db, 'admin_requests/r', { ...good, status: 'done' }));
  await assertFails(write(db, 'admin_requests/r', { ...good, action: 'APPROVE_USER' })); // table/recordKey present
  await assertFails(write(db, 'admin_requests/r', { ...good, extra: 1 }));
  const { recordKey, ...noKey } = good;
  await assertFails(write(db, 'admin_requests/r', noKey));
  await assertFails(write(db, 'admin_requests/r', { ...good, timestamp: 'now' }));
  await assertFails(write(anon(), 'admin_requests/r', good));
  await assertFails(write(pending('kduUser'), 'admin_requests/r', good));
});

test('admin_requests: clients cannot modify, delete or read existing requests', async () => {
  await seed({ admin_requests: { r1: {
    action: 'UPDATE_RECORD', table: 'clients', recordKey: 'c1', newData: { name: 'x' },
    requestedBy: 'kduUser', timestamp: 1, status: 'pending',
  } } });
  const db = kdu('kduUser');
  await assertFails(write(db, 'admin_requests/r1/status', 'done'));
  await assertFails(write(db, 'admin_requests/r1/table', 'admins'));
  await assertFails(write(db, 'admin_requests/r1', null));
  await assertFails(read(db, 'admin_requests'));
  await assertFails(read(db, 'admin_requests/r1'));
});

test('signup_requests: pending (no-claim) user can create only their own, only once', async () => {
  const db = pending('newUid');
  const body = { email: 'newUid@example.test', displayName: 'New User', createdAt: TS };
  await assertFails(write(db, 'signup_requests/otherUid', body));
  await assertSucceeds(write(db, 'signup_requests/newUid', body));
  await assertFails(write(db, 'signup_requests/newUid', body)); // second time
  await assertFails(write(db, 'signup_requests/newUid/displayName', 'changed'));
  await assertFails(write(db, 'signup_requests/newUid', null));
});

test('signup_requests: field validation', async () => {
  const db = pending('newUid');
  const ok = { email: 'newUid@example.test', displayName: 'N', createdAt: TS };
  await assertFails(write(db, 'signup_requests/newUid', { ...ok, email: 'other@example.test' }));
  await assertFails(write(db, 'signup_requests/newUid', { ...ok, displayName: 'x'.repeat(65) }));
  await assertFails(write(db, 'signup_requests/newUid', { ...ok, displayName: 5 }));
  await assertFails(write(db, 'signup_requests/newUid', { ...ok, createdAt: 12345 }));
  await assertFails(write(db, 'signup_requests/newUid', { ...ok, approved: true }));
  await assertFails(write(db, 'signup_requests/newUid', { email: ok.email, createdAt: TS }));
  await assertSucceeds(write(db, 'signup_requests/newUid', { ...ok, displayName: 'x'.repeat(64) }));
});

test('signup_requests: unauthenticated denied; reads are admin-only', async () => {
  await seed({ admins: { adminUid: true }, signup_requests: { newUid: { email: 'e', displayName: 'd', createdAt: 1 } } });
  await assertFails(write(anon(), 'signup_requests/newUid2', { email: 'a', displayName: 'b', createdAt: TS }));
  await assertSucceeds(read(kdu('adminUid'), 'signup_requests'));
  await assertSucceeds(read(kdu('adminUid'), 'signup_requests/newUid'));
  await assertFails(read(kdu('notAdmin'), 'signup_requests'));
  await assertFails(read(pending('newUid'), 'signup_requests/newUid'));
  await assertFails(read(pending('newUid'), 'signup_requests'));
  await assertFails(read(anon(), 'signup_requests'));
});

test('notify_fallback_log: kdu create-only with validated fields', async () => {
  const db = kdu('kduUser');
  await assertSucceeds(write(db, 'notify_fallback_log/task1/ev1', { sentAt: TS, by: 'kduUser' }));
  await assertFails(write(db, 'notify_fallback_log/task1/ev1', { sentAt: TS, by: 'kduUser' })); // exists
  await assertFails(write(db, 'notify_fallback_log/task1/ev1', null));
  await assertFails(write(db, 'notify_fallback_log/task1/ev2', { sentAt: 1, by: 'kduUser' }));
  await assertFails(write(db, 'notify_fallback_log/task1/ev2', { sentAt: TS, by: 'someoneElse' }));
  await assertFails(write(db, 'notify_fallback_log/task1/ev2', { sentAt: TS }));
  await assertFails(write(db, 'notify_fallback_log/task1/ev2', { sentAt: TS, by: 'kduUser', extra: 1 }));
  await assertSucceeds(read(db, 'notify_fallback_log/task1'));
  await assertFails(write(pending('kduUser'), 'notify_fallback_log/task9/ev1', { sentAt: TS, by: 'kduUser' }));
  await assertFails(write(anon(), 'notify_fallback_log/task9/ev1', { sentAt: TS, by: 'kduUser' }));
  await assertFails(read(pending(), 'notify_fallback_log/task1'));
});

test('devices and claims_sync: owner can read (even without claim), nobody else, nobody writes', async () => {
  await seed({ devices: { u1: { dev1: { trusted: true } } }, claims_sync: { u1: { at: 1 } } });
  await assertSucceeds(read(pending('u1'), 'devices/u1'));
  await assertSucceeds(read(pending('u1'), 'devices/u1/dev1'));
  await assertSucceeds(read(pending('u1'), 'claims_sync/u1'));
  await assertFails(read(pending('u2'), 'devices/u1'));
  await assertFails(read(kdu('u2'), 'claims_sync/u1'));
  await assertFails(read(kdu('u2'), 'devices'));
  await assertFails(read(kdu('u1'), 'claims_sync'));
  await assertFails(read(anon(), 'devices/u1'));
  await assertFails(write(pending('u1'), 'devices/u1/dev2', { trusted: true }));
  await assertFails(write(kdu('u1'), 'claims_sync/u1', { at: 2 }));
});

test('device_requests: owner creates only {createdAt,label,ua}; cannot set status', async () => {
  const db = pending('u1');
  const ok = { createdAt: TS, label: 'Pixel', ua: 'ua-string' };
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, status: 'approved' }));
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, status: 'pending' }));
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, extra: 1 }));
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, retryAt: 1900000000000 })); // server-only
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, createdAt: 1 }));
  await assertFails(write(db, 'device_requests/u1/dev1', { label: 'x', ua: 'y' }));
  await assertFails(write(db, 'device_requests/u1/dev1', { ...ok, label: 'x'.repeat(65) }));
  await assertSucceeds(write(db, 'device_requests/u1/dev1', ok));
  await assertFails(write(db, 'device_requests/u1/dev1/status', 'approved'));
  await assertSucceeds(read(db, 'device_requests/u1/dev1'));
});

test('device_requests: attempt is a 6-digit string, writable by owner on an existing request only', async () => {
  const db = pending('u1');
  await assertFails(write(db, 'device_requests/u1/dev1/attempt', '123456')); // no request yet
  await write(db, 'device_requests/u1/dev1', { createdAt: TS, label: 'l', ua: 'u' });
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', '123456'));
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', '000000'));
  await assertFails(write(db, 'device_requests/u1/dev1/attempt', '12345'));
  await assertFails(write(db, 'device_requests/u1/dev1/attempt', '1234567'));
  await assertFails(write(db, 'device_requests/u1/dev1/attempt', 'abcdef'));
  await assertFails(write(db, 'device_requests/u1/dev1/attempt', 123456));
});

test('device_requests: attempt still works after the server wrote status; status stays protected', async () => {
  await seed({ device_requests: { u1: { dev1: { createdAt: 1, label: 'l', ua: 'u', status: 'pending' } } } });
  const db = pending('u1');
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', '654321'));
  await assertFails(write(db, 'device_requests/u1/dev1/status', 'approved'));
  await assertFails(write(db, 'device_requests/u1/dev1', null));
  await assertFails(write(db, 'device_requests/u1/dev1', { createdAt: TS, label: 'l', ua: 'u', status: 'approved' }));
});

test('OTP contract: node carrying every server-written field still accepts the client attempt; server fields are untouchable', async () => {
  const full = {
    createdAt: 1, label: 'Chrome on Windows', ua: 'ua', status: 'sent', statusAt: 2, attemptsLeft: 4,
    message: 'Kod hatalı. Kalan deneme hakkı: 4.', claimedBy: 'pod-a', claimedAt: 1,
    attemptClaim: { by: 'pod-a', at: 3, value: '111111' },
  };
  await seed({ device_requests: { u1: { dev1: full } } });
  const db = pending('u1');
  await assertSucceeds(read(db, 'device_requests/u1/dev1'));
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', '123456'));
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', null)); // client may clear its own attempt
  await assertSucceeds(write(db, 'device_requests/u1/dev1/attempt', '654321'));
  for (const f of ['statusAt', 'attemptsLeft', 'message', 'claimedBy', 'claimedAt', 'attemptClaim', 'status']) {
    await assertFails(write(db, `device_requests/u1/dev1/${f}`, f === 'attemptsLeft' ? 5 : 'x'));
  }
  await assertFails(write(db, 'device_requests/u1/dev1', null)); // cannot delete the request
  await assertFails(write(db, 'device_requests/u1/dev1', { createdAt: TS, label: 'l', ua: 'u' })); // cannot overwrite
  await assertFails(db.ref().update({ 'device_requests/u1/dev1/attempt': '111111', 'device_requests/u1/dev1/attemptsLeft': 99 }));
});

test('OTP contract: every terminal status written by the server leaves attempt writable until the server deletes the node', async () => {
  for (const st of ['verified', 'locked', 'expired', 'rate_limited', 'error']) {
    await seed({ device_requests: { u1: { [`d_${st}`]: { createdAt: 1, label: 'l', ua: 'u', status: st, statusAt: 2, message: 'm' } } } });
    await assertSucceeds(write(pending('u1'), `device_requests/u1/d_${st}/attempt`, '123456'));
  }
});

test('OTP contract: after the server deletes the node the client can create a fresh request; device trust is read-only', async () => {
  await seed({ device_requests: { u1: { dev1: { createdAt: 1, label: 'l', ua: 'u', status: 'verified' } } } });
  await env.withSecurityRulesDisabled((ctx) => ctx.database().ref('device_requests/u1/dev1').remove()); // = server (Admin SDK) delete
  const db = pending('u1');
  await assertSucceeds(write(db, 'device_requests/u1/dev1', { createdAt: TS, label: 'Chrome on Windows', ua: 'ua' }));
  await seed({ devices: { u1: { dev1: { trusted: true, label: 'l', ua: 'u', verifiedAt: 5 } } } });
  await assertSucceeds(read(db, 'devices/u1/dev1'));
  await assertFails(write(db, 'devices/u1/dev1', null)); // only console/admin revokes
  await assertFails(write(db, 'devices/u1/dev1/trusted', false));
});

test('device_requests: cannot write or read another uid, unauthenticated denied', async () => {
  await seed({ device_requests: { u2: { dev1: { createdAt: 1, label: 'l', ua: 'u' } } } });
  const ok = { createdAt: TS, label: 'l', ua: 'u' };
  const db = pending('u1');
  await assertFails(write(db, 'device_requests/u2/dev9', ok));
  await assertFails(write(db, 'device_requests/u2/dev1/attempt', '123456'));
  await assertFails(read(db, 'device_requests/u2'));
  await assertFails(read(db, 'device_requests'));
  await assertFails(write(kdu('u1'), 'device_requests/u2/dev9', ok));
  await assertFails(write(anon(), 'device_requests/u1/dev1', ok));
  await assertFails(read(anon(), 'device_requests/u1'));
});

test('unknown top-level nodes are denied even for kdu users', async () => {
  const db = kdu();
  await assertFails(write(db, 'deleted/x', 1));
  await assertFails(read(db, 'deleted'));
  await assertFails(write(db, 'randomNode', 1));
});

// ---- QA adversarial additions ----

test('QA: multi-path root update cannot smuggle a server-only path next to an allowed one', async () => {
  await seed({ admins: { a: true }, notify_state: { k: 1 } });
  for (const db of [kdu(), allowlisted()]) {
    await assertFails(db.ref().update({ 'tasks/x': { a: 1 }, 'admins/kduUser': true }));
    await assertFails(db.ref().update({ 'tasks/x': { a: 1 }, 'notify_state/k': 2 }));
    await assertFails(db.ref().update({ 'tasks/x': { a: 1 }, 'system/notifier/heartbeat': 1 }));
    await assertFails(db.ref().update({ 'clients/x': 1, 'devices/kduUser/d': { ok: 1 } }));
    await assertFails(db.ref().update({ 'tasks/x': { a: 1 }, 'claims_sync/kduUser': 1 }));
    // update at an intermediate parent
    await assertFails(db.ref('system').update({ 'notifier/heartbeat': 1 }));
    await assertFails(db.ref('system/notify_fallback').update({ key: 'mine' }));
  }
  // positive control: allowed-only multi-path works
  await assertSucceeds(kdu().ref().update({ 'tasks/x': { a: 1 }, 'clients/y': { b: 1 } }));
});

test('QA: signup_requests / device_requests existing nodes cannot be overwritten or deleted', async () => {
  const db = pending('u1');
  await assertSucceeds(write(db, 'signup_requests/u1', { email: 'u1@example.test', displayName: 'a', createdAt: TS }));
  await assertFails(write(db, 'signup_requests/u1', null));
  await assertFails(write(db, 'signup_requests/u1/displayName', 'b'));
  await assertFails(write(db, 'signup_requests/u1', { email: 'u1@example.test', displayName: 'b', createdAt: TS }));
  await assertSucceeds(write(db, 'device_requests/u1/d1', { createdAt: TS, label: 'l', ua: 'u' }));
  await assertFails(write(db, 'device_requests/u1/d1', { createdAt: TS, label: 'z', ua: 'u' }));
  await assertFails(write(db, 'device_requests/u1/d1/label', 'z'));
  await assertFails(write(db, 'device_requests/u1', null));
  await assertFails(db.ref('device_requests/u1').update({ d1: null }));
  // writing at the uid level a whole new device map is also denied (rule lives at $deviceId only)
  await assertFails(write(db, 'device_requests/u1', { d2: { createdAt: TS, label: 'l', ua: 'u' } }));
});

test('QA: string kdu claim, uppercase email and look-alike emails do not grant access', async () => {
  const ctx = (claims) => env.authenticatedContext('q', { email_verified: true, ...claims }).database();
  await assertFails(read(ctx({ email: 'q@example.test', kdu: 'true' }), 'tasks'));
  await assertFails(read(ctx({ email: 'q@example.test', kdu: 1 }), 'tasks'));
  await assertFails(read(ctx({ email: ALLOWLIST[0].toUpperCase() }), 'tasks'));
  await assertFails(read(ctx({ email: ' ' + ALLOWLIST[0] }), 'tasks'));
  await assertFails(read(ctx({ email: ALLOWLIST[0] + '.evil' }), 'tasks'));
  await assertFails(read(ctx({ email_verified: 'true', email: ALLOWLIST[0] }), 'tasks'));
  await assertFails(env.authenticatedContext('q', { email: ALLOWLIST[0], email_verified: 'true' }).database().ref('tasks').get());
  await assertFails(env.authenticatedContext('q', { email: ALLOWLIST[0] }).database().ref('tasks').get());
});

test('QA: createdAt/sentAt must equal server time; admin_requests extras at nested level', async () => {
  await assertFails(write(pending('u1'), 'signup_requests/u1', { email: 'u1@example.test', displayName: 'a', createdAt: Date.now() }));
  await assertFails(write(pending('u1'), 'signup_requests/u1', { email: 'u1@example.test', displayName: 'a', createdAt: 0 }));
  await assertFails(write(kdu(), 'notify_fallback_log/t1/e1', { sentAt: Date.now(), by: 'kduUser' }));
  await assertFails(write(kdu(), 'notify_fallback_log/t1/e1', { sentAt: TS, by: 'other' }));
  await assertFails(write(kdu(), 'notify_fallback_log/t1/e1', { sentAt: TS, by: 'kduUser', extra: 1 }));
  await assertSucceeds(write(kdu(), 'notify_fallback_log/t1/e1', { sentAt: TS, by: 'kduUser' }));
  await assertFails(write(kdu(), 'notify_fallback_log/t1/e1', { sentAt: TS, by: 'kduUser' })); // create-once
});

test('QA: admin_requests read denied for everyone incl. query by status; unverified claim cannot create', async () => {
  await seed({ admin_requests: { r1: { action: 'DELETE_RECORD', table: 'tasks', recordKey: 't', requestedBy: 'kduUser', timestamp: 1, status: 'pending' } } });
  for (const db of [kdu(), allowlisted(), pending(), anon()]) {
    await assertFails(read(db, 'admin_requests'));
    await assertFails(db.ref('admin_requests').orderByChild('status').equalTo('pending').get());
    await assertFails(read(db, 'admin_requests/r1/requestedBy'));
  }
  await assertFails(write(claimButUnverified(), 'admin_requests/r9', {
    action: 'DELETE_RECORD', table: 'tasks', recordKey: 't', requestedBy: 'kduUnverified', timestamp: 1, status: 'pending' }));
});

test('QA: fallback key with stale heartbeat denied for unverified allowlisted email', async () => {
  await seed({ system: { notifier: { heartbeat: Date.now() - 600000 }, notify_fallback: { key: 'secret' } } });
  await assertFails(read(allowlisted(false), 'system/notify_fallback/key'));
  await assertFails(read(pending(), 'system/notify_fallback/key'));
  await assertSucceeds(read(allowlisted(true), 'system/notify_fallback/key'));
  // heartbeat in the future (clock skew / tampering by server only) keeps it closed
  await seed({ system: { notifier: { heartbeat: Date.now() + 600000 } } });
  await assertFails(read(kdu(), 'system/notify_fallback/key'));
});

test('QA: device_requests attempt - cannot create attempt-only node, status cannot be injected via attempt path', async () => {
  const db = pending('u1');
  await assertFails(write(db, 'device_requests/u1/ghost/attempt', '123456'));
  await assertFails(db.ref('device_requests/u1').update({ 'ghost/attempt': '123456' }));
  await write(db, 'device_requests/u1/d1', { createdAt: TS, label: 'l', ua: 'u' });
  await assertFails(db.ref('device_requests/u1/d1').update({ attempt: '123456', status: 'approved' }));
  await assertFails(db.ref('device_requests/u1/d1').update({ attempt: '123456', createdAt: 5 }));
});

// ---- v1 update: user_access, app_versions, users owner-write, isAuthorized freeze ----

test('user_access: kdu reads, nobody (incl. owner and kdu) writes; others cannot read', async () => {
  await seed({ user_access: { u1: { isAuthorized: true } } });
  await assertSucceeds(read(kdu(), 'user_access'));
  await assertSucceeds(read(kdu(), 'user_access/u1'));
  await assertFails(read(pending('u1'), 'user_access/u1'));
  await assertFails(read(anon(), 'user_access'));
  for (const db of [kdu('u1'), kdu('u2'), allowlisted(), pending('u1'), anon()]) {
    await assertFails(write(db, 'user_access/u1', { isAuthorized: true }));
    await assertFails(write(db, 'user_access/u1/isAuthorized', false));
    await assertFails(write(db, 'user_access/u9', { isAuthorized: true }));
    await assertFails(db.ref('user_access').update({ 'u1/isAuthorized': false }));
  }
});

test('app_versions: owner (kdu) writes validated {version, updatedAt=now}; kdu reads', async () => {
  const db = kdu('u1');
  await assertSucceeds(write(db, 'app_versions/u1', { version: '1.2.3', updatedAt: TS }));
  await assertSucceeds(write(db, 'app_versions/u1', { version: '1.2.4', updatedAt: TS })); // overwrite by owner
  await assertSucceeds(read(kdu('u2'), 'app_versions'));
  await assertSucceeds(read(kdu('u2'), 'app_versions/u1'));
  await assertFails(read(pending('u1'), 'app_versions/u1'));
  await assertFails(write(kdu('u2'), 'app_versions/u1', { version: '9', updatedAt: TS })); // not owner
  await assertFails(write(pending('u3'), 'app_versions/u3', { version: '1', updatedAt: TS })); // owner but no kdu
  await assertFails(write(anon(), 'app_versions/u1', { version: '1', updatedAt: TS }));
  await assertFails(write(db, 'app_versions/u1', { version: '1', updatedAt: Date.now() - 60000 }));
  await assertFails(write(db, 'app_versions/u1', { version: 'x'.repeat(33), updatedAt: TS }));
  await assertSucceeds(write(db, 'app_versions/u1', { version: 'x'.repeat(32), updatedAt: TS }));
  await assertFails(write(db, 'app_versions/u1', { version: 123, updatedAt: TS }));
  await assertFails(write(db, 'app_versions/u1', { version: '1' }));
  await assertFails(write(db, 'app_versions/u1', { updatedAt: TS }));
  await assertFails(write(db, 'app_versions/u1', { version: '1', updatedAt: TS, extra: 1 }));
});

test('users: owner writes own record, cannot write another user, kdu reads all', async () => {
  await seed({ users: { uB: { email: 'b@x' } } });
  await assertSucceeds(write(kdu('uA'), 'users/uA', { email: 'a@x', uid: 'uA' }));
  await assertSucceeds(kdu('uA').ref('users/uA').update({ appVersion: '2.0' }));
  await assertFails(write(kdu('uA'), 'users/uB', { email: 'evil' }));
  await assertFails(kdu('uA').ref('users/uB').update({ appVersion: 'x' }));
  await assertFails(write(kdu('uA'), 'users/uB/email', 'evil'));
  await assertFails(write(kdu('uA'), 'users', { uA: { email: 'a' } })); // no write on the whole node
  await assertFails(kdu('uA').ref('users').update({ 'uB/email': 'evil' }));
  await assertFails(kdu('uA').ref().update({ 'users/uB/email': 'evil' }));
  await assertSucceeds(read(kdu('uA'), 'users'));
  await assertSucceeds(read(kdu('uA'), 'users/uB'));
  // owner without kdu cannot write; allowlisted (legacy) owner can
  await assertFails(write(pending('uP'), 'users/uP', { email: 'p' }));
  await assertSucceeds(write(allowlisted(true, 'uL'), 'users/uL', { email: 'l' }));
  await assertFails(read(pending('uP'), 'users'));
});

test('users: isAuthorized is frozen (child write, parent set, parent update, multi-path)', async () => {
  const U = 'users/uA';
  const reseed = (v) => seed({ users: { uA: { email: 'a@x', ...(v === undefined ? {} : { isAuthorized: v }) } } });
  const db = () => kdu('uA');
  for (const cur of [false, true]) {
    await reseed(cur);
    // changed value is rejected on every path shape
    await assertFails(write(db(), `${U}/isAuthorized`, !cur));
    await assertFails(write(db(), U, { email: 'a@x', isAuthorized: !cur }));
    await assertFails(db().ref(U).update({ isAuthorized: !cur }));
    await assertFails(db().ref('users').update({ 'uA/isAuthorized': !cur }));
    await assertFails(db().ref().update({ 'users/uA/isAuthorized': !cur }));
    await assertFails(write(db(), `${U}/isAuthorized`, 'yes'));
    // same value is accepted on every path shape
    await assertSucceeds(write(db(), `${U}/isAuthorized`, cur));
    await assertSucceeds(write(db(), U, { email: 'a@x', isAuthorized: cur }));
    await assertSucceeds(db().ref(U).update({ isAuthorized: cur, appVersion: '1' }));
    await assertSucceeds(db().ref().update({ 'users/uA/isAuthorized': cur }));
    // deletion is accepted (lowers own rights only), child delete and parent set without the field
    await assertSucceeds(write(db(), `${U}/isAuthorized`, null));
    await reseed(cur);
    await assertSucceeds(write(db(), U, { email: 'a@x', uid: 'uA' })); // Login.tsx first-login set
    let exists;
    await env.withSecurityRulesDisabled(async (c) => { exists = (await c.database().ref(`${U}/isAuthorized`).get()).exists(); });
    assert.equal(exists, false);
  }
  // cannot grant itself when absent
  await reseed(undefined);
  await assertFails(write(db(), `${U}/isAuthorized`, true));
  await assertFails(write(db(), U, { email: 'a@x', isAuthorized: true }));
  await assertFails(db().ref(U).update({ isAuthorized: false }));
  await assertSucceeds(db().ref(U).update({ appVersion: '1.2.3' })); // Home.tsx
  // creating the whole record fresh with isAuthorized is also rejected
  await assertFails(write(kdu('uN'), 'users/uN', { email: 'n', isAuthorized: true }));
  await assertSucceeds(write(kdu('uN'), 'users/uN', { email: 'n' }));
});

test('system/notify_fallback/lastReconciledAt and notify_state stay server-only', async () => {
  await seed({ system: { notify_fallback: { lastReconciledAt: 1 } }, notify_state: { a: 1 } });
  for (const db of [kdu(), allowlisted(), pending(), anon()]) {
    await assertFails(read(db, 'system/notify_fallback/lastReconciledAt'));
    await assertFails(write(db, 'system/notify_fallback/lastReconciledAt', 2));
    await assertFails(write(db, 'notify_state/a', 2));
    await assertFails(read(db, 'notify_state'));
  }
});

// ---- user manager role (user_access/{uid}/userManager) ----

test('user manager: reads signup_requests; a non-true flag, an unapproved or anonymous session does not', async () => {
  await seed({
    user_access: { m1: { isAuthorized: false, userManager: true }, m2: { userManager: false }, m3: { userManager: 'true' } },
    signup_requests: { newUid: { email: 'e', displayName: 'd', createdAt: 1 } },
  });
  await assertSucceeds(read(kdu('m1'), 'signup_requests'));
  await assertFails(read(kdu('m2'), 'signup_requests'));
  await assertFails(read(kdu('m3'), 'signup_requests'));
  await assertFails(read(pending('m1'), 'signup_requests'));
  await assertFails(read(env.authenticatedContext('m1', { firebase: { sign_in_provider: 'anonymous' } }).database(), 'signup_requests'));
  // the role cannot be self-assigned, and gives no other access
  await assertFails(write(kdu('m2'), 'user_access/m2/userManager', true));
  await assertFails(write(kdu('m1'), 'admins/m1', true));
  await assertFails(read(kdu('m1'), 'admin_requests'));
});

test('admin_requests: SET_USER_ACCESS and access flags shape', async () => {
  const db = kdu('kduUser');
  const set = { action: 'SET_USER_ACCESS', uid: 'target1', requestedBy: 'kduUser', timestamp: 1, status: 'pending' };
  await assertSucceeds(write(db, 'admin_requests/s1', { ...set, isAuthorized: true }));
  await assertSucceeds(write(db, 'admin_requests/s2', { ...set, userManager: false }));
  await assertSucceeds(write(db, 'admin_requests/s3', { ...set, action: 'APPROVE_USER', isAuthorized: true }));
  const rec = { action: 'DELETE_RECORD', table: 'clients', recordKey: 'c', requestedBy: 'kduUser', timestamp: 1, status: 'pending' };
  const bad = [set, { ...set, isAuthorized: 'true' }, { ...set, userManager: 1 }, { ...set, isAuthorized: true, table: 'users' },
    { ...set, action: 'APPROVE_USER', userManager: true }, { ...set, action: 'REJECT_USER', isAuthorized: true },
    { ...rec, isAuthorized: true }, { ...rec, userManager: true }];
  for (const [i, b] of bad.entries()) await assertFails(write(db, `admin_requests/b${i}`, b));
});
