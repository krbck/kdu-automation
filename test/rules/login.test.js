// RTDB rules for the passwordless web login (login_requests) and the permanent convention
// "an anonymous token grants nothing except its own login_requests/{anonUid}". Run: npm run test:rules
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { initializeTestEnvironment, assertFails, assertSucceeds } = require('@firebase/rules-unit-testing');
const { serverTimestamp } = require('firebase/database');

const ALLOWLIST = require('../../rules/allowlist.json');
const TS = serverTimestamp();
let env;

test.before(async () => {
  const [host, port] = (process.env.FIREBASE_DATABASE_EMULATOR_HOST || '127.0.0.1:9000').split(':');
  env = await initializeTestEnvironment({
    projectId: 'demo-kdu-rules',
    database: { host, port: Number(port), rules: fs.readFileSync(path.join(__dirname, '..', '..', 'database.rules.json'), 'utf8') },
  });
});
test.after(async () => { await env.cleanup(); });
test.beforeEach(async () => { await env.clearDatabase(); });

const ANON_TOKEN = { firebase: { sign_in_provider: 'anonymous' } };
const anonDb = (uid = 'anonA', extra = {}) => env.authenticatedContext(uid, { ...ANON_TOKEN, ...extra }).database();
const kduDb = (uid = 'kduUser') =>
  env.authenticatedContext(uid, { firebase: { sign_in_provider: 'password' }, email: `${uid}@example.test`, email_verified: true, kdu: true }).database();
// What a session created by signInWithCustomToken looks like: provider 'custom', email/claims from the user record.
// (rules-unit-testing also defaults every authenticatedContext to sign_in_provider 'custom', so the existing
// rules/legacy/storage tests exercise exactly this shape.)
const customDb = (uid = 'kduUser') =>
  env.authenticatedContext(uid, { firebase: { sign_in_provider: 'custom' }, email: `${uid}@example.test`, email_verified: true, kdu: true }).database();

const seed = (data) => env.withSecurityRulesDisabled((ctx) => ctx.database().ref().update(data));
const read = (db, p) => db.ref(p).get();
const write = (db, p, v) => db.ref(p).set(v);

const req = (over = {}) => ({ email: 'user@example.test', deviceId: 'dev-1', label: 'Chrome · Linux', ua: 'Mozilla/5.0', createdAt: TS, ...over });
const SERVER_NODE = (extra = {}) => ({ email: 'user@example.test', deviceId: 'dev-1', label: 'L', ua: 'U', createdAt: 1700000000000, status: 'sent', attemptsLeft: 5, message: 'm', statusAt: 1700000001000, ...extra });

// ---- the convention: an anonymous token grants nothing anywhere else --------------------------------
const ALL_TOP_LEVEL = [
  'tasks', 'clients', 'products', 'inventory', 'inventory_config', 'orders', 'memories', 'users', 'user_access', 'app_versions',
  'admins', 'admin_requests', 'notify_state', 'system', 'system/notifier/heartbeat', 'system/notify_fallback/key', 'notify_fallback_log',
  'signup_requests', 'devices', 'claims_sync', 'device_requests', 'login_requests', 'somethingelse',
];

test('anonymous token: no read or write on any top-level node (incl. root and the login_requests root)', async () => {
  await seed({ tasks: { t1: { title: 'x' } }, admins: { someone: true }, login_requests: { other: SERVER_NODE({ token: 'secret-token' }) } });
  const db = anonDb();
  await assertFails(read(db, '/'));
  await assertFails(write(db, '/', { x: 1 }));
  for (const p of ALL_TOP_LEVEL) {
    await assertFails(read(db, p));
    await assertFails(write(db, `${p}/probe`, 'x'));
  }
  await assertFails(read(db, 'tasks/t1'));
});

test('anonymous token: nothing under its OWN uid in the per-uid nodes either (own-uid grants need a non-anonymous provider)', async () => {
  await seed({ devices: { anonA: { d1: { trusted: true } } }, claims_sync: { anonA: 1 } });
  const db = anonDb('anonA');
  await assertFails(read(db, 'devices/anonA'));
  await assertFails(read(db, 'devices/anonA/d1'));
  await assertFails(read(db, 'claims_sync/anonA'));
  await assertFails(read(db, 'device_requests/anonA'));
  await assertFails(write(db, 'device_requests/anonA/dev1', { createdAt: TS, label: 'l', ua: 'u' }));
  await assertFails(write(db, 'signup_requests/anonA', { email: 'a@b.c', displayName: 'a', createdAt: TS }));
  await assertFails(write(db, 'users/anonA', { email: 'a@b.c', uid: 'anonA' }));
  await assertFails(write(db, 'app_versions/anonA', { version: '1-web', updatedAt: TS }));
  await assertFails(write(db, 'admin_requests/r1', { action: 'APPROVE_USER', uid: 'x', requestedBy: 'anonA', status: 'pending', timestamp: 1 }));
  await assertFails(read(db, 'user_access/anonA/isAuthorized'));
});

test('anonymous token carrying forged-looking claims (kdu, verified email, allowlisted email) still gets nothing', async () => {
  await seed({ tasks: { t1: { title: 'x' } }, admins: { anonA: true } });
  const forged = [
    anonDb('anonA', { kdu: true, email_verified: true, email: 'someone@example.test' }),
    anonDb('anonA', { email_verified: true, email: ALLOWLIST[0] }),
  ];
  for (const db of forged) {
    await assertFails(read(db, 'tasks'));
    await assertFails(write(db, 'tasks/probe', { a: 1 }));
    await assertFails(read(db, 'admins'));
    await assertFails(read(db, 'signup_requests'));
    await assertFails(write(db, 'admin_requests/r1', { action: 'APPROVE_USER', uid: 'x', requestedBy: 'anonA', status: 'pending', timestamp: 1 }));
  }
});

test('custom-token session (provider custom) with kdu + verified email has the normal access', async () => {
  await seed({ tasks: { t1: { title: 'x' } }, devices: { kduUser: { d1: { trusted: true } } }, user_access: { kduUser: { isAuthorized: true } } });
  const db = customDb('kduUser');
  await assertSucceeds(read(db, 'tasks/t1'));
  await assertSucceeds(read(db, 'devices/kduUser/d1'));
  await assertSucceeds(read(db, 'user_access/kduUser/isAuthorized'));
  await assertFails(read(db, 'devices/otherUser'));
  await assertFails(write(db, 'login_requests/kduUser', req())); // not anonymous: cannot use the login node
});

// ---- login_requests/{anonUid} -----------------------------------------------------------------------
test('owner (anonymous uid) can create its request and read it; another anon uid cannot read or touch it', async () => {
  await assertSucceeds(write(anonDb('anonA'), 'login_requests/anonA', req()));
  await assertSucceeds(read(anonDb('anonA'), 'login_requests/anonA'));
  await seed({ login_requests: { anonA: SERVER_NODE({ status: 'verified', token: 'secret-token-value' }) } });
  await assertSucceeds(read(anonDb('anonA'), 'login_requests/anonA/token'));
  const other = anonDb('anonB');
  await assertFails(read(other, 'login_requests/anonA'));
  await assertFails(read(other, 'login_requests/anonA/token'));
  await assertFails(read(other, 'login_requests'));
  await assertFails(write(other, 'login_requests/anonA', null));
  await assertFails(write(other, 'login_requests/anonA/attempt', '123456'));
  await assertFails(write(other, 'login_requests/anonA', req()));
  // a kdu / pending / unauthenticated user cannot read it either
  await assertFails(read(kduDb('anonA'), 'login_requests/anonA'));
  await assertFails(read(env.unauthenticatedContext().database(), 'login_requests/anonA'));
});

test('create validation: only {email, deviceId, label, ua, createdAt}; email lower-case/regex/<=254; limits; createdAt === now', async () => {
  const db = () => anonDb('anonA');
  const p = 'login_requests/anonA';
  await assertFails(write(db(), p, req({ email: 'User@Example.test' })));
  await assertFails(write(db(), p, req({ email: 'not-an-email' })));
  await assertFails(write(db(), p, req({ email: 'a b@example.test' })));
  await assertFails(write(db(), p, req({ email: `${'a'.repeat(250)}@b.cc` })));
  await assertFails(write(db(), p, req({ email: 42 })));
  await assertFails(write(db(), p, req({ deviceId: 'd'.repeat(129) })));
  await assertFails(write(db(), p, req({ deviceId: '' })));
  await assertFails(write(db(), p, req({ deviceId: 'a b' })));
  await assertFails(write(db(), p, req({ deviceId: 'a/b' })));
  await assertFails(write(db(), p, req({ label: 'l'.repeat(65) })));
  await assertFails(write(db(), p, req({ ua: 'u'.repeat(257) })));
  await assertFails(write(db(), p, req({ createdAt: 1700000000000 })));
  await assertFails(write(db(), p, { ...req(), extra: 1 }));
  const { ua: _ua, ...noUa } = req();
  await assertFails(write(db(), p, noUa));
  await assertSucceeds(write(db(), p, req({ email: `${'a'.repeat(240)}@example.test`, deviceId: 'd'.repeat(128), label: 'l'.repeat(64), ua: 'u'.repeat(256) })));
});

test('client can never create a node carrying status/token/attemptsLeft/message/statusAt/attempt-less server fields', async () => {
  const p = 'login_requests/anonA';
  for (const extra of [{ status: 'verified' }, { token: 'x' }, { attemptsLeft: 5 }, { message: 'm' }, { statusAt: 1 }, { retryAt: 1900000000000 }, { claimedBy: 'pod' }, { attemptClaim: { by: 'p' } }]) {
    await assertFails(write(anonDb('anonA'), p, { ...req(), ...extra }));
  }
});

test('client can only create or delete the node, never replace/update it', async () => {
  const db = anonDb('anonA');
  await seed({ login_requests: { anonA: SERVER_NODE() } });
  await assertFails(write(db, 'login_requests/anonA', req())); // replace of an existing node
  await assertFails(db.ref('login_requests/anonA').update({ label: 'changed' }));
  await assertFails(db.ref('login_requests/anonA').update({ status: 'verified', token: 'forged', attempt: '123456' }));
  await assertSucceeds(write(db, 'login_requests/anonA', null)); // delete (what the client does after reading the token)
  await assertSucceeds(write(db, 'login_requests/anonA', req())); // and then create again
});

test('client cannot write status / token / attemptsLeft / message / statusAt even on its own existing node', async () => {
  const db = anonDb('anonA');
  await seed({ login_requests: { anonA: SERVER_NODE() } });
  for (const [k, v] of [['status', 'verified'], ['token', 'forged'], ['attemptsLeft', 99], ['message', 'x'], ['statusAt', 1], ['retryAt', 1900000000000], ['email', 'other@example.test'], ['claimedBy', 'x']]) {
    await assertFails(write(db, `login_requests/anonA/${k}`, v));
  }
  // not even through a multi-path update from the root of the node's parent
  await assertFails(db.ref().update({ 'login_requests/anonA/status': 'verified', 'login_requests/anonA/token': 'forged' }));
});

test('attempt: only while status === "sent", only 6 digits, only by the owner', async () => {
  const db = anonDb('anonA');
  const a = 'login_requests/anonA/attempt';
  await seed({ login_requests: { anonA: SERVER_NODE() } });
  await assertSucceeds(write(db, a, '123456'));
  for (const bad of ['12345', '1234567', 'abcdef', '12 456', 123456, '']) await assertFails(write(db, a, bad));
  for (const st of ['verified', 'locked', 'expired', 'rate_limited', 'error']) {
    await seed({ login_requests: { anonA: SERVER_NODE({ status: st }) } });
    await assertFails(write(db, a, '123456'));
  }
  await seed({ login_requests: { anonA: { email: 'user@example.test', deviceId: 'd', label: 'l', ua: 'u', createdAt: 1700000000000 } } }); // no status yet
  await assertFails(write(db, a, '123456'));
  await seed({ login_requests: { anonA: SERVER_NODE() } });
  await assertFails(write(anonDb('anonB'), a, '123456'));
});

test('attempt cannot create the node by itself (no parent => denied)', async () => {
  await assertFails(write(anonDb('anonA'), 'login_requests/anonA/attempt', '123456'));
  await assertFails(anonDb('anonA').ref('login_requests/anonA').update({ attempt: '123456' }));
});
