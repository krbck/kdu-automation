// Old mobile versions (1.5.5, 2.3.0, 2.7.0) against rules v1. Every operation below was taken from the
// KDUTR sources of that version (git: 615a0d0 = 1.5.5, fbc615a = 2.3.0, 76bd2a5 = 2.7.0).
// Run: firebase emulators:exec --only database --project demo-kdu-legacy "node --test test/rules/legacy-clients.test.js"
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { initializeTestEnvironment, assertFails, assertSucceeds } = require('@firebase/rules-unit-testing');
const { runTransaction, ref, push, set, update, remove, get } = require('firebase/database');

const ALLOWLIST = require('../../rules/allowlist.json');
let env;

test.before(async () => {
  const [host, port] = (process.env.FIREBASE_DATABASE_EMULATOR_HOST || '127.0.0.1:9000').split(':');
  env = await initializeTestEnvironment({
    projectId: 'demo-kdu-legacy',
    database: { host, port: Number(port), rules: fs.readFileSync(path.join(__dirname, '..', '..', 'database.rules.json'), 'utf8') },
  });
});
test.after(async () => { await env.cleanup(); });
test.beforeEach(async () => {
  await env.clearDatabase();
  await env.withSecurityRulesDisabled((ctx) => ctx.database().ref().update({
    admins: { adm: true },
    users: { adm: { email: 'adm@example.test', uid: 'adm', isAuthorized: true }, u1: { email: 'u1@example.test', uid: 'u1', isAuthorized: false, appVersion: '1.0.0' } },
    tasks: { t1: { title: 'x', assignedTo: 'u1@example.test', statusImage: 'inProgress' } },
    clients: { c1: { name: 'C' } }, orders: { o1: { n: 1 } }, products: { p1: { n: 1 } },
    inventory: { i1: { n: 1 } }, inventory_config: { lastNumericId: 4 },
  }));
});

// A real user: verified + kdu claim (what scripts/migrate-claims.js produced in prod).
const kdu = (uid) => env.authenticatedContext(uid, { email: `${uid}@example.test`, email_verified: true, kdu: true }).database();
// An allowlisted user whose ID token does not carry the claim yet (token < 1h old).
const allowlistedNoClaim = (uid) => env.authenticatedContext(uid, { email: ALLOWLIST[0], email_verified: true }).database();

// Operations common to 1.5.5, 2.3.0 and 2.7.0 -------------------------------------------------
async function commonOps(db, uid, version) {
  await assertSucceeds(db.ref('tasks').get());                                         // Home/Blank onValue(tasks)
  await assertSucceeds(db.ref('clients').get());                                       // Home dropdown
  await assertSucceeds(db.ref('users').get());                                         // Home user dropdown (whole collection)
  await assertSucceeds(db.ref(`users/${uid}`).get());                                  // Home isAuthorized
  await assertSucceeds(db.ref(`users/${uid}/isAuthorized`).get());                     // Blank
  await assertSucceeds(update(ref(db, `users/${uid}`), { appVersion: version }));      // Home.tsx update(usersRef,{appVersion})
  await assertSucceeds(push(ref(db, 'tasks'), { title: 'n', assignedTo: 'a@b.c', statusImage: 'inProgress', dateTime: 'x' }));
  await assertSucceeds(update(ref(db, 'tasks/t1'), { statusImage: 'done', taskComplete: 'x', assignedToNote: 'n', approved: true }));
  await assertSucceeds(push(ref(db, 'clients'), { name: 'N' }));
  await assertSucceeds(update(ref(db, 'clients/c1'), { name: 'M' }));
  await assertSucceeds(db.ref('orders').get());
  await assertSucceeds(push(ref(db, 'orders'), { n: 2 }));
  await assertSucceeds(update(ref(db, 'orders/o1'), { n: 3 }));
}

test('1.5.5: login saves {email,uid}, reads/writes tasks, clients, orders, users', async () => {
  const db = kdu('newuser');
  await assertSucceeds(set(ref(db, 'users/newuser'), { email: 'newuser@example.test', uid: 'newuser' })); // Login.saveUserToDatabase
  await commonOps(kdu('u1'), 'u1', '1.5.5');
});

test('2.3.0: common ops + products CRUD', async () => {
  const db = kdu('u1');
  await commonOps(db, 'u1', '2.3.0');
  await assertSucceeds(db.ref('products').get());
  await assertSucceeds(push(ref(db, 'products'), { n: 1 }));
  await assertSucceeds(update(ref(db, 'products/p1'), { n: 2 }));
  await assertSucceeds(remove(ref(db, 'products/p1')));
});

test('2.7.0: common ops + inventory, inventory_config transaction, admins read', async () => {
  const db = kdu('u1');
  await commonOps(db, 'u1', '2.7.0');
  await assertSucceeds(db.ref('inventory').get());
  await assertSucceeds(push(ref(db, 'inventory'), { n: 1 }));
  await assertSucceeds(update(ref(db, 'inventory/i1/notes/n1'), { deleted: true }));
  await assertSucceeds(update(ref(db, 'inventory/i1'), { deleted: true }));
  await assertSucceeds(runTransaction(ref(db, 'inventory_config/lastNumericId'), (v) => (v === null ? 1 : v + 1)));
  await assertSucceeds(db.ref('admins/u1').get());                                     // Settings.tsx
});

test('allowlisted user with a token that has no kdu claim yet still works (legacy path)', async () => {
  const db = allowlistedNoClaim('u1');
  await assertSucceeds(db.ref('tasks').get());
  await assertSucceeds(update(ref(db, 'users/u1'), { appVersion: '2.7.0' }));
});

test('2.7.0 AdminPanel: tables load, root discovery is denied but falls back to DEFAULT_TABLES', async () => {
  const db = kdu('adm');
  for (const t of ['users', 'tasks', 'orders', 'clients', 'inventory', 'products', 'admins']) {
    await assertSucceeds(db.ref(t).get());
  }
  await assertFails(get(ref(db, '/'))); // caught in refreshTables(): "using default tables"
});

test('2.7.0 AdminPanel: editing ANOTHER user record directly is denied, the admin_requests fallback is accepted', async () => {
  const db = kdu('adm');
  await assertFails(update(ref(db, 'users/u1'), { name: 'x' }));      // direct write fails -> catch -> queue
  const r = push(ref(db, 'admin_requests'));
  await assertSucceeds(set(r, {                                       // exact shape from AdminPanel.handleSave
    action: 'UPDATE_RECORD', table: 'users', recordKey: 'u1', newData: { name: 'x', isAuthorized: true },
    requestedBy: 'adm', timestamp: Date.now(), status: 'pending',
  }));
});

test('2.7.0 AdminPanel: editing OWN record with unchanged isAuthorized works, changing it is denied', async () => {
  const db = kdu('adm');
  await assertSucceeds(update(ref(db, 'users/adm'), { email: 'adm@example.test', isAuthorized: true }));
  await assertFails(update(ref(db, 'users/adm'), { isAuthorized: false }));
});

// KNOWN BREAKAGES (documented, asserted so a change in behaviour is noticed) ----------------------
test('BREAKAGE 2.7.0 AdminPanel: hard delete / soft delete / restore of ANOTHER user are denied and have no queue fallback', async () => {
  const db = kdu('adm');
  await assertFails(remove(ref(db, 'users/u1')));                         // handlePermanentDelete
  await assertFails(update(ref(db, 'users/u1'), { deleted: true }));      // handleSoftDelete
  await assertFails(update(ref(db, 'users/u1'), { deleted: false, isDeleted: false })); // handleRestore
});

test('BREAKAGE 2.7.0 AdminPanel: any write to admins/* is denied (no fallback)', async () => {
  await assertFails(update(ref(kdu('adm'), 'admins/adm'), { x: 1 }));
});

test('non-allowlisted user without the kdu claim is denied (galaxya9 removed from allowlist)', async () => {
  const db = env.authenticatedContext('g', { email: 'galaxya9@gmail.com', email_verified: true }).database();
  await assertFails(db.ref('tasks').get());
  await assertFails(update(ref(db, 'users/g'), { appVersion: '1.5.5' }));
});

test('a kdu user cannot grant themselves isAuthorized via the old Login set() on an existing record', async () => {
  const db = kdu('u1');
  await assertFails(set(ref(db, 'users/u1'), { email: 'u1@example.test', uid: 'u1', isAuthorized: true }));
});
