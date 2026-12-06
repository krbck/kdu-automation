// Cloud Storage security rules tests. Run with: npm run test:rules (starts the storage emulator too).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { initializeTestEnvironment, assertFails, assertSucceeds } = require('@firebase/rules-unit-testing');
const { ref, uploadBytes, getBytes, deleteObject } = require('firebase/storage');

const ALLOWLIST = require('../../rules/allowlist.json');
const { storageOut } = require('../../rules/build.js');
const MB = 1024 * 1024;
let env;

test.before(async () => {
  const [host, port] = (process.env.FIREBASE_STORAGE_EMULATOR_HOST || '127.0.0.1:9199').split(':');
  env = await initializeTestEnvironment({
    projectId: 'demo-kdu-rules',
    storage: {
      host,
      port: Number(port),
      rules: fs.readFileSync(path.join(__dirname, '..', '..', 'storage.rules'), 'utf8'),
    },
  });
});
test.after(async () => { await env.cleanup(); });
test.beforeEach(async () => { await env.clearStorage(); });

const anon = () => env.unauthenticatedContext().storage();
const kdu = (uid = 'kduUser') =>
  env.authenticatedContext(uid, { email: `${uid}@example.test`, email_verified: true, kdu: true }).storage();
const unverified = () =>
  env.authenticatedContext('unv', { email: 'unv@example.test', email_verified: false, kdu: true }).storage();
const pending = () => // verified, no claim, not allowlisted (e.g. a fresh open sign-up)
  env.authenticatedContext('pend', { email: 'pend@example.test', email_verified: true }).storage();
const allowlisted = (verified = true) =>
  env.authenticatedContext('legacy', { email: ALLOWLIST[0], email_verified: verified }).storage();

const JPEG = { contentType: 'image/jpeg' };
const bytes = (n) => new Uint8Array(n).fill(1);
const seed = (p, meta = JPEG) =>
  env.withSecurityRulesDisabled((ctx) => uploadBytes(ref(ctx.storage(), p), bytes(10), meta));
const put = (st, p, data = bytes(10), meta = JPEG) => uploadBytes(ref(st, p), data, meta);
const get = (st, p) => getBytes(ref(st, p));

const CLIENT_PATHS = ['tasks/1700000000000', 'orders/1700000000000', 'products/8690000000000_1700000000000.jpg'];

test('storage.rules is up to date with rules/build.js and carries the whole allowlist', () => {
  assert.equal(fs.readFileSync(path.join(__dirname, '..', '..', 'storage.rules'), 'utf8'), storageOut);
  for (const e of ALLOWLIST) assert.ok(storageOut.includes(`'${e}'`), e);
});

// Anonymous sign-ins exist (passwordless web login): an anonymous token must get nothing, even one that
// (hypothetically) carries kdu / verified-email / allowlisted-email claims.
const anonymousTokens = () => [
  { firebase: { sign_in_provider: 'anonymous' } },
  { firebase: { sign_in_provider: 'anonymous' }, email_verified: true, kdu: true, email: 'a@example.test' },
  { firebase: { sign_in_provider: 'anonymous' }, email_verified: true, email: ALLOWLIST[0] },
].map((c) => env.authenticatedContext('anonA', c).storage());

for (const p of [...CLIENT_PATHS, 'users/someone.png']) {
  test(`${p}: anonymous token cannot read or write`, async () => {
    await seed(p);
    for (const st of anonymousTokens()) {
      await assertFails(get(st, p));
      if (p !== 'users/someone.png') await assertFails(put(st, `${p}_new`));
    }
  });
  test(`${p}: unauthenticated cannot read`, async () => {
    await seed(p);
    await assertFails(get(anon(), p));
  });
  test(`${p}: signed-in but unverified (even with claim) cannot read`, async () => {
    await seed(p);
    await assertFails(get(unverified(), p));
    await assertFails(get(allowlisted(false), p));
  });
  test(`${p}: verified without claim and not allowlisted cannot read`, async () => {
    await seed(p);
    await assertFails(get(pending(), p));
  });
  test(`${p}: kdu claim and verified allowlisted can read`, async () => {
    await seed(p);
    await assertSucceeds(get(kdu(), p));
    await assertSucceeds(get(allowlisted(), p));
  });
}

for (const p of CLIENT_PATHS) {
  test(`${p}: unauthenticated, unverified and non-kdu cannot upload`, async () => {
    await assertFails(put(anon(), p));
    await assertFails(put(unverified(), p));
    await assertFails(put(allowlisted(false), p));
    await assertFails(put(pending(), p));
  });
  test(`${p}: kdu can upload an image (jpeg, untyped octet-stream as sent by mobile) and allowlisted too`, async () => {
    await assertSucceeds(put(kdu(), p, bytes(10), JPEG));
    await assertSucceeds(put(kdu(), `${p}b`, bytes(10), { contentType: 'image/png' }));
    await assertSucceeds(put(kdu(), `${p}c`, bytes(10), { contentType: 'application/octet-stream' }));
    await assertSucceeds(put(allowlisted(), `${p}d`));
  });
  test(`${p}: non-image types are rejected`, async () => {
    for (const contentType of ['text/html', 'application/pdf', 'application/javascript', 'image', 'text/plain']) {
      await assertFails(put(kdu(), p, bytes(10), { contentType }));
    }
  });
  test(`${p}: size limit (just under 10 MB ok, 10 MB and above rejected)`, async () => {
    await assertSucceeds(put(kdu(), p, bytes(10 * MB - 1)));
    await assertFails(put(kdu(), `${p}x`, bytes(10 * MB)));
    await assertFails(put(kdu(), `${p}y`, bytes(11 * MB)));
  });
  // Overwrite protection (`allow create` only) is not testable here: the Storage emulator does not
  // distinguish create from update. Delete is: there is no delete grant at all.
  test(`${p}: no delete for any client`, async () => {
    await seed(p);
    await assertFails(deleteObject(ref(kdu(), p)));
    await assertFails(deleteObject(ref(anon(), p)));
    await assertSucceeds(get(kdu(), p)); // still there
  });
}

test('users/ avatars are read-only: nobody (even kdu) can write or delete', async () => {
  await assertFails(put(kdu(), 'users/x.png', bytes(10), { contentType: 'image/png' }));
  await seed('users/x.png', { contentType: 'image/png' });
  await assertFails(deleteObject(ref(kdu(), 'users/x.png')));
  await assertFails(put(kdu(), 'users/x.png', bytes(10), { contentType: 'image/png' })); // also when it exists
});

test('unknown paths are denied for read, write and delete (even for kdu)', async () => {
  for (const p of ['other/file.jpg', 'file.jpg', 'tasks/sub/dir/1', 'orders/a/b', 'Tasks/1', 'admin/secret.png']) {
    await seed(p);
    await assertFails(get(kdu(), p));
    await assertFails(put(kdu(), `${p}.new`));
    await assertFails(deleteObject(ref(kdu(), p)));
  }
});
