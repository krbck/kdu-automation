const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { out, storageOut } = require('../../rules/build');

test('database.rules.json is in sync with rules/build.js', () => {
  const file = path.join(__dirname, '..', '..', 'database.rules.json');
  assert.equal(fs.readFileSync(file, 'utf8'), out, 'run `npm run rules:build`');
});

test('rules have no root-level grant (cascading would defeat server-only nodes)', () => {
  const { rules } = JSON.parse(out);
  assert.equal(rules['.read'], undefined);
  assert.equal(rules['.write'], undefined);
});

// Anonymous users exist (passwordless web login): a bare `auth != null` must never grant anything.
function collect(node, pathParts, acc) {
  for (const [k, v] of Object.entries(node)) {
    if (typeof v === 'string' && /^\.(read|write|validate)$/.test(k)) acc.push({ where: `${pathParts.join('/')}/${k}`, rule: v });
    else if (v && typeof v === 'object') collect(v, [...pathParts, k], acc);
  }
  return acc;
}

test('every grant that needs a signed-in user also excludes anonymous tokens (sign_in_provider)', () => {
  const { rules } = JSON.parse(out);
  const all = collect(rules, [], []);
  assert.ok(all.length > 20);
  const bare = all.filter(({ rule }) => /auth != null/.test(rule) && !/sign_in_provider/.test(rule));
  assert.deepEqual(bare.map((b) => b.where), []);
  // the only rule that may require an ANONYMOUS provider is the login_requests node itself
  const anonOk = all.filter(({ rule }) => /sign_in_provider === 'anonymous'/.test(rule)).map((r) => r.where);
  assert.ok(anonOk.length >= 3);
  for (const w of anonOk) assert.match(w, /^login_requests\//, w);
  // and every other grant that mentions a provider uses the NOT anonymous form
  for (const { where, rule } of all) {
    if (where.startsWith('login_requests/') || !/sign_in_provider/.test(rule)) continue;
    assert.match(rule, /sign_in_provider !== 'anonymous'/, where);
  }
});

test('storage rules exclude anonymous tokens in kdu()', () => {
  assert.match(storageOut, /request\.auth\.token\.firebase\.sign_in_provider != 'anonymous'/);
  assert.equal(/request\.auth != null\n\s+&& request\.auth\.token\.email_verified/.test(storageOut), false);
});

test('login_requests: clients create/delete only, server-owned fields are validate:false, own anonymous uid only', () => {
  const { rules } = JSON.parse(out);
  const n = rules.login_requests.$anonUid;
  assert.equal(rules.login_requests['.read'], undefined);
  assert.equal(rules.login_requests['.write'], undefined);
  assert.match(n['.read'], /auth\.uid === \$anonUid/);
  assert.match(n['.read'], /sign_in_provider === 'anonymous'/);
  assert.match(n['.write'], /\(!data\.exists\(\) && newData\.exists\(\)\) \|\| \(data\.exists\(\) && !newData\.exists\(\)\)/);
  for (const f of ['status', 'token', 'attemptsLeft', 'message', 'statusAt', 'retryAt', '$other']) assert.equal(n[f]['.validate'], false, f);
  assert.match(n.attempt['.write'], /data\.parent\(\)\.child\('status'\)\.val\(\) === 'sent'/);
  assert.match(n.attempt['.validate'], /\[0-9\]\{6\}/);
});

test('device_requests: retryAt is server-only too', () => {
  const { rules } = JSON.parse(out);
  assert.equal(rules.device_requests.$uid.$deviceId.retryAt['.validate'], false);
});
