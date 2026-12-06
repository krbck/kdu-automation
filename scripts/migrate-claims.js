// One-time migration: mark allowlisted users emailVerified + custom claim kdu:true and bump
// claims_sync/{uid}. DEFAULT IS DRY-RUN; pass --apply to change anything. Never deletes users.
require('dotenv').config();
const path = require('path');
const { initializeApp, cert } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getDatabase, ServerValue } = require('firebase-admin/database');
const { planMigration } = require('../lib/claimsMigration');

const APPLY = process.argv.includes('--apply');
const root = path.join(__dirname, '..');
const keyPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './serviceAccountKey.json';
const serviceAccount = require(path.resolve(root, keyPath));
const allowlist = require('../rules/allowlist.json');

initializeApp({
  credential: cert(serviceAccount),
  databaseURL: process.env.FIREBASE_DATABASE_URL
});
const auth = getAuth();
const db = getDatabase();

async function listAll() {
  const users = [];
  let token;
  do {
    const res = await auth.listUsers(1000, token);
    users.push(...res.users.map((u) => ({
      email: u.email, uid: u.uid, emailVerified: u.emailVerified,
      customClaims: u.customClaims || null, disabled: u.disabled,
      creationTime: u.metadata.creationTime, lastSignInTime: u.metadata.lastSignInTime
    })));
    token = res.pageToken;
  } while (token);
  return users;
}

const describe = (a) => a.type === 'verifyEmail' ? 'emailVerified=true'
  : a.type === 'setClaims' ? `claims=${JSON.stringify(a.claims)}`
  : `claims_sync/${a.uid}=TIMESTAMP`;

(async () => {
  console.log(APPLY ? 'MODE: APPLY' : 'MODE: DRY-RUN (no changes; use --apply to execute)');
  const users = await listAll();
  const plan = planMigration(users, allowlist);
  console.log(`\nAuth users: ${users.length}, allowlist: ${allowlist.length}`);

  console.log('\n(a) Allowlisted users');
  for (const { user: u, actions } of plan.allowed) {
    console.log(`- ${u.email} uid=${u.uid} emailVerified=${u.emailVerified} claims=${JSON.stringify(u.customClaims)} disabled=${u.disabled} created=${u.creationTime} lastSignIn=${u.lastSignInTime}`);
    console.log(`    planned: ${actions.length ? actions.map(describe).join('; ') : 'none (already migrated)'}`);
  }

  console.log('\n(b) Allowlisted emails with NO auth account');
  if (!plan.missing.length) console.log('- none');
  plan.missing.forEach((e) => console.log(`- ${e}`));

  console.log('\n(c) NON-allowlisted accounts (report only, never deleted)');
  if (!plan.notAllowed.length) console.log('- none');
  plan.notAllowed.forEach((u) => console.log(`- ${u.email || '(no email)'} uid=${u.uid} emailVerified=${u.emailVerified} claims=${JSON.stringify(u.customClaims)} disabled=${u.disabled} created=${u.creationTime} lastSignIn=${u.lastSignInTime}`));

  if (!APPLY) { console.log('\nDry-run finished. Nothing changed.'); process.exit(0); }

  console.log('\nApplying...');
  let n = 0;
  for (const { user: u, actions } of plan.allowed) {
    for (const a of actions) {
      if (a.type === 'verifyEmail') await auth.updateUser(a.uid, { emailVerified: true });
      else if (a.type === 'setClaims') await auth.setCustomUserClaims(a.uid, a.claims);
      else await db.ref(`claims_sync/${a.uid}`).set(ServerValue.TIMESTAMP);
      n++;
      console.log(`done: ${u.email} ${describe(a)}`);
    }
  }
  console.log(`Applied ${n} change(s).`);
  process.exit(0);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
