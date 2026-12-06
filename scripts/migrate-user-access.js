// One-time copy: users/*/isAuthorized -> user_access/{uid}/isAuthorized and
// users/*/appVersion -> app_versions/{uid} {version, updatedAt}.
// DEFAULT IS DRY-RUN (read-only); pass --apply to write. Idempotent, never deletes anything.
require('dotenv').config();
const path = require('path');
const { initializeApp, cert } = require('firebase-admin/app');
const { getDatabase } = require('firebase-admin/database');
const { planUserAccessMigration } = require('../lib/userAccessMigration');

const APPLY = process.argv.includes('--apply');
const root = path.join(__dirname, '..');
const serviceAccount = require(path.resolve(root, process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './serviceAccountKey.json'));
initializeApp({ credential: cert(serviceAccount), databaseURL: process.env.FIREBASE_DATABASE_URL });
const db = getDatabase();

(async () => {
  console.log(APPLY ? 'MODE: APPLY' : 'MODE: DRY-RUN (read-only; use --apply to write)');
  const [users, ua, av] = await Promise.all(
    ['users', 'user_access', 'app_versions'].map(async (p) => (await db.ref(p).once('value')).val())
  );
  const { writes, stats } = planUserAccessMigration(users, { userAccess: ua, appVersions: av }, Date.now());
  console.log(`users=${stats.users} existing user_access=${Object.keys(ua || {}).length} existing app_versions=${Object.keys(av || {}).length}`);
  for (const w of writes) console.log(`- ${w.path} = ${JSON.stringify(w.value)}`);
  console.log(`\nPlanned: ${stats.isAuthorized} isAuthorized, ${stats.appVersion} appVersion; already equal: ${stats.skippedSame}; users without data to copy: ${stats.noData}`);
  if (!APPLY) { console.log('Dry-run finished. Nothing changed.'); process.exit(0); }
  const updates = {};
  for (const w of writes) updates[w.path] = w.value;
  if (writes.length) await db.ref().update(updates);
  console.log(`Applied ${writes.length} write(s).`);
  process.exit(0);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
