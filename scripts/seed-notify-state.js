// Seeds notify_state/{taskId} for every EXISTING task so the first notifier deploy does not
// notify for history: current events are recorded as already sent (via:'seed') and the current
// assignees are stored as the diff baseline. Tasks that already have a state are left untouched.
// DEFAULT IS DRY-RUN (read-only); pass --apply to write. Idempotent.
require('dotenv').config();
const path = require('path');
const { initializeApp, cert } = require('firebase-admin/app');
const { getDatabase } = require('firebase-admin/database');
const { planTaskEvents } = require('../lib/notifyEvents');

const APPLY = process.argv.includes('--apply');
const root = path.join(__dirname, '..');
const serviceAccount = require(path.resolve(root, process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './serviceAccountKey.json'));
initializeApp({ credential: cert(serviceAccount), databaseURL: process.env.FIREBASE_DATABASE_URL });
const db = getDatabase();

(async () => {
  console.log(APPLY ? 'MODE: APPLY' : 'MODE: DRY-RUN (read-only; use --apply to write)');
  const now = Date.now();
  const [tasks, states] = await Promise.all(
    ['tasks', 'notify_state'].map(async (p) => (await db.ref(p).once('value')).val() || {})
  );
  const todo = [];
  let skipped = 0;
  for (const [taskId, task] of Object.entries(tasks)) {
    if (states[taskId]) { skipped++; continue; }
    const { next } = planTaskEvents(null, task, taskId, now, { seed: true });
    todo.push([taskId, next]);
  }
  const events = todo.reduce((n, [, s]) => n + Object.keys(s.events).length, 0);
  console.log(`tasks=${Object.keys(tasks).length} already seeded/has state=${skipped} to seed=${todo.length} (events to mark sent=${events})`);
  if (!APPLY) { todo.slice(0, 5).forEach(([id, s]) => console.log(`- ${id} ${JSON.stringify(s)}`)); console.log('Dry-run finished. Nothing changed.'); process.exit(0); }
  let done = 0;
  for (const [taskId, state] of todo) {
    // create-if-absent so a state written meanwhile by a live notifier is never overwritten
    const r = await db.ref(`notify_state/${taskId}`).transaction((cur) => (cur ? undefined : state), undefined, false);
    if (r.committed) done++;
  }
  console.log(`Seeded ${done} task(s).`);
  process.exit(0);
})().catch((e) => { console.error('FAILED:', e.message); process.exit(1); });
