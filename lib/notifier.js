// Server-side push notifier (active-active safe, DRY-RUN unless NOTIFY_ENABLED=true).
//   tasks listeners --(transaction on notify_state/{taskId})--> BullMQ job (jobId = event key)
//   worker: skip if mobile fallback already sent -> POST OneSignal (idempotency_key) -> mark sent.
// notify_state/{taskId} = { assignees:{a1,a2}, events:{ [eventId]: {status, at, ...} } }  (server only)
const { Queue, Worker } = require('bullmq');
const { ServerValue } = require('firebase-admin/database');
const {
  planTaskEvents, nextEventStatus, buildPayload, TERMINAL, findStrandedEvents, jobIdFor,
} = require('./notifyEvents');
const { sendNotification } = require('./oneSignal');
const { dueReminders, reminderText } = require('./taskReminders');

const THIRTY_DAYS = 30 * 24 * 3600;
const QUEUE_NAME = 'notify-queue';

function createNotifier({ db, connection, env = process.env, log = console }) {
  const requested = String(env.NOTIFY_ENABLED || '').toLowerCase() === 'true';
  const haveCreds = !!(env.ONESIGNAL_APP_ID && env.ONESIGNAL_REST_API_KEY);
  const enabled = requested && haveCreds;
  if (requested && !haveCreds) {
    log.error('[notifier] NOTIFY_ENABLED=true but ONESIGNAL_APP_ID / ONESIGNAL_REST_API_KEY missing: staying in DRY-RUN');
  }
  // LEGACY_CLIENT_NOTIFY (default true): while old mobile versions still push themselves, the server
  // only notifies for events from new clients. Set to "false" after all clients upgraded.
  const legacyNotify = String(env.LEGACY_CLIENT_NOTIFY === undefined ? 'true' : env.LEGACY_CLIENT_NOTIFY).toLowerCase() !== 'false';
  const planOpts = { legacyNotify };
  log.log(`[notifier] mode=${enabled ? 'LIVE' : 'DRY-RUN'} legacyClientNotify=${legacyNotify}`);

  const queue = new Queue(QUEUE_NAME, {
    connection,
    defaultJobOptions: {
      attempts: 5,
      backoff: { type: 'exponential', delay: 2000 },
      removeOnComplete: { age: THIRTY_DAYS }, // keep >= 30 days: deterministic-jobId dedup window
      removeOnFail: { age: THIRTY_DAYS },
    },
  });
  queue.on('error', (e) => log.error('[notify-queue] error', e.message));

  const stateRef = (taskId) => db.ref(`notify_state/${taskId}`);

  const markEvent = (taskId, eventId, status, extra) =>
    db.ref(`notify_state/${taskId}/events/${eventId}`).transaction(
      (cur) => nextEventStatus(cur, status, Date.now(), extra), undefined, false
    );

  async function enqueue(ev) {
    await queue.add('notify', {
      taskId: ev.taskId, eventId: ev.eventId, eventKey: ev.eventKey, kind: ev.kind,
      email: ev.email, title: ev.title,
    }, { jobId: ev.jobId });
  }

  // ---- task listeners -------------------------------------------------------------------
  // Serialised so a restart replay (child_added for every task) does not stampede RTDB/Redis.
  let tail = Promise.resolve();
  const serial = (fn) => { tail = tail.then(fn).catch((e) => log.error('[notifier] handler error', e && e.message)); };
  const lastSig = new Map();
  const sigOf = (t) => `${(t && t.assignedTo) || ''}|${(t && t.assignedTo2) || ''}|${(t && t.assignedAt) || ''}`;

  async function processTask(taskId, task) {
    const now = Date.now();
    const cur = (await stateRef(taskId).once('value')).val();
    const peek = planTaskEvents(cur, task, taskId, now, planOpts);
    if (!peek.changed && peek.toEnqueue.length === 0) return; // nothing to do, no write
    let toEnqueue = [];
    let skipped = [];
    if (peek.changed) {
      // Atomic claim: the plan is recomputed inside the transaction against the real state, so
      // exactly one pod records (and therefore enqueues first) each new event.
      const res = await stateRef(taskId).transaction((s) => {
        const p = planTaskEvents(s, task, taskId, Date.now(), planOpts);
        toEnqueue = p.toEnqueue;
        skipped = p.skipped;
        return p.changed ? p.next : undefined;
      }, undefined, false);
      // Aborted (no change needed, or another pod claimed the events first): enqueue nothing
      // from a snapshot that may contain uncommitted local state; the winner enqueues, and
      // leftover 'queued' events are re-offered on the next trigger / restart (jobId dedups).
      if (!res.committed) { toEnqueue = []; skipped = []; }
      for (const ev of skipped) log.log(`[notifier] SKIP legacy-client ${ev.eventKey} kind=${ev.kind} (old client already pushed)`);
    } else {
      toEnqueue = peek.toEnqueue;
    }
    for (const ev of toEnqueue) {
      log.log(`[notifier] event ${ev.eventKey} kind=${ev.kind} -> queue`);
      await enqueue(ev);
    }
  }

  const onAdded = (snap) => {
    const taskId = snap.key; const task = snap.val();
    lastSig.set(taskId, sigOf(task));
    serial(() => processTask(taskId, task));
  };
  const onChanged = (snap) => {
    const taskId = snap.key; const task = snap.val();
    const sig = sigOf(task);
    if (lastSig.get(taskId) === sig) return; // server writes (processed/category/...) land here
    lastSig.set(taskId, sig);
    serial(() => processTask(taskId, task));
  };

  const onRemoved = (snap) => { lastSig.delete(snap.key); };

  /** Periodic (maintenance job): re-add events stuck in 'queued' > 10 min. jobId dedups, 24h expiry respected. */
  async function reofferStranded() {
    const all = (await db.ref('notify_state').once('value')).val();
    const stranded = findStrandedEvents(all, Date.now());
    let offered = 0;
    for (const s of stranded) {
      try {
        const title = (await db.ref(`tasks/${s.taskId}/title`).once('value')).val() || '';
        const eventKey = `${s.taskId}/${s.eventId}`;
        await enqueue({ ...s, eventKey, jobId: jobIdFor(eventKey), title });
        offered++;
      } catch (e) { log.error(`[notifier] re-offer failed ${s.taskId}/${s.eventId}: ${e.message}`); }
    }
    if (stranded.length) log.warn(`[notifier] re-offered ${offered}/${stranded.length} stranded queued events`);
    return { stranded: stranded.length, offered };
  }

  /** Mondays (maintenance job): remind assignees of tasks that have been waiting for 45+ days, once per week. */
  async function sendReminders(now = Date.now()) {
    const tasks = (await db.ref('tasks').once('value')).val() || {};
    let queued = 0;
    for (const [taskId, task] of Object.entries(tasks)) {
      for (const { eventId, email, days } of dueReminders(task, now)) {
        try {
          // Claim = create the event if absent; one already recorded for this interval is left alone.
          const res = await db.ref(`notify_state/${taskId}/events/${eventId}`).transaction(
            (cur) => (cur ? undefined : { status: 'queued', at: now, kind: 'reminder', email }), undefined, false
          );
          if (!res.committed) continue;
          const eventKey = `${taskId}/${eventId}`;
          log.log(`[notifier] event ${eventKey} kind=reminder days=${days} -> queue`);
          await enqueue({ taskId, eventId, eventKey, jobId: jobIdFor(eventKey), kind: 'reminder', email, title: task.title || '' });
          queued++;
        } catch (e) { log.error(`[notifier] reminder failed ${taskId}/${eventId}: ${e.message}`); } // claimed ones are re-offered
      }
    }
    return { queued };
  }

  // ---- worker ---------------------------------------------------------------------------
  async function processEvent(job) {
    const { taskId, eventId, eventKey, kind, email, title } = job.data;
    const cur = (await db.ref(`notify_state/${taskId}/events/${eventId}`).once('value')).val();
    if (cur && TERMINAL.has(cur.status)) { log.log(`[notifier] ${eventKey} already ${cur.status}`); return; }

    const fb = (await db.ref(`notify_fallback_log/${taskId}/${eventId}`).once('value')).val();
    if (fb) {
      await markEvent(taskId, eventId, 'skipped_fallback');
      log.log(`[notifier] ${eventKey} skipped: mobile fallback already sent`);
      return;
    }

    let text = title;
    if (kind === 'reminder') {
      // Re-check right before sending: finished, deleted or reassigned meanwhile -> no reminder.
      const task = (await db.ref(`tasks/${taskId}`).once('value')).val();
      const due = dueReminders(task, Date.now()).find((r) => r.eventId === eventId);
      if (!due) {
        await markEvent(taskId, eventId, 'skipped_stale');
        log.log(`[notifier] ${eventKey} skipped: task is no longer waiting on this user`);
        return;
      }
      text = reminderText(task.title, due.days);
    }

    const payload = buildPayload({ appId: env.ONESIGNAL_APP_ID || '<ONESIGNAL_APP_ID>', kind, email, title: text, eventKey });
    if (!enabled) {
      log.log(`[notifier] WOULD SEND ${eventKey} ${JSON.stringify(payload)}`);
      await markEvent(taskId, eventId, 'dryrun');
      return;
    }
    const r = await sendNotification({ apiKey: env.ONESIGNAL_REST_API_KEY, payload });
    if (r.errors) log.warn(`[notifier] OneSignal returned errors for ${eventKey}: ${JSON.stringify(r.errors)}`);
    await markEvent(taskId, eventId, 'sent', { onesignalId: r.id || null, replayed: r.replayed });
    log.log(`[notifier] SENT ${eventKey} id=${r.id} replayed=${r.replayed}`);
  }

  const worker = new Worker(QUEUE_NAME, processEvent, { connection, concurrency: 5 });
  worker.on('error', (e) => log.error('[notify-worker] error', e.message));
  worker.on('failed', async (job, err) => {
    const final = job && job.attemptsMade >= (job.opts.attempts || 1);
    log.error(`[notify-worker] job ${job && job.id} failed (attempt ${job && job.attemptsMade}): ${err.message}`);
    if (job && (final || err.name === 'UnrecoverableError')) {
      log.error(`[ALERT] notify_failed ${job.data.eventKey}: giving up (${err.message}); mobile fallback / manual action needed`);
      try { await markEvent(job.data.taskId, job.data.eventId, 'failed', { error: String(err.message).slice(0, 200) }); }
      catch (e) { log.error('[notifier] could not mark failed', e.message); }
    }
  });

  let attached = false;
  const tasksRef = db.ref('tasks');
  function start() {
    if (attached) return;
    attached = true;
    tasksRef.on('child_added', onAdded);
    tasksRef.on('child_changed', onChanged);
    tasksRef.on('child_removed', onRemoved);
    log.log('[notifier] listening on tasks child_added / child_changed');
  }
  function detach() {
    if (!attached) return;
    tasksRef.off('child_added', onAdded);
    tasksRef.off('child_changed', onChanged);
    tasksRef.off('child_removed', onRemoved);
    attached = false;
  }

  return { start, detach, queue, worker, enabled, reofferStranded, sendReminders };
}

module.exports = { createNotifier, QUEUE_NAME };
