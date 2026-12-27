// Pure notification-event logic (no I/O). Everything here is unit tested.
//
// Event key (the dedup identity of ONE notification), shared with the mobile fallback:
//   user event:      {taskId}/{sha1(lower(trim(email))).slice(0,12)}_{assignedAt}
//   broadcast event: {taskId}/broadcast_{createdAt}
//   reminder event:  {taskId}/reminder_{emailHash}_{assignedSince}_w{monday}   (server only, see taskReminders.js)
// eventId = the part after "{taskId}/"  (also the key under notify_fallback_log/{taskId}/{eventId}).
// OneSignal idempotency_key = UUIDv5(NOTIFY_NAMESPACE, eventKey)   (see idempotencyKey()).
// BullMQ jobId = eventKey with "/" -> "__"  (BullMQ forbids ":" in custom ids).
const crypto = require('crypto');

// Fixed namespace UUID for UUIDv5. NEVER change it: the mobile app must use the same constant.
const NOTIFY_NAMESPACE = '37572e42-0c8f-471c-9d89-717fe9e046f3';
const DEFAULT_WINDOW_MS = 24 * 3600 * 1000;

const normEmail = (e) => (typeof e === 'string' ? e.trim() : '');
const sha1hex = (s) => crypto.createHash('sha1').update(String(s)).digest('hex');
const emailHash = (email) => sha1hex(normEmail(email).toLowerCase()).slice(0, 12);

/** RFC 4122 UUIDv5 (SHA-1, name-based). Pure and reproducible in any language. */
function uuidv5(name, namespace = NOTIFY_NAMESPACE) {
  const ns = Buffer.from(namespace.replace(/-/g, ''), 'hex');
  const h = crypto.createHash('sha1').update(ns).update(Buffer.from(String(name), 'utf8')).digest();
  const b = Buffer.from(h.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x50; // version 5
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const x = b.toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

const idempotencyKey = (eventKey) => uuidv5(eventKey, NOTIFY_NAMESPACE);

const jobIdFor = (eventKey) => String(eventKey).replace(/\//g, '__');

// Firebase push ids embed the creation time (ms) in the first 8 chars (base-64 alphabet below).
const PUSH_CHARS = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
function pushKeyTime(key) {
  if (typeof key !== 'string' || key.length < 8) return null;
  let t = 0;
  for (let i = 0; i < 8; i++) {
    const idx = PUSH_CHARS.indexOf(key[i]);
    if (idx < 0) return null;
    t = t * 64 + idx;
  }
  // sanity: 2015-01-01 .. 2100-01-01
  return t > 1420070400000 && t < 4102444800000 ? t : null;
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null);

const userEventId = (email, token) => `${emailHash(email)}_${token}`;
const broadcastEventId = (token) => `broadcast_${token}`;

// Stable token for old clients that send no numeric assignedAt: derived from fields that
// change on every edit and are identical on every pod (lastEdited is a "dd.mm.yyyy hh:mm:ss"
// string written by the app). Resolution is 1 second, which is fine for a manual edit.
function derivedToken(task, assignees) {
  const basis = `${task.lastEdited || ''}|${task.assignedToDate || ''}|${assignees.join(',')}`;
  return `s${sha1hex(basis).slice(0, 10)}`;
}

/**
 * Legacy-client guard (pure). Old mobile versions (<= 2.x) send their own push with the old key and
 * write neither notifyMode nor assignedAt, so the server must not notify for what they produced.
 *   new task:          send iff task.notifyMode === 'server'
 *   assignment change: send iff assignedAt changed together with the assignee diff
 *   flags.legacyNotify === false (env LEGACY_CLIENT_NOTIFY=false): send everything.
 * @param {{isNew:boolean, task:object, prevAssignedAt:(number|null)}} event
 * @param {{legacyNotify:boolean}} flags
 * @returns {{send:boolean, reason:string}}
 */
function decideNotify(event, flags = { legacyNotify: true }) {
  const t = event.task || {};
  const newClient = event.isNew
    ? t.notifyMode === 'server'
    : num(t.assignedAt) !== null && num(t.assignedAt) !== (event.prevAssignedAt || null);
  if (newClient) return { send: true, reason: 'new-client' };
  if (flags.legacyNotify === false) return { send: true, reason: 'legacy-notify-disabled' };
  return { send: false, reason: 'legacy-client' };
}

/**
 * Decide which notifications a task snapshot requires, given the stored notify_state.
 *
 * state: null | { assignees: {a1,a2}, events: { [eventId]: {status, ...} } }
 * Behaviour:
 *  - no state yet            -> task is "new": one event per assignee, or one broadcast if none.
 *                               Timestamp = assignedAt || createdAt || push-key time.
 *  - state with assignees    -> only assignees NEWLY added vs state.assignees get an event
 *                               (timestamp = assignedAt, or a derived token + "fresh" for old clients).
 *  - server writes (processed/category/...) change neither assignee, so they never produce events.
 * Legacy-client events are recorded as status 'skipped_legacy' (see decideNotify) and not enqueued.
 * Events older than windowMs (or new-task events with no usable timestamp) are marked
 * status 'sent' with via:'expired' and never enqueued. Events still 'queued' in state are
 * returned again so a crash between "claim" and "enqueue" self-heals (jobId dedups).
 *
 * @returns {{changed:boolean, next:object, toEnqueue:object[]}}
 */
function planTaskEvents(state, task, taskId, now, opts = {}) {
  const windowMs = opts.windowMs === undefined ? DEFAULT_WINDOW_MS : opts.windowMs;
  const seed = !!opts.seed; // seeding marks every current event as sent (via:'seed')
  const flags = { legacyNotify: opts.legacyNotify !== false };
  const t = task || {};
  const a1 = normEmail(t.assignedTo);
  const a2 = normEmail(t.assignedTo2);
  const prev = state && state.assignees ? state.assignees : null;
  const isNew = !prev;
  const prevSet = new Set(prev ? [normEmail(prev.a1).toLowerCase(), normEmail(prev.a2).toLowerCase()] : []);

  const events = { ...((state && state.events) || {}) };
  const toEnqueue = [];
  const prevAssignedAt = num(state && state.assignedAt);
  const curAssignedAt = num(t.assignedAt);
  let changed = !state || !state.assignees ||
    normEmail(prev.a1) !== a1 || normEmail(prev.a2) !== a2 || prevAssignedAt !== curAssignedAt;
  const skipped = []; // newly recorded legacy-client skips (for logging)
  const decision = decideNotify({ isNew, task: t, prevAssignedAt }, flags);

  const candidates = [];
  const seenLower = new Set();
  for (const email of [a1, a2]) {
    if (!email || seenLower.has(email.toLowerCase())) continue;
    seenLower.add(email.toLowerCase());
    if (!isNew && prevSet.has(email.toLowerCase())) continue; // not newly added
    candidates.push(email);
  }

  const infoOf = (kind, eventId, email) => {
    const eventKey = `${taskId}/${eventId}`;
    return { kind, eventId, eventKey, jobId: jobIdFor(eventKey), taskId, title: t.title || '', email: email || null };
  };
  const mk = (kind, eventId, email, ts) => {
    if (events[eventId]) return; // already recorded (queued ones are re-offered below)
    if (!seed && !decision.send) {
      events[eventId] = { status: 'skipped_legacy', reason: decision.reason, at: now, kind, ...(email ? { email } : {}) };
      skipped.push(infoOf(kind, eventId, email));
      changed = true;
      return;
    }
    const stale = seed || (ts == null ? isNew : now - ts > windowMs);
    if (stale) {
      events[eventId] = { status: 'sent', via: seed ? 'seed' : 'expired', at: now };
    } else {
      events[eventId] = { status: 'queued', at: now, kind, ...(email ? { email } : {}) };
    }
    changed = true;
  };

  if (isNew) {
    const createdTs = num(t.createdAt) || pushKeyTime(taskId);
    if (candidates.length === 0) {
      // Unassigned new task -> broadcast. Needs a stable token; no token -> cannot dedupe -> skip.
      const token = createdTs || num(t.assignedAt);
      if (token) mk('broadcast', broadcastEventId(token), null, createdTs || null);
      else if (!decision.send && !seed) mk('broadcast', broadcastEventId(derivedToken(t, [a1, a2])), null, null);
    } else {
      for (const email of candidates) {
        const ts = num(t.assignedAt) || createdTs;
        const token = ts ? String(ts) : derivedToken(t, [a1, a2]);
        mk('user', userEventId(email, token), email, ts);
      }
    }
  } else {
    for (const email of candidates) {
      const ts = num(t.assignedAt);
      const token = ts ? String(ts) : derivedToken(t, [a1, a2]);
      mk('user', userEventId(email, token), email, ts); // no ts => fresh (live change)
    }
  }

  // Everything still 'queued' (new now, or left over from a crash between claim and enqueue)
  // is (re-)offered; the deterministic jobId makes enqueueing it again a no-op.
  for (const [eventId, ev] of Object.entries(events)) {
    if (ev && ev.status === 'queued') toEnqueue.push(infoOf(ev.kind || 'user', eventId, ev.email));
  }

  const next = {
    assignees: { a1, a2 },
    events,
    ...(curAssignedAt ? { assignedAt: curAssignedAt } : {}),
  };
  return { changed, next, toEnqueue, skipped, decision };
}

/** Pure decision for flipping an event's status inside a transaction. undefined = abort. */
const TERMINAL = new Set(['sent', 'dryrun', 'skipped_fallback', 'skipped_legacy', 'skipped_stale', 'failed']);
function nextEventStatus(current, target, now, extra = {}) {
  if (current && TERMINAL.has(current.status)) return undefined; // already final: no-op
  return { ...(current || {}), ...extra, status: target, at: now };
}

/** OneSignal body, mirrors components/Home.tsx sendNotification() plus idempotency_key. */
function buildPayload({ appId, kind, email, title, eventKey }) {
  const base = {
    target_channel: 'push',
    app_id: appId,
    headings: { en: 'KARDU Servis', tr: 'KARDU Servis' },
    contents: { en: title, tr: title },
    small_icon: 'ic_stat_onesignal_default',
    idempotency_key: idempotencyKey(eventKey),
  };
  if (kind === 'user' || kind === 'reminder') {
    return { target_channel: base.target_channel, include_aliases: { external_id: [email] }, ...base };
  }
  return { target_channel: base.target_channel, included_segments: ['Total Subscriptions'], ...base };
}

const STRANDED_AFTER_MS = 10 * 60 * 1000;

/**
 * Events stuck in 'queued' for > minAgeMs but not yet past the expiry window (windowMs, counted from
 * when they were queued). Input is the whole notify_state value. Pure.
 * @returns {Array<{taskId:string,eventId:string,kind:string,email:string|null}>}
 */
function findStrandedEvents(notifyState, now, { minAgeMs = STRANDED_AFTER_MS, windowMs = DEFAULT_WINDOW_MS } = {}) {
  const out = [];
  for (const [taskId, st] of Object.entries(notifyState || {})) {
    for (const [eventId, ev] of Object.entries((st && st.events) || {})) {
      if (!ev || ev.status !== 'queued' || typeof ev.at !== 'number') continue;
      const age = now - ev.at;
      if (age < minAgeMs || age > windowMs) continue;
      out.push({ taskId, eventId, kind: ev.kind || 'user', email: ev.email || null });
    }
  }
  return out;
}

module.exports = {
  findStrandedEvents, STRANDED_AFTER_MS,
  NOTIFY_NAMESPACE, DEFAULT_WINDOW_MS, emailHash, uuidv5, idempotencyKey, jobIdFor, pushKeyTime,
  userEventId, broadcastEventId, decideNotify, planTaskEvents, nextEventStatus, buildPayload, TERMINAL,
};
