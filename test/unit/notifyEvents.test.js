const test = require('node:test');
const assert = require('node:assert/strict');
const E = require('../../lib/notifyEvents');

const NOW = 1700000000000;
const H = E.emailHash('a@x.com');

test('emailHash is sha1(lower(trim)).slice(0,12)', () => {
  assert.equal(H, '381e9b6e2216');
  assert.equal(E.emailHash('  A@X.com '), H);
});

test('UUIDv5 matches the RFC 4122 reference (python uuid.uuid5(NAMESPACE_DNS, "python.org"))', () => {
  assert.equal(E.uuidv5('python.org', '6ba7b810-9dad-11d1-80b4-00c04fd430c8'), '886313e1-3b8a-5372-9b90-0c9aee199e5d');
});

test('idempotencyKey fixed vectors (namespace 37572e42-...)', () => {
  assert.equal(E.NOTIFY_NAMESPACE, '37572e42-0c8f-471c-9d89-717fe9e046f3');
  assert.equal(E.idempotencyKey('-Nabc123/broadcast_1700000000000'), '91ff630d-7c4e-5839-9cfd-4870af63dab5');
  assert.equal(E.idempotencyKey(`task1/${H}_${NOW}`), 'eb8fadc6-fc4c-5db4-9a43-4e1da7154743');
});

test('event key builders and jobId (no "/" or ":")', () => {
  assert.equal(E.userEventId('a@x.com', NOW), `${H}_${NOW}`);
  assert.equal(E.broadcastEventId(NOW), `broadcast_${NOW}`);
  const j = E.jobIdFor(`task1/${H}_${NOW}`);
  assert.equal(j, `task1__${H}_${NOW}`);
  assert.doesNotMatch(j, /[/:]/);
});

test('pushKeyTime decodes a Firebase push id; rejects garbage', () => {
  // '-Nxxxxxx' style ids: construct one for a known time
  const chars = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
  let t = NOW; let id = '';
  for (let i = 0; i < 8; i++) { id = chars[t % 64] + id; t = Math.floor(t / 64); }
  assert.equal(E.pushKeyTime(id + 'abcdefghijkl'), NOW);
  assert.equal(E.pushKeyTime('short'), null);
  assert.equal(E.pushKeyTime('auto_task_id_x'), null);
});

// what the worker does after delivering: queued -> sent
const settle = (st) => ({ ...st, events: Object.fromEntries(Object.entries(st.events).map(([k, v]) => [k, { ...v, status: 'sent' }])) });
const task = (over = {}) => ({ title: 'Yazici', assignedTo: 'a@x.com', assignedTo2: '', createdAt: NOW, notifyMode: 'server', ...over });
const LEGACY_OFF = { legacyNotify: false };

test('new task with assignee -> one queued user event keyed by createdAt (assignedAt wins)', () => {
  const p = E.planTaskEvents(null, task(), 'T1', NOW + 1000);
  assert.equal(p.toEnqueue.length, 1);
  assert.equal(p.toEnqueue[0].eventKey, `T1/${H}_${NOW}`);
  assert.equal(p.next.events[`${H}_${NOW}`].status, 'queued');
  assert.deepEqual(p.next.assignees, { a1: 'a@x.com', a2: '' });
  const q = E.planTaskEvents(null, task({ assignedAt: NOW + 5 }), 'T1', NOW + 1000);
  assert.equal(q.toEnqueue[0].eventId, `${H}_${NOW + 5}`);
});

test('new task with two assignees -> two events; same person twice -> one', () => {
  assert.equal(E.planTaskEvents(null, task({ assignedTo2: 'b@x.com' }), 'T1', NOW).toEnqueue.length, 2);
  assert.equal(E.planTaskEvents(null, task({ assignedTo2: 'A@x.com' }), 'T1', NOW).toEnqueue.length, 1);
});

test('new task without assignee -> broadcast event', () => {
  const p = E.planTaskEvents(null, task({ assignedTo: '' }), 'T1', NOW);
  assert.equal(p.toEnqueue.length, 1);
  assert.equal(p.toEnqueue[0].kind, 'broadcast');
  assert.equal(p.toEnqueue[0].eventKey, `T1/broadcast_${NOW}`);
});

test('old client without createdAt: falls back to the push-key time', () => {
  const chars = '-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz';
  let t = NOW; let id = '';
  for (let i = 0; i < 8; i++) { id = chars[t % 64] + id; t = Math.floor(t / 64); }
  const taskId = id + 'abcdefghijkl';
  const p = E.planTaskEvents(null, { title: 'x', assignedTo: 'a@x.com' }, taskId, NOW + 1000, LEGACY_OFF);
  assert.equal(p.toEnqueue[0].eventId, `${H}_${NOW}`);
});

test('events older than 24h are silently marked sent (expired), not enqueued', () => {
  const p = E.planTaskEvents(null, task({ createdAt: NOW - 25 * 3600 * 1000 }), 'T1', NOW);
  assert.equal(p.toEnqueue.length, 0);
  const ev = Object.values(p.next.events)[0];
  assert.equal(ev.status, 'sent');
  assert.equal(ev.via, 'expired');
});

test('new task with no usable timestamp is not notified (replay safety)', () => {
  const p = E.planTaskEvents(null, { title: 'x', assignedTo: 'a@x.com', notifyMode: 'server' }, 'auto_x', NOW);
  assert.equal(p.toEnqueue.length, 0);
});

test('assignment diff: only a NEWLY added assignee notifies; server writes never do', () => {
  const s0 = settle(E.planTaskEvents(null, task(), 'T1', NOW).next);
  // server write (processed/category): same assignees
  const srv = E.planTaskEvents(s0, task({ processed: true, category: 'X' }), 'T1', NOW + 10);
  assert.equal(srv.changed, false);
  assert.equal(srv.toEnqueue.length, 0);
  // add second assignee with assignedAt
  const add = E.planTaskEvents(s0, task({ assignedTo2: 'b@x.com', assignedAt: NOW + 50 }), 'T1', NOW + 60);
  assert.equal(add.toEnqueue.length, 1);
  assert.equal(add.toEnqueue[0].email, 'b@x.com');
  assert.equal(add.toEnqueue[0].eventId, `${E.emailHash('b@x.com')}_${NOW + 50}`);
  assert.deepEqual(add.next.assignees, { a1: 'a@x.com', a2: 'b@x.com' });
  // assignee removed -> no event, baseline updated
  const rm = E.planTaskEvents(settle(add.next), task({ assignedTo: '', assignedTo2: 'b@x.com' }), 'T1', NOW + 70);
  assert.equal(rm.toEnqueue.length, 0);
  assert.equal(rm.changed, true);
  // re-added later with a new assignedAt -> notifies again
  const re = E.planTaskEvents(settle(rm.next), task({ assignedTo: 'a@x.com', assignedTo2: 'b@x.com', assignedAt: NOW + 90 }), 'T1', NOW + 95);
  assert.equal(re.toEnqueue.length, 1);
  assert.equal(re.toEnqueue[0].email, 'a@x.com');
});

test('LEGACY_CLIENT_NOTIFY=false: diff without assignedAt uses a deterministic derived token and counts as fresh', () => {
  const s0 = settle(E.planTaskEvents(null, task({ assignedTo: '' }), 'T1', NOW).next);
  const edit = task({ assignedTo: 'a@x.com', lastEdited: '06.12.2026 10:00:00' });
  const p1 = E.planTaskEvents(s0, edit, 'T1', NOW + 5, LEGACY_OFF);
  const p2 = E.planTaskEvents(s0, edit, 'T1', NOW + 999999, LEGACY_OFF); // another pod, another clock
  assert.equal(p1.toEnqueue.length, 1);
  assert.match(p1.toEnqueue[0].eventId, /^[0-9a-f]{12}_s[0-9a-f]{10}$/);
  assert.equal(p1.toEnqueue[0].eventId, p2.toEnqueue[0].eventId);
});

test('already recorded event is not re-created; queued ones are re-offered, sent ones are not', () => {
  const s0 = E.planTaskEvents(null, task(), 'T1', NOW).next; // queued
  const again = E.planTaskEvents(s0, task(), 'T1', NOW + 5);
  assert.equal(again.changed, false);
  assert.equal(again.toEnqueue.length, 1); // self-heal after a crash between claim and enqueue
  const sent = { ...s0, events: { [`${H}_${NOW}`]: { status: 'sent' } } };
  assert.equal(E.planTaskEvents(sent, task(), 'T1', NOW + 5).toEnqueue.length, 0);
});

test('seed marks everything sent via seed', () => {
  const p = E.planTaskEvents(null, task({ assignedTo2: 'b@x.com' }), 'T1', NOW, { seed: true });
  assert.equal(p.toEnqueue.length, 0);
  assert.ok(Object.values(p.next.events).every((e) => e.status === 'sent' && e.via === 'seed'));
  assert.deepEqual(p.next.assignees, { a1: 'a@x.com', a2: 'b@x.com' });
});

test('nextEventStatus: terminal states abort (undefined), queued transitions', () => {
  assert.equal(E.nextEventStatus({ status: 'sent' }, 'dryrun', 1), undefined);
  assert.equal(E.nextEventStatus({ status: 'skipped_fallback' }, 'sent', 1), undefined);
  assert.deepEqual(E.nextEventStatus({ status: 'queued', at: 0 }, 'sent', 5, { onesignalId: 'i' }), { status: 'sent', at: 5, onesignalId: 'i' });
  assert.equal(E.nextEventStatus(null, 'sent', 5).status, 'sent');
});

test('buildPayload mirrors the mobile payload + idempotency_key', () => {
  const user = E.buildPayload({ appId: 'APP', kind: 'user', email: 'a@x.com', title: 'T', eventKey: 'k/1' });
  assert.deepEqual(user, {
    target_channel: 'push',
    include_aliases: { external_id: ['a@x.com'] },
    app_id: 'APP',
    headings: { en: 'KARDU Servis', tr: 'KARDU Servis' },
    contents: { en: 'T', tr: 'T' },
    small_icon: 'ic_stat_onesignal_default',
    idempotency_key: E.idempotencyKey('k/1'),
  });
  const b = E.buildPayload({ appId: 'APP', kind: 'broadcast', title: 'T', eventKey: 'k/2' });
  assert.deepEqual(b.included_segments, ['Total Subscriptions']);
  assert.equal(b.include_aliases, undefined);
});

test('decideNotify: new task x marker x flag (4 combinations)', () => {
  const marked = { notifyMode: 'server' };
  assert.deepEqual(E.decideNotify({ isNew: true, task: marked }, { legacyNotify: true }), { send: true, reason: 'new-client' });
  assert.deepEqual(E.decideNotify({ isNew: true, task: {} }, { legacyNotify: true }), { send: false, reason: 'legacy-client' });
  assert.deepEqual(E.decideNotify({ isNew: true, task: marked }, { legacyNotify: false }), { send: true, reason: 'new-client' });
  assert.deepEqual(E.decideNotify({ isNew: true, task: {} }, { legacyNotify: false }), { send: true, reason: 'legacy-notify-disabled' });
});

test('decideNotify: assignment change x assignedAt-changed x flag (4 combinations)', () => {
  const changed = { isNew: false, task: { assignedAt: 200 }, prevAssignedAt: 100 };
  const same = { isNew: false, task: { assignedAt: 100 }, prevAssignedAt: 100 };
  const none = { isNew: false, task: {}, prevAssignedAt: 100 };
  const first = { isNew: false, task: { assignedAt: 5 }, prevAssignedAt: null };
  assert.equal(E.decideNotify(changed, { legacyNotify: true }).send, true);
  assert.deepEqual(E.decideNotify(same, { legacyNotify: true }), { send: false, reason: 'legacy-client' });
  assert.deepEqual(E.decideNotify(none, { legacyNotify: true }), { send: false, reason: 'legacy-client' });
  assert.equal(E.decideNotify(first, { legacyNotify: true }).send, true);
  assert.deepEqual(E.decideNotify(same, { legacyNotify: false }), { send: true, reason: 'legacy-notify-disabled' });
  assert.equal(E.decideNotify(changed, { legacyNotify: false }).reason, 'new-client');
});

test('legacy new task is recorded as skipped_legacy, not enqueued (default flags)', () => {
  const p = E.planTaskEvents(null, task({ notifyMode: undefined }), 'T1', NOW + 10);
  assert.equal(p.toEnqueue.length, 0);
  assert.equal(p.skipped.length, 1);
  const ev = p.next.events[`${H}_${NOW}`];
  assert.equal(ev.status, 'skipped_legacy');
  assert.equal(ev.reason, 'legacy-client');
  // unassigned legacy task: broadcast also skipped
  const b = E.planTaskEvents(null, task({ notifyMode: undefined, assignedTo: '' }), 'T1', NOW + 10);
  assert.equal(b.toEnqueue.length, 0);
  assert.equal(b.next.events[`broadcast_${NOW}`].status, 'skipped_legacy');
});

test('legacy assignment change (assignee diff, assignedAt unchanged) is recorded and skipped', () => {
  const s0 = settle(E.planTaskEvents(null, task({ assignedAt: NOW }), 'T1', NOW).next);
  assert.equal(s0.assignedAt, NOW);
  const legacyEdit = E.planTaskEvents(s0, task({ assignedAt: NOW, assignedTo2: 'b@x.com', lastEdited: '06.12.2026 10:00:00' }), 'T1', NOW + 5);
  assert.equal(legacyEdit.toEnqueue.length, 0);
  assert.equal(legacyEdit.skipped.length, 1);
  assert.equal(legacyEdit.skipped[0].email, 'b@x.com');
  assert.deepEqual(legacyEdit.next.assignees, { a1: 'a@x.com', a2: 'b@x.com' }); // baseline advances
  // with the flag off the same edit notifies (server-derived token)
  const off = E.planTaskEvents(s0, task({ assignedAt: NOW, assignedTo2: 'b@x.com', lastEdited: 'x' }), 'T1', NOW + 5, LEGACY_OFF);
  assert.equal(off.toEnqueue.length, 1);
  // new client edit (assignedAt bumped) notifies
  const nc = E.planTaskEvents(s0, task({ assignedAt: NOW + 9, assignedTo2: 'b@x.com' }), 'T1', NOW + 10);
  assert.equal(nc.toEnqueue.length, 1);
});

test('skipped_legacy is terminal', () => {
  assert.equal(E.nextEventStatus({ status: 'skipped_legacy' }, 'sent', 1), undefined);
});

test('findStrandedEvents: queued > 10 min and within 24h only', () => {
  const { findStrandedEvents } = require('../../lib/notifyEvents');
  const NOW = 100 * 3600 * 1000;
  const st = {
    t1: { events: {
      young: { status: 'queued', at: NOW - 5 * 60 * 1000 },
      stuck: { status: 'queued', at: NOW - 11 * 60 * 1000, kind: 'user', email: 'a@b.c' },
      expired: { status: 'queued', at: NOW - 25 * 3600 * 1000 },
      done: { status: 'sent', at: NOW - 11 * 60 * 1000 },
    } },
    t2: { events: { b: { status: 'queued', at: NOW - 3600 * 1000, kind: 'broadcast' } } },
    t3: null,
  };
  assert.deepEqual(findStrandedEvents(st, NOW).map((e) => `${e.taskId}/${e.eventId}/${e.kind}`), ['t1/stuck/user', 't2/b/broadcast']);
  assert.deepEqual(findStrandedEvents(null, NOW), []);
});
