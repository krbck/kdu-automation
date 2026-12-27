const test = require('node:test');
const assert = require('node:assert/strict');
const { dueReminders, reminderText, parseTrDate, assignedSince, weekKey } = require('../../lib/taskReminders');
const { buildPayload, emailHash, planTaskEvents } = require('../../lib/notifyEvents');

const DAY = 24 * 3600 * 1000;
const T0 = Date.UTC(2026, 0, 10, 9, 0, 0);
const task = (over = {}) => ({ title: 'Yazıcı', assignedTo: 'a@x.com', assignedTo2: '', assignedAt: T0, statusImage: 'inProgress', ...over });
const at = (days, t = task()) => dueReminders(t, T0 + days * DAY);

test('due from 45 days on, once per week', () => {
  assert.deepEqual(at(44.9), []);
  // T0 is Saturday 10.01.2026; +45 days = Tuesday 24.02, in the week of Monday 23.02
  assert.deepEqual(at(45), [{ eventId: `reminder_${emailHash('a@x.com')}_${T0}_w20260223`, email: 'a@x.com', days: 45 }]);
  assert.equal(at(50)[0].eventId, at(45)[0].eventId); // Sunday, same week
  assert.match(at(51)[0].eventId, /_w20260302$/); // next Monday: a new reminder
  assert.equal(at(232).length, 1); // a long backlog is one reminder
});

test('the week starts on Monday 00:00 Türkiye time', () => {
  const monday = Date.UTC(2026, 11, 27, 21); // 28.12.2026 00:00 +03
  assert.equal(weekKey(monday - 1), '20261221');
  assert.equal(weekKey(monday), '20261228');
  assert.equal(weekKey(monday + 7 * DAY - 1), '20261228'); // across new year
  assert.equal(weekKey(monday + 7 * DAY), '20270104');
});

test('both technicians are reminded; the same person twice is one', () => {
  assert.deepEqual(at(50, task({ assignedTo2: 'b@x.com' })).map((r) => r.email), ['a@x.com', 'b@x.com']);
  assert.equal(at(50, task({ assignedTo2: ' A@x.com' })).length, 1);
});

test('finished, deleted, unassigned or undated tasks are never reminded', () => {
  for (const over of [{ statusImage: 'done' }, { deleted: true }, { deleted: 'true' }, { deleted: 'deleted' }, { isDeleted: true },
    { assignedTo: '', assignedTo2: '' }, { assignedAt: undefined }]) {
    assert.deepEqual(at(100, task(over)), [], JSON.stringify(over));
  }
  assert.deepEqual(dueReminders(null, T0), []);
});

test('client dates are Türkiye time; the later assignment date wins', () => {
  assert.equal(parseTrDate('10.01.2026 12:00:00'), T0);
  assert.equal(parseTrDate('.'), null);
  assert.equal(assignedSince({ dateTime: '10.01.2026 12:00:00', assignedToDate: '.' }), T0);
  // reassigned by an old client that leaves assignedAt behind -> the count restarts
  assert.equal(assignedSince({ assignedAt: T0, assignedToDate: '11.01.2026 12:00:00' }), T0 + DAY);
});

test('payload targets only the assignee', () => {
  const p = buildPayload({ appId: 'x', kind: 'reminder', email: 'a@x.com', title: reminderText('Yazıcı', 45), eventKey: 'T1/r' });
  assert.deepEqual(p.include_aliases, { external_id: ['a@x.com'] });
  assert.equal(p.included_segments, undefined);
  assert.equal(p.contents.tr, 'Hatırlatma: "Yazıcı" 45 gündür sizde bekliyor.');
});

test('a queued reminder survives the assignment planner and keeps its kind', () => {
  const ev = { status: 'queued', at: 1, kind: 'reminder', email: 'a@x.com' };
  const st = { assignees: { a1: 'a@x.com', a2: '' }, assignedAt: T0, events: { r1: ev } };
  const p = planTaskEvents(st, task(), 'T1', T0 + 45 * DAY);
  assert.equal(p.changed, false);
  assert.deepEqual(p.toEnqueue.map((e) => [e.eventId, e.kind, e.email]), [['r1', 'reminder', 'a@x.com']]);
});
