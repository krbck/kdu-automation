// Pure logic of the "task is still waiting on you" reminder: every REMINDER_INTERVAL_DAYS since the task was
// assigned, each assignee of an open task gets one push. Delivery/dedup is the notifier's normal event pipeline.
const { emailHash } = require('./notifyEvents');

const DAY = 24 * 3600 * 1000;
const REMINDER_INTERVAL_DAYS = 45; // 1.5 months

/** 'dd.mm.yyyy hh:mm:ss' as the clients write it (phone/browser local time = Türkiye, UTC+3 all year) -> ms or null. */
function parseTrDate(s) {
  const m = typeof s === 'string' && s.match(/^(\d{2})\.(\d{2})\.(\d{4}) (\d{2}):(\d{2}):(\d{2})$/);
  return m ? Date.UTC(+m[3], +m[2] - 1, +m[1], +m[4] - 3, +m[5], +m[6]) : null;
}

/** Since when the task sits with its assignees. The later of the two: old clients update only assignedToDate. */
function assignedSince(task) {
  const at = typeof task.assignedAt === 'number' && Number.isFinite(task.assignedAt) ? task.assignedAt : 0;
  return Math.max(at, parseTrDate(task.assignedToDate) || 0) || parseTrDate(task.dateTime);
}

const isDeleted = (v) => v === true || v === 'true' || v === 'deleted';

/**
 * Reminders due now: [{eventId, email, days}], one per assignee. Only the latest passed interval counts, so a
 * task that has waited for 5 intervals gets one reminder, not 5. The eventId is stable until the next interval.
 */
function dueReminders(task, now) {
  if (!task || task.statusImage === 'done' || isDeleted(task.deleted) || isDeleted(task.isDeleted)) return [];
  const since = assignedSince(task);
  if (!since) return [];
  const days = Math.floor((now - since) / DAY);
  const n = Math.floor(days / REMINDER_INTERVAL_DAYS);
  if (n < 1) return [];
  const byHash = new Map();
  for (const raw of [task.assignedTo, task.assignedTo2]) {
    const email = typeof raw === 'string' ? raw.trim() : '';
    if (email && !byHash.has(emailHash(email))) byHash.set(emailHash(email), email);
  }
  return [...byHash].map(([hash, email]) => ({ eventId: `reminder_${hash}_${since}_${n}`, email, days }));
}

const reminderText = (title, days) => `Hatırlatma: "${title || 'Başlıksız servis'}" ${days} gündür sizde bekliyor.`;

module.exports = { dueReminders, reminderText, parseTrDate, assignedSince, REMINDER_INTERVAL_DAYS };
