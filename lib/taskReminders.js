// Pure logic of the "task is still waiting on you" reminder: once a task has been with its assignees for
// REMINDER_MIN_DAYS, each of them gets one push per week (Mondays, see the scheduler in index.js) until it is closed. Delivery/dedup is the notifier's normal event pipeline.
const { emailHash } = require('./notifyEvents');

const DAY = 24 * 3600 * 1000;
const TR_OFFSET = 3 * 3600 * 1000; // Türkiye, UTC+3 all year
const REMINDER_MIN_DAYS = 45; // 1.5 months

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

/** The Monday (Türkiye time) of the week `now` falls in, as 'yyyymmdd'. */
function weekKey(now) {
  const day = Math.floor((now + TR_OFFSET) / DAY);
  const monday = day - ((day + 3) % 7); // day 0 = 1970-01-01, a Thursday
  return new Date(monday * DAY).toISOString().slice(0, 10).replaceAll('-', '');
}

const isDeleted = (v) => v === true || v === 'true' || v === 'deleted';

/**
 * Reminders due now: [{eventId, email, days}], one per assignee. The eventId is stable within a week, so running
 * this again in the same week sends nothing new.
 */
function dueReminders(task, now) {
  if (!task || task.statusImage === 'done' || isDeleted(task.deleted) || isDeleted(task.isDeleted)) return [];
  const since = assignedSince(task);
  if (!since) return [];
  const days = Math.floor((now - since) / DAY);
  if (days < REMINDER_MIN_DAYS) return [];
  const week = weekKey(now);
  const byHash = new Map();
  for (const raw of [task.assignedTo, task.assignedTo2]) {
    const email = typeof raw === 'string' ? raw.trim() : '';
    if (email && !byHash.has(emailHash(email))) byHash.set(emailHash(email), email);
  }
  return [...byHash].map(([hash, email]) => ({ eventId: `reminder_${hash}_${since}_w${week}`, email, days }));
}

const reminderText = (title, days) => `Hatırlatma: "${title || 'Başlıksız servis'}" ${days} gündür sizde bekliyor.`;

module.exports = { dueReminders, reminderText, parseTrDate, assignedSince, weekKey, REMINDER_MIN_DAYS };
