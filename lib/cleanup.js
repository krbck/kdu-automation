// Pure selection of stale unverified Auth accounts (no I/O, unit tested).
const norm = (e) => String(e || '').trim().toLowerCase();
const DAY = 24 * 3600 * 1000;

/**
 * Candidates: emailVerified=false AND no kdu claim AND not allowlisted AND created > minAgeDays ago.
 * Never selected: accounts without an email (cannot be a real signup; reported as skipped),
 * protectedUids (admins), accounts whose creationTime cannot be parsed.
 * users: [{uid,email,emailVerified,customClaims,creationTime}]
 */
function selectStaleAccounts(users, allowlist, now, { minAgeDays = 7, protectedUids = [] } = {}) {
  const allow = new Set(allowlist.map(norm));
  const prot = new Set(protectedUids);
  const out = { delete: [], skippedNoEmail: [] };
  for (const u of users) {
    if (u.emailVerified) continue;
    if (u.customClaims && u.customClaims.kdu === true) continue;
    if (prot.has(u.uid)) continue;
    const email = norm(u.email);
    if (!email) { out.skippedNoEmail.push(u); continue; }
    if (allow.has(email)) continue;
    const created = Date.parse(u.creationTime);
    if (!Number.isFinite(created)) continue;
    if (now - created <= minAgeDays * DAY) continue;
    out.delete.push(u);
  }
  return out;
}

/** Entries of notify_fallback_log newer than `since` (ms): [{taskId,eventId,sentAt,by}] sorted. */
function findNewFallbackEntries(log, since) {
  const out = [];
  for (const [taskId, events] of Object.entries(log || {})) {
    for (const [eventId, v] of Object.entries(events || {})) {
      if (v && typeof v.sentAt === 'number' && v.sentAt > (since || 0)) {
        out.push({ taskId, eventId, sentAt: v.sentAt, by: v.by });
      }
    }
  }
  return out.sort((a, b) => a.sentAt - b.sentAt);
}

module.exports = { selectStaleAccounts, findNewFallbackEntries };
