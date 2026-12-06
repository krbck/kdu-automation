// Pure planning for scripts/migrate-user-access.js (no I/O).
/**
 * usersVal: users/* snapshot value; existing: { userAccess, appVersions } current values.
 * Copies users/{uid}/isAuthorized (boolean) -> user_access/{uid}/isAuthorized and
 * users/{uid}/appVersion (non-empty string) -> app_versions/{uid} {version, updatedAt}.
 * Idempotent: entries already equal are skipped (updatedAt of an unchanged version is kept).
 */
function planUserAccessMigration(usersVal, existing, now) {
  const userAccess = (existing && existing.userAccess) || {};
  const appVersions = (existing && existing.appVersions) || {};
  const writes = []; // {path, value}
  const stats = { users: 0, isAuthorized: 0, appVersion: 0, skippedSame: 0, noData: 0 };
  for (const [uid, u] of Object.entries(usersVal || {})) {
    stats.users++;
    if (!u || typeof u !== 'object') { stats.noData++; continue; }
    let any = false;
    if (typeof u.isAuthorized === 'boolean') {
      any = true;
      if (userAccess[uid] && userAccess[uid].isAuthorized === u.isAuthorized) stats.skippedSame++;
      else { writes.push({ path: `user_access/${uid}/isAuthorized`, value: u.isAuthorized }); stats.isAuthorized++; }
    }
    if (typeof u.appVersion === 'string' && u.appVersion) {
      any = true;
      if (appVersions[uid] && appVersions[uid].version === u.appVersion) stats.skippedSame++;
      else { writes.push({ path: `app_versions/${uid}`, value: { version: u.appVersion, updatedAt: now } }); stats.appVersion++; }
    }
    if (!any) stats.noData++;
  }
  return { writes, stats };
}
module.exports = { planUserAccessMigration };
