// Pure planning for scripts/migrate-claims.js: no I/O, easy to unit test.
const norm = (e) => String(e || '').trim().toLowerCase();

function planMigration(users, allowlist) {
  const allow = new Set(allowlist.map(norm));
  const seen = new Set();
  const allowed = [];
  const notAllowed = [];

  for (const u of users) {
    const email = norm(u.email);
    if (email && allow.has(email)) {
      seen.add(email);
      const claims = u.customClaims || {};
      const actions = [];
      if (!u.emailVerified) actions.push({ type: 'verifyEmail', uid: u.uid });
      if (claims.kdu !== true) {
        actions.push({ type: 'setClaims', uid: u.uid, claims: { ...claims, kdu: true } });
      }
      // claims_sync is a timestamp bump; only needed when something changed (idempotent)
      if (actions.length) actions.push({ type: 'claimsSync', uid: u.uid });
      allowed.push({ user: u, actions });
    } else {
      notAllowed.push(u);
    }
  }

  const missing = [...allow].filter((e) => !seen.has(e));
  return { allowed, missing, notAllowed };
}

module.exports = { planMigration };
