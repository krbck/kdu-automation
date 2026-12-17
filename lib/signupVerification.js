// Mirrors Auth's emailVerified flag into signup_requests/{uid}/emailVerified (boolean) so the admin UI can
// show it and hide "Onayla" until the address is verified. Clients cannot write the field (rules: $other false).
// Display only: APPROVE_USER still checks Auth itself (checkApproveTarget).
const MAX_LOOKUP = 100; // Admin SDK getUsers() limit

function createSignupVerificationSync({ db, auth, log = console }) {
  return async function syncSignupVerification() {
    const pending = (await db.ref('signup_requests').once('value')).val() || {};
    const uids = Object.keys(pending);
    let updated = 0;
    for (let i = 0; i < uids.length; i += MAX_LOOKUP) {
      const chunk = uids.slice(i, i + MAX_LOOKUP);
      const { users } = await auth.getUsers(chunk.map((uid) => ({ uid })));
      const verifiedUids = new Set(users.filter((u) => u.emailVerified === true).map((u) => u.uid));
      for (const uid of chunk) {
        const emailVerified = verifiedUids.has(uid); // account already deleted -> false
        if (pending[uid] && pending[uid].emailVerified === emailVerified) continue;
        try {
          // Transaction, not set(): a request approved/rejected meanwhile must not come back as a partial node.
          const res = await db.ref(`signup_requests/${uid}`).transaction((cur) => (cur ? { ...cur, emailVerified } : null));
          if (res.committed && res.snapshot.exists()) updated++;
        } catch (e) { log.error(`[signup-verification] uid=${uid}: ${e.message}`); }
      }
    }
    return { pending: uids.length, updated };
  };
}

module.exports = { createSignupVerificationSync };
