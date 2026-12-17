// I/O side of admin_requests (Admin SDK). Validation/decisions live in adminRequest.js / claimTx.js.
const { ServerValue } = require('firebase-admin/database');
const {
  validateAdminRequest, isSafeKey, checkApproveTarget, checkRejectTarget, checkAccessTarget, buildAccessPaths,
  buildUpdatePaths, buildDeletePaths,
} = require('./adminRequest');
const { claimRequest, podName } = require('./claimTx');
const allowlist = require('../rules/allowlist.json');

function createAdminRequestHandler({ db, auth, pod = podName(), log = console }) {
  const requestsRef = db.ref('admin_requests');

  const drop = async (reqId) => {
    try { await requestsRef.child(reqId).remove(); }
    catch (e) { log.error(`[admin_requests] could not remove ${reqId}: ${e.message}`); }
  };

  const getUserOrNull = async (uid) => {
    try { return await auth.getUser(uid); }
    catch (e) { if (e && e.code === 'auth/user-not-found') return null; throw e; }
  };

  const isAdminUid = async (uid) => !!(await db.ref(`admins/${uid}`).once('value')).val();

  /** {email, uid} when users/{uid} has no email yet (approved but never signed in), else null. */
  const missingProfile = async (user) => {
    const email = (await db.ref(`users/${user.uid}/email`).once('value')).val();
    return email || !user.email ? null : { email: user.email, uid: user.uid };
  };

  async function setUserAccess(reqId, data, { uid, isAuthorized, userManager }, requesterIsAdmin) {
    const user = await getUserOrNull(uid);
    const check = checkAccessTarget(user, {
      requestedBy: data.requestedBy, requesterIsAdmin, targetIsAdmin: await isAdminUid(uid), allowlist,
    });
    if (!check.ok) {
      log.warn(`[admin_requests] SET_USER_ACCESS REFUSED reqId=${reqId} uid=${uid} by=${data.requestedBy} reason=${check.reason}`);
      return;
    }
    await db.ref().update(buildAccessPaths({ uid, isAuthorized, userManager, profile: await missingProfile(user) }));
    log.log(`[admin_requests] SET_USER_ACCESS ok uid=${uid} isAuthorized=${isAuthorized} userManager=${userManager} by=${data.requestedBy}`);
  }

  async function approveUser(reqId, data, { uid, isAuthorized }) {
    const user = await getUserOrNull(uid);
    const check = checkApproveTarget(user);
    if (!check.ok) {
      log.warn(`[admin_requests] APPROVE_USER REJECTED reqId=${reqId} uid=${uid} reason=${check.reason}`);
      if (!user) await db.ref(`signup_requests/${uid}`).remove();
      return;
    }
    await auth.setCustomUserClaims(uid, { ...(user.customClaims || {}), kdu: true });
    // Listed (and assignable) right away. Before claims_sync, so the client finds its final access on entry.
    const paths = buildAccessPaths({ uid, isAuthorized, profile: await missingProfile(user) });
    if (Object.keys(paths).length) await db.ref().update(paths);
    await db.ref(`claims_sync/${uid}`).set(ServerValue.TIMESTAMP);
    await db.ref(`signup_requests/${uid}`).remove();
    log.log(`[admin_requests] APPROVE_USER ok uid=${uid} email=${user.email} isAuthorized=${isAuthorized} by=${data.requestedBy}`);
  }

  async function rejectUser(reqId, data, uid) {
    const user = await getUserOrNull(uid);
    const targetIsAdmin = await isAdminUid(uid);
    const check = checkRejectTarget(user, { requestedBy: data.requestedBy, targetIsAdmin, allowlist });
    if (!check.ok) {
      log.warn(`[admin_requests] REJECT_USER REFUSED reqId=${reqId} uid=${uid} reason=${check.reason}`);
      return;
    }
    if (user) await auth.deleteUser(uid);
    await db.ref(`signup_requests/${uid}`).remove();
    log.log(`[admin_requests] REJECT_USER ok uid=${uid} email=${user && user.email} by=${data.requestedBy} alreadyGone=${!user}`);
  }

  async function handle(snapshot) {
    const reqId = snapshot.key;
    const data = snapshot.val();

    // admins/{requestedBy} and user_access/{requestedBy}: Admin SDK only. Transient read failure -> leave the request for a retry.
    let isAdmin = false;
    let isUserManager = false;
    if (data && isSafeKey(data.requestedBy)) {
      try {
        isAdmin = await isAdminUid(data.requestedBy);
        isUserManager = (await db.ref(`user_access/${data.requestedBy}/userManager`).once('value')).val() === true;
      } catch (error) {
        log.error(`access of ${data.requestedBy} could not be read, request ${reqId} not processed: ${error.message}`);
        return;
      }
    }

    const verdict = validateAdminRequest(data, isAdmin, isUserManager);
    if (!verdict.ok) {
      log.warn(
        `[admin_requests] REJECTED reqId=${reqId} requestedBy=${data && data.requestedBy} ` +
        `action=${data && data.action} table=${data && data.table} reason=${verdict.reason}`
      );
      if (reqId) await drop(reqId);
      return;
    }

    // Active-active: only the pod that wins pending -> processing:{POD} may apply the request.
    let won = false;
    try { won = await claimRequest(requestsRef.child(reqId), pod); }
    catch (e) { log.error(`[admin_requests] claim failed reqId=${reqId}: ${e.message}`); return; }
    if (!won) { log.log(`[admin_requests] ${reqId} claimed by another pod, skipping`); return; }

    try {
      const { action } = verdict;
      if (action === 'APPROVE_USER') {
        await approveUser(reqId, data, verdict);
      } else if (action === 'REJECT_USER') {
        await rejectUser(reqId, data, verdict.uid);
      } else if (action === 'SET_USER_ACCESS') {
        await setUserAccess(reqId, data, verdict, isAdmin);
      } else if (action === 'UPDATE_RECORD') {
        const { table, recordKey, newData } = verdict;
        if (Object.keys(newData).length > 0) {
          await db.ref().update(buildUpdatePaths({ table, recordKey, newData }));
          log.log(`Updated: ${table}/${recordKey} (requestedBy=${data.requestedBy})`);
        } else {
          log.log(`Nothing to update (only uid sent?): ${table}/${recordKey}`);
        }
      } else if (action === 'DELETE_RECORD') {
        await db.ref().update(buildDeletePaths(verdict));
        log.log(`Deleted: ${verdict.table}/${verdict.recordKey} (requestedBy=${data.requestedBy})`);
      }
      await drop(reqId);
    } catch (error) {
      // Left as processing:{POD}. Not retried automatically (see report: stuck-request risk).
      log.error(`[admin_requests] error while processing ${reqId} (status stays processing:${pod}):`, error);
    }
  }

  return { handle };
}

module.exports = { createAdminRequestHandler };
