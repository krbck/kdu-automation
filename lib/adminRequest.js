// Pure validation for admin_requests entries (no Firebase access, unit-testable).
// The handler in index.js reads admins/{requestedBy} with the Admin SDK and passes the
// result in as `isAdmin`. Nothing here touches the database.

const ALLOWED_TABLES = Object.freeze([
  'tasks',
  'orders',
  'clients',
  'inventory',
  'products',
  'users',
  'user_access',
]);

const RECORD_ACTIONS = Object.freeze(['UPDATE_RECORD', 'DELETE_RECORD']);
// These carry `uid` (a Firebase Auth uid) instead of table/recordKey.
const USER_ACTIONS = Object.freeze(['APPROVE_USER', 'REJECT_USER']);
const ALLOWED_ACTIONS = Object.freeze([...RECORD_ACTIONS, ...USER_ACTIONS]);

// No '/', '.', '$', '#', '[', ']' - cannot form a path, a multi-path update key or a reserved key.
const SAFE_KEY_RE = /^[A-Za-z0-9_-]{1,128}$/;

const isSafeKey = (value) => typeof value === 'string' && SAFE_KEY_RE.test(value);

const reject = (reason) => ({ ok: false, reason });

/**
 * @param {*} data     raw admin_requests/{reqId} value
 * @param {boolean} isAdmin  truthy value of admins/{data.requestedBy} (looked up by the caller)
 * @returns {{ok:false, reason:string} | {ok:true, action:string, table:string, recordKey:string, newData?:object}
 *           | {ok:true, action:'APPROVE_USER'|'REJECT_USER', uid:string}}
 *   On success `newData` is a sanitised copy (uid fields removed) for UPDATE_RECORD.
 */
function validateAdminRequest(data, isAdmin) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return reject('request is not an object');
  }
  if (typeof data.requestedBy !== 'string' || data.requestedBy.length === 0) {
    return reject('requestedBy missing');
  }
  if (!isAdmin) {
    return reject('requester is not an admin');
  }
  if (typeof data.action !== 'string' || !ALLOWED_ACTIONS.includes(data.action)) {
    return reject('unsupported action');
  }
  if (USER_ACTIONS.includes(data.action)) {
    if (!isSafeKey(data.uid)) return reject('uid is not a safe key');
    return { ok: true, action: data.action, uid: data.uid };
  }
  if (typeof data.table !== 'string' || !ALLOWED_TABLES.includes(data.table)) {
    return reject('table not allowed');
  }
  if (!isSafeKey(data.recordKey)) {
    return reject('recordKey is not a safe key');
  }

  if (data.action === 'DELETE_RECORD') {
    return { ok: true, action: data.action, table: data.table, recordKey: data.recordKey };
  }

  // UPDATE_RECORD
  const newData = data.newData;
  if (!newData || typeof newData !== 'object' || Array.isArray(newData)) {
    return reject('newData must be an object');
  }
  const sanitised = {};
  for (const key of Object.keys(newData)) {
    // update() treats 'a/b' keys as multi-path writes, so every key must be flat and safe.
    if (!isSafeKey(key)) {
      return reject(`newData key is not a safe key: ${JSON.stringify(key).slice(0, 80)}`);
    }
    if (key.toLowerCase() === 'uid') continue; // uid can never be changed
    sanitised[key] = newData[key];
  }
  return { ok: true, action: data.action, table: data.table, recordKey: data.recordKey, newData: sanitised };
}

const normEmail = (e) => String(e || '').trim().toLowerCase();

/** APPROVE_USER target check. `user` = Auth UserRecord-like or null (not found). */
function checkApproveTarget(user) {
  if (!user) return { ok: false, reason: 'target user does not exist' };
  if (user.emailVerified !== true) return { ok: false, reason: 'target email is not verified' };
  return { ok: true };
}

/**
 * REJECT_USER target check (deleteUser is destructive). `user` null = already gone = idempotent ok.
 * Refuses: self, admins, allowlisted emails.
 */
function checkRejectTarget(user, { requestedBy, targetIsAdmin, allowlist = [] } = {}) {
  if (!user) return { ok: true, alreadyGone: true };
  if (user.uid === requestedBy) return { ok: false, reason: 'cannot reject yourself' };
  if (targetIsAdmin) return { ok: false, reason: 'target is an admin' };
  if (allowlist.map(normEmail).includes(normEmail(user.email))) {
    return { ok: false, reason: 'target email is allowlisted' };
  }
  return { ok: true };
}

/**
 * Multi-path update map for UPDATE_RECORD. Transition mirror: setting users/{key}.isAuthorized
 * also writes user_access/{key}/isAuthorized (only boolean values are mirrored).
 */
function buildUpdatePaths({ table, recordKey, newData }) {
  const paths = {};
  for (const [k, v] of Object.entries(newData)) paths[`${table}/${recordKey}/${k}`] = v;
  if (table === 'users' && typeof newData.isAuthorized === 'boolean') {
    paths[`user_access/${recordKey}/isAuthorized`] = newData.isAuthorized;
  }
  return paths;
}

/**
 * Multi-path map for DELETE_RECORD (atomic). Deleting users/{key} also removes the server-managed
 * mirrors user_access/{key} and app_versions/{key}.
 */
function buildDeletePaths({ table, recordKey }) {
  const paths = { [`${table}/${recordKey}`]: null };
  if (table === 'users') {
    paths[`user_access/${recordKey}`] = null;
    paths[`app_versions/${recordKey}`] = null;
  }
  return paths;
}

module.exports = {
  validateAdminRequest, checkApproveTarget, checkRejectTarget, buildUpdatePaths, buildDeletePaths,
  ALLOWED_TABLES, ALLOWED_ACTIONS, RECORD_ACTIONS, USER_ACTIONS, SAFE_KEY_RE, isSafeKey,
};
