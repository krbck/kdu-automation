#!/usr/bin/env node
// Generates database.rules.json (RTDB rules v1, transitional) AND storage.rules (Cloud Storage)
// from the definition below; both share rules/allowlist.json, the single source of the allowlist.
// RTDB rules have no functions/variables, so the long kdu() predicate would otherwise be
// pasted into every node by hand. Edit THIS file (and rules/allowlist.json), run
// `npm run rules:build`, commit all of them.
//
// v1 is transitional: access = verified email AND (custom claim kdu === true OR legacy
// email allowlist). Once every user carries the claim, empty allowlist.json (v2).
// There is deliberately NO root-level .read/.write: RTDB grants cascade and cannot be
// revoked on a child, so every node gets its own grant and server-only nodes stay denied.
const fs = require('node:fs');
const path = require('node:path');

// Copy of the allowlist in the previous (root-level) rules, one email per entry.
const ALLOWLIST = require('./allowlist.json');

// ANONYMOUS USERS EXIST (the passwordless web login signs in anonymously first), so a bare
// `auth != null` must NEVER grant anything: every rule that needs a signed-in user also requires a
// non-anonymous sign-in provider (password, custom, ...). Real ID tokens always carry
// firebase.sign_in_provider; a token without it is denied (fail closed). The ONLY thing an anonymous
// token may touch is its own login_requests/{anonUid} node (see below).
const NOT_ANON = "auth.token.firebase.sign_in_provider !== 'anonymous'";
const ANON = "auth != null && auth.uid === $anonUid && auth.token.firebase.sign_in_provider === 'anonymous'";

const emailMatch = ALLOWLIST.map((e) => `auth.token.email === '${e}'`).join(' || ');
const KDU =
  `auth != null && ${NOT_ANON} && auth.token.email_verified === true && ` +
  `(auth.token.kdu === true${emailMatch ? ' || ' + emailMatch : ''})`;
const IS_ADMIN = `auth != null && ${NOT_ANON} && root.child('admins/' + auth.uid).val() === true`;
// Limited role: approves/rejects sign-ups and sets isAuthorized (enforced by the server), nothing else.
const IS_USER_MANAGER = `${KDU} && root.child('user_access/' + auth.uid + '/userManager').val() === true`;
const HEARTBEAT = "root.child('system/notifier/heartbeat')";

// Business nodes used by the mobile app and/or kdu-automation: kdu() may read and write.
const businessNodes = ['clients', 'products', 'inventory', 'inventory_config', 'orders', 'memories'];

const rules = {
  // no ".read" / ".write" at root
  tasks: {
    '.read': KDU,
    '.write': KDU,
    '.indexOn': ['processed', 'status'],
  },
};
for (const node of businessNodes) rules[node] = { '.read': KDU, '.write': KDU };

// users: kdu() reads the whole node (the app lists all users); only the owner writes their own
// record. Admin edits of other users go through admin_requests (server executes them).
// isAuthorized is frozen for clients: validate runs for parent writes too (set/update of
// users/{uid} or users, multi-path), so changing or adding it is rejected; deleting it is
// allowed (it can only lower the user's own rights). Note a `set(users/{uid}, {email, uid})`
// therefore wipes isAuthorized/appVersion, which is accepted.
rules.users = {
  '.read': KDU,
  $uid: {
    '.write': `(${KDU}) && auth.uid === $uid`,
    isAuthorized: { '.validate': 'newData.val() === data.val() || !newData.exists()' },
  },
};

// Server-managed authorization flag (written by Admin SDK / console only).
rules.user_access = {
  '.read': KDU,
  $uid: {
    '.write': false,
    '.validate': "newData.hasChildren(['isAuthorized'])",
    isAuthorized: { '.validate': 'newData.isBoolean()' },
    userManager: { '.validate': 'newData.isBoolean()' },
    $other: { '.validate': false },
  },
};

// App version reported by each client for its own uid.
rules.app_versions = {
  '.read': KDU,
  $uid: {
    '.write': `(${KDU}) && auth.uid === $uid`,
    '.validate': "newData.hasChildren(['version', 'updatedAt'])",
    version: { '.validate': 'newData.isString() && newData.val().length <= 32' },
    updatedAt: { '.validate': 'newData.val() === now' },
    $other: { '.validate': false },
  },
};

// Written only by the server (Admin SDK bypasses rules) or the console.
rules.admins = { '.read': KDU, '.write': false };

// Clients may only create requests for themselves; the server validates and executes them.
rules.admin_requests = {
  '.indexOn': ['status'],
  $reqId: {
    '.write': `(${KDU}) && !data.exists() && newData.exists()`,
    // Two shapes. Record actions: table + recordKey (no uid). User actions: uid only
    // (no table/recordKey/newData), plus isAuthorized (approve/set) and userManager (set). The server whitelists tables (lib/adminRequest.js).
    '.validate':
      "newData.hasChildren(['action', 'requestedBy', 'status', 'timestamp'])" +
      " && newData.child('requestedBy').val() === auth.uid" +
      " && newData.child('status').val() === 'pending'" +
      " && (" +
      "((newData.child('action').val() === 'UPDATE_RECORD' || newData.child('action').val() === 'DELETE_RECORD')" +
      " && newData.hasChildren(['table', 'recordKey']) && !newData.hasChild('uid') && !newData.hasChild('isAuthorized') && !newData.hasChild('userManager'))" +
      " || ((newData.child('action').val() === 'APPROVE_USER' || newData.child('action').val() === 'REJECT_USER' || newData.child('action').val() === 'SET_USER_ACCESS')" +
      " && newData.hasChild('uid') && !newData.hasChild('table') && !newData.hasChild('recordKey') && !newData.hasChild('newData')" +
      " && (newData.child('action').val() !== 'REJECT_USER' || !newData.hasChild('isAuthorized'))" +
      " && (newData.child('action').val() === 'SET_USER_ACCESS' || !newData.hasChild('userManager'))" +
      " && (newData.child('action').val() !== 'SET_USER_ACCESS' || newData.hasChild('isAuthorized') || newData.hasChild('userManager')))" +
      ")",
    action: { '.validate': "newData.isString() && (newData.val() === 'UPDATE_RECORD' || newData.val() === 'DELETE_RECORD' || newData.val() === 'APPROVE_USER' || newData.val() === 'REJECT_USER' || newData.val() === 'SET_USER_ACCESS')" },
    isAuthorized: { '.validate': 'newData.isBoolean()' },
    userManager: { '.validate': 'newData.isBoolean()' },
    table: { '.validate': 'newData.isString() && newData.val().length >= 1 && newData.val().length <= 64' },
    recordKey: { '.validate': 'newData.isString() && newData.val().length >= 1 && newData.val().length <= 128' },
    uid: { '.validate': "newData.isString() && newData.val().length >= 1 && newData.val().length <= 128 && newData.val().matches(/^[A-Za-z0-9_-]+$/)" },
    newData: { '.validate': 'newData.hasChildren()' },
    requestedBy: { '.validate': 'newData.isString() && newData.val() === auth.uid' },
    status: { '.validate': "newData.val() === 'pending'" },
    timestamp: { '.validate': 'newData.isNumber()' },
    $other: { '.validate': false },
  },
};

// Server-only state.
rules.notify_state = { '.read': false, '.write': false };
rules.system = {
  '.read': false,
  '.write': false,
  notifier: { heartbeat: { '.read': KDU } },
  notify_fallback: {
    key: { '.read': `(${KDU}) && ${HEARTBEAT}.val() < now - 180000` },
  },
};

// Client-side fallback notification log: create-only, attributable, server-timestamped.
rules.notify_fallback_log = {
  '.read': KDU,
  $taskId: {
    $eventId: {
      '.write': `(${KDU}) && !data.exists() && newData.exists()`,
      '.validate':
        "newData.hasChildren(['sentAt', 'by'])" +
        " && newData.child('sentAt').val() === now" +
        " && newData.child('by').val() === auth.uid",
      sentAt: { '.validate': 'newData.val() === now' },
      by: { '.validate': 'newData.isString() && newData.val() === auth.uid' },
      $other: { '.validate': false },
    },
  },
};

// Pending users (no claim yet) may register exactly once, for their own uid only.
rules.signup_requests = {
  '.read': `(${IS_ADMIN}) || (${IS_USER_MANAGER})`,
  $uid: {
    '.write': `auth != null && ${NOT_ANON} && auth.uid === $uid && !data.exists() && newData.exists()`,
    '.validate': "newData.hasChildren(['email', 'displayName', 'createdAt'])",
    email: { '.validate': 'newData.isString() && newData.val() === auth.token.email' },
    displayName: { '.validate': 'newData.isString() && newData.val().length <= 64' },
    createdAt: { '.validate': 'newData.val() === now' },
    $other: { '.validate': false },
  },
};

// Device trust and the claims refresh signal live OUTSIDE users/ on purpose: users/ is
// client-writable and a parent grant cannot be revoked on a child.
rules.devices = {
  $uid: {
    '.read': `auth != null && ${NOT_ANON} && auth.uid === $uid`,
    '.write': false,
  },
};
rules.claims_sync = {
  $uid: {
    '.read': `auth != null && ${NOT_ANON} && auth.uid === $uid`,
    '.write': false,
  },
};

// Owner creates the request once, may later submit an `attempt` code; `status` is server-only.
const OWNER = `auth != null && ${NOT_ANON} && auth.uid === $uid`;
rules.device_requests = {
  $uid: {
    '.read': OWNER,
    $deviceId: {
      '.write': `${OWNER} && !data.exists() && newData.exists()`,
      '.validate': "$deviceId.length <= 128 && newData.hasChildren(['createdAt', 'label', 'ua'])",
      createdAt: { '.validate': 'newData.val() === now' },
      label: { '.validate': 'newData.isString() && newData.val().length <= 64' },
      ua: { '.validate': 'newData.isString() && newData.val().length <= 256' },
      attempt: {
        '.write': `${OWNER} && data.parent().exists()`,
        '.validate': 'newData.isString() && newData.val().matches(/^[0-9]{6}$/)',
      },
      status: { '.validate': false },
      retryAt: { '.validate': false }, // server-only: end of the hourly code limit (rate_limited)
      $other: { '.validate': false },
    },
  },
};

// (RTDB regexes have no \\s: the email pattern is a conservative lower-case whitelist; the server re-validates.)
// Passwordless web login (lib/loginOtpService.js). The browser signs in ANONYMOUSLY, writes
// login_requests/{anonUid} = {email, deviceId, label, ua, createdAt}; the server answers with
// status/attemptsLeft/message/statusAt, the client submits `attempt`, and on success the server writes
// {status:'verified', token:<custom token>, statusAt} in ONE update. The client reads the token, DELETES
// the node (still anonymous) and calls signInWithCustomToken. Only the owning anonymous uid can read
// the node (the token lives in it). Clients may only CREATE or DELETE the node (never update it) and can
// never write status/token/attemptsLeft/message/statusAt (everything not listed is rejected by $other).
rules.login_requests = {
  $anonUid: {
    '.read': ANON,
    '.write': `${ANON} && ((!data.exists() && newData.exists()) || (data.exists() && !newData.exists()))`,
    '.validate': "newData.hasChildren(['email', 'deviceId', 'label', 'ua', 'createdAt'])",
    email: {
      '.validate':
        'newData.isString() && newData.val().length >= 3 && newData.val().length <= 254' +
        ' && newData.val() === newData.val().toLowerCase()' +
        " && newData.val().matches(/^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}$/)",
    },
    deviceId: { '.validate': 'newData.isString() && newData.val().length >= 1 && newData.val().length <= 128 && newData.val().matches(/^[A-Za-z0-9_-]+$/)' },
    label: { '.validate': 'newData.isString() && newData.val().length <= 64' },
    ua: { '.validate': 'newData.isString() && newData.val().length <= 256' },
    createdAt: { '.validate': 'newData.val() === now' },
    // The code can only be submitted while the server says 'sent'.
    attempt: {
      '.write': `${ANON} && data.parent().child('status').val() === 'sent'`,
      '.validate': 'newData.isString() && newData.val().matches(/^[0-9]{6}$/)',
    },
    status: { '.validate': false },
    token: { '.validate': false },
    attemptsLeft: { '.validate': false },
    message: { '.validate': false },
    statusAt: { '.validate': false },
    retryAt: { '.validate': false }, // server-only: end of a rate limit / lock (the client keeps no lock state)
    $other: { '.validate': false },
  },
};

const out = JSON.stringify({ rules }, null, 2) + '\n';

// ---- Cloud Storage rules (storage.rules) ---------------------------------------------------
// Same access model as RTDB: non-anonymous sign-in AND verified email AND (claim kdu === true OR transitional allowlist).
// Path inventory (clients only; the server/Admin SDK never touches Storage and bypasses rules):
//   tasks/{id}     mobile (Home) + web: upload photo, read via download URL; never deleted
//   orders/{id}    mobile (Orders): upload, read; never deleted
//   products/{f}   mobile (Products): upload {barcode}_{ts}.jpg, read; never deleted
//   users/{f}      avatars users/{emailLocalPart}.png: clients only READ (managed by hand/console)
// Uploads use `allow create` only (no update/delete): every client path is unique (Date.now()), so
// existing objects cannot be overwritten or removed by clients. NOTE: the Storage emulator does not
// distinguish create from update (and reports a non-null `resource` for new objects), so the
// no-overwrite part is NOT covered by test/rules/storage.test.js; it relies on production semantics.
// Mobile uploads blobs WITHOUT an explicit contentType, so about half of them reach Storage as
// application/octet-stream (verified on the live bucket); that type is accepted next to image/*
// until the app passes { contentType: 'image/jpeg' } to uploadBytes.
const storageEmails = ALLOWLIST.map((e) => `'${e}'`).join(', ');
const storageOut = `rules_version = '2';
// GENERATED by rules/build.js from rules/allowlist.json: do not edit by hand (npm run rules:build).
service firebase.storage {
  match /b/{bucket}/o {

    // Same predicate as the RTDB rules: non-anonymous AND verified email AND (kdu claim OR legacy allowlist).
    function kdu() {
      return request.auth != null
        && request.auth.token.firebase.sign_in_provider != 'anonymous'
        && request.auth.token.email_verified == true
        && (request.auth.token.kdu == true${storageEmails ? `
          || request.auth.token.email in [${storageEmails}]` : ''});
    }

    // Client uploads (only create, no update/delete): < 10 MB, an image (or application/octet-stream: older mobile builds upload blobs without contentType).
    function validUpload() {
      return request.resource.size < 10 * 1024 * 1024
        && (request.resource.contentType.matches('image/.*')
          || request.resource.contentType == 'application/octet-stream');
    }

    match /tasks/{id} {
      allow read: if kdu();
      allow create: if kdu() && validUpload();
    }

    match /orders/{id} {
      allow read: if kdu();
      allow create: if kdu() && validUpload();
    }

    match /products/{file} {
      allow read: if kdu();
      allow create: if kdu() && validUpload();
    }

    // Avatars: read-only for clients (written with the Admin SDK / console only).
    match /users/{file} {
      allow read: if kdu();
    }

    // Everything else (including the console-created "folder" placeholders): denied.
    match /{allPaths=**} {
      allow read, write: if false;
    }
  }
}
`;

if (require.main === module) {
  const targets = [
    [path.join(__dirname, '..', 'database.rules.json'), out],
    [path.join(__dirname, '..', 'storage.rules'), storageOut],
  ];
  if (process.argv.includes('--check')) {
    let stale = false;
    for (const [file, content] of targets) {
      const current = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
      if (current !== content) {
        console.error(`${path.basename(file)} is out of date: run \`npm run rules:build\``);
        stale = true;
      } else {
        console.log(`${path.basename(file)} is up to date`);
      }
    }
    if (stale) process.exit(1);
  } else {
    for (const [file, content] of targets) {
      fs.writeFileSync(file, content);
      console.log('wrote', file);
    }
  }
}
module.exports = { out, storageOut };
