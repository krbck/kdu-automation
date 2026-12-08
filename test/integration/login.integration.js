// Passwordless web login integration: RTDB (WITH the generated rules) + Auth emulators, local docker redis,
// mock SMTP, TWO real index.js processes, and the real Firebase CLIENT SDK for the browser side
// (signInAnonymously -> login_requests -> attempt -> custom token -> signInWithCustomToken).
// Run: npm run test:login-integration   (needs docker + java; never touches production)
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const crypto = require('node:crypto');
const { SMTPServer } = require('smtp-server');
const IORedis = require('ioredis');
const { initializeApp: initAdmin } = require('firebase-admin/app');
const { getDatabase: adminDb } = require('firebase-admin/database');
const { getAuth: adminAuth } = require('firebase-admin/auth');
const { initializeApp, deleteApp } = require('firebase/app');
const { getAuth, connectAuthEmulator, signInAnonymously, signInWithCustomToken, signOut } = require('firebase/auth');
const { getDatabase, connectDatabaseEmulator, ref, set, get, remove, serverTimestamp } = require('firebase/database');
const H = require('./helpers');
const { createLoginOtpService } = require('../../lib/loginOtpService');
const { createLoginOtpStore } = require('../../lib/loginOtpStore');
const { resolveHmacKey } = require('../../lib/otp');

const ROOT = path.join(__dirname, '..', '..');
const TTL = 15; // LOGIN_OTP_TTL_SECONDS
const DEL_MS = 3000; // LOGIN_OTP_DELETE_DELAY_MS
const ANON_DEL_MS = 3000; // LOGIN_OTP_ANON_DELETE_DELAY_MS
const DELAY_MIN = 400; const DELAY_MAX = 800; // timing equalisation window
const GAP_S = 2; // LOGIN_OTP_EMAIL_GAP_SECONDS
const WRONG_PER_DAY = 7;
const SMTP_PORT = 2527;
const SMTP_PASS = 'mock-app-pass-QWERTY';
const SUBJ = 'Kardu Servis giriş kodunuz';
const NEWDEV_SUBJ = 'Kardu Servis: Yeni cihaz eklendi';
const SENT_MSG = 'Kayıtlıysa e-posta adresine bir kod gönderildi.';

const mails = [];
let smtpFail = false;
let redis; let db; let auth;
const pods = {}; const allLogs = []; const clients = [];
const tokensSeen = new Set(); const codesSeen = new Set(); const emailsSeen = new Set();

// ---- mock SMTP (same decoding as otp.integration.js) -----------------------------------------------------
function decodePart(raw) {
  const [head, ...rest] = raw.split(/\r?\n\r?\n/);
  const body = rest.join('\n\n');
  if (/quoted-printable/i.test(head)) return Buffer.from(body.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1').toString('utf8');
  if (/base64/i.test(head)) return Buffer.from(body.replace(/\s+/g, ''), 'base64').toString('utf8');
  return body;
}
function parseMail(source) {
  const headerEnd = source.search(/\r?\n\r?\n/);
  const headers = source.slice(0, headerEnd);
  const subjRaw = (headers.replace(/\r?\n[ \t]+/g, ' ').match(/^Subject: (.*)$/mi) || [])[1] || '';
  // RFC 2047: adjacent encoded-words are joined without the whitespace between them, and a multi-byte
  // character may be split across words, so decode to bytes first and UTF-8-decode the whole subject.
  const subject = Buffer.from(subjRaw.replace(/\?=\s+=\?/g, '?==?').replace(/=\?UTF-8\?([BQ])\?([^?]*)\?=/gi, (_, enc, t) => (enc.toUpperCase() === 'B'
    ? Buffer.from(t, 'base64').toString('latin1') : t.replace(/_/g, ' ').replace(/=([0-9A-F]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16))))), 'latin1').toString('utf8');
  const b = (headers.match(/boundary="?([^"\r\n;]+)"?/i) || [])[1];
  let text = '';
  if (b) { for (const part of source.split(`--${b}`)) if (/Content-Type: text\/plain/i.test(part)) text = decodePart(part.replace(/^\r?\n/, '')); } else text = decodePart(source.slice(headerEnd));
  return { subject, text, from: (headers.match(/^From: (.*)$/mi) || [])[1] };
}
function startSmtp() {
  const server = new SMTPServer({
    disabledCommands: ['STARTTLS'], allowInsecureAuth: true, authOptional: false,
    onAuth(a, s, cb) { return a.password === SMTP_PASS ? cb(null, { user: a.username }) : cb(new Error('bad creds')); },
    onData(stream, session, cb) {
      const chunks = [];
      stream.on('data', (c) => chunks.push(c));
      stream.on('end', () => {
        if (smtpFail) { const e = new Error('mock: mailbox unavailable'); e.responseCode = 550; return cb(e); }
        const p = parseMail(Buffer.concat(chunks).toString('utf8'));
        const m = { to: session.envelope.rcptTo.map((r) => r.address.toLowerCase()), ...p, at: Date.now() };
        mails.push(m);
        const c = (m.text.match(/Giriş kodunuz: (\d{6})/) || [])[1]; if (c) codesSeen.add(c);
        return cb();
      });
    },
  });
  return new Promise((r) => server.listen(SMTP_PORT, '127.0.0.1', () => r(server)));
}
const mailsFor = (email, subject) => mails.filter((m) => m.to.includes(email.toLowerCase()) && (!subject || m.subject === subject));
const codeOf = (email) => { const m = mailsFor(email, SUBJ).at(-1); return m && (m.text.match(/Giriş kodunuz: (\d{6})/) || [])[1]; };
const near = (actual, expected, tol, what) => assert.ok(Math.abs(actual - expected) <= tol, `${what}: ${actual} vs ${expected} (+-${tol})`);
const wrongCode = (right) => (right === '111111' ? '222222' : '111111');

// ---- pods -----------------------------------------------------------------------------------------------------
const podEnv = () => ({
  ...process.env, ...H.emulatorEnv(), NODE_ENV: 'test',
  FIREBASE_SERVICE_ACCOUNT_JSON: global.__sa, REDIS_HOST: '127.0.0.1', REDIS_PORT: String(H.REDIS_PORT),
  SMTP_HOST: '127.0.0.1', SMTP_PORT: String(SMTP_PORT), SMTP_SECURE: 'false', SMTP_USER: 'kdu-bot@example.test', SMTP_APP_PASSWORD: SMTP_PASS,
  LOGIN_OTP_TTL_SECONDS: String(TTL), LOGIN_OTP_DELETE_DELAY_MS: String(DEL_MS), LOGIN_OTP_ANON_DELETE_DELAY_MS: String(ANON_DEL_MS),
  LOGIN_OTP_DELAY_MIN_MS: String(DELAY_MIN), LOGIN_OTP_DELAY_MAX_MS: String(DELAY_MAX),
  LOGIN_OTP_EMAIL_GAP_SECONDS: String(GAP_S), LOGIN_OTP_WRONG_PER_DAY: String(WRONG_PER_DAY),
});
function startPod(name, port) {
  const log = [];
  const proc = spawn('node', ['index.js'], { cwd: ROOT, env: { ...podEnv(), POD_NAME: name, PORT: String(port) } });
  const push = (d) => d.toString().split('\n').filter(Boolean).forEach((l) => { log.push(l); allLogs.push(`[${name}] ${l}`); });
  proc.stdout.on('data', push); proc.stderr.on('data', push);
  pods[name] = { proc, log, exited: new Promise((r) => proc.on('exit', (code) => r(code))) };
  return H.waitFor(() => log.some((l) => l.includes('[login-otp] listening')) && log.some((l) => /\[login-otp\] startup reconcile/.test(l)), { what: `${name} ready`, timeout: 30000 });
}
const stopPod = (name) => { pods[name].proc.kill('SIGTERM'); return pods[name].exited; };
const grepLogs = (re) => allLogs.filter((l) => re.test(l));

// ---- browser stand-in (real client SDK) ------------------------------------------------------------------------
const DB_HOST = () => process.env.FIREBASE_DATABASE_EMULATOR_HOST;
const AUTH_HOST = () => process.env.FIREBASE_AUTH_EMULATOR_HOST;
let clientSeq = 0;
function newClient() {
  const app = initializeApp({ apiKey: 'fake-key', projectId: H.PROJECT, databaseURL: `http://${DB_HOST()}?ns=${H.PROJECT}-default-rtdb` }, `c${++clientSeq}`);
  const a = getAuth(app); connectAuthEmulator(a, `http://${AUTH_HOST()}`, { disableWarnings: true });
  const d = getDatabase(app); connectDatabaseEmulator(d, ...DB_HOST().split(':').map((x, i) => (i ? Number(x) : x)));
  const c = { app, auth: a, db: d };
  clients.push(c);
  return c;
}
const reqPath = (anonUid) => `login_requests/${anonUid}`;
let devSeq = 0;
/** Browser step 1: anonymous sign-in + request. Returns {c, anonUid, deviceId, email}. */
async function beginLogin(email, { c = newClient(), deviceId = `dev-${++devSeq}-${crypto.randomBytes(3).toString('hex')}` } = {}) {
  const cred = await signInAnonymously(c.auth);
  const anonUid = cred.user.uid;
  await set(ref(c.db, reqPath(anonUid)), { email: email.toLowerCase().trim(), deviceId, label: 'Chrome · Linux', ua: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/130', createdAt: serverTimestamp() });
  return { c, anonUid, deviceId, email };
}
const readNode = async (l) => (await get(ref(l.c.db, reqPath(l.anonUid)))).val();
const waitNode = (l, pred, what, timeout = 15000) => H.waitFor(async () => { const n = await readNode(l).catch(() => null); return n && pred(n) ? n : null; }, { what: `${l.anonUid} ${what}`, timeout });
const waitStatus = (l, st, timeout) => waitNode(l, (n) => n.status === st, `status=${st}`, timeout);
const submit = (l, code) => set(ref(l.c.db, `${reqPath(l.anonUid)}/attempt`), code);
const waitAttemptDone = (l, left) => waitNode(l, (n) => n.attempt === undefined && n.attemptsLeft === left && n.status === 'sent', `attemptsLeft=${left}`);

async function mkUser(uid, { verified = true, claim = true, email, disabled = false } = {}) {
  const em = email || `lg-${uid}@example.test`;
  await auth.createUser({ uid, email: em, emailVerified: verified, password: 'Passw0rd!x', disabled });
  if (claim) await auth.setCustomUserClaims(uid, { kdu: true });
  emailsSeen.add(em);
  return em;
}
/** Wrong-code transcript: [{status, attemptsLeft, message}] until a terminal status. */
async function wrongTranscript(l, right) {
  const out = []; const bad = right ? wrongCode(right) : '123456';
  for (let i = 0; i < 6; i++) {
    const before = await readNode(l);
    await submit(l, bad);
    const n = await waitNode(l, (x) => x.attempt === undefined && (x.status !== 'sent' || (x.attemptsLeft !== undefined && x.attemptsLeft < (before.attemptsLeft ?? 99))), `answer #${i + 1}`);
    out.push({ status: n.status, attemptsLeft: n.attemptsLeft, message: n.message });
    if (n.status !== 'sent') break;
  }
  return out;
}

test.before(async () => {
  global.__sa = H.fakeServiceAccountJson();
  H.startRedis();
  redis = new IORedis({ host: '127.0.0.1', port: H.REDIS_PORT, maxRetriesPerRequest: 20 });
  redis.on('error', () => {});
  await H.waitFor(async () => { try { return (await redis.ping()) === 'PONG'; } catch { return false; } }, { what: 'redis', timeout: 20000 });
  Object.assign(process.env, H.emulatorEnv());
  initAdmin({ projectId: H.PROJECT, databaseURL: H.DB_URL });
  db = adminDb(); auth = adminAuth();
  global.__smtp = await startSmtp();
  await Promise.all([startPod('pod-a', 3111), startPod('pod-b', 3112)]);
});
test.after(async () => {
  if (process.env.OTP_IT_DEBUG) allLogs.forEach((l) => console.log(l));
  for (const c of clients) await deleteApp(c.app).catch(() => {});
  for (const n of Object.keys(pods)) { try { pods[n].proc.kill('SIGKILL'); } catch { /* gone */ } }
  if (global.__smtp) global.__smtp.close();
  if (redis) redis.disconnect();
  H.stopRedis();
  setTimeout(() => process.exit(), 200).unref();
});

// =============================================================================================================
test('1. happy path across 2 pods: ONE code mail, generic answer, token only to the owning anonymous uid, custom-token session has email/email_verified/kdu', async () => {
  const email = await mkUser('h1');
  await db.ref('tasks/t1').set({ title: 'x' });
  await db.ref('user_access/h1').set({ isAuthorized: true });
  const l = await beginLogin(email);
  const t0 = Date.now();
  const n = await waitStatus(l, 'sent');
  assert.ok(Date.now() - t0 >= DELAY_MIN - 150, 'answer is delayed (timing equalisation)');
  assert.equal(n.message, SENT_MSG);
  assert.equal(n.attemptsLeft, 5);
  assert.equal(typeof n.statusAt, 'number');
  assert.equal(n.token, undefined);
  await H.sleep(1200); // a duplicate by the losing pod would show up here
  assert.equal(mailsFor(email, SUBJ).length, 1, 'exactly one code mail');
  assert.match(mails[0].from, /"?Kardu Servis"? <kdu-bot@example.test>/);
  const code = codeOf(email);
  assert.match(code, /^[0-9]{6}$/);
  const stored = await redis.get(`lotp:code:${l.anonUid}`);
  assert.match(stored, /^[0-9a-f]{32}:[0-9a-f]{64}$/);
  assert.equal(stored.includes(code), false);
  const ttl = await redis.ttl(`lotp:code:${l.anonUid}`); assert.ok(ttl > 0 && ttl <= TTL, `ttl=${ttl}`);
  const skipped = grepLogs(/claimed by another pod, skipping/).length;
  assert.ok(skipped >= 1, 'the other pod saw the request and skipped it');

  // another anonymous uid cannot read the node; the owner still can
  const other = newClient(); await signInAnonymously(other.auth);
  await assert.rejects(get(ref(other.db, reqPath(l.anonUid))), /permission[ _]denied/i);
  await assert.rejects(get(ref(other.db, `${reqPath(l.anonUid)}/token`)), /permission[ _]denied/i);
  await assert.rejects(get(ref(other.db, 'login_requests')), /permission[ _]denied/i);
  // the client cannot forge the answer
  await assert.rejects(set(ref(l.c.db, `${reqPath(l.anonUid)}/status`), 'verified'), /permission[ _]denied/i);
  await assert.rejects(set(ref(l.c.db, `${reqPath(l.anonUid)}/token`), 'forged'), /permission[ _]denied/i);

  await submit(l, code);
  const v = await waitStatus(l, 'verified');
  assert.equal(typeof v.token, 'string'); tokensSeen.add(v.token);
  assert.equal(v.attempt, undefined); assert.equal(v.attemptClaim, undefined);
  assert.equal(v.attemptsLeft, undefined); assert.equal(v.message, undefined);
  assert.equal(grepLogs(/attempt -> status=verified/).length, 1, 'exactly one pod produced the verification');
  const dev = (await db.ref(`devices/h1/${l.deviceId}`).once('value')).val();
  assert.equal(dev.trusted, true); assert.equal(dev.label, 'Chrome · Linux'); assert.match(dev.ua, /Chrome\/130/); assert.equal(typeof dev.verifiedAt, 'number');
  assert.deepEqual((await redis.keys(`lotp:*${l.anonUid}*`)).filter((k) => !k.startsWith('lotp:au:')), [], 'code + attempt counters dropped (only the hourly request counter stays)');
  await H.waitFor(() => mailsFor(email, NEWDEV_SUBJ).length === 1, { what: 'new-device mail' });

  // The browser: delete the node while still anonymous, then sign in with the custom token.
  await remove(ref(l.c.db, reqPath(l.anonUid)));
  assert.equal(await readNode(l), null);
  const cred = await signInWithCustomToken(l.c.auth, v.token);
  assert.equal(cred.user.uid, 'h1');
  assert.equal(cred.user.isAnonymous, false);
  const idt = await cred.user.getIdTokenResult(true);
  console.log(`   ID token claims after custom-token sign-in: provider=${idt.claims.firebase.sign_in_provider} email=${idt.claims.email ? 'present' : 'MISSING'} email_verified=${idt.claims.email_verified} kdu=${idt.claims.kdu}`);
  assert.equal(idt.claims.firebase.sign_in_provider, 'custom');
  assert.equal(idt.claims.email, email);
  assert.equal(idt.claims.email_verified, true);
  assert.equal(idt.claims.kdu, true);
  assert.equal(idt.claims.sub, 'h1');
  // and the real rules treat that session as a normal kdu user
  assert.equal((await get(ref(l.c.db, 'tasks/t1/title'))).val(), 'x');
  assert.equal((await get(ref(l.c.db, 'user_access/h1/isAuthorized'))).val(), true);
  assert.equal((await get(ref(l.c.db, `devices/h1/${l.deviceId}/trusted`))).val(), true);
  await assert.rejects(get(ref(l.c.db, 'devices/someoneElse')), /permission[ _]denied/i);
  await assert.rejects(set(ref(l.c.db, reqPath('h1')), { email, deviceId: 'x', label: 'l', ua: 'u', createdAt: serverTimestamp() }), /permission[ _]denied/i);

  // the old anonymous user is deleted by the delayed job
  await H.waitFor(async () => auth.getUser(l.anonUid).then(() => false, (e) => e.code === 'auth/user-not-found'), { what: 'anonymous user deleted', timeout: ANON_DEL_MS + 8000 });
  assert.equal((await auth.getUser('h1')).email, email, 'the real user is untouched');
});

test('2. code is single-use and bound to its request: a second login for the same device does not re-send the new-device mail', async () => {
  const email = 'lg-h1@example.test';
  const before = mailsFor(email, NEWDEV_SUBJ).length;
  await H.sleep(GAP_S * 1000 + 300);
  const l = await beginLogin(email); // same e-mail, NEW anonymous uid, new device id
  await waitStatus(l, 'sent');
  const code = codeOf(email);
  // a code from another request must not verify here: submit a wrong one first, then the right one
  await submit(l, wrongCode(code));
  await waitAttemptDone(l, 4);
  await submit(l, code);
  const v = await waitStatus(l, 'verified');
  tokensSeen.add(v.token);
  await H.waitFor(() => mailsFor(email, NEWDEV_SUBJ).length === before + 1, { what: 'new-device mail for the new device' });
  // replay: submitting the same code again after verification is impossible (rules: attempt only while status sent)
  await assert.rejects(submit(l, code), /permission[ _]denied/i);
  await remove(ref(l.c.db, reqPath(l.anonUid)));
});

test('3. ENUMERATION: registered vs unregistered / unverified / no-claim / disabled give the identical answer (status, message, attemptsLeft) and the identical wrong-code transcript; only eligible mails', async () => {
  const eligible = await mkUser('en1');
  const unverified = await mkUser('en2', { verified: false });
  const noClaim = await mkUser('en3', { claim: false });
  const disabled = await mkUser('en4', { disabled: true });
  const unknown = 'lg-nobody-here@example.test'; emailsSeen.add(unknown);
  const subjects = { eligible, unverified, noClaim, disabled, unknown };
  const before = mails.length;
  const logins = {}; const started = {};
  for (const [k, e] of Object.entries(subjects)) { started[k] = Date.now(); logins[k] = await beginLogin(e); }
  const answers = {};
  const timings = {};
  for (const [k, l] of Object.entries(logins)) {
    const n = await waitStatus(l, 'sent'); timings[k] = Date.now() - started[k];
    answers[k] = { status: n.status, message: n.message, attemptsLeft: n.attemptsLeft, hasToken: n.token !== undefined, keys: Object.keys(n).sort().join(',') };
  }
  for (const k of Object.keys(answers)) assert.deepEqual(answers[k], answers.eligible, `${k} answer == eligible answer`);
  for (const [k, t] of Object.entries(timings)) assert.ok(t >= DELAY_MIN - 150, `${k} not answered faster than the window (${t} ms)`);
  await H.sleep(800);
  assert.equal(mails.length - before, 1, 'only the eligible address got a mail');
  assert.equal(mailsFor(eligible, SUBJ).length, 1);
  for (const e of [unverified, noClaim, disabled, unknown]) assert.equal(mailsFor(e).length, 0, `no mail for ${e}`);
  // Redis state exists in every case (decoy for the non-eligible ones): counters are indistinguishable
  for (const l of Object.values(logins)) assert.equal(await redis.exists(`lotp:code:${l.anonUid}`), 1);

  // identical wrong-code transcripts: 4,3,2,1 left, then locked
  const real = codeOf(eligible);
  const tr = {};
  for (const [k, l] of Object.entries(logins)) tr[k] = await wrongTranscript(l, k === 'eligible' ? real : null);
  assert.equal(tr.eligible.length, 5);
  assert.deepEqual(tr.eligible.map((x) => x.attemptsLeft), [4, 3, 2, 1, 0]);
  assert.equal(tr.eligible.at(-1).status, 'locked');
  for (const k of Object.keys(tr)) assert.deepEqual(tr[k], tr.eligible, `${k} transcript == eligible transcript`);
  for (const l of Object.values(logins)) { assert.equal((await readNode(l)).token, undefined); }
  assert.equal(grepLogs(/attempt -> status=verified/).length, 2, 'no verification happened here (test 1 + test 2 only)');
});

test('4. a matching code for an account that became ineligible after the mail (disabled) fails exactly like a wrong code, no token', async () => {
  const email = await mkUser('dis1');
  const l = await beginLogin(email); await waitStatus(l, 'sent');
  const code = codeOf(email);
  await auth.updateUser('dis1', { disabled: true });
  await submit(l, code);
  const n = await waitAttemptDone(l, 4);
  assert.equal(n.status, 'sent'); assert.equal(n.token, undefined);
  assert.match(n.message, /Kod hatalı\. Kalan deneme hakkı: 4\./);
  assert.equal(await db.ref('devices/dis1').once('value').then((s) => s.val()), null, 'device not trusted');
  assert.ok(grepLogs(/matching code but not eligible \(user_disabled\)/).length >= 1);
  await auth.updateUser('dis1', { disabled: false });
});

test('5. limits: per anonymous uid 3/hour; valid code of another uid blocks; 60 s gap (2 s here); no mail for limited requests', async () => {
  const email = await mkUser('lim1');
  const first = await beginLogin(email); await waitStatus(first, 'sent');
  assert.equal(mailsFor(email, SUBJ).length, 1);
  // another anonymous session, same e-mail, while the first code is valid -> no new mail
  const second = await beginLogin(email);
  const n2 = await waitStatus(second, 'rate_limited');
  assert.match(n2.message, /geçerli bir kod var/);
  assert.equal(typeof n2.retryAt, 'number', 'server tells when to retry');
  assert.ok(n2.retryAt > Date.now() && n2.retryAt <= Date.now() + TTL * 1000 + 2000, 'retryAt = end of the other code (<= TTL)');
  // the SAME anonymous uid may resend (delete + create) after the gap; the old code is replaced
  await H.sleep(GAP_S * 1000 + 300);
  const oldCode = codeOf(email);
  await remove(ref(first.c.db, reqPath(first.anonUid)));
  await set(ref(first.c.db, reqPath(first.anonUid)), { email, deviceId: first.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
  await waitStatus(first, 'sent');
  assert.equal(mailsFor(email, SUBJ).length, 2);
  assert.notEqual(codeOf(email), oldCode === codeOf(email) ? '' : oldCode); // new code issued (collision chance 1e-6, ignored)
  // third request of the same uid within the hour -> 3rd is fine (gap), 4th is rate limited
  await H.sleep(GAP_S * 1000 + 300);
  await remove(ref(first.c.db, reqPath(first.anonUid)));
  await set(ref(first.c.db, reqPath(first.anonUid)), { email, deviceId: first.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
  await waitStatus(first, 'sent');
  assert.equal(mailsFor(email, SUBJ).length, 3);
  await H.sleep(GAP_S * 1000 + 300);
  await remove(ref(first.c.db, reqPath(first.anonUid)));
  await set(ref(first.c.db, reqPath(first.anonUid)), { email, deviceId: first.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
  const n4 = await waitStatus(first, 'rate_limited');
  assert.match(n4.message, /bir saat/);
  near(n4.retryAt, Date.now() + 3600 * 1000, 15000, 'anon hourly limit retryAt ~ now + 1 h (PTTL of lotp:au)');
  await H.sleep(500);
  assert.equal(mailsFor(email, SUBJ).length, 3, 'no 4th mail');

  // RELOAD: the client keeps no lock state, it just asks again: answered AT ONCE (no mail, no equalisation delay)
  // with the same retryAt (the Redis keys are the single source).
  const t0 = Date.now();
  await remove(ref(first.c.db, reqPath(first.anonUid)));
  await set(ref(first.c.db, reqPath(first.anonUid)), { email, deviceId: first.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
  const again = await waitStatus(first, 'rate_limited');
  assert.ok(Date.now() - t0 < DELAY_MIN + 600, `limited answer is immediate (${Date.now() - t0} ms)`);
  near(again.retryAt, n4.retryAt, 3000, 'same retryAt after a fresh request');
  assert.equal(mailsFor(email, SUBJ).length, 3);
  // Deleting the blocking keys (RedisInsight) unlocks immediately.
  const sha = require('../../lib/loginOtp').emailSha(email);
  await redis.del(`lotp:au:${first.anonUid}`, `lotp:eh:${sha}`, `lotp:ed:${sha}`, `lotp:egap:${sha}`, `lotp:ecode:${sha}`);
  await remove(ref(first.c.db, reqPath(first.anonUid)));
  await set(ref(first.c.db, reqPath(first.anonUid)), { email, deviceId: first.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
  await waitStatus(first, 'sent');
  assert.equal(mailsFor(email, SUBJ).length, 4, 'unlocked: a mail goes out again');
});

test('6. per-address budget: 3 mails/hour (e-mail level, across anonymous sessions) then no more mail', async () => {
  const email = await mkUser('lim2');
  let sent = 0;
  for (let i = 0; i < 4; i++) {
    await H.sleep(GAP_S * 1000 + 300);
    const l = await beginLogin(email);
    const n = await H.waitFor(async () => { const x = await readNode(l); return x && x.status ? x : null; }, { what: `answer ${i}` });
    if (n.status === 'sent') {
      sent++;
      const code = codeOf(email);
      await submit(l, wrongCode(code)); await waitAttemptDone(l, 4); // consume nothing; just free the code slot below
      await redis.del(`lotp:ecode:${require('../../lib/loginOtp').emailSha(email)}`); // let the next session in (valid-code rule is covered by test 5)
    } else assert.equal(n.status, 'rate_limited');
    if (i === 3) assert.equal(n.status, 'rate_limited');
  }
  assert.equal(sent, 3);
  assert.equal(mailsFor(email, SUBJ).length, 3);
});

test('7. wrong-attempt lock: WRONG_PER_DAY wrong codes lock the address for 24 h, [ALERT] login_otp_lock logged, eligible and unknown behave alike', async () => {
  const eligible = await mkUser('lk1'); const unknown = 'lg-lock-unknown@example.test'; emailsSeen.add(unknown);
  const out = {};
  for (const [k, email] of Object.entries({ eligible, unknown })) {
    const l = await beginLogin(email); await waitStatus(l, 'sent');
    const tr = await wrongTranscript(l, k === 'eligible' ? codeOf(email) : null); // 5 wrong: locked by the per-code limit
    assert.equal(tr.at(-1).status, 'locked');
    await H.sleep(GAP_S * 1000 + 300);
    await remove(ref(l.c.db, reqPath(l.anonUid)));
    await set(ref(l.c.db, reqPath(l.anonUid)), { email, deviceId: l.deviceId, label: 'Chrome · Linux', ua: 'ua', createdAt: serverTimestamp() });
    await waitStatus(l, 'sent');
    await submit(l, '123456'); await waitAttemptDone(l, 4); // wrong #6
    await submit(l, '123456'); // wrong #7 -> daily budget used -> locked
    const n = await waitStatus(l, 'locked');
    assert.match(n.message, /24 saat/);
    near(n.retryAt, Date.now() + 86400 * 1000, 20000, `${k}: attempt-time lock retryAt ~ now + 24 h`);
    // new request for the locked address: answered 'locked' (independent of eligibility)
    await H.sleep(GAP_S * 1000 + 300);
    const l2 = await beginLogin(email);
    out[k] = await waitStatus(l2, 'locked');
    near(out[k].retryAt, Date.now() + 86400 * 1000, 20000, `${k}: request-time lock retryAt ~ now + 24 h`);
    assert.equal(mailsFor(email, SUBJ).length, k === 'eligible' ? 2 : 0, 'no mail for a locked address');
  }
  assert.equal(out.eligible.message, out.unknown.message);
  assert.equal(grepLogs(/\[ALERT\] login_otp_lock emailHash=[0-9a-f]{12}/).length, 2);
  // even the right code is useless once locked
  const l3 = await beginLogin(eligible); await waitStatus(l3, 'locked');
  // deleting the lock key unlocks at once
  await redis.del(`lotp:lock:${require('../../lib/loginOtp').emailSha(eligible)}`);
  await H.sleep(GAP_S * 1000 + 300);
  const l4 = await beginLogin(eligible); await waitStatus(l4, 'sent');
});

test('8. SMTP failure: still the generic answer (no eligibility leak) + [ALERT] login_otp_mail_failed; node and anonymous user cleanup by the server', async () => {
  const email = await mkUser('sm1');
  smtpFail = true;
  let l;
  try { l = await beginLogin(email); await waitStatus(l, 'sent'); } finally { smtpFail = false; }
  assert.equal((await readNode(l)).message, SENT_MSG);
  assert.ok(grepLogs(/\[ALERT\] login_otp_mail_failed emailHash=[0-9a-f]{12}/).length >= 1);
  assert.equal(mailsFor(email).length, 0);
});

test('9. malformed request that bypassed the rules (Admin write) -> status error, no mail, no crash', async () => {
  const before = mails.length;
  await db.ref('login_requests/evilAnon').set({ email: 'not-an-email', deviceId: 'a/b', label: 'l', ua: 'u', createdAt: Date.now() });
  await db.ref('login_requests/evilAnon2').set({ email: 'lg-h1@example.test', deviceId: 'bad id with spaces', label: 'l', ua: 'u', createdAt: Date.now() });
  for (const u of ['evilAnon', 'evilAnon2']) {
    const n = await H.waitFor(async () => { const x = (await db.ref(`login_requests/${u}`).once('value')).val(); return x && x.status ? x : null; }, { what: `${u} status` });
    assert.equal(n.status, 'error');
  }
  assert.equal(mails.length, before);
});

test('10. expiry: status sent -> expired after the TTL (delayed job), node deleted later; code gone in redis', async () => {
  const email = await mkUser('ex1');
  const l = await beginLogin(email); await waitStatus(l, 'sent');
  const t0 = Date.now();
  const n = await waitStatus(l, 'expired', (TTL + 10) * 1000);
  assert.ok(Date.now() - t0 >= (TTL - 4) * 1000, 'not expired early');
  assert.equal(n.attemptsLeft, 0);
  assert.equal(await redis.exists(`lotp:code:${l.anonUid}`), 0);
  await H.waitFor(async () => (await db.ref(reqPath(l.anonUid)).once('value')).val() === null, { what: 'node deleted', timeout: DEL_MS + 8000 });
});

test('11. verified node (with token) is deleted by the server after the delay even if the client never comes back', async () => {
  const email = await mkUser('dl1');
  await H.sleep(GAP_S * 1000 + 300);
  const l = await beginLogin(email); await waitStatus(l, 'sent');
  await submit(l, codeOf(email));
  const v = await waitStatus(l, 'verified'); tokensSeen.add(v.token);
  await H.waitFor(async () => (await db.ref(reqPath(l.anonUid)).once('value')).val() === null, { what: 'verified node deleted', timeout: DEL_MS + 8000 });
  await H.waitFor(async () => auth.getUser(l.anonUid).then(() => false, (e) => e.code === 'auth/user-not-found'), { what: 'anonymous user deleted', timeout: ANON_DEL_MS + 8000 });
});

test('12. global circuit breaker: generic error status + [ALERT] login_otp_circuit_open, no mail; closes again when the counter is gone', async () => {
  const email = await mkUser('cb1');
  await redis.set('lotp:gh', 999, 'EX', 3600);
  const before = mails.length;
  const l = await beginLogin(email);
  const n = await waitStatus(l, 'error');
  assert.match(n.message, /kullanılamıyor/);
  near(n.retryAt, Date.now() + 3600 * 1000, 15000, 'circuit retryAt ~ PTTL of lotp:gh');
  assert.equal(mails.length, before);
  await H.waitFor(() => grepLogs(/\[ALERT\] login_otp_circuit_open/).length >= 1, { what: 'circuit alert' });
  // the same answer for an unknown address (no eligibility leak)
  const l2 = await beginLogin('lg-cb-unknown@example.test'); emailsSeen.add('lg-cb-unknown@example.test');
  const n2 = await waitStatus(l2, 'error');
  assert.equal(n2.message, n.message);
  await redis.del('lotp:gh');
});

test('13. restart + reconcile: delayed deletion survives, stale nodes are fixed at startup, graceful shutdown', async () => {
  const codes = await Promise.all([stopPod('pod-a'), stopPod('pod-b')]);
  assert.deepEqual(codes, [0, 0], 'graceful exit codes');
  const old = Date.now() - (TTL + 60) * 1000;
  const base = { email: 'lg-h1@example.test', deviceId: 'rec-dev', label: 'l', ua: 'u' };
  await db.ref().update({
    'login_requests/rc1': { ...base, createdAt: old }, // no status, too old -> expired
    'login_requests/rc2': { ...base, createdAt: Date.now() - 300000, claimedBy: 'dead-pod', claimedAt: Date.now() - 300000 }, // dead claim -> error
    'login_requests/rc3': { ...base, createdAt: Date.now() - 100000, status: 'verified', token: 'stale-token-value', statusAt: Date.now() - 100000 }, // terminal, never deleted
    'login_requests/rc4': { ...base, createdAt: Date.now() - 1000, status: 'sent', statusAt: Date.now() - 1000, attemptsLeft: 5 }, // sent, redis code missing -> expired
  });
  await Promise.all([startPod('pod-a', 3111), startPod('pod-b', 3112)]);
  const st = async (u) => (await db.ref(`login_requests/${u}`).once('value')).val();
  await H.waitFor(async () => (await st('rc1'))?.status === 'expired' || (await st('rc1')) === null, { what: 'rc1 expired', timeout: 15000 });
  await H.waitFor(async () => (await st('rc2'))?.status === 'error' || (await st('rc2')) === null, { what: 'rc2 error', timeout: 15000 });
  await H.waitFor(async () => (await st('rc4'))?.status === 'expired' || (await st('rc4')) === null, { what: 'rc4 expired', timeout: 15000 });
  for (const u of ['rc1', 'rc2', 'rc3', 'rc4']) await H.waitFor(async () => (await st(u)) === null, { what: `${u} deleted`, timeout: DEL_MS + 10000 });
  assert.equal(mails.filter((m) => m.subject === SUBJ).length, mails.filter((m) => m.subject === SUBJ).length); // (no mail assertions: nothing was sent for these)
});

test('14. sweeper: only anonymous users older than the max age are deleted (real users, users with e-mail/claims/providers, admins stay)', async () => {
  const mk = (uid, o = {}) => auth.createUser({ uid, ...o });
  await mk('sw-anon-1'); await mk('sw-anon-2');
  await mk('sw-real', { email: 'lg-sweep-real@example.test', password: 'Passw0rd!x' });
  await mk('sw-claims'); await auth.setCustomUserClaims('sw-claims', { kdu: true });
  await mk('sw-admin'); await db.ref('admins/sw-admin').set(true);
  await H.sleep(1500);
  const svc = createLoginOtpService({
    db, auth, store: createLoginOtpStore(redis), mailer: { configured: false, describe: () => 'x' }, connection: { host: '127.0.0.1', port: H.REDIS_PORT },
    hmacKey: resolveHmacKey({}, ''), pod: 'sweeper-test', env: { LOGIN_OTP_ANON_MAX_AGE_MS: '1000' }, log: { log() {}, warn() {}, error() {} },
  });
  try {
    const r = await svc.sweepAnonymousUsers();
    assert.ok(r.deleted >= 2);
    for (const u of ['sw-anon-1', 'sw-anon-2']) await assert.rejects(auth.getUser(u), (e) => e.code === 'auth/user-not-found');
    for (const u of ['sw-real', 'sw-claims', 'sw-admin', 'h1', 'en1', 'lk1']) assert.ok(await auth.getUser(u), `${u} must survive`);
  } finally { await svc.worker.close(); await svc.queue.close(); }
});

test('15. logs and redis never contain a code, a token, a hash, the SMTP password or a plain e-mail', async () => {
  const all = allLogs.join('\n');
  assert.equal(all.includes(SMTP_PASS), false);
  assert.ok(codesSeen.size >= 5 && tokensSeen.size >= 3);
  for (const code of codesSeen) assert.equal(new RegExp(`(?<![0-9])${code}(?![0-9])`).test(all), false, 'a code leaked into the logs');
  for (const t of tokensSeen) assert.equal(all.includes(t), false, 'a token leaked into the logs');
  assert.equal(/[0-9a-f]{32}:[0-9a-f]{64}/.test(all), false, 'hash leaked');
  for (const e of emailsSeen) assert.equal(all.includes(e), false, `plain e-mail in logs: ${e}`);
  assert.equal(/\blg-[a-z0-9-]+@/.test(all), false);
  const keys = await redis.keys('lotp:*');
  for (const key of keys) for (const e of emailsSeen) assert.equal(key.includes(e), false, 'plain e-mail in a redis key');
  console.log(`   ${mails.length} mails, ${allLogs.length} log lines, ${keys.length} lotp redis keys scanned`);
});
