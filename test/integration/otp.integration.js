// OTP integration: RTDB + Auth emulators, local docker redis, mock SMTP, TWO real index.js processes (pod-a, pod-b).
// Run: npm run test:otp-integration   (needs docker + java for the emulators; never touches production)
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const path = require('node:path');
const { SMTPServer } = require('smtp-server');
const IORedis = require('ioredis');
const { initializeApp } = require('firebase-admin/app');
const { getDatabase, ServerValue } = require('firebase-admin/database');
const { getAuth } = require('firebase-admin/auth');
const H = require('./helpers');

const ROOT = path.join(__dirname, '..', '..');
const TTL = 8; // seconds (override of the 10 min OTP validity)
const DEL_MS = 3000; // override of the 60 s deletion delay
const SMTP_PORT = 2526;
const SMTP_PASS = 'mock-app-pass-QWERTY';
const ALLOWLISTED = require('../../rules/allowlist.json')[0];

const mails = []; // {to, subject, text, at}
let smtpFail = false;
let redis; let db; let auth;
const pods = {}; // name -> {proc, log: string[]}
const allLogs = []; // every line of every pod incarnation (pods are restarted in some tests)

// ---- mock SMTP -------------------------------------------------------------------------------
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
  if (b) {
    for (const part of source.split(`--${b}`)) if (/Content-Type: text\/plain/i.test(part)) text = decodePart(part.replace(/^\r?\n/, ''));
  } else text = decodePart(source.slice(headerEnd));
  const from = (headers.match(/^From: (.*)$/mi) || [])[1];
  return { subject, text, from };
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
        mails.push({ to: session.envelope.rcptTo.map((r) => r.address.toLowerCase()), ...p, at: Date.now() });
        return cb();
      });
    },
  });
  return new Promise((r) => server.listen(SMTP_PORT, '127.0.0.1', () => r(server)));
}
const mailsFor = (email, subject) => mails.filter((m) => m.to.includes(email.toLowerCase()) && (!subject || m.subject === subject));
const OTP_SUBJ = 'Kardu Servis yeni cihaz doğrulama kodunuz';
const DEV_SUBJ = 'Kardu Servis: Yeni cihaz eklendi';
const codeOf = (email) => { const m = mailsFor(email, OTP_SUBJ).at(-1); return m && (m.text.match(/Doğrulama kodunuz: (\d{6})/) || [])[1]; };

// ---- pods ---------------------------------------------------------------------------------------
const basePodEnv = () => ({
  ...process.env, ...H.emulatorEnv(), NODE_ENV: 'test',
  FIREBASE_SERVICE_ACCOUNT_JSON: global.__sa, REDIS_HOST: '127.0.0.1', REDIS_PORT: String(H.REDIS_PORT),
  SMTP_HOST: '127.0.0.1', SMTP_PORT: String(SMTP_PORT), SMTP_SECURE: 'false', SMTP_USER: 'kdu-bot@example.test', SMTP_APP_PASSWORD: SMTP_PASS,
  OTP_TTL_SECONDS: String(TTL), OTP_DELETE_DELAY_MS: String(DEL_MS),
});
function startPod(name, port, extraEnv = {}) {
  const log = [];
  const proc = spawn('node', ['index.js'], { cwd: ROOT, env: { ...basePodEnv(), POD_NAME: name, PORT: String(port), ...extraEnv } });
  const push = (d) => d.toString().split('\n').filter(Boolean).forEach((l) => { log.push(l); allLogs.push(`[${name}] ${l}`); });
  proc.stdout.on('data', push); proc.stderr.on('data', push);
  pods[name] = { proc, log, exited: new Promise((r) => proc.on('exit', (code) => r(code))) };
  return H.waitFor(() => log.some((l) => l.includes('[otp] listening')) && log.some((l) => /startup reconcile/.test(l)), { what: `${name} ready`, timeout: 30000 });
}
async function stopPod(name, sig = 'SIGTERM') {
  const p = pods[name]; p.proc.kill(sig); return p.exited;
}
const podLogs = () => allLogs;
const grepLogs = (re) => podLogs().filter((l) => re.test(l));

// ---- firebase helpers -----------------------------------------------------------------------------
const reqPath = (uid, d) => `device_requests/${uid}/${d}`;
const getNode = async (p) => (await db.ref(p).once('value')).val();
async function mkUser(uid, { verified = true, claim = true, email } = {}) {
  const em = email || `${uid}@example.test`;
  await auth.createUser({ uid, email: em, emailVerified: verified, password: 'Passw0rd!x' });
  if (claim) await auth.setCustomUserClaims(uid, { kdu: true });
  return em;
}
const createReq = (uid, d, extra = {}) => db.ref(reqPath(uid, d)).set({ createdAt: ServerValue.TIMESTAMP, label: 'Chrome on Windows', ua: 'Mozilla/5.0 (Windows NT 10.0) Chrome/130', ...extra });
const waitStatus = (uid, d, st, timeout = 15000) => H.waitFor(async () => { const n = await getNode(reqPath(uid, d)); return n && n.status === st ? n : null; }, { what: `${uid}/${d} status=${st}`, timeout });
const waitGone = (uid, d, timeout = 15000) => H.waitFor(async () => (await getNode(reqPath(uid, d))) === null, { what: `${uid}/${d} deleted`, timeout });
const submit = (uid, d, code) => db.ref(`${reqPath(uid, d)}/attempt`).set(code);
const redisKeys = async (uid) => redis.keys(`otp*${uid}*`);

test.before(async () => {
  global.__sa = H.fakeServiceAccountJson();
  H.startRedis();
  redis = new IORedis({ host: '127.0.0.1', port: H.REDIS_PORT, maxRetriesPerRequest: 20 });
  redis.on('error', () => {});
  await H.waitFor(async () => { try { return (await redis.ping()) === 'PONG'; } catch { return false; } }, { what: 'redis', timeout: 20000 });
  Object.assign(process.env, H.emulatorEnv());
  initializeApp({ projectId: H.PROJECT, databaseURL: H.DB_URL });
  db = getDatabase(); auth = getAuth();
  global.__smtp = await startSmtp();
  await Promise.all([startPod('pod-a', 3101), startPod('pod-b', 3102)]);
});

test.after(async () => {
  if (process.env.OTP_IT_DEBUG) allLogs.forEach((l) => console.log(l));
  for (const n of Object.keys(pods)) { try { pods[n].proc.kill('SIGKILL'); } catch { /* gone */ } }
  if (global.__smtp) global.__smtp.close();
  if (redis) redis.disconnect();
  H.stopRedis();
  setTimeout(() => process.exit(), 200).unref();
});

test('1. burst of 6 requests across 2 pods: exactly one OTP mail per request, from "Kardu Servis <user>"', async () => {
  const uids = ['b1', 'b2', 'b3', 'b4', 'b5', 'b6'];
  const emails = await Promise.all(uids.map((u) => mkUser(u)));
  await Promise.all(uids.map((u) => createReq(u, 'dev1')));
  await Promise.all(uids.map((u) => waitStatus(u, 'dev1', 'sent')));
  await H.sleep(1500); // a duplicate send by the losing pod would show up here
  for (const e of emails) assert.equal(mailsFor(e, OTP_SUBJ).length, 1, `mail count for ${e}`);
  assert.equal(mails.length, 6);
  assert.match(mails[0].from, /"?Kardu Servis"? <kdu-bot@example.test>/);
  const n = await getNode(reqPath('b1', 'dev1'));
  assert.equal(n.attemptsLeft, 5);
  assert.equal(typeof n.statusAt, 'number');
  assert.match(n.message, new RegExp(`Kod ${Math.max(1, Math.round(TTL / 60))} dakika geçerlidir`)); // derived from OTP_TTL_SECONDS
  const skipped = grepLogs(/claimed by another pod, skipping/).length;
  const processedA = pods['pod-a'].log.filter((l) => /code mail accepted/.test(l)).length;
  const processedB = pods['pod-b'].log.filter((l) => /code mail accepted/.test(l)).length;
  console.log(`   claims: pod-a sent ${processedA}, pod-b sent ${processedB}, losers skipped ${skipped}`);
  assert.equal(processedA + processedB, 6);
  assert.ok(skipped >= 6, 'every request was seen by both pods; the loser skips');
});

test('2. redis holds only a salted HMAC (never the code), with TTL; correct code -> trusted device + new-device mail; deletion after delay', async () => {
  const uid = 'b1'; const email = `${uid}@example.test`;
  const code = codeOf(email);
  assert.match(code, /^[0-9]{6}$/);
  const stored = await redis.get(`otp:${uid}:dev1`);
  assert.match(stored, /^[0-9a-f]{32}:[0-9a-f]{64}$/);
  assert.equal(stored.includes(code), false);
  const ttl = await redis.ttl(`otp:${uid}:dev1`);
  assert.ok(ttl > 0 && ttl <= TTL, `ttl=${ttl}`);
  assert.ok((await redis.ttl(`otp:rate:${uid}`)) > 3500, 'rate counter has a ~1h TTL');
  assert.equal(await redis.get(`otp:rate:${uid}`), '1');

  await submit(uid, 'dev1', code);
  const n = await waitStatus(uid, 'dev1', 'verified');
  assert.equal(n.attempt, undefined, 'attempt removed');
  assert.equal(n.attemptClaim, undefined);
  const dev = await getNode(`devices/${uid}/dev1`);
  assert.equal(dev.trusted, true);
  assert.equal(dev.label, 'Chrome on Windows');
  assert.match(dev.ua, /Chrome\/130/);
  assert.equal(typeof dev.verifiedAt, 'number');
  assert.deepEqual(await redisKeys(uid).then((k) => k.filter((x) => !x.startsWith('otp:rate'))), []);
  await H.waitFor(() => mailsFor(email, DEV_SUBJ).length === 1, { what: 'new-device mail' });
  const dm = mailsFor(email, DEV_SUBJ)[0];
  assert.match(dm.text, /Chrome on Windows/); assert.match(dm.text, /Zaman:/);
  await H.sleep(800);
  assert.equal(mailsFor(email, DEV_SUBJ).length, 1, 'exactly one notification across pods');
  await waitGone(uid, 'dev1', DEL_MS + 6000); // deleted by the BullMQ delayed job
  assert.ok(await getNode(`devices/${uid}/dev1`), 'device stays trusted after the request is deleted');
  // fresh request possible afterwards ("resend")
  await createReq(uid, 'dev1');
  await waitStatus(uid, 'dev1', 'sent');
  assert.equal(mailsFor(email, OTP_SUBJ).length, 2);
});

test('3. five wrong attempts -> attemptsLeft 4,3,2,1 then locked; keys dropped; right code afterwards is useless; node deleted', async () => {
  const uid = 'w1'; const email = await mkUser(uid);
  await createReq(uid, 'dev1'); await waitStatus(uid, 'dev1', 'sent');
  const right = codeOf(email);
  const wrong = right === '111111' ? '222222' : '111111';
  for (const left of [4, 3, 2, 1]) {
    await submit(uid, 'dev1', wrong);
    const n = await H.waitFor(async () => { const x = await getNode(reqPath(uid, 'dev1')); return x && x.attempt === undefined && x.attemptsLeft === left ? x : null; }, { what: `attemptsLeft=${left}` });
    assert.equal(n.status, 'sent');
    assert.match(n.message, new RegExp(String(left)));
  }
  await submit(uid, 'dev1', wrong);
  const n = await waitStatus(uid, 'dev1', 'locked');
  assert.equal(n.attemptsLeft, 0);
  assert.equal(n.attempt, undefined);
  assert.equal(await getNode(`devices/${uid}/dev1`), null);
  assert.deepEqual((await redisKeys(uid)).filter((x) => !x.startsWith('otp:rate')), []);
  await submit(uid, 'dev1', right); // too late
  await H.sleep(800);
  assert.equal((await getNode(reqPath(uid, 'dev1'))).status, 'locked');
  assert.equal(await getNode(`devices/${uid}/dev1`), null);
  await waitGone(uid, 'dev1', DEL_MS + 6000);
});

test('4. right code on the 5th attempt still verifies', async () => {
  const uid = 'w2'; const email = await mkUser(uid);
  await createReq(uid, 'dev1'); await waitStatus(uid, 'dev1', 'sent');
  const right = codeOf(email); const wrong = right === '111111' ? '222222' : '111111';
  for (const left of [4, 3, 2, 1]) {
    await submit(uid, 'dev1', wrong);
    await H.waitFor(async () => { const x = await getNode(reqPath(uid, 'dev1')); return x && x.attempt === undefined && x.attemptsLeft === left; }, { what: `left ${left}` });
  }
  await submit(uid, 'dev1', right);
  await waitStatus(uid, 'dev1', 'verified');
  assert.equal((await getNode(`devices/${uid}/dev1`)).trusted, true);
});

test('5. expiry: status sent -> expired after the TTL (delayed job), deleted DEL_MS later; hash gone in redis', async () => {
  const uid = 'e1'; await mkUser(uid);
  await createReq(uid, 'dev1'); await waitStatus(uid, 'dev1', 'sent');
  const t0 = Date.now();
  const n = await waitStatus(uid, 'dev1', 'expired', (TTL + 8) * 1000);
  assert.ok(Date.now() - t0 >= (TTL - 2) * 1000, 'not expired early');
  assert.equal(n.attemptsLeft, 0);
  assert.equal(await redis.exists(`otp:${uid}:dev1`), 0);
  await waitGone(uid, 'dev1', DEL_MS + 6000);
});

test('6. attempt after the hash is gone (redis expiry/loss) -> expired', async () => {
  const uid = 'e2'; const email = await mkUser(uid);
  await createReq(uid, 'dev1'); await waitStatus(uid, 'dev1', 'sent');
  await redis.del(`otp:${uid}:dev1`);
  await submit(uid, 'dev1', codeOf(email));
  await waitStatus(uid, 'dev1', 'expired');
  assert.equal(await getNode(`devices/${uid}/dev1`), null);
  await waitGone(uid, 'dev1', DEL_MS + 6000);
});

test('7. rate limit: 3 codes per hour, the 4th request is rate_limited and sends no mail', async () => {
  const uid = 'r1'; const email = await mkUser(uid);
  for (const d of ['d1', 'd2', 'd3']) { await createReq(uid, d); await waitStatus(uid, d, 'sent'); }
  assert.equal(mailsFor(email, OTP_SUBJ).length, 3);
  await createReq(uid, 'd4');
  const n = await waitStatus(uid, 'd4', 'rate_limited');
  assert.match(n.message, /saat/);
  assert.equal(typeof n.retryAt, 'number', 'server-written retryAt');
  assert.ok(Math.abs(n.retryAt - (Date.now() + 3600 * 1000)) < 20000, `retryAt ~ now + 1 h (${n.retryAt - Date.now()} ms)`);
  await H.sleep(1000);
  assert.equal(mailsFor(email, OTP_SUBJ).length, 3, 'no 4th mail');
  assert.equal(await redis.get(`otp:rate:${uid}`), '4');
  assert.equal(await redis.exists(`otp:${uid}:d4`), 0);
  await waitGone(uid, 'd4', DEL_MS + 6000);
});

test('8. eligibility: unverified / no claim / unknown uid -> error and NO mail; allowlisted email without claim -> sent', async () => {
  const before = mails.length;
  await mkUser('x1', { verified: false });
  await mkUser('x2', { claim: false });
  for (const u of ['x1', 'x2', 'ghost']) await createReq(u, 'dev1');
  for (const u of ['x1', 'x2', 'ghost']) { const n = await waitStatus(u, 'dev1', 'error'); assert.ok(n.message); }
  await H.sleep(800);
  assert.equal(mails.length, before, 'no mail for ineligible users');
  assert.deepEqual(await redis.keys('otp*x1*'), []);
  await mkUser('x3', { claim: false, email: ALLOWLISTED });
  await createReq('x3', 'dev1');
  await waitStatus('x3', 'dev1', 'sent');
  assert.equal(mailsFor(ALLOWLISTED, OTP_SUBJ).length, 1);
});

test('9. SMTP failure -> status error + [ALERT] otp_mail_failed, hash removed, no code in logs', async () => {
  const uid = 'm1'; await mkUser(uid);
  smtpFail = true;
  try {
    await createReq(uid, 'dev1');
    const n = await waitStatus(uid, 'dev1', 'error');
    assert.match(n.message, /e-posta/i);
  } finally { smtpFail = false; }
  assert.equal(grepLogs(/\[ALERT\] otp_mail_failed uid=m1/).length, 1);
  assert.equal(await redis.exists(`otp:m1:dev1`), 0);
});

test('10. client contract: label/ua sanitised into devices/, malformed label does not break anything', async () => {
  const uid = 'c1'; const email = await mkUser(uid);
  await createReq(uid, 'dev1', { label: 'Evil\r\nBcc: x@y.z <b>', ua: 'UA\u0000with\tctrl' });
  await waitStatus(uid, 'dev1', 'sent');
  await submit(uid, 'dev1', codeOf(email));
  await waitStatus(uid, 'dev1', 'verified');
  const dev = await getNode(`devices/${uid}/dev1`);
  assert.equal(dev.label, 'Evil Bcc: x@y.z <b>');
  assert.equal(dev.ua, 'UA with ctrl');
});

test('11. restart: delayed deletion survives (jobs in redis) and listeners/queues shut down cleanly (exit 0)', async () => {
  const uid = 'k1'; const email = await mkUser(uid);
  await createReq(uid, 'dev1'); await waitStatus(uid, 'dev1', 'sent');
  const wrong = codeOf(email) === '111111' ? '222222' : '111111';
  for (let i = 0; i < 5; i++) { await submit(uid, 'dev1', wrong); await H.waitFor(async () => { const x = await getNode(reqPath(uid, 'dev1')); return x && x.attempt === undefined && (x.status === 'locked' || x.attemptsLeft === 4 - i); }, { what: `wrong #${i + 1}` }); }
  await waitStatus(uid, 'dev1', 'locked');
  const codes = await Promise.all([stopPod('pod-a'), stopPod('pod-b')]);
  assert.deepEqual(codes, [0, 0], 'graceful shutdown exit codes');
  assert.ok(grepLogs(/\[shutdown\] detach firebase listeners: ok/).length === 2);
  assert.ok(grepLogs(/\[shutdown\] close otp redis: ok/).length === 2);
  assert.ok(await getNode(reqPath(uid, 'dev1')), 'both pods down, node still there');
  await H.sleep(DEL_MS + 500);
  assert.ok(await getNode(reqPath(uid, 'dev1')), 'nobody deleted it while no pod runs');
  await Promise.all([startPod('pod-a', 3101), startPod('pod-b', 3102)]);
  await waitGone(uid, 'dev1', 10000);
});

test('12. startup reconciliation while all pods were down', async () => {
  await Promise.all([stopPod('pod-a'), stopPod('pod-b')]);
  const old = Date.now() - 11 * 60 * 1000;
  const e = {};
  for (const u of ['s1', 's2', 's3', 's4', 's5']) e[u] = await mkUser(u);
  const L = { label: 'Chrome on Windows', ua: 'ua' };
  await db.ref().update({
    [reqPath('s1', 'dev1')]: { createdAt: ServerValue.TIMESTAMP, ...L }, // fresh, no status -> processed
    [reqPath('s2', 'dev1')]: { createdAt: old, ...L }, // no status, 11 min old -> expired
    [reqPath('s3', 'dev1')]: { createdAt: Date.now() - 1000, ...L, status: 'sent', statusAt: Date.now() - 1000, attemptsLeft: 5 }, // sent but redis hash missing
    [reqPath('s4', 'dev1')]: { createdAt: Date.now() - 100000, ...L, status: 'verified', statusAt: Date.now() - 100000 }, // terminal, never deleted
    [reqPath('s5', 'dev1')]: { createdAt: Date.now() - 300000, ...L, claimedBy: 'dead-pod', claimedAt: Date.now() - 300000 }, // claimed by a dead pod
  });
  await Promise.all([startPod('pod-a', 3101), startPod('pod-b', 3102)]);
  await waitStatus('s1', 'dev1', 'sent');
  assert.equal(mailsFor(e.s1, OTP_SUBJ).length, 1, 'one mail even though both pods reconcile');
  const n2 = await waitStatus('s2', 'dev1', 'expired');
  assert.equal(mailsFor(e.s2).length, 0, 'no mail for the stale request');
  await waitStatus('s3', 'dev1', 'expired');
  await waitGone('s4', 'dev1', 8000);
  const n5 = await waitStatus('s5', 'dev1', 'error');
  assert.ok(n2.message && n5.message);
  await waitGone('s2', 'dev1', 8000); await waitGone('s3', 'dev1', 8000); await waitGone('s5', 'dev1', 8000);
});

test('13. logs never contain a code, a hash or the SMTP password', async () => {
  const all = podLogs().join('\n');
  assert.equal(all.includes(SMTP_PASS), false);
  for (const m of mails) {
    const code = (m.text.match(/Doğrulama kodunuz: (\d{6})/) || [])[1];
    if (code) assert.equal(new RegExp(`(?<![0-9])${code}(?![0-9])`).test(all), false, 'a code leaked into the logs');
  }
  assert.equal(/[0-9a-f]{32}:[0-9a-f]{64}/.test(all), false, 'hash leaked');
  console.log(`   ${mails.length} mails total, ${podLogs().length} log lines scanned`);
});
