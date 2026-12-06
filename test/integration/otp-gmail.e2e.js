// MANUAL end-to-end check of the real mail path (real SMTP, e.g. Gmail). Sends exactly TWO real e-mails:
// the OTP mail and the "Yeni cihaz eklendi" notification, to the address of SMTP_USER itself.
// Everything else is local: RTDB + Auth EMULATORS, docker redis. Credentials come ONLY from the environment
// (SMTP_USER, SMTP_APP_PASSWORD, optional SMTP_HOST/SMTP_PORT); they are never printed or written anywhere.
// The code is captured through the in-process onCodeIssued test hook and is never logged.
//   npm run test:otp-gmail
const IORedis = require('ioredis');
const { initializeApp } = require('firebase-admin/app');
const { getDatabase, ServerValue } = require('firebase-admin/database');
const { getAuth } = require('firebase-admin/auth');
const H = require('./helpers');
const { createOtpService } = require('../../lib/otpService');
const { createOtpStore } = require('../../lib/otpStore');
const { createMailer } = require('../../lib/otpMail');
const { resolveHmacKey } = require('../../lib/otp');

const secrets = [process.env.SMTP_USER, process.env.SMTP_APP_PASSWORD].filter(Boolean);
const scrub = (s) => secrets.reduce((acc, x) => acc.split(x).join('<redacted>'), String(s));

async function main() {
  if (!process.env.SMTP_USER || !process.env.SMTP_APP_PASSWORD) throw new Error('SMTP_USER / SMTP_APP_PASSWORD must be set in the environment');
  Object.assign(process.env, H.emulatorEnv());
  H.startRedis();
  const redis = new IORedis({ host: '127.0.0.1', port: H.REDIS_PORT, maxRetriesPerRequest: 20 });
  redis.on('error', () => {});
  let svc;
  try {
    await H.waitFor(async () => { try { return (await redis.ping()) === 'PONG'; } catch { return false; } }, { what: 'redis', timeout: 20000 });
    initializeApp({ projectId: H.PROJECT, databaseURL: H.DB_URL });
    const db = getDatabase(); const auth = getAuth();
    const uid = 'gmail-e2e'; const dev = 'dev1';
    await auth.createUser({ uid, email: process.env.SMTP_USER, emailVerified: true, password: 'Passw0rd!x' });
    await auth.setCustomUserClaims(uid, { kdu: true });

    const real = createMailer();
    const results = [];
    const mailer = {
      ...real,
      send: async (to, m) => {
        const at = new Date().toISOString();
        try { const info = await real.send(to, m); results.push({ subject: m.subject, at, ok: true, accepted: info.accepted.length, rejected: info.rejected.length, response: scrub(info.response), messageId: scrub(info.messageId) }); return info; }
        catch (e) { results.push({ subject: m.subject, at, ok: false, code: e.code, responseCode: e.responseCode, message: scrub(e.message) }); throw e; }
      },
    };
    let code = null;
    svc = createOtpService({
      db, auth, store: createOtpStore(redis), mailer, connection: { host: '127.0.0.1', port: H.REDIS_PORT },
      hmacKey: resolveHmacKey({}, 'e2e-key'), pod: 'e2e', log: { log: () => {}, warn: () => {}, error: (...a) => console.error(scrub(a.join(' '))) },
      env: { OTP_TTL_SECONDS: '600', OTP_DELETE_DELAY_MS: '3000' }, onCodeIssued: (x) => { code = x.code; },
    });
    svc.start();
    const ref = db.ref(`device_requests/${uid}/${dev}`);
    await ref.set({ createdAt: ServerValue.TIMESTAMP, label: 'Chrome on Windows (e2e test)', ua: 'kdu-otp-e2e/1.0' });
    const node = await H.waitFor(async () => { const n = (await ref.once('value')).val(); return n && n.status && n; }, { what: 'request status', timeout: 40000 });
    console.log(`request status after OTP mail step: ${node.status}${node.message ? ` (${node.message})` : ''}`);
    if (node.status === 'sent') {
      await ref.child('attempt').set(code);
      await H.waitFor(async () => { const n = (await ref.once('value')).val(); return n && n.status === 'verified'; }, { what: 'verified', timeout: 40000 });
      await H.waitFor(() => results.length >= 2, { what: 'second mail', timeout: 40000 });
      const trusted = (await db.ref(`devices/${uid}/${dev}`).once('value')).val();
      console.log(`devices/${uid}/${dev}.trusted = ${trusted && trusted.trusted}`);
    }
    await H.waitFor(async () => (await ref.once('value')).val() === null, { what: 'request deleted', timeout: 20000 });
    console.log(`\nSMTP results (${results.length} send attempts):`);
    for (const r of results) console.log(JSON.stringify(r));
    process.exitCode = results.length === 2 && results.every((r) => r.ok) ? 0 : 1;
  } finally {
    if (svc) { svc.detach(); await svc.worker.close(); await svc.queue.close(); }
    redis.disconnect();
    H.stopRedis();
  }
}
main().then(() => setTimeout(() => process.exit(process.exitCode || 0), 300)).catch((e) => { console.error('E2E FAILED:', scrub(e.message)); H.stopRedis(); process.exit(1); });
