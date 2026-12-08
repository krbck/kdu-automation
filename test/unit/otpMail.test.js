const test = require('node:test');
const assert = require('node:assert/strict');
const { buildOtpEmail, buildNewDeviceEmail, createMailer, OTP_SUBJECT, NEW_DEVICE_SUBJECT } = require('../../lib/otpMail');

test('otp mail: code, validity, device, password warning; html escaped; ua/label sanitised', () => {
  const m = buildOtpEmail({ code: '042517', label: 'Chrome <b>on</b> Windows\n', ua: 'Mozilla/5.0 "x"', ttlMin: 10 });
  assert.equal(m.subject, OTP_SUBJECT);
  assert.equal(m.subject.includes('042517'), false);
  assert.match(m.text, /042517/);
  assert.match(m.text, /10 dakika/);
  assert.match(m.text, /Chrome <b>on<\/b> Windows/);
  assert.match(m.text, /şifrenizi hemen değiştirin/);
  assert.equal(m.html.includes('<b>on</b>'), false);
  assert.match(m.html, /&lt;b&gt;on&lt;\/b&gt;/);
  assert.match(m.html, /&quot;x&quot;/);
  assert.equal(m.text.split('\n').filter((l) => l.startsWith('Cihaz:')).length, 1);
});

test('new device mail: label, ua, Istanbul time', () => {
  const m = buildNewDeviceEmail({ label: 'Firefox on Linux', ua: 'UA', at: Date.UTC(2026, 11, 6, 12, 0, 0) });
  assert.equal(m.subject, NEW_DEVICE_SUBJECT);
  assert.match(m.text, /Firefox on Linux/);
  assert.match(m.text, /15:00/); // 12:00 UTC = 15:00 TSI
  assert.match(m.text, /hemen yöneticinize bildirin/);
});

test('mailer: not configured rejects with SMTP_NOT_CONFIGURED; injected transport gets From "Kardu Servis <user>"', async () => {
  const none = createMailer({ env: {} });
  assert.equal(none.configured, false);
  await assert.rejects(none.send('a@x.test', { subject: 's', text: 't' }), { code: 'SMTP_NOT_CONFIGURED' });
  let sent;
  const m = createMailer({ env: { SMTP_USER: 'bot@x.test', SMTP_APP_PASSWORD: 'abcd efgh' }, transport: { sendMail: async (o) => { sent = o; return { messageId: 'id1', response: '250 ok', accepted: [o.to], rejected: [] }; } } });
  assert.equal(m.configured, true);
  const r = await m.send('a@x.test', { subject: 's', text: 't', html: 'h' });
  assert.equal(sent.from, '"Kardu Servis" <bot@x.test>');
  assert.equal(r.messageId, 'id1');
  assert.equal(m.describe().includes('abcd'), false); // credentials never described/logged
});

test('mailer: secure defaults (465 -> secure, others plain, SMTP_SECURE overrides)', () => {
  const d = (env) => createMailer({ env: { SMTP_USER: 'u', SMTP_APP_PASSWORD: 'p', ...env } }).describe();
  assert.match(d({}), /host=smtp.gmail.com port=465 secure=true/);
  assert.match(d({ SMTP_PORT: '587' }), /secure=false/);
  assert.match(d({ SMTP_PORT: '2525', SMTP_SECURE: 'false' }), /port=2525 secure=false/);
});
