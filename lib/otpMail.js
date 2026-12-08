// OTP e-mails: text builders (pure) and the nodemailer wrapper. Never logs codes or credentials.
const nodemailer = require('nodemailer');
const { sanitizeLabel, sanitizeUa } = require('./otp');

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const fmtTime = (ms) => new Intl.DateTimeFormat('tr-TR', {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'Europe/Istanbul',
}).format(new Date(ms)) + ' (TSİ)';

const OTP_SUBJECT = 'Kardu Servis yeni cihaz doğrulama kodunuz';
const NEW_DEVICE_SUBJECT = 'Kardu Servis: Yeni cihaz eklendi';
const LOGIN_OTP_SUBJECT = 'Kardu Servis giriş kodunuz';

function buildOtpEmail({ code, label, ua, ttlMin = 10 }) {
  const l = sanitizeLabel(label);
  const u = sanitizeUa(ua);
  const text =
    `Kardu Servis hesabınıza yeni bir cihazdan giriş yapılmak isteniyor.\n\n` +
    `Doğrulama kodunuz: ${code}\n\n` +
    `Bu kod ${ttlMin} dakika geçerlidir.\n\n` +
    `Cihaz: ${l}\nTarayıcı bilgisi: ${u}\n\n` +
    `Bu isteği siz yapmadıysanız bu e-postayı dikkate almayın ve şifrenizi hemen değiştirin.\n`;
  const html =
    `<p>Kardu Servis hesabınıza yeni bir cihazdan giriş yapılmak isteniyor.</p>` +
    `<p>Doğrulama kodunuz:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${esc(code)}</p>` +
    `<p>Bu kod <b>${ttlMin} dakika</b> geçerlidir.</p>` +
    `<p>Cihaz: <b>${esc(l)}</b><br>Tarayıcı bilgisi: ${esc(u)}</p>` +
    `<p>Bu isteği siz yapmadıysanız bu e-postayı dikkate almayın ve <b>şifrenizi hemen değiştirin</b>.</p>`;
  return { subject: OTP_SUBJECT, text, html };
}

/** Passwordless web login code. Only ever sent to an address that belongs to an eligible account. */
function buildLoginOtpEmail({ code, label, ua, ttlMin = 10 }) {
  const l = sanitizeLabel(label);
  const u = sanitizeUa(ua);
  const text =
    `Kardu Servis web uygulamasına giriş yapılmak isteniyor.\n\n` +
    `Giriş kodunuz: ${code}\n\n` +
    `Bu kod ${ttlMin} dakika geçerlidir ve tek kullanımlıktır. Kodu kimseyle paylaşmayın.\n\n` +
    `Cihaz: ${l}\nTarayıcı bilgisi: ${u}\n\n` +
    `Bu isteği siz yapmadıysanız bu e-postayı dikkate almayın.\n`;
  const html =
    `<p>Kardu Servis web uygulamasına giriş yapılmak isteniyor.</p>` +
    `<p>Giriş kodunuz:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${esc(code)}</p>` +
    `<p>Bu kod <b>${ttlMin} dakika</b> geçerlidir ve tek kullanımlıktır. Kodu kimseyle paylaşmayın.</p>` +
    `<p>Cihaz: <b>${esc(l)}</b><br>Tarayıcı bilgisi: ${esc(u)}</p>` +
    `<p>Bu isteği siz yapmadıysanız bu e-postayı dikkate almayın.</p>`;
  return { subject: LOGIN_OTP_SUBJECT, text, html };
}

function buildNewDeviceEmail({ label, ua, at = Date.now() }) {
  const l = sanitizeLabel(label);
  const u = sanitizeUa(ua);
  const when = fmtTime(at);
  const text =
    `Kardu Servis hesabınıza yeni bir cihaz eklendi.\n\nCihaz: ${l}\nTarayıcı bilgisi: ${u}\nZaman: ${when}\n\n` +
    `Bu işlemi siz yapmadıysanız hemen yöneticinize bildirin.\n`;
  const html =
    `<p>Kardu Servis hesabınıza yeni bir cihaz eklendi.</p>` +
    `<p>Cihaz: <b>${esc(l)}</b><br>Tarayıcı bilgisi: ${esc(u)}<br>Zaman: ${esc(when)}</p>` +
    `<p>Bu işlemi siz yapmadıysanız <b>hemen yöneticinize bildirin</b>.</p>`;
  return { subject: NEW_DEVICE_SUBJECT, text, html };
}

/**
 * SMTP from env: SMTP_HOST (default smtp.gmail.com), SMTP_PORT (default 465; secure when 465, override with
 * SMTP_SECURE=true|false), SMTP_USER, SMTP_APP_PASSWORD. Not configured -> send() rejects with code 'SMTP_NOT_CONFIGURED'.
 * `transport` can be injected (tests).
 */
function createMailer({ env = process.env, transport = null } = {}) {
  const user = env.SMTP_USER || '';
  const pass = (env.SMTP_APP_PASSWORD || '').replace(/\s+/g, ''); // Google shows app passwords in groups with spaces
  const host = env.SMTP_HOST || 'smtp.gmail.com';
  const port = parseInt(env.SMTP_PORT || '465', 10);
  const secure = env.SMTP_SECURE !== undefined && env.SMTP_SECURE !== ''
    ? String(env.SMTP_SECURE).toLowerCase() === 'true' : port === 465;
  const configured = !!(user && pass) || !!transport;
  let tx = transport;
  const get = () => {
    if (!tx) {
      tx = nodemailer.createTransport({
        host, port, secure, auth: { user, pass },
        connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 20000,
      });
    }
    return tx;
  };
  async function send(to, { subject, text, html }) {
    if (!configured) { const e = new Error('SMTP not configured'); e.code = 'SMTP_NOT_CONFIGURED'; throw e; }
    const info = await get().sendMail({ from: `"Kardu Servis" <${user}>`, to, subject, text, html });
    return { messageId: info.messageId, response: info.response, accepted: info.accepted, rejected: info.rejected };
  }
  return {
    configured,
    describe: () => (configured ? `host=${host} port=${port} secure=${secure}` : 'NOT CONFIGURED'),
    send,
    close: () => { if (tx && tx.close) tx.close(); },
  };
}

module.exports = { buildOtpEmail, buildLoginOtpEmail, buildNewDeviceEmail, createMailer, OTP_SUBJECT, LOGIN_OTP_SUBJECT, NEW_DEVICE_SUBJECT };
