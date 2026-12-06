// OneSignal REST call. idempotency_key is a BODY field (RFC 9562 UUID, valid 30 days; duplicates
// return the original response with header Idempotent-Replayed: true). Auth scheme is "Key <key>".
const { UnrecoverableError } = require('bullmq');

async function sendNotification({ apiKey, payload, fetchImpl = fetch, timeoutMs = 15000 }) {
  let res;
  try {
    res = await fetchImpl('https://api.onesignal.com/notifications', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Key ${apiKey}` },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new Error(`OneSignal network error: ${e.message}`); // retryable
  }
  const text = await res.text();
  if (res.ok) {
    let body = {};
    try { body = JSON.parse(text); } catch { /* keep {} */ }
    return { id: body.id || null, errors: body.errors || null, replayed: res.headers.get('idempotent-replayed') === 'true' };
  }
  const err = `OneSignal HTTP ${res.status}: ${text.slice(0, 300)}`;
  if (res.status === 429 || res.status >= 500) throw new Error(err); // retry with backoff
  throw new UnrecoverableError(err); // 4xx: retrying cannot help
}
module.exports = { sendNotification };
