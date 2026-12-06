// Redis side of the OTP flow. Keys (ioredis client):
//   otp:rate:{uid}            INCR counter, EX 3600 (fixed window from the first code)
//   otp:{uid}:{deviceId}      "salt:hmac" of the code, EX ttl
//   otp:att:{uid}:{deviceId}  INCR counter of submitted codes, EX ttl
// Only hashes are stored; the code itself never touches Redis.
const rateKey = (uid) => `otp:rate:${uid}`;
const codeKey = (uid, deviceId) => `otp:${uid}:${deviceId}`;
const attKey = (uid, deviceId) => `otp:att:${uid}:${deviceId}`;

function createOtpStore(redis) {
  const first = (res) => { // ioredis multi().exec() -> [[err, val], ...]
    for (const [err] of res) if (err) throw err;
    return res.map(([, v]) => v);
  };
  return {
    /** Count one code issue for uid. SET NX EX + INCR in one MULTI: the key can never exist without a TTL. */
    async countIssue(uid, windowSec) {
      const r = first(await redis.multi().set(rateKey(uid), 0, 'EX', windowSec, 'NX').incr(rateKey(uid)).exec());
      return r[1];
    },
    /** New code replaces any old one and resets the attempt counter. */
    async putCode(uid, deviceId, stored, ttlSec) {
      first(await redis.multi().del(attKey(uid, deviceId)).set(codeKey(uid, deviceId), stored, 'EX', ttlSec).exec());
    },
    /** Remaining ms of the hourly code budget of uid (<= 0 when the key is gone): source of `retryAt`. */
    rateTtlMs: (uid) => redis.pttl(rateKey(uid)),
    getCode: (uid, deviceId) => redis.get(codeKey(uid, deviceId)),
    async hasCode(uid, deviceId) { return (await redis.exists(codeKey(uid, deviceId))) === 1; },
    async countAttempt(uid, deviceId, ttlSec) {
      const r = first(await redis.multi().incr(attKey(uid, deviceId)).expire(attKey(uid, deviceId), ttlSec).exec());
      return r[0];
    },
    async clear(uid, deviceId) { await redis.del(codeKey(uid, deviceId), attKey(uid, deviceId)); },
  };
}

module.exports = { createOtpStore, rateKey, codeKey, attKey };
