// Redis side of the passwordless web login (ioredis client). Only hashes and counters, never a code, a token
// or a plain e-mail address (e-mail keys use sha256 hex).
//   lotp:code:{anonUid}   "salt:hmac" of the code, EX ttl       (one active code per anonymous uid)
//   lotp:att:{anonUid}    INCR attempts on that code, EX ttl
//   lotp:au:{anonUid}     INCR requests of this anonymous uid, EX 3600
//   lotp:ecode:{h}        anonUid owning the currently valid code of that e-mail, EX ttl
//   lotp:egap:{h}         SET NX EX gap (min seconds between two codes for an e-mail)
//   lotp:eh:{h} / ed:{h}  INCR codes issued for the e-mail, EX 3600 / 86400
//   lotp:wd:{h}           INCR wrong attempts of the e-mail today, EX 86400
//   lotp:lock:{h}         e-mail locked after too many wrong attempts, EX lockSec
//   lotp:gh / lotp:gd     INCR real login mails globally, EX 3600 / 86400 (circuit breaker)
//   lotp:galert           SET NX EX 300 (log the circuit alert once per 5 min per cluster)
const k = {
  code: (a) => `lotp:code:${a}`, att: (a) => `lotp:att:${a}`, au: (a) => `lotp:au:${a}`,
  ecode: (h) => `lotp:ecode:${h}`, egap: (h) => `lotp:egap:${h}`, eh: (h) => `lotp:eh:${h}`, ed: (h) => `lotp:ed:${h}`,
  wd: (h) => `lotp:wd:${h}`, lock: (h) => `lotp:lock:${h}`, gh: 'lotp:gh', gd: 'lotp:gd', galert: 'lotp:galert',
};

function createLoginOtpStore(redis) {
  const first = (res) => { // ioredis multi().exec() -> [[err, val], ...]
    for (const [err] of res) if (err) throw err;
    return res.map(([, v]) => v);
  };
  /** INCR with a TTL that can never be missing (SET NX EX 0 + INCR in one MULTI). */
  const incrWindow = async (key, windowSec) => first(await redis.multi().set(key, 0, 'EX', windowSec, 'NX').incr(key).exec())[1];
  const num = (v) => parseInt(v || '0', 10) || 0;

  return {
    keys: k,
    countAnon: (anonUid) => incrWindow(k.au(anonUid), 3600),

    /** Counters of an e-mail BEFORE a new code (input of loginOtp.decideRequestLimits). */
    async peekEmail(h) {
      const r = first(await redis.multi().exists(k.lock(h)).get(k.ecode(h)).exists(k.egap(h)).get(k.eh(h)).get(k.ed(h)).exec());
      return { locked: r[0] === 1, codeOwner: r[1] || null, gapActive: r[2] === 1, hourCount: num(r[3]), dayCount: num(r[4]) };
    },

    /**
     * Atomic gates of a code issue (the peek is advisory; two pods may race). Takes the gap and the "valid code"
     * slot, then counts hour/day. Returns {ok:true} or {ok:false, reason}. On failure nothing stays reserved
     * except counters.
     */
    async reserveEmail(h, anonUid, cfg) {
      if (cfg.emailGapSec > 0 && (await redis.set(k.egap(h), '1', 'EX', cfg.emailGapSec, 'NX')) !== 'OK') return { ok: false, reason: 'email_gap' };
      const took = await redis.set(k.ecode(h), anonUid, 'EX', cfg.ttlSec, 'NX');
      if (took !== 'OK') {
        if ((await redis.get(k.ecode(h))) !== anonUid) return { ok: false, reason: 'code_exists' };
        await redis.set(k.ecode(h), anonUid, 'EX', cfg.ttlSec); // same anonymous uid asks again (resend): its old code is replaced
      }
      const hour = await incrWindow(k.eh(h), 3600);
      const day = await incrWindow(k.ed(h), 86400);
      if (hour > cfg.emailPerHour || day > cfg.emailPerDay) {
        await redis.del(k.ecode(h));
        return { ok: false, reason: hour > cfg.emailPerHour ? 'email_hour' : 'email_day' };
      }
      return { ok: true };
    },

    /**
     * Longest remaining ms among the Redis keys behind the given block reasons (source of `retryAt`).
     * Reasons: anon_hour, email_locked, code_exists, email_gap, email_hour, email_day, global_hour, global_day.
     */
    async blockMs(reasons, { sha, anonUid }) {
      const keyOf = {
        anon_hour: k.au(anonUid), email_locked: k.lock(sha), code_exists: k.ecode(sha), email_gap: k.egap(sha),
        email_hour: k.eh(sha), email_day: k.ed(sha), global_hour: k.gh, global_day: k.gd,
      };
      const ks = [...new Set(reasons.map((r) => keyOf[r]).filter(Boolean))];
      if (!ks.length) return 0;
      const m = redis.multi();
      for (const key of ks) m.pttl(key);
      return Math.max(0, ...first(await m.exec()));
    },

    async peekGlobal() {
      const r = first(await redis.multi().get(k.gh).get(k.gd).exec());
      return { hour: num(r[0]), day: num(r[1]) };
    },
    /** Count one REAL mail; returns the counters including it. */
    async countGlobal() {
      const hour = await incrWindow(k.gh, 3600);
      const day = await incrWindow(k.gd, 86400);
      return { hour, day };
    },
    async claimGlobalAlert() { return (await redis.set(k.galert, '1', 'EX', 300, 'NX')) === 'OK'; },

    /** New code replaces any old one of this anonymous uid and resets its attempt counter. */
    async putCode(anonUid, stored, ttlSec) {
      first(await redis.multi().del(k.att(anonUid)).set(k.code(anonUid), stored, 'EX', ttlSec).exec());
    },
    getCode: (anonUid) => redis.get(k.code(anonUid)),
    async hasCode(anonUid) { return (await redis.exists(k.code(anonUid))) === 1; },
    async countAttempt(anonUid, ttlSec) {
      const r = first(await redis.multi().incr(k.att(anonUid)).expire(k.att(anonUid), ttlSec).exec());
      return r[0];
    },
    /** Drops the code, its attempt counter and (if this uid still owns it) the e-mail's "valid code" slot. */
    async clear(anonUid, h) {
      await redis.del(k.code(anonUid), k.att(anonUid));
      if (h && (await redis.get(k.ecode(h))) === anonUid) await redis.del(k.ecode(h));
    },

    async isLocked(h) { return (await redis.exists(k.lock(h))) === 1; },
    /** Count one wrong attempt of the e-mail today; returns the counter. */
    countWrong: (h) => incrWindow(k.wd(h), 86400),
    async lock(h, sec) { return (await redis.set(k.lock(h), '1', 'EX', sec, 'NX')) === 'OK'; },
    async clearWrong(h) { await redis.del(k.wd(h)); },
  };
}

module.exports = { createLoginOtpStore, loginKeys: k };
