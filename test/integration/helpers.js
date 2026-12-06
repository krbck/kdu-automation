// Shared helpers for the OTP integration scripts (emulators + local docker redis; never production).
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');

const PROJECT = 'demo-kdu-otp';
const DB_URL = `https://${PROJECT}-default-rtdb.firebaseio.com`;
const REDIS_PORT = Number(process.env.OTP_IT_REDIS_PORT || 6391);
const CONTAINER = 'kdu-otp-it-redis';

/** Env that points the Admin SDK at the emulators (refuses to run without them). */
function emulatorEnv() {
  if (!process.env.FIREBASE_DATABASE_EMULATOR_HOST || !process.env.FIREBASE_AUTH_EMULATOR_HOST) {
    throw new Error('FIREBASE_DATABASE_EMULATOR_HOST / FIREBASE_AUTH_EMULATOR_HOST not set: run via `firebase emulators:exec` (see package.json test:otp-integration)');
  }
  return {
    FIREBASE_DATABASE_EMULATOR_HOST: process.env.FIREBASE_DATABASE_EMULATOR_HOST,
    FIREBASE_AUTH_EMULATOR_HOST: process.env.FIREBASE_AUTH_EMULATOR_HOST,
    GCLOUD_PROJECT: PROJECT,
    FIREBASE_DATABASE_URL: DB_URL,
  };
}

/** Throwaway service account (the emulators do not check it; keeps real credentials out of the picture). */
function fakeServiceAccountJson() {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
  return JSON.stringify({ type: 'service_account', project_id: PROJECT, private_key: privateKey, client_email: `fake@${PROJECT}.iam.gserviceaccount.com` });
}

function startRedis() {
  try { execFileSync('docker', ['rm', '-f', CONTAINER], { stdio: 'ignore' }); } catch { /* none */ }
  execFileSync('docker', ['run', '-d', '--rm', '--name', CONTAINER, '-p', `127.0.0.1:${REDIS_PORT}:6379`, 'redis:7-alpine'], { stdio: 'ignore' });
}
function stopRedis() { try { execFileSync('docker', ['rm', '-f', CONTAINER], { stdio: 'ignore' }); } catch { /* gone */ } }

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, { timeout = 15000, interval = 100, what = 'condition' } = {}) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeout) throw new Error(`timeout waiting for ${what}`);
    await sleep(interval);
  }
}

module.exports = { PROJECT, DB_URL, REDIS_PORT, emulatorEnv, fakeServiceAccountJson, startRedis, stopRedis, sleep, waitFor };
