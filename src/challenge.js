'use strict';

const crypto = require('node:crypto');
const { fnv1a32, hmacHex, sha256Hex, safeEqual } = require('./utils/random');

/**
 * Proof-of-work: FNV-1a 32-bit over UTF-8 bytes of `${nonce}:${answer}` must be
 * strictly below 2 ** (32 - difficulty). This is a work gate, not a
 * cryptographic KDF: the nonce itself is HMAC-signed by the server.
 */
function powLimit(difficulty) {
  const d = Math.max(0, Math.min(32, Math.floor(Number(difficulty) || 0)));
  return 2 ** (32 - d);
}

function verifyPow(nonce, answer, difficulty) {
  if (typeof answer !== 'number' && typeof answer !== 'string') return false;
  if (!/^\d+$/.test(String(answer))) return false;
  const limit = powLimit(difficulty);
  return fnv1a32(`${nonce}:${answer}`) < limit;
}

/** Reference solver used by tests and tooling; returns null if not found within maxIterations. */
function solvePow(nonce, difficulty, maxIterations = 50_000_000) {
  const limit = powLimit(difficulty);
  for (let answer = 0; answer < maxIterations; answer += 1) {
    if (fnv1a32(`${nonce}:${answer}`) < limit) return answer;
  }
  return null;
}

function keyBytes(secret) {
  if (Buffer.isBuffer(secret)) return secret.length >= 32 ? secret : crypto.createHash('sha256').update(secret).digest();
  return crypto.createHash('sha256').update(String(secret)).digest();
}

function hashUa(ua) {
  return sha256Hex(String(ua || '')).slice(0, 16);
}

function hashIp(ip) {
  return sha256Hex(String(ip || '')).slice(0, 16);
}

function sign(secret, data) {
  return hmacHex(keyBytes(secret), data);
}

function buildChallengeNonce(secret, { vid, uaHash = '', now = Date.now(), difficulty } = {}) {
  const ts = now.toString(36);
  const hasDifficulty = Number.isInteger(difficulty) && difficulty >= 0 && difficulty <= 24;
  const d = hasDifficulty ? String(difficulty) : null;
  const sig = sign(secret, `nonce:${ts}:${d === null ? '' : `${d}:`}${vid || ''}:${uaHash}`).slice(0, 24);
  if (d !== null) return `${ts}.${d}.${sig}`;
  return `${ts}.${sig}`;
}

function verifyChallengeNonce(nonce, secret, { vid, uaHash = '', now = Date.now(), nonceTtlMs = 5 * 60 * 1000 } = {}) {
  if (typeof nonce !== 'string') return false;
  const parts = nonce.split('.');
  if (parts.length !== 2 && parts.length !== 3) return false;
  const [ts36, rawDifficulty, maybeSig] = parts;
  const difficulty = parts.length === 3 ? Number(rawDifficulty) : null;
  if (parts.length === 3 && (!/^(0|[1-9]\d?)$/.test(rawDifficulty) || !Number.isInteger(difficulty) || difficulty > 24)) return false;
  const sig = parts.length === 3 ? maybeSig : rawDifficulty;
  const ts = parseInt(ts36, 36);
  if (!Number.isFinite(ts)) return false;
  if (now - ts > nonceTtlMs || ts - now > 60_000) return false;
  const expected = sign(secret, `nonce:${ts36}:${difficulty === null ? '' : `${rawDifficulty}:`}${vid || ''}:${uaHash}`).slice(0, 24);
  return safeEqual(sig, expected);
}

function challengeNonceDifficulty(nonce) {
  if (typeof nonce !== 'string') return null;
  const parts = nonce.split('.');
  if (parts.length !== 3) return null;
  if (!/^(0|[1-9]\d?)$/.test(parts[1])) return null;
  const difficulty = Number(parts[1]);
  return Number.isInteger(difficulty) && difficulty >= 0 && difficulty <= 24 ? difficulty : null;
}

function base64urlEncode(value) {
  return Buffer.from(value, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64urlDecode(value) {
  let padded = String(value).replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) padded += '=';
  return Buffer.from(padded, 'base64').toString('utf8');
}

function issueClearanceToken(secret, payload) {
  const body = base64urlEncode(JSON.stringify(payload));
  const sig = sign(secret, `clearance:${body}`).slice(0, 32);
  return `${body}.${sig}`;
}

function verifyClearanceToken(token, secret, options = {}) {
  if (typeof token !== 'string' || !token.includes('.')) return { valid: false, reason: 'malformed' };
  const idx = token.lastIndexOf('.');
  const body = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  const expected = sign(secret, `clearance:${body}`).slice(0, 32);
  if (!safeEqual(sig, expected)) return { valid: false, reason: 'bad-signature' };
  let payload;
  try {
    payload = JSON.parse(base64urlDecode(body));
  } catch {
    return { valid: false, reason: 'bad-payload' };
  }
  if (!payload || typeof payload !== 'object') return { valid: false, reason: 'bad-payload' };
  const now = options.now === undefined ? Date.now() : options.now;
  if (!Number.isFinite(payload.e) || payload.e <= now) return { valid: false, reason: 'expired', payload };
  if (options.vid !== undefined && options.vid !== null && payload.v !== options.vid) {
    return { valid: false, reason: 'vid-mismatch', payload };
  }
  if (options.uaHash !== undefined && options.uaHash !== null && payload.u !== options.uaHash) {
    return { valid: false, reason: 'ua-mismatch', payload };
  }
  if (options.ipHash !== undefined && options.ipHash !== null && payload.i !== options.ipHash) {
    return { valid: false, reason: 'ip-mismatch', payload };
  }
  return { valid: true, payload };
}

module.exports = {
  powLimit,
  fnv1a32,
  verifyPow,
  solvePow,
  hashUa,
  hashIp,
  buildChallengeNonce,
  verifyChallengeNonce,
  challengeNonceDifficulty,
  issueClearanceToken,
  verifyClearanceToken,
  keyBytes,
};
