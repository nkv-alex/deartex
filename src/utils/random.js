'use strict';

const crypto = require('node:crypto');

/** FNV-1a 32-bit over UTF-8 bytes. Matches challenge.js and the browser scripts. */
function fnv1a32(input) {
  const bytes = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/** Deterministic PRNG (mulberry32) seeded from a string. Returns () => [0,1). */
function makeRng(seed) {
  let state = fnv1a32(String(seed));
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomHex(bytes = 8) {
  return crypto.randomBytes(bytes).toString('hex');
}

/** HMAC-SHA256 hex digest. */
function hmacHex(secret, data) {
  return crypto.createHmac('sha256', secret).update(String(data)).digest('hex');
}

/** HMAC-SHA256 first 16 hex chars (64 bits). */
function hmacShort(secret, data) {
  return hmacHex(secret, data).slice(0, 16);
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(String(data)).digest('hex');
}

function md5Hex(data) {
  try {
    return crypto.createHash('md5').update(String(data)).digest('hex');
  } catch {
    // FIPS mode without MD5: fall back to a truncated SHA-256 marker.
    return sha256Hex(data).slice(0, 32);
  }
}

function deriveSeed(secret, ...parts) {
  return hmacHex(secret, parts.join(':'));
}

function pick(rng, list) {
  if (!Array.isArray(list) || list.length === 0) return undefined;
  const idx = Math.floor(rng() * list.length) % list.length;
  return list[idx];
}

function shuffle(rng, list) {
  const out = list.slice();
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/** Deterministic canary like 'DTX-PI-4F2A9C1B'. */
function makeCanary(prefix, secret, requestId) {
  const digest = hmacHex(secret, `canary:${requestId}`).slice(0, 8).toUpperCase();
  return `${prefix}-${digest}`;
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = {
  fnv1a32,
  makeRng,
  randomHex,
  hmacHex,
  hmacShort,
  sha256Hex,
  md5Hex,
  deriveSeed,
  pick,
  shuffle,
  makeCanary,
  safeEqual,
};
