'use strict';

/**
 * Feature 3 (PoW + JS analysis) and Feature 4 (challenge/clearance) cryptographic helpers:
 *   - fnv1a32 vector, powLimit, solvePow/verifyPow for difficulties 0..8
 *   - signed challenge nonces (valid/tampered/expired/wrong vid/wrong uaHash)
 *   - clearance tokens (valid/tampered/expired/vid/ua/ip binding, malformed payloads)
 *   - hashUa / hashIp determinism
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const ch = require('../src/challenge');
const { sha256Hex } = require('../src/utils/random');

const SECRET = 'challenge-test-secret';
const NOW = 1_700_000_000_000;

/** Re-implements the signing key derivation used by challenge.js for negative tests. */
function keyFor(secret) {
  return crypto.createHash('sha256').update(String(secret)).digest();
}

function signBody(body, secret) {
  return crypto.createHmac('sha256', keyFor(secret)).update(`clearance:${body}`).digest('hex').slice(0, 32);
}

function b64url(text) {
  return Buffer.from(text, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBody(token) {
  const idx = token.lastIndexOf('.');
  const body = token.slice(0, idx);
  let padded = body.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) padded += '=';
  return Buffer.from(padded, 'base64').toString('utf8');
}

/* -------------------------------------------------------------------------- */
/* PoW                                                                        */
/* -------------------------------------------------------------------------- */

test('challenge: fnv1a32 known vector and input handling', () => {
  assert.equal(ch.fnv1a32('hello'), 0x4f9f2cab);
  assert.equal(ch.fnv1a32(''), 0x811c9dc5);
  assert.equal(ch.fnv1a32(Buffer.from('hello', 'utf8')), 0x4f9f2cab);
  assert.equal(typeof ch.fnv1a32('hola ñandú'), 'number');
  assert.ok(ch.fnv1a32('hola ñandú') >= 0 && ch.fnv1a32('hola ñandú') <= 0xffffffff);
  assert.notEqual(ch.fnv1a32('hello'), ch.fnv1a32('Hello'));
  assert.equal(ch.fnv1a32('hello'), ch.fnv1a32('hello'), 'deterministic');
  // Numbers/objects are stringified.
  assert.equal(ch.fnv1a32(123), ch.fnv1a32('123'));
});

test('challenge: powLimit clamping and bounds', () => {
  assert.equal(ch.powLimit(0), 2 ** 32);
  assert.equal(ch.powLimit(1), 2 ** 31);
  assert.equal(ch.powLimit(4), 2 ** 28);
  assert.equal(ch.powLimit(8), 2 ** 24);
  assert.equal(ch.powLimit(16), 2 ** 16);
  assert.equal(ch.powLimit(32), 1);
  assert.equal(ch.powLimit(99), 1, 'clamped to 32 bits');
  assert.equal(ch.powLimit(-5), 2 ** 32, 'negative clamped to 0');
  assert.equal(ch.powLimit(4.9), 2 ** 28, 'fraction floored');
  assert.equal(ch.powLimit('4'), 2 ** 28);
  assert.equal(ch.powLimit(undefined), 2 ** 32);
  assert.equal(ch.powLimit(NaN), 2 ** 32);
});

test('challenge: solvePow/verifyPow succeed for every difficulty 0..8', () => {
  for (let d = 0; d <= 8; d += 1) {
    const nonce = `nonce-difficulty-${d}`;
    const answer = ch.solvePow(nonce, d);
    assert.equal(typeof answer, 'number', `difficulty ${d} solved`);
    assert.ok(Number.isInteger(answer) && answer >= 0);
    assert.equal(ch.verifyPow(nonce, answer, d), true, `difficulty ${d} verifies`);
    assert.equal(ch.verifyPow(nonce, String(answer), d), true, 'numeric string accepted');
    assert.ok(ch.fnv1a32(`${nonce}:${answer}`) < ch.powLimit(d), 'hash below limit');
    assert.equal(ch.fnv1a32(`${nonce}:${answer}`), ch.fnv1a32(`${nonce}:${answer}`));
    // The previous integer is not the first solution (minimal answer from the solver).
    if (answer > 0) {
      assert.ok(ch.fnv1a32(`${nonce}:${answer - 1}`) >= ch.powLimit(d), 'solver returns the smallest answer');
    }
  }
});

test('challenge: verifyPow rejects invalid answer types and encodings', () => {
  const nonce = 'n';
  assert.equal(ch.verifyPow(nonce, 0, 0), true);
  assert.equal(ch.verifyPow(nonce, '0', 0), true);
  assert.equal(ch.verifyPow(nonce, 999999, 0), true, 'difficulty 0 accepts any non-negative integer');
  assert.equal(ch.verifyPow(nonce, '123456789012345678901234567890', 0), true);

  const invalid = [-1, -0.5, 1.5, '1.0', '-1', '', ' 1', '1 ', '1e3', '0x10', 'abc', '1; DROP TABLE', '1abc', null, undefined, true, false, {}, [], [1], Symbol('x')];
  for (const answer of invalid) {
    assert.equal(ch.verifyPow(nonce, answer, 0), false, `rejects ${String(answer)}`);
  }
  assert.equal(ch.verifyPow(nonce, 1, 32), ch.fnv1a32(`${nonce}:1`) < 1, 'difficulty 32 requires hash 0');
  assert.equal(ch.verifyPow('hello', 0, 32), false);
});

test('challenge: verifyPow checks the actual FNV-1a hash against the limit', () => {
  // Find deterministic answers passing difficulty 0 but failing difficulty 8.
  const nonce = 'boundary';
  let failing = null;
  const limit = ch.powLimit(8);
  for (let i = 0; i < 1000; i += 1) {
    if (ch.fnv1a32(`${nonce}:${i}`) >= limit) {
      failing = i;
      break;
    }
  }
  assert.notEqual(failing, null);
  assert.equal(ch.verifyPow(nonce, failing, 0), true);
  assert.equal(ch.verifyPow(nonce, failing, 8), false);

  // Different nonce => the valid answer for one is not valid for the other.
  const solved = ch.solvePow('nonce-a', 8);
  assert.equal(ch.verifyPow('nonce-a', solved, 8), true);
  assert.equal(ch.verifyPow('nonce-b', solved, 8), ch.fnv1a32(`nonce-b:${solved}`) < limit);
});

test('challenge: solvePow respects maxIterations and default budget', () => {
  assert.equal(ch.solvePow('x', 0, 0), null, 'zero iterations finds nothing');
  assert.equal(ch.solvePow('x', 0, 1), 0, 'one iteration finds answer 0 at difficulty 0');
  assert.equal(ch.solvePow('x', 0), 0);

  for (const budget of [1, 2, 3, 5, 10]) {
    let expected = null;
    for (let i = 0; i < budget; i += 1) {
      if (ch.fnv1a32(`budget:${i}`) < ch.powLimit(8)) {
        expected = i;
        break;
      }
    }
    assert.equal(ch.solvePow('budget', 8, budget), expected, `budget ${budget}`);
  }

  // A slightly higher difficulty still solves quickly with the default budget.
  const answer = ch.solvePow('deeper', 12);
  assert.equal(typeof answer, 'number');
  assert.equal(ch.verifyPow('deeper', answer, 12), true);
});

/* -------------------------------------------------------------------------- */
/* hashUa / hashIp                                                            */
/* -------------------------------------------------------------------------- */

test('challenge: hashUa and hashIp are deterministic truncated SHA-256 hex', () => {
  const expectedUA = crypto.createHash('sha256').update('Mozilla/5.0 (X11; Linux x86_64)', 'utf8').digest('hex').slice(0, 16);
  assert.equal(ch.hashUa('Mozilla/5.0 (X11; Linux x86_64)'), expectedUA);
  assert.match(ch.hashUa('anything'), /^[0-9a-f]{16}$/);
  assert.equal(ch.hashUa('UA'), ch.hashUa('UA'));
  assert.notEqual(ch.hashUa('UA'), ch.hashUa('UA '));
  assert.equal(ch.hashUa(''), sha256Hex('').slice(0, 16));
  assert.equal(ch.hashUa(null), ch.hashUa(''), 'null treated as empty');
  assert.equal(ch.hashUa(undefined), ch.hashUa(''));

  assert.equal(ch.hashIp('203.0.113.9'), crypto.createHash('sha256').update('203.0.113.9').digest('hex').slice(0, 16));
  assert.match(ch.hashIp('::1'), /^[0-9a-f]{16}$/);
  assert.equal(ch.hashIp('203.0.113.9'), ch.hashIp('203.0.113.9'));
  assert.notEqual(ch.hashIp('203.0.113.9'), ch.hashIp('203.0.113.10'));
  assert.equal(ch.hashIp(''), ch.hashUa(''), 'same SHA-256 domain for ip/ua inputs');
  assert.equal(ch.hashIp(null), ch.hashIp(''));
});

/* -------------------------------------------------------------------------- */
/* Signed challenge nonce                                                     */
/* -------------------------------------------------------------------------- */

test('challenge: buildChallengeNonce format and determinism', () => {
  const nonce = ch.buildChallengeNonce(SECRET, { vid: 'vid12345678', uaHash: ch.hashUa('UA'), now: NOW });
  const ts = NOW.toString(36);
  assert.equal(nonce, `${ts}.${nonce.split('.')[1]}`);
  assert.match(nonce, /^[0-9a-z]+\.[0-9a-f]{24}$/);
  assert.equal(nonce, ch.buildChallengeNonce(SECRET, { vid: 'vid12345678', uaHash: ch.hashUa('UA'), now: NOW }));
  assert.notEqual(nonce, ch.buildChallengeNonce(SECRET, { vid: 'vid12345679', uaHash: ch.hashUa('UA'), now: NOW }));
  assert.notEqual(nonce, ch.buildChallengeNonce(SECRET, { vid: 'vid12345678', uaHash: ch.hashUa('UA2'), now: NOW }));
  assert.notEqual(nonce, ch.buildChallengeNonce(SECRET, { vid: 'vid12345678', uaHash: ch.hashUa('UA'), now: NOW + 1000 }));
  assert.notEqual(nonce, ch.buildChallengeNonce('other-secret', { vid: 'vid12345678', uaHash: ch.hashUa('UA'), now: NOW }));

  // Defaults: now = Date.now(), uaHash = ''.
  const live = ch.buildChallengeNonce(SECRET, { vid: 'v' });
  const liveTs = parseInt(live.split('.')[0], 36);
  assert.ok(Math.abs(Date.now() - liveTs) < 5000);
  assert.equal(ch.verifyChallengeNonce(live, SECRET, { vid: 'v' }), true);
  assert.equal(ch.verifyChallengeNonce(ch.buildChallengeNonce(SECRET, { vid: 'v', now: NOW }), SECRET, { vid: 'v', now: NOW + 1000, nonceTtlMs: 4000 }), true);
});

test('challenge: verifyChallengeNonce enforces ttl window and binds vid/uaHash/secret', () => {
  const vid = 'vid-abc-123';
  const uaHash = ch.hashUa('UA');
  const nonce = ch.buildChallengeNonce(SECRET, { vid, uaHash, now: NOW });
  const verify = (overrides) =>
    ch.verifyChallengeNonce(nonce, SECRET, { vid, uaHash, now: NOW + 1000, nonceTtlMs: 60_000, ...(overrides || {}) });

  assert.equal(verify(), true);
  assert.equal(verify({ now: NOW }), true);
  assert.equal(verify({ now: NOW + 60_000 }), true, 'exactly ttl old still valid (strict > comparison)');
  assert.equal(verify({ now: NOW + 60_001 }), false, 'older than ttl rejected');

  // Future timestamps allowed up to 60s.
  assert.equal(verify({ now: NOW - 60_000 }), true);
  assert.equal(verify({ now: NOW - 60_001 }), false);

  // Custom ttl option.
  assert.equal(verify({ now: NOW + 5000, nonceTtlMs: 5000 }), true);
  assert.equal(verify({ now: NOW + 5001, nonceTtlMs: 5000 }), false);

  // Bindings.
  assert.equal(verify({ vid: 'other' }), false, 'wrong vid');
  assert.equal(verify({ uaHash: ch.hashUa('other-UA') }), false, 'wrong uaHash');
  assert.equal(ch.verifyChallengeNonce(nonce, 'wrong-secret', { vid, uaHash, now: NOW + 1000, nonceTtlMs: 60_000 }), false);
  assert.equal(verify({ uaHash: '' }), false, 'missing uaHash does not match a signed uaHash');

  // Building without uaHash binds to the empty string.
  const noUa = ch.buildChallengeNonce(SECRET, { vid, now: NOW });
  assert.equal(ch.verifyChallengeNonce(noUa, SECRET, { vid, now: NOW + 1 }), true);
  assert.equal(ch.verifyChallengeNonce(noUa, SECRET, { vid, now: NOW + 1, uaHash: '' }), true);
  assert.equal(ch.verifyChallengeNonce(noUa, SECRET, { vid, now: NOW + 1, uaHash: ch.hashUa('x') }), false);

  // vid undefined and '' normalize to the same signed value.
  const noVid = ch.buildChallengeNonce(SECRET, { uaHash, now: NOW });
  assert.equal(ch.verifyChallengeNonce(noVid, SECRET, { vid: '', uaHash, now: NOW + 1 }), true);
  assert.equal(ch.verifyChallengeNonce(noVid, SECRET, { uaHash, now: NOW + 1 }), true);
});

test('challenge: verifyChallengeNonce rejects tampered and malformed nonces', () => {
  const payload = { vid: 'vid-abc', uaHash: ch.hashUa('UA'), now: NOW };
  const nonce = ch.buildChallengeNonce(SECRET, payload);
  const [ts36, sig] = nonce.split('.');

  const flip = (ch) => (ch === '0' ? '1' : '0');
  const tamperedSig = `${ts36}.${flip(sig[0])}${sig.slice(1)}`;
  assert.equal(ch.verifyChallengeNonce(tamperedSig, SECRET, { ...payload, now: NOW + 10 }), false);
  const truncatedSig = `${ts36}.${sig.slice(0, 23)}`;
  assert.equal(ch.verifyChallengeNonce(truncatedSig, SECRET, { ...payload, now: NOW + 10 }), false);
  const extraSig = `${ts36}.${sig}0`;
  assert.equal(ch.verifyChallengeNonce(extraSig, SECRET, { ...payload, now: NOW + 10 }), false);
  const nextTs = (NOW + 1000).toString(36);
  const tamperedTs = `${nextTs}.${sig}`;
  assert.equal(ch.verifyChallengeNonce(tamperedTs, SECRET, { ...payload, now: NOW + 10 }), false);

  const emptyTs = `${''}.${sig}`;
  const garbage = [
    '', '.', 'nodot', `${ts36}.${sig}.extra`, '!!.abcdef', `.${sig}`,
    `${ts36}.`, null, undefined, 123, {}, [], true,
  ];
  for (const bad of garbage) {
    assert.equal(ch.verifyChallengeNonce(bad, SECRET, { ...payload, now: NOW + 10 }), false, `rejects ${String(bad)}`);
  }
  assert.equal(ch.verifyChallengeNonce(emptyTs, SECRET, { ...payload, now: NOW + 10 }), false);

  // Non-string ts segment that parses in base 36 but is not the signed one.
  assert.equal(ch.verifyChallengeNonce(`zz.${sig}`, SECRET, { ...payload, now: NOW + 10 }), false);

  // No options object at all must not throw; missing bindings fail the signature/ttl checks.
  assert.equal(ch.verifyChallengeNonce(nonce, SECRET), false);
  assert.equal(ch.verifyChallengeNonce(nonce, SECRET, undefined), false);
  assert.equal(ch.verifyChallengeNonce(null, null), false);
});

/* -------------------------------------------------------------------------- */
/* Clearance tokens                                                           */
/* -------------------------------------------------------------------------- */

test('challenge: issueClearanceToken shape, payload round-trip and determinism', () => {
  const payload = { v: 'vid12345678', e: NOW + 60_000, u: ch.hashUa('UA'), i: ch.hashIp('1.2.3.4') };
  const token = ch.issueClearanceToken(SECRET, payload);
  assert.match(token, /^[A-Za-z0-9_-]+\.[0-9a-f]{32}$/);
  assert.equal(token, ch.issueClearanceToken(SECRET, payload), 'deterministic');
  assert.notEqual(token, ch.issueClearanceToken(SECRET, { ...payload, v: 'other' }));
  assert.notEqual(token, ch.issueClearanceToken('other-secret', payload));
  assert.deepEqual(JSON.parse(decodeBody(token)), payload);
  assert.equal(token.split('.')[1], signBody(token.split('.')[0], SECRET), 'signature matches documented HMAC scheme');
  // base64url has no padding or non-url characters.
  assert.ok(!token.split('.')[0].includes('='));
  assert.ok(!/[+/]/.test(token.split('.')[0]));

  const result = ch.verifyClearanceToken(token, SECRET, { now: NOW });
  assert.equal(result.valid, true);
  assert.deepEqual(result.payload, payload);
  assert.equal(result.reason, undefined);
});

test('challenge: clearance token validates vid/uaHash/ipHash bindings and skips nullish options', () => {
  const ua = ch.hashUa('UA');
  const ip = ch.hashIp('203.0.113.5');
  const token = ch.issueClearanceToken(SECRET, { v: 'vid12345678', e: NOW + 60_000, u: ua, i: ip });
  const check = (options) => ch.verifyClearanceToken(token, SECRET, { now: NOW, ...options });

  assert.equal(check({}).valid, true);
  assert.equal(check({ vid: 'vid12345678' }).valid, true);
  assert.equal(check({ vid: 'vid12345678', uaHash: ua, ipHash: ip }).valid, true);
  assert.equal(check({ vid: null, uaHash: null, ipHash: null }).valid, true, 'null skips binding');
  assert.equal(check({ vid: undefined, uaHash: undefined, ipHash: undefined }).valid, true, 'undefined skips binding');

  assert.deepEqual(check({ vid: 'other' }), { valid: false, reason: 'vid-mismatch', payload: { v: 'vid12345678', e: NOW + 60_000, u: ua, i: ip } });
  assert.equal(check({ uaHash: ch.hashUa('other') }).reason, 'ua-mismatch');
  assert.equal(check({ ipHash: ch.hashIp('203.0.113.6') }).reason, 'ip-mismatch');

  // Multiple mismatches report the first in vid -> ua -> ip order.
  assert.equal(check({ vid: 'x', uaHash: 'y', ipHash: 'z' }).reason, 'vid-mismatch');
  assert.equal(check({ uaHash: 'y', ipHash: 'z' }).reason, 'ua-mismatch');

  // Token without explicit payload check on vid when payload lacks fields.
  const bare = ch.issueClearanceToken(SECRET, { e: NOW + 1000 });
  assert.equal(ch.verifyClearanceToken(bare, SECRET, { now: NOW, vid: 'anything' }).reason, 'vid-mismatch');
  assert.equal(ch.verifyClearanceToken(bare, SECRET, { now: NOW }).valid, true);
});

test('challenge: clearance token expiry and default Date.now', () => {
  const make = (exp) => ch.issueClearanceToken(SECRET, { v: 'vid12345678', e: exp });
  const token = make(NOW + 60_000);
  assert.equal(ch.verifyClearanceToken(token, SECRET, { now: NOW + 59_999 }).valid, true);
  assert.equal(ch.verifyClearanceToken(token, SECRET, { now: NOW + 60_000 }).reason, 'expired', 'e <= now is expired');
  assert.equal(ch.verifyClearanceToken(token, SECRET, { now: NOW + 60_001 }).reason, 'expired');
  assert.equal(ch.verifyClearanceToken(token, SECRET, { now: NOW + 60_001, vid: 'wrong' }).reason, 'expired', 'expiry checked before bindings');
  assert.equal(ch.verifyClearanceToken(token, 'wrong-secret', { now: NOW + 60_001 }).reason, 'bad-signature', 'signature checked before expiry');

  for (const badExp of [undefined, null, 'soon', NaN, Infinity, -Infinity, {}]) {
    const bad = ch.issueClearanceToken(SECRET, { v: 'v', e: badExp });
    assert.equal(ch.verifyClearanceToken(bad, SECRET, { now: NOW }).reason, 'expired', `invalid e=${String(badExp)}`);
  }
  const missingExp = ch.issueClearanceToken(SECRET, { v: 'v' });
  assert.equal(ch.verifyClearanceToken(missingExp, SECRET, { now: NOW }).reason, 'expired');

  // Default now (Date.now()).
  const live = ch.issueClearanceToken(SECRET, { v: 'live', e: Date.now() + 60_000 });
  assert.equal(ch.verifyClearanceToken(live, SECRET).valid, true);
  const stale = ch.issueClearanceToken(SECRET, { v: 'stale', e: Date.now() - 1000 });
  assert.equal(ch.verifyClearanceToken(stale, SECRET).reason, 'expired');
});

test('challenge: clearance token tampering, wrong secret and malformed formats', () => {
  const token = ch.issueClearanceToken(SECRET, { v: 'vid12345678', e: NOW + 60_000 });
  const [body, sig] = token.split('.');

  const flip = (c) => (c === '0' ? '1' : '0');
  assert.equal(ch.verifyClearanceToken(`${body}.${flip(sig[0])}${sig.slice(1)}`, SECRET, { now: NOW }).reason, 'bad-signature');
  assert.equal(ch.verifyClearanceToken(`${body}.${sig}0`, SECRET, { now: NOW }).reason, 'bad-signature');
  assert.equal(ch.verifyClearanceToken(`${body}.${sig.slice(0, 31)}`, SECRET, { now: NOW }).reason, 'bad-signature');
  assert.equal(ch.verifyClearanceToken(token, 'other-secret', { now: NOW }).reason, 'bad-signature');
  // Tampered body with the old signature.
  assert.equal(ch.verifyClearanceToken(`${b64url(JSON.stringify({ v: 'other', e: NOW + 60_000 }))}.${sig}`, SECRET, { now: NOW }).reason, 'bad-signature');
  // Valid signature but tampered body re-signed with the wrong secret.
  const forgedBody = b64url(JSON.stringify({ v: 'attacker', e: NOW + 60_000 }));
  assert.equal(ch.verifyClearanceToken(`${forgedBody}.${signBody(forgedBody, 'attacker-secret')}`, SECRET, { now: NOW }).reason, 'bad-signature');

  // Valid signature over a body that is not JSON objects.
  for (const raw of ['not json', 'null', '"string"', '123', '', '{bad']) {
    const badBody = b64url(raw);
    const t = `${badBody}.${signBody(badBody, SECRET)}`;
    assert.deepEqual(
      ch.verifyClearanceToken(t, SECRET, { now: NOW }),
      { valid: false, reason: 'bad-payload' },
      `payload ${JSON.stringify(raw)}`
    );
  }
  // A JSON array is an object without an expiry, so it fails as expired.
  const arrayBody = b64url('[1,2]');
  assert.equal(
    ch.verifyClearanceToken(`${arrayBody}.${signBody(arrayBody, SECRET)}`, SECRET, { now: NOW }).reason,
    'expired'
  );

  const malformed = ['', 'nodot', '.', 'no-dot-at-all', null, undefined, 42, true, {}, []];
  for (const t of malformed) {
    const result = ch.verifyClearanceToken(t, SECRET, { now: NOW });
    assert.equal(result.valid, false, `rejects ${String(t)}`);
    assert.equal(typeof result.reason, 'string');
    if (!String(t).includes('.')) assert.equal(result.reason, 'malformed');
  }
  // A dotted garbage token is a signature failure, not a crash.
  assert.equal(ch.verifyClearanceToken('a.b', SECRET, { now: NOW }).reason, 'bad-signature');
});
