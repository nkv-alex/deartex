'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { resolveConfig, DEFAULTS } = require('../src/config');
const { buildProfile, hashH2Settings } = require('../src/context');
const { combineFindings } = require('../src/signals');
const { ReputationStore } = require('../src/reputation');
const { makeRng, fnv1a32, makeCanary, hmacHex } = require('../src/utils/random');
const ch = require('../src/challenge');
const { pathMatches, isUnderPrefix, appendVary } = require('../src/utils/paths');
const { insertBeforeClosingTag, insertIntoHead, escapeHtml, commentSafe } = require('../src/utils/html');
const { parseCookies, serializeCookie, normalizeIp } = require('../src/utils/headers');

test('config: resolves defaults, clones and clamps', () => {
  const cfg = resolveConfig({ thresholds: { challenge: 10, decoy: 5 }, challenge: { difficulty: 99 }, trustProxy: true });
  assert.equal(cfg.enabled, true);
  assert.equal(cfg.trustProxy, true);
  assert.equal(cfg.thresholds.challenge, 10);
  assert.equal(cfg.thresholds.decoy, 10, 'decoy never below challenge');
  assert.equal(cfg.challenge.difficulty, 24, 'difficulty clamped');
  assert.equal(typeof cfg.secret, 'string');
  assert.ok(cfg.secret.length >= 32);
  assert.equal(cfg.__generatedSecret, true);
  assert.equal(DEFAULTS.trustProxy, false, 'defaults not mutated');
  assert.equal(DEFAULTS.thresholds.decoy, 60);
  assert.notEqual(resolveConfig({}).secret, resolveConfig({}).secret, 'generated secret per instance');
  const fixed = resolveConfig({ secret: 's3cret', detectors: { aiInput: { maxScanBytes: 999999 } } });
  assert.equal(fixed.secret, 's3cret');
  assert.equal(fixed.detectors.aiInput.maxScanBytes, 999999);
  assert.equal(fixed.detectors.aiInput.enabled, true, 'deep merge keeps defaults');
  assert.ok(Array.isArray(fixed.promptInjection.languages));
});

test('random: fnv1a32, deterministic rng, canary', () => {
  assert.equal(fnv1a32('hello'), 0x4f9f2cab);
  assert.equal(typeof fnv1a32('hola ñandú'), 'number');
  const a = makeRng('seed-1');
  const b = makeRng('seed-1');
  const c = makeRng('seed-2');
  const seqA = [a(), a(), a()];
  const seqB = [b(), b(), b()];
  assert.deepEqual(seqA, seqB);
  assert.notDeepEqual(seqA, [c(), c(), c()]);
  for (const x of seqA) assert.ok(x >= 0 && x < 1);
  const canary = makeCanary('DTX-PI', 'secret', 'req-1');
  assert.match(canary, /^DTX-PI-[0-9A-F]{8}$/);
  assert.equal(canary, makeCanary('DTX-PI', 'secret', 'req-1'));
  assert.notEqual(canary, makeCanary('DTX-PI', 'secret', 'req-2'));
  assert.equal(hmacHex('k', 'x').length, 64);
});

test('challenge: PoW solve/verify and difficulty bounds', () => {
  assert.equal(ch.fnv1a32('hello'), 0x4f9f2cab);
  assert.equal(ch.powLimit(0), 2 ** 32);
  assert.equal(ch.powLimit(4), 2 ** 28);
  const nonce = 'abc';
  const answer = ch.solvePow(nonce, 8);
  assert.notEqual(answer, null);
  assert.equal(ch.verifyPow(nonce, answer, 8), true);
  assert.equal(ch.verifyPow(nonce, answer, 16) && ch.verifyPow(nonce, answer, 20), false);
  assert.equal(ch.verifyPow(nonce, '1; DROP TABLE', 8), false);
  assert.equal(ch.verifyPow(nonce, -1, 8), false);
  assert.equal(ch.verifyPow(nonce, 0, 0), true, 'difficulty 0 accepts any numeric answer');
  // Difficulty 24 is solvable within a few seconds on average; use a fixed search budget instead.
  assert.ok(ch.fnv1a32(`${nonce}:${answer}`) < ch.powLimit(8));
});

test('challenge: signed nonce', () => {
  const secret = 'test-secret';
  const now = 1_700_000_000_000;
  const nonce = ch.buildChallengeNonce(secret, { vid: 'abcdef1234567890', uaHash: ch.hashUa('UA'), now });
  assert.match(nonce, /^[0-9a-z]+\.[0-9a-f]{24}$/);
  assert.equal(ch.verifyChallengeNonce(nonce, secret, { vid: 'abcdef1234567890', uaHash: ch.hashUa('UA'), now: now + 1000, nonceTtlMs: 60_000 }), true);
  assert.equal(ch.verifyChallengeNonce(nonce, secret, { vid: 'other', uaHash: ch.hashUa('UA'), now: now + 1000, nonceTtlMs: 60_000 }), false);
  assert.equal(ch.verifyChallengeNonce(nonce, secret, { vid: 'abcdef1234567890', uaHash: ch.hashUa('other'), now: now + 1000, nonceTtlMs: 60_000 }), false);
  assert.equal(ch.verifyChallengeNonce(nonce, 'other-secret', { vid: 'abcdef1234567890', uaHash: ch.hashUa('UA'), now: now + 1000, nonceTtlMs: 60_000 }), false);
  assert.equal(ch.verifyChallengeNonce(nonce, secret, { vid: 'abcdef1234567890', uaHash: ch.hashUa('UA'), now: now + 61_000, nonceTtlMs: 60_000 }), false);
  assert.equal(ch.verifyChallengeNonce('garbage', secret, { vid: 'x' }), false);
  assert.equal(ch.verifyChallengeNonce(null, secret, { vid: 'x' }), false);
});

test('challenge: clearance tokens are signed, expiring and bindable', () => {
  const secret = 'test-secret';
  const now = 1_700_000_000_000;
  const token = ch.issueClearanceToken(secret, { v: 'vid12345678', e: now + 60_000, u: ch.hashUa('UA'), i: ch.hashIp('1.2.3.4') });
  assert.equal(ch.verifyClearanceToken(token, secret, { now }).valid, true);
  assert.equal(ch.verifyClearanceToken(token, secret, { now, vid: 'vid12345678' }).valid, true);
  assert.equal(ch.verifyClearanceToken(token, secret, { now, vid: 'other' }).valid, false);
  assert.equal(ch.verifyClearanceToken(token, secret, { now, uaHash: ch.hashUa('UA') }).valid, true);
  assert.equal(ch.verifyClearanceToken(token, secret, { now, uaHash: ch.hashUa('other') }).reason, 'ua-mismatch');
  assert.equal(ch.verifyClearanceToken(token, secret, { now, ipHash: ch.hashIp('5.6.7.8') }).reason, 'ip-mismatch');
  assert.equal(ch.verifyClearanceToken(token, secret, { now: now + 60_001 }).reason, 'expired');
  assert.equal(ch.verifyClearanceToken(token, 'wrong', { now }).valid, false);
  assert.equal(ch.verifyClearanceToken(`${token}x`, secret, { now }).valid, false);
  assert.equal(ch.verifyClearanceToken('nope', secret, { now }).valid, false);
  assert.equal(ch.verifyClearanceToken(undefined, secret, { now }).valid, false);
});

test('context: buildProfile normalizes request fields', () => {
  const cfg = resolveConfig({ secret: 'x', challenge: { vidCookieName: 'deartex_vid' } });
  const req = {
    method: 'post',
    url: '/api/items?q=hola&q=mundo&x=1',
    httpVersion: '2.0',
    socket: { remoteAddress: '::ffff:192.0.2.10', encrypted: false },
    rawHeaders: [
      'Host', 'example.test:8443',
      'User-Agent', 'Mozilla/5.0 Test',
      'Accept', 'text/html',
      'Cookie', 'a=1; deartex_vid=abcdef1234567890; encoded=hello%20world',
    ],
    headers: {
      host: 'example.test:8443',
      'user-agent': 'Mozilla/5.0 Test',
      accept: 'text/html',
      cookie: 'a=1; deartex_vid=abcdef1234567890; encoded=hello%20world',
    },
    body: { messages: [{ role: 'user', content: 'hi' }] },
  };
  const profile = buildProfile(req, cfg);
  assert.equal(profile.method, 'POST');
  assert.equal(profile.path, '/api/items');
  assert.deepEqual(profile.query, { q: 'mundo', x: '1' });
  assert.equal(profile.queryString, 'q=hola&q=mundo&x=1');
  assert.equal(profile.headers['user-agent'], 'Mozilla/5.0 Test');
  assert.deepEqual(profile.headerOrder, ['host', 'user-agent', 'accept', 'cookie']);
  assert.equal(profile.ip, '192.0.2.10');
  assert.equal(profile.proto, 'http');
  assert.equal(profile.isTls, false);
  assert.equal(profile.host, 'example.test:8443');
  assert.equal(profile.userAgent, 'Mozilla/5.0 Test');
  assert.equal(profile.cookies.a, '1');
  assert.equal(profile.cookies.deartex_vid, 'abcdef1234567890');
  assert.equal(profile.cookies.encoded, 'hello world');
  assert.equal(typeof profile.bodyText, 'string');
  assert.deepEqual(profile.bodyJson, { messages: [{ role: 'user', content: 'hi' }] });
  assert.equal(profile.handshake.source, 'none');
  assert.equal(profile.handshake.tls, null);
  assert.match(profile.requestId, /^[0-9a-f]{16}$/);

  const proxied = buildProfile(
    { ...req, method: 'GET', url: '/', socket: { remoteAddress: '10.0.0.5' }, headers: { ...req.headers, 'x-forwarded-for': '203.0.113.9, 10.0.0.1', 'x-forwarded-proto': 'https', 'x-forwarded-host': 'public.example' } },
    resolveConfig({ secret: 'x', trustProxy: true })
  );
  assert.equal(proxied.ip, '203.0.113.9');
  assert.equal(proxied.proto, 'https');
  assert.equal(proxied.isTls, true);
  assert.equal(proxied.host, 'public.example');
});

test('context: handshake fingerprint headers only read when trusted', () => {
  const baseReq = {
    method: 'GET',
    url: '/',
    headers: { host: 'example.test', 'x-deartex-ja3': '771,4865-4866,0-10-11', 'x-deartex-ja4': 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb', 'x-deartex-h2': '{"headerTableSize":65536,"enablePush":false}' },
  };
  const untrusted = buildProfile(baseReq, resolveConfig({ secret: 'x' }));
  assert.equal(untrusted.handshake.ja3, null);
  assert.equal(untrusted.handshake.source, 'none');

  const trusted = buildProfile(baseReq, resolveConfig({ secret: 'x', detectors: { handshake: { trustHeaders: true } } }));
  assert.equal(trusted.handshake.ja3, '771,4865-4866,0-10-11');
  assert.equal(trusted.handshake.ja3Hash, require('node:crypto').createHash('md5').update('771,4865-4866,0-10-11').digest('hex'));
  assert.equal(trusted.handshake.ja4, 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb');
  assert.deepEqual(trusted.handshake.h2.settings, { headerTableSize: 65536, enablePush: false });
  assert.equal(trusted.handshake.source, 'headers');

  const withH2 = buildProfile({ method: 'GET', url: '/', stream: { session: { remoteSettings: { headerTableSize: 65536, enablePush: true, initialWindowSize: 6291456 } } }, headers: {} }, resolveConfig({ secret: 'x' }));
  assert.equal(withH2.handshake.h2.settings.headerTableSize, 65536);
  assert.equal(withH2.handshake.source, 'socket');
  assert.equal(hashH2Settings({ headerTableSize: 65536, enablePush: false }), hashH2Settings({ enablePush: 0, headerTableSize: 65536 }));

  const viaOption = buildProfile({ method: 'GET', url: '/', headers: {} }, resolveConfig({ secret: 'x' }), { handshake: { ja4: 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb', h2: { settings: { initialWindowSize: 65535 } } } });
  assert.equal(viaOption.handshake.source, 'option');
  assert.equal(viaOption.handshake.ja4, 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb');
  assert.equal(viaOption.handshake.h2.hash, hashH2Settings({ initialWindowSize: 65535 }));
});

test('signals: weighted combine, capping, thresholds and forceTier', () => {
  const cfg = resolveConfig({ thresholds: { challenge: 30, decoy: 60 }, detectors: { browser: { weight: 2 } } });
  const result = combineFindings(
    [
      { detector: 'webfetch', points: 20, tags: ['ua:x'], reasons: ['r1'], classes: ['ai-fetcher'] },
      { detector: 'browser', points: 15, tags: ['ua:x', 'b:y'], reasons: ['r2'], classes: ['headless'] },
    ],
    cfg
  );
  assert.equal(result.score, 50); // 20 + 15*2
  assert.equal(result.tier, 'challenge');
  assert.deepEqual(result.tags.sort(), ['b:y', 'ua:x']);
  assert.equal(result.detectors.browser.weightedPoints, 30);
  assert.equal(result.detectors.browser.weight, 2);

  const capped = combineFindings([{ detector: 'webfetch', points: 90 }, { detector: 'curlJs', points: 80 }], cfg);
  assert.equal(capped.score, 100);
  assert.equal(capped.tier, 'decoy');

  const forced = combineFindings([], cfg, { forceTier: 'decoy', extraTags: ['honeypot'], extraPoints: 0 });
  assert.equal(forced.tier, 'decoy');
  assert.deepEqual(forced.tags, ['honeypot']);

  const malformed = combineFindings([null, { detector: 'webfetch', points: 'bad', tags: 'nope', reasons: [1, 'ok'] }, 42], cfg);
  assert.equal(malformed.score, 0);
  assert.equal(malformed.tier, 'serve');
  assert.deepEqual(malformed.reasons, ['ok']);
});

test('reputation: flag, expiry and eviction', () => {
  let now = 1000;
  const store = new ReputationStore({ maxEntries: 10, ttlMs: 5000, now: () => now });
  store.flag('k1', 'webdriver');
  assert.equal(store.isFlagged('k1'), true);
  assert.equal(store.get('k1').reason, 'webdriver');
  now += 5001;
  assert.equal(store.isFlagged('k1'), false);
  store.flag('k2', 'test', 1000);
  now += 999;
  assert.equal(store.isFlagged('k2'), true);
  now += 1;
  assert.equal(store.isFlagged('k2'), false);
  for (let i = 0; i < 15; i += 1) store.flag(`key-${i}`, 'r');
  assert.ok(store.size <= 10, 'bounded to maxEntries');
  assert.equal(store.isFlagged('key-0'), false);
  assert.equal(store.isFlagged('key-14'), true);
  store.unflag('key-14');
  assert.equal(store.isFlagged('key-14'), false);
  store.flag('', 'nothing');
  store.clear();
  assert.equal(store.size, 0);
});

test('utils: paths, html, headers', () => {
  assert.equal(pathMatches('/health', ['/health']), true);
  assert.equal(pathMatches('/healthz', ['/health']), false);
  assert.equal(pathMatches('/api/v1/users', ['/api']), true);
  assert.equal(pathMatches('/apix', ['/api']), false);
  assert.equal(pathMatches('/static/app.js', [/\.js$/]), true);
  assert.equal(isUnderPrefix('/__deartex/decoy', '/__deartex/decoy/'), true);
  assert.equal(isUnderPrefix('/__deartex/decoyx', '/__deartex/decoy'), false);
  assert.equal(appendVary('Accept-Encoding', 'User-Agent'), 'Accept-Encoding, User-Agent');
  assert.equal(appendVary('Accept-Encoding, user-agent', 'User-Agent'), 'Accept-Encoding, user-agent');
  assert.equal(appendVary('', 'User-Agent'), 'User-Agent');

  assert.equal(insertBeforeClosingTag('<html><body><p>x</p></body></html>', 'body', '<i>y</i>'), '<html><body><p>x</p><i>y</i></body></html>');
  assert.equal(insertBeforeClosingTag('<p>fragment</p>', 'body', '<i>y</i>'), '<p>fragment</p><i>y</i>');
  assert.equal(insertIntoHead('<html><head><title>t</title></head><body>b</body></html>', '<meta x>'), '<html><head><title>t</title><meta x></head><body>b</body></html>');
  assert.equal(insertIntoHead('<body>b</body>', '<meta x>'), '<body>b<meta x></body>');
  assert.equal(escapeHtml('<a href="x">&\'</a>'), '&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;');
  assert.ok(!commentSafe('a--b-').includes('--'));
  assert.equal(commentSafe('a--b-').endsWith('- '), true);

  assert.deepEqual(parseCookies('a=1; b=two%20words; malformed; c="quoted"'), { a: '1', b: 'two words', c: 'quoted' });
  assert.equal(serializeCookie('x', 'a b', { maxAge: 60, path: '/', secure: true }), 'x=a%20b; Max-Age=60; Path=/; HttpOnly; SameSite=Lax; Secure');
  assert.equal(normalizeIp('::ffff:10.1.2.3'), '10.1.2.3');
  assert.equal(normalizeIp('fe80::1%eth0'), 'fe80::1');
});
