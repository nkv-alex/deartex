'use strict';

/**
 * Feature 3/5/6/7 shared infrastructure:
 *   - resolveConfig: merge, validation, clamping, array normalization
 *   - buildProfile: request normalization (method/path/query/headers/cookies/ip/proxy/TLS/handshake)
 *   - hashH2Settings + headerOrder
 *   - combineFindings: weights, thresholds, capping, forceTier, malformed input
 *   - ReputationStore: TTL, eviction, flag/unflag/clear
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { resolveConfig, DEFAULTS } = require('../src/config');
const {
  buildProfile,
  hashH2Settings,
  parseHeaderOrder,
  BODY_LIMIT,
} = require('../src/context');
const { combineFindings, normalizeFinding, DETECTOR_NAMES } = require('../src/signals');
const { ReputationStore } = require('../src/reputation');
const { md5Hex, sha256Hex } = require('../src/utils/random');

/* -------------------------------------------------------------------------- */
/* resolveConfig                                                              */
/* -------------------------------------------------------------------------- */

test('config: defaults are intact and a fresh object is returned per call', () => {
  const a = resolveConfig();
  const b = resolveConfig({});
  assert.notEqual(a, b);
  assert.notEqual(a.thresholds, b.thresholds);
  assert.notEqual(a.detectors.browser, b.detectors.browser);
  assert.equal(a.enabled, DEFAULTS.enabled);
  assert.equal(a.thresholds.challenge, 35);
  assert.equal(a.thresholds.decoy, 60);
  assert.equal(a.challenge.difficulty, 14);
  assert.equal(a.decoy.status, 200);
  assert.equal(a.transform.maxHtmlBytes, 2 * 1024 * 1024);
  assert.equal(a.detectors.aiInput.maxScanBytes, 16384);
  assert.equal(a.detectors.browser.flagThreshold, 40);
  assert.equal(a.reputation.maxEntries, 5000);
  assert.equal(a.reputation.ttlMs, 30 * 60 * 1000);
  assert.equal(a.tarpit.enabled, false);
  assert.equal(a.trustProxy, false);
  assert.equal(a.onEvent, null);
  assert.deepEqual(a.promptInjection.channels, {
    comments: true,
    hiddenDiv: true,
    template: true,
    meta: true,
    attributes: true,
    headers: true,
    json: true,
  });

  // Mutating the resolved config must never leak into DEFAULTS.
  a.thresholds.challenge = 99;
  a.exclusions.paths.push('/x');
  a.detectors.webfetch.extraUserAgents.push('bot');
  assert.equal(DEFAULTS.thresholds.challenge, 35);
  assert.deepEqual(DEFAULTS.exclusions.paths, []);
  assert.deepEqual(DEFAULTS.detectors.webfetch.extraUserAgents, []);
});

test('config: missing secret generates a unique 64-hex secret per instance', () => {
  const s1 = resolveConfig({});
  const s2 = resolveConfig({ secret: null });
  const s3 = resolveConfig({ secret: '' });
  for (const cfg of [s1, s2, s3]) {
    assert.match(cfg.secret, /^[0-9a-f]{64}$/);
    assert.equal(cfg.__generatedSecret, true);
    assert.equal(cfg.secret, cfg.secret, 'stable inside one instance object');
  }
  assert.notEqual(s1.secret, s2.secret);
  assert.notEqual(s2.secret, s3.secret);

  const explicit = resolveConfig({ secret: 'my-secret' });
  assert.equal(explicit.secret, 'my-secret');
  assert.equal(explicit.__generatedSecret, undefined);

  const fromBuffer = resolveConfig({ secret: Buffer.from('abcdef', 'utf8') });
  assert.equal(fromBuffer.secret, '616263646566');
  assert.equal(fromBuffer.__generatedSecret, undefined);

  const fromNumber = resolveConfig({ secret: 12345 });
  assert.equal(fromNumber.secret, '12345');
});

test('config: validates optional database adapter methods', () => {
  const adapter = { isAllowlisted: async () => false };
  assert.equal(resolveConfig({ database: adapter }).database.isAllowlisted, adapter.isAllowlisted);
  assert.throws(
    () => resolveConfig({ database: { isAllowlisted: true } }),
    /database\.isAllowlisted must be a function/
  );
  assert.throws(() => resolveConfig({ database: 'sqlite' }), /database must be an object/);
});

test('config: deep merge preserves defaults, overrides nested keys, preserves arrays', () => {
  const cfg = resolveConfig({
    thresholds: { challenge: 20 },
    detectors: {
      browser: { probePath: '/p.js' },
      webfetch: { extraUserAgents: ['MyBot/1.0'], allowUserAgents: ['Friendly/2'] },
    },
    promptInjection: { languages: ['en', 'es'], channels: { json: false } },
    metadata: {
      extraMeta: [{ name: 'x-build', content: 'abc' }],
      decoyHeaders: { 'X-Fake': 'yes' },
    },
    exclusions: { methods: ['get', 'Post', 'DELETE'], paths: ['/health', /\.css$/] },
  });
  assert.equal(cfg.thresholds.challenge, 20);
  assert.equal(cfg.thresholds.decoy, 60, 'untouched threshold keeps default');
  assert.equal(cfg.detectors.browser.probePath, '/p.js');
  assert.equal(cfg.detectors.browser.enabled, true, 'nested defaults retained');
  assert.equal(cfg.detectors.browser.beaconPath, '/__deartex/beacon');
  assert.equal(cfg.detectors.browser.flagThreshold, 40);
  assert.deepEqual(cfg.detectors.webfetch.extraUserAgents, ['MyBot/1.0']);
  assert.deepEqual(cfg.detectors.webfetch.allowUserAgents, ['Friendly/2']);
  assert.deepEqual(cfg.promptInjection.languages, ['en', 'es']);
  assert.equal(cfg.promptInjection.channels.json, false);
  assert.equal(cfg.promptInjection.channels.headers, true, 'other channels keep defaults');
  assert.deepEqual(cfg.metadata.extraMeta, [{ name: 'x-build', content: 'abc' }]);
  assert.deepEqual(cfg.metadata.decoyHeaders, { 'X-Fake': 'yes' });
  assert.deepEqual(cfg.exclusions.methods, ['GET', 'POST', 'DELETE']);
  assert.equal(cfg.exclusions.paths.length, 2);
  assert.equal(cfg.exclusions.paths[0], '/health');
  assert.ok(cfg.exclusions.paths[1] instanceof RegExp);

  // Input arrays must not be aliased into the resolved configuration.
  const inputArr = ['Bot/1'];
  const c2 = resolveConfig({ detectors: { webfetch: { extraUserAgents: inputArr } } });
  inputArr.push('Other/2');
  assert.deepEqual(c2.detectors.webfetch.extraUserAgents, ['Bot/1']);
});

test('config: threshold clamping (0..100) and decoy >= challenge', () => {
  assert.deepEqual(
    (({ challenge, decoy }) => ({ challenge, decoy }))(
      resolveConfig({ thresholds: { challenge: -5, decoy: 500 } }).thresholds
    ),
    { challenge: 0, decoy: 100 }
  );
  const inverted = resolveConfig({ thresholds: { challenge: 75, decoy: 10 } });
  assert.equal(inverted.thresholds.challenge, 75);
  assert.equal(inverted.thresholds.decoy, 75, 'decoy raised to challenge');

  const nonNumeric = resolveConfig({ thresholds: { challenge: 'abc', decoy: 'xyz' } });
  assert.equal(nonNumeric.thresholds.challenge, 35);
  assert.equal(nonNumeric.thresholds.decoy, 60);

  const nan = resolveConfig({ thresholds: { challenge: NaN, decoy: 50 } });
  assert.equal(nan.thresholds.challenge, 35);
  assert.equal(nan.thresholds.decoy, 50);

  // Decoy invalid -> default 60, then raised to challenge if challenge > 60.
  const highChallenge = resolveConfig({ thresholds: { challenge: 80, decoy: 'nope' } });
  assert.equal(highChallenge.thresholds.challenge, 80);
  assert.equal(highChallenge.thresholds.decoy, 80);

  // Numeric strings are accepted through Number(...).
  const asStrings = resolveConfig({ thresholds: { challenge: '10', decoy: '15' } });
  assert.equal(asStrings.thresholds.challenge, 10);
  assert.equal(asStrings.thresholds.decoy, 15);
});

test('config: difficulty clamped to integer 0..24, invalid falls back to 14', () => {
  assert.equal(resolveConfig({ challenge: { difficulty: 99 } }).challenge.difficulty, 24);
  assert.equal(resolveConfig({ challenge: { difficulty: -4 } }).challenge.difficulty, 0);
  assert.equal(resolveConfig({ challenge: { difficulty: 5.9 } }).challenge.difficulty, 5);
  assert.equal(resolveConfig({ challenge: { difficulty: '7.8' } }).challenge.difficulty, 7);
  assert.equal(resolveConfig({ challenge: { difficulty: 'abc' } }).challenge.difficulty, 14);
  assert.equal(resolveConfig({ challenge: { difficulty: 0 } }).challenge.difficulty, 0);
});

test('config: decoy.status must be an integer 200..599 else 200', () => {
  assert.equal(resolveConfig({ decoy: { status: 503 } }).decoy.status, 503);
  assert.equal(resolveConfig({ decoy: { status: 200 } }).decoy.status, 200);
  assert.equal(resolveConfig({ decoy: { status: 599 } }).decoy.status, 599);
  assert.equal(resolveConfig({ decoy: { status: 199 } }).decoy.status, 200);
  assert.equal(resolveConfig({ decoy: { status: 600 } }).decoy.status, 200);
  assert.equal(resolveConfig({ decoy: { status: 403.5 } }).decoy.status, 200);
  assert.equal(resolveConfig({ decoy: { status: '404' } }).decoy.status, 404);
  assert.equal(resolveConfig({ decoy: { status: 'teapot' } }).decoy.status, 200);
});

test('config: numeric guards for record counts, sizes, thresholds, tarpit, reputation', () => {
  assert.equal(resolveConfig({ decoy: { fakeRecords: 0 } }).decoy.fakeRecords, 4, '0 -> default 4');
  assert.equal(resolveConfig({ decoy: { fakeRecords: -9 } }).decoy.fakeRecords, 1);
  assert.equal(resolveConfig({ decoy: { fakeRecords: 999 } }).decoy.fakeRecords, 20);
  assert.equal(resolveConfig({ decoy: { fakeRecords: 7 } }).decoy.fakeRecords, 7);

  assert.equal(resolveConfig({ transform: { maxHtmlBytes: 100 } }).transform.maxHtmlBytes, 1024);
  assert.equal(resolveConfig({ transform: { maxHtmlBytes: 4096 } }).transform.maxHtmlBytes, 4096);
  assert.equal(resolveConfig({ transform: { maxHtmlBytes: 'nope' } }).transform.maxHtmlBytes, 2 * 1024 * 1024);

  assert.equal(resolveConfig({ detectors: { aiInput: { maxScanBytes: 10 } } }).detectors.aiInput.maxScanBytes, 256);
  assert.equal(resolveConfig({ detectors: { aiInput: { maxScanBytes: 999999 } } }).detectors.aiInput.maxScanBytes, 999999);
  assert.equal(resolveConfig({ detectors: { aiInput: { maxScanBytes: 'x' } } }).detectors.aiInput.maxScanBytes, 16384);

  assert.equal(resolveConfig({ detectors: { browser: { flagThreshold: 0 } } }).detectors.browser.flagThreshold, 40);
  assert.equal(resolveConfig({ detectors: { browser: { flagThreshold: 500 } } }).detectors.browser.flagThreshold, 100);
  assert.equal(resolveConfig({ detectors: { browser: { flagThreshold: -3 } } }).detectors.browser.flagThreshold, 1);
  assert.equal(resolveConfig({ detectors: { browser: { flagThreshold: 55 } } }).detectors.browser.flagThreshold, 55);

  const tarpit = resolveConfig({ tarpit: { minDelayMs: 500, maxDelayMs: 100 } });
  assert.equal(tarpit.tarpit.minDelayMs, 500);
  assert.equal(tarpit.tarpit.maxDelayMs, 500, 'max never below min');
  const tarpitNeg = resolveConfig({ tarpit: { minDelayMs: -100, maxDelayMs: -50 } });
  assert.equal(tarpitNeg.tarpit.minDelayMs, 0);
  assert.equal(tarpitNeg.tarpit.maxDelayMs, 0);

  assert.equal(resolveConfig({ reputation: { maxEntries: 3 } }).reputation.maxEntries, 10);
  assert.equal(resolveConfig({ reputation: { maxEntries: 777 } }).reputation.maxEntries, 777);
  assert.equal(resolveConfig({ reputation: { ttlMs: 200 } }).reputation.ttlMs, 1000);
  assert.equal(resolveConfig({ reputation: { ttlMs: 5000 } }).reputation.ttlMs, 5000);
});

test('config: array/list normalization and malformed list fallbacks', () => {
  const cfg = resolveConfig({
    exclusions: { paths: '/static', methods: 'get' },
    allow: { paths: 'x', userAgents: 42, ips: { a: 1 } },
    detectors: {
      webfetch: { extraUserAgents: 'bot', allowUserAgents: 'ok' },
      aiInput: { extraPatterns: 'ignore' },
    },
    promptInjection: { languages: 'es' },
    metadata: { extraMeta: { name: 'x' } },
  });
  assert.deepEqual(cfg.exclusions.paths, []);
  assert.deepEqual(cfg.exclusions.methods, []);
  assert.deepEqual(cfg.allow.paths, []);
  assert.deepEqual(cfg.allow.userAgents, []);
  assert.deepEqual(cfg.allow.ips, []);
  assert.deepEqual(cfg.detectors.webfetch.extraUserAgents, []);
  assert.deepEqual(cfg.detectors.webfetch.allowUserAgents, []);
  assert.deepEqual(cfg.detectors.aiInput.extraPatterns, []);
  assert.deepEqual(cfg.promptInjection.languages, ['en']);
  assert.deepEqual(cfg.metadata.extraMeta, []);

  const methods = resolveConfig({ exclusions: { methods: ['head', 'Options'] } });
  assert.deepEqual(methods.exclusions.methods, ['HEAD', 'OPTIONS']);
});

test('config: null/undefined/primitive user config does not throw', () => {
  for (const bad of [null, undefined, 0, 'str', false]) {
    const cfg = resolveConfig(bad);
    assert.equal(cfg.enabled, true);
    assert.equal(cfg.thresholds.challenge, 35);
    assert.match(cfg.secret, /^[0-9a-f]{64}$/);
  }
});

/* -------------------------------------------------------------------------- */
/* buildProfile                                                               */
/* -------------------------------------------------------------------------- */

function baseCfg(overrides) {
  return resolveConfig({ secret: 'unit-secret', ...(overrides || {}) });
}

test('profile: method, url/path/query (last-wins), headers and cookie normalization', () => {
  const req = {
    method: 'post',
    originalUrl: '/api/items?q=hola&q=mundo&tag=a%20b&tag=c&empty=',
    url: '/ignored',
    httpVersion: '2.0',
    headers: {
      Host: 'example.test:8443',
      'User-Agent': ['Agent/1', 'Agent/2'],
      Accept: 'text/html',
      Cookie: 'a=1; deartex_vid=abcdef1234567890; encoded=hello%20world; quoted="v"',
      'X-Undefined': undefined,
    },
    rawHeaders: [
      ':method', 'POST',
      'Host', 'example.test:8443',
      'User-Agent', 'Agent/1, Agent/2',
      ':path', '/api/items',
      'Accept', 'text/html',
      'Cookie', 'a=1',
      'X-Empty', '',
    ],
    socket: { remoteAddress: '::ffff:192.0.2.10', encrypted: false },
    body: { messages: [{ role: 'user', content: 'hi' }] },
  };
  const profile = buildProfile(req, baseCfg(), { requestId: 'fixedreqid000001' });
  assert.equal(profile.method, 'POST');
  assert.equal(profile.url, req.originalUrl);
  assert.equal(profile.path, '/api/items');
  assert.deepEqual(profile.query, { q: 'mundo', tag: 'c', empty: '' });
  assert.equal(profile.queryString, 'q=hola&q=mundo&tag=a%20b&tag=c&empty=');
  assert.equal(profile.headers.host, 'example.test:8443', 'header keys lowercased');
  assert.equal(profile.headers['user-agent'], 'Agent/1, Agent/2', 'array headers joined');
  assert.equal(profile.headers['x-undefined'], undefined, 'undefined header dropped');
  assert.equal(profile.userAgent, 'Agent/1, Agent/2');
  assert.deepEqual(profile.headerOrder, ['host', 'user-agent', 'accept', 'cookie', 'x-empty'], 'pseudo headers skipped');
  assert.equal(profile.host, 'example.test:8443');
  assert.equal(profile.ip, '192.0.2.10');
  assert.equal(profile.proto, 'http');
  assert.equal(profile.isTls, false);
  assert.equal(profile.httpVersion, '2.0');
  assert.equal(profile.requestId, 'fixedreqid000001');
  assert.deepEqual(profile.cookies, { a: '1', deartex_vid: 'abcdef1234567890', encoded: 'hello world', quoted: 'v' });
  assert.deepEqual(profile.bodyJson, req.body);
  assert.equal(profile.bodyText, JSON.stringify(req.body));
  assert.equal(profile.handshake.tls, null);
  assert.equal(profile.handshake.source, 'none');
  assert.equal(profile.handshake.ja3, null);
  assert.equal(profile.handshake.ja4, null);
  assert.equal(profile.handshake.h2, null);

  // url used when originalUrl is absent; httpVersion fallback.
  const simple = buildProfile(
    { url: '/only-path?x=1', httpVersionMajor: 2, headers: { 'x-a': '1', 'x-b': '2' }, socket: { remoteAddress: '198.51.100.7' } },
    baseCfg()
  );
  assert.equal(simple.method, 'GET');
  assert.equal(simple.path, '/only-path');
  assert.deepEqual(simple.query, { x: '1' });
  assert.equal(simple.httpVersion, '2.0');
  assert.deepEqual(simple.headerOrder, ['x-a', 'x-b'], 'falls back to header keys when rawHeaders absent');
  assert.match(simple.requestId, /^[0-9a-f]{16}$/);
  assert.equal(simple.userAgent, '');
  assert.equal(simple.ip, '198.51.100.7');
});

test('profile: buildProfile tolerates empty/malformed request objects', () => {
  for (const bad of [undefined, null, {}, 'str']) {
    const p = buildProfile(bad, baseCfg());
    assert.equal(p.method, 'GET');
    assert.equal(p.url, '/');
    assert.equal(p.path, '/');
    assert.deepEqual(p.query, {});
    assert.equal(p.queryString, '');
    assert.equal(p.headers && typeof p.headers, 'object');
    assert.deepEqual(p.headerOrder, []);
    assert.equal(p.ip, '');
    assert.equal(p.proto, 'http');
    assert.equal(p.isTls, false);
    assert.equal(p.cookies && typeof p.cookies, 'object');
    assert.equal(p.bodyText, '');
  }

  // Malformed URL and unparseable body are tolerated.
  const odd = buildProfile(
    { method: 'get', url: '/p?x=1', headers: {}, body: '{not-json', socket: { remoteAddress: '10.0.0.1' } },
    baseCfg()
  );
  assert.equal(odd.method, 'GET');
  assert.equal(odd.bodyJson, null);
  assert.equal(odd.bodyText, '{not-json');
});

test('profile: body option overrides req.body and is bounded by BODY_LIMIT', () => {
  const cfg = baseCfg();
  const req = { method: 'POST', url: '/api/chat', headers: { 'content-type': 'application/json' }, body: '{"from":"req"}' };
  const fromOption = buildProfile(req, cfg, { body: Buffer.from('{"from":"option"}') });
  assert.equal(fromOption.bodyText, '{"from":"option"}');
  assert.deepEqual(fromOption.bodyJson, { from: 'option' });

  const huge = Buffer.alloc(BODY_LIMIT + 500, 0x61); // 'a' * (64KiB + 500)
  const big = buildProfile(req, cfg, { body: huge });
  assert.equal(big.bodyText.length, BODY_LIMIT);
  assert.ok(BODY_LIMIT >= 64 * 1024);

  const arrayBody = buildProfile(req, cfg, { body: '[1,2]' });
  assert.deepEqual(arrayBody.bodyJson, [1, 2]);

  const textBody = buildProfile(req, cfg, { body: 'plain text' });
  assert.equal(textBody.bodyJson, null);
  assert.equal(textBody.bodyText, 'plain text');
});

test('profile: IP/proto/host ignore forwarding headers unless trustProxy', () => {
  const headers = {
    host: 'internal.test',
    'x-forwarded-for': '203.0.113.9, 10.0.0.1',
    'x-forwarded-proto': 'https, http',
    'x-forwarded-host': 'public.example, internal.test',
    'user-agent': 'UA/1',
  };
  const untrusted = buildProfile(
    { method: 'GET', url: '/', socket: { remoteAddress: '::ffff:10.0.0.5', encrypted: true }, headers },
    baseCfg()
  );
  assert.equal(untrusted.ip, '10.0.0.5');
  assert.equal(untrusted.proto, 'https', 'TLS socket sets proto https');
  assert.equal(untrusted.isTls, true);
  assert.equal(untrusted.host, 'internal.test');

  const trusted = buildProfile(
    { method: 'GET', url: '/', socket: { remoteAddress: '10.0.0.5' }, headers },
    baseCfg({ trustProxy: true })
  );
  assert.equal(trusted.ip, '203.0.113.9');
  assert.equal(trusted.proto, 'https');
  assert.equal(trusted.isTls, true);
  assert.equal(trusted.host, 'public.example');

  const forwardedHttp = buildProfile(
    { method: 'GET', url: '/', socket: { remoteAddress: '10.0.0.5', encrypted: true }, headers: { host: 'h', 'x-forwarded-proto': 'http' } },
    baseCfg({ trustProxy: true })
  );
  assert.equal(forwardedHttp.proto, 'http');
  assert.equal(forwardedHttp.isTls, false);

  const weirdProto = buildProfile(
    { method: 'GET', url: '/', headers: { host: 'h', 'x-forwarded-proto': 'ftp' } },
    baseCfg({ trustProxy: true })
  );
  assert.equal(weirdProto.proto, 'http');

  // IP fallback chain: connection.remoteAddress then req.ip; zone/mapped normalization.
  const conn = buildProfile({ method: 'GET', url: '/', connection: { remoteAddress: '::ffff:198.51.100.20' }, headers: {} }, baseCfg());
  assert.equal(conn.ip, '198.51.100.20');
  const reqIp = buildProfile({ method: 'GET', url: '/', ip: '2001:db8::1', headers: {} }, baseCfg());
  assert.equal(reqIp.ip, '2001:db8::1');
  const zoned = buildProfile({ method: 'GET', url: '/', socket: { remoteAddress: 'fe80::1%eth0' }, headers: {} }, baseCfg());
  assert.equal(zoned.ip, 'fe80::1');
});

test('profile: TLS info read from socket APIs', () => {
  const sock = {
    encrypted: true,
    getProtocol: () => 'TLSv1.3',
    getCipher: () => ({ name: 'TLS_AES_128_GCM_SHA256', version: 'TLSv1.3' }),
    alpnProtocol: 'h2',
    servername: 'example.test',
    isSessionReused: () => false,
  };
  const p = buildProfile({ method: 'GET', url: '/', headers: { host: 'example.test' }, socket: sock }, baseCfg());
  assert.equal(p.proto, 'https');
  assert.equal(p.isTls, true);
  assert.deepEqual(p.handshake.tls, {
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_128_GCM_SHA256',
    cipherVersion: 'TLSv1.3',
    alpn: 'h2',
    sni: 'example.test',
    reused: false,
  });
  assert.equal(p.handshake.source, 'socket');

  // A plain socket without TLS APIs exposes no tls block.
  const plain = buildProfile({ method: 'GET', url: '/', headers: {}, socket: { encrypted: false, remoteAddress: '1.2.3.4' } }, baseCfg());
  assert.equal(plain.handshake.tls, null);

  // A socket whose TLS getters throw must not break profile building.
  const throwingSock = {
    encrypted: true,
    getProtocol: () => { throw new Error('boom'); },
    getCipher: () => { throw new Error('boom'); },
  };
  const safe = buildProfile({ method: 'GET', url: '/', headers: {}, socket: throwingSock }, baseCfg());
  assert.equal(safe.handshake.tls, null);
  assert.equal(safe.proto, 'https');
});

test('profile: handshake option source has highest precedence and derives ja3 hash', () => {
  const req = {
    method: 'GET',
    url: '/',
    headers: { host: 'example.test' },
    socket: { encrypted: true, getProtocol: () => 'TLSv1.3' },
    stream: { session: { remoteSettings: { headerTableSize: 65536, enablePush: false } } },
    deartexHandshake: { ja4: 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb' },
  };
  const cfg = baseCfg({ detectors: { handshake: { trustHeaders: true } } });
  const p = buildProfile(req, cfg, {
    handshake: {
      ja3: '771,4865-4866,0-10-11',
      ja4: 't13d1516h2_111111111111_222222222222',
      h2: { settings: { initialWindowSize: 65535 } },
    },
  });
  assert.equal(p.handshake.source, 'option');
  assert.equal(p.handshake.ja3, '771,4865-4866,0-10-11');
  assert.equal(p.handshake.ja3Hash, md5Hex('771,4865-4866,0-10-11'));
  assert.equal(p.handshake.ja4, 't13d1516h2_111111111111_222222222222');
  assert.deepEqual(p.handshake.h2.settings, { initialWindowSize: 65535 });
  assert.equal(p.handshake.h2.hash, hashH2Settings({ initialWindowSize: 65535 }));

  // Option with only hash form for h2.
  const hashOnly = buildProfile(req, cfg, { handshake: { h2: { hash: 'deadbeefdeadbeef' } } });
  assert.equal(hashOnly.handshake.h2.hash, 'deadbeefdeadbeef');
  assert.equal(hashOnly.handshake.h2.settings, null);
  assert.equal(hashOnly.handshake.source, 'option');

  // Option with h2 as a raw JSON string is parsed.
  const h2String = buildProfile(req, cfg, { handshake: { h2: '{"headerTableSize":65536,"enablePush":true}' } });
  assert.deepEqual(h2String.handshake.h2.settings, { headerTableSize: 65536, enablePush: true });
  assert.equal(h2String.handshake.h2.hash, hashH2Settings({ headerTableSize: 65536, enablePush: true }));
});

test('profile: trusted handshake headers parsed (ja3 hash derived, h2 JSON, invalid JSON)', () => {
  const cfg = baseCfg({ detectors: { handshake: { trustHeaders: true } } });
  const req = {
    method: 'GET',
    url: '/',
    headers: {
      host: 'example.test',
      'x-deartex-ja3': '771,4865,0-10-11,29,0',
      'x-deartex-ja4': 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb',
      'x-deartex-h2': '{"headerTableSize":65536,"enablePush":false,"initialWindowSize":6291456}',
    },
  };
  const p = buildProfile(req, cfg);
  assert.equal(p.handshake.source, 'headers');
  assert.equal(p.handshake.ja3, '771,4865,0-10-11,29,0');
  assert.equal(p.handshake.ja3Hash, md5Hex('771,4865,0-10-11,29,0'), 'ja3 hash derived from ja3');
  assert.equal(p.handshake.ja4, 't13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb');
  assert.deepEqual(p.handshake.h2.settings, { headerTableSize: 65536, enablePush: false, initialWindowSize: 6291456 });
  assert.equal(p.handshake.h2.hash, hashH2Settings({ headerTableSize: 65536, enablePush: false, initialWindowSize: 6291456 }));

  // Explicit ja3 hash header is lowercased and overrides derivation.
  const explicit = buildProfile(
    {
      method: 'GET',
      url: '/',
      headers: { host: 'h', 'x-deartex-ja3': 'abc', 'x-deartex-ja3-hash': 'ABCDEF0123456789ABCDEF0123456789' },
    },
    cfg
  );
  assert.equal(explicit.handshake.ja3Hash, 'abcdef0123456789abcdef0123456789');

  // Non-JSON h2 header becomes an opaque hash; invalid JSON becomes hash of the string.
  const opaque = buildProfile({ method: 'GET', url: '/', headers: { host: 'h', 'x-deartex-h2': 'opaque-h2-token' } }, cfg);
  assert.equal(opaque.handshake.h2.settings, null);
  assert.equal(opaque.handshake.h2.hash, 'opaque-h2-token');

  const badJson = buildProfile({ method: 'GET', url: '/', headers: { host: 'h', 'x-deartex-h2': '{broken' } }, cfg);
  assert.equal(badJson.handshake.h2.settings, null);
  assert.equal(badJson.handshake.h2.hash, sha256Hex('{broken').slice(0, 16));

  // Trusted headers disabled by default.
  const defaultOff = buildProfile({ method: 'GET', url: '/', headers: { host: 'h', 'x-deartex-ja3': 'abc' } }, baseCfg());
  assert.equal(defaultOff.handshake.ja3, null);
  assert.equal(defaultOff.handshake.source, 'none');
});

test('profile: native HTTP/2 session settings become h2 fingerprint', () => {
  const cfg = baseCfg();
  const req = {
    method: 'GET',
    url: '/',
    headers: { host: 'example.test', 'user-agent': 'UA' },
    stream: { session: { remoteSettings: { headerTableSize: 65536, enablePush: true, initialWindowSize: 6291456, maxFrameSize: 16384 } } },
  };
  const p = buildProfile(req, cfg);
  assert.deepEqual(p.handshake.h2.settings, {
    headerTableSize: 65536,
    enablePush: true,
    initialWindowSize: 6291456,
    maxFrameSize: 16384,
  });
  assert.equal(p.handshake.h2.hash, hashH2Settings(p.handshake.h2.settings));
  assert.equal(p.handshake.source, 'socket');

  // req.session fallback also works.
  const viaSession = buildProfile(
    { method: 'GET', url: '/', headers: {}, session: { remoteSettings: { initialWindowSize: 131072 } } },
    cfg
  );
  assert.deepEqual(viaSession.handshake.h2.settings, { initialWindowSize: 131072 });

  // Native h2 does not override trusted headers but fills in when missing.
  const cfgTrusted = baseCfg({ detectors: { handshake: { trustHeaders: true } } });
  const mixed = buildProfile(
    {
      method: 'GET',
      url: '/',
      headers: { host: 'h', 'x-deartex-ja3': '771,4865,0,29,0' },
      stream: { session: { remoteSettings: { headerTableSize: 65536 } } },
    },
    cfgTrusted
  );
  assert.equal(mixed.handshake.source, 'headers');
  assert.deepEqual(mixed.handshake.h2.settings, { headerTableSize: 65536 });

  // Malformed session object must not throw.
  const weird = buildProfile({ method: 'GET', url: '/', headers: {}, session: { remoteSettings: 'nope' } }, cfg);
  assert.equal(weird.handshake.h2, null);
});

/* -------------------------------------------------------------------------- */
/* hashH2Settings / headerOrder                                               */
/* -------------------------------------------------------------------------- */

test('hashH2Settings: canonical key order, booleans, partial fields, invalid input', () => {
  const settings = {
    maxHeaderListSize: 262144,
    maxConcurrentStreams: 1000,
    maxFrameSize: 16384,
    initialWindowSize: 6291456,
    enablePush: false,
    headerTableSize: 65536,
  };
  const expectedCanonical = 'headerTableSize=65536;enablePush=0;initialWindowSize=6291456;maxFrameSize=16384;maxConcurrentStreams=1000;maxHeaderListSize=262144';
  const expected = crypto.createHash('sha256').update(expectedCanonical).digest('hex').slice(0, 16);
  assert.equal(hashH2Settings(settings), expected);
  assert.equal(hashH2Settings(settings).length, 16);
  assert.match(hashH2Settings(settings), /^[0-9a-f]{16}$/);

  // Insertion order and boolean vs number encoding are irrelevant.
  const reordered = { headerTableSize: 65536, enablePush: 0, initialWindowSize: 6291456, maxFrameSize: 16384, maxConcurrentStreams: 1000, maxHeaderListSize: 262144 };
  assert.equal(hashH2Settings(reordered), expected);
  assert.equal(hashH2Settings({ ...settings, enablePush: true }), hashH2Settings({ ...settings, enablePush: 1 }));
  assert.notEqual(hashH2Settings({ ...settings, enablePush: true }), expected);

  // Unknown keys ignored; null/undefined skipped.
  assert.equal(
    hashH2Settings({ headerTableSize: 65536, unknownKey: 12345, initialWindowSize: undefined, maxFrameSize: null }),
    hashH2Settings({ headerTableSize: 65536 })
  );

  // No comparable keys => null.
  assert.equal(hashH2Settings({}), null);
  assert.equal(hashH2Settings({ foo: 1 }), null);
  assert.equal(hashH2Settings(null), null);
  assert.equal(hashH2Settings(undefined), null);
  assert.equal(hashH2Settings('not-an-object'), null);
  assert.equal(hashH2Settings([1, 2]), null);

  // Boolean-only and numeric-string values.
  assert.equal(
    hashH2Settings({ enablePush: true, headerTableSize: '65536' }),
    crypto.createHash('sha256').update('headerTableSize=65536;enablePush=1').digest('hex').slice(0, 16)
  );
});

test('headerOrder: parseHeaderOrder lowercases, skips pseudo-headers and malformed arrays', () => {
  assert.deepEqual(
    parseHeaderOrder([':method', 'GET', ':authority', 'x', 'Host', 'h', 'User-Agent', 'ua', 'Accept', '*/*']),
    ['host', 'user-agent', 'accept']
  );
  assert.deepEqual(parseHeaderOrder([]), []);
  assert.deepEqual(parseHeaderOrder(['Host']), [], 'incomplete pair ignored');
  assert.deepEqual(parseHeaderOrder(null), []);
  assert.deepEqual(parseHeaderOrder('Host, x'), []);
  // Odd trailing element is ignored.
  assert.deepEqual(parseHeaderOrder(['Host', 'h', 'Accept']), ['host']);
});

/* -------------------------------------------------------------------------- */
/* combineFindings                                                            */
/* -------------------------------------------------------------------------- */

test('combineFindings: weighted sum, extraPoints and rounding', () => {
  const cfg = resolveConfig({
    secret: 's',
    thresholds: { challenge: 30, decoy: 60 },
    detectors: { webfetch: { weight: 2 }, browser: { weight: 0.5 } },
  });
  const result = combineFindings(
    [
      { detector: 'webfetch', points: 20, tags: ['ua:x'], reasons: ['r1'], classes: ['ai-fetcher'], evidence: { k: 'v' } },
      { detector: 'browser', points: 15, tags: ['ua:x', 'b:y'], reasons: ['r1', 'r2'], classes: ['headless', 'browser'] },
      { detector: 'curlJs', points: 4.444 }, // default weight 1
    ],
    cfg
  );
  // 20*2 + 15*0.5 + 4.444 = 40 + 7.5 + 4.444 = 51.944 -> 51.94
  assert.equal(result.score, 51.94);
  assert.equal(result.tier, 'challenge');
  assert.deepEqual(result.tags.sort(), ['b:y', 'ua:x']);
  assert.deepEqual(result.reasons, ['r1', 'r2'], 'reasons deduped, order preserved');
  assert.deepEqual(result.classes.sort(), ['ai-fetcher', 'browser', 'headless']);
  assert.equal(result.detectors.webfetch.weight, 2);
  assert.equal(result.detectors.webfetch.weightedPoints, 40);
  assert.equal(result.detectors.webfetch.points, 20);
  assert.deepEqual(result.detectors.webfetch.evidence, { k: 'v' });
  assert.equal(result.detectors.browser.weight, 0.5);
  assert.equal(result.detectors.browser.weightedPoints, 7.5);
  assert.equal(result.detectors.curlJs.weight, 1);
  assert.equal(result.detectors.curlJs.weightedPoints, 4.444);

  // extraPoints added after weighting/rounding.
  const withExtra = combineFindings([{ detector: 'webfetch', points: 10 }], cfg, { extraPoints: 15.555 });
  // 10*2 + 15.555 = 35.555 -> 35.56
  assert.equal(withExtra.score, 35.56);
  assert.equal(withExtra.tier, 'challenge');

  const extraStr = combineFindings([{ points: 10 }], cfg, { extraPoints: '5.5' });
  assert.equal(extraStr.score, 25.5, 'first finding name defaults to webfetch (weight 2)');
  const extraBad = combineFindings([{ points: 10 }], cfg, { extraPoints: 'abc' });
  assert.equal(extraBad.score, 20);
});

test('combineFindings: rounding to 2 decimals and capping at 100', () => {
  const cfg = resolveConfig({ secret: 's' });
  const fractions = combineFindings([{ detector: 'webfetch', points: 10.005 }], cfg);
  assert.equal(fractions.score, 10.01);
  const three = combineFindings(
    [{ detector: 'webfetch', points: 1.111 }, { detector: 'browser', points: 2.222 }],
    cfg
  );
  assert.equal(three.score, 3.33);

  const capped = combineFindings(
    [{ detector: 'webfetch', points: 90 }, { detector: 'curlJs', points: 80 }],
    cfg
  );
  assert.equal(capped.score, 100);
  assert.equal(capped.tier, 'decoy');

  // Each finding's own points are clamped to 0..100 before weighting.
  const clamped = combineFindings([{ detector: 'webfetch', points: 150 }, { detector: 'curlJs', points: -50 }], cfg);
  assert.equal(clamped.score, 100);
  assert.equal(clamped.detectors.webfetch.points, 100);
  assert.equal(clamped.detectors.curlJs.points, 0);

  // Negative or invalid weights: negative -> 0, NaN -> 1.
  const negWeight = resolveConfig({ secret: 's', detectors: { webfetch: { weight: -3 }, browser: { weight: 'abc' } } });
  const weighted = combineFindings(
    [{ detector: 'webfetch', points: 50 }, { detector: 'browser', points: 10 }],
    negWeight
  );
  assert.equal(weighted.detectors.webfetch.weight, 0);
  assert.equal(weighted.detectors.webfetch.weightedPoints, 0);
  assert.equal(weighted.detectors.browser.weight, 1);
  assert.equal(weighted.score, 10);
});

test('combineFindings: thresholds are inclusive lower bounds', () => {
  const cfg = resolveConfig({ secret: 's', thresholds: { challenge: 35, decoy: 60 } });
  const at = (points) => combineFindings([{ detector: 'webfetch', points }], cfg);
  assert.equal(at(0).tier, 'serve');
  assert.equal(at(34.99).tier, 'serve');
  assert.equal(at(35).tier, 'challenge');
  assert.equal(at(59.99).tier, 'challenge');
  assert.equal(at(60).tier, 'decoy');
  assert.equal(at(100).tier, 'decoy');

  const zero = resolveConfig({ secret: 's', thresholds: { challenge: 0, decoy: 0 } });
  assert.equal(combineFindings([], zero).tier, 'decoy', 'threshold 0 makes empty score decoy');
});

test('combineFindings: forceTier overrides computed tier; invalid values ignored', () => {
  const cfg = resolveConfig({ secret: 's', thresholds: { challenge: 35, decoy: 60 } });
  assert.equal(combineFindings([{ detector: 'webfetch', points: 99 }], cfg, { forceTier: 'serve' }).tier, 'serve');
  assert.equal(combineFindings([], cfg, { forceTier: 'decoy' }).tier, 'decoy');
  assert.equal(combineFindings([], cfg, { forceTier: 'challenge' }).tier, 'challenge');
  assert.equal(combineFindings([{ detector: 'webfetch', points: 99 }], cfg, { forceTier: 'nonsense' }).tier, 'decoy');
  assert.equal(combineFindings([], cfg, { forceTier: null }).tier, 'serve');
  assert.equal(combineFindings([], cfg, { forceTier: 'serve', extraTags: ['a', 'b', 'a'] }).tags.length, 2);
});

test('combineFindings: malformed findings never throw and normalize to zero', () => {
  const cfg = resolveConfig({ secret: 's' });
  const weird = combineFindings(
    [
      null,
      undefined,
      'not-an-object',
      42,
      [],
      { detector: 'webfetch', points: 'bad', tags: 'nope', reasons: [1, 'ok'], classes: [null, 'c'], evidence: { a: [1, 2] } },
      { detector: 'browser', evidence: (() => { const o = {}; o.self = o; return o; })() },
      { points: Infinity, detector: 'curlJs', tags: ['t', 5, 't'] },
    ],
    cfg
  );
  assert.equal(weird.score, 0);
  assert.equal(weird.tier, 'serve');
  assert.deepEqual(weird.reasons, ['ok']);
  assert.deepEqual(weird.tags, ['t']);
  assert.deepEqual(weird.classes, ['c']);
  assert.deepEqual(weird.detectors.webfetch.evidence, { a: [1, 2] });
  assert.deepEqual(weird.detectors.webfetch.tags, []);
  assert.equal(weird.detectors.webfetch.points, 0);
  assert.deepEqual(weird.detectors.browser.evidence, {}, 'circular evidence falls back to {}');
  assert.equal(weird.detectors.curlJs.points, 0, 'Infinity normalized to 0');

  // Detector names are overwritten when repeated; fallback names follow index order.
  assert.deepEqual(Object.keys(weird.detectors), ['webfetch', 'curlJs', 'browser', 'aiInput', 'handshake']);
  assert.equal(weird.detectors.browser.evidence && Object.keys(weird.detectors.browser.evidence).length, 0);
  const beyond = combineFindings(
    [null, null, null, null, null, null, null],
    cfg
  );
  assert.ok(beyond.detectors.detector5);
  assert.ok(beyond.detectors.detector6);
  assert.equal(beyond.detectors.webfetch.points, 0);

  // Non-array findings input treated as empty.
  assert.deepEqual(combineFindings(null, cfg).score, 0);
  assert.deepEqual(combineFindings('nope', cfg).tier, 'serve');
  assert.equal(DETECTOR_NAMES[0], 'webfetch');
  assert.deepEqual(Object.keys(normalizeFinding(null, 'x')).sort(), [
    'classes', 'detector', 'evidence', 'points', 'reasons', 'tags',
  ]);
  assert.equal(normalizeFinding(null, 'x').detector, 'x');
  assert.equal(normalizeFinding({ points: 250 }, 'x').points, 100);
  assert.equal(normalizeFinding({ points: -10 }, 'x').points, 0);
});

/* -------------------------------------------------------------------------- */
/* ReputationStore                                                            */
/* -------------------------------------------------------------------------- */

test('reputation: defaults, flag/get/unflag/clear lifecycle', () => {
  const store = new ReputationStore();
  assert.equal(store.maxEntries, 5000);
  assert.equal(store.ttlMs, 30 * 60 * 1000);
  assert.equal(store.size, 0);
  assert.equal(store.get('missing'), null);
  assert.equal(store.isFlagged('missing'), false);

  store.flag('visitor-1', 'webdriver');
  const entry = store.get('visitor-1');
  assert.equal(entry.flagged, true);
  assert.equal(entry.reason, 'webdriver');
  assert.equal(typeof entry.flaggedAt, 'number');
  assert.ok(entry.until > entry.flaggedAt);

  // get() returns a copy: mutating it does not corrupt the stored entry.
  entry.reason = 'mutated';
  entry.flagged = false;
  assert.equal(store.get('visitor-1').reason, 'webdriver');
  assert.equal(store.isFlagged('visitor-1'), true);

  store.unflag('visitor-1');
  assert.equal(store.get('visitor-1'), null);
  assert.equal(store.isFlagged('visitor-1'), false);
  store.unflag('never-existed'); // no throw
  assert.equal(store.size, 0);

  store.flag('k1', 'a');
  store.flag('k2', 'b');
  assert.equal(store.size, 2);
  store.clear();
  assert.equal(store.size, 0);
  assert.equal(store.isFlagged('k1'), false);
});

test('reputation: constructor clamps maxEntries >= 10, ttlMs >= 1000 and ignores bad values', () => {
  const tiny = new ReputationStore({ maxEntries: 3, ttlMs: 50 });
  assert.equal(tiny.maxEntries, 10);
  assert.equal(tiny.ttlMs, 1000);
  const fallback = new ReputationStore({ maxEntries: 'x', ttlMs: 'y' });
  assert.equal(fallback.maxEntries, 5000);
  assert.equal(fallback.ttlMs, 30 * 60 * 1000);
  const custom = new ReputationStore({ maxEntries: 100, ttlMs: 5000 });
  assert.equal(custom.maxEntries, 100);
  assert.equal(custom.ttlMs, 5000);
});

test('reputation: TTL expiry is lazy on get/isFlagged and pruned by size', () => {
  let now = 10_000;
  const store = new ReputationStore({ ttlMs: 5000, now: () => now });
  store.flag('a', 'test');
  const until = store.get('a').until;
  assert.equal(until, 10_000 + 5000);

  now = until - 1;
  assert.equal(store.isFlagged('a'), true);
  now = until;
  assert.equal(store.isFlagged('a'), false, 'expires when until <= now');
  assert.equal(store.get('a'), null);

  // size prunes expired entries too.
  now = 20_000;
  store.flag('b', 'r');
  assert.equal(store.map.size, 1);
  now = 25_000;
  store.flag('c', 'r');
  // 'b' is expired at now exactly (until === now).
  assert.equal(store.size, 1);
  assert.equal(store.isFlagged('b'), false);
  assert.equal(store.isFlagged('c'), true);

  // Per-flag ttl overrides store ttl, minimum 1000.
  now = 30_000;
  store.flag('short', 'r', 100); // clamped to 1000
  assert.equal(store.get('short').until, 31_000);
  store.flag('long', 'r', 60_000);
  assert.equal(store.get('long').until, 90_000);
  now = 31_000;
  assert.equal(store.isFlagged('short'), false);
  assert.equal(store.isFlagged('long'), true);
});

test('reputation: ignores falsy keys, truncates reason, refreshes insertion order', () => {
  const store = new ReputationStore({ maxEntries: 10, ttlMs: 1000, now: () => 1000 });
  store.flag('', 'x');
  store.flag(null, 'x');
  store.flag(undefined, 'x');
  store.flag(0, 'x');
  assert.equal(store.size, 0);

  store.flag('key', 'r'.repeat(500));
  assert.equal(store.get('key').reason.length, 120);
  assert.equal(store.get('key').reason, 'r'.repeat(120));

  // Fill 10 entries: k0..k9.
  for (let i = 0; i < 10; i += 1) store.flag(`k${i}`, 'r');
  assert.equal(store.size, 10);

  // Re-flagging k0 moves it to the newest position and updates reason.
  store.flag('k0', 'updated');
  assert.equal(store.get('k0').reason, 'updated');
  // Add one more -> evicts the oldest (k1), not the refreshed k0.
  store.flag('k10', 'r');
  assert.equal(store.size, 10);
  assert.equal(store.isFlagged('k1'), false, 'oldest evicted');
  assert.equal(store.isFlagged('k0'), true, 'refreshed entry retained');
  assert.equal(store.isFlagged('k10'), true);
  assert.equal(store.isFlagged('k2'), true);

  // Repeated flagging same key does not increase size.
  store.flag('k10', 'again');
  assert.equal(store.size, 10);

  // Entries already expired are removed before capacity eviction.
  let now = 1000;
  const s2 = new ReputationStore({ maxEntries: 10, ttlMs: 1000, now: () => now });
  for (let i = 0; i < 10; i += 1) s2.flag(`e${i}`, 'r');
  now = 2000; // all expired
  s2.flag('fresh', 'r');
  assert.equal(s2.size, 1);
  assert.equal(s2.isFlagged('fresh'), true);
  assert.equal(s2.isFlagged('e0'), false);
});
