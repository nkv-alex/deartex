'use strict';

/**
 * WordPress add-on: unit tests (no HTTP listeners).
 *
 * Contract under test: src/wordpress/index.js exports
 *   WORDPRESS_DEFAULTS, resolveWordPressConfig, WP_SURFACES,
 *   buildWordPressProfile, profileFromBridgePayload, signBridgeRequest,
 *   verifyBridgeRequest, createDecisionService, createBridgeClient,
 *   createWordPressGuard, createWordPressProxy
 * plus the PHP source contract in wordpress/deartex/. Executable PHP coverage
 * is in wordpress-php-runtime.test.js.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const wp = require('../src/wordpress');
const { resolveConfig } = require('../src/config');

const ROOT = path.resolve(__dirname, '..');
const SECRET = 'wordpress-unit-secret-0123456789abcdef';
const BRIDGE_SECRET = 'bridge-unit-secret';
const CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const WP_DEFAULT_PATHS = [
  '/wp-cron.php',
  '/wp-admin/admin-ajax.php',
  '/wp-includes',
  '/wp-content/uploads',
  '/favicon.ico',
  '/robots.txt',
];

const SURFACES = ['front', 'rest', 'admin', 'cron', 'ajax', 'xmlrpc', 'feed', 'asset', 'internal'];

function bridgeOf(config) {
  return (config && config.wordpress && config.wordpress.bridge) || (config && config.bridge) || {};
}

function siteOpts(obj) {
  // Operator options may be nested under `wordpress` or passed top-level.
  return { ...obj, wordpress: { ...obj } };
}

function fakeReq(url, extra = {}) {
  const { headers: extraHeaders = {}, ...rest } = extra;
  return {
    method: 'GET',
    url,
    socket: { remoteAddress: '203.0.113.10' },
    ...rest,
    headers: { host: 'blog.example.test', 'user-agent': CHROME_UA, ...extraHeaders },
  };
}

/* ========================================================================== */
/* 1. Exports and configuration                                               */
/* ========================================================================== */

test('wordpress unit: module exposes the complete contract surface', () => {
  for (const name of ['resolveWordPressConfig', 'buildWordPressProfile', 'profileFromBridgePayload',
    'signBridgeRequest', 'verifyBridgeRequest', 'createDecisionService', 'createBridgeClient',
    'createWordPressGuard', 'createWordPressProxy']) {
    assert.equal(typeof wp[name], 'function', `missing function export ${name}`);
  }
  assert.ok(wp.WORDPRESS_DEFAULTS && typeof wp.WORDPRESS_DEFAULTS === 'object');
  assert.ok(wp.WP_SURFACES && typeof wp.WP_SURFACES === 'object');
  for (const surface of SURFACES) {
    assert.ok(Object.values(wp.WP_SURFACES).includes(surface), `WP_SURFACES missing ${surface}`);
  }
});

test('wordpress config: defaults include WP exclusions, OPTIONS and bridge settings', () => {
  const config = wp.resolveWordPressConfig({ secret: SECRET });
  assert.ok(config.wordpress && typeof config.wordpress === 'object');
  assert.equal(config.secret, SECRET);
  assert.equal(config.thresholds.challenge, 35);
  assert.equal(config.thresholds.decoy, 60);
  assert.equal(config.challenge.difficulty, 14);
  assert.ok(Array.isArray(config.exclusions.paths));
  for (const item of WP_DEFAULT_PATHS) {
    assert.ok(config.exclusions.paths.includes(item), `default exclusion missing ${item}`);
  }
  assert.ok(config.exclusions.methods.includes('OPTIONS'));

  const defaults = wp.WORDPRESS_DEFAULTS;
  assert.ok(Array.isArray(defaults.exclusions.paths), 'WORDPRESS_DEFAULTS.exclusions.paths expected');
  for (const item of WP_DEFAULT_PATHS) {
    assert.ok(defaults.exclusions.paths.includes(item), `WORDPRESS_DEFAULTS missing ${item}`);
  }

  const bridge = bridgeOf(config);
  assert.equal(bridge.enabled, false, 'bridge is opt-in');
  assert.equal(typeof bridge.path, 'string');
  assert.equal(typeof bridge.transformPath, 'string');
  assert.ok(Number.isFinite(bridge.clockSkewMs) && bridge.clockSkewMs > 0);
  assert.ok(Number.isFinite(bridge.maxBodyBytes) && bridge.maxBodyBytes >= 1024);
});

test('wordpress config: excludeWpCron and excludeAdminAjax opt out individually', () => {
  const bothOff = wp.resolveWordPressConfig({
    secret: SECRET,
    ...siteOpts({ excludeWpCron: false, excludeAdminAjax: false }),
  });
  assert.equal(bothOff.exclusions.paths.includes('/wp-cron.php'), false);
  assert.equal(bothOff.exclusions.paths.includes('/wp-admin/admin-ajax.php'), false);
  assert.ok(bothOff.exclusions.paths.includes('/favicon.ico'));
  assert.ok(bothOff.exclusions.paths.includes('/wp-includes'));

  const cronOff = wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ excludeWpCron: false }) });
  assert.equal(cronOff.exclusions.paths.includes('/wp-cron.php'), false);
  assert.ok(cronOff.exclusions.paths.includes('/wp-admin/admin-ajax.php'));

  const ajaxOff = wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ excludeAdminAjax: false }) });
  assert.ok(ajaxOff.exclusions.paths.includes('/wp-cron.php'));
  assert.equal(ajaxOff.exclusions.paths.includes('/wp-admin/admin-ajax.php'), false);
});

test('wordpress config: invalid sitePath and proxy.upstream are rejected', () => {
  const badSitePaths = ['relative/path', '//evil.example/blog', '/blog/../etc', 123];
  for (const bad of badSitePaths) {
    assert.throws(
      () => wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ sitePath: bad }) }),
      undefined,
      `sitePath ${String(bad)} must be rejected`
    );
  }

  const badUpstreams = ['ftp://evil.example', 'not-a-url', 123, ''];
  for (const bad of badUpstreams) {
    let threw = false;
    try {
      wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ proxy: { upstream: bad } }) });
    } catch {
      threw = true;
    }
    if (!threw) {
      assert.throws(
        () => wp.createWordPressProxy({ secret: SECRET, upstream: bad }),
        undefined,
        `proxy.upstream ${String(bad)} must be rejected`
      );
    }
  }
});

test('wordpress config: bridge clockSkewMs / maxBodyBytes normalized; core resolveConfig intact', () => {
  const clamped = wp.resolveWordPressConfig({
    secret: SECRET,
    wordpress: { bridge: { clockSkewMs: -50, maxBodyBytes: 10 } },
  });
  assert.ok(Number.isFinite(bridgeOf(clamped).clockSkewMs) && bridgeOf(clamped).clockSkewMs >= 1000);
  assert.ok(Number.isFinite(bridgeOf(clamped).maxBodyBytes) && bridgeOf(clamped).maxBodyBytes >= 1024);

  const custom = wp.resolveWordPressConfig({
    secret: SECRET,
    wordpress: { bridge: { clockSkewMs: 4000, maxBodyBytes: 32768 } },
  });
  assert.equal(bridgeOf(custom).clockSkewMs, 4000);
  assert.equal(bridgeOf(custom).maxBodyBytes, 32768);

  const strings = wp.resolveWordPressConfig({
    secret: SECRET,
    wordpress: { bridge: { clockSkewMs: '2500', maxBodyBytes: '65536' } },
  });
  assert.equal(bridgeOf(strings).clockSkewMs, 2500);
  assert.equal(bridgeOf(strings).maxBodyBytes, 65536);

  const fallback = wp.resolveWordPressConfig({
    secret: SECRET,
    wordpress: { bridge: { clockSkewMs: 'nope', maxBodyBytes: 'nope' } },
  });
  assert.ok(Number.isFinite(bridgeOf(fallback).clockSkewMs) && bridgeOf(fallback).clockSkewMs > 0);
  assert.ok(Number.isFinite(bridgeOf(fallback).maxBodyBytes) && bridgeOf(fallback).maxBodyBytes >= 1024);

  const core = resolveConfig({ secret: SECRET, thresholds: { challenge: 20, decoy: 70 } });
  assert.equal(core.thresholds.challenge, 20);
  assert.equal(core.thresholds.decoy, 70);
  assert.equal(core.secret, SECRET);
  assert.equal(core.detectors.browser.probePath, '/__deartex/probe.js');
});

/* ========================================================================== */
/* 2. WordPress surfaces                                                      */
/* ========================================================================== */

test('wordpress surfaces: classifies front, rest, admin, cron, ajax, xmlrpc, feed, asset, internal', () => {
  const config = wp.resolveWordPressConfig({ secret: SECRET });
  const cases = [
    ['/', 'front'],
    ['/hello-world/', 'front'],
    ['/wp-json/', 'rest'],
    ['/wp-json/wp/v2/posts', 'rest'],
    ['/wp-admin/', 'admin'],
    ['/wp-admin/edit.php', 'admin'],
    ['/wp-cron.php', 'cron'],
    ['/wp-admin/admin-ajax.php', 'ajax'],
    ['/xmlrpc.php', 'xmlrpc'],
    ['/feed/', 'feed'],
    ['/category/news/feed', 'feed'],
    ['/wp-includes/js/jquery/jquery.min.js', 'asset'],
    ['/wp-content/uploads/2026/01/photo.png', 'asset'],
    ['/favicon.ico', 'asset'],
    ['/__deartex/probe.js', 'internal'],
    ['/__deartex/wp/decide', 'internal'],
  ];
  for (const [url, surface] of cases) {
    const p = wp.buildWordPressProfile(fakeReq(url), config);
    assert.ok(p.wordpress && typeof p.wordpress === 'object', `missing profile.wordpress for ${url}`);
    assert.equal(p.wordpress.surface, surface, `${url} classified as ${p.wordpress.surface}, expected ${surface}`);
    assert.equal(p.wordpress.sitePath, '/', `sitePath for ${url}`);
    assert.equal(p.wordpress.isRest, surface === 'rest', `isRest for ${url}`);
    assert.equal(p.wordpress.isAdmin, surface === 'admin', `isAdmin for ${url}`);
    assert.equal(p.wordpress.isCron, surface === 'cron', `isCron for ${url}`);
    assert.equal(p.wordpress.isXmlRpc, surface === 'xmlrpc', `isXmlRpc for ${url}`);
    assert.equal(p.wordpress.isFeed, surface === 'feed', `isFeed for ${url}`);
    assert.equal(p.wordpress.isStatic, surface === 'asset', `isStatic for ${url}`);
  }

  const rest = wp.buildWordPressProfile(fakeReq('/wp-json/wp/v2/posts?per_page=5'), config);
  assert.equal(rest.wordpress.restRoute, '/wp/v2/posts');
  assert.equal(rest.wordpress.relativePath, '/wp-json/wp/v2/posts');
});

test('wordpress surfaces: sitePath /blog shifts relativePath and restRoute', () => {
  const config = wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ sitePath: '/blog' }) });
  const rest = wp.buildWordPressProfile(fakeReq('/blog/wp-json/wp/v2/posts?per_page=5'), config);
  assert.equal(rest.wordpress.surface, 'rest');
  assert.equal(rest.wordpress.sitePath, '/blog');
  assert.equal(rest.wordpress.relativePath, '/wp-json/wp/v2/posts');
  assert.equal(rest.wordpress.restRoute, '/wp/v2/posts');
  assert.equal(rest.wordpress.isRest, true);

  const front = wp.buildWordPressProfile(fakeReq('/blog/hello-world/'), config);
  assert.equal(front.wordpress.surface, 'front');
  assert.equal(front.wordpress.sitePath, '/blog');
  assert.equal(front.wordpress.relativePath, '/hello-world/');

  const admin = wp.buildWordPressProfile(fakeReq('/blog/wp-admin/edit.php'), config);
  assert.equal(admin.wordpress.surface, 'admin');
  assert.equal(admin.wordpress.isAdmin, true);
});

/* ========================================================================== */
/* 3. Bridge payload profile                                                  */
/* ========================================================================== */

test('wordpress bridge payload: normalizes headers, rawHeaders, cookies, ip/proto and adds wordpress', () => {
  const payload = {
    method: 'post',
    url: '/blog/wp-json/wp/v2/posts?a=1&b=2',
    headers: {
      Host: 'blog.example.test',
      'User-Agent': 'curl/8.4.0',
      'X-Forwarded-For': '203.0.113.7, 10.0.0.1',
      'X-Forwarded-Proto': 'https',
      Cookie: 'a=1; deartex_vid=abcdef1234567890',
    },
    rawHeaders: ['Host', 'blog.example.test', 'User-Agent', 'curl/8.4.0', 'X-Custom', '1'],
    ip: '10.0.0.5',
    proto: 'http',
    cookies: { fromPayload: 'yes' },
    body: { title: 'hello' },
  };
  const untrusted = wp.resolveWordPressConfig({ secret: SECRET, ...siteOpts({ sitePath: '/blog' }) });
  const p = wp.profileFromBridgePayload(payload, untrusted);

  assert.equal(p.method, 'POST');
  assert.equal(p.path, '/blog/wp-json/wp/v2/posts');
  assert.deepEqual(p.query, { a: '1', b: '2' });
  assert.equal(p.headers.host, 'blog.example.test');
  assert.equal(p.headers['user-agent'], 'curl/8.4.0');
  // rawHeaders order takes precedence; any headers present only in `headers`
  // may be appended in lowercase without duplicating rawHeaders entries.
  assert.deepEqual(p.rawHeaders.slice(0, 6), payload.rawHeaders);
  assert.deepEqual(p.headerOrder.slice(0, 3), ['host', 'user-agent', 'x-custom']);
  assert.equal(new Set(p.headerOrder).size, p.headerOrder.length, 'headerOrder must not contain duplicates');
  assert.equal(p.headerOrder.every((h) => h === h.toLowerCase()), true,
    'headerOrder entries must be normalized lowercase header names');
  for (const name of p.headerOrder.slice(3)) {
    assert.equal(Object.hasOwn(p.headers, name), true, `appended headerOrder entry ${name} must exist in headers`);
  }
  assert.equal(p.ip, '10.0.0.5');
  assert.equal(p.proto, 'http');
  assert.ok(p.cookies.a === '1' && p.cookies.deartex_vid === 'abcdef1234567890');
  assert.deepEqual(p.bodyJson, { title: 'hello' });
  assert.equal(p.wordpress.surface, 'rest');
  assert.equal(p.wordpress.restRoute, '/wp/v2/posts');
  assert.equal(p.wordpress.sitePath, '/blog');
  assert.match(p.requestId, /^[0-9a-f]{16}$/);

  const trusted = wp.resolveWordPressConfig({ secret: SECRET, trustProxy: true });
  const t = wp.profileFromBridgePayload(payload, trusted);
  assert.equal(t.ip, '203.0.113.7');
  assert.equal(t.proto, 'https');

  const byPath = wp.profileFromBridgePayload({ method: 'GET', path: '/wp-cron.php' }, untrusted);
  assert.equal(byPath.wordpress.surface, 'cron');
  assert.equal(byPath.wordpress.isCron, true);
});

/* ========================================================================== */
/* 4. HMAC signing and verification                                           */
/* ========================================================================== */

const NOW = 1_700_000_000_000;

function signHeaders(signed, extra = {}) {
  return {
    'X-Deartex-Signature': signed.signature,
    'X-Deartex-Timestamp': String(signed.ts),
    ...extra,
  };
}

test('wordpress bridge signature: deterministic sign and round-trip verify', () => {
  const payload = { method: 'GET', path: '/', headers: { 'user-agent': 'curl/8.4.0' } };
  const a = wp.signBridgeRequest(payload, BRIDGE_SECRET, NOW);
  const b = wp.signBridgeRequest(payload, BRIDGE_SECRET, NOW);
  assert.equal(String(a.ts), String(NOW));
  assert.equal(typeof a.body, 'string');
  assert.deepEqual(a, b, 'signature must be deterministic for the same payload and ts');

  const expected = 'sha256=' + crypto.createHmac('sha256', BRIDGE_SECRET).update(`${NOW}.${a.body}`).digest('hex');
  assert.equal(a.signature, expected);

  const ok = wp.verifyBridgeRequest(a.body, signHeaders(a), { secret: BRIDGE_SECRET, now: NOW });
  assert.equal(ok.ok, true);
  assert.equal(Number(ok.ts), NOW);
  assert.ok(ok.payload && typeof ok.payload === 'object');
  assert.equal(ok.payload.method, 'GET');
  assert.equal(ok.payload.path, '/');

  // Mixed-case headers are tolerated (HTTP header names are case-insensitive).
  const mixed = wp.verifyBridgeRequest(a.body, {
    'x-deartex-signature': a.signature,
    'x-deartex-timestamp': String(NOW),
  }, { secret: BRIDGE_SECRET, now: NOW });
  assert.equal(mixed.ok, true);
});

test('wordpress bridge verify: rejects stale ts, bad signature/prefix/algorithm, IP, size and JSON', () => {
  const payload = { method: 'GET', path: '/wp-json/wp/v2/posts', headers: { 'user-agent': 'curl/8.4.0' } };
  const signed = wp.signBridgeRequest(payload, BRIDGE_SECRET, NOW);
  const base = { secret: BRIDGE_SECRET, now: NOW, clockSkewMs: 5000 };

  function assertRejected(rawBody, headers, options = {}) {
    const res = wp.verifyBridgeRequest(rawBody, headers, { ...base, ...options });
    assert.equal(res.ok, false, `expected rejection: ${JSON.stringify(options)}`);
    assert.ok(typeof res.error === 'string' && res.error.length > 0, 'error reason expected');
  }

  // Timestamp outside skew (past and future).
  const stale = wp.signBridgeRequest(payload, BRIDGE_SECRET, NOW - 60_000);
  assertRejected(stale.body, signHeaders(stale));
  const future = wp.signBridgeRequest(payload, BRIDGE_SECRET, NOW + 60_000);
  assertRejected(future.body, signHeaders(future));

  // Missing or non-numeric timestamp.
  assertRejected(signed.body, { 'X-Deartex-Signature': signed.signature });
  assertRejected(signed.body, { 'X-Deartex-Signature': signed.signature, 'X-Deartex-Timestamp': 'abc' });

  // Tampered body and tampered signature.
  assertRejected(signed.body + ' ', signHeaders(signed));
  assertRejected(signed.body, signHeaders({ ...signed, signature: signed.signature.slice(0, -1) + (signed.signature.endsWith('0') ? '1' : '0') }));
  assertRejected(signed.body, { 'X-Deartex-Signature': '', 'X-Deartex-Timestamp': String(NOW) });

  // Wrong prefix and wrong hash algorithm.
  const sha1 = 'sha1=' + crypto.createHmac('sha1', BRIDGE_SECRET).update(`${NOW}.${signed.body}`).digest('hex');
  assertRejected(signed.body, { 'X-Deartex-Signature': sha1, 'X-Deartex-Timestamp': String(NOW) });
  const bareHex = crypto.createHmac('sha256', BRIDGE_SECRET).update(`${NOW}.${signed.body}`).digest('hex');
  assertRejected(signed.body, { 'X-Deartex-Signature': bareHex, 'X-Deartex-Timestamp': String(NOW) });
  assertRejected(signed.body, { 'X-Deartex-Signature': 'md5=' + bareHex, 'X-Deartex-Timestamp': String(NOW) });
  assertRejected(signed.body, { 'X-Deartex-Signature': 'sha256=' + 'f'.repeat(64), 'X-Deartex-Timestamp': String(NOW) });

  // Wrong shared secret.
  assertRejected(signed.body, signHeaders(signed), { secret: 'other-secret' });

  // allowedIps enforcement and ::ffff: normalization.
  assertRejected(signed.body, signHeaders(signed), { allowedIps: ['203.0.113.10'], remoteIp: '203.0.113.11' });
  assertRejected(signed.body, signHeaders(signed), { allowedIps: ['203.0.113.10'], remoteIp: '' });
  const mapped = wp.verifyBridgeRequest(signed.body, signHeaders(signed), {
    secret: BRIDGE_SECRET,
    now: NOW,
    allowedIps: ['203.0.113.10'],
    remoteIp: '::ffff:203.0.113.10',
  });
  assert.equal(mapped.ok, true, 'IPv4-mapped IPv6 address must match the IPv4 allowlist');

  // Body larger than maxBodyBytes.
  const big = wp.signBridgeRequest({ ...payload, padding: 'x'.repeat(4096) }, BRIDGE_SECRET, NOW);
  assertRejected(big.body, signHeaders(big), { maxBodyBytes: 1024, bridge: { maxBodyBytes: 1024 } });

  // Invalid JSON (correctly signed over the malformed body).
  const badJson = '{not-json';
  const badSig = 'sha256=' + crypto.createHmac('sha256', BRIDGE_SECRET).update(`${NOW}.${badJson}`).digest('hex');
  assertRejected(badJson, { 'X-Deartex-Signature': badSig, 'X-Deartex-Timestamp': String(NOW) });
});

/* ========================================================================== */
/* 5. PHP plugin static contract                                              */
/* ========================================================================== */

test('wordpress php plugin: standalone mode, bridge contract and safe escaping', () => {
  const pluginPath = path.join(ROOT, 'wordpress', 'deartex', 'deartex.php');
  const readmePath = path.join(ROOT, 'wordpress', 'deartex', 'readme.txt');
  assert.equal(fs.existsSync(pluginPath), true, 'wordpress/deartex/deartex.php must exist');
  assert.equal(fs.existsSync(readmePath), true, 'wordpress/deartex/readme.txt must exist');

  const php = fs.readFileSync(pluginPath, 'utf8');
  assert.match(php, /Plugin Name:\s*.+Deartex/i);
  assert.match(php, /defined\(\s*['"]ABSPATH['"]\s*\)/);
  assert.match(php, /hash_hmac\(\s*['"]sha256['"]\s*,\s*\$ts\s*\.\s*['"]\.['"]\s*\.\s*\$body/,
    'HMAC must cover "$ts . \'.\' . $body"');
  for (const symbol of ['register_setting', 'wp_head', 'template_redirect', 'init', 'wp_remote_post', 'esc_html', 'esc_attr']) {
    assert.ok(php.includes(symbol), `PHP plugin missing ${symbol}`);
  }
  assert.ok(php.includes('X-Deartex-Signature'), 'PHP plugin must read X-Deartex-Signature');
  assert.ok(php.includes('X-Deartex-Timestamp'), 'PHP plugin must read X-Deartex-Timestamp');
  assert.match(php, /'deartex_mode'\s*=>\s*'standalone'/,
    'PHP-only mode must be the default');
  for (const symbol of [
    'deartex_local_decision',
    'deartex_local_is_allowlisted',
    'deartex_sanitize_allow_ips',
    'WP_REST_Response',
    'deartex_suspicion_',
  ]) {
    assert.ok(php.includes(symbol), `PHP-only mode missing ${symbol}`);
  }
  assert.match(php, /'bridge'\s*===\s*deartex_mode\(\)/,
    'Node-only bridge behavior must be gated by bridge mode');
  assert.ok(/fail[-_ ]open/i.test(php) || (/try\s*\{/.test(php) && /is_wp_error/.test(php)),
    'PHP plugin must be fail-open on bridge errors');
  assert.equal(/\beval\s*\(/.test(php), false, 'eval() is forbidden');
  assert.equal(/\bexec\s*\(/.test(php), false, 'exec() is forbidden');

  const readme = fs.readFileSync(readmePath, 'utf8');
  assert.ok(readme.trim().length > 20, 'readme.txt must document the plugin');
  assert.match(readme, /modo PHP autónomo/i);
  assert.match(readme, /sin Node/i);
});
