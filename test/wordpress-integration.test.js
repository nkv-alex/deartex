'use strict';

/**
 * WordPress add-on: integration tests over real node:http servers on port 0.
 *
 * Covers:
 *   1. createWordPressGuard exclusions and curl interception
 *   2. createWordPressProxy against a fake WordPress upstream (serve, curl,
 *      internal scripts, challenge -> PoW -> clearance -> serve, REST JSON)
 *   3. createDecisionService + createBridgeClient (decide, transform, auth/IP rejections)
 *   4. fail-open / resilience (dead upstream, malformed bridge payloads, identify headers)
 *
 * Every server is closed via t.after / finally so node --test exits cleanly.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const deartex = require('..');
const {
  resolveWordPressConfig,
  signBridgeRequest,
  createDecisionService,
  createBridgeClient,
  createWordPressGuard,
  createWordPressProxy,
} = require('../src/wordpress');

const createCore = deartex.createCore;

const SECRET = 'wordpress-integration-secret-0123456789abcdef';
const BRIDGE_SECRET = 'wp-bridge-secret';
const CURL_UA = 'curl/8.4.0';
const CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const HOST = 'blog.example.test';
const ALLOWED_IP = '203.0.113.10';
const BLOCKED_IP = '198.51.100.77';

const WP_HTML = '<html><head><title>WP</title></head><body><h1>Real</h1></body></html>';
const WP_REST_MARKER = 'WP_REST_REAL_MARKER_9c2e';
const CANARY_RE = /DTX-PI-[0-9A-F]{8}/;

/* -------------------------------------------------------------------------- */
/* HTTP + fixture helpers                                                      */
/* -------------------------------------------------------------------------- */

function request(port, { method = 'GET', path: reqPath = '/', headers = {}, body = null, timeoutMs = 4000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, method, path: reqPath, headers, agent: false },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          resolve({ status: res.statusCode, headers: res.headers, body: buf, text: buf.toString('utf8') });
        });
      }
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`request timeout after ${timeoutMs}ms: ${method} ${reqPath}`));
    });
    req.on('error', reject);
    if (body !== null && body !== undefined) req.write(body);
    req.end();
  });
}

function listen(handler, t) {
  const server = http.createServer(handler);
  server.requestTimeout = 5000;
  server.headersTimeout = 5000;
  server.keepAliveTimeout = 1000;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      let closed = false;
      const close = async () => {
        if (closed) return;
        closed = true;
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        await new Promise((done) => server.close(() => done()));
      };
      if (t && typeof t.after === 'function') t.after(close);
      resolve({ server, port: server.address().port, close });
    });
  });
}

function chromeHeaders(extra = {}) {
  return {
    Host: HOST,
    Connection: 'keep-alive',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Upgrade-Insecure-Requests': '1',
    'User-Agent': CHROME_UA,
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-User': '?1',
    'Sec-Fetch-Dest': 'document',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Encoding': 'gzip, deflate, br',
    'Accept-Language': 'en-US,en;q=0.9',
    ...extra,
  };
}

function curlHeaders(extra = {}) {
  return { Host: HOST, 'User-Agent': CURL_UA, Accept: '*/*', ...extra };
}

function without(obj, ...keys) {
  const out = { ...obj };
  for (const key of keys) delete out[key];
  return out;
}

function cookieValue(headers, name) {
  const raw = headers['set-cookie'];
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  for (const line of list) {
    const pair = String(line).split(';')[0];
    const idx = pair.indexOf('=');
    if (idx > 0 && pair.slice(0, idx).trim() === name) return pair.slice(idx + 1).trim();
  }
  return undefined;
}

function makeJar() {
  const jar = new Map();
  return {
    ingest(setCookie) {
      const list = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
      for (const line of list) {
        const pair = String(line).split(';')[0];
        const idx = pair.indexOf('=');
        if (idx > 0) jar.set(pair.slice(0, idx).trim(), pair.slice(idx + 1).trim());
      }
    },
    header() {
      return [...jar.entries()].map(([key, value]) => `${key}=${value}`).join('; ');
    },
  };
}

function cleanSignals(overrides = {}) {
  return {
    webdriver: false,
    languages: 2,
    plugins: 3,
    hasChrome: true,
    brands: ['Chromium', 'Google Chrome', 'Not_A Brand'],
    brandVersions: [131, 131, 24],
    mobile: false,
    platform: 'Win32',
    hardwareConcurrency: 8,
    deviceMemory: 8,
    touchPoints: 0,
    outerWidth: 1280,
    outerHeight: 800,
    innerWidth: 1280,
    innerHeight: 700,
    screenWidth: 1920,
    screenHeight: 1080,
    screenDepth: 24,
    webglVendor: 'Google Inc. (Intel)',
    webglRenderer: 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    timezone: 'Europe/Madrid',
    timezoneOffset: -60,
    notificationPermission: 'default',
    outerEqualsInner: false,
    pointerMoved: true,
    dwellMs: 5000,
    scriptErrors: 0,
    ...overrides,
  };
}

function parseChallengePage(html) {
  const match = /<script src="([^"]*\/__deartex\/challenge\.js[^"]*)"[^>]*data-deartex-challenge="1"><\/script>/.exec(html);
  assert.ok(match, 'challenge page must reference challenge.js with data-deartex-challenge="1"');
  const src = match[1].replace(/&amp;/g, '&');
  const url = new URL(src, `http://${HOST}`);
  return {
    src,
    nonce: url.searchParams.get('n'),
    difficulty: Number(url.searchParams.get('d') || 4),
  };
}

async function startFakeWordPress(t) {
  const hits = [];
  const fixture = await listen((req, res) => {
    const route = String(req.url || '/').split('?')[0];
    hits.push({ method: req.method, path: route, headers: req.headers });
    if (route === '/wp-json/wp/v2/posts') {
      const payload = JSON.stringify({ ok: true, marker: WP_REST_MARKER, posts: [{ id: 1, title: 'Real post' }] });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': String(Buffer.byteLength(payload)) });
      res.end(payload);
      return;
    }
    if (route === '/wp-cron.php') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('CRON_OK');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': String(Buffer.byteLength(WP_HTML)) });
    res.end(WP_HTML);
  }, t);
  return { ...fixture, hits };
}

function makeProxy({ upstream, guardConfig = {}, ...options } = {}) {
  const mergedGuard = { secret: SECRET, ...guardConfig };
  return createWordPressProxy({
    upstream,
    guardConfig: mergedGuard,
    ...options,
    ...mergedGuard,
    wordpress: { proxy: { upstream } },
  });
}

function bridgeConfig(extra = {}) {
  return resolveWordPressConfig({
    secret: SECRET,
    ...extra,
    wordpress: {
      bridge: {
        enabled: true,
        secret: BRIDGE_SECRET,
        allowedIps: [ALLOWED_IP],
        ...(extra.wordpress && extra.wordpress.bridge ? extra.wordpress.bridge : {}),
      },
      ...(extra.wordpress || {}),
    },
  });
}

function requestData(ua = CHROME_UA, extra = {}) {
  const { headers: extraHeaders = {}, ...rest } = extra;
  return {
    method: 'GET',
    path: '/',
    ip: ALLOWED_IP,
    ...rest,
    // Chromium header order (sec-ch-ua before user-agent, accept-encoding present)
    // so a genuine browser stays on the `serve` tier.
    headers: {
      host: HOST,
      connection: 'keep-alive',
      'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"Windows"',
      'upgrade-insecure-requests': '1',
      'user-agent': ua,
      'sec-fetch-site': 'none',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-user': '?1',
      'sec-fetch-dest': 'document',
      accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'accept-encoding': 'gzip, deflate, br',
      'accept-language': 'en-US,en;q=0.9',
      ...extraHeaders,
    },
  };
}

async function rawBridgePost(port, path, rawBody, { secret = BRIDGE_SECRET, ts = Date.now(), headers = {} } = {}) {
  const signature = 'sha256=' + require('node:crypto').createHmac('sha256', secret)
    .update(`${ts}.${rawBody}`)
    .digest('hex');
  return request(port, {
    method: 'POST',
    path,
    headers: {
      'Content-Type': 'application/json',
      'X-Deartex-Signature': signature,
      'X-Deartex-Timestamp': String(ts),
      ...headers,
    },
    body: rawBody,
  });
}

/* ========================================================================== */
/* 1. Guard WP                                                                 */
/* ========================================================================== */

test('wordpress integration: guard passes WP exclusions to next() but challenges/decoys curl', async (t) => {
  const events = [];
  const guard = createWordPressGuard({ secret: SECRET, identify: true, onEvent: (e) => events.push(e) });
  assert.equal(typeof guard.core, 'object');
  assert.equal(typeof guard.config, 'object');
  assert.ok(guard.wordpress && typeof guard.wordpress === 'object');
  assert.equal(typeof guard.decisionService, 'function');

  const fixture = await listen((req, res) => {
    guard(req, res, () => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head></head><body>GUARD_APP</body></html>');
    });
  }, t);

  const excluded = [
    '/wp-cron.php',
    '/wp-admin/admin-ajax.php',
    '/favicon.ico',
    '/robots.txt',
    '/wp-includes/js/jquery/jquery.min.js',
    '/wp-content/uploads/2026/01/photo.png',
  ];
  for (const path of excluded) {
    const res = await request(fixture.port, { path, headers: curlHeaders() });
    assert.equal(res.status, 200, path);
    assert.ok(res.text.includes('GUARD_APP'), `${path} must reach next()`);
    assert.equal(res.headers['x-deartex-tier'], undefined, `${path} must not be analyzed`);
    assert.equal(res.headers['set-cookie'], undefined, `${path} must not set visitor cookies`);
  }

  const options = await request(fixture.port, { method: 'OPTIONS', path: '/', headers: curlHeaders() });
  assert.equal(options.status, 200);
  assert.ok(options.text.includes('GUARD_APP'), 'OPTIONS must reach next()');
  assert.equal(options.headers['x-deartex-tier'], undefined);

  const curl = await request(fixture.port, { path: '/', headers: curlHeaders() });
  assert.ok(['decoy', 'challenge'].includes(curl.headers['x-deartex-tier']),
    `curl must be intercepted, got tier=${curl.headers['x-deartex-tier']}`);
  assert.equal(curl.text.includes('GUARD_APP'), false, 'curl must not receive app content');
  assert.ok(events.some((e) => e.type === 'request'), 'onEvent must observe analyzed requests');
});

/* ========================================================================== */
/* 2. Proxy WP                                                                 */
/* ========================================================================== */

test('wordpress integration: proxy serves real HTML to browsers, blocks curl and REST JSON, solves challenge', async (t) => {
  const upstream = await startFakeWordPress(t);
  const jar = makeJar();
  const proxy = makeProxy({
    upstream: `http://127.0.0.1:${upstream.port}`,
    guardConfig: { identify: true, challenge: { difficulty: 4 } },
    identify: true,
    challenge: { difficulty: 4 },
  });
  assert.equal(typeof proxy, 'function');
  assert.equal(typeof proxy.core, 'object');
  assert.equal(typeof proxy.guard, 'function');
  assert.ok(proxy.config && typeof proxy.config === 'object');
  assert.equal(String(proxy.upstream).includes(String(upstream.port)), true, 'proxy must retain upstream');

  const fixture = await listen((req, res) => proxy(req, res), t);

  // --- Clean browser: real upstream HTML plus probe/canary transforms --------
  const served = await request(fixture.port, { path: '/', headers: chromeHeaders() });
  assert.equal(served.status, 200);
  assert.equal(served.headers['x-deartex-tier'], 'serve');
  assert.ok(served.text.includes('<title>WP</title>'));
  assert.ok(served.text.includes('<h1>Real</h1>'), 'real upstream HTML must be served');
  assert.ok(served.text.includes('/__deartex/probe.js'), 'probe script injected into HTML');
  assert.ok(CANARY_RE.test(served.text) || served.text.includes('data-deartex'), 'canary/metadata injected');
  assert.match(served.headers['x-deartex-request-id'] || '', /^[0-9a-f]{16}$/);
  jar.ingest(served.headers['set-cookie']);

  // --- curl on '/' gets decoy or challenge, never real HTML -------------------
  const curl = await request(fixture.port, { path: '/', headers: curlHeaders() });
  assert.ok(['decoy', 'challenge'].includes(curl.headers['x-deartex-tier']),
    `curl tier=${curl.headers['x-deartex-tier']}`);
  assert.equal(curl.text.includes('<h1>Real</h1>'), false, 'curl must never receive real HTML');
  assert.equal(curl.text.includes('<title>WP</title>'), false);

  // --- Internal scripts served by the proxy ---------------------------------
  for (const [path, marker] of [['/__deartex/probe.js', 'collectSignals'], ['/__deartex/challenge.js', 'solvePow']]) {
    const script = await request(fixture.port, { path, headers: chromeHeaders() });
    assert.equal(script.status, 200, path);
    assert.match(script.headers['content-type'] || '', /javascript/, path);
    assert.ok(script.text.includes(marker), `${path} must contain ${marker}`);
  }

  // --- Challenge -> PoW -> clearance cookie -> serve -------------------------
  const challengeHeaders = without(chromeHeaders(), 'Accept-Language');
  const challenged = await request(fixture.port, { path: '/', headers: challengeHeaders });
  assert.equal(challenged.headers['x-deartex-tier'], 'challenge', 'missing Accept-Language triggers challenge');
  assert.equal(challenged.text.includes('<h1>Real</h1>'), false);
  const vid = cookieValue(challenged.headers, 'deartex_vid');
  assert.match(vid || '', /^[a-f0-9]{32}$/);
  const parsed = parseChallengePage(challenged.text);
  assert.ok(parsed.nonce && parsed.nonce.includes('.'), 'challenge nonce expected');

  const answer = deartex.challenge.solvePow(parsed.nonce, parsed.difficulty);
  const verify = await request(fixture.port, {
    method: 'POST',
    path: '/__deartex/verify',
    headers: {
      Host: HOST,
      'User-Agent': CHROME_UA,
      'Content-Type': 'application/json',
      Cookie: `deartex_vid=${vid}`,
    },
    body: JSON.stringify({ nonce: parsed.nonce, answer, signals: cleanSignals() }),
  });
  assert.equal(verify.status, 200);
  assert.equal(JSON.parse(verify.text).ok, true);
  const clearance = cookieValue(verify.headers, 'deartex_clearance');
  assert.ok(clearance && clearance.includes('.'), 'clearance cookie expected');

  const cleared = await request(fixture.port, {
    path: '/',
    headers: chromeHeaders({ Cookie: `deartex_vid=${vid}; deartex_clearance=${clearance}` }),
  });
  assert.equal(cleared.status, 200);
  assert.equal(cleared.headers['x-deartex-tier'], 'serve');
  assert.ok(cleared.text.includes('<h1>Real</h1>'), 'clearance must unlock the real page');

  // --- REST JSON of a curl/AI client must NOT leak upstream JSON --------------
  const restCurl = await request(fixture.port, {
    path: '/wp-json/wp/v2/posts',
    headers: curlHeaders({ Accept: 'application/json' }),
  });
  assert.equal(restCurl.text.includes(WP_REST_MARKER), false, 'curl must not receive real WP REST JSON');
  assert.ok(['decoy', 'challenge'].includes(restCurl.headers['x-deartex-tier']));
  const restGpt = await request(fixture.port, {
    path: '/wp-json/wp/v2/posts',
    headers: { Host: HOST, 'User-Agent': 'GPTBot/1.1', Accept: 'application/json' },
  });
  assert.equal(restGpt.text.includes(WP_REST_MARKER), false, 'AI crawler must not receive real WP REST JSON');

  // --- Default WP exclusions still pass through the proxy --------------------
  const cron = await request(fixture.port, { path: '/wp-cron.php', headers: curlHeaders() });
  assert.equal(cron.status, 200);
  assert.ok(cron.text.includes('CRON_OK'), 'wp-cron.php must pass to upstream');
});

/* ========================================================================== */
/* 3. Bridge decide + transform                                                */
/* ========================================================================== */

test('wordpress integration: bridge decide, transform, auth/IP rejections and core events', async (t) => {
  const events = [];
  const config = bridgeConfig({ onEvent: (e) => events.push(e) });
  const core = createCore(config);
  const decisionService = createDecisionService(core);
  assert.equal(typeof decisionService, 'function');

  const fixture = await listen((req, res) => {
    Promise.resolve(decisionService(req, res, () => {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('next');
    })).catch((err) => {
      res.writeHead(500);
      res.end(String(err && err.message ? err.message : err));
    });
  }, t);

  const client = createBridgeClient({
    url: `http://127.0.0.1:${fixture.port}`,
    secret: BRIDGE_SECRET,
    remoteIp: ALLOWED_IP,
  });
  assert.equal(typeof client.call, 'function');
  assert.equal(typeof client.decide, 'function');
  assert.equal(typeof client.transform, 'function');

  // (a) curl -> decoy or challenge with status/headers/body/scripts
  const curlResponse = await client.decide(requestData(CURL_UA));
  assert.equal(curlResponse.status, 200);
  const curlDecision = curlResponse.body;
  assert.equal(curlDecision.ok, true);
  assert.ok(['decoy', 'challenge'].includes(curlDecision.tier), `curl tier=${curlDecision.tier}`);
  assert.equal(typeof curlDecision.status, 'number');
  assert.ok(curlDecision.headers && typeof curlDecision.headers === 'object');
  assert.ok(curlDecision.body !== undefined && curlDecision.body !== null);
  assert.ok(curlDecision.scripts && typeof curlDecision.scripts === 'object');
  assert.ok(typeof curlDecision.requestId === 'string' && curlDecision.requestId.length > 0);

  // (b) clean browser -> serve with probe script
  const browserResponse = await client.decide(requestData(CHROME_UA));
  assert.equal(browserResponse.status, 200);
  const browserDecision = browserResponse.body;
  assert.equal(browserDecision.ok, true);
  assert.equal(browserDecision.tier, 'serve');
  assert.ok(typeof browserDecision.scripts.probe === 'string' && browserDecision.scripts.probe.length > 0);

  // (c) transform HTML of a serve request -> canary/probe injected
  const transformResponse = await client.transform({
    request: requestData(CHROME_UA),
    html: WP_HTML,
    requestId: browserDecision.requestId,
  });
  assert.equal(transformResponse.status, 200);
  const transformed = transformResponse.body;
  assert.equal(transformed.ok, true);
  assert.equal(transformed.tier, 'serve');
  assert.ok(typeof transformed.html === 'string');
  assert.ok(transformed.html.includes('<h1>Real</h1>'), 'transform preserves real HTML');
  assert.ok(transformed.html.includes('/__deartex/probe.js') || transformed.html.includes('data-deartex-probe'));
  assert.ok(CANARY_RE.test(transformed.html) || transformed.html.includes('data-deartex'));
  assert.ok(transformed.headers && typeof transformed.headers === 'object');

  // (d) unsigned / forged / stale / disallowed-IP rejections
  const unsigned = await request(fixture.port, {
    method: 'POST',
    path: '/__deartex/wp/decide',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(requestData(CURL_UA)),
  });
  assert.equal(unsigned.status, 401, 'missing signature must be 401');

  const forged = await request(fixture.port, {
    method: 'POST',
    path: '/__deartex/wp/decide',
    headers: {
      'Content-Type': 'application/json',
      'X-Deartex-Signature': 'sha256=' + '0'.repeat(64),
      'X-Deartex-Timestamp': String(Date.now()),
    },
    body: JSON.stringify(requestData(CURL_UA)),
  });
  assert.equal(forged.status, 401, 'forged signature must be 401');

  const staleTs = Date.now() - 120_000;
  const staleBody = JSON.stringify(requestData(CURL_UA));
  const staleSig = 'sha256=' + require('node:crypto').createHmac('sha256', BRIDGE_SECRET)
    .update(`${staleTs}.${staleBody}`)
    .digest('hex');
  const stale = await request(fixture.port, {
    method: 'POST',
    path: '/__deartex/wp/decide',
    headers: {
      'Content-Type': 'application/json',
      'X-Deartex-Signature': staleSig,
      'X-Deartex-Timestamp': String(staleTs),
    },
    body: staleBody,
  });
  assert.equal(stale.status, 401, 'stale timestamp must be 401');

  const blockedIp = await rawBridgePost(fixture.port, '/__deartex/wp/decide', staleBody, {
    headers: { 'X-Deartex-Forwarded-For': BLOCKED_IP },
  });
  assert.equal(blockedIp.status, 403, 'disallowed remoteIp must be 403');

  const blockedClient = createBridgeClient({
    url: `http://127.0.0.1:${fixture.port}`,
    secret: BRIDGE_SECRET,
    remoteIp: BLOCKED_IP,
  });
  const blockedByClient = await blockedClient.decide(requestData(CHROME_UA));
  assert.equal(blockedByClient.status, 403, 'client with disallowed remoteIp must get 403');

  // (e) GET on bridge endpoints must be rejected (405) or fall through to next()
  for (const path of ['/__deartex/wp/decide', '/__deartex/wp/transform']) {
    const get = await request(fixture.port, { path, headers: { Host: HOST } });
    assert.ok(get.status === 405 || (get.status === 404 && get.text === 'next'), `GET ${path} => ${get.status}`);
  }

  assert.ok(events.some((e) => e.type === 'request'), 'core.onEvent must emit request events');
});

/* ========================================================================== */
/* 4. Fail-open / resilience                                                   */
/* ========================================================================== */

test('wordpress integration: dead upstream yields 502 without hanging', async (t) => {
  const upstream = await startFakeWordPress(t);
  const upstreamUrl = `http://127.0.0.1:${upstream.port}`;
  const proxy = makeProxy({
    upstream: upstreamUrl,
    guardConfig: { identify: true },
    identify: true,
    proxy: { upstream: upstreamUrl, timeoutMs: 1000 },
    timeoutMs: 1000,
  });
  const fixture = await listen((req, res) => proxy(req, res), t);
  await upstream.close();

  const start = Date.now();
  const res = await request(fixture.port, { path: '/', headers: chromeHeaders(), timeoutMs: 3500 });
  assert.equal(res.status, 502, 'dead upstream must return 502 (fail-open)');
  assert.ok(Date.now() - start < 3000, 'dead upstream must not hang');
});

test('wordpress integration: malformed bridge payloads return 4xx without crashing', async (t) => {
  const core = createCore(bridgeConfig());
  const decisionService = createDecisionService(core);
  const fixture = await listen((req, res) => {
    Promise.resolve(decisionService(req, res, () => {
      res.writeHead(404);
      res.end('next');
    })).catch(() => {
      res.writeHead(500);
      res.end('crash');
    });
  }, t);

  for (const raw of ['{', 'null', '[]', '{"request":null,"html":null}', 'x'.repeat(100_000)]) {
    const res = await rawBridgePost(fixture.port, '/__deartex/wp/decide', raw);
    assert.ok(res.status >= 400 && res.status < 500, `malformed payload => ${res.status}, body=${res.text.slice(0, 120)}`);
  }
  const transformBad = await rawBridgePost(fixture.port, '/__deartex/wp/transform', '{bad');
  assert.ok(transformBad.status >= 400 && transformBad.status < 500, `malformed transform => ${transformBad.status}`);

  // Service remains functional after malformed input.
  const client = createBridgeClient({
    url: `http://127.0.0.1:${fixture.port}`,
    secret: BRIDGE_SECRET,
    remoteIp: ALLOWED_IP,
  });
  const okResponse = await client.decide(requestData(CHROME_UA));
  assert.equal(okResponse.status, 200);
  assert.equal(okResponse.body.ok, true);
  assert.equal(okResponse.body.tier, 'serve');
});

test('wordpress integration: identify adds X-Deartex-* diagnostic headers', async (t) => {
  const upstream = await startFakeWordPress(t);
  const proxy = makeProxy({
    upstream: `http://127.0.0.1:${upstream.port}`,
    guardConfig: { identify: true },
    identify: true,
  });
  const fixture = await listen((req, res) => proxy(req, res), t);

  const browser = await request(fixture.port, { path: '/', headers: chromeHeaders() });
  assert.equal(browser.headers['x-deartex-tier'], 'serve');
  assert.ok(browser.headers['x-deartex-score'] !== undefined, 'identify adds X-Deartex-Score');
  assert.match(browser.headers['x-deartex-request-id'] || '', /^[0-9a-f]{16}$/);

  const curl = await request(fixture.port, { path: '/', headers: curlHeaders() });
  assert.ok(['decoy', 'challenge'].includes(curl.headers['x-deartex-tier']));
  assert.ok(curl.headers['x-deartex-score'] !== undefined);
  assert.match(curl.headers['x-deartex-request-id'] || '', /^[0-9a-f]{16}$/);
});

test('wordpress bridge: ignores x-deartex-forwarded-for from non-loopback peers', async () => {
  const core = createCore(bridgeConfig());
  const decisionService = createDecisionService(core);
  const signed = signBridgeRequest(requestData(CHROME_UA), BRIDGE_SECRET);
  const outcome = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('bridge mock response timed out')), 2000);
    const res = {
      status: 0,
      headers: null,
      body: null,
      writableEnded: false,
      headersSent: false,
      writeHead(status, headers) {
        this.status = status;
        this.headers = headers;
        return this;
      },
      end(body) {
        this.body = body;
        this.writableEnded = true;
        clearTimeout(timer);
        resolve(this);
        return this;
      },
    };
    const req = {
      method: 'POST',
      url: '/__deartex/wp/decide',
      headers: {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(signed.body)),
        'x-deartex-timestamp': signed.ts,
        'x-deartex-signature': signed.signature,
        'x-deartex-forwarded-for': ALLOWED_IP,
      },
      rawBody: signed.body,
      socket: { remoteAddress: BLOCKED_IP },
    };
    decisionService(req, res, () => {
      clearTimeout(timer);
      reject(new Error('bridge unexpectedly called next()'));
    });
  });
  const res = await outcome;
  assert.equal(res.status, 403, 'non-loopback peer cannot spoof allowedIps via forwarded header');
  assert.equal(JSON.parse(String(res.body)).ok, false);
});
