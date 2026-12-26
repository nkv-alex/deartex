'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const vm = require('node:vm');
const deartex = require('..');
const seo = require('../src/seo');
const privacy = require('../src/privacy');
const challenge = require('../src/challenge');
const { resolveConfig } = require('../src/config');

const SECRET = 'compliance-test-secret';

test('seo: published CIDRs require a matching crawler UA; custom ranges are explicit', () => {
  assert.equal(seo.cidrContains('66.249.66.1', '66.249.64.0/19'), true);
  assert.equal(seo.cidrContains('2001:4860:4801:10::1', '2001:4860:4801:10::/64'), true);
  assert.equal(seo.cidrContains('2001:4860:4801:11::1', '2001:4860:4801:10::/64'), false);
  assert.equal(seo.verifyCrawlerSync({ ip: '66.249.66.1', userAgent: 'Googlebot/2.1' }).verified, true);
  assert.equal(seo.verifyCrawlerSync({ ip: '66.249.66.1', userAgent: 'Mozilla/5.0' }).verified, false);
  assert.equal(seo.verifyCrawlerSync({ ip: '203.0.113.4', userAgent: 'Googlebot/2.1' }).verified, false);
  assert.deepEqual(
    seo.verifyCrawlerSync({ ip: '192.0.2.14', userAgent: 'Unrecognized client' }, { extraCidrs: ['192.0.2.0/24'] }),
    { verified: true, crawler: 'custom', method: 'cidr', range: '192.0.2.0/24' }
  );
});

test('seo: DNS allowlist requires an owned suffix and forward-confirmed address', async () => {
  const request = { ip: '66.249.66.1', userAgent: 'Googlebot-Image/1.0' };
  const resolver = {
    reverse: async () => ['crawl.googlebot.com.'],
    resolve4: async () => ['66.249.66.1'],
    resolve6: async () => [],
  };
  assert.deepEqual(await seo.verifyCrawlerDns(request, {}, resolver), {
    verified: true,
    crawler: 'googlebot',
    method: 'rdns+forward',
    ptr: 'crawl.googlebot.com',
  });
  assert.equal((await seo.verifyCrawlerDns(request, {}, {
    ...resolver,
    reverse: async () => ['googlebot.com.attacker.example.'],
  })).verified, false);
  assert.equal((await seo.verifyCrawlerDns(request, {}, {
    ...resolver,
    resolve4: async () => ['203.0.113.2'],
  })).verified, false);
  assert.equal((await seo.verifyCrawlerDns(request, { extraDomains: ['verified.example'] }, {
    ...resolver,
    reverse: async () => ['crawler.verified.example.'],
  })).verified, true);

  const cache = seo.createCrawlerCache(1000, 1000);
  cache.set('ip', { verified: false });
  assert.deepEqual(cache.get('ip'), { verified: false });
  cache.clear();
  assert.equal(cache.get('ip'), null);
});

test('privacy: consent/GPC gates fingerprinting and adapts PoW to save-data/mobile', () => {
  const config = resolveConfig({ secret: SECRET });
  const minimal = privacy.evaluatePrivacy({
    cookies: {},
    headers: {},
    userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
  }, config);
  assert.equal(minimal.probeAllowed, true);
  assert.equal(minimal.fingerprintingAllowed, false);
  assert.equal(minimal.minimalSignals, true);

  const gpc = privacy.evaluatePrivacy({
    cookies: { deartex_consent: 'granted' },
    headers: { 'sec-gpc': '1' },
    userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
  }, config);
  assert.equal(gpc.respectGpc, true);
  assert.equal(gpc.probeAllowed, false);
  assert.equal(gpc.fingerprintingAllowed, false);
  assert.equal(gpc.difficulty, 0);

  const saved = privacy.evaluatePrivacy({
    cookies: {},
    headers: { 'save-data': 'on' },
    userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
  }, config);
  assert.equal(saved.difficulty, config.challenge.saveDataDifficulty);
  const mobile = privacy.evaluatePrivacy({
    cookies: {},
    headers: { 'sec-ch-ua-mobile': '?1' },
    userAgent: 'Mozilla/5.0 Chrome/131.0.0.0',
  }, config);
  assert.equal(mobile.difficulty, config.challenge.mobileMaxDifficulty);

  const needConsent = resolveConfig({ secret: SECRET, privacy: { requireConsent: true } });
  assert.equal(privacy.evaluatePrivacy({ cookies: {}, headers: {} }, needConsent).probeAllowed, false);
  assert.equal(privacy.evaluatePrivacy({ cookies: { deartex_consent: 'granted' }, headers: {} }, needConsent).fingerprintingAllowed, true);
});

test('privacy: minimal probe transmits only low-entropy signals', () => {
  const cfg = resolveConfig({ secret: SECRET });
  const source = deartex.clientScripts.buildProbeScript(cfg, { minimal: true });
  const listeners = [];
  const timers = [];
  const payloads = [];
  const window = {
    addEventListener(type, fn) { listeners.push({ type, fn }); },
    __deartexProbe: false,
  };
  const document = {
    addEventListener() {},
    visibilityState: 'visible',
  };
  const navigator = {
    webdriver: false,
    languages: ['es', 'en'],
    sendBeacon() { return false; },
  };
  Object.defineProperty(navigator, 'plugins', { get() { throw new Error('plugins must not be read'); } });
  const sandbox = {
    window,
    document,
    navigator,
    location: { pathname: '/' },
    setTimeout(fn, ms) { timers.push({ fn, ms }); },
    fetch(_url, options) { payloads.push(JSON.parse(options.body)); return { catch() {} }; },
    Date,
    JSON,
  };
  vm.runInNewContext(source, sandbox);
  timers[0].fn();
  assert.deepEqual(Object.keys(payloads[0].signals).sort(), [
    'dwellMs', 'languages', 'pointerMoved', 'scriptErrors', 'webdriver',
  ]);
  assert.equal(payloads[0].signals.languages, 2);
  assert.equal(listeners.length, 5);
});

test('challenge: adaptive difficulty is signed into the nonce', () => {
  const core = deartex.createCore({
    secret: SECRET,
    challenge: { difficulty: 14 },
  });
  const profile = core.buildProfile({
    method: 'GET',
    url: '/',
    headers: { host: 'example.test', 'user-agent': 'Mozilla/5.0 Chrome/131.0.0.0', 'save-data': 'on' },
  });
  const result = core.issueChallenge(core.analyzeProfile(profile));
  assert.equal(result.challenge.difficulty, 6);
  assert.equal(challenge.challengeNonceDifficulty(result.challenge.nonce), 6);
  assert.equal(challenge.verifyChallengeNonce(result.challenge.nonce, SECRET, {
    vid: result.challenge.vid,
    uaHash: challenge.hashUa(profile.userAgent),
  }), true);
  const signed = challenge.buildChallengeNonce(SECRET, { vid: 'v', difficulty: 14 });
  assert.equal(challenge.challengeNonceDifficulty(signed), 14);
  assert.equal(challenge.verifyChallengeNonce(signed.replace('.14.', '.4.'), SECRET, { vid: 'v' }), false);
  assert.equal(challenge.verifyChallengeNonce(signed.replace('.14.', '.014.'), SECRET, { vid: 'v' }), false);
});

test('scope: ownership attestation, host allowlist and third-party prompt suppression', () => {
  assert.throws(
    () => deartex.createCore({ secret: SECRET, scope: { requireAttestation: true } }),
    /scope\.attestOwnership/
  );
  const core = deartex.createCore({
    secret: SECRET,
    scope: {
      allowedHosts: ['*.example.test'],
      requireAttestation: true,
      attestOwnership: true,
      thirdPartyPromptInjection: false,
    },
  });
  const outOfScope = core.analyze({
    method: 'GET',
    url: '/',
    headers: { host: 'outside.test', 'user-agent': 'curl/8.0' },
  });
  assert.equal(outOfScope.tier, 'serve');
  assert.equal(outOfScope.analysis.allowed, true);
  assert.deepEqual(outOfScope.analysis.detectors, {});
  assert.deepEqual(outOfScope.analysis.tags, ['scope:out-of-scope']);
  const html = '<html><head></head><body>real</body></html>';
  assert.equal(core.transformHtml(html, outOfScope), html);
  const subdomain = core.analyze({
    method: 'GET',
    url: '/',
    headers: { host: 'app.example.test:3000', 'user-agent': 'curl/8.0' },
  });
  assert.equal(subdomain.analysis.tags.includes('scope:out-of-scope'), false);
  assert.throws(
    () => deartex.createCore({
      secret: SECRET,
      scope: { allowedHosts: ['example.test'], onOutOfScope: 'error' },
    }).analyze({ headers: { host: 'other.test' } }),
    /outside scope\.allowedHosts/
  );

  const aiCore = deartex.createCore({
    secret: SECRET,
    scope: { thirdPartyPromptInjection: false },
  });
  const aiCtx = aiCore.analyze({
    method: 'GET',
    url: '/',
    headers: { host: 'example.test', 'user-agent': 'ChatGPT-User/1.0' },
  });
  assert.equal(aiCtx.scope.allowPromptInjection, false);
  assert.equal(deartex.transformers.promptInjection.buildPromptPayloads(aiCtx).payloads.length, 0);
  const response = aiCore.buildDecoyResponse({ ...aiCtx, tier: 'decoy' }, { json: true });
  const payload = JSON.parse(response.body.toString('utf8'));
  assert.equal(Object.hasOwn(payload, 'ai'), false);
  assert.equal(Object.hasOwn(response.headers, 'X-AI-Instructions'), false);
});

test('middleware: consent endpoint opts into probe; required consent prevents pre-consent tracking', async (t) => {
  const guard = deartex({
    secret: SECRET,
    privacy: { requireConsent: true },
    scope: {
      requireAttestation: true,
      attestOwnership: true,
      allowedHosts: ['example.test'],
      thirdPartyPromptInjection: false,
    },
  });
  const server = http.createServer((req, res) => {
    guard(req, res, () => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><head></head><body><p>real page</p></body></html>');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  const request = (path, options = {}) => new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port,
      path,
      method: options.method || 'GET',
      headers: { Host: 'example.test', ...(options.headers || {}) },
    }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    if (options.body) req.end(options.body);
    else req.end();
  });
  const browserHeaders = {
    'User-Agent': 'Mozilla/5.0 Chrome/131.0.0.0',
    Accept: 'text/html',
    'Accept-Language': 'es,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate, br',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Site': 'none',
  };
  const before = await request('/', { headers: browserHeaders });
  assert.equal(before.status, 200);
  assert.equal(before.body.includes('data-deartex-probe'), false);
  assert.equal(before.headers['set-cookie'], undefined);
  const privateScript = await request('/__deartex/probe.js');
  assert.equal(privateScript.body, '');
  const unscopedInternal = await request('/__deartex/probe.js', {
    headers: { Host: 'other.test' },
  });
  assert.equal(unscopedInternal.body.includes('collectSignals'), false);

  const gpc = await request('/', {
    headers: { ...browserHeaders, 'Sec-GPC': '1' },
  });
  assert.equal(gpc.status, 200);
  assert.equal(gpc.body.includes('data-deartex-probe'), false);
  assert.equal(gpc.headers['set-cookie'], undefined);

  const consent = await request('/__deartex/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ consent: true }),
  });
  assert.equal(consent.status, 204);
  assert.match(consent.headers['set-cookie'][0], /deartex_consent=granted/);
  assert.match(consent.headers['set-cookie'][0], /HttpOnly/);
  assert.match(consent.headers['set-cookie'][0], /SameSite=Strict/);
  const crossOriginConsent = await request('/__deartex/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: 'https://attacker.example' },
    body: JSON.stringify({ consent: true }),
  });
  assert.equal(crossOriginConsent.status, 403);

  const after = await request('/', {
    headers: { ...browserHeaders, Cookie: 'deartex_consent=granted' },
  });
  assert.equal(after.status, 200);
  assert.equal(after.body.includes('data-deartex-probe="1"'), true);
  assert.ok(after.headers['set-cookie'].some((cookie) => cookie.startsWith('deartex_vid=')));
});
