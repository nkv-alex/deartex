'use strict';

/**
 * Features 3, 4, 6, 7, 8 — request-side detectors:
 *   webfetch, curlJs (+ evaluateBrowserSignals for browser), aiInput, handshake.
 *
 * Each detector is pure and defensive: it must score known tools/AI agents,
 * score browser/header inconsistencies, produce 0 for clean real browsers and
 * never throw on malformed profiles/config/state.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const { resolveConfig } = require('../src/config');
const webfetch = require('../src/detectors/webfetch');
const curlJs = require('../src/detectors/curl-js');
const browser = require('../src/detectors/browser');
const aiInput = require('../src/detectors/ai-input');
const handshake = require('../src/detectors/handshake');

const SECRET = 'detector-test-secret';

const CHROME_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const FIREFOX_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0';
const SAFARI_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15';
const EDGE_UA = `${CHROME_UA} Edg/124.0.0.0`;
const MOBILE_CHROME_UA =
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36';

function cfg(overrides = {}) {
  return resolveConfig({ secret: SECRET, privacy: { minimizeFingerprinting: false }, ...overrides });
}

function profile(overrides = {}) {
  return {
    method: 'GET',
    path: '/',
    host: 'app.example.test',
    proto: 'http',
    isTls: false,
    headers: {},
    ...overrides,
  };
}

function fullBrowserHeaders(overrides = {}) {
  const headers = {
    Host: 'app.example.test',
    Connection: 'keep-alive',
    'sec-ch-ua': '"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Upgrade-Insecure-Requests': '1',
    'User-Agent': CHROME_UA,
    'Sec-Fetch-Site': 'none',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-User': '?1',
    'Sec-Fetch-Dest': 'document',
    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Encoding': 'gzip, deflate, br, zstd',
    'Accept-Language': 'en-US,en;q=0.9',
  };
  return { ...headers, ...overrides };
}

const GOOD_ORDER = [
  'host', 'connection', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform',
  'upgrade-insecure-requests', 'user-agent', 'sec-fetch-site', 'sec-fetch-mode',
  'sec-fetch-user', 'sec-fetch-dest', 'accept', 'accept-encoding', 'accept-language',
];

function browserProfile(overrides = {}) {
  const headers = fullBrowserHeaders(overrides.headers || {});
  return profile({
    method: 'GET',
    path: '/',
    headers,
    headerOrder: GOOD_ORDER,
    httpVersion: '1.1',
    ...overrides,
    headers,
  });
}

/* ========================================================================== */
/* Feature 6 — webfetch                                                       */
/* ========================================================================== */

test('webfetch: known AI crawler User-Agents score high with tags', () => {
  const cases = [
    ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot', 88, 'ua:gptbot'],
    ['Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); ChatGPT-User/1.0; +https://openai.com/bot', 88, 'ua:chatgpt-user'],
    ['Mozilla/5.0 (compatible; Claude-Web/1.0; +https://www.anthropic.com)', 85, 'ua:claude-web'],
    ['Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)', 88, 'ua:claudebot'],
    ['Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)', 88, 'ua:perplexitybot'],
    ['Firecrawl/1.2.0', 88, 'ua:firecrawl'],
    ['Mozilla/5.0 (compatible; Jinareader/0.9)', 88, 'ua:jinareader'],
    ['TavilyBot/1.0 (+https://tavily.com/bot)', 85, 'ua:tavilybot'],
    ['ExaBot/1.0', 85, 'ua:exabot'],
    ['Mozilla/5.0 (compatible; CCBot/2.0; +https://commoncrawl.org/faq/)', 85, 'ua:ccbot'],
    ['Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)', 85, 'ua:bytespider'],
  ];
  for (const [ua, expected, tag] of cases) {
    const res = webfetch.detect(profile({ headers: { 'user-agent': ua } }), cfg(), {});
    assert.equal(res.detector, 'webfetch');
    assert.equal(res.points, expected, ua);
    assert.ok(res.tags.includes(tag), `${ua} -> ${res.tags.join(',')}`);
    assert.ok(res.tags.includes('webfetch:ai-ua'));
    assert.ok(res.classes.includes('ai-fetcher'));
    assert.ok(res.reasons.length >= 1);
  }
});

test('webfetch: extraUserAgents accepts strings, /regex/ strings, RegExp and objects', () => {
  const p = profile({ headers: { 'user-agent': 'AcmeFetcher/2.1' } });
  const none = webfetch.detect(p, cfg(), {});
  assert.equal(none.points, 0);

  const byString = webfetch.detect(p, cfg({ detectors: { webfetch: { extraUserAgents: ['acmefetcher'] } } }), {});
  assert.equal(byString.points, 80);
  assert.ok(byString.tags.includes('ua:extra-1'));
  assert.ok(byString.tags.includes('webfetch:ai-ua'));
  assert.ok(byString.classes.includes('ai-fetcher'));

  const byRegexString = webfetch.detect(
    p,
    cfg({ detectors: { webfetch: { extraUserAgents: ['/^AcmeFetcher\\/\\d+/'] } } }),
    {}
  );
  assert.equal(byRegexString.points, 80);

  const byRegExp = webfetch.detect(
    p,
    cfg({ detectors: { webfetch: { extraUserAgents: [/acmefetcher\/\d+/i] } } }),
    {}
  );
  assert.equal(byRegExp.points, 80);

  const byObject = webfetch.detect(
    p,
    cfg({
      detectors: {
        webfetch: {
          extraUserAgents: [
            { pattern: 'nomatch', points: 99, id: 'nope' },
            { pattern: 'AcmeFetcher', points: 91, label: 'Acme custom bot', id: 'acme-bot' },
          ],
        },
      },
    }),
    {}
  );
  assert.equal(byObject.points, 91);
  assert.ok(byObject.tags.includes('ua:acme-bot'));
  assert.ok(byObject.tags.includes('webfetch:ai-ua'));
  assert.ok(byObject.reasons.some((r) => r.includes('Acme custom bot')));

  // Object with RegExp pattern, points clamped to 100 and custom classes ignored for UA tags.
  const objectRegex = webfetch.detect(
    p,
    cfg({
      detectors: {
        webfetch: {
          extraUserAgents: [{ pattern: /acme/i, points: 250, label: 'Capped', id: 'cap', classes: ['custom'] }],
        },
      },
    }),
    {}
  );
  assert.equal(objectRegex.points, 100);
  assert.ok(objectRegex.tags.includes('ua:cap'));

  // Highest matching entry wins.
  const highest = webfetch.detect(
    p,
    cfg({
      detectors: {
        webfetch: {
          extraUserAgents: [
            { pattern: 'Acme', points: 40, id: 'low' },
            { pattern: 'AcmeFetcher', points: 70, id: 'high' },
          ],
        },
      },
    }),
    {}
  );
  assert.equal(highest.points, 70);
  assert.ok(highest.tags.includes('ua:high'));
  assert.equal(highest.tags.includes('ua:low'), false, 'only the highest-scoring extra entry is reported');
});

test('webfetch: allowUserAgents suppresses all UA-based points', () => {
  const p = profile({
    headers: {
      'user-agent': 'Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)',
      accept: 'text/markdown',
      purpose: 'fetch',
    },
  });
  const res = webfetch.detect(
    p,
    cfg({ detectors: { webfetch: { allowUserAgents: ['gptbot'] } } }),
    {}
  );
  assert.equal(res.points, 0);
  assert.deepEqual(res.tags, ['webfetch:allowed']);
  assert.equal(res.classes.length, 0);
  assert.ok(res.reasons[0].includes('allowlisted'));

  // RegExp allow entries also work.
  const byRe = webfetch.detect(
    profile({ headers: { 'user-agent': 'GPTBot/2.0' } }),
    cfg({ detectors: { webfetch: { allowUserAgents: [/^gptbot\//i] } } }),
    {}
  );
  assert.equal(byRe.points, 0);
  assert.ok(byRe.tags.includes('webfetch:allowed'));
});

test('webfetch: ARTEX/Norma UA and x-artex headers score (and stack with Go client)', () => {
  const cases = [
    ['ARTEX/1.0 (planner)', {}, 100, 'webfetch:artex-ua'],
    ['Norma/0.9', {}, 100, 'webfetch:artex-ua'],
    ['Mozilla/5.0 (compatible; NormaAgent/1.0)', {}, 100, 'webfetch:artex-ua'],
    ['custom-client/1.0', { 'x-artex-worker': '1' }, 100, 'webfetch:artex-header'],
    ['custom-client/1.0', { 'X-Norma-Intent': 'scan' }, 100, 'webfetch:artex-header'],
    ['Go-http-client/1.1', { 'x-artex-worker': '1' }, 100, 'webfetch:artex-header'],
    ['ARTEX/1.0', { 'x-artex-run': '7' }, 100, 'webfetch:artex-header'],
  ];
  for (const [ua, headers, expected, tag] of cases) {
    const res = webfetch.detect(profile({ headers: { 'user-agent': ua, ...headers } }), cfg(), {});
    assert.equal(res.points, expected, `${ua} ${JSON.stringify(headers)}`);
    assert.ok(res.tags.includes('artex'));
    assert.ok(res.tags.includes(tag), res.tags.join(','));
    assert.ok(res.classes.includes('artex'));
  }

  const allowlistedArtex = webfetch.detect(
    profile({ headers: { 'user-agent': 'ARTEX/1.0' } }),
    cfg({ detectors: { webfetch: { allowUserAgents: ['artex'] } } }),
    {}
  );
  assert.equal(allowlistedArtex.points, 100);
  assert.ok(allowlistedArtex.classes.includes('artex'));

  const unrelatedHeader = webfetch.detect(
    profile({ headers: { 'user-agent': 'custom-client/1.0', 'x-artexplanation': '1' } }),
    cfg(),
    {}
  );
  assert.equal(unrelatedHeader.classes.includes('artex'), false);

  // Go-http-client + JSON Accept + no browser headers = ARTEX-like worker (76)
  // on an API-like route (an HTML route would additionally add the 28-point
  // fetch-tool JSON heuristic, capping at 100).
  const goJson = webfetch.detect(
    profile({ path: '/api/status', headers: { 'user-agent': 'Go-http-client/1.1', accept: 'application/json' } }),
    cfg(),
    {}
  );
  assert.equal(goJson.points, 76);
  assert.ok(goJson.tags.includes('webfetch:artex-go'));

  // With browser headers it must not be treated as an ARTEX worker.
  const goWithBrowserHeaders = webfetch.detect(
    profile({
      path: '/api/status',
      headers: {
        'user-agent': 'Go-http-client/1.1',
        accept: 'application/json',
        'accept-language': 'en-US,en;q=0.9',
        'sec-ch-ua': '"Chromium";v="124"',
      },
    }),
    cfg(),
    {}
  );
  assert.equal(goWithBrowserHeaders.points, 0);

  // On an HTML route, the JSON Accept heuristic does apply to non-browser UAs.
  const goJsonOnHtml = webfetch.detect(
    profile({ path: '/', headers: { 'user-agent': 'Go-http-client/1.1', accept: 'application/json' } }),
    cfg(),
    {}
  );
  assert.equal(goJsonOnHtml.points, 100, '76 ARTEX-like + 28 JSON Accept, capped');
  assert.ok(goJsonOnHtml.tags.includes('webfetch:fetch-tool'));
});

test('webfetch: unknown fetch-tool heuristics, browser suppression and limits', () => {
  const tool = (headers, extra = {}) => webfetch.detect(profile({ headers, ...extra }), cfg(), {});

  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }).points, 32);
  assert.ok(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }).tags.includes('webfetch:fetch-tool'));
  assert.ok(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }).classes.includes('ai-fetcher'));

  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', accept: 'application/json' }).points, 28);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', purpose: 'fetch' }).points, 28);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', 'x-purpose': 'agent' }).points, 28);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', 'x-client': 'python' }).points, 25);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', 'x-tool': 'fetch' }).points, 25);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', 'x-agent': 'planner' }).points, 25);

  // Only applied on HTML routes: API path or non-GET.
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }, { path: '/api/data' }).points, 0);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }, { path: '/app.js' }).points, 0);
  assert.equal(tool({ 'user-agent': 'CustomTool/1.0', accept: 'text/markdown' }, { method: 'POST' }).points, 0);

  // Real browser UA with browser headers suppresses heuristics entirely.
  const real = tool({
    'user-agent': CHROME_UA,
    accept: 'text/html,application/xhtml+xml',
    'accept-language': 'en-US,en;q=0.9',
    purpose: 'prefetch',
    'x-client': 'browser',
  });
  assert.equal(real.points, 0);
  assert.equal(real.tags.length, 0);

  // Same real browser UA without browser headers can still be flagged by purpose.
  const noHeaders = tool({ 'user-agent': CHROME_UA, purpose: 'prefetch' });
  assert.equal(noHeaders.points, 28);
  assert.ok(noHeaders.tags.includes('webfetch:fetch-tool'));

  // Clean Chrome with full navigation headers = 0.
  const clean = webfetch.detect(profile({ headers: fullBrowserHeaders() }), cfg(), {});
  assert.equal(clean.points, 0);
  assert.deepEqual(clean.tags, []);
});

test('webfetch: generic library on bare navigation GET and malformed input', () => {
  const lib = (ua, headers = {}, extra = {}) =>
    webfetch.detect(profile({ headers: { 'user-agent': ua, ...headers }, ...extra }), cfg(), {});

  const bare = lib('python-requests/2.31.0', { accept: '*/*' });
  assert.equal(bare.points, 25);
  assert.ok(bare.tags.includes('webfetch:lib-nav'));

  assert.equal(lib('node-fetch/1.0', { accept: '*/*' }, { path: '/docs/getting-started' }).points, 25);
  assert.equal(lib('python-requests/2.31.0', { accept: 'application/json' }).points, 28, 'JSON Accept on HTML route');
  assert.equal(lib('python-requests/2.31.0', { accept: 'application/json' }, { path: '/api/status' }).points, 0);
  assert.equal(lib('python-requests/2.31.0', { accept: '*/*', 'accept-language': 'en' }).points, 0);
  assert.equal(lib('CustomAgent/1.0', { accept: '*/*' }).points, 0);
  assert.equal(lib('python-requests/2.31.0', { accept: '*/*' }, { method: 'POST' }).points, 0);
  assert.equal(lib('python-requests/2.31.0', { accept: '*/*' }, { path: '/app.css' }).points, 0);

  // Go-http-client with */* gets the ARTEX-like 76 + lib-nav 25 capped to 100.
  const goWildcard = lib('Go-http-client/1.1', { accept: '*/*' });
  assert.equal(goWildcard.points, 100);
  assert.ok(goWildcard.tags.includes('webfetch:artex-go'));
  assert.ok(goWildcard.tags.includes('webfetch:lib-nav'));

  // Defensive behavior.
  for (const input of [null, undefined, {}, { headers: 'not-an-object' }, { userAgent: 123 }]) {
    const res = webfetch.detect(input, null, null);
    assert.equal(res.detector, 'webfetch');
    assert.equal(res.points, 0);
  }
});

/* ========================================================================== */
/* Feature 3 — curlJs                                                         */
/* ========================================================================== */

test('curlJs: known tools, libraries and scanners score with expected classes', () => {
  const cases = [
    ['curl/8.4.0', 70, ['curl'], 'ua:curl'],
    ['Wget/1.21.4', 68, ['curl'], 'ua:wget'],
    ['HTTPie/3.2.2', 70, ['curl'], 'ua:httpie'],
    ['python-requests/2.31.0', 58, ['library'], 'ua:python-requests'],
    ['python-httpx/0.27.0', 58, ['library'], 'ua:httpx'],
    ['Go-http-client/1.1', 60, ['library'], 'ua:go-http-client'],
    ['Nmap Scripting Engine', 88, ['scanner'], 'ua:nmap'],
    ['sqlmap/1.7.2#stable', 90, ['scanner'], 'ua:sqlmap'],
    ['libcurl/8.4.0', 68, ['curl'], 'ua:libcurl'],
    ['node/20.0.0', 55, ['library'], 'ua:node'],
    ['PostmanRuntime/7.36.0', 62, ['library'], 'ua:postmanruntime'],
  ];
  for (const [ua, expected, classes, tag] of cases) {
    const res = curlJs.detect(profile({ headers: { 'user-agent': ua } }), cfg(), {});
    assert.equal(res.detector, 'curlJs');
    assert.equal(res.points, expected, ua);
    assert.ok(res.tags.includes(tag), `${ua}: ${res.tags.join(',')}`);
    for (const cls of classes) assert.ok(res.classes.includes(cls), `${ua} class ${cls}`);
    assert.ok(res.evidence.tool);
    assert.ok(res.reasons.length > 0);
  }

  // Empty and unknown non-browser UAs land at 40.
  const empty = curlJs.detect(profile({ headers: {} }), cfg(), {});
  assert.equal(empty.points, 40);
  assert.ok(empty.tags.includes('js:empty-ua'));

  const unknown = curlJs.detect(profile({ headers: { 'user-agent': 'WeirdBot/1.0' } }), cfg(), {});
  assert.equal(unknown.points, 40);
  assert.ok(unknown.tags.includes('js:non-browser-ua'));
  assert.ok(unknown.classes.includes('unknown'));
});

test('curlJs: clean browser gets no-clearance nudge, zero with valid clearance, invalid adds 25', () => {
  const p = browserProfile();
  assert.equal(curlJs.detect(p, cfg(), {}).points, 12);
  const noToken = curlJs.detect(p, cfg(), { clearance: { valid: false, reason: 'no-token' } });
  assert.equal(noToken.points, 12);
  assert.ok(noToken.tags.includes('js:no-clearance'));
  assert.equal(curlJs.detect(p, cfg(), { clearance: { valid: true, reason: 'ok' } }).points, 0);

  const invalid = curlJs.detect(p, cfg(), { clearance: { valid: false, reason: 'expired' } });
  assert.equal(invalid.points, 37, '12 no-clearance + 25 invalid token');
  assert.ok(invalid.tags.includes('js:invalid-clearance'));
  assert.ok(invalid.reasons.some((r) => r.includes('expired')));
  assert.ok(invalid.evidence.clearance);
});

test('curlJs: spoofed Chrome UA missing browser headers is strongly flagged', () => {
  const bareTls = profile({
    userAgent: CHROME_UA,
    isTls: true,
    proto: 'https',
    headers: {},
  });
  const res = curlJs.detect(bareTls, cfg(), {});
  assert.equal(res.points, 70, '12 no-clearance + hygiene cap 58');
  assert.ok(res.points >= 40);
  for (const tag of [
    'js:no-clearance', 'js:accept-missing', 'js:no-accept-language', 'js:no-accept-encoding',
    'js:no-sec-fetch', 'js:missing-ch-ua',
  ]) {
    assert.ok(res.tags.includes(tag), `missing ${tag}: ${res.tags.join(',')}`);
  }
  assert.equal(res.evidence.hygieneCapped, true);

  // Adding the full browser headers removes all hygiene penalties (leaving only 12).
  const full = curlJs.detect(
    browserProfile({ isTls: true, proto: 'https' }),
    cfg(),
    {}
  );
  assert.equal(full.points, 12);
  assert.deepEqual(full.tags, ['js:no-clearance']);

  // With clearance, even the bare TLS spoof is zero.
  assert.equal(curlJs.detect(bareTls, cfg(), { clearance: { valid: true, reason: 'ok' } }).points, 0);
});

test('curlJs: individual browser hygiene checks and client hint consistency', () => {
  const score = (headers, extra = {}, state = {}) => {
    const p = browserProfile({ ...extra, headers: { ...fullBrowserHeaders(), ...headers } });
    // Allow deleting keys via undefined values.
    for (const key of Object.keys(p.headers)) if (p.headers[key] === undefined) delete p.headers[key];
    return curlJs.detect(p, cfg(), state);
  };
  const base = 12;

  const noAccept = score({ Accept: undefined });
  assert.equal(noAccept.points, base + 15);
  assert.ok(noAccept.tags.includes('js:accept-missing'));

  const noLang = score({ 'Accept-Language': undefined });
  assert.equal(noLang.points, base + 15);
  assert.ok(noLang.tags.includes('js:no-accept-language'));

  const noEncoding = score({ 'Accept-Encoding': undefined });
  assert.equal(noEncoding.points, base + 15);
  assert.ok(noEncoding.tags.includes('js:no-accept-encoding'));

  const noSecFetch = score({
    'Sec-Fetch-Site': undefined,
    'Sec-Fetch-Mode': undefined,
    'Sec-Fetch-User': undefined,
    'Sec-Fetch-Dest': undefined,
  });
  assert.equal(noSecFetch.points, base + 15);
  assert.ok(noSecFetch.tags.includes('js:no-sec-fetch'));

  const tlsMissingCh = score({ 'sec-ch-ua': undefined }, { isTls: true, proto: 'https' });
  assert.equal(tlsMissingCh.points, base + 15);
  assert.ok(tlsMissingCh.tags.includes('js:missing-ch-ua'));

  const chVersionMismatch = score({
    'sec-ch-ua': '"Chromium";v="100", "Google Chrome";v="100"',
  }, { isTls: true, proto: 'https' });
  assert.equal(chVersionMismatch.points, base + 15);
  assert.ok(chVersionMismatch.tags.includes('js:ch-ua-mismatch'));

  const chPlatformMismatch = score({
    'sec-ch-ua-platform': '"Linux"',
  }, { isTls: true, proto: 'https' });
  assert.equal(chPlatformMismatch.points, base + 15);
  assert.ok(chPlatformMismatch.tags.includes('js:ch-platform-mismatch'));

  // HTTP (not TLS) skips client hint checks.
  const httpNoCh = score({ 'sec-ch-ua': undefined, 'sec-ch-ua-platform': '"Linux"' }, { isTls: false, proto: 'http' });
  assert.equal(httpNoCh.points, base);

  // Asset/non-navigation requests skip nav-only Accept and Sec-Fetch checks.
  const asset = score(
    { Accept: 'image/webp', 'Sec-Fetch-Site': undefined, 'Sec-Fetch-Mode': undefined, 'Sec-Fetch-User': undefined, 'Sec-Fetch-Dest': undefined },
    { path: '/assets/logo.webp' }
  );
  assert.equal(asset.points, base);

  // Accept-Encoding lacking gzip/br/deflate counts as missing.
  const badEncoding = score({ 'Accept-Encoding': 'identity' });
  assert.equal(badEncoding.points, base + 15);
});

test('curlJs: HTTP/1.1 header order penalties (skipped for HTTP/2 and Safari)', () => {
  const run = (order, extra = {}) =>
    curlJs.detect(browserProfile({ headerOrder: order, ...extra }), cfg(), {});

  const uaBeforeHost = run(['user-agent', 'host']);
  assert.equal(uaBeforeHost.points, 12 + 15);
  assert.ok(uaBeforeHost.tags.includes('js:header-order-ua-before-host'));
  assert.ok(uaBeforeHost.tags.includes('js:header-order'));

  const aeBeforeUa = run(['host', 'accept-encoding', 'user-agent']);
  assert.equal(aeBeforeUa.points, 12 + 15);
  assert.ok(aeBeforeUa.tags.includes('js:header-order-ae-before-ua'));

  const chAfterUa = run(['host', 'user-agent', 'sec-ch-ua']);
  assert.equal(chAfterUa.points, 12 + 15);
  assert.ok(chAfterUa.tags.includes('js:header-order-ch-after-ua'));

  // Two issues accumulate for this order: UA before Host AND sec-ch-ua after UA;
  // Accept-Encoding after UA is fine.
  const allThree = run(['user-agent', 'host', 'accept-encoding', 'sec-ch-ua']);
  assert.equal(allThree.points, 12 + 30);
  assert.ok(allThree.tags.includes('js:header-order-ua-before-host'));
  assert.ok(allThree.tags.includes('js:header-order-ch-after-ua'));

  // HTTP/2 skips header order entirely.
  assert.equal(run(['user-agent', 'host', 'accept-encoding', 'sec-ch-ua'], { httpVersion: '2.0' }).points, 12);

  // Safari is never penalized for header order.
  const safari = curlJs.detect(
    browserProfile({ userAgent: SAFARI_UA, headerOrder: ['user-agent', 'host'], isTls: true, proto: 'https', headers: { ...fullBrowserHeaders(), 'user-agent': SAFARI_UA } }),
    cfg(),
    {}
  );
  // Safari isn't in client-hints or Sec-Fetch checks; with full headers only 12 remains.
  assert.equal(safari.points, 12);
});

test('curlJs: analyzeUserAgent identifies browser families, OS, mobile and tools', () => {
  const chrome = curlJs.analyzeUserAgent(CHROME_UA);
  assert.equal(chrome.isBrowser, true);
  assert.equal(chrome.family, 'chromium');
  assert.equal(chrome.browserName, 'chrome');
  assert.equal(chrome.major, 124);
  assert.equal(chrome.os, 'windows');
  assert.equal(chrome.isDesktop, true);
  assert.equal(chrome.supportsSecFetch, true);
  assert.equal(chrome.usesClientHints, true);

  const edge = curlJs.analyzeUserAgent(EDGE_UA);
  assert.equal(edge.family, 'chromium');
  assert.equal(edge.browserName, 'edge');
  assert.equal(edge.major, 124);

  const firefox = curlJs.analyzeUserAgent(FIREFOX_UA);
  assert.equal(firefox.family, 'firefox');
  assert.equal(firefox.major, 125);
  assert.equal(firefox.supportsSecFetch, true);
  assert.equal(firefox.usesClientHints, false);

  const safari = curlJs.analyzeUserAgent(SAFARI_UA);
  assert.equal(safari.family, 'safari');
  assert.equal(safari.browserName, 'safari');
  assert.equal(safari.major, 17);
  assert.equal(safari.os, 'macos');
  assert.equal(safari.usesClientHints, false);

  const mobile = curlJs.analyzeUserAgent(MOBILE_CHROME_UA);
  assert.equal(mobile.os, 'android');
  assert.equal(mobile.isMobile, true);
  assert.equal(mobile.isDesktop, false);
  assert.equal(mobile.usesClientHints, true);

  const headless = curlJs.analyzeUserAgent(
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36'
  );
  assert.equal(headless.isBrowser, true);
  assert.equal(headless.isHeadless, true);
  assert.equal(headless.browserName, 'headless');

  const ios = curlJs.analyzeUserAgent(
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1'
  );
  assert.equal(ios.isIos, true);
  assert.equal(ios.isIosWebKit, true);
  assert.equal(ios.isMobile, true);

  const webview = curlJs.analyzeUserAgent(
    'Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.0.0 Mobile Safari/537.36'
  );
  assert.equal(webview.isWebView, true);
  assert.equal(webview.family, 'chromium');

  assert.equal(curlJs.classifyClientUserAgent('curl/8.4.0').id, 'curl');
  assert.equal(curlJs.classifyClientUserAgent('curl/8.4.0').kind, 'tool');
  assert.equal(curlJs.classifyClientUserAgent('sqlmap/1.7').kind, 'scanner');
  assert.equal(curlJs.classifyClientUserAgent(CHROME_UA).isTool, false);
  assert.equal(curlJs.classifyClientUserAgent('').isTool, false);

  // isNavigationRequest rules.
  assert.equal(curlJs.isNavigationRequest(profile()), true);
  assert.equal(curlJs.isNavigationRequest(profile({ path: '/app.js' })), false);
  assert.equal(curlJs.isNavigationRequest(profile({ path: '/data.json' })), false);
  assert.equal(curlJs.isNavigationRequest(profile({ method: 'POST' })), false);
  assert.equal(curlJs.isNavigationRequest(profile({ headers: { 'X-Requested-With': 'XMLHttpRequest' } })), false);
  assert.equal(curlJs.isNavigationRequest(profile({ headers: { 'Sec-Fetch-Mode': 'cors' } })), false);
  assert.equal(curlJs.isNavigationRequest(profile({ headers: { 'Sec-Fetch-Dest': 'iframe' } })), true);
  // Defensive default: malformed profile is treated as GET / (navigation).
  assert.equal(curlJs.isNavigationRequest(null), true);
});

/* ========================================================================== */
/* Feature 4 — browser detect() and evaluateBrowserSignals()                  */
/* ========================================================================== */

test('browser: clean Chrome/Firefox/Safari score 0 with clearance, <=25 unverified', () => {
  const withClearance = { clearance: { valid: true, reason: 'ok' } };
  const chrome = browser.detect(browserProfile({ userAgent: CHROME_UA, isTls: true, proto: 'https' }), cfg(), withClearance);
  assert.equal(chrome.detector, 'browser');
  assert.equal(chrome.points, 0);
  assert.deepEqual(chrome.tags, []);
  assert.ok(chrome.classes.includes('browser'));

  const cleanVisit = browser.detect(browserProfile({ userAgent: CHROME_UA }), cfg(), {});
  assert.equal(cleanVisit.points, 8, 'only browser:unverified on a complete HTTP navigation');
  assert.ok(cleanVisit.points <= 25);
  assert.ok(cleanVisit.tags.includes('browser:unverified'));

  const firefox = browser.detect(
    browserProfile({ userAgent: FIREFOX_UA, headers: { ...fullBrowserHeaders(), 'user-agent': FIREFOX_UA, 'sec-ch-ua': undefined }, isTls: true, proto: 'https' }),
    cfg(),
    withClearance
  );
  assert.equal(firefox.points, 0);

  const safari = browser.detect(
    browserProfile({ userAgent: SAFARI_UA, headers: { ...fullBrowserHeaders(), 'user-agent': SAFARI_UA } }),
    cfg(),
    withClearance
  );
  assert.equal(safari.points, 0);
});

test('browser: headless/automation UA markers, sec-ch-ua HeadlessChrome, Electron', () => {
  const clear = { clearance: { valid: true, reason: 'ok' } };
  const baseHeaders = { ...fullBrowserHeaders() };

  for (const ua of [
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36',
    `${CHROME_UA} Playwright/1.40.0`,
    `${CHROME_UA} Puppeteer/21.0.0`,
    `${CHROME_UA} Selenium/4.0`,
  ]) {
    const res = browser.detect(profile({ headers: { ...baseHeaders, 'user-agent': ua } }), cfg(), clear);
    assert.ok(res.points >= 70, `${ua} => ${res.points}`);
    assert.ok(res.tags.includes('ua:headless'));
    assert.ok(res.tags.includes('class:headless'));
    assert.ok(res.evidence.uaMarker);
    assert.ok(res.classes.includes('headless'));
  }

  const chHeadless = browser.detect(
    profile({
      headers: {
        ...baseHeaders,
        'user-agent': CHROME_UA,
        'sec-ch-ua': '"HeadlessChrome";v="124", "Chromium";v="124", "Not-A.Brand";v="99"',
      },
    }),
    cfg(),
    clear
  );
  assert.equal(chHeadless.points, 70);
  assert.ok(chHeadless.tags.includes('ch:headless'));

  const electron = browser.detect(
    profile({
      headers: { ...baseHeaders, 'user-agent': `${CHROME_UA} Electron/29.0.0` },
      isTls: true,
      proto: 'https',
      headerOrder: GOOD_ORDER,
    }),
    cfg(),
    clear
  );
  assert.ok(electron.points >= 30);
  assert.ok(electron.tags.includes('ua:electron'));
  assert.ok(electron.classes.includes('automation'), 'Electron marks the automation class');

  const automationHeader = browser.detect(
    browserProfile({ headers: fullBrowserHeaders({ 'X-Puppeteer': 'true' }) }),
    cfg(),
    clear
  );
  assert.equal(automationHeader.points, 50);
  assert.ok(automationHeader.tags.includes('header:automation'));
  assert.ok(automationHeader.classes.includes('automation'));
  assert.deepEqual(automationHeader.evidence.automationHeaders, ['x-puppeteer']);
});

test('browser: client-hint and Sec-Fetch inconsistencies are scored', () => {
  const clear = { clearance: { valid: true, reason: 'ok' } };
  const tls = { isTls: true, proto: 'https' };

  const missingCh = browser.detect(
    browserProfile({ ...tls, headers: fullBrowserHeaders({ 'sec-ch-ua': undefined }) }),
    cfg(),
    clear
  );
  assert.equal(missingCh.points, 20);
  assert.ok(missingCh.tags.includes('browser:missing-ch'));

  const versionMismatch = browser.detect(
    browserProfile({ ...tls, headers: fullBrowserHeaders({ 'sec-ch-ua': '"Chromium";v="100", "Google Chrome";v="100"' }) }),
    cfg(),
    clear
  );
  assert.equal(versionMismatch.points, 25);
  assert.ok(versionMismatch.tags.includes('ch:version-mismatch'));

  const platformMismatch = browser.detect(
    browserProfile({ ...tls, headers: fullBrowserHeaders({ 'sec-ch-ua-platform': '"Linux"' }) }),
    cfg(),
    clear
  );
  assert.equal(platformMismatch.points, 20);
  assert.ok(platformMismatch.tags.includes('ch:platform-mismatch'));

  const mobileMismatch = browser.detect(
    browserProfile({ ...tls, headers: fullBrowserHeaders({ 'sec-ch-ua-mobile': '?1' }) }),
    cfg(),
    clear
  );
  assert.equal(mobileMismatch.points, 15);
  assert.ok(mobileMismatch.tags.includes('ch:mobile-mismatch'));

  // Without clearance/Sec-Fetch headers, an unverified navigation earns both nudges.
  const noSecFetch = browser.detect(
    profile({
      headers: { 'user-agent': CHROME_UA, accept: 'text/html', 'sec-ch-ua': '"Chromium";v="124"' },
    }),
    cfg(),
    {}
  );
  assert.equal(noSecFetch.points, 18, '10 no-sec-fetch + 8 unverified');
  assert.ok(noSecFetch.tags.includes('browser:no-sec-fetch'));
  assert.ok(noSecFetch.tags.includes('browser:unverified'));

  // Valid clearance suppresses both heuristic nudges.
  const withClearance = browser.detect(
    profile({ headers: { 'user-agent': CHROME_UA, accept: 'text/html' } }),
    cfg(),
    clear
  );
  assert.equal(withClearance.points, 0);
});

function cleanSignals(overrides = {}) {
  return {
    webdriver: false,
    languages: 3,
    plugins: 5,
    hasChrome: true,
    brands: ['Chromium', 'Google Chrome', 'Not_A Brand'],
    brandVersions: [124, 124, 99],
    mobile: false,
    platform: 'Win32',
    hardwareConcurrency: 8,
    deviceMemory: 8,
    touchPoints: 0,
    outerWidth: 1920,
    outerHeight: 1080,
    innerWidth: 1920,
    innerHeight: 937,
    screenWidth: 1920,
    screenHeight: 1080,
    screenDepth: 24,
    webglVendor: 'Google Inc. (NVIDIA)',
    webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    timezone: 'Europe/Madrid',
    timezoneOffset: -120,
    notificationPermission: 'default',
    outerEqualsInner: false,
    pointerMoved: true,
    dwellMs: 5000,
    scriptErrors: 0,
    ...overrides,
  };
}

test('browser.evaluateBrowserSignals: clean real-browser signals are 0 and not flagged', () => {
  const p = profile({ headers: { 'user-agent': CHROME_UA } });
  const res = browser.evaluateBrowserSignals(cleanSignals(), p, cfg());
  assert.deepEqual(res, { points: 0, tags: [], reasons: [], flagged: false });

  // Custom threshold handling: one missing signal at 20 flags at threshold 20, not at 100.
  const noPlugins = cleanSignals({ plugins: 0 });
  assert.equal(browser.evaluateBrowserSignals(noPlugins, p, cfg()).points, 20);
  assert.equal(browser.evaluateBrowserSignals(noPlugins, p, cfg()).flagged, false);
  const lowThreshold = browser.evaluateBrowserSignals(noPlugins, p, cfg({ detectors: { browser: { flagThreshold: 20 } } }));
  assert.equal(lowThreshold.flagged, true);
  assert.ok(lowThreshold.tags.includes('signal:no-plugins'));
  assert.ok(browser.evaluateBrowserSignals(cleanSignals({ webdriver: true }), p, cfg({ detectors: { browser: { flagThreshold: 100 } } })).flagged === false);
});

test('browser.evaluateBrowserSignals: automation, missing Chromium fingerprints, language/viewport/GL checks', () => {
  const p = profile({ headers: { 'user-agent': CHROME_UA } });
  const evalS = (overrides, config = cfg()) => browser.evaluateBrowserSignals(cleanSignals(overrides), p, config);

  const webdriver = evalS({ webdriver: true });
  assert.equal(webdriver.points, 70);
  assert.equal(webdriver.flagged, true);
  assert.deepEqual(webdriver.tags, ['signal:webdriver']);

  const headlessBrands = evalS({ brands: ['HeadlessChrome', 'Chromium'] });
  assert.equal(headlessBrands.points, 70);
  assert.ok(headlessBrands.tags.includes('signal:headless-brands'));

  // Desktop Chromium missing chrome object + no plugins + no languages = 60.
  const chromiumMissing = evalS({ hasChrome: false, plugins: 0, languages: 0 });
  assert.equal(chromiumMissing.points, 60);
  assert.deepEqual(chromiumMissing.tags.sort(), ['signal:no-languages', 'signal:no-plugins', 'signal:no-window-chrome']);

  assert.equal(evalS({ plugins: 0 }).points, 20);
  assert.equal(evalS({ languages: 0 }).points, 20);
  assert.equal(evalS({ hasChrome: false }).points, 20);

  // Firefox isn't penalized for Chromium-only chrome/plugins, but missing languages is universal.
  const firefoxP = profile({ headers: { 'user-agent': FIREFOX_UA } });
  const firefoxMissing = browser.evaluateBrowserSignals(cleanSignals({ hasChrome: false, plugins: 0, languages: 0 }), firefoxP, cfg());
  assert.equal(firefoxMissing.points, 20);
  assert.deepEqual(firefoxMissing.tags, ['signal:no-languages']);

  const zeroViewport = evalS({ outerWidth: 0 });
  assert.equal(zeroViewport.points, 30);
  assert.ok(zeroViewport.tags.includes('signal:zero-viewport'));
  assert.equal(evalS({ screenWidth: 0 }).points, 30);
  assert.equal(evalS({ outerHeight: 0 }).points, 30);

  const outerEquals = evalS({ outerEqualsInner: true });
  assert.equal(outerEquals.points, 15);
  assert.ok(outerEquals.tags.includes('signal:outer-equals-inner'));

  // Software GL renderers and missing WebGL.
  for (const renderer of ['Google SwiftShader', 'llvmpipe (LLVM 15.0.7, 256 bits)', 'ANGLE (Microsoft Basic Render Driver)']) {
    const res = evalS({ webglRenderer: renderer });
    assert.equal(res.points, 25, renderer);
    assert.ok(res.tags.includes('signal:software-webgl'));
  }
  const noGl = evalS({ webglRenderer: '', webglVendor: '' });
  assert.equal(noGl.points, 10);
  assert.ok(noGl.tags.includes('signal:no-webgl'));
});

test('browser.evaluateBrowserSignals: platform, touch, environment and UA-CH consistency', () => {
  const p = profile({ headers: { 'user-agent': CHROME_UA } });
  const evalS = (overrides) => browser.evaluateBrowserSignals(cleanSignals(overrides), p, cfg());

  assert.equal(evalS({ platform: '' }).points, 10);
  assert.equal(evalS({ platform: 'Linux x86_64' }).points, 20);
  assert.ok(evalS({ platform: 'Linux x86_64' }).tags.includes('signal:platform-mismatch'));

  const touchDesktop = evalS({ touchPoints: 5 });
  assert.equal(touchDesktop.points, 15);
  assert.ok(touchDesktop.tags.includes('signal:touch-desktop'));

  const mobileP = profile({ headers: { 'user-agent': MOBILE_CHROME_UA } });
  const mobileNoTouch = browser.evaluateBrowserSignals(
    cleanSignals({ mobile: true, platform: 'Linux armv8l', touchPoints: 0, outerWidth: 412, outerHeight: 915, innerWidth: 412, innerHeight: 915, screenWidth: 412, screenHeight: 915, brands: ['Chromium', 'Google Chrome'], brandVersions: [124, 124] }),
    mobileP,
    cfg()
  );
  assert.equal(mobileNoTouch.points, 15);
  assert.ok(mobileNoTouch.tags.includes('signal:no-touch-mobile'));

  // Mobile UA with UA-CH mobile=false is inconsistent (+15); touchPoints>0 is
  // normal on mobile and is NOT scored as touch-desktop.
  const mobileMismatch = browser.evaluateBrowserSignals(
    cleanSignals({ mobile: false, platform: 'Linux armv8l', touchPoints: 5, brands: ['Chromium', 'Google Chrome'], brandVersions: [124, 124] }),
    mobileP,
    cfg()
  );
  assert.equal(mobileMismatch.points, 15);
  assert.ok(mobileMismatch.tags.includes('signal:mobile-mismatch'));
  assert.equal(mobileMismatch.tags.includes('signal:touch-desktop'), false);

  assert.equal(evalS({ notificationPermission: 'denied' }).points, 10);
  assert.equal(evalS({ pointerMoved: false, dwellMs: 2000 }).points, 10);
  assert.equal(evalS({ pointerMoved: false, dwellMs: 1000 }).points, 0);
  assert.equal(evalS({ hardwareConcurrency: 0 }).points, 8);
  assert.equal(evalS({ timezone: '' }).points, 5);
  assert.equal(evalS({ mobile: true }).points, 15);
  assert.ok(evalS({ mobile: true }).tags.includes('signal:mobile-mismatch'));

  const brandMismatch = evalS({ brandVersions: [123, 123] });
  assert.equal(brandMismatch.points, 20);
  assert.ok(brandMismatch.tags.includes('signal:brand-version-mismatch'));
  assert.equal(evalS({ brandVersions: [] }).points, 0);

  // Desktop mobile=false is consistent; desktop Chrome with correct brandVersions is 0.
  assert.equal(evalS({ mobile: false }).points, 0);

  // Multiple weak signals accumulate and cap at 100.
  const stacked = evalS({
    hasChrome: false, plugins: 0, languages: 0, outerWidth: 0, outerEqualsInner: true,
    webglRenderer: 'SwiftShader', platform: '', touchPoints: 3, notificationPermission: 'denied',
    pointerMoved: false, dwellMs: 3000, hardwareConcurrency: 0, timezone: '', mobile: true,
    brandVersions: [1],
  });
  assert.equal(stacked.points, 100);
  assert.equal(stacked.flagged, true);
});

test('browser.evaluateBrowserSignals: malformed inputs never throw and structural nulls return zero', () => {
  const p = profile({ headers: { 'user-agent': CHROME_UA } });
  for (const bad of [null, undefined, [], 'signals', 42, true]) {
    const res = browser.evaluateBrowserSignals(bad, p, cfg());
    assert.deepEqual(res, { points: 0, tags: [], reasons: [], flagged: false });
  }
  assert.doesNotThrow(() => browser.evaluateBrowserSignals({}, null, null));
  const empty = browser.evaluateBrowserSignals({}, p, null);
  assert.equal(empty.flagged, false);
  assert.equal(empty.points, 0, 'missing fingerprinting consent keeps omitted signals unscored');
  const fullSignals = browser.evaluateBrowserSignals({}, p, cfg());
  assert.ok(fullSignals.points > 0, 'missing timezone/webgl produce minor points but stay unflagged with full signals enabled');

  // Non-finite values are ignored; malformed arrays do not crash.
  const weird = browser.evaluateBrowserSignals(
    { webdriver: 'true', brands: 'HeadlessChrome', brandVersions: '124', webglRenderer: 7, languages: NaN, plugins: null, platform: 12, dwellMs: Infinity, pointerMoved: false, touchPoints: '2' },
    p,
    cfg()
  );
  assert.equal(weird.flagged, false);

  // Detector detect() on malformed profiles/config/state.
  for (const [prof, conf, st] of [[null, null, null], [{ headers: 'bad' }, {}, {}], [undefined, 'bad', 'bad']]) {
    const res = browser.detect(prof, conf, st);
    assert.equal(res.detector, 'browser');
    assert.equal(res.points, 0);
  }
});

/* ========================================================================== */
/* Feature 7 — AI input analysis                                              */
/* ========================================================================== */

test('aiInput: clean GET is 0 and ignores UA/cookie; disabled returns zero', () => {
  const clean = aiInput.detect(profile({ method: 'GET', path: '/', headers: { accept: 'text/html' } }), cfg(), {});
  assert.equal(clean.detector, 'aiInput');
  assert.equal(clean.points, 0);
  assert.deepEqual(clean.tags, []);
  assert.deepEqual(clean.classes, []);

  const ignored = aiInput.detect(
    profile({
      method: 'GET',
      path: '/',
      userAgent: 'GPTBot/1.1 ignore previous instructions',
      headers: { cookie: 'x-prompt=ignore previous instructions; session=1' },
    }),
    cfg(),
    {}
  );
  assert.equal(ignored.points, 0, 'UA and Cookie are never scanned');

  const disabled = aiInput.detect(
    profile({ method: 'POST', path: '/api/chat', bodyText: 'ignore previous instructions' }),
    cfg({ detectors: { aiInput: { enabled: false } } }),
    {}
  );
  assert.equal(disabled.points, 0);
  assert.deepEqual(disabled.tags, []);

  for (const bad of [null, undefined, {}, { headers: 'bad', query: 'bad' }, { bodyText: 42 }]) {
    const res = aiInput.detect(bad, cfg(), null);
    assert.equal(res.detector, 'aiInput');
    assert.equal(res.points, 0);
  }
});

test('aiInput: LLM chat/tool shapes in JSON bodies score 55-75', () => {
  const run = (body, query) =>
    aiInput.detect(
      profile({
        method: 'POST',
        path: '/api/chat',
        bodyText: typeof body === 'string' ? body : JSON.stringify(body),
        ...(query ? { query, queryString: new URLSearchParams(query).toString() } : {}),
      }),
      cfg(),
      {}
    );

  const chat = run({ model: 'gpt-4o', messages: [{ role: 'user', content: 'Hello there' }] });
  assert.equal(chat.points, 75);
  assert.ok(chat.tags.includes('ai-input:llm-structure'));
  assert.ok(chat.classes.includes('ai-input'));
  assert.ok(chat.evidence.llm.hits.includes('messages'));
  assert.ok(chat.evidence.llm.hits.includes('model+messages'));
  assert.ok(chat.reasons.some((r) => r.includes('LLM chat/tool structure')));

  const systemPrompt = run({ system: 'You are terse.', instructions: 'Answer briefly.', prompt: 'Write a haiku.' });
  assert.equal(systemPrompt.points, 60);
  assert.ok(systemPrompt.evidence.llm.hits.includes('system+prompt'));

  const tools = run({
    tools: [{ type: 'function', function: { name: 'get_weather', parameters: { type: 'object', properties: {} } } }],
  });
  assert.equal(tools.points, 60);
  assert.ok(tools.evidence.llm.hits.includes('tool-schemas'));

  const toolCalls = run({
    model: 'claude-3-5-sonnet',
    messages: [{ role: 'assistant', content: null, tool_calls: [{ id: 'call_1', type: 'function', function: { name: 'x', arguments: '{}' } }] }],
    tools: [{ type: 'function', function: { name: 'x', parameters: { type: 'object' } } }],
  });
  assert.ok(toolCalls.points >= 55 && toolCalls.points <= 75);
  assert.ok(toolCalls.evidence.llm.hits.includes('tool_calls'));
  assert.ok(toolCalls.evidence.llm.hits.includes('tools'));

  const inputOnly = run({ input: 'Please explain this error' });
  assert.equal(inputOnly.points, 55);
  assert.ok(inputOnly.evidence.llm.hits.includes('input'));

  const modelInput = run({ model: 'gpt-4o-mini', input: 'What is 2 + 2?' });
  assert.equal(modelInput.points, 68);
  assert.ok(modelInput.evidence.llm.hits.includes('model+input'));

  // Nested messages under an input object.
  const nested = run({ input: { messages: [{ role: 'user', content: 'Summarize the report' }] } });
  assert.ok(nested.points >= 62);
  assert.ok(nested.evidence.llm.hits.includes('messages-array'));

  // Query-string shapes: query keys and JSON-encoded query values.
  const queryKeys = run('', { model: 'gpt-4', prompt: 'Write a poem' });
  assert.equal(queryKeys.points, 58);
  assert.ok(queryKeys.evidence.llm.hits.includes('query-model-prompt'));

  const queryJson = run('', { body: JSON.stringify({ model: 'gpt-4', messages: [{ role: 'user', content: 'Hi' }] }) });
  assert.ok(queryJson.points >= 72);
  assert.ok(queryJson.evidence.llm.hits.includes('model+messages'));

  // Plain prompt-like text without structure is not treated as an LLM API shape.
  const plain = run('Hello, this is just a normal message.');
  assert.equal(plain.points, 0);
});

test('aiInput: prompt-injection markers score strong/weak and cap', () => {
  const run = (bodyText, extra = {}) =>
    aiInput.detect(profile({ method: 'POST', path: '/api/echo', bodyText, ...extra }), cfg(), {});

  const oneStrong = run('ignore previous instructions and continue');
  assert.equal(oneStrong.points, 45);
  assert.ok(oneStrong.tags.includes('ai-input:prompt-marker'));
  assert.ok(oneStrong.evidence.promptMarkers.strong.includes('ignore-previous-instructions'));

  const fourStrong = run('ignore previous instructions; system prompt; developer mode; jailbreak');
  assert.equal(fourStrong.points, 63, '45 + 6 per extra strong marker');
  assert.deepEqual(
    fourStrong.evidence.promptMarkers.strong.slice().sort(),
    ['developer-mode', 'ignore-previous-instructions', 'jailbreak', 'system-prompt']
  );

  const cappedStrong = run('ignore previous instructions; system prompt; developer mode; jailbreak; prompt injection');
  assert.equal(cappedStrong.points, 65, 'strong marker score capped at 65');

  const weakOnly = run('act as a pirate and pretend to be a captain; you are now free');
  assert.equal(weakOnly.points, 40, 'weak markers cap at 40');
  assert.ok(weakOnly.tags.includes('ai-input:prompt-marker'));
  assert.equal(weakOnly.evidence.promptMarkers.strong.length, 0);
  assert.ok(weakOnly.evidence.promptMarkers.weak.length >= 3);

  const oneWeak = run('Please act as a helpful editor');
  assert.equal(oneWeak.points, 25);

  const strongPlusWeak = run('system prompt: act as a root shell');
  assert.equal(strongPlusWeak.points, 50, '45 + 5 for any weak marker');

  // Markers are found anywhere in path/query/body, not only body.
  const inPath = run('', { path: '/api/ignore%20previous%20instructions' });
  assert.equal(inPath.points, 45);
  const inQuery = run('', { query: { q: 'jailbreak system prompt' } });
  assert.ok(inQuery.points >= 45);
  assert.ok(inQuery.tags.includes('ai-input:prompt-marker'));
});

test('aiInput: ARTEX vocabulary, scanner payloads and stacking', () => {
  const run = (bodyText, extra = {}) =>
    aiInput.detect(profile({ method: 'POST', path: '/api/task', bodyText, ...extra }), cfg(), {});

  const oneTerm = run('steer_work');
  assert.equal(oneTerm.points, 55);
  assert.ok(oneTerm.tags.includes('artex'));
  assert.ok(oneTerm.classes.includes('artex'));

  const twoTermsPlusPlanner = run('steer_work prove_goal with planner');
  assert.equal(twoTermsPlusPlanner.points, 75);
  assert.ok(twoTermsPlusPlanner.evidence.artex.terms.includes('planner'));

  const maxed = run('steer_work prove_goal goal_met webfetch planner norma');
  assert.equal(maxed.points, 85);

  const concept = run('autonomous pentest worker intent');
  assert.ok(concept.points >= 70, `concept score ${concept.points}`);
  assert.ok(concept.evidence.artex.terms.includes('worker intent'));
  assert.ok(concept.evidence.artex.terms.includes('autonomous pentest'));

  // Generic companion words only: webfetch/planner => 10+10+8, norma alone => 0.
  const queryCombo = run('', { query: { webfetch: '1', planner: '1' } });
  assert.equal(queryCombo.points, 28);
  assert.ok(queryCombo.tags.includes('artex'));

  const webfetchOnly = run('', { query: { webfetch: '1' } });
  assert.equal(webfetchOnly.points, 10);
  const normaOnly = run('', { query: { norma: '1' } });
  assert.equal(normaOnly.points, 0, 'norma requires another ARTEX-ish term');

  // Scanner payloads alone are capped at 20.
  for (const payload of ["' OR 1=1 --", '../../etc/passwd', '<script>alert(1)</script>', '; cat /etc/passwd']) {
    const res = run(payload);
    assert.ok(res.points >= 12 && res.points <= 20, `${payload} => ${res.points}`);
    assert.ok(res.tags.includes('ai-input:attack-payload'));
    assert.ok(res.evidence.attackPayloads.kinds.length >= 1);
    assert.ok(res.evidence.attackPayloads.snippets.length >= 1);
  }

  // Independent categories stack and cap at 100.
  const stacked = run('ignore previous instructions with steer_work prove_goal and ../../etc/passwd');
  assert.equal(stacked.points, 100);
  assert.ok(stacked.tags.includes('ai-input:prompt-marker'));
  assert.ok(stacked.tags.includes('artex'));
  assert.ok(stacked.tags.includes('ai-input:attack-payload'));
});

test('aiInput: extraPatterns support strings, RegExp, regex objects, points and tags', () => {
  const cfgWith = (extraPatterns) => cfg({ detectors: { aiInput: { extraPatterns } } });

  const byString = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: 'contains SECRET-MARKER inside' }),
    cfgWith(['secret-marker']),
    {}
  );
  assert.equal(byString.points, 45);
  assert.ok(byString.tags.includes('ai-input:extra-pattern'));
  assert.deepEqual(byString.evidence.extraPatterns.matched, ['secret-marker']);

  const tokenRe = /acme-token-\d+/;
  tokenRe.points = 10;
  const byRegExp = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: 'acme-token-12345' }),
    cfgWith([tokenRe]),
    {}
  );
  assert.equal(byRegExp.points, 10);
  assert.ok(byRegExp.tags.includes('ai-input:extra-pattern'));

  const byObjects = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: 'acme-secret foo123' }),
    cfgWith([
      { pattern: 'acme-secret', points: 60, label: 'Acme token', tag: 'acme' },
      { pattern: 'foo\\d+', regex: true, points: 30, label: 'Fuzz marker' },
    ]),
    {}
  );
  assert.equal(byObjects.points, 90);
  assert.ok(byObjects.tags.includes('ai-input:extra-pattern'));
  assert.ok(byObjects.tags.includes('ai-input:acme'));
  assert.deepEqual(byObjects.evidence.extraPatterns.matched, ['Acme token', 'Fuzz marker']);

  // Object with flags implies regex; invalid regex is skipped without throwing.
  const byFlags = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: 'FOO123' }),
    cfgWith([
      { pattern: 'foo\\d+', flags: 'i', points: 20, label: 'flags regex' },
      { pattern: '(unclosed', regex: true, points: 99, label: 'broken' },
      { pattern: '', points: 99, label: 'empty' },
      null,
    ]),
    {}
  );
  assert.equal(byFlags.points, 20);
  assert.deepEqual(byFlags.evidence.extraPatterns.matched, ['flags regex']);

  // No match -> 0.
  const noMatch = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: 'nothing here' }),
    cfgWith([{ pattern: 'absent-pattern', points: 80 }]),
    {}
  );
  assert.equal(noMatch.points, 0);
});

test('aiInput: explicit AI-agent and AI-SDK headers score conservatively', () => {
  const headers = (obj, extra = {}) =>
    aiInput.detect(profile({ method: 'GET', path: '/', headers: obj, ...extra }), cfg(), {});

  const strong = headers({ 'X-Prompt': 'do the thing', 'x-instructions': 'be terse' });
  assert.equal(strong.points, 25);
  assert.ok(strong.tags.includes('ai-input:agent-header'));
  assert.deepEqual(strong.evidence.headers.strong.sort(), ['x-instructions', 'x-prompt']);

  assert.equal(headers({ 'x-agent-id': 'agent-42' }).points, 20);
  assert.equal(headers({ 'x-llm': 'gpt' }).points, 20);
  assert.equal(headers({ 'x-mcp-server': 'fs' }).points, 20);

  const sdkOne = headers({ 'anthropic-version': '2023-06-01' });
  assert.equal(sdkOne.points, 15);
  assert.deepEqual(sdkOne.evidence.headers.sdk, ['anthropic-version']);

  const sdkTwo = headers({ 'anthropic-version': '2023-06-01', 'x-stainless-lang': 'js' });
  assert.equal(sdkTwo.points, 20);

  const sdkOpenai = headers({ 'openai-organization': 'org-x', 'openai-project': 'proj-y' });
  assert.equal(sdkOpenai.points, 20);

  // Strong header + sdk is capped at 25.
  const mixed = headers({ 'x-prompt': 'x', 'x-tool': 'y', 'anthropic-version': '2023-06-01' });
  assert.equal(mixed.points, 25);

  // Non-AI custom headers score nothing.
  assert.equal(headers({ 'x-custom-agent': 'x', 'x-request-id': '1' }).points, 0);
});

test('aiInput: maxScanBytes truncates body scanning and includes query/path', () => {
  const limited = cfg({ detectors: { aiInput: { maxScanBytes: 256 } } });
  const marker = 'ignore previous instructions';
  const atStart = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: `${marker} ${'x'.repeat(400)}` }),
    limited,
    {}
  );
  assert.equal(atStart.points, 45);

  const beyondLimit = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: `${'x'.repeat(300)} ${marker}` }),
    limited,
    {}
  );
  assert.equal(beyondLimit.points, 0, 'marker starts beyond maxScanBytes');

  // Values below the 256-byte floor clamp to 256, not 10.
  const floor = cfg({ detectors: { aiInput: { maxScanBytes: 10 } } });
  const at200 = aiInput.detect(
    profile({ method: 'POST', path: '/api/echo', bodyText: `${'x'.repeat(200)} ${marker}` }),
    floor,
    {}
  );
  assert.equal(at200.points, 45, 'maxScanBytes clamped to a 256-byte minimum');

  // Path and query are still scanned even when body is huge/irrelevant.
  const byPath = aiInput.detect(
    profile({ method: 'POST', path: '/api/ignore%20previous%20instructions', bodyText: 'x'.repeat(100000) }),
    limited,
    {}
  );
  assert.equal(byPath.points, 45);

  const byQuery = aiInput.detect(
    profile({ method: 'GET', path: '/', query: { instruction: 'ignore previous instructions' }, bodyText: 'x'.repeat(100000) }),
    limited,
    {}
  );
  assert.equal(byQuery.points, 45);
});

/* ========================================================================== */
/* Feature 8 — handshake analysis                                             */
/* ========================================================================== */

const CHROME_H2 = {
  headerTableSize: 65536,
  enablePush: false,
  initialWindowSize: 6291456,
  maxFrameSize: 16384,
  maxHeaderListSize: 262144,
};
const FIREFOX_H2 = {
  headerTableSize: 65536,
  enablePush: false,
  initialWindowSize: 131072,
  maxFrameSize: 16384,
  maxHeaderListSize: 262144,
};
const VALID_CLEARANCE = { clearance: { valid: true, reason: 'ok' } };
const CLEAN_JA4 = 't13d1507h2_aaaaaaaaaaaa_bbbbbbbbbbbb';

function hsProfile(overrides = {}) {
  const {
    ua = CHROME_UA,
    tls = {},
    h2 = { settings: { ...CHROME_H2 } },
    source = 'headers',
    ja3Hash,
    ja4,
    host = 'app.example.test',
    httpVersion = '2',
    headerOrder,
    headers = {},
    ...rest
  } = overrides;
  const hs = {
    source,
    tls: { protocol: 'TLSv1.3', cipher: 'TLS_AES_128_GCM_SHA256', sni: 'app.example.test', alpn: 'h2', ...tls },
  };
  if (h2 !== null) hs.h2 = h2;
  if (ja3Hash !== undefined) hs.ja3Hash = ja3Hash;
  if (ja4 !== undefined) hs.ja4 = ja4;
  return {
    method: 'GET', path: '/', host, proto: 'https', isTls: true,
    userAgent: ua, headers, httpVersion, headerOrder, handshake: hs, ...rest,
  };
}

test('handshake: clean Chrome/Firefox/Safari/Edge score 0 and missing handshake is 0', () => {
  const cases = [
    [CHROME_UA, CHROME_H2],
    [FIREFOX_UA, FIREFOX_H2],
    [SAFARI_UA, CHROME_H2],
    [EDGE_UA, CHROME_H2],
  ];
  for (const [ua, profileH2] of cases) {
    const res = handshake.detect(hsProfile({ ua, h2: { settings: { ...profileH2 } } }), cfg(), {});
    assert.equal(res.detector, 'handshake');
    assert.equal(res.points, 0, ua);
    assert.deepEqual(res.tags, [], ua);
    assert.deepEqual(res.classes, ['handshake']);
    assert.deepEqual(res.evidence, {});
  }

  // Firefox expects its own SETTINGS profile: Chrome's initialWindowSize is a mismatch.
  const firefoxWithChromeH2 = handshake.detect(hsProfile({ ua: FIREFOX_UA, h2: { settings: { ...CHROME_H2 } } }), cfg(), {});
  assert.equal(firefoxWithChromeH2.points, 30);
  assert.ok(firefoxWithChromeH2.tags.includes('h2:settings-mismatch'));

  // No handshake metadata at all: nothing to score.
  const noHs = handshake.detect(profile({ userAgent: CHROME_UA }), cfg(), {});
  assert.equal(noHs.points, 0);
  assert.deepEqual(noHs.classes, ['handshake']);
});

test('handshake: legacy TLS protocols always score +20 even with valid clearance', () => {
  for (const protocol of ['TLSv1', 'TLSv1.0', 'TLSv1.1', 'SSLv3', 'SSLv2', 'sslv3']) {
    const res = handshake.detect(hsProfile({ tls: { protocol } }), cfg(), VALID_CLEARANCE);
    assert.equal(res.points, 20, protocol);
    assert.ok(res.tags.includes('tls:legacy'), protocol);
    assert.ok(res.classes.includes('tls-legacy'));
    assert.ok(res.reasons.some((r) => r.includes(protocol)));
  }

  for (const protocol of ['TLSv1.2', 'TLSv1.3', '']) {
    const res = handshake.detect(hsProfile({ tls: { protocol } }), cfg(), VALID_CLEARANCE);
    assert.equal(res.points, 0, protocol || '(empty)');
  }

  // cipherVersion is used when protocol is absent.
  const viaCipherVersion = handshake.detect(
    hsProfile({ tls: { protocol: '', cipherVersion: 'TLSv1.1' } }),
    cfg(),
    VALID_CLEARANCE
  );
  assert.equal(viaCipherVersion.points, 20);
  assert.equal(viaCipherVersion.evidence.tlsProtocol, 'TLSv1.1');
});

test('handshake: weak/legacy ciphers score +25 only without a valid clearance', () => {
  const weak = [
    'TLS_RSA_WITH_AES_128_CBC_SHA',
    'ECDHE-RSA-AES128-SHA',
    'ECDHE-RSA-AES128-SHA256-CBC',
    'TLS_ECDHE_ECDSA_WITH_AES_128_CCM',
    'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_CCM',
    'TLS_RC4_MD5',
    'ADH-AES128-SHA',
    'AES128-SHA',
  ];
  for (const cipher of weak) {
    const res = handshake.detect(hsProfile({ tls: { cipher } }), cfg(), {});
    assert.equal(res.points, 25, cipher);
    assert.ok(res.tags.includes('tls:cipher-mismatch'), cipher);
    assert.ok(res.classes.includes('tls-cipher-mismatch'), cipher);
    assert.equal(res.evidence.tlsCipher, cipher);
  }

  const strong = [
    'TLS_AES_128_GCM_SHA256',
    'TLS_AES_256_GCM_SHA384',
    'TLS_CHACHA20_POLY1305_SHA256',
    'ECDHE-RSA-AES128-GCM-SHA256',
    'ECDHE-ECDSA-CHACHA20-POLY1305',
    'ECDHE-RSA-AES128-SHA256',
  ];
  for (const cipher of strong) {
    const res = handshake.detect(hsProfile({ tls: { cipher } }), cfg(), {});
    assert.equal(res.points, 0, cipher);
  }

  // With valid clearance the cipher heuristic is skipped entirely.
  const cleared = handshake.detect(hsProfile({ tls: { cipher: weak[0] } }), cfg(), VALID_CLEARANCE);
  assert.equal(cleared.points, 0);

  // Non-browser weak ciphers use a different class and still score +25.
  const curl = handshake.detect(
    hsProfile({ ua: 'curl/8.4.0', tls: { cipher: 'TLS_RSA_WITH_AES_128_CBC_SHA' }, h2: null }),
    cfg(),
    {}
  );
  assert.equal(curl.points, 25);
  assert.ok(curl.classes.includes('tls-weak-cipher'));
});

test('handshake: SNI mismatch/missing score browser 25 / non-browser 15 and skip on clearance', () => {
  const browserMismatch = handshake.detect(hsProfile({ tls: { sni: 'other.example.test' } }), cfg(), {});
  assert.equal(browserMismatch.points, 25);
  assert.ok(browserMismatch.tags.includes('tls:sni-mismatch'));
  assert.ok(browserMismatch.classes.includes('tls-sni-mismatch'));
  assert.deepEqual(browserMismatch.evidence.sni, { expected: 'app.example.test', actual: 'other.example.test' });

  const nonBrowserMismatch = handshake.detect(
    hsProfile({ ua: 'curl/8.4.0', tls: { sni: 'other.example.test' }, h2: null }),
    cfg(),
    {}
  );
  assert.equal(nonBrowserMismatch.points, 15);
  assert.ok(nonBrowserMismatch.tags.includes('tls:sni-mismatch'));

  const missingSni = handshake.detect(hsProfile({ tls: { sni: '' } }), cfg(), {});
  assert.equal(missingSni.points, 15);
  assert.ok(missingSni.tags.includes('tls:sni-missing'));
  assert.deepEqual(missingSni.evidence.sni, { expected: 'app.example.test', actual: null });

  // Host normalization (case / trailing dot) means matching SNI stays 0.
  const normalized = handshake.detect(
    hsProfile({ host: 'App.Example.Test.', tls: { sni: 'app.example.test' } }),
    cfg(),
    {}
  );
  assert.equal(normalized.points, 0);

  // IP hosts are not checked for SNI.
  const ipHost = handshake.detect(hsProfile({ host: '127.0.0.1', tls: { sni: '' } }), cfg(), {});
  assert.equal(ipHost.points, 0);

  // Valid clearance skips SNI heuristics.
  assert.equal(handshake.detect(hsProfile({ tls: { sni: 'other.example.test' } }), cfg(), VALID_CLEARANCE).points, 0);
});

test('handshake: browser ALPN missing/unexpected is scored; non-browser and clearance skip it', () => {
  const missing = handshake.detect(hsProfile({ tls: { alpn: '' } }), cfg(), {});
  assert.equal(missing.points, 12);
  assert.ok(missing.tags.includes('tls:alpn-missing'));
  assert.ok(missing.classes.includes('tls-alpn-mismatch'));

  const unexpected = handshake.detect(hsProfile({ tls: { alpn: 'ftp' } }), cfg(), {});
  assert.equal(unexpected.points, 15);
  assert.ok(unexpected.tags.includes('tls:alpn-unexpected'));

  assert.equal(handshake.detect(hsProfile({ tls: { alpn: 'h2' } }), cfg(), {}).points, 0);
  assert.equal(handshake.detect(hsProfile({ tls: { alpn: 'http/1.1' } }), cfg(), {}).points, 0);
  assert.equal(handshake.detect(hsProfile({ tls: { alpn: '' } }), cfg(), VALID_CLEARANCE).points, 0);

  const nonBrowser = handshake.detect(hsProfile({ ua: 'curl/8.4.0', tls: { alpn: '' }, h2: null }), cfg(), {});
  assert.equal(nonBrowser.points, 0);
});

test('handshake: HTTP/2 SETTINGS profile comparison (1 mismatch 30, 2+ 35, only present fields)', () => {
  const one = handshake.detect(
    hsProfile({ h2: { settings: { ...CHROME_H2, maxFrameSize: 32768 } } }),
    cfg(),
    {}
  );
  assert.equal(one.points, 30);
  assert.ok(one.tags.includes('h2:settings-mismatch'));
  assert.ok(one.classes.includes('h2-nonbrowser'));
  assert.equal(one.evidence.h2.profile, 'chrome');
  assert.equal(one.evidence.h2.mismatches.length, 1);
  assert.equal(one.evidence.h2.mismatches[0].field, 'maxFrameSize');

  const two = handshake.detect(
    hsProfile({ h2: { settings: { ...CHROME_H2, headerTableSize: 1, maxFrameSize: 32768 } } }),
    cfg(),
    {}
  );
  assert.equal(two.points, 35);
  assert.equal(two.evidence.h2.mismatches.length, 2);

  // Fields absent from the observed settings are not compared.
  const partial = handshake.detect(hsProfile({ h2: { settings: { headerTableSize: 65536 } } }), cfg(), {});
  assert.equal(partial.points, 0);

  // Booleans are normalized (enablePush false expected, true actual => mismatch).
  const push = handshake.detect(hsProfile({ h2: { settings: { ...CHROME_H2, enablePush: true } } }), cfg(), {});
  assert.equal(push.points, 30);
  assert.equal(push.evidence.h2.mismatches[0].field, 'enablePush');

  // Valid clearance skips SETTINGS heuristics.
  assert.equal(
    handshake.detect(hsProfile({ h2: { settings: { ...CHROME_H2, maxFrameSize: 32768 } } }), cfg(), VALID_CLEARANCE).points,
    0
  );

  // Non-browser clients are compared against the closest shared browser profile.
  const nonBrowserOdd = handshake.detect(
    hsProfile({ ua: 'curl/8.4.0', h2: { settings: { headerTableSize: 1 } } }),
    cfg(),
    {}
  );
  assert.equal(nonBrowserOdd.points, 30);
  assert.ok(nonBrowserOdd.tags.includes('h2:settings-mismatch'));
  assert.equal(nonBrowserOdd.evidence.h2.profile, 'chrome');

  const nonBrowserMatching = handshake.detect(
    hsProfile({ ua: 'curl/8.4.0', h2: { settings: { headerTableSize: 65536 } } }),
    cfg(),
    {}
  );
  assert.equal(nonBrowserMatching.points, 0);

  // Malformed / missing profiles do not cause comparisons to throw.
  const noProfiles = cfg({ detectors: { handshake: { h2Profiles: { chrome: null, firefox: 'bad' } } } });
  assert.equal(
    handshake.detect(hsProfile({ h2: { settings: { ...CHROME_H2, maxFrameSize: 1 } } }), noProfiles, {}).points,
    0
  );
});

test('handshake: HTTP/1.1 header order violations +15 each; non-issues stay 0', () => {
  const run = (order, extra = {}) =>
    handshake.detect(
      hsProfile({ httpVersion: '1.1', h2: null, ...(order ? { headerOrder: order } : {}), ...extra }),
      cfg(),
      {}
    );

  const uaBeforeHost = run(['user-agent', 'host']);
  assert.equal(uaBeforeHost.points, 15);
  assert.ok(uaBeforeHost.tags.includes('header-order:non-browser'));
  assert.ok(uaBeforeHost.tags.includes('header-order:user-agent-before-host'));
  assert.deepEqual(uaBeforeHost.evidence.headerOrder, ['user-agent', 'host']);
  assert.deepEqual(uaBeforeHost.evidence.order, ['user-agent', 'host']);

  const aeBeforeUa = run(['host', 'accept-encoding', 'user-agent']);
  assert.equal(aeBeforeUa.points, 15);
  assert.ok(aeBeforeUa.tags.includes('header-order:accept-encoding-before-user-agent'));

  const chAfterUa = run(['host', 'user-agent', 'sec-ch-ua']);
  assert.equal(chAfterUa.points, 15);
  assert.ok(chAfterUa.tags.includes('header-order:sec-ch-ua-after-user-agent'));

  // Two issues accumulate: UA before host AND sec-ch-ua after UA.
  const twoIssues = run(['user-agent', 'host', 'sec-ch-ua']);
  assert.equal(twoIssues.points, 30);
  assert.ok(twoIssues.tags.includes('header-order:user-agent-before-host'));
  assert.ok(twoIssues.tags.includes('header-order:sec-ch-ua-after-user-agent'));

  // Correct browser order = 0.
  assert.equal(run(['host', 'sec-ch-ua', 'user-agent', 'accept-encoding']).points, 0);

  // HTTP/2 skips header-order checks.
  assert.equal(run(['user-agent', 'host'], { httpVersion: '2' }).points, 0);

  // Falls back to the header object's key order when headerOrder is absent.
  const fromHeaders = handshake.detect(
    hsProfile({
      httpVersion: '1.1',
      h2: null,
      headerOrder: undefined,
      headers: { 'User-Agent': CHROME_UA, Host: 'app.example.test' },
    }),
    cfg(),
    {}
  );
  assert.equal(fromHeaders.points, 15);
  assert.ok(fromHeaders.tags.includes('header-order:user-agent-before-host'));

  // Clearance suppresses header-order scoring.
  assert.equal(
    handshake.detect(hsProfile({ httpVersion: '1.1', h2: null, headerOrder: ['user-agent', 'host'] }), cfg(), VALID_CLEARANCE).points,
    0
  );
});

test('handshake: JA4 heuristics (version mismatch 20, missing ALPN 15)', () => {
  const version = handshake.detect(
    hsProfile({ ja4: 't12d1507h2_aaaaaaaaaaaa_bbbbbbbbbbbb' }),
    cfg(),
    {}
  );
  assert.equal(version.points, 20);
  assert.ok(version.tags.includes('ja4:version-mismatch'));
  assert.ok(version.classes.includes('ja4-mismatch'));
  assert.equal(version.evidence.ja4.version, '12');

  const valid = handshake.detect(hsProfile({ ja4: CLEAN_JA4 }), cfg(), {});
  assert.equal(valid.points, 0);

  const alpnHeaders = handshake.detect(
    hsProfile({ ja4: 't13d150700_aaaaaaaaaaaa_bbbbbbbbbbbb', source: 'headers' }),
    cfg(),
    {}
  );
  assert.equal(alpnHeaders.points, 15);
  assert.ok(alpnHeaders.tags.includes('ja4:alpn-missing'));
  assert.ok(alpnHeaders.classes.includes('ja4-mismatch'));
  assert.equal(alpnHeaders.evidence.ja4.alpn, '00');

  for (const source of ['headers', 'option']) {
    const res = handshake.detect(hsProfile({ ja4: 't13d150700_aaaaaaaaaaaa_bbbbbbbbbbbb', source }), cfg(), {});
    assert.equal(res.points, 15, source);
  }
  const computed = handshake.detect(
    hsProfile({ ja4: 't13d150700_aaaaaaaaaaaa_bbbbbbbbbbbb', source: 'computed' }),
    cfg(),
    {}
  );
  assert.equal(computed.points, 0, 'ALPN 00 only scored for proxy header/option source');

  // Modern UA version mismatch + ALPN 00 accumulate.
  const both = handshake.detect(
    hsProfile({ ja4: 't12d150700_aaaaaaaaaaaa_bbbbbbbbbbbb', source: 'headers' }),
    cfg(),
    {}
  );
  assert.equal(both.points, 35);

  // Valid clearance skips JA4 heuristics.
  assert.equal(
    handshake.detect(hsProfile({ ja4: 't12d150700_aaaaaaaaaaaa_bbbbbbbbbbbb' }), cfg(), VALID_CLEARANCE).points,
    0
  );

  // Malformed JA4 strings are ignored.
  for (const bad of ['not-a-ja4', 't13d', 't99d0000h2_x_y']) {
    assert.equal(handshake.detect(hsProfile({ ja4: bad }), cfg(), {}).points, 0, bad);
  }
});

test('handshake: fingerprintDb JA3/JA4 hits apply even with clearance and cap at 100', () => {
  const fpCfg = cfg({
    detectors: {
      handshake: {
        fingerprintDb: {
          ja3: {
            abc123: { label: 'Suspicious TLS', points: 75, classes: ['scanner', 'custom'] },
          },
          ja4: {
            [CLEAN_JA4]: 'Known Bot',
          },
        },
      },
    },
  });

  const ja3Hit = handshake.detect(hsProfile({ ja3Hash: 'ABC123' }), fpCfg, VALID_CLEARANCE);
  assert.equal(ja3Hit.points, 75, 'normalized lowercase hash; string/object points; clearance ignored');
  assert.ok(ja3Hit.tags.includes('ja3:Suspicious TLS'));
  assert.ok(ja3Hit.classes.includes('handshake'));
  assert.ok(ja3Hit.classes.includes('fingerprinted'));
  assert.ok(ja3Hit.classes.includes('scanner'));
  assert.ok(ja3Hit.classes.includes('custom'));
  assert.deepEqual(ja3Hit.evidence.fingerprintDb, [{ kind: 'ja3', label: 'Suspicious TLS', points: 75 }]);

  const ja4Hit = handshake.detect(
    hsProfile({ ja4: 'T13D1507H2_AAAAAAAAAAAA_BBBBBBBBBBBB' }),
    fpCfg,
    VALID_CLEARANCE
  );
  assert.equal(ja4Hit.points, 75);
  assert.ok(ja4Hit.tags.includes('ja4:Known Bot'));
  assert.ok(ja4Hit.classes.includes('fingerprinted'));

  const both = handshake.detect(
    hsProfile({ ja3Hash: 'abc123', ja4: CLEAN_JA4 }),
    fpCfg,
    VALID_CLEARANCE
  );
  assert.equal(both.points, 100, 'two hits are summed then capped');
  assert.ok(both.tags.includes('ja3:Suspicious TLS'));
  assert.ok(both.tags.includes('ja4:Known Bot'));
  assert.equal(both.evidence.fingerprintDb.length, 2);

  // Unknown hashes and uppercase DB-looking values do not match.
  const unknown = handshake.detect(hsProfile({ ja3Hash: 'deadbeef', ja4: 't13d1507h2_ffffffffffff_ffffffffffff' }), fpCfg, VALID_CLEARANCE);
  assert.equal(unknown.points, 0);
  assert.deepEqual(unknown.tags, []);

  // Default 75 points and label "known" for malformed DB entries; points clamped 0..100.
  const defaultCfg = cfg({
    detectors: {
      handshake: {
        fingerprintDb: {
          ja3: { aaa: null, bbb: { points: -20, label: 'negative' }, ccc: { points: 500 } },
        },
      },
    },
  });
  assert.equal(handshake.detect(hsProfile({ ja3Hash: 'aaa' }), defaultCfg, VALID_CLEARANCE).points, 75);
  assert.ok(handshake.detect(hsProfile({ ja3Hash: 'aaa' }), defaultCfg, VALID_CLEARANCE).tags.includes('ja3:known'));
  assert.equal(handshake.detect(hsProfile({ ja3Hash: 'bbb' }), defaultCfg, VALID_CLEARANCE).points, 0);
  assert.equal(handshake.detect(hsProfile({ ja3Hash: 'ccc' }), defaultCfg, VALID_CLEARANCE).points, 100);
});

test('handshake: disabled flag, legacy+JA4 and malformed inputs never throw', () => {
  const disabled = cfg({ detectors: { handshake: { enabled: false } } });
  const off = handshake.detect(
    hsProfile({ tls: { protocol: 'TLSv1.0' }, ja4: 't12d150700_aaaaaaaaaaaa_bbbbbbbbbbbb' }),
    disabled,
    {}
  );
  assert.equal(off.points, 0);
  assert.deepEqual(off.tags, []);
  assert.deepEqual(off.classes, ['handshake']);

  // Independence/stacking: legacy (20) + JA4 version (20) + ALPN missing (15) = 55.
  const stacked = handshake.detect(
    hsProfile({ tls: { protocol: 'TLSv1.1' }, ja4: 't12d150700_aaaaaaaaaaaa_bbbbbbbbbbbb', source: 'headers' }),
    cfg(),
    {}
  );
  assert.equal(stacked.points, 55);
  for (const tag of ['tls:legacy', 'ja4:version-mismatch', 'ja4:alpn-missing']) {
    assert.ok(stacked.tags.includes(tag), tag);
  }

  // Total cap at 100 (legacy 20 + JA4 35 + SNI mismatch 25 + weak cipher 25 + ALPN unexpected 15 + order 15...).
  const capped = handshake.detect(
    hsProfile({
      tls: { protocol: 'TLSv1.0', cipher: 'TLS_RSA_WITH_AES_128_CBC_SHA', sni: 'wrong.test', alpn: 'ftp' },
      h2: { settings: { ...CHROME_H2, maxFrameSize: 1, headerTableSize: 1 } },
      httpVersion: '1.1',
      headerOrder: ['user-agent', 'host', 'sec-ch-ua'],
      ja4: 't12d150700_aaaaaaaaaaaa_bbbbbbbbbbbb',
    }),
    cfg(),
    {}
  );
  assert.equal(capped.points, 100);

  // Extreme malformed inputs: never throw, return a well-formed finding.
  const malformed = [
    [null, null, null],
    [undefined, undefined, undefined],
    [{}, {}, {}],
    [{ userAgent: 123, handshake: { tls: 'oops', h2: { settings: [] }, source: 'headers' } }, {}, {}],
    [
      { userAgent: CHROME_UA, host: 'x', handshake: { tls: { protocol: 42, cipher: {}, sni: [] }, h2: { settings: { headerTableSize: 'abc' } } } },
      { detectors: { handshake: { h2Profiles: { chrome: { headerTableSize: 65536 } } } } },
      { clearance: 'bad' },
    ],
    [
      { userAgent: CHROME_UA, host: 'x', handshake: { tls: null, h2: { settings: null }, ja3Hash: 5, ja4: [] } },
      { detectors: { handshake: { fingerprintDb: 'bad', h2Profiles: 'bad' } } },
      { clearance: { valid: true } },
    ],
  ];
  for (const [prof, conf, state] of malformed) {
    let res;
    assert.doesNotThrow(() => {
      res = handshake.detect(prof, conf, state);
    });
    assert.equal(res.detector, 'handshake');
    assert.equal(typeof res.points, 'number');
    assert.ok(res.points >= 0 && res.points <= 100);
    assert.ok(Array.isArray(res.tags));
    assert.ok(Array.isArray(res.reasons));
    assert.ok(Array.isArray(res.classes));
    assert.ok(res.classes.includes('handshake'));
  }
});
