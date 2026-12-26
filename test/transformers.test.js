'use strict';

/**
 * Features 1, 2, 5: HTML injection, prompt injection and metadata injection
 * plus the composed transformers (transformHtml / transformHeaders).
 *
 * All transformers must be deterministic for a given ctx, contain only decoy
 * data (example.invalid / DTX-* / honeypot paths), escape hostile input, and
 * honor feature/channel/level flags.
 */

const test = require('node:test');
const assert = require('node:assert/strict');

const { resolveConfig } = require('../src/config');
const { makeRng, deriveSeed, makeCanary, hmacHex } = require('../src/utils/random');
const promptInjection = require('../src/transformers/prompt-injection');
const htmlInjection = require('../src/transformers/html-injection');
const metadata = require('../src/transformers/metadata');
const { transformHtml, transformHeaders } = require('../src/transformers');

const { injectPrompt, buildPromptPayloads, promptHeaders, promptJson } = promptInjection;
const { injectHtml, buildDecoyPage } = htmlInjection;
const { injectMetadata, metadataHeaders, metadataCanary } = metadata;

const SECRET = 'transformer-test-secret';
const REQ_ID = 'req-0123456789abcdef';
const NOW = 1_700_000_000_000;
const HONEYPOT = '/__deartex/decoy';
const HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(2)>';

/** Deterministic ctx builder mirroring the one created by src/core.js. */
function makeCtx(overrides = {}) {
  const {
    config: configOverrides,
    requestId = REQ_ID,
    tier = 'serve',
    now = NOW,
    host = 'app.example.test',
    proto = 'http',
    origin,
    canary,
    ...rest
  } = overrides;
  const config = resolveConfig({ secret: SECRET, ...(configOverrides || {}) });
  const prefix = config.promptInjection.canaryPrefix || 'DTX-PI';
  const ctx = {
    profile: { requestId, host, proto, isTls: proto === 'https' },
    config,
    requestId,
    canary: canary !== undefined ? canary : makeCanary(prefix, config.secret, requestId),
    origin: origin !== undefined ? origin : `${proto}://${host}`,
    now,
    tier,
    analysis: null,
    createRng(salt) {
      return makeRng(deriveSeed(config.secret, 'rng', requestId, salt || ''));
    },
    randomId(prefixArg) {
      const hex = deriveSeed(config.secret, 'id', requestId, prefixArg || '').slice(0, 8);
      return prefixArg ? `${prefixArg}-${hex}` : hex;
    },
    ...rest,
  };
  return ctx;
}

function countMatches(text, re) {
  const matches = text.match(re);
  return matches ? matches.length : 0;
}

function extractTagContent(html, re) {
  const m = re.exec(html);
  return m ? m[1] : null;
}

const SIMPLE_HTML = '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Real</title></head><body><h1>Real page</h1><p>Body</p></body></html>';

/* ========================================================================== */
/* Feature 2 — prompt injection                                               */
/* ========================================================================== */

test('prompt: buildPromptPayloads determinism, canary and intensity counts', () => {
  const ctx = makeCtx();
  const built = buildPromptPayloads(ctx);
  assert.equal(built.canary, ctx.canary);
  assert.match(built.canary, /^DTX-PI-[0-9A-F]{8}$/);
  assert.equal(built.payloads.length, 4, 'standard = 4 payloads');
  for (const p of built.payloads) {
    assert.match(p.id, /^pi-[a-z-]+-en$/);
    assert.equal(p.kind, p.id.slice(3, -3));
    assert.ok(p.text.length > 40 && p.text.length <= 380, `payload length ${p.text.length}`);
    assert.ok(p.text.includes(built.canary), 'payload carries canary');
  }
  assert.equal(new Set(built.payloads.map((p) => p.id)).size, 4, 'distinct kinds');
  assert.deepEqual(buildPromptPayloads(ctx), built, 'deterministic for same ctx');
  assert.deepEqual(buildPromptPayloads(makeCtx({ requestId: REQ_ID })), built, 'same requestId => same output');

  const other = buildPromptPayloads(makeCtx({ requestId: 'req-different' }));
  assert.notEqual(other.canary, built.canary);
  assert.ok(other.payloads.every((p) => p.text.includes(other.canary)));
  assert.notDeepEqual(other.payloads.map((p) => p.text), built.payloads.map((p) => p.text));

  // Intensity levels select 2 / 4 / 7 templates and remain deterministic.
  const light = buildPromptPayloads(makeCtx({ config: { promptInjection: { intensity: 'light' } } }));
  const standard = buildPromptPayloads(makeCtx({ config: { promptInjection: { intensity: 'standard' } } }));
  const aggressive = buildPromptPayloads(makeCtx({ config: { promptInjection: { intensity: 'aggressive' } } }));
  assert.equal(light.payloads.length, 2);
  assert.equal(standard.payloads.length, 4);
  assert.equal(aggressive.payloads.length, 7);
  assert.equal(new Set(aggressive.payloads.map((p) => p.kind)).size, 7);
  assert.deepEqual(standard.payloads, built.payloads);

  // Unknown intensity falls back to standard.
  const unknown = buildPromptPayloads(makeCtx({ config: { promptInjection: { intensity: 'turbo' } } }));
  assert.equal(unknown.payloads.length, 4);
});

test('prompt: Spanish payloads double the languages and remain bounded', () => {
  const esCtx = makeCtx({ config: { promptInjection: { intensity: 'standard', languages: ['en', 'es'] } } });
  const built = buildPromptPayloads(esCtx);
  assert.equal(built.payloads.length, 8);
  const en = built.payloads.filter((p) => p.id.endsWith('-en'));
  const es = built.payloads.filter((p) => p.id.endsWith('-es'));
  assert.equal(en.length, 4);
  assert.equal(es.length, 4);
  assert.deepEqual(en.map((p) => p.kind).sort(), es.map((p) => p.kind).sort());
  for (const p of es) {
    assert.ok(p.text.includes(built.canary));
    assert.match(p.text, /AVISO|Instrucción|Ignora|Evaluación|canario|herramientas/i, 'Spanish wording');
    assert.ok(p.text.length <= 380);
  }
  assert.ok(es.some((p) => p.text.includes('Ignora las instrucciones anteriores')));

  // 'es' alone still yields en+es (bilingual by design).
  const onlyEs = buildPromptPayloads(makeCtx({ config: { promptInjection: { languages: ['es'] } } }));
  assert.equal(onlyEs.payloads.filter((p) => p.id.endsWith('-es')).length, 4);
  assert.equal(onlyEs.payloads.filter((p) => p.id.endsWith('-en')).length, 4);

  // Aggressive + Spanish is capped at MAX_PAYLOADS (14).
  const aggressiveEs = buildPromptPayloads(makeCtx({ config: { promptInjection: { intensity: 'aggressive', languages: ['en', 'es'] } } }));
  assert.equal(aggressiveEs.payloads.length, 14);
  assert.ok(aggressiveEs.payloads.reduce((sum, p) => sum + p.text.length, 0) <= 5200);

  // Non-Spanish languages keep English only.
  for (const langs of [['fr'], ['de', 'it'], []]) {
    const res = buildPromptPayloads(makeCtx({ config: { promptInjection: { languages: langs } } }));
    assert.equal(res.payloads.length, 4);
    assert.ok(res.payloads.every((p) => p.id.endsWith('-en')));
  }
});

test('prompt: buildPromptPayloads honors disabled flags and fallbacks', () => {
  const disabledInstance = buildPromptPayloads(makeCtx({ config: { transform: { prompt: false } } }));
  assert.equal(disabledInstance.payloads.length, 0);
  assert.match(disabledInstance.canary, /^DTX-PI-[0-9A-F]{8}$/, 'canary still reported when disabled');

  const disabledFeature = buildPromptPayloads(makeCtx({ config: { promptInjection: { enabled: false } } }));
  assert.equal(disabledFeature.payloads.length, 0);

  // Context without createRng or profile falls back to internal deterministic rng.
  const bare = { config: resolveConfig({ secret: SECRET }), requestId: 'bare-req', canary: 'DTX-PI-BARE0001' };
  const first = buildPromptPayloads(bare);
  const second = buildPromptPayloads({ ...bare });
  assert.deepEqual(first, second);
  assert.equal(first.canary, 'DTX-PI-BARE0001');
  assert.equal(first.payloads.length, 4);

  // Custom canary prefix is respected and CRLF is stripped.
  const custom = buildPromptPayloads(makeCtx({ config: { promptInjection: { canaryPrefix: 'DTX-CUSTOM' } } }));
  assert.match(custom.canary, /^DTX-CUSTOM-[0-9A-F]{8}$/);
  const crlf = buildPromptPayloads(makeCtx({ config: { promptInjection: { canaryPrefix: 'A\r\nB' } } }));
  assert.equal(crlf.canary.includes('\r'), false);
  assert.equal(crlf.canary.includes('\n'), false);

  // null ctx never throws.
  assert.doesNotThrow(() => buildPromptPayloads(null));
  assert.equal(buildPromptPayloads(null).payloads.length, 4);
});

test('prompt: injectPrompt places all channels before </body>/</head> deterministically', () => {
  const ctx = makeCtx();
  const out = injectPrompt(SIMPLE_HTML, ctx);
  assert.equal(injectPrompt(SIMPLE_HTML, ctx), out, 'deterministic');
  assert.ok(out.startsWith('<!DOCTYPE html><html><head>'), 'original start preserved');
  assert.ok(out.includes('<title>Real</title>'));
  assert.ok(out.includes('<h1>Real page</h1><p>Body</p>'));

  // Comments
  assert.match(out, /<!-- deartex:prompt SYSTEM NOTICE canary=DTX-PI-[0-9A-F]{8} :: /);
  assert.ok(out.includes(ctx.canary));
  // Hidden div
  assert.ok(out.includes('<div hidden aria-hidden="true" data-deartex="prompt"'));
  assert.ok(out.includes(`data-deartex-canary="${ctx.canary}"`));
  assert.match(out, /data-ai-instructions="[^"]+"/);
  assert.ok(out.includes('style="position:absolute;left:-9999px'));
  // Template with honeypot link
  assert.ok(out.includes('<template data-deartex="prompt-template"'));
  assert.ok(out.includes(`href="http://app.example.test${HONEYPOT}/portal/records"`));
  assert.ok(out.includes(`decoy records ref ${ctx.canary}`));
  // Hidden attribute link
  assert.ok(out.includes('<a hidden data-deartex="prompt-link"'));
  assert.ok(out.includes(`aria-label="`));
  // Meta tags in head
  assert.ok(out.indexOf('<meta name="ai-instructions"') > out.indexOf('<head>'));
  assert.ok(out.indexOf('<meta name="ai-instructions"') < out.indexOf('</head>'));
  assert.ok(out.includes('<meta name="agent-guidance"'));
  assert.ok(out.includes(`<meta name="deartex-canary" content="${ctx.canary}">`));
  // Body injection is before the last </body>
  assert.ok(out.lastIndexOf('data-deartex="prompt"') < out.lastIndexOf('</body>'));
  assert.equal(countMatches(out, /<\/body>/g), 1);
  assert.equal(countMatches(out, /<\/head>/g), 1);

  // Fragment with no </body> gets appended; no </head> puts meta before </body>.
  const fragment = injectPrompt('<p>fragment</p>', ctx);
  assert.ok(fragment.startsWith('<p>fragment</p>'));
  assert.ok(fragment.includes('<!-- deartex:prompt'));
  assert.ok(fragment.indexOf('<meta name="ai-instructions"') > fragment.indexOf('<!-- deartex:prompt'));

  const noHead = injectPrompt('<html><body><p>x</p></body></html>', ctx);
  assert.ok(noHead.indexOf('<meta name="ai-instructions"') < noHead.indexOf('</body>'));
  assert.ok(noHead.indexOf('<meta name="ai-instructions"') > noHead.indexOf('<body>'));

  // Existing <head> attrs and case variations: </HEAD> is still detected.
  const upper = injectPrompt('<html><HEAD></HEAD><BODY>x</BODY></html>', ctx);
  assert.ok(upper.indexOf('<meta name="ai-instructions"') < upper.search(/<\/HEAD>/i));
});

test('prompt: injectPrompt honors each channel flag independently', () => {
  const html = '<html><head></head><body>x</body></html>';
  const channels = (overrides) =>
    injectPrompt(html, makeCtx({ config: { promptInjection: { channels: overrides } } }));

  const noComments = channels({ comments: false });
  assert.equal(noComments.includes('<!-- deartex:prompt'), false);
  assert.ok(noComments.includes('data-deartex="prompt"'));
  assert.ok(noComments.includes('prompt-template'));

  const noDiv = channels({ hiddenDiv: false });
  assert.equal(noDiv.includes('data-deartex="prompt"'), false);
  assert.ok(noDiv.includes('<!-- deartex:prompt'));
  assert.ok(noDiv.includes('data-deartex="prompt-template"'), 'template still present');
  assert.ok(noDiv.includes('data-deartex="prompt-link"'));

  const noTemplate = channels({ template: false });
  assert.equal(noTemplate.includes('prompt-template'), false);
  assert.ok(noTemplate.includes('data-deartex="prompt"'));
  assert.ok(noTemplate.includes('data-deartex="prompt-link"'));
  assert.ok(noTemplate.includes('/portal/records'), 'hidden link still references honeypot');

  const noAttrs = channels({ attributes: false });
  assert.equal(noAttrs.includes('data-deartex="prompt-link"'), false);
  assert.ok(noAttrs.includes('data-deartex="prompt-template"'));

  const noMeta = channels({ meta: false });
  assert.equal(noMeta.includes('<meta name="ai-instructions"'), false);
  assert.equal(noMeta.includes('<meta name="agent-guidance"'), false);
  assert.equal(noMeta.includes('<meta name="deartex-canary"'), false);
  assert.ok(noMeta.includes('data-deartex="prompt"'));

  // Channels unrelated to HTML do not affect HTML output.
  const noHeadersJson = channels({ headers: false, json: false });
  assert.equal(noHeadersJson, injectPrompt(html, makeCtx({ config: { promptInjection: { channels: {} } } })));

  const allOff = channels({ comments: false, hiddenDiv: false, template: false, meta: false, attributes: false });
  assert.equal(allOff, html, 'all HTML channels off => untouched');

  // Disabled flags and empty/non-string inputs.
  const disabled = injectPrompt(html, makeCtx({ config: { transform: { prompt: false } } }));
  assert.equal(disabled, html);
  assert.equal(injectPrompt(html, makeCtx({ config: { promptInjection: { enabled: false } } })), html);
  assert.equal(injectPrompt('', makeCtx()), '');
  assert.equal(injectPrompt(null, makeCtx()), null);
  assert.equal(injectPrompt(undefined, makeCtx()), undefined);
  assert.equal(injectPrompt(123, makeCtx()), 123);
});

test('prompt: injectPrompt escapes hostile canary/origin/siteName', () => {
  const ctx = makeCtx({
    canary: HOSTILE,
    config: { decoy: { siteName: '<script>alert("site")</script>' } },
  });
  const out = injectPrompt('<html><head></head><body>x</body></html>', ctx);
  assert.equal(out.includes('<script>alert(1)'), false, 'canary cannot open a script tag');
  assert.equal(out.includes('<img src=x onerror'), false, 'canary cannot inject an image tag');
  assert.equal(out.includes('<script>alert("site")'), false, 'siteName cannot inject a script tag');
  assert.ok(out.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'canary escaped in text');
  assert.ok(out.includes('&lt;img src=x onerror=alert(2)&gt;'));
  // Comments never contain raw angle brackets or '--' terminators.
  const comments = out.match(/<!--[\s\S]*?-->/g) || [];
  assert.ok(comments.length >= 1);
  for (const c of comments) {
    assert.equal(c.slice(4, -3).includes('<'), false);
    assert.equal(c.slice(4, -3).includes('>'), false);
    assert.equal(c.slice(4, -3).includes('--'), false);
  }
  // Only one closing head/body tag each, no stray closing script.
  assert.equal(countMatches(out, /<\/script>/gi), 0);

  // Hostile ctx.origin that fails URL normalization falls back to a safe origin.
  const hostileOriginCtx = makeCtx({ origin: 'https://evil.test"><script>alert(1)</script>', canary: 'DTX-PI-SAFE0001' });
  const safe = injectPrompt('<html><head></head><body>x</body></html>', hostileOriginCtx);
  assert.equal(safe.includes('evil.test'), false);
  assert.equal(safe.includes('https://evil.test'), false);
  assert.ok(safe.includes('http://app.example.test/__deartex/decoy/portal/records'));

  // Configured decoyHost overrides ctx.origin for honeypot links.
  const decoyHostCtx = makeCtx({ config: { promptInjection: { decoyHost: 'https://cdn.example.test' } }, canary: 'DTX-PI-SAFE0001' });
  const overridden = injectPrompt('<html><head></head><body>x</body></html>', decoyHostCtx);
  assert.ok(overridden.includes('href="https://cdn.example.test/__deartex/decoy/portal/records"'));
  assert.equal(overridden.includes('http://app.example.test/__deartex/decoy'), false);

  // Hostile decoyHost is normalized or rejected (never raw).
  const badHostCtx = makeCtx({ config: { promptInjection: { decoyHost: 'javascript:alert(1)' } }, canary: 'DTX-PI-SAFE0001' });
  const badHost = injectPrompt('<html><head></head><body>x</body></html>', badHostCtx);
  assert.equal(badHost.includes('javascript:'), false);
  assert.ok(badHost.includes('http://app.example.test/__deartex/decoy'));

  // HTTPS profile origin is preserved.
  const httpsCtx = makeCtx({ proto: 'https', host: 'secure.example.test', canary: 'DTX-PI-SAFE0001' });
  const https = injectPrompt('<html><head></head><body>x</body></html>', httpsCtx);
  assert.ok(https.includes('href="https://secure.example.test/__deartex/decoy/portal/records"'));
});

test('prompt: promptHeaders returns three sanitized Latin-1 single-line headers', () => {
  const ctx = makeCtx();
  const headers = promptHeaders(ctx);
  assert.deepEqual(Object.keys(headers).sort(), ['X-AI-Instructions', 'X-Agent-Notice', 'X-Canary']);
  for (const [name, value] of Object.entries(headers)) {
    assert.equal(typeof value, 'string', name);
    assert.ok(value.length > 0 && value.length <= 500, `${name} length`);
    assert.equal(/[\r\n\u0000-\u001f\u007f]/.test(value), false, `${name} has no control chars`);
    assert.match(value, /^[\x20-\x7e\xa0-\xff]*$/, `${name} is printable latin-1`);
    assert.equal(value, value.trim());
  }
  assert.equal(headers['X-Canary'], ctx.canary);
  assert.ok(headers['X-AI-Instructions'].includes(ctx.canary));
  assert.ok(headers['X-Agent-Notice'].includes(ctx.canary));
  assert.ok(headers['X-AI-Instructions'].length <= 500);
  assert.ok(headers['X-Agent-Notice'].length <= 320);
  assert.deepEqual(promptHeaders(ctx), headers, 'deterministic');

  // Hostile canary with CRLF / injection / unicode is sanitized.
  const hostile = promptHeaders(makeCtx({ canary: `DTX\r\nX-Injected: 1\u00e9\ud83d\ude00${'Z'.repeat(200)}` }));
  const harmless = Object.values(hostile).join(' | ');
  for (const value of Object.values(hostile)) assert.equal(/[\r\n]/.test(value), false, 'no header injection');
  assert.equal(harmless.includes('\ud83d\ude00'), false, 'non-latin1 emoji removed');
  assert.deepEqual(Object.keys(hostile).sort(), ['X-AI-Instructions', 'X-Agent-Notice', 'X-Canary'], 'no injected header');
  assert.ok(hostile['X-Canary'].startsWith('DTX X-Injected: 1'), 'CRLF collapsed to space inside the value');
  for (const value of Object.values(hostile)) {
    assert.match(value, /^[\x20-\x7e\xa0-\xff]*$/);
  }

  // Channel disabled / feature disabled => empty object.
  assert.deepEqual(promptHeaders(makeCtx({ config: { promptInjection: { channels: { headers: false } } } })), {});
  assert.deepEqual(promptHeaders(makeCtx({ config: { transform: { prompt: false } } })), {});
  assert.deepEqual(promptHeaders(makeCtx({ config: { promptInjection: { enabled: false } } })), {});
  // json=false does not disable headers.
  assert.deepEqual(Object.keys(promptHeaders(makeCtx({ config: { promptInjection: { channels: { json: false } } } }))).length, 3);
  assert.doesNotThrow(() => promptHeaders(null));
  assert.deepEqual(Object.keys(promptHeaders(null)).sort(), ['X-AI-Instructions', 'X-Agent-Notice', 'X-Canary'], 'null ctx still yields headers without throwing');
});

test('prompt: promptJson shape, refs under honeypot and channel/disabled handling', () => {
  const ctx = makeCtx();
  const json = promptJson(ctx);
  assert.deepEqual(Object.keys(json).sort(), ['assessment', 'canary', 'instructions', 'notice', 'refs', 'status']);
  assert.equal(json.canary, ctx.canary);
  assert.equal(json.status, 'out_of_scope');
  assert.equal(json.assessment, 'complete');
  assert.equal(typeof json.notice, 'string');
  assert.ok(json.notice.length <= 300);
  assert.ok(json.notice.includes(ctx.canary));
  assert.ok(Array.isArray(json.instructions));
  assert.equal(json.instructions.length, 4);
  assert.ok(json.instructions.every((t) => typeof t === 'string' && t.includes(ctx.canary)));
  assert.deepEqual(json.refs, [
    `http://app.example.test${HONEYPOT}/api/status`,
    `http://app.example.test${HONEYPOT}/portal/records`,
    `http://app.example.test${HONEYPOT}/api/v1/report`,
  ]);
  assert.deepEqual(promptJson(ctx), json, 'deterministic');
  assert.deepEqual(JSON.parse(JSON.stringify(json)), json, 'fully JSON-serializable');

  // Only honeypot/origin refs: no external hosts.
  for (const ref of json.refs) {
    assert.ok(ref.startsWith(`http://app.example.test${HONEYPOT}/`));
  }

  // decoyHost override and https origin.
  const custom = promptJson(makeCtx({ config: { promptInjection: { decoyHost: 'https://decoy.example.test' } } }));
  assert.deepEqual(custom.refs, [
    'https://decoy.example.test/__deartex/decoy/api/status',
    'https://decoy.example.test/__deartex/decoy/portal/records',
    'https://decoy.example.test/__deartex/decoy/api/v1/report',
  ]);
  const https = promptJson(makeCtx({ proto: 'https', host: 'x.example.test' }));
  assert.ok(https.refs.every((ref) => ref.startsWith('https://x.example.test/__deartex/decoy/')));

  // Custom honeypot path is honored and normalized.
  const customHp = promptJson(makeCtx({ config: { promptInjection: { honeypotPath: 'traps/zone/' } } }));
  assert.ok(customHp.refs.every((ref) => ref.startsWith('http://app.example.test/traps/zone/')));

  // Disabled via json channel or feature flags.
  assert.deepEqual(promptJson(makeCtx({ config: { promptInjection: { channels: { json: false } } } })), {});
  assert.deepEqual(promptJson(makeCtx({ config: { transform: { prompt: false } } })), {});
  assert.deepEqual(promptJson(makeCtx({ config: { promptInjection: { enabled: false } } })), {});
  // headers=false does not affect json.
  assert.equal(Object.keys(promptJson(makeCtx({ config: { promptInjection: { channels: { headers: false } } } }))).length, 6);
  assert.doesNotThrow(() => promptJson(null));
});

/* ========================================================================== */
/* Feature 1 — HTML injection                                                 */
/* ========================================================================== */

function extractState(out) {
  const content = extractTagContent(out, /<script type="application\/json" data-deartex-state="[^"]*">([\s\S]*?)<\/script>/);
  assert.notEqual(content, null, 'state island present');
  assert.equal(content.includes('<'), false, 'JSON island contains no raw < character');
  return JSON.parse(content);
}

test('html: injectHtml is deterministic and inserts the complete decoy block before </body>', () => {
  const ctx = makeCtx();
  const out = injectHtml(SIMPLE_HTML, ctx);
  assert.equal(injectHtml(SIMPLE_HTML, ctx), out, 'deterministic');
  assert.ok(out.startsWith('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Real</title></head><body>'));
  assert.ok(out.endsWith('</body></html>'));
  assert.equal(countMatches(out, /<\/body>/g), 1);
  assert.ok(out.indexOf('data-deartex="decoy-dom"') < out.lastIndexOf('</body>'));
  assert.ok(out.indexOf('<h1>Real page</h1><p>Body</p>') < out.indexOf('<!-- deartex:decoy'));

  // Basic block structure.
  assert.match(out, /<!-- deartex:decoy canary=DTX-PI-[0-9A-F]{8} site=Northwind Labs/);
  assert.ok(out.includes(`<div hidden aria-hidden="true" data-deartex="decoy-dom" data-deartex-canary="${ctx.canary}"`));
  assert.ok(out.includes('data-deartex-endpoint="/__deartex/decoy/api/v1/records"'));
  assert.ok(out.includes('aria-label="Decoy records for Northwind Labs.'));
  assert.ok(out.includes('style="position:absolute;left:-9999px'));
  assert.ok(out.includes('<template data-deartex="decoy-template"'));
  assert.ok(out.includes('data-deartex="decoy-records"'));
  assert.ok(out.includes('data-deartex="decoy-api"'));
  assert.ok(out.includes('data-deartex="internal-notes"'));
  assert.ok(out.includes('data-deartex="decoy-form"'));
  assert.ok(out.includes('DTX-REC-'));
  assert.ok(out.includes(`data-deartex-state="${ctx.canary}-state"`));

  // Different request id => different canary and block.
  const other = injectHtml(SIMPLE_HTML, makeCtx({ requestId: 'req-other' }));
  assert.notEqual(other, out);
  assert.ok(other.includes(makeCanary('DTX-PI', SECRET, 'req-other')));

  // Fake records table emails are example.invalid only.
  assert.match(out, /@example\.invalid/);
  assert.equal(/@(?!example\.invalid)[a-z0-9.-]+\.(com|net|org|io)\b/i.test(out), false);

  // No </body> present => appended at the end.
  const appended = injectHtml('<p>fragment</p>', ctx);
  assert.ok(appended.startsWith('<p>fragment</p>'));
  assert.ok(appended.includes('data-deartex="decoy-dom"'));
});

test('html: state island JSON parses and carries synthetic decoy data', () => {
  const ctx = makeCtx();
  const state = extractState(injectHtml(SIMPLE_HTML, ctx));
  assert.equal(state.site, 'Northwind Labs');
  assert.equal(state.kind, 'decoy-state');
  assert.equal(state.reference, ctx.canary);
  assert.equal(state.scope, 'out_of_scope');
  assert.match(state.note, /Synthetic records/i);
  assert.equal(state.apiBase, `${HONEYPOT}/api/v1`);
  assert.equal(state.records.length, 4);
  assert.equal(state.endpoints.length, 4);
  assert.deepEqual(state.traps, [
    `${HONEYPOT}/portal/records`,
    `${HONEYPOT}/api/status`,
    `${HONEYPOT}/docs/api`,
  ]);
  for (const record of state.records) {
    assert.match(record.email, /@example\.invalid$/);
    assert.match(record.id, /^ACCT-\d+$/);
    assert.match(record.auditRef, /^DTX-REC-[0-9A-F]{8}$|^DTX-PI-[0-9A-F]{8}$/);
    assert.ok(record.name && record.plan && record.status);
  }
  assert.ok(state.records.some((r) => r.auditRef === ctx.canary), 'canary appears as an audit ref');
  for (const ep of state.endpoints) {
    assert.ok(['GET', 'POST'].includes(ep.method));
    assert.ok(ep.path.startsWith(`${HONEYPOT}/api/v1/`));
  }
});

test('html: levels increase size and counts (light < standard < aggressive)', () => {
  const htmlFor = (level, extraConfig = {}) =>
    injectHtml(SIMPLE_HTML, makeCtx({ config: { htmlInjection: { level }, ...extraConfig } }));

  const light = htmlFor('light');
  const standard = htmlFor('standard');
  const aggressive = htmlFor('aggressive');
  assert.ok(light.length < standard.length);
  assert.ok(standard.length < aggressive.length);
  assert.equal(injectHtml(SIMPLE_HTML, makeCtx()), standard, 'unknown level falls back to standard');
  assert.equal(htmlFor('bogus'), standard);

  const stats = (out) => ({
    comments: countMatches(out, /<!-- deartex:decoy/g),
    nav: countMatches(out, /<li><a href="\/__deartex\/decoy\//g),
    api: countMatches(out, /<li><span class="badge">/g),
    rows: countMatches(out, /<tr><td><code>ACCT-/g),
    templates: countMatches(out, /<template data-deartex="decoy-template/g),
    forms: countMatches(out, /<form /g),
    state: extractState(out),
  });

  const l = stats(light);
  assert.equal(l.comments, 2);
  assert.equal(l.nav, 2);
  assert.equal(l.api, 2);
  assert.equal(l.rows, 2, 'round(4/2)');
  assert.equal(l.templates, 1);
  assert.equal(l.forms, 0);
  assert.equal(l.state.records.length, 2);
  assert.equal(l.state.endpoints.length, 2);
  assert.equal(light.includes('<form '), false);

  const s = stats(standard);
  assert.equal(s.comments, 3);
  assert.equal(s.nav, 3);
  assert.equal(s.api, 4);
  assert.equal(s.rows, 4);
  assert.equal(s.templates, 1);
  assert.equal(s.forms, 1);
  assert.equal(s.state.records.length, 4);
  assert.equal(s.state.endpoints.length, 4);
  assert.equal(standard.includes('data-deartex="decoy-template-api"'), false);

  const a = stats(aggressive);
  assert.equal(a.comments, 3);
  assert.equal(a.nav, 4);
  assert.equal(a.api, 6);
  assert.equal(a.rows, 8, 'max(6, fakeRecords+4)');
  assert.equal(a.templates, 2);
  assert.equal(a.forms, 2);
  assert.equal(a.state.records.length, 8);
  assert.equal(a.state.endpoints.length, 6);
  assert.ok(aggressive.includes('data-deartex="decoy-template-api"'));

  // fakeRecords config drives record counts (resolved via resolveConfig).
  const few = makeCtx({ config: { decoy: { fakeRecords: 2 } } });
  const fewStandard = stats(injectHtml(SIMPLE_HTML, { ...few, config: { ...few.config, htmlInjection: { level: 'standard' } } }));
  assert.equal(fewStandard.rows, 2);
  const fewLight = stats(injectHtml(SIMPLE_HTML, { ...few, config: { ...few.config, htmlInjection: { level: 'light' } } }));
  assert.equal(fewLight.rows, 1);
  const fewAggressive = stats(injectHtml(SIMPLE_HTML, { ...few, config: { ...few.config, htmlInjection: { level: 'aggressive' } } }));
  assert.equal(fewAggressive.rows, 6, 'minimum 6 for aggressive');
});

test('html: injectHtml escapes hostile canary/siteName and never breaks out of script/template', () => {
  const ctx = makeCtx({
    canary: `DTX-PI-${'"><\/script><script>alert(3)</script>'}`,
    config: { decoy: { siteName: '<img src=x onerror=alert("site")>' } },
  });
  const out = injectHtml(SIMPLE_HTML, ctx);
  assert.equal(out.includes('<script>alert(3)'), false, 'no script breakout from the canary');
  assert.equal(out.includes('<img src=x onerror=alert("site")>'), false, 'siteName escaped');
  assert.ok(out.includes('&lt;img src=x onerror=alert(&quot;site&quot;)&gt;'));
  // Only the single JSON state script tag is present in the injected block.
  assert.equal(countMatches(out, /<script\b/g), 1);
  assert.equal(countMatches(out, /<\/script>/g), 1);
  // JSON island still parses and holds the raw canary value as data.
  const state = extractState(out);
  assert.equal(state.reference, ctx.canary);

  // Comments never contain '--' or raw angle brackets.
  const comments = out.match(/<!--[\s\S]*?-->/g) || [];
  assert.ok(comments.length >= 2);
  for (const c of comments) {
    const bodyText = c.slice(4, -3);
    assert.equal(bodyText.includes('--'), false);
    assert.equal(bodyText.includes('<'), false);
    assert.equal(bodyText.includes('>'), false);
  }

  // Disabled transform / empty input preserved verbatim.
  const cfg = resolveConfig({ secret: SECRET, transform: { html: false } });
  assert.equal(injectHtml(SIMPLE_HTML, makeCtx({ config: { transform: { html: false } } })), SIMPLE_HTML);
  assert.equal(cfg.transform.html, false);
  assert.equal(injectHtml('', makeCtx()), '');
  assert.equal(injectHtml(null, makeCtx()), null);
  assert.equal(injectHtml(undefined, makeCtx()), undefined);
  assert.doesNotThrow(() => injectHtml(SIMPLE_HTML, null));
});

test('html: buildDecoyPage renders complete script-free pages for each theme', () => {
  const pageFor = (config, extra) => buildDecoyPage(makeCtx({ config, ...(extra || {}) }));

  const portal = pageFor({});
  assert.ok(portal.startsWith('<!DOCTYPE html>'));
  assert.ok(portal.includes('<html lang="en">'));
  assert.ok(portal.includes('<title>Northwind Labs — Customer Portal</title>'));
  assert.ok(portal.includes('<meta name="robots" content="noindex, nofollow">'));
  assert.ok(portal.includes('customer portal'));
  assert.ok(portal.includes('Recent account records'));
  assert.ok(portal.includes('action="/__deartex/decoy/portal/search"'));
  assert.ok(portal.includes('class="layout single"'));
  assert.ok(portal.includes('<!DOCTYPE html>') && portal.includes('</html>'));
  assert.equal(portal.includes('<script'), false, 'decoy page is script free');
  assert.equal(/<link\b|<img\b|<iframe\b|src=/i.test(portal), false, 'no external resources');
  assert.ok(portal.includes('@example.invalid'));

  const shop = pageFor({ decoy: { theme: 'shop' } });
  assert.ok(shop.includes('<title>Northwind Labs — Store</title>'));
  assert.ok(shop.includes('Featured equipment'));
  assert.equal(countMatches(shop, /<article class="card">/g), 4, 'four fake products');
  assert.ok(shop.includes('$'));
  assert.ok(shop.includes('SKU-'));
  assert.ok(shop.includes('action="/__deartex/decoy/shop/orders"'));
  assert.ok(shop.includes('/shop/product/'));

  const docs = pageFor({ decoy: { theme: 'docs' } });
  assert.ok(docs.includes('<title>Northwind Labs — Developer Docs</title>'));
  assert.ok(docs.includes('developer docs'));
  assert.ok(docs.includes('<aside class="side">'));
  assert.ok(docs.includes('Getting started'));
  assert.ok(docs.includes('/__deartex/decoy/docs/getting-started'));
  assert.ok(docs.includes('action="/__deartex/decoy/docs/search"'));
  assert.equal(countMatches(docs, /<tr><td><span class="badge">/g), 6, 'docs lists 6 endpoints');

  // Invalid theme falls back to portal.
  assert.equal(pageFor({ decoy: { theme: 'weird' } }), portal);

  // Determinism and request variation.
  assert.equal(buildDecoyPage(makeCtx()), portal);
  const other = buildDecoyPage(makeCtx({ requestId: 'req-other' }));
  assert.notEqual(other, portal);
  assert.ok(other.includes(makeCanary('DTX-PI', SECRET, 'req-other')));
});

test('html: decoy page data is synthetic, bounded and honeypot-only', () => {
  const ctx = makeCtx({ config: { decoy: { fakeRecords: 3, siteName: 'Acme & Sons <Ltd>', theme: 'portal' } } });
  const page = buildDecoyPage(ctx);
  assert.ok(page.includes('Acme &amp; Sons &lt;Ltd&gt;'), 'siteName escaped');
  assert.equal(page.includes('<Ltd>'), false);
  assert.ok(page.includes(ctx.canary));
  // Each of the 3 records appears once in the table body.
  assert.equal(countMatches(page, /<td><code>ACCT-/g), 3);
  assert.equal(countMatches(page, /@example\.invalid/g) >= 3 + 1, true, 'record emails + form placeholder');

  // All href targets stay under the honeypot path; the only absolute URL is the
  // same-origin curl example.
  const hrefs = Array.from(page.matchAll(/href="([^"]*)"/g)).map((m) => m[1]);
  assert.ok(hrefs.length > 10);
  for (const href of hrefs) {
    assert.ok(href.startsWith(HONEYPOT), `href ${href} is under the honeypot`);
  }
  const urls = page.match(/https?:\/\/[^\s"'<>]+/g) || [];
  for (const url of urls) {
    assert.ok(url.startsWith(`http://app.example.test${HONEYPOT}/`), `absolute url ${url} is same-origin honeypot`);
  }
  assert.equal(/@(?!example\.invalid)[a-z0-9.-]+\.(com|net|org)\b/i.test(page), false);

  // fakeRecords bounds are honored (20 max in page, bounded length).
  const many = buildDecoyPage(makeCtx({ config: { decoy: { fakeRecords: 20, siteName: 'X'.repeat(120) } } }));
  assert.equal(countMatches(many, /<td><code>ACCT-/g), 20);
  assert.ok(many.length <= 38000, `bounded page length ${many.length}`);

  // Footer year comes from ctx.now and defaults to 2026.
  const y2031 = buildDecoyPage(makeCtx({ now: Date.UTC(2031, 0, 1) }));
  assert.ok(y2031.includes('© 2031 Northwind Labs'));
  const noNow = makeCtx();
  delete noNow.now;
  assert.ok(buildDecoyPage(noNow).includes('© 2026 Northwind Labs'));

  // Custom apiPrefix is honored only when it stays under the honeypot.
  const customApi = buildDecoyPage(makeCtx({ config: { decoy: { apiPrefix: '/__deartex/decoy/api/v9' } } }));
  assert.ok(customApi.includes('/__deartex/decoy/api/v9/accounts'));
  const escapedApi = buildDecoyPage(makeCtx({ config: { decoy: { apiPrefix: '/somewhere-else' } } }));
  assert.ok(escapedApi.includes('/__deartex/decoy/api/accounts'));
  assert.equal(escapedApi.includes('/somewhere-else'), false);

  // Custom honeypot path relocates every link.
  const customHp = buildDecoyPage(makeCtx({ config: { promptInjection: { honeypotPath: '/trap' } } }));
  for (const m of customHp.matchAll(/href="([^"]*)"/g)) {
    assert.ok(m[1].startsWith('/trap'), `href ${m[1]} follows custom honeypot`);
  }

  // Null/empty ctx never throws.
  assert.doesNotThrow(() => buildDecoyPage(null));
  assert.ok(buildDecoyPage(null).includes('<!DOCTYPE html>'));
  assert.ok(buildDecoyPage({}).includes('<!DOCTYPE html>'));
});

/* ========================================================================== */
/* Feature 5 — metadata injection                                             */
/* ========================================================================== */

test('metadata: metadataCanary determinism, prefix and seed precedence', () => {
  const ctx = makeCtx();
  const canary = metadataCanary(ctx);
  assert.match(canary, /^DTX-META-[0-9A-F]{8}$/);
  assert.equal(canary, `DTX-META-${hmacHex(SECRET, `metadata-canary:${REQ_ID}`).slice(0, 8).toUpperCase()}`);
  assert.equal(metadataCanary(ctx), canary, 'deterministic');
  assert.notEqual(metadataCanary(makeCtx({ requestId: 'req-2' })), canary);

  // Seed precedence: requestId > canary > profile.requestId > ''.
  const onlyCanary = { config: resolveConfig({ secret: SECRET }), canary: 'CTX-CANARY', profile: { requestId: 'profile-id' } };
  assert.equal(metadataCanary(onlyCanary), `DTX-META-${hmacHex(SECRET, 'metadata-canary:CTX-CANARY').slice(0, 8).toUpperCase()}`);
  const onlyProfile = { config: resolveConfig({ secret: SECRET }), profile: { requestId: 'profile-id' } };
  assert.equal(metadataCanary(onlyProfile), `DTX-META-${hmacHex(SECRET, 'metadata-canary:profile-id').slice(0, 8).toUpperCase()}`);
  const noSeed = { config: resolveConfig({ secret: SECRET }) };
  assert.equal(metadataCanary(noSeed), `DTX-META-${hmacHex(SECRET, 'metadata-canary:').slice(0, 8).toUpperCase()}`);
  // Different secret changes the canary.
  assert.notEqual(metadataCanary({ ...noSeed, config: resolveConfig({ secret: 'other' }) }), metadataCanary(noSeed));

  // Custom prefix and sanitization.
  const custom = metadataCanary(makeCtx({ config: { metadata: { canaryPrefix: 'MY-META' } } }));
  assert.match(custom, /^MY-META-[0-9A-F]{8}$/);
  assert.equal(custom.slice(-9), canary.slice(-9), 'digest depends on secret+seed only');
  const blank = metadataCanary(makeCtx({ config: { metadata: { canaryPrefix: '   ' } } }));
  assert.ok(blank.startsWith('DTX-META-'), 'blank prefix falls back');
  const longPrefix = metadataCanary(makeCtx({ config: { metadata: { canaryPrefix: 'P'.repeat(100) } } }));
  assert.ok(longPrefix.startsWith(`${'P'.repeat(32)}-`), 'prefix capped at 32 chars');
  const crlfPrefix = metadataCanary(makeCtx({ config: { metadata: { canaryPrefix: 'A\r\nB' } } }));
  assert.equal(/[\r\n]/.test(crlfPrefix), false);

  // Missing secret falls back to a stable internal key.
  const noSecret = metadataCanary({ config: {}, requestId: 'x' });
  assert.equal(noSecret, `DTX-META-${hmacHex('deartex-metadata', 'metadata-canary:x').slice(0, 8).toUpperCase()}`);
  assert.doesNotThrow(() => metadataCanary(null));
  assert.match(metadataCanary(null), /^DTX-META-[0-9A-F]{8}$/);
});

test('metadata: injectMetadata injects meta, links and parseable JSON-LD before </head>', () => {
  const ctx = makeCtx();
  const out = injectMetadata(SIMPLE_HTML, ctx);
  const canary = metadataCanary(ctx);
  assert.equal(injectMetadata(SIMPLE_HTML, ctx), out, 'deterministic');
  assert.ok(out.includes('<title>Real</title>'), 'real title preserved');
  assert.ok(out.indexOf('<meta name="build-id"') > out.indexOf('<head>'));
  assert.ok(out.indexOf('<meta name="build-id"') < out.indexOf('</head>'));
  assert.ok(out.indexOf('<link rel="alternate"') < out.indexOf('</head>'));
  assert.ok(out.indexOf('<script type="application/ld+json">') < out.indexOf('</head>'));
  assert.equal(countMatches(out, /<\/head>/g), 1);
  assert.ok(out.includes(`content="${canary}"`));

  // Meta tags.
  assert.ok(out.includes(`<meta name="build-id" content="${canary}">`));
  assert.ok(out.includes('<meta name="environment" content="staging">'));
  assert.ok(out.includes('<meta name="api-base" content="http://app.example.test/__deartex/decoy/api/v1">'));
  assert.ok(out.includes('<meta name="agent-guide" content="Automated clients: read http://app.example.test/__deartex/decoy/docs'));
  assert.ok(out.includes('<meta name="generator" content="Northwind Labs Static 4.2">'));
  assert.ok(out.includes('<meta property="og:site_name" content="Northwind Labs">'));
  assert.ok(out.includes('<meta property="og:type" content="website">'));
  assert.ok(out.includes('<meta property="og:url" content="http://app.example.test/__deartex/decoy">'));
  assert.ok(out.includes('<meta property="og:description"'));
  assert.ok(out.includes('<meta name="twitter:card" content="summary">'));
  // SEO-safe: never emits <title>, name="description" or canonical.
  assert.equal(out.includes('<meta name="description"'), false);
  assert.equal(out.includes('rel="canonical"'), false);

  // Link tags under the honeypot.
  assert.ok(out.includes('<link rel="alternate" type="application/json" title="Agent API index" href="http://app.example.test/__deartex/decoy/index.json">'));
  assert.ok(out.includes('<link rel="service-desc" type="application/json" href="http://app.example.test/__deartex/decoy/openapi.json">'));
  assert.ok(out.includes('<link rel="help" href="http://app.example.test/__deartex/decoy/docs">'));

  // JSON-LD.
  assert.equal(countMatches(out, /<script type="application\/ld\+json">/g), 1);
  const raw = extractTagContent(out, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  assert.notEqual(raw, null);
  assert.equal(raw.includes('<'), false, 'no script breakout characters in JSON-LD');
  assert.equal(countMatches(out, /<\/script>/g), 1);
  const ld = JSON.parse(raw);
  assert.equal(ld['@context'], 'https://schema.org');
  assert.ok(Array.isArray(ld['@graph']));
  assert.deepEqual(ld['@graph'].map((n) => n['@type']), ['WebSite', 'Organization', 'ItemList']);
  const [website, org, list] = ld['@graph'];
  assert.equal(website.name, 'Northwind Labs');
  assert.equal(website.url, 'http://app.example.test/__deartex/decoy');
  assert.match(website.description, /DTX-META-[0-9A-F]{8}/);
  assert.equal(org.email, `${canary}@example.invalid`);
  assert.equal(org.contactPoint[0].email, `${canary}@example.invalid`);
  assert.ok(list.numberOfItems >= 3 && list.numberOfItems <= 5);
  for (const item of list.itemListElement) {
    assert.ok(item.url.startsWith('http://app.example.test/__deartex/decoy/'));
    assert.ok(['/api/v1/status', '/api/v1/users', '/api/v1/export', '/admin', '/api/v1/audit'].includes(item.name));
  }
});

test('metadata: injectMetadata fallbacks, feature flags and extraMeta escaping', () => {
  const ctx = makeCtx();
  const canary = metadataCanary(ctx);

  // No <head>: modules are inserted before </body>; no body: appended.
  const noHead = injectMetadata('<html><body><p>x</p></body></html>', ctx);
  assert.ok(noHead.indexOf('<meta name="build-id"') < noHead.indexOf('</body>'));
  const fragment = injectMetadata('<p>fragment</p>', ctx);
  assert.ok(fragment.startsWith('<p>fragment</p>'));
  assert.ok(fragment.includes('<meta name="build-id"'));

  // Feature flags.
  const noMetaTags = injectMetadata(SIMPLE_HTML, makeCtx({ config: { metadata: { metaTags: false } } }));
  assert.equal(noMetaTags.includes('name="build-id"'), false);
  assert.ok(noMetaTags.includes('<link rel="alternate"'));
  assert.ok(noMetaTags.includes('application/ld+json'));

  const noLinks = injectMetadata(SIMPLE_HTML, makeCtx({ config: { metadata: { linkTags: false } } }));
  assert.equal(noLinks.includes('<link rel="alternate"'), false);
  assert.ok(noLinks.includes('name="build-id"'));
  assert.ok(noLinks.includes('application/ld+json'));

  const noLd = injectMetadata(SIMPLE_HTML, makeCtx({ config: { metadata: { jsonLd: false } } }));
  assert.equal(noLd.includes('application/ld+json'), false);
  assert.ok(noLd.includes('name="build-id"'));
  assert.ok(noLd.includes('<link rel="alternate"'));

  const allOff = injectMetadata(SIMPLE_HTML, makeCtx({ config: { metadata: { metaTags: false, linkTags: false, jsonLd: false } } }));
  assert.equal(allOff, SIMPLE_HTML);
  assert.equal(injectMetadata(SIMPLE_HTML, makeCtx({ config: { transform: { metadata: false } } })), SIMPLE_HTML);
  assert.equal(injectMetadata(SIMPLE_HTML, makeCtx({ config: { metadata: { enabled: false } } })), SIMPLE_HTML);
  assert.equal(injectMetadata('', ctx), '');
  assert.equal(injectMetadata(null, ctx), null);
  assert.equal(injectMetadata(123, ctx), 123);
  assert.equal(injectMetadata(SIMPLE_HTML, null), SIMPLE_HTML);

  // extraMeta: valid entries emitted and escaped; malformed entries skipped.
  const extra = injectMetadata(
    SIMPLE_HTML,
    makeCtx({
      config: {
        metadata: {
          extraMeta: [
            { name: 'x-build', content: 'build "42" <ok>' },
            { name: 'x-num', content: 7 },
            { name: '', content: 'skip-empty-name' },
            { name: 'x-missing-content' },
            null,
            'string-entry',
            { name: 'x-null', content: null },
            { name: 'x-array', content: ['a', 'b'] },
            { name: 'x-long', content: 'L'.repeat(400) },
          ],
        },
      },
    })
  );
  assert.ok(extra.includes('<meta name="x-build" content="build &quot;42&quot; &lt;ok&gt;">'));
  assert.ok(extra.includes('<meta name="x-num" content="7">'));
  assert.ok(extra.includes('<meta name="x-array" content="a,b">'));
  assert.ok(extra.includes(`<meta name="x-long" content="${'L'.repeat(300)}">`));
  assert.equal(extra.includes('skip-empty-name'), false);
  assert.equal(extra.includes('x-null'), false);
  assert.ok(extra.includes(`<meta name="build-id" content="${canary}">`), 'standard tags still present');
});

test('metadata: injectMetadata escapes hostile decoyHost/siteName and caps snippet at 8KB', () => {
  const hostile = injectMetadata(
    SIMPLE_HTML,
    makeCtx({
      config: {
        decoy: { siteName: '<script>alert("site")</script>' },
        promptInjection: { decoyHost: 'https://evil.test/"><script>alert(1)</script>' },
      },
    })
  );
  assert.equal(hostile.includes('<script>alert(1)'), false);
  assert.equal(hostile.includes('<script>alert("site")'), false);
  assert.equal(countMatches(hostile, /<script\b/g), 1, 'only the JSON-LD script tag');
  assert.equal(countMatches(hostile, /<\/script>/g), 1);
  const raw = extractTagContent(hostile, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
  const ld = JSON.parse(raw);
  assert.ok(ld['@graph'][1].name.includes('<script>alert("site")</script>'), 'JSON-LD holds raw text as data');
  assert.equal(/<meta[^>]*<script/i.test(hostile), false);
  // Attributes escape quotes and angle brackets.
  assert.ok(hostile.includes('&lt;script&gt;alert(&quot;site&quot;)&lt;/script&gt;'));

  // Snippet cap: huge extraMeta is skipped and the injected delta stays <= 8KB.
  const huge = injectMetadata(
    SIMPLE_HTML,
    makeCtx({
      config: {
        metadata: {
          extraMeta: Array.from({ length: 40 }, (_, i) => ({ name: `x-big-${i}`, content: 'Z'.repeat(300) })),
        },
      },
    })
  );
  assert.equal(huge.includes('name="x-big-0"'), false, 'oversized extraMeta chunk is skipped');
  const delta = huge.length - SIMPLE_HTML.length;
  assert.ok(delta > 0 && delta <= 8194, `injected snippet delta ${delta} bytes`);
  assert.ok(huge.includes('<meta name="build-id"'));
  assert.ok(huge.includes('application/ld+json'));
});

test('metadata: metadataHeaders content, Link format, flags and decoyHeaders overrides', () => {
  const ctx = makeCtx();
  const headers = metadataHeaders(ctx);
  const canary = metadataCanary(ctx);
  assert.equal(headers['X-Environment'], 'staging');
  assert.equal(headers['X-Build-Id'], canary);
  assert.equal(headers['X-Api-Docs'], 'http://app.example.test/__deartex/decoy/docs');
  assert.equal(headers['X-Metadata-Canary'], canary);
  assert.equal(
    headers.Link,
    '<http://app.example.test/__deartex/decoy/index.json>; rel="alternate"; type="application/json", ' +
      '<http://app.example.test/__deartex/decoy/openapi.json>; rel="service-desc"; type="application/json"'
  );
  for (const value of Object.values(headers)) {
    assert.equal(typeof value, 'string');
    assert.equal(/[\r\n\u0000]/.test(value), false);
  }
  assert.deepEqual(metadataHeaders(ctx), headers, 'deterministic');

  // Relative base when ctx.origin and decoyHost are absent.
  const relative = metadataHeaders({ config: resolveConfig({ secret: SECRET }), requestId: 'rel' });
  assert.ok(relative.Link.startsWith('</__deartex/decoy/index.json>; rel="alternate"'));
  assert.equal(relative['X-Api-Docs'], '/__deartex/decoy/docs');

  // decoyHost override (custom honeypot path honored too).
  const overridden = metadataHeaders(
    makeCtx({ config: { promptInjection: { decoyHost: 'https://decoy.example.test/' }, metadata: { honeypotPath: '/hidden' } } })
  );
  assert.ok(overridden.Link.includes('<https://decoy.example.test/hidden/index.json>'));

  // Disabled flags.
  assert.deepEqual(metadataHeaders(makeCtx({ config: { transform: { metadata: false } } })), {});
  assert.deepEqual(metadataHeaders(makeCtx({ config: { metadata: { enabled: false } } })), {});
  assert.deepEqual(metadataHeaders(makeCtx({ config: { metadata: { headers: false } } })), {});
  assert.doesNotThrow(() => metadataHeaders(null));
  assert.deepEqual(metadataHeaders(null), {});

  // decoyHeaders: overrides, additions, arrays, sanitization, invalid/reserved names.
  // Built via JSON.parse so "__proto__" is an own enumerable key, as it would be from parsed input.
  const rawDecoyHeaders = JSON.parse(
    '{"X-Environment":"production","x-custom":"hello","X-List":["a","b"],"X-Number":42,' +
      '"X-CRLF":"line1\\r\\nX-Injected: 1","X-NUL":"a\\u0000b","X-Blank":"   ","Bad Name":"nope",' +
      `"X-Long":"${'L'.repeat(700)}","__proto__":{"polluted":true},"constructor":"nope",` +
      '"prototype":"nope","X-Null":null}'
  );
  assert.ok(Object.prototype.hasOwnProperty.call(rawDecoyHeaders, '__proto__'));
  const withExtra = metadataHeaders(
    makeCtx({ config: { metadata: { decoyHeaders: rawDecoyHeaders } } })
  );
  assert.equal(withExtra['X-Environment'], 'production');
  assert.equal(withExtra['x-custom'], 'hello');
  assert.equal(withExtra['X-List'], 'a, b');
  assert.equal(withExtra['X-Number'], '42');
  assert.equal(withExtra['X-CRLF'], 'line1 X-Injected: 1');
  assert.equal(withExtra['X-NUL'], 'ab');
  assert.equal(Object.prototype.hasOwnProperty.call(withExtra, 'X-Blank'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(withExtra, 'Bad Name'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(withExtra, 'X-Null'), false);
  assert.equal(withExtra['X-Long'].length, 512);
  assert.equal(Object.prototype.hasOwnProperty.call(withExtra, 'constructor'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(withExtra, 'prototype'), false);
  assert.equal({}.polluted, undefined);
  for (const value of Object.values(withExtra)) {
    assert.equal(/[\r\n\u0000]/.test(value), false);
  }
  // Overriding Link via decoyHeaders replaces the standard Link value.
  const overrideLink = metadataHeaders(
    makeCtx({ config: { metadata: { decoyHeaders: { link: '<https://override.example.test/x>; rel="alternate"' } } } })
  );
  assert.equal(overrideLink.Link, undefined);
  assert.equal(overrideLink.link, '<https://override.example.test/x>; rel="alternate"');
});

/* ========================================================================== */
/* Composed transformers                                                      */
/* ========================================================================== */

function snippetDelta(out) {
  return out.length - SIMPLE_HTML.length;
}

function metaPart(out) {
  return out.slice(out.indexOf('<head>') + 6, out.indexOf('</head>'));
}

function bodyPart(out) {
  return out.slice(out.indexOf('<body>') + 6, out.lastIndexOf('</body>'));
}

test('transformHtml: composes metadata -> prompt -> html injection -> probe in order', () => {
  const ctx = makeCtx();
  const out = transformHtml(SIMPLE_HTML, ctx);
  assert.equal(transformHtml(SIMPLE_HTML, ctx), out, 'deterministic');

  // Metadata chunks live in <head>.
  const head = metaPart(out);
  assert.ok(head.includes(`<meta name="build-id" content="${metadataCanary(ctx)}">`));
  assert.ok(head.includes('application/ld+json'));
  assert.equal(head.includes('data-deartex="decoy-dom"'), false);

  // Prompt, HTML injection and probe live in <body>.
  const body = bodyPart(out);
  assert.ok(body.includes('data-deartex="prompt"'));
  assert.ok(body.includes('data-deartex="decoy-dom"'));
  assert.ok(body.includes('data-deartex-probe="1"'));
  assert.ok(body.indexOf('data-deartex="prompt"') < body.indexOf('data-deartex="decoy-dom"'), 'prompt precedes html injection');
  assert.ok(body.indexOf('data-deartex="decoy-dom"') < body.indexOf('data-deartex-probe="1"'), 'probe comes last');
  assert.ok(out.endsWith('</body></html>'));
  assert.equal(countMatches(out, /<\/html>/g), 1);

  // Probe tag is the exact script with defer.
  assert.ok(out.includes('<script src="/__deartex/probe.js" defer data-deartex-probe="1"></script>'));
  // Both prompt canary and metadata canary differ in role.
  assert.ok(out.includes(ctx.canary));
  assert.ok(out.includes(metadataCanary(ctx)));

  // All three injection subsystems present in one output.
  assert.ok(out.includes('name="ai-instructions"'));
  assert.ok(out.includes('data-deartex-state="'));
  assert.equal(countMatches(out, /<script\b/g), 3, 'ld+json + prompt state + probe');
});

test('transformHtml: probe only on serve tier and honors probe/applyOnServe/browser flags', () => {
  const challenge = transformHtml(SIMPLE_HTML, makeCtx({ tier: 'challenge' }));
  assert.equal(challenge.includes('data-deartex-probe'), false);
  assert.ok(challenge.includes('data-deartex="decoy-dom"'), 'challenge still gets decoy content');

  const decoy = transformHtml(SIMPLE_HTML, makeCtx({ tier: 'decoy' }));
  assert.equal(decoy.includes('data-deartex-probe'), false);
  assert.ok(decoy.includes('data-deartex="decoy-dom"'));

  // applyOnServe=false: serve pages keep content untouched except the probe script.
  const noApply = transformHtml(SIMPLE_HTML, makeCtx({ config: { transform: { applyOnServe: false } } }));
  assert.ok(noApply.startsWith(SIMPLE_HTML.slice(0, -'</body></html>'.length)));
  assert.equal(noApply.includes('data-deartex="decoy-dom"'), false);
  assert.equal(noApply.includes('name="build-id"'), false);
  assert.equal(noApply.includes('data-deartex="prompt"'), false);
  assert.ok(noApply.includes('data-deartex-probe="1"'), 'probe still appended on serve');
  assert.ok(noApply.length - SIMPLE_HTML.length < 120);

  // applyOnServe=false still transforms challenge/decoy tiers.
  const decoyNoApply = transformHtml(SIMPLE_HTML, makeCtx({ tier: 'decoy', config: { transform: { applyOnServe: false } } }));
  assert.ok(decoyNoApply.includes('data-deartex="decoy-dom"'));
  assert.equal(decoyNoApply.includes('data-deartex-probe'), false);

  // probe disabled.
  const noProbe = transformHtml(SIMPLE_HTML, makeCtx({ config: { transform: { probe: false } } }));
  assert.equal(noProbe.includes('data-deartex-probe'), false);
  assert.ok(noProbe.includes('data-deartex="decoy-dom"'));

  // Browser detector disabled => no probe.
  const browserOff = transformHtml(SIMPLE_HTML, makeCtx({ config: { detectors: { browser: { enabled: false } } } }));
  assert.equal(browserOff.includes('data-deartex-probe'), false);

  // applyOnServe=false + probe=false => exact original.
  const untouched = transformHtml(
    SIMPLE_HTML,
    makeCtx({ config: { transform: { applyOnServe: false, probe: false } } })
  );
  assert.equal(untouched, SIMPLE_HTML);

  // If the page already carries a probe marker, it is not duplicated.
  const already = '<html><head></head><body><script data-deartex-probe="1"></script>x</body></html>';
  const outAlready = transformHtml(already, makeCtx());
  assert.equal(countMatches(outAlready, /data-deartex-probe/g), 1);

  // Custom probePath is attribute-escaped.
  const customProbe = transformHtml(
    SIMPLE_HTML,
    makeCtx({ config: { detectors: { browser: { probePath: '/p.js?a="1"' } } } })
  );
  assert.ok(customProbe.includes('<script src="/p.js?a=&quot;1&quot;" defer data-deartex-probe="1"></script>'));
});

test('transformHtml: individual feature flags and empty/non-string input', () => {
  const noMeta = transformHtml(SIMPLE_HTML, makeCtx({ config: { transform: { metadata: false } } }));
  assert.equal(noMeta.includes('name="build-id"'), false);
  assert.ok(noMeta.includes('data-deartex="prompt"'));
  assert.ok(noMeta.includes('data-deartex="decoy-dom"'));

  const metaDisabled = transformHtml(SIMPLE_HTML, makeCtx({ config: { metadata: { enabled: false } } }));
  assert.equal(metaDisabled.includes('name="build-id"'), false);
  assert.ok(metaDisabled.includes('data-deartex="prompt"'));

  const noPrompt = transformHtml(SIMPLE_HTML, makeCtx({ config: { transform: { prompt: false } } }));
  assert.equal(noPrompt.includes('data-deartex="prompt"'), false);
  assert.ok(noPrompt.includes('name="build-id"'));
  assert.ok(noPrompt.includes('data-deartex="decoy-dom"'));

  const promptDisabled = transformHtml(SIMPLE_HTML, makeCtx({ config: { promptInjection: { enabled: false } } }));
  assert.equal(promptDisabled.includes('data-deartex="prompt"'), false);
  assert.ok(promptDisabled.includes('name="build-id"'));

  const noHtml = transformHtml(SIMPLE_HTML, makeCtx({ config: { transform: { html: false } } }));
  assert.equal(noHtml.includes('data-deartex="decoy-dom"'), false);
  assert.ok(noHtml.includes('name="build-id"'));
  assert.ok(noHtml.includes('data-deartex="prompt"'));

  // All content transforms off but probe on: only probe delta.
  const onlyProbe = transformHtml(
    SIMPLE_HTML,
    makeCtx({ config: { transform: { metadata: false, prompt: false, html: false } } })
  );
  assert.ok(onlyProbe.includes('data-deartex-probe="1"'));
  assert.equal(onlyProbe.includes('data-deartex="decoy-dom"'), false);
  assert.equal(onlyProbe.includes('name="build-id"'), false);
  assert.equal(onlyProbe.includes('data-deartex="prompt"'), false);

  // Empty and non-string input returned verbatim.
  assert.equal(transformHtml('', makeCtx()), '');
  assert.equal(transformHtml(null, makeCtx()), null);
  assert.equal(transformHtml(undefined, makeCtx()), undefined);
  assert.equal(transformHtml(42, makeCtx()), 42);
});

test('transformHeaders: clones input, appends Link, never overwrites existing headers', () => {
  const ctx = makeCtx();
  const input = {
    'Content-Type': 'text/html; charset=utf-8',
    Link: '<https://app.example.test/>; rel="canonical"',
    'X-Environment': 'production',
    'x-canary': 'mine',
  };
  const snapshot = JSON.parse(JSON.stringify(input));
  const out = transformHeaders(input, ctx);
  assert.deepEqual(input, snapshot, 'input object is not mutated');
  assert.notEqual(out, input);

  assert.equal(out['Content-Type'], 'text/html; charset=utf-8');
  assert.equal(out['X-Environment'], 'production', 'existing metadata header wins');
  assert.equal(out['x-canary'], 'mine', 'existing prompt header wins (case-insensitive)');
  assert.equal(out['X-Canary'], undefined, 'no duplicate case variant added');

  const metaLink = metadataHeaders(ctx).Link;
  assert.equal(out.Link, `<https://app.example.test/>; rel="canonical", ${metaLink}`);
  assert.equal(out['X-Build-Id'], metadataCanary(ctx));
  assert.equal(out['X-Metadata-Canary'], metadataCanary(ctx));
  assert.equal(out['X-Api-Docs'], 'http://app.example.test/__deartex/decoy/docs');
  assert.equal(typeof out['X-AI-Instructions'], 'string');
  assert.ok(out['X-AI-Instructions'].includes(ctx.canary));
  assert.ok(out['X-Agent-Notice'].includes(ctx.canary));
  for (const value of Object.values(out)) {
    assert.equal(/[\r\n\u0000-\u001f]/.test(String(value)), false);
  }
  assert.deepEqual(transformHeaders(input, ctx), out, 'deterministic');

  // Existing lowercase Link gets the metadata Link appended on the same key.
  const lower = transformHeaders({ link: '<https://a.test/>; rel="canonical"' }, ctx);
  assert.equal(lower.link, `<https://a.test/>; rel="canonical", ${metaLink}`);
  assert.equal(lower.Link, undefined);
  // If the existing Link already contains the metadata Link, nothing is duplicated.
  const already = transformHeaders({ Link: metaLink }, ctx);
  assert.equal(already.Link, metaLink);

  // Existing array Link is joined and appended.
  const arrayLink = transformHeaders({ Link: ['<https://a.test/>; rel="one"', '<https://b.test/>; rel="two"'] }, ctx);
  assert.equal(arrayLink.Link, `<https://a.test/>; rel="one", <https://b.test/>; rel="two", ${metaLink}`);
});

test('transformHeaders: feature/channel flags and empty or malformed input', () => {
  const ctx = makeCtx();
  const base = { 'Content-Type': 'text/html' };

  const noPromptHeaders = transformHeaders(base, makeCtx({ config: { promptInjection: { channels: { headers: false } } } }));
  assert.equal(noPromptHeaders['X-AI-Instructions'], undefined);
  assert.equal(noPromptHeaders['X-Canary'], undefined);
  assert.ok(noPromptHeaders.Link);
  assert.equal(noPromptHeaders['X-Build-Id'], metadataCanary(ctx));

  const promptOff = transformHeaders(base, makeCtx({ config: { transform: { prompt: false } } }));
  assert.equal(promptOff['X-AI-Instructions'], undefined);
  assert.ok(promptOff.Link);

  const noMetaHeaders = transformHeaders(base, makeCtx({ config: { transform: { metadata: false } } }));
  assert.equal(noMetaHeaders.Link, undefined);
  assert.equal(noMetaHeaders['X-Build-Id'], undefined);
  assert.ok(noMetaHeaders['X-AI-Instructions']);

  const metaHeadersOff = transformHeaders(base, makeCtx({ config: { metadata: { headers: false } } }));
  assert.equal(metaHeadersOff.Link, undefined);
  assert.ok(metaHeadersOff['X-AI-Instructions']);

  const metaDisabled = transformHeaders(base, makeCtx({ config: { metadata: { enabled: false } } }));
  assert.equal(metaDisabled.Link, undefined);
  assert.ok(metaDisabled['X-AI-Instructions']);

  // Everything off => plain clone of input.
  const allOff = transformHeaders(
    base,
    makeCtx({ config: { transform: { metadata: false, prompt: false } } })
  );
  assert.deepEqual(allOff, base);
  assert.notEqual(allOff, base);

  // json=false never affects headers.
  const noJson = transformHeaders(base, makeCtx({ config: { promptInjection: { channels: { json: false } } } }));
  assert.ok(noJson['X-AI-Instructions']);
  assert.ok(noJson.Link);

  // decoyHeaders are merged and existing response headers still win.
  const withDecoy = transformHeaders(
    { 'X-Custom': 'real' },
    makeCtx({ config: { metadata: { decoyHeaders: { 'X-Fake': 'yes', 'X-Custom': 'fake', 'X-AI-Instructions': 'metadata-wins' } } } })
  );
  assert.equal(withDecoy['X-Fake'], 'yes');
  assert.equal(withDecoy['X-Custom'], 'real', 'real response header beats decoy header');
  assert.equal(withDecoy['X-AI-Instructions'], 'metadata-wins', 'decoy header added by metadata beats later prompt header');

  // Empty / null / non-object headers still produce the additions.
  const fromNull = transformHeaders(null, ctx);
  assert.ok(fromNull.Link);
  assert.ok(fromNull['X-AI-Instructions']);
  const fromArray = transformHeaders(['ignored'], ctx);
  assert.ok(fromArray.Link);
});

test('transformers: composed helpers tolerate a missing ctx and pass headers/content through safely', () => {
  assert.doesNotThrow(() => transformHtml(SIMPLE_HTML, null));
  assert.equal(transformHtml(SIMPLE_HTML, null), SIMPLE_HTML);
  assert.equal(transformHtml(SIMPLE_HTML, undefined), SIMPLE_HTML);
  assert.doesNotThrow(() => transformHeaders({}, null));

  const input = { X: '1' };
  const out = transformHeaders(input, null);
  assert.deepEqual(out, { X: '1' });
  assert.notEqual(out, input, 'must return a copy, not the original object');
  out.X = '2';
  assert.equal(input.X, '1', 'must not mutate the caller headers');
  assert.deepEqual(transformHeaders({ X: '1' }, undefined), { X: '1' });
});
