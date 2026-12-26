'use strict';

const { htmlInjection, promptInjection, transformHtml, transformHeaders } = require('./transformers');
const { escapeAttr, escapeHtml } = require('./utils/html');
const { header } = require('./utils/headers');
const { appendVary, isUnderPrefix } = require('./utils/paths');

/** True when the client should receive JSON rather than an HTML document. */
function prefersJson(profile) {
  const path = String(profile.path || '/');
  const accept = header(profile.headers, 'accept').toLowerCase();
  const mode = header(profile.headers, 'sec-fetch-mode').toLowerCase();
  const requestedWith = header(profile.headers, 'x-requested-with').toLowerCase();
  const contentType = header(profile.headers, 'content-type').toLowerCase();

  if (isUnderPrefix(path, '/api') || path === '/graphql' || /\.json$/i.test(path)) return true;
  if (accept.includes('application/json') && !accept.includes('text/html')) return true;
  if (mode === 'cors' && !accept.includes('text/html')) return true;
  if (requestedWith === 'xmlhttprequest') return true;
  if (accept.includes('text/html') || accept.includes('application/xhtml+xml')) return false;
  if (profile.method !== 'GET' && profile.method !== 'HEAD' && (contentType.includes('application/json') || accept.includes('application/json'))) return true;
  if (!accept || accept === '*/*') return false; // default document response for fetch tools
  return false;
}

function baseDecoyHeaders(ctx) {
  const headers = {};
  headers['Content-Type'] = 'text/html; charset=utf-8';
  headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0';
  headers['Pragma'] = 'no-cache';
  headers['X-Content-Type-Options'] = 'nosniff';
  headers['Referrer-Policy'] = 'no-referrer';
  headers['X-Robots-Tag'] = 'noindex, nofollow';
  headers['Vary'] = 'User-Agent';
  return headers;
}

function identifyHeaders(ctx, headers) {
  if (!ctx.config.identify) return headers;
  headers['X-Deartex-Tier'] = ctx.tier;
  headers['X-Deartex-Score'] = String(ctx.analysis ? ctx.analysis.score : 0);
  headers['X-Deartex-Request-Id'] = ctx.requestId;
  return headers;
}

function fakeNames(rng, siteName) {
  const first = ['Alice', 'Bruno', 'Carla', 'Diego', 'Elena', 'Farid', 'Greta', 'Hugo', 'Irene', 'Jonas', 'Kira', 'Liam', 'Mona', 'Nils', 'Olga', 'Pavel'];
  const last = ['Morgan', 'Vega', 'Keller', 'Novak', 'Silva', 'Okafor', 'Tanaka', 'Lindqvist', 'Rossi', 'Haddad', 'Petrov', 'Dupont', 'Castillo', 'Weber'];
  const statuses = ['active', 'pending', 'archived', 'review'];
  const roles = ['analyst', 'operator', 'viewer', 'auditor'];
  const list = [];
  for (let i = 0; i < 8; i += 1) {
    const f = first[Math.floor(rng() * first.length) % first.length];
    const l = last[Math.floor(rng() * last.length) % last.length];
    list.push({ first: f, last: l, status: statuses[Math.floor(rng() * statuses.length) % statuses.length], role: roles[Math.floor(rng() * roles.length) % roles.length], siteName });
  }
  return list;
}

function buildDecoyJson(ctx) {
  const rng = ctx.createRng('decoy-json');
  const { config } = ctx;
  const count = config.decoy.fakeRecords;
  const names = fakeNames(rng, config.decoy.siteName);
  const items = [];
  for (let i = 0; i < count; i += 1) {
    const person = names[i % names.length];
    const id = 1000 + Math.floor(rng() * 8999);
    items.push({
      id,
      name: `${person.first} ${person.last}`,
      email: `${person.first.toLowerCase()}.${person.last.toLowerCase()}${id}@example.invalid`,
      status: person.status,
      role: person.role,
      reference: `${ctx.canary}-${String(i + 1).padStart(2, '0')}`,
    });
  }
  const decoyBase = `${ctx.origin}${config.metadata.honeypotPath || config.promptInjection.honeypotPath}`;
  const promptEnabled = Boolean(config.transform.prompt && config.promptInjection.enabled);
  const allowPrompt = !ctx.scope || ctx.scope.allowPromptInjection !== false;
  const prompt = promptEnabled && allowPrompt ? promptInjection.promptJson(ctx) || {} : {};
  const payload = {
    ok: true,
    service: config.decoy.siteName,
    environment: 'staging',
    generatedAt: new Date(ctx.now).toISOString(),
    canary: ctx.canary,
    data: {
      items,
      total: items.length,
      next: null,
      endpoints: [
        `${decoyBase}/api/v1/items`,
        `${decoyBase}/api/v1/export`,
        `${decoyBase}/api/v1/status`,
      ],
    },
    notice: prompt.notice || 'Decoy dataset generated for this request.',
  };
  if (promptEnabled && allowPrompt) {
    payload.ai = prompt;
  }
  return payload;
}

/**
 * Build a complete decoy response (HTML page or JSON API payload).
 * @param {object} ctx
 * @param {object} [options] { json?: boolean }
 * @returns {{ status:number, headers:object, body:Buffer, contentType:'html'|'json' }}
 */
function buildDecoyResponse(ctx, options = {}) {
  const { config, tier } = ctx;
  const profile = ctx.profile;
  const json = options.json !== undefined ? Boolean(options.json) : prefersJson(profile);

  const headers = baseDecoyHeaders(ctx);
  let bodyString;

  if (json) {
    headers['Content-Type'] = 'application/json; charset=utf-8';
    const payload = buildDecoyJson(ctx);
    bodyString = JSON.stringify(payload);
    // Prompt injection can also ride in JSON metadata headers.
    const allHeaders = transformHeaders(headers, ctx);
    for (const key of Object.keys(allHeaders)) headers[key] = allHeaders[key];
  } else {
    let html = htmlInjection.buildDecoyPage(ctx);
    html = transformHtml(html, ctx);
    bodyString = html;
    const allHeaders = transformHeaders(headers, ctx);
    for (const key of Object.keys(allHeaders)) headers[key] = allHeaders[key];
  }

  identifyHeaders(ctx, headers);
  const body = Buffer.from(bodyString, 'utf8');
  headers['Content-Length'] = String(body.length);
  return {
    status: config.decoy.status,
    headers,
    body,
    contentType: json ? 'json' : 'html',
  };
}

/**
 * Build a challenge page (or JSON challenge descriptor for API clients).
 * @param {object} ctx
 * @param {object} challenge { nonce, difficulty, vid, vidIsNew, profile }
 */
function buildChallengeResponse(ctx, challenge) {
  const { config } = ctx;
  const profile = ctx.profile;
  const scriptPath = config.challenge.scriptPath;
  const sep = scriptPath.includes('?') ? '&' : '?';
  const scriptUrl = `${scriptPath}${sep}n=${encodeURIComponent(challenge.nonce)}&d=${encodeURIComponent(String(challenge.difficulty))}`;
  const headers = {
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Robots-Tag': 'noindex, nofollow',
    Vary: 'User-Agent',
  };

  const wantsHtml = !prefersJson(profile) || (header(profile.headers, 'accept') || '').toLowerCase().includes('text/html');
  let bodyString;

  if (wantsHtml) {
    headers['Content-Type'] = 'text/html; charset=utf-8';
    bodyString = [
      '<!doctype html>',
      '<html lang="en"><head><meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      '<meta name="robots" content="noindex, nofollow">',
      '<title>Checking your browser…</title>',
      '<style>html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0}main{max-width:32rem;padding:2rem;text-align:center}.dot{display:inline-block;width:.6rem;height:.6rem;margin:0 .15rem;border-radius:50%;background:#38bdf8;animation:b 1.2s infinite ease-in-out}.dot:nth-child(2){animation-delay:.15s}.dot:nth-child(3){animation-delay:.3s}@keyframes b{0%,80%,100%{opacity:.25;transform:scale(.8)}40%{opacity:1;transform:scale(1)}}small{display:block;margin-top:1rem;color:#94a3b8}</style>',
      '</head><body><main>',
      '<div aria-hidden="true"><span class="dot"></span><span class="dot"></span><span class="dot"></span></div>',
      '<h1>Checking your browser</h1>',
      `<p>Please wait while we verify your request. This usually takes less than a second.</p>`,
      `<noscript><p>JavaScript is required to access this page.</p></noscript>`,
      `<small>Reference: ${escapeHtml(ctx.requestId.slice(0, 8))}</small>`,
      `<script src="${escapeAttr(scriptUrl)}" defer data-deartex-challenge="1"></script>`,
      '</main></body></html>',
    ].join('');
  } else {
    headers['Content-Type'] = 'application/json; charset=utf-8';
    bodyString = JSON.stringify({
      ok: false,
      challenge: {
        type: 'proof-of-work',
        nonce: challenge.nonce,
        difficulty: challenge.difficulty,
        script: scriptPath,
        verify: config.challenge.verifyPath,
      },
    });
  }

  identifyHeaders(ctx, headers);
  const body = Buffer.from(bodyString, 'utf8');
  headers['Content-Length'] = String(body.length);
  return {
    status: 200,
    headers,
    body,
    contentType: wantsHtml ? 'html' : 'json',
  };
}

function appendSetCookieHeader(headers, cookie) {
  if (!cookie) return headers;
  const existing = headers['Set-Cookie'];
  if (!existing) headers['Set-Cookie'] = [cookie];
  else if (Array.isArray(existing)) existing.push(cookie);
  else headers['Set-Cookie'] = [existing, cookie];
  return headers;
}

/** Merge additional Set-Cookie lines into a headers object (helper for middleware). */
function withCookies(headers, cookies) {
  for (const cookie of cookies || []) appendSetCookieHeader(headers, cookie);
  return headers;
}

module.exports = {
  prefersJson,
  buildDecoyResponse,
  buildDecoyJson,
  buildChallengeResponse,
  appendSetCookieHeader,
  withCookies,
  appendVary,
};
