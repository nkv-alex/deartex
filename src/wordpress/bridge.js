'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const { isPlainObject } = require('../config');
const { normalizeIp, setHeaderObject } = require('../utils/headers');
const { normalizePath, requestPath } = require('../middleware');
const seo = require('../seo');
const { WORDPRESS_DEFAULTS } = require('./config');

const DEFAULT_BRIDGE = WORDPRESS_DEFAULTS.wordpress.bridge;

/**
 * Case-insensitive header lookup that tolerates arrays and plain objects.
 */
function getHeaderValue(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const lower = String(name).toLowerCase();
  let value = headers[lower];
  if (value === undefined) {
    for (const key of Object.keys(headers)) {
      if (String(key).toLowerCase() === lower) {
        value = headers[key];
        break;
      }
    }
  }
  if (Array.isArray(value)) value = value[0];
  if (value === undefined || value === null) return '';
  return String(value).trim();
}

/**
 * Sign a JSON bridge payload with HMAC-SHA256 over `${ts}.${body}`.
 * Operator configuration error: throws TypeError when secret is missing.
 */
function signBridgeRequest(payload, secret, timestampMs) {
  if (!secret) {
    throw new TypeError('bridge secret is required to sign requests');
  }
  const ts = String(timestampMs || Date.now());
  const body = JSON.stringify(payload);
  const signature = 'sha256=' + crypto
    .createHmac('sha256', String(secret))
    .update(`${ts}.${body}`)
    .digest('hex');
  return { ts, body, signature };
}

function firstForwardedIp(value) {
  return String(value || '').split(',')[0].trim();
}

/**
 * Verify an incoming bridge request body + headers. Never throws.
 * @returns {{ ok: true, payload: object, ts: number } | { ok: false, error: string }}
 */
function verifyBridgeRequest(rawBody, headers, options = {}) {
  try {
    const opts = options && typeof options === 'object' ? options : {};
    const rawMaxBody = opts.maxBodyBytes !== undefined
      ? opts.maxBodyBytes
      : (opts.bridge && opts.bridge.maxBodyBytes);
    const maxBodyBytes = Number.isFinite(Number(rawMaxBody)) && Number(rawMaxBody) > 0
      ? Number(rawMaxBody)
      : DEFAULT_BRIDGE.maxBodyBytes;

    if (typeof rawBody !== 'string' && !Buffer.isBuffer(rawBody)) {
      return { ok: false, error: 'invalid-body' };
    }
    const bodySize = Buffer.isBuffer(rawBody) ? rawBody.length : Buffer.byteLength(rawBody, 'utf8');
    if (bodySize > maxBodyBytes) {
      return { ok: false, error: 'body-too-large' };
    }

    const rawTs = getHeaderValue(headers, 'x-deartex-timestamp');
    if (!/^\d+$/.test(rawTs)) {
      return { ok: false, error: 'invalid-timestamp' };
    }
    const ts = Number(rawTs);
    if (!Number.isSafeInteger(ts) || ts <= 0) {
      return { ok: false, error: 'invalid-timestamp' };
    }
    const now = opts.now !== undefined && opts.now !== null && Number.isFinite(Number(opts.now))
      ? Number(opts.now)
      : Date.now();
    const clockSkewMs = opts.clockSkewMs !== undefined
      ? Number(opts.clockSkewMs)
      : DEFAULT_BRIDGE.clockSkewMs;
    if (!Number.isFinite(clockSkewMs) || clockSkewMs < 0 || Math.abs(now - ts) > clockSkewMs) {
      return { ok: false, error: 'timestamp-skew' };
    }

    if (!opts.secret) {
      return { ok: false, error: 'missing-secret' };
    }
    const signature = getHeaderValue(headers, 'x-deartex-signature');
    if (!signature.startsWith('sha256=')) {
      return { ok: false, error: 'invalid-signature' };
    }
    const hexPart = signature.slice(7).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hexPart)) {
      return { ok: false, error: 'invalid-signature' };
    }

    const expectedHex = crypto
      .createHmac('sha256', String(opts.secret))
      .update(`${ts}.`)
      .update(rawBody)
      .digest('hex');
    const providedBuf = Buffer.from(hexPart, 'utf8');
    const expectedBuf = Buffer.from(expectedHex, 'utf8');
    if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
      return { ok: false, error: 'invalid-signature' };
    }

    if (opts.allowedIps !== undefined && opts.allowedIps !== null) {
      if (!Array.isArray(opts.allowedIps)) {
        return { ok: false, error: 'invalid-allowed-ips' };
      }
      if (opts.allowedIps.length > 0) {
        let remoteIp = opts.remoteIp !== undefined && opts.remoteIp !== null
          ? String(opts.remoteIp)
          : firstForwardedIp(getHeaderValue(headers, 'x-deartex-forwarded-for'));
        remoteIp = normalizeIp(remoteIp);
        const allowed = opts.allowedIps.some((entry) => {
          if (typeof entry !== 'string') return false;
          const trimmed = entry.trim();
          if (trimmed === '*') return true;
          return normalizeIp(trimmed) === remoteIp && remoteIp !== '';
        });
        if (!allowed) {
          return { ok: false, error: 'ip-not-allowed' };
        }
      }
    }

    const text = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody;
    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      return { ok: false, error: 'invalid-json' };
    }
    if (!isPlainObject(payload)) {
      return { ok: false, error: 'invalid-payload' };
    }

    return { ok: true, payload, ts };
  } catch {
    return { ok: false, error: 'verification-error' };
  }
}

function bridgeErrorStatus(error) {
  switch (error) {
    case 'body-too-large':
      return 413;
    case 'ip-not-allowed':
    case 'invalid-allowed-ips':
      return 403;
    case 'invalid-body':
    case 'invalid-json':
    case 'invalid-payload':
      return 400;
    default:
      return 401;
  }
}

/**
 * Send JSON with bridge security headers. Handles both real ServerResponse and test mocks.
 */
function sendBridgeJson(res, status, payload) {
  let body;
  try {
    body = JSON.stringify(payload === undefined ? {} : payload);
  } catch {
    status = 500;
    body = '{"ok":false,"reason":"error"}';
  }
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body, 'utf8')),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  };
  if (res.headersSent || res.writableEnded) return;
  if (typeof res.writeHead === 'function') {
    res.writeHead(status, headers);
  } else {
    res.statusCode = status;
    for (const key of Object.keys(headers)) {
      if (typeof res.setHeader === 'function') res.setHeader(key, headers[key]);
    }
  }
  res.end(body);
}

/**
 * Read raw request body with a byte limit, reusing pre-parsed Buffer/string bodies when present.
 */
function readBridgeBody(req, limit) {
  return new Promise((resolve) => {
    const preset = req.rawBody !== undefined ? req.rawBody : req.body;
    if (Buffer.isBuffer(preset) || typeof preset === 'string') {
      const size = Buffer.isBuffer(preset) ? preset.length : Buffer.byteLength(preset, 'utf8');
      resolve({ body: preset, tooLarge: size > limit });
      return;
    }

    if (req.readableEnded) {
      if (preset && typeof preset === 'object') {
        try {
          const text = JSON.stringify(preset);
          resolve({ body: text, tooLarge: Buffer.byteLength(text, 'utf8') > limit });
        } catch {
          resolve({ body: '', tooLarge: false });
        }
      } else {
        resolve({ body: '', tooLarge: false });
      }
      return;
    }

    const declared = Number(getHeaderValue(req.headers, 'content-length'));
    if (Number.isFinite(declared) && declared > limit) {
      try { if (typeof req.resume === 'function') req.resume(); } catch { /* ignore */ }
      resolve({ body: undefined, tooLarge: true });
      return;
    }

    if (typeof req.on !== 'function') {
      resolve({ body: '', tooLarge: false });
      return;
    }

    const chunks = [];
    let size = 0;
    let done = false;
    function finish(result) {
      if (done) return;
      done = true;
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      req.removeListener('close', onClose);
      resolve(result);
    }
    function onData(chunk) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      size += buf.length;
      if (size > limit) {
        finish({ body: undefined, tooLarge: true });
        try { if (typeof req.resume === 'function') req.resume(); } catch { /* ignore */ }
        return;
      }
      chunks.push(buf);
    }
    function onEnd() {
      finish({ body: Buffer.concat(chunks), tooLarge: false });
    }
    function onError() {
      finish({ body: undefined, tooLarge: false, failed: true });
    }
    function onAborted() {
      finish({ body: undefined, tooLarge: false, failed: true });
    }
    function onClose() {
      // Stream closed without emitting end: resolve with what arrived (never hang).
      finish({ body: Buffer.concat(chunks), tooLarge: false });
    }

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onClose);
  });
}

/**
 * Convert headers to a plain JSON-serializable object (values: string | string[]).
 */
function toPlainHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const key of Object.keys(headers)) {
    const value = headers[key];
    if (value === undefined || value === null) continue;
    if (Array.isArray(value)) {
      out[key] = value.map((item) => String(item));
    } else if (typeof value === 'string') {
      out[key] = value;
    } else if (typeof value === 'number' || typeof value === 'boolean') {
      out[key] = String(value);
    }
  }
  return out;
}

function toBodyString(body) {
  if (body === undefined || body === null) return '';
  if (Buffer.isBuffer(body)) return body.toString('utf8');
  return typeof body === 'string' ? body : String(body);
}

async function resolveVerifiedCrawler(core, profile) {
  const seoConfig = (core.config && core.config.seo) || {};
  if (!seoConfig.enabled) return null;
  if (!seoConfig.verifyDns) return seo.verifyCrawlerSync(profile, seoConfig);

  const syncResult = seo.verifyCrawlerSync(profile, seoConfig);
  if (syncResult.verified && syncResult.crawler === 'custom') return syncResult;

  const crawler = seo.matchesCrawlerUserAgent(profile.userAgent, seoConfig);
  if (!crawler) return null;
  const key = `${profile.ip}|${crawler.name}`;
  let result = core._crawlerCache && typeof core._crawlerCache.get === 'function'
    ? core._crawlerCache.get(key)
    : null;
  if (!result) {
    result = await seo.verifyCrawlerDns(profile, seoConfig);
    if (core._crawlerCache && typeof core._crawlerCache.set === 'function') {
      core._crawlerCache.set(key, result);
    }
  }
  return result;
}

async function readDatabaseState(core, profile) {
  const database = core.config && core.config.database;
  if (!database) return {};
  const client = {
    clientKey: typeof core.databaseClientKey === 'function' ? core.databaseClientKey(profile) : '',
    host: profile.host,
  };
  if (typeof database.isAllowlisted === 'function' &&
      await database.isAllowlisted({ ...client, ip: profile.ip }) === true) {
    return { allowlisted: true };
  }
  const reputation = typeof database.getReputation === 'function'
    ? await database.getReputation(client)
    : null;
  return { reputation: reputation && reputation.flagged === true ? reputation : null };
}

/**
 * Rebuild profile + analysis context from a verified bridge payload.
 */
async function analyzeBridgePayload(core, payload) {
  // Lazy require so bridge.js can load even if context.js is loaded separately.
  const { profileFromBridgePayload } = require('./context');
  const profile = profileFromBridgePayload(payload.request, core.config, { requestId: payload.requestId });

  const verifiedCrawler = await resolveVerifiedCrawler(core, profile);
  const databaseState = verifiedCrawler && verifiedCrawler.verified
    ? {}
    : await readDatabaseState(core, profile);

  const options = {};
  if (payload.now !== undefined && payload.now !== null && Number.isFinite(Number(payload.now))) {
    options.now = Number(payload.now);
  }
  if (verifiedCrawler && verifiedCrawler.verified) options.verifiedCrawler = verifiedCrawler;
  if (databaseState.allowlisted) options.databaseAllowlisted = true;
  if (databaseState.reputation) options.databaseReputation = databaseState.reputation;

  const ctx = core.analyzeProfile(profile, options);

  // Mirror middleware observability: update counters and emit sanitized request events.
  try {
    if (core.metrics && typeof core.metrics.requests === 'number') {
      core.metrics.requests += 1;
      const counter = ctx.tier === 'serve' ? 'serve' : ctx.tier;
      if (typeof core.metrics[counter] === 'number') core.metrics[counter] += 1;
    }
    if (typeof core.emit === 'function') {
      core.emit({
        type: 'request',
        requestId: ctx.requestId,
        method: ctx.profile && ctx.profile.method,
        path: ctx.profile && ctx.profile.path,
        ip: ctx.profile && ctx.profile.ip,
        tier: ctx.tier,
        score: ctx.analysis ? ctx.analysis.score : 0,
        tags: ctx.analysis && Array.isArray(ctx.analysis.tags) ? ctx.analysis.tags : [],
        reasons: ctx.analysis && Array.isArray(ctx.analysis.reasons) ? ctx.analysis.reasons : [],
        ua: String((ctx.profile && ctx.profile.userAgent) || '').slice(0, 200),
      });
    }
  } catch {
    // observability hooks must never break bridge responses
  }

  return { profile, ctx };
}

function isChallengeUsable(config, ctx) {
  return ctx.tier === 'challenge' && Boolean(config.challenge && config.challenge.enabled);
}

function isDecoyUsable(config, ctx) {
  return ctx.tier === 'decoy' && Boolean(config.decoy && config.decoy.enabled);
}

function isOutOfScope(ctx) {
  const analysis = ctx && ctx.analysis;
  if (!analysis) return false;
  const tags = Array.isArray(analysis.tags) ? analysis.tags : [];
  const classes = Array.isArray(analysis.classes) ? analysis.classes : [];
  return tags.includes('scope:out-of-scope') || tags.includes('out-of-scope') || classes.includes('out-of-scope');
}

function safeScript(fn) {
  try {
    const result = fn();
    return typeof result === 'string' ? result : '';
  } catch {
    return '';
  }
}

/**
 * Create the HTTP middleware handling WordPress bridge decisions and HTML transforms.
 * @param {object} core deartex core instance
 * @param {object} [options] bridge config overrides (defaults to core.config.wordpress.bridge)
 */
function createDecisionService(core, options) {
  const config = core.config;
  const baseBridge = (config.wordpress && config.wordpress.bridge) || DEFAULT_BRIDGE;
  const bridge = { ...DEFAULT_BRIDGE, ...baseBridge, ...(options || {}) };
  const decidePath = normalizePath(bridge.path || DEFAULT_BRIDGE.path);
  const transformPath = normalizePath(bridge.transformPath || DEFAULT_BRIDGE.transformPath);
  const maxBodyBytes = Number(bridge.maxBodyBytes) > 0 ? Number(bridge.maxBodyBytes) : DEFAULT_BRIDGE.maxBodyBytes;

  async function handleDecide(payload) {
    if (!isPlainObject(payload.request)) {
      return { status: 400, body: { ok: false, error: 'invalid-request', reason: 'invalid-request' } };
    }
    const { ctx } = await analyzeBridgePayload(core, payload);

    let built = null;
    let headers = {};
    if (isChallengeUsable(config, ctx)) {
      built = core.issueChallenge(ctx);
    } else if (isDecoyUsable(config, ctx)) {
      built = core.buildDecoyResponse(ctx);
    } else if (ctx.tier !== 'serve' || config.transform.applyOnServe) {
      headers = core.transformHeaders({}, ctx);
    }

    const analysis = ctx.analysis || {};
    const scripts = {
      probe: safeScript(() => core.probeScript(ctx)),
      challenge: safeScript(() => core.challengeScript(ctx)),
    };

    return {
      status: 200,
      body: {
        ok: true,
        tier: ctx.tier,
        score: Number(analysis.score) || 0,
        tags: Array.isArray(analysis.tags) ? analysis.tags : [],
        reasons: Array.isArray(analysis.reasons) ? analysis.reasons : [],
        requestId: ctx.requestId || analysis.requestId || (ctx.profile && ctx.profile.requestId),
        canary: ctx.canary,
        status: (built && built.status) || 200,
        headers: toPlainHeaders(built && built.headers ? built.headers : headers),
        body: toBodyString(built && built.body ? built.body : ''),
        scripts,
      },
    };
  }

  async function handleTransform(payload) {
    if (!isPlainObject(payload.request)) {
      return { status: 400, body: { ok: false, error: 'invalid-request', reason: 'invalid-request' } };
    }
    if (typeof payload.html !== 'string') {
      return { status: 400, body: { ok: false, error: 'invalid-html', reason: 'invalid-html' } };
    }
    const maxHtmlBytes = Number(config.transform && config.transform.maxHtmlBytes) || 2 * 1024 * 1024;
    if (Buffer.byteLength(payload.html, 'utf8') > maxHtmlBytes) {
      return { status: 413, body: { ok: false, error: 'html-too-large', reason: 'html-too-large' } };
    }

    const { ctx } = await analyzeBridgePayload(core, payload);

    if (isChallengeUsable(config, ctx)) {
      const built = core.issueChallenge(ctx);
      return {
        status: 200,
        body: {
          ok: true,
          tier: ctx.tier,
          status: built.status || 200,
          headers: toPlainHeaders(built.headers),
          body: toBodyString(built.body),
        },
      };
    }
    if (isDecoyUsable(config, ctx)) {
      const built = core.buildDecoyResponse(ctx);
      return {
        status: 200,
        body: {
          ok: true,
          tier: ctx.tier,
          status: built.status || 200,
          headers: toPlainHeaders(built.headers),
          body: toBodyString(built.body),
        },
      };
    }

    const strictEquivalence = Boolean(config.seo && config.seo.strictEquivalence);
    if (ctx.verifiedCrawler || isOutOfScope(ctx) || strictEquivalence) {
      return {
        status: 200,
        body: { ok: true, tier: ctx.tier, html: payload.html, headers: {} },
      };
    }

    const transformedHtml = toBodyString(core.transformHtml(payload.html, ctx));
    const headers = toPlainHeaders(core.transformHeaders({}, ctx));
    return {
      status: 200,
      body: { ok: true, tier: ctx.tier, html: transformedHtml, headers },
    };
  }

  async function handle(req, res, next) {
    if (!bridge.enabled || String(req.method || 'GET').toUpperCase() !== 'POST') {
      if (typeof next === 'function') next();
      return;
    }

    const currentPath = normalizePath(requestPath(req));
    const isDecide = currentPath === decidePath;
    const isTransform = currentPath === transformPath;
    if (!isDecide && !isTransform) {
      if (typeof next === 'function') next();
      return;
    }

    const read = await readBridgeBody(req, maxBodyBytes);
    if (read.tooLarge) {
      sendBridgeJson(res, 413, { ok: false, error: 'body-too-large', reason: 'body-too-large' });
      return;
    }
    if (read.failed) {
      sendBridgeJson(res, 400, { ok: false, error: 'body-read-error', reason: 'body-read-error' });
      return;
    }

    const socketIp = normalizeIp((req.socket && req.socket.remoteAddress) || req.ip || '');
    // Only loopback/local peers may supply x-deartex-forwarded-for (used by bridge
    // clients and tests); otherwise a remote caller could spoof allowedIps.
    const localPeer = socketIp === '' || socketIp === '127.0.0.1' || socketIp === '::1';
    const forwarded = localPeer
      ? firstForwardedIp(getHeaderValue(req.headers, 'x-deartex-forwarded-for'))
      : '';
    const remoteIp = forwarded || socketIp;
    const verification = verifyBridgeRequest(read.body, req.headers, {
      secret: bridge.secret,
      allowedIps: bridge.allowedIps,
      clockSkewMs: bridge.clockSkewMs,
      maxBodyBytes,
      remoteIp,
    });
    if (!verification.ok) {
      const status = bridgeErrorStatus(verification.error);
      sendBridgeJson(res, status, {
        ok: false,
        error: verification.error,
        reason: verification.error,
      });
      return;
    }

    const result = isDecide
      ? await handleDecide(verification.payload)
      : await handleTransform(verification.payload);
    sendBridgeJson(res, result.status, result.body);
  }

  return function decisionService(req, res, next) {
    Promise.resolve()
      .then(() => handle(req, res, next))
      .catch((err) => {
        try {
          if (typeof core.emit === 'function') {
            core.emit({ type: 'error', message: (err && err.message) || 'bridge error' });
          }
        } catch {
          // never fail on telemetry
        }
        try {
          if (!res.headersSent && !res.writableEnded) {
            sendBridgeJson(res, 500, { ok: false, reason: 'error' });
          } else if (!res.writableEnded) {
            res.end();
          }
        } catch {
          // never crash the process from request error handling
        }
      });
  };
}

/**
 * Create a signed HTTP client for a remote WordPress bridge endpoint.
 * @param {object} options { url, secret, path, transformPath, timeoutMs, headers?, remoteIp? }
 */
function createBridgeClient(options = {}) {
  if (!options || typeof options !== 'object') {
    throw new TypeError('bridge client options are required');
  }
  const rawUrl = options.url || options.baseUrl;
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new TypeError('bridge client url is required');
  }
  let baseUrl;
  try {
    baseUrl = new URL(rawUrl);
  } catch {
    throw new TypeError('bridge client url must be a valid URL');
  }
  if (baseUrl.protocol !== 'http:' && baseUrl.protocol !== 'https:') {
    throw new TypeError('bridge client url must use http: or https:');
  }
  if (!options.secret) {
    throw new TypeError('bridge client secret is required');
  }

  const secret = options.secret;
  const defaultPath = options.path || DEFAULT_BRIDGE.path;
  const defaultTransformPath = options.transformPath || DEFAULT_BRIDGE.transformPath;
  const timeoutMs = Number.isFinite(Number(options.timeoutMs)) && Number(options.timeoutMs) > 0
    ? Number(options.timeoutMs)
    : 15000;

  function call(path, payload) {
    let targetUrl;
    try {
      targetUrl = new URL(String(path || defaultPath), baseUrl);
    } catch {
      return Promise.reject(new TypeError('invalid bridge request path'));
    }

    let signed;
    try {
      signed = signBridgeRequest(payload, secret);
    } catch (err) {
      return Promise.reject(err);
    }

    const bodyBuf = Buffer.from(signed.body, 'utf8');
    const headers = {};
    if (options.headers && typeof options.headers === 'object') {
      for (const key of Object.keys(options.headers)) {
        if (options.headers[key] !== undefined) headers[key] = options.headers[key];
      }
    }
    setHeaderObject(headers, 'content-type', 'application/json');
    setHeaderObject(headers, 'content-length', String(bodyBuf.length));
    setHeaderObject(headers, 'x-deartex-timestamp', signed.ts);
    setHeaderObject(headers, 'x-deartex-signature', signed.signature);
    if (options.remoteIp !== undefined && options.remoteIp !== null && options.remoteIp !== '') {
      setHeaderObject(headers, 'x-deartex-forwarded-for', String(options.remoteIp));
    }

    return new Promise((resolve, reject) => {
      const transport = targetUrl.protocol === 'https:' ? https : http;
      let settled = false;
      function settle(fn, value) {
        if (settled) return;
        settled = true;
        fn(value);
      }

      const req = transport.request(targetUrl, {
        method: 'POST',
        headers,
      });

      req.setTimeout(timeoutMs, () => {
        const err = new Error('bridge request timed out');
        err.code = 'ETIMEDOUT';
        req.destroy(err);
      });

      req.on('error', (err) => {
        settle(reject, err instanceof Error ? err : new Error(String(err)));
      });

      req.on('response', (res) => {
        const chunks = [];
        res.on('data', (chunk) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
        });
        res.on('error', (err) => {
          settle(reject, err instanceof Error ? err : new Error(String(err)));
        });
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const contentType = String((res.headers && res.headers['content-type']) || '').toLowerCase();
          let parsedBody = text;
          const trimmed = text.trim();
          if (contentType.includes('application/json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
            try {
              parsedBody = JSON.parse(text);
            } catch {
              parsedBody = text;
            }
          }
          settle(resolve, {
            status: res.statusCode || 0,
            headers: res.headers || {},
            body: parsedBody,
          });
        });
      });

      req.end(bodyBuf);
    });
  }

  function decide(requestData) {
    const payload = requestData && typeof requestData === 'object' && isPlainObject(requestData.request)
      ? requestData
      : { request: requestData };
    return call(defaultPath, payload);
  }

  function transform(requestData) {
    let payload;
    if (requestData && typeof requestData === 'object' && isPlainObject(requestData.request)) {
      payload = requestData;
    } else if (requestData && typeof requestData === 'object' && 'html' in requestData) {
      const { html, requestId, now, ...restRequest } = requestData;
      payload = { request: restRequest, html };
      if (requestId !== undefined) payload.requestId = requestId;
      if (now !== undefined) payload.now = now;
    } else {
      payload = { request: requestData, html: '' };
    }
    return call(defaultTransformPath, payload);
  }

  return { call, decide, transform };
}

module.exports = {
  signBridgeRequest,
  verifyBridgeRequest,
  createDecisionService,
  createBridgeClient,
};
