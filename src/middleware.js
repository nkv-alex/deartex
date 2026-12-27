'use strict';

const zlib = require('node:zlib');
const { isHtmlContentType, header, serializeCookie } = require('./utils/headers');
const { stripQuery, isUnderPrefix, pathMatches, appendVary } = require('./utils/paths');
const seo = require('./seo');
const { evaluatePrivacy } = require('./privacy');

const INTERNAL_BODY_LIMIT = 64 * 1024;

function normalizePath(path) {
  let value = String(path || '/');
  if (value.length > 1 && value.endsWith('/')) value = value.slice(0, -1);
  return value;
}

function requestPath(req) {
  const raw = String(req.url || req.originalUrl || '/');
  if (/^https?:\/\//i.test(raw)) {
    try {
      return new URL(raw).pathname || '/';
    } catch {
      return '/';
    }
  }
  return stripQuery(raw);
}

function isSafeVid(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(value);
}

function appendCookieHeader(existing, cookie) {
  if (!existing) return cookie;
  if (Array.isArray(existing)) return existing.concat(cookie);
  return [String(existing), cookie];
}

function readBody(req, limit = INTERNAL_BODY_LIMIT) {
  return new Promise((resolve) => {
    if (req.body !== undefined) {
      resolve(req.body);
      return;
    }
    if (req.readableEnded) {
      resolve(undefined);
      return;
    }
    const chunks = [];
    let size = 0;
    let done = false;
    function finish(value) {
      if (done) return;
      done = true;
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      resolve(value);
    }
    function onData(chunk) {
      size += chunk.length;
      if (size > limit) {
        finish(undefined);
        return;
      }
      chunks.push(chunk);
    }
    function onEnd() {
      finish(Buffer.concat(chunks));
    }
    function onError() {
      finish(undefined);
    }
    function onAborted() {
      finish(undefined);
    }
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
  });
}

function parseBodyObject(req, body) {
  if (body === undefined || body === null) return null;
  if (Buffer.isBuffer(body) || typeof body === 'string') {
    const text = Buffer.isBuffer(body) ? body.toString('utf8') : body;
    const trimmed = text.trim();
    if (!trimmed) return null;
    try {
      return JSON.parse(trimmed);
    } catch {
      // fall through to urlencoded
    }
    const contentType = String(header(req.headers || {}, 'content-type') || '').toLowerCase();
    if (contentType.includes('application/x-www-form-urlencoded') || /^[A-Za-z0-9_%.[\]-]+=/.test(trimmed)) {
      try {
        return Object.fromEntries(new URLSearchParams(trimmed).entries());
      } catch {
        return null;
      }
    }
    return null;
  }
  if (typeof body === 'object') return body;
  return null;
}

function sendJson(res, method, status, payload, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(payload === undefined ? {} : payload), 'utf8');
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(body.length),
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  };
  res.writeHead(status, headers);
  if (method === 'HEAD') res.end();
  else res.end(body);
}

function sendScript(res, method, script) {
  const body = Buffer.from(script, 'utf8');
  res.writeHead(200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Content-Length': String(body.length),
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'X-Content-Type-Options': 'nosniff',
    Vary: 'User-Agent',
  });
  if (method === 'HEAD') res.end();
  else res.end(body);
}

function sendBuilt(res, method, built) {
  res.writeHead(built.status || 200, built.headers || {});
  if (method === 'HEAD') res.end();
  else res.end(built.body);
}

function consentRequestAllowed(req, profile) {
  const headers = req && req.headers || {};
  const fetchSite = String(headers['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite === 'cross-site') return false;
  const origin = String(headers.origin || '').trim();
  if (!origin) return true;
  try {
    const url = new URL(origin);
    return url.host.toLowerCase() === String(profile.host || '').toLowerCase() &&
      url.protocol === `${profile.proto}:`;
  } catch {
    return false;
  }
}

function decodeBody(buffer, encodingHeader) {
  const encoding = String(encodingHeader || '').toLowerCase().trim();
  if (!encoding || encoding === 'identity') return buffer;
  try {
    if (encoding === 'gzip' || encoding === 'x-gzip') return zlib.gunzipSync(buffer);
    if (encoding === 'deflate') {
      try {
        return zlib.inflateSync(buffer);
      } catch {
        return zlib.inflateRawSync(buffer);
      }
    }
    if (encoding === 'br') return zlib.brotliDecompressSync(buffer);
    if (encoding === 'zstd' && typeof zlib.zstdDecompressSync === 'function') return zlib.zstdDecompressSync(buffer);
  } catch {
    return null;
  }
  return null;
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function tarpitDelay(core, ctx) {
  const { config } = core;
  if (!config.tarpit.enabled || config.tarpit.maxDelayMs <= 0) return;
  const rng = ctx.createRng('tarpit');
  const min = config.tarpit.minDelayMs;
  const max = Math.max(min, config.tarpit.maxDelayMs);
  const ms = min + Math.floor(rng() * (max - min + 1));
  if (ms > 0) await delay(ms);
}

function toBuffer(chunk, encoding) {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  if (typeof chunk === 'string') return Buffer.from(chunk, typeof encoding === 'string' ? encoding : 'utf8');
  return Buffer.from(String(chunk === undefined || chunk === null ? '' : chunk), 'utf8');
}

function shouldRewriteServe(config, ctx) {
  if (config.seo && config.seo.strictEquivalence && ctx && ctx.tier === 'serve') return false;
  const probe = Boolean(
    config.transform.probe &&
      config.detectors.browser &&
      config.detectors.browser.enabled &&
      (!ctx || !ctx.privacy || ctx.privacy.probeAllowed) &&
      config.detectors.browser.probePath
  );
  const content = Boolean(
    config.transform.applyOnServe &&
      (config.transform.html ||
        (config.transform.prompt && config.promptInjection.enabled) ||
        (config.transform.metadata && config.metadata.enabled))
  );
  return probe || content;
}

/**
 * Wrap res.writeHead/write/end so HTML responses on the serve tier are rewritten
 * with decoys/metadata/probe script. Non-HTML responses pass through untouched.
 */
function installServeRewrite(core, req, res, ctx) {
  const config = core.config;
  if (req.method === 'HEAD') return false;
  if (ctx.verifiedCrawler || (ctx.analysis && ctx.analysis.tags && ctx.analysis.tags.includes('scope:out-of-scope'))) return false;
  if (!shouldRewriteServe(config, ctx)) return false;
  if (typeof res.writeHead !== 'function' || typeof res.write !== 'function' || typeof res.end !== 'function') return false;

  const origWriteHead = res.writeHead;
  const origWrite = res.write;
  const origEnd = res.end;

  let decided = false;
  let capturing = false;
  let finished = false;
  let restored = false;
  let chunks = [];
  let bufferedBytes = 0;
  let statusCode = res.statusCode || 200;
  let statusMessage = res.statusMessage;
  let callbacks = [];

  const existingVid = ctx.profile.cookies[config.challenge.vidCookieName];
  let vidToSet = null;
  const maySetVid = !ctx.privacy || (config.privacy.enabled && !ctx.privacy.respectGpc &&
    (!config.privacy.requireConsent || ctx.privacy.consented));
  if (!isSafeVid(existingVid) && maySetVid) {
    vidToSet = require('node:crypto').randomBytes(16).toString('hex');
  }

  function applyHeadersArg(headersArg) {
    if (!headersArg) return;
    if (Array.isArray(headersArg)) {
      for (let i = 0; i + 1 < headersArg.length; i += 2) {
        const key = headersArg[i];
        const value = headersArg[i + 1];
        if (key === undefined || value === undefined) continue;
        try {
          res.setHeader(key, value);
        } catch {
          // invalid header: ignore
        }
      }
    } else if (typeof headersArg === 'object') {
      for (const key of Object.keys(headersArg)) {
        const value = headersArg[key];
        if (value === undefined) continue;
        try {
          res.setHeader(key, value);
        } catch {
          // invalid header: ignore
        }
      }
    }
  }

  function decide(sc, sm, headersArg) {
    decided = true;
    statusCode = sc === undefined ? res.statusCode || 200 : sc;
    if (typeof sm === 'string') statusMessage = sm;
    applyHeadersArg(headersArg);
    const contentType = String(res.getHeader('content-type') || '');
    capturing = isHtmlContentType(contentType) && statusCode !== 204 && statusCode !== 304;
  }

  function restore() {
    if (restored) return;
    restored = true;
    res.writeHead = origWriteHead;
    res.write = origWrite;
    res.end = origEnd;
  }

  function flushOriginalHeaders() {
    const args = [statusCode];
    if (typeof statusMessage === 'string' && statusMessage) args.push(statusMessage);
    return origWriteHead.apply(res, args);
  }

  function overflowToPassthrough() {
    const buffered = chunks.length > 0 ? Buffer.concat(chunks) : null;
    chunks = [];
    capturing = false;
    restore();
    flushOriginalHeaders();
    if (buffered) origWrite.call(res, buffered);
    const cbs = callbacks;
    callbacks = [];
    for (const cb of cbs) {
      try {
        cb();
      } catch {
        // ignore
      }
    }
    return true;
  }

  res.writeHead = function patchedWriteHead(code, message, headers) {
    if (restored) return origWriteHead.apply(res, arguments);
    let sm;
    let hdrs;
    if (typeof message === 'string') {
      sm = message;
      hdrs = headers;
    } else {
      sm = undefined;
      hdrs = message;
    }
    if (decided) {
      if (!capturing) {
        restore();
        return origWriteHead.apply(res, arguments);
      }
      // A second writeHead while buffering: update metadata only.
      if (code !== undefined) statusCode = code;
      if (typeof sm === 'string') statusMessage = sm;
      applyHeadersArg(hdrs);
      return res;
    }
    decide(code, sm, hdrs);
    if (!capturing) {
      restore();
      return flushOriginalHeaders();
    }
    return res;
  };

  res.write = function patchedWrite(chunk, encoding, cb) {
    if (restored) return origWrite.call(res, chunk, encoding, cb);
    if (finished) return false;
    if (!decided) decide(res.statusCode || 200, undefined, undefined);
    if (!capturing) {
      restore();
      flushOriginalHeaders();
      return origWrite.call(res, chunk, encoding, cb);
    }
    if (typeof encoding === 'function') {
      cb = encoding;
      encoding = undefined;
    }
    const buf = toBuffer(chunk, encoding);
    chunks.push(buf);
    bufferedBytes += buf.length;
    if (typeof cb === 'function') callbacks.push(cb);
    if (bufferedBytes > config.transform.maxHtmlBytes) {
      return overflowToPassthrough();
    }
    return true;
  };

  res.end = function patchedEnd(chunk, encoding, cb) {
    if (restored) return origEnd.call(res, chunk, encoding, cb);
    if (finished) return res;
    finished = true;
    if (typeof chunk === 'function') {
      cb = chunk;
      chunk = undefined;
      encoding = undefined;
    } else if (typeof encoding === 'function') {
      cb = encoding;
      encoding = undefined;
    }
    if (!decided) decide(res.statusCode || 200, undefined, undefined);
    if (!capturing) {
      restore();
      flushOriginalHeaders();
      return origEnd.call(res, chunk, encoding, cb);
    }
    if (chunk !== undefined && chunk !== null) {
      const buf = toBuffer(chunk, encoding);
      if (buf.length > 0) {
        chunks.push(buf);
        bufferedBytes += buf.length;
      }
    }

    const originalBody = chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0);
    chunks = [];
    let finalBuffer = originalBody;
    let transformed = false;
    let decoded = originalBody;
    let decodedChanged = false;

    if (res.headersSent) {
      // Something flushed headers outside our hooks; send the original body untouched.
      const cbs = callbacks;
      callbacks = [];
      restore();
      const result = origEnd.call(res, originalBody, typeof cb === 'function' ? cb : undefined);
      for (const fn of cbs) {
        try {
          fn();
        } catch {
          // ignore
        }
      }
      return result;
    }

    try {
      const encodingHeader = res.getHeader('content-encoding');
      let canTransform = true;
      if (encodingHeader && String(encodingHeader).toLowerCase().trim() !== 'identity') {
        const result = decodeBody(originalBody, encodingHeader);
        if (result === null) {
          canTransform = false;
        } else {
          decoded = result;
          finalBuffer = result;
          decodedChanged = true;
          res.removeHeader('content-encoding');
          res.removeHeader('content-length');
        }
      }
      if (canTransform && decoded.length <= config.transform.maxHtmlBytes) {
        const out = core.transformHtml(decoded.toString('utf8'), ctx);
        finalBuffer = Buffer.from(out, 'utf8');
        transformed = true;
      }
    } catch {
      // If we already decoded, prefer sending the decoded HTML over corrupt compressed bytes.
      finalBuffer = decodedChanged ? decoded : originalBody;
      transformed = false;
    }

    try {
      const contentEnabled = ctx.tier !== 'serve' || config.transform.applyOnServe;
      if (contentEnabled) {
        const additions = core.transformHeaders({}, ctx) || {};
        for (const key of Object.keys(additions)) {
          const existing = res.getHeader(key);
          if (existing === undefined) {
            res.setHeader(key, additions[key]);
          } else if (key.toLowerCase() === 'link' && !String(existing).includes(String(additions[key]))) {
            res.setHeader(key, `${existing}, ${additions[key]}`);
          }
        }
      }
      if (transformed) {
        res.removeHeader('content-length');
        res.removeHeader('transfer-encoding');
        res.removeHeader('etag');
        res.removeHeader('content-md5');
        res.setHeader('Content-Length', String(finalBuffer.length));
      } else if (decodedChanged) {
        res.removeHeader('content-length');
        res.removeHeader('transfer-encoding');
        res.removeHeader('etag');
        res.removeHeader('content-md5');
        res.setHeader('Content-Length', String(finalBuffer.length));
      }
      const vary = res.getHeader('vary');
      res.setHeader('Vary', appendVary(vary || '', 'User-Agent'));
      if (vidToSet) {
        const cookie = serializeCookie(config.challenge.vidCookieName, vidToSet, {
          maxAge: 365 * 24 * 3600,
          path: '/',
          httpOnly: true,
          sameSite: 'Lax',
          secure: ctx.profile.isTls,
        });
        res.setHeader('Set-Cookie', appendCookieHeader(res.getHeader('set-cookie'), cookie));
      }
      if (config.identify) {
        res.setHeader('X-Deartex-Tier', ctx.tier);
        res.setHeader('X-Deartex-Score', String(ctx.analysis ? ctx.analysis.score : 0));
        res.setHeader('X-Deartex-Request-Id', ctx.requestId);
      }
    } catch {
      // never fail the response because of a header issue
    }

    res.statusCode = statusCode;
    if (typeof statusMessage === 'string' && statusMessage) res.statusMessage = statusMessage;
    restore();
    flushOriginalHeaders();
    const endArgs = [finalBuffer];
    if (typeof cb === 'function') endArgs.push(cb);
    const result = origEnd.apply(res, endArgs);
    const cbs = callbacks;
    callbacks = [];
    for (const fn of cbs) {
      try {
        fn();
      } catch {
        // ignore
      }
    }
    return result;
  };

  return true;
}

function createMiddleware(core) {
  const config = core.config;
  const crawlerCache = core._crawlerCache;

  async function verifyCrawler(profile) {
    if (!config.seo.enabled) return null;
    if (!config.seo.verifyDns) return seo.verifyCrawlerSync(profile, config.seo);

    const syncResult = seo.verifyCrawlerSync(profile, config.seo);
    if (syncResult.verified && syncResult.crawler === 'custom') return syncResult;

    const crawler = seo.matchesCrawlerUserAgent(profile.userAgent, config.seo);
    if (!crawler) return null;
    const key = `${profile.ip}|${crawler.name}`;
    let result = crawlerCache.get(key);
    if (!result) {
      result = await seo.verifyCrawlerDns(profile, config.seo);
      crawlerCache.set(key, result);
    }
    return result;
  }

  async function readDatabaseState(profile) {
    const database = config.database;
    if (!database) return {};
    const client = {
      clientKey: core.databaseClientKey(profile),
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

  async function recordDatabaseSuspicion(profile, finding) {
    const database = config.database;
    if (typeof database?.recordSuspicion !== 'function' ||
        (finding.tier !== 'challenge' && finding.tier !== 'decoy')) return;
    await database.recordSuspicion({
      clientKey: core.databaseClientKey(profile),
      host: profile.host,
      score: Number(finding.score) || 0,
      tier: finding.tier,
      tags: Array.isArray(finding.tags) ? finding.tags.slice(0, 32) : [],
      expiresAt: Date.now() + config.reputation.ttlMs,
    });
  }

  function baseEvent(ctx) {
    return {
      type: 'request',
      requestId: ctx.requestId,
      method: ctx.profile.method,
      path: ctx.profile.path,
      ip: ctx.profile.ip,
      tier: ctx.tier,
      score: ctx.analysis ? ctx.analysis.score : 0,
      tags: ctx.analysis ? ctx.analysis.tags : [],
      reasons: ctx.analysis ? ctx.analysis.reasons : [],
      ua: String(ctx.profile.userAgent || '').slice(0, 200),
    };
  }

  async function handleRequest(req, res, next) {
    if (!config.enabled) {
      next();
      return;
    }
    let scopedProfile = null;
    if (config.scope.allowedHosts.length > 0) {
      scopedProfile = core.buildProfile(req, { body: req.body });
      if (!core.isHostAllowed(scopedProfile.host)) {
        if (config.scope.onOutOfScope === 'error') {
          next(new Error(`deartex request host is outside scope.allowedHosts: ${scopedProfile.host || '(missing Host)'}`));
        } else {
          next();
        }
        return;
      }
    }
    const rawPath = requestPath(req);
    const internalPath = normalizePath(rawPath);
    const method = String(req.method || 'GET').toUpperCase();

    // ---- 1. Internal endpoints -------------------------------------------------
    const browserCfg = config.detectors.browser;
    if (browserCfg && internalPath === normalizePath(browserCfg.probePath)) {
      if (method !== 'GET' && method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Length': '0' });
        res.end();
        return;
      }
      const profile = core.buildProfile(req);
      sendScript(res, method, core.probeScript({ privacy: evaluatePrivacy(profile, config) }));
      return;
    }

    if (config.challenge && internalPath === normalizePath(config.challenge.scriptPath)) {
      if (method !== 'GET' && method !== 'HEAD') {
        res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Length': '0' });
        res.end();
        return;
      }
      const profile = core.buildProfile(req);
      sendScript(res, method, core.challengeScript({ privacy: evaluatePrivacy(profile, config) }));
      return;
    }

    if (config.privacy.enabled && internalPath === normalizePath(config.privacy.consentPath)) {
      if (method !== 'POST') {
        sendJson(res, method, 405, { ok: false, reason: 'method-not-allowed' }, { Allow: 'POST' });
        return;
      }
      if (!String(header(req.headers || {}, 'content-type')).toLowerCase().includes('application/json')) {
        sendJson(res, method, 415, { ok: false, reason: 'json-required' });
        return;
      }
      const rawBody = await readBody(req);
      const parsed = parseBodyObject(req, rawBody);
      const profile = core.buildProfile(req, { body: parsed === null ? undefined : parsed });
      if (!consentRequestAllowed(req, profile)) {
        sendJson(res, method, 403, { ok: false, reason: 'same-origin-required' });
        return;
      }
      const result = core.handleConsent(profile, parsed || {});
      if (!result.ok) {
        sendJson(res, method, 400, { ok: false, reason: result.reason });
        return;
      }
      res.writeHead(204, {
        'Cache-Control': 'no-store',
        'Set-Cookie': result.cookie,
      });
      res.end();
      return;
    }

    if (browserCfg && internalPath === normalizePath(browserCfg.beaconPath)) {
      if (method !== 'POST') {
        sendJson(res, method, 405, { ok: false, reason: 'method-not-allowed' }, { Allow: 'POST' });
        return;
      }
      const rawBody = await readBody(req);
      const parsed = parseBodyObject(req, rawBody);
      const profile = core.buildProfile(req, { body: parsed === null ? undefined : parsed });
      let result;
      try {
        result = core.handleBeacon(profile, parsed || {});
      } catch {
        result = { ok: false, flagged: false, reason: 'error' };
      }
      if (result.flagged) {
        await recordDatabaseSuspicion(profile, {
          tier: 'decoy',
          score: result.points,
          tags: result.tags || ['browser:flagged'],
        });
      }
      res.writeHead(204, { 'Cache-Control': 'no-store' });
      res.end();
      return;
    }

    if (config.challenge && internalPath === normalizePath(config.challenge.verifyPath)) {
      if (method !== 'POST') {
        sendJson(res, method, 405, { ok: false, reason: 'method-not-allowed' }, { Allow: 'POST' });
        return;
      }
      const rawBody = await readBody(req);
      const parsed = parseBodyObject(req, rawBody);
      const profile = core.buildProfile(req, { body: parsed === null ? undefined : parsed });
      let result;
      try {
        result = core.handleVerify(profile, parsed || {});
      } catch {
        result = { ok: false, status: 500, reason: 'error' };
      }
      if (result.flagged) {
        await recordDatabaseSuspicion(profile, {
          tier: 'decoy',
          score: result.points,
          tags: result.tags || ['browser:flagged'],
        });
      }
      const extraHeaders = {};
      if (Array.isArray(result.cookies) && result.cookies.length > 0) {
        extraHeaders['Set-Cookie'] = result.cookies;
      }
      extraHeaders.Vary = 'User-Agent';
      if (config.identify) {
        extraHeaders['X-Deartex-Tier'] = 'verify';
        extraHeaders['X-Deartex-Request-Id'] = profile.requestId;
      }
      const body = { ok: Boolean(result.ok) };
      if (result.flagged) body.flagged = true;
      if (result.reason) body.reason = result.reason;
      if (result.points !== undefined) body.points = result.points;
      if (result.expiresAt !== undefined) body.expiresAt = result.expiresAt;
      sendJson(res, method, result.status || 200, body, extraHeaders);
      return;
    }

    // ---- 2. Honeypot paths -----------------------------------------------------
    const honeypotBases = [];
    for (const candidate of [config.promptInjection.honeypotPath, config.metadata.honeypotPath]) {
      if (candidate) {
        const normalized = normalizePath(candidate);
        if (!honeypotBases.includes(normalized)) honeypotBases.push(normalized);
      }
    }
    const isHoneypot = honeypotBases.some((base) => isUnderPrefix(internalPath, base));
    if (isHoneypot) {
      core.metrics.requests += 1;
      const profile = scopedProfile || core.buildProfile(req, { body: req.body });
      const verifiedCrawler = await verifyCrawler(profile);
      if (verifiedCrawler && verifiedCrawler.verified) {
        const ctx = core.analyzeProfile(profile, { verifiedCrawler });
        core.metrics.allowed += 1;
        core.metrics.serve += 1;
        core.emit(baseEvent(ctx));
        next();
        return;
      }
      const ctx = core.analyzeProfile(profile, {
        skipAllow: true,
        forceTier: 'decoy',
        extraTags: ['honeypot'],
        extraReasons: ['decoy honeypot path'],
      });
      await recordDatabaseSuspicion(profile, {
        score: ctx.analysis.score,
        tier: ctx.tier,
        tags: ctx.analysis.tags,
      });
      const built = core.buildDecoyResponse(ctx, {
        json: /\.json$/i.test(internalPath) || isUnderPrefix(internalPath, `${config.decoy.apiPrefix}`),
      });
      const existingVid = profile.cookies[config.challenge.vidCookieName];
      if (!isSafeVid(existingVid) && config.privacy.enabled && !ctx.privacy.respectGpc &&
          (!config.privacy.requireConsent || ctx.privacy.consented)) {
        const vid = require('node:crypto').randomBytes(16).toString('hex');
        built.headers['Set-Cookie'] = appendCookieHeader(
          built.headers['Set-Cookie'],
          serializeCookie(config.challenge.vidCookieName, vid, {
            maxAge: 365 * 24 * 3600,
            path: '/',
            httpOnly: true,
            sameSite: 'Lax',
            secure: profile.isTls,
          })
        );
      }
      built.headers.Vary = appendVary(built.headers.Vary || '', 'User-Agent');
      sendBuilt(res, method, built);
      core.metrics.decoy += 1;
      core.emit(baseEvent(ctx));
      return;
    }

    // ---- 3. Exclusions ---------------------------------------------------------
    if (Array.isArray(config.exclusions.methods) && config.exclusions.methods.includes(method)) {
      next();
      return;
    }
    if (pathMatches(rawPath, config.exclusions.paths)) {
      next();
      return;
    }

    // ---- 4. Analyze ------------------------------------------------------------
    core.metrics.requests += 1;
    const profile = scopedProfile || core.buildProfile(req, { body: req.body });
    const verifiedCrawler = await verifyCrawler(profile);
    const databaseState = verifiedCrawler && verifiedCrawler.verified ? {} : await readDatabaseState(profile);
    const ctx = core.analyzeProfile(profile, {
      ...(verifiedCrawler && verifiedCrawler.verified ? { verifiedCrawler } : {}),
      ...(databaseState.allowlisted ? { databaseAllowlisted: true } : {}),
      ...(databaseState.reputation ? { databaseReputation: databaseState.reputation } : {}),
    });

    if (ctx.analysis.allowed) {
      core.metrics.allowed += 1;
      core.metrics.serve += 1;
      core.emit(baseEvent(ctx));
      next();
      return;
    }

    await recordDatabaseSuspicion(profile, {
      score: ctx.analysis.score,
      tier: ctx.tier,
      tags: ctx.analysis.tags,
    });

    if (ctx.tier === 'challenge' && !config.challenge.enabled) {
      ctx.tier = 'serve';
      if (ctx.analysis) ctx.analysis.tier = 'serve';
    }
    if (ctx.tier === 'challenge' && !ctx.privacy.probeAllowed) {
      ctx.tier = 'serve';
      if (ctx.analysis) ctx.analysis.tier = 'serve';
    }
    if (ctx.tier === 'decoy' && !config.decoy.enabled) {
      ctx.tier = 'serve';
      if (ctx.analysis) ctx.analysis.tier = 'serve';
    }

    // ---- 5. Challenge tier -----------------------------------------------------
    if (ctx.tier === 'challenge' && config.challenge.enabled) {
      const built = core.issueChallenge(ctx);
      sendBuilt(res, method, built);
      core.metrics.challenge += 1;
      core.emit(baseEvent(ctx));
      return;
    }

    // ---- 6. Decoy tier ---------------------------------------------------------
    if (ctx.tier === 'decoy' && config.decoy.enabled) {
      await tarpitDelay(core, ctx);
      const built = core.buildDecoyResponse(ctx);
      const existingVid = profile.cookies[config.challenge.vidCookieName];
      if (!isSafeVid(existingVid) && config.privacy.enabled && !ctx.privacy.respectGpc &&
          (!config.privacy.requireConsent || ctx.privacy.consented)) {
        const vid = require('node:crypto').randomBytes(16).toString('hex');
        built.headers['Set-Cookie'] = appendCookieHeader(
          built.headers['Set-Cookie'],
          serializeCookie(config.challenge.vidCookieName, vid, {
            maxAge: 365 * 24 * 3600,
            path: '/',
            httpOnly: true,
            sameSite: 'Lax',
            secure: profile.isTls,
          })
        );
      }
      built.headers.Vary = appendVary(built.headers.Vary || '', 'User-Agent');
      sendBuilt(res, method, built);
      core.metrics.decoy += 1;
      core.emit(baseEvent(ctx));
      return;
    }

    // ---- 7. Serve tier ---------------------------------------------------------
    core.metrics.serve += 1;
    core.emit(baseEvent(ctx));
    installServeRewrite(core, req, res, ctx);
    next();
  }

  function middleware(req, res, next) {
    const safeNext = typeof next === 'function' ? next : (err) => {
      if (err && !res.headersSent) {
        res.statusCode = 500;
        res.end('Internal Server Error');
      } else if (!res.headersSent && !res.writableEnded) {
        res.statusCode = 404;
        res.end('Not Found');
      }
    };

    handleRequest(req, res, safeNext).catch((err) => {
      try {
        core.emit({ type: 'error', message: err && err.message ? err.message : 'middleware error' });
      } catch {
        // ignore
      }
      if (!res.headersSent) {
        safeNext(err || new Error('deartex middleware error'));
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  }

  middleware.core = core;
  return middleware;
}

module.exports = {
  createMiddleware,
  installServeRewrite,
  shouldRewriteServe,
  readBody,
  parseBodyObject,
  decodeBody,
  sendBuilt,
  sendJson,
  sendScript,
  normalizePath,
  requestPath,
};
