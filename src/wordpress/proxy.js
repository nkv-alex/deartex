'use strict';

const http = require('node:http');
const https = require('node:https');

const DEFAULT_TIMEOUT_MS = 15000;

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

function isHttpProtocol(protocol) {
  return protocol === 'http:' || protocol === 'https:';
}

/**
 * Parse and validate an upstream URL (http/https, without userinfo).
 * Returns a URL instance or null when missing/invalid.
 */
function parseUpstream(raw) {
  try {
    if (typeof raw !== 'string' && !(raw instanceof URL)) return null;
    const text = String(raw).trim();
    if (!text) return null;
    const parsed = new URL(text);
    if (!isHttpProtocol(parsed.protocol)) return null;
    if (parsed.username || parsed.password) return null;
    if (!parsed.hostname) return null;
    return parsed;
  } catch {
    return null;
  }
}

function positiveNumber(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function sendJsonSafe(res, method, status, payload) {
  try {
    if (!res || res.writableEnded || res.destroyed) return;
    const body = Buffer.from(JSON.stringify(payload === undefined ? {} : payload), 'utf8');
    if (!res.headersSent) {
      res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(body.length),
        'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
        'X-Content-Type-Options': 'nosniff',
        Connection: 'close',
      });
      res.end(String(method || 'GET').toUpperCase() === 'HEAD' ? undefined : body);
    } else {
      res.end();
    }
  } catch {
    try {
      if (typeof res.destroy === 'function') res.destroy();
    } catch {
      // ignore
    }
  }
}

function connectionTokens(headers) {
  const tokens = new Set();
  try {
    const raw = headers && (headers.connection || headers.Connection);
    if (!raw) return tokens;
    const text = Array.isArray(raw) ? raw.join(',') : String(raw);
    for (const part of text.split(',')) {
      const token = part.trim().toLowerCase();
      if (token) tokens.add(token);
    }
  } catch {
    // ignore
  }
  return tokens;
}

function joinUpstreamPath(basePathname, reqUrl) {
  let raw = String(reqUrl || '/');
  if (/^https?:\/\//i.test(raw)) {
    try {
      const parsed = new URL(raw);
      raw = `${parsed.pathname || '/'}${parsed.search || ''}`;
    } catch {
      raw = '/';
    }
  }
  if (!raw.startsWith('/')) raw = `/${raw}`;
  const base = String(basePathname || '/').replace(/\/+$/, '');
  return base ? `${base}${raw}` : raw;
}

function resolveProxySettings(options, guardConfig, resolvedGuardConfig) {
  const opts = options && typeof options === 'object' ? options : {};
  const gcfg = guardConfig && typeof guardConfig === 'object' ? guardConfig : {};
  const rcfg = resolvedGuardConfig && typeof resolvedGuardConfig === 'object' ? resolvedGuardConfig : {};
  const wpProxy = (opts.wordpress && opts.wordpress.proxy) || {};
  const gWpProxy = (gcfg.wordpress && gcfg.wordpress.proxy) || {};
  const rWpProxy = (rcfg.wordpress && rcfg.wordpress.proxy) || {};
  const topProxy = opts.proxy || {};

  const rawUpstream =
    opts.upstream ||
    wpProxy.upstream ||
    topProxy.upstream ||
    gWpProxy.upstream ||
    rWpProxy.upstream ||
    (gcfg.proxy && gcfg.proxy.upstream) ||
    (rcfg.proxy && rcfg.proxy.upstream) ||
    opts.wordpressUpstream ||
    undefined;

  const timeoutCandidate =
    opts.timeoutMs !== undefined ? opts.timeoutMs
      : wpProxy.timeoutMs !== undefined ? wpProxy.timeoutMs
        : topProxy.timeoutMs !== undefined ? topProxy.timeoutMs
          : gWpProxy.timeoutMs !== undefined ? gWpProxy.timeoutMs
            : rWpProxy.timeoutMs;
  const timeoutMs = positiveNumber(timeoutCandidate, DEFAULT_TIMEOUT_MS);

  const preserveHostCandidate =
    opts.preserveHost !== undefined ? opts.preserveHost
      : wpProxy.preserveHost !== undefined ? wpProxy.preserveHost
        : topProxy.preserveHost !== undefined ? topProxy.preserveHost
          : gWpProxy.preserveHost !== undefined ? gWpProxy.preserveHost
            : rWpProxy.preserveHost;
  const preserveHost = Boolean(preserveHostCandidate);

  const headerCandidates = [opts.headers, wpProxy.headers, topProxy.headers, gWpProxy.headers, rWpProxy.headers];
  let extraHeaders = null;
  for (const candidate of headerCandidates) {
    if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
      extraHeaders = candidate;
      break;
    }
  }

  return {
    parsedUrl: parseUpstream(rawUpstream),
    timeoutMs,
    preserveHost,
    extraHeaders,
  };
}

/**
 * Create a Node reverse-proxy handler `(req, res)` guarded by createWordPressGuard.
 *
 * @param {object} [options] { upstream, guardConfig, guard, timeoutMs, headers, preserveHost, ... }
 * @returns {Function} handler (req, res) with .core, .guard, .config and .upstream
 */
function createWordPressProxy(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const guardConfig = opts.guardConfig || undefined;

  let guard = opts.guard;
  if (!guard) {
    // Lazy require so proxy.js never fails to load on its own.
    const { createWordPressGuard } = require('./adapter');
    guard = createWordPressGuard(guardConfig || opts);
  }
  const guardFn = typeof guard === 'function'
    ? guard
    : guard && typeof guard.middleware === 'function'
      ? guard.middleware
      : null;
  const guardConfigResolved = (guard && guard.config) || guardConfig || opts;
  const trustProxy = Boolean(
    guardConfigResolved && guardConfigResolved.trustProxy !== undefined
      ? guardConfigResolved.trustProxy
      : opts.trustProxy
  );

  const { parsedUrl, timeoutMs, preserveHost, extraHeaders } = resolveProxySettings(opts, guardConfig, guardConfigResolved);
  const transport = parsedUrl && parsedUrl.protocol === 'https:' ? https : http;

  function forwardToUpstream(req, res) {
    if (!parsedUrl) {
      sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'invalid-upstream' });
      return;
    }

    let upstreamReq = null;
    let upstreamRes = null;
    let upstreamStarted = false;
    let settled = false;
    let timer = null;

    const clearTimer = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
    };

    const failUpstream = () => {
      if (settled) return;
      settled = true;
      clearTimer();
      try {
        if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();
      } catch {
        // ignore
      }
      if (!upstreamStarted && !res.headersSent) {
        sendJsonSafe(res, req && req.method, 502, { ok: false, reason: 'upstream-error' });
      } else if (!res.writableEnded) {
        try {
          if (typeof res.destroy === 'function') res.destroy();
          else res.end();
        } catch {
          // ignore
        }
      }
    };

    // Abort upstream work if the client disconnects early.
    try {
      res.on('close', () => {
        clearTimer();
        if (res.writableFinished) return;
        if (settled) return;
        settled = true;
        try {
          if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();
        } catch {
          // ignore
        }
      });
    } catch {
      // req/res mocks in unit tests may not implement .on
    }

    const method = String((req && req.method) || 'GET').toUpperCase();
    const rawUrl = (req && (req.originalUrl || req.url)) || '/';
    const targetPath = joinUpstreamPath(parsedUrl.pathname, rawUrl);
    const outHeaders = {};

    const srcHeaders = req && req.headers && typeof req.headers === 'object' ? req.headers : {};
    const connTokens = connectionTokens(srcHeaders);

    for (const key of Object.keys(srcHeaders)) {
      const lower = key.toLowerCase();
      const value = srcHeaders[key];
      if (value === undefined || value === null) continue;
      if (HOP_BY_HOP.has(lower) || connTokens.has(lower)) continue;
      if (lower === 'host') continue; // set explicitly below
      if (lower === 'expect') continue; // avoid 100-continue stalls across proxy hops
      outHeaders[lower] = value;
    }

    if (preserveHost && srcHeaders.host) {
      outHeaders.host = srcHeaders.host;
    }

    // X-Forwarded-* headers
    const remoteAddress = req && req.socket && req.socket.remoteAddress;
    if (remoteAddress) {
      if (trustProxy) {
        const existingXff = outHeaders['x-forwarded-for'];
        outHeaders['x-forwarded-for'] = existingXff
          ? `${Array.isArray(existingXff) ? existingXff.join(', ') : existingXff}, ${remoteAddress}`
          : String(remoteAddress);
      } else {
        outHeaders['x-forwarded-for'] = String(remoteAddress);
      }
    }
    outHeaders['x-forwarded-proto'] = req && req.socket && req.socket.encrypted ? 'https' : 'http';
    if (srcHeaders.host) {
      outHeaders['x-forwarded-host'] = Array.isArray(srcHeaders.host)
        ? srcHeaders.host.join(', ')
        : String(srcHeaders.host);
    }

    // Operator-supplied extra headers (host cannot be overridden unless preserveHost).
    if (extraHeaders) {
      for (const key of Object.keys(extraHeaders)) {
        const lower = key.toLowerCase();
        const value = extraHeaders[key];
        if (value === undefined || value === null) continue;
        if (lower === 'host' && !preserveHost) continue;
        outHeaders[lower] = value;
      }
    }

    // Serialize body from req.body if present; otherwise stream the request when allowed.
    let bodyBuffer = null;
    if (req && req.body !== undefined && req.body !== null) {
      const body = req.body;
      if (Buffer.isBuffer(body)) {
        bodyBuffer = body;
      } else if (typeof body === 'string') {
        bodyBuffer = Buffer.from(body, 'utf8');
      } else if (body instanceof Uint8Array) {
        bodyBuffer = Buffer.from(body);
      } else if (typeof body === 'object') {
        try {
          bodyBuffer = Buffer.from(JSON.stringify(body), 'utf8');
          if (!outHeaders['content-type']) outHeaders['content-type'] = 'application/json; charset=utf-8';
        } catch {
          bodyBuffer = null;
        }
      } else if (typeof body === 'number' || typeof body === 'boolean') {
        bodyBuffer = Buffer.from(String(body), 'utf8');
      }
    }

    const methodCanHaveBody = !['GET', 'HEAD', 'TRACE'].includes(method);
    let pipeStream = false;

    if (bodyBuffer !== null) {
      outHeaders['content-length'] = String(bodyBuffer.length);
      delete outHeaders['transfer-encoding'];
    } else if (methodCanHaveBody && !(req && req.readableEnded) && req && typeof req.pipe === 'function') {
      pipeStream = true;
    } else {
      delete outHeaders['content-length'];
    }

    const reqOptions = {
      method,
      path: targetPath,
      headers: outHeaders,
      agent: false,
    };

    const onUpstreamResponse = (incoming) => {
      upstreamRes = incoming;
      if (settled) {
        try {
          incoming.destroy();
        } catch {
          // ignore
        }
        return;
      }
      clearTimer();
      upstreamStarted = true;
      try {
        const respHeaders = incoming.headers || {};
        const rConnTokens = connectionTokens(respHeaders);
        const filteredHeaders = {};
        for (const key of Object.keys(respHeaders)) {
          const lower = key.toLowerCase();
          if (HOP_BY_HOP.has(lower) || rConnTokens.has(lower)) continue;
          const value = respHeaders[key];
          if (value === undefined) continue;
          // Keep content-length: installServeRewrite recalculates it only when transforming.
          filteredHeaders[key] = value;
        }
        if (!res.headersSent) {
          res.writeHead(incoming.statusCode || 200, filteredHeaders);
        }
      } catch {
        try {
          incoming.destroy();
        } catch {
          // ignore
        }
        failUpstream();
        return;
      }

      const finishTimer = () => clearTimer();
      incoming.on('end', finishTimer);
      incoming.on('close', finishTimer);
      incoming.on('error', () => {
        clearTimer();
        if (!settled) {
          settled = true;
          try {
            if (upstreamReq && !upstreamReq.destroyed) upstreamReq.destroy();
          } catch {
            // ignore
          }
          if (!res.writableEnded) {
            try {
              res.destroy();
            } catch {
              // ignore
            }
          }
        }
      });
      incoming.on('aborted', () => {
        clearTimer();
      });

      try {
        if (typeof incoming.pipe === 'function') {
          incoming.pipe(res);
        } else {
          incoming.on('data', (chunk) => res.write(chunk));
          incoming.on('end', () => res.end());
        }
      } catch {
        try {
          if (!res.writableEnded) res.end();
        } catch {
          // ignore
        }
      }
    };

    try {
      upstreamReq = transport.request(parsedUrl, reqOptions, onUpstreamResponse);
    } catch {
      failUpstream();
      return;
    }

    // Always attach an error handler immediately so socket errors never become unhandled.
    upstreamReq.on('error', () => {
      failUpstream();
    });

    timer = setTimeout(() => {
      failUpstream();
    }, timeoutMs);

    upstreamReq.setTimeout(timeoutMs, () => {
      failUpstream();
    });

    try {
      if (bodyBuffer !== null) {
        if (method === 'HEAD') upstreamReq.end();
        else upstreamReq.end(bodyBuffer);
      } else if (pipeStream) {
        req.on('error', () => {
          failUpstream();
        });
        req.on('aborted', () => {
          if (!upstreamReq.writableEnded) {
            try {
              upstreamReq.destroy();
            } catch {
              // ignore
            }
          }
        });
        req.pipe(upstreamReq);
      } else {
        upstreamReq.end();
      }
    } catch {
      failUpstream();
    }
  }

  function handle(req, res) {
    // Validate upstream before running the guard so invalid config never proxies anywhere.
    if (!parsedUrl) {
      sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'invalid-upstream' });
      return;
    }

    const runGuard = () => {
      let nextCalled = false;
      const onGuardNext = (err) => {
        if (nextCalled) return;
        nextCalled = true;
        try {
          if (err) {
            if (!res.headersSent) {
              sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'guard-error' });
            } else if (!res.writableEnded) {
              res.end();
            }
            return;
          }
          forwardToUpstream(req, res);
        } catch {
          try {
            if (!res.headersSent) {
              sendJsonSafe(res, req && req.method, 502, { ok: false, reason: 'upstream-error' });
            } else if (!res.writableEnded) {
              res.end();
            }
          } catch {
            // never throw from handler
          }
        }
      };

      if (!guardFn) {
        onGuardNext(new Error('invalid guard'));
        return;
      }
      try {
        guardFn(req, res, onGuardNext);
      } catch (err) {
        onGuardNext(err);
      }
    };

    // In hybrid mode (bridge.enabled), serve bridge endpoints through the guard's
    // decisionService before running normal guard analysis / proxying. Continuation
    // is driven strictly by next() because decisionService may call next asynchronously.
    if (guard && typeof guard.decisionService === 'function') {
      let continued = false;
      const onDecisionNext = (err) => {
        if (continued) return;
        continued = true;
        try {
          if (err) {
            if (!res.headersSent) sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'guard-error' });
            else if (!res.writableEnded) res.end();
            return;
          }
          runGuard();
        } catch {
          try {
            if (!res.headersSent) sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'guard-error' });
          } catch {
            // ignore
          }
        }
      };
      try {
        guard.decisionService(req, res, onDecisionNext);
      } catch (err) {
        onDecisionNext(err);
      }
      return;
    }

    runGuard();
  }

  function handler(req, res) {
    try {
      handle(req, res);
    } catch {
      try {
        sendJsonSafe(res, req && req.method, 500, { ok: false, reason: 'proxy-error' });
      } catch {
        // never throw from handler
      }
    }
  }

  handler.core = guard && guard.core;
  handler.guard = guard;
  handler.config = guard && guard.config;
  handler.upstream = parsedUrl;

  return handler;
}

module.exports = { createWordPressProxy };
