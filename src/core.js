'use strict';

const crypto = require('node:crypto');
const { resolveConfig } = require('./config');
const { buildProfile } = require('./context');
const { combineFindings } = require('./signals');
const { ReputationStore } = require('./reputation');
const {
  hashUa,
  hashIp,
  buildChallengeNonce,
  verifyChallengeNonce,
  verifyPow,
  issueClearanceToken,
  verifyClearanceToken,
  challengeNonceDifficulty,
} = require('./challenge');
const {
  makeRng,
  deriveSeed,
  makeCanary,
} = require('./utils/random');
const { parseCookies, serializeCookie } = require('./utils/headers');
const { pathMatches } = require('./utils/paths');
const { buildProbeScript, buildChallengeScript } = require('./client/scripts');
const privacy = require('./privacy');
const seo = require('./seo');
const webfetchDetector = require('./detectors/webfetch');
const curlJsDetector = require('./detectors/curl-js');
const browserDetector = require('./detectors/browser');
const aiInputDetector = require('./detectors/ai-input');
const handshakeDetector = require('./detectors/handshake');
const {
  transformHtml,
  transformHeaders,
} = require('./transformers');
const {
  buildDecoyResponse,
  buildChallengeResponse,
  withCookies,
} = require('./respond');

const DETECTORS = {
  webfetch: webfetchDetector,
  curlJs: curlJsDetector,
  browser: browserDetector,
  aiInput: aiInputDetector,
  handshake: handshakeDetector,
};

function buildOrigin(profile) {
  const host = String(profile.host || '').replace(/[\r\n]/g, '').trim();
  if (!host) return '';
  const proto = profile.proto === 'https' ? 'https' : 'http';
  return `${proto}://${host}`.replace(/\/+$/, '');
}

function isSafeVisitorId(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{8,64}$/.test(value);
}

function reputationKey(vid, profile) {
  const raw = vid ? `vid:${vid}` : `ipua:${profile.ip || ''}|${profile.userAgent || ''}`;
  return crypto.createHash('sha256').update(raw).digest('hex');
}

function isAllowed(profile, config) {
  const allow = config.allow || {};
  if (Array.isArray(allow.ips) && allow.ips.length > 0) {
    if (allow.ips.includes('*') || allow.ips.includes(profile.ip)) return true;
  }
  const ua = profile.userAgent || '';
  if (Array.isArray(allow.userAgents)) {
    for (const pattern of allow.userAgents) {
      if (typeof pattern === 'string' && pattern) {
        if (ua.toLowerCase().includes(pattern.toLowerCase())) return true;
      } else if (pattern instanceof RegExp) {
        pattern.lastIndex = 0;
        if (pattern.test(ua)) return true;
      }
    }
  }
  if (Array.isArray(allow.paths) && allow.paths.length > 0 && pathMatches(profile.path, allow.paths)) {
    return true;
  }
  return false;
}

function clearanceFor(profile, config, nowMs) {
  if (!config.challenge.enabled) {
    return { valid: false, reason: 'challenge-disabled', payload: null };
  }
  const token = profile.cookies[config.challenge.cookieName];
  if (!token) return { valid: false, reason: 'no-token', payload: null };
  const vid = profile.cookies[config.challenge.vidCookieName];
  const options = { now: nowMs };
  if (vid) options.vid = vid;
  else options.vid = ''; // force mismatch for tokens that are always bound to a vid
  if (config.challenge.bindUserAgent) options.uaHash = hashUa(profile.userAgent);
  if (config.challenge.bindIp) options.ipHash = hashIp(profile.ip);
  const result = verifyClearanceToken(token, config.secret, options);
  if (result.valid) {
    return { valid: true, reason: 'ok', exp: result.payload && result.payload.e, payload: result.payload };
  }
  return { valid: false, reason: result.reason || 'invalid', payload: result.payload || null };
}

function hostAllowed(host, patterns) {
  let hostname = String(host || '').trim().toLowerCase();
  try {
    if (/[/\\@?#\s]/.test(hostname)) return false;
    const parsed = new URL(`http://${hostname}`);
    if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) return false;
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return false;
  }
  return patterns.some((pattern) => {
    const value = String(pattern || '').trim().toLowerCase();
    if (!value) return false;
    if (value.startsWith('*.')) {
      const suffix = value.slice(2).replace(/\.$/, '');
      return hostname !== suffix && hostname.endsWith(`.${suffix}`);
    }
    return hostname === value.replace(/\.$/, '');
  });
}

/**
 * Create the deartex core: configuration, detectors pipeline, challenge/beacon
 * handlers, response builders and the Node/Express middleware.
 * @param {object} [userConfig]
 */
function createCore(userConfig) {
  const config = resolveConfig(userConfig);
  if (config.scope.requireAttestation && config.scope.attestOwnership !== true) {
    throw new Error('deartex requires explicit ownership attestation: set scope.attestOwnership to true.');
  }
  const metrics = {
    requests: 0,
    serve: 0,
    challenge: 0,
    decoy: 0,
    allowed: 0,
    beacons: 0,
    verifies: 0,
    flagged: 0,
  };
  const crawlerCache = seo.createCrawlerCache(config.seo.cacheTtlMs, config.seo.negativeCacheTtlMs);
  const reputation = new ReputationStore({
    maxEntries: config.reputation.maxEntries,
    ttlMs: config.reputation.ttlMs,
  });

  function databaseClientKey(profile) {
    const identity = `ipua:${profile.ip || ''}|${profile.userAgent || ''}`;
    return crypto.createHmac('sha256', config.secret).update(identity).digest('hex');
  }

  function emit(event) {
    if (typeof config.onEvent !== 'function') return;
    try {
      config.onEvent({ ts: Date.now(), ...event });
    } catch {
      // user callback errors must never break the request path
    }
  }

  function createCtx(profile, nowMs) {
    const ctx = {
      profile,
      config,
      requestId: profile.requestId,
      canary: makeCanary(config.promptInjection.canaryPrefix || 'DTX-PI', config.secret, profile.requestId),
      origin: buildOrigin(profile),
      now: nowMs,
      tier: 'serve',
      analysis: null,
      privacy: privacy.evaluatePrivacy(profile, config),
      scope: { allowPromptInjection: config.scope.thirdPartyPromptInjection !== false },
      createRng(salt) {
        return makeRng(deriveSeed(config.secret, 'rng', profile.requestId, salt || ''));
      },
      randomId(prefix) {
        const hex = deriveSeed(config.secret, 'id', profile.requestId, prefix || '').slice(0, 8);
        return prefix ? `${prefix}-${hex}` : hex;
      },
    };
    return ctx;
  }

  function safeEvaluate(signals, profile) {
    try {
      const result = browserDetector.evaluateBrowserSignals(signals, profile, config);
      if (result && typeof result === 'object') {
        return {
          points: Number(result.points) || 0,
          tags: Array.isArray(result.tags) ? result.tags : [],
          reasons: Array.isArray(result.reasons) ? result.reasons : [],
          flagged: Boolean(result.flagged),
        };
      }
    } catch {
      // fall through
    }
    return { points: 0, tags: [], reasons: ['evaluator-error'], flagged: false };
  }

  /**
   * Run all detectors for a prepared profile and build the transformer context.
   * @param {object} profile
   * @param {object} [options] { forceTier?, now?, extraTags?, extraReasons?, skipAllow? }
   * @returns {object} ctx
   */
  function analyzeProfile(profile, options = {}) {
    const nowMs = Number.isFinite(options.now) ? options.now : Date.now();
    const ctx = createCtx(profile, nowMs);

    if (options.verifiedCrawler && options.verifiedCrawler.verified) {
      ctx.tier = 'serve';
      ctx.verifiedCrawler = options.verifiedCrawler;
      ctx.analysis = {
        requestId: profile.requestId,
        canary: ctx.canary,
        tier: 'serve',
        score: 0,
        tags: ['seo:verified-crawler'],
        reasons: ['verified search crawler'],
        classes: ['verified-crawler'],
        clearance: { valid: false, reason: 'verified-crawler', exp: null },
        reputation: null,
        allowed: true,
        forced: false,
        detectors: {},
        findings: {},
        verifiedCrawler: options.verifiedCrawler,
        privacy: ctx.privacy,
      };
      return ctx;
    }

    if (config.scope.allowedHosts.length > 0 && !hostAllowed(profile.host, config.scope.allowedHosts)) {
      if (config.scope.onOutOfScope === 'error') {
        throw new Error(`deartex request host is outside scope.allowedHosts: ${profile.host || '(missing Host)'}`);
      }
      ctx.tier = 'serve';
      ctx.analysis = {
        requestId: profile.requestId,
        canary: ctx.canary,
        tier: 'serve',
        score: 0,
        tags: ['scope:out-of-scope'],
        reasons: ['request host is outside configured scope'],
        classes: ['out-of-scope'],
        clearance: { valid: false, reason: 'out-of-scope', exp: null },
        reputation: null,
        allowed: true,
        forced: false,
        detectors: {},
        findings: {},
        privacy: ctx.privacy,
      };
      return ctx;
    }

    if (options.databaseAllowlisted === true && !options.forceTier && !options.skipAllow) {
      ctx.tier = 'serve';
      ctx.analysis = {
        requestId: profile.requestId,
        canary: ctx.canary,
        tier: 'serve',
        score: 0,
        tags: ['database:allowlisted'],
        reasons: ['client is present in the database allowlist'],
        classes: ['allow'],
        clearance: { valid: false, reason: 'database-allowlisted', exp: null },
        reputation: null,
        allowed: true,
        forced: false,
        detectors: {},
        findings: {},
        privacy: ctx.privacy,
      };
      return ctx;
    }

    if (!options.skipAllow && isAllowed(profile, config)) {
      ctx.tier = 'serve';
      ctx.analysis = {
        requestId: profile.requestId,
        canary: ctx.canary,
        tier: 'serve',
        score: 0,
        tags: ['allow'],
        reasons: ['allowlisted'],
        classes: ['allow'],
        clearance: { valid: false, reason: 'allowlisted', exp: null },
        reputation: null,
        allowed: true,
        forced: false,
        detectors: {},
        findings: {},
        privacy: ctx.privacy,
      };
      return ctx;
    }

    const vid = isSafeVisitorId(profile.cookies[config.challenge.vidCookieName])
      ? profile.cookies[config.challenge.vidCookieName]
      : null;
    const clearance = clearanceFor(profile, config, nowMs);
    const repKey = reputationKey(vid, profile);
    const repEntry = config.reputation.enabled ? reputation.get(repKey) : null;
    const reputationState = repEntry ? { flagged: Boolean(repEntry.flagged), reason: repEntry.reason, until: repEntry.until } : null;
    const databaseReputation = options.databaseReputation && options.databaseReputation.flagged === true
      ? options.databaseReputation
      : null;

    const state = {
      now: nowMs,
      requestId: profile.requestId,
      visitorId: vid,
      clearance: { valid: clearance.valid, reason: clearance.reason, exp: clearance.exp },
      reputation: reputationState,
      rng: makeRng(deriveSeed(config.secret, 'detect', profile.requestId)),
      config,
    };

    const findings = [];
    for (const name of Object.keys(DETECTORS)) {
      const detConfig = config.detectors[name];
      if (!detConfig || detConfig.enabled === false) continue;
      const detector = DETECTORS[name];
      if (!detector || typeof detector.detect !== 'function') continue;
      try {
        const finding = detector.detect(profile, config, state);
        if (finding && typeof finding === 'object') {
          findings.push({ detector: name, ...finding });
        }
      } catch (err) {
        findings.push({
          detector: name,
          points: 0,
          tags: ['detector-error'],
          reasons: [`${name}: ${err && err.message ? err.message : 'error'}`],
        });
      }
    }

    if (config.scope.thirdPartyPromptInjection === false && findings.some((finding) =>
      (Array.isArray(finding.classes) && finding.classes.includes('ai-fetcher')) ||
      (Array.isArray(finding.tags) && finding.tags.includes('webfetch:known-ai'))
    )) {
      ctx.scope.allowPromptInjection = false;
    }

    const extraTags = [];
    const extraReasons = [];
    let extraPoints = 0;
    const explicitArtex = findings.some((finding) =>
      finding.detector === 'webfetch' &&
      Array.isArray(finding.classes) &&
      finding.classes.includes('artex')
    );
    if (reputationState && reputationState.flagged) {
      extraPoints += 100;
      extraTags.push('reputation:flagged');
      extraReasons.push(`reputation flagged: ${reputationState.reason || 'automation'}`);
    }
    if (databaseReputation) {
      extraPoints += 100;
      extraTags.push('database:reputation-flagged');
      extraReasons.push('client has a persistent suspicious-behavior record');
    }
    if (explicitArtex) {
      extraTags.push('artex:forced-decoy');
      extraReasons.push('explicit ARTEX/Norma signature forced the decoy tier');
    }

    const forceTier = options.forceTier || (explicitArtex || databaseReputation ? 'decoy' : undefined);
    const decision = combineFindings(findings, config, {
      forceTier,
      extraPoints,
      extraTags: extraTags.concat(Array.isArray(options.extraTags) ? options.extraTags : []),
      extraReasons: extraReasons.concat(Array.isArray(options.extraReasons) ? options.extraReasons : []),
    });

    ctx.tier = decision.tier;
    ctx.analysis = {
      requestId: profile.requestId,
      canary: ctx.canary,
      tier: decision.tier,
      score: decision.score,
      tags: decision.tags,
      reasons: decision.reasons,
      classes: decision.classes,
      detectors: decision.detectors,
      findings: decision.detectors,
      clearance: { valid: clearance.valid, reason: clearance.reason, exp: clearance.exp },
      reputation: reputationState
        ? { flagged: true, reason: reputationState.reason, until: reputationState.until }
        : databaseReputation
          ? { flagged: true, reason: 'database-record', until: databaseReputation.expiresAt }
          : null,
      allowed: false,
      forced: Boolean(forceTier),
      handshakeSource: profile.handshake ? profile.handshake.source : 'none',
      privacy: ctx.privacy,
    };
    return ctx;
  }

  function makeProfile(req, options = {}) {
    return buildProfile(req, config, {
      body: options.body,
      handshake: options.handshake,
      requestId: options.requestId,
    });
  }

  /**
   * Analyze a Node request-like object.
   * @param {object} req
   * @param {object} [options] { body?, handshake?, now?, forceTier?, requestId? }
   */
  function analyze(req, options = {}) {
    const profile = makeProfile(req, options);
    return analyzeProfile(profile, options);
  }

  function issueChallenge(ctx) {
    const profile = ctx.profile;
    const existingVid = profile.cookies[config.challenge.vidCookieName];
    const vid = isSafeVisitorId(existingVid) ? existingVid : crypto.randomBytes(16).toString('hex');
    const vidIsNew = vid !== existingVid;
    const nowMs = Number.isFinite(ctx.now) ? ctx.now : Date.now();
    const uaHash = hashUa(profile.userAgent);
    const difficulty = ctx.privacy ? ctx.privacy.difficulty : config.challenge.difficulty;
    const nonce = buildChallengeNonce(config.secret, { vid, uaHash, now: nowMs, difficulty });
    const cookies = [];
    if (vidIsNew) {
      cookies.push(serializeCookie(config.challenge.vidCookieName, vid, {
        maxAge: 365 * 24 * 3600,
        path: '/',
        httpOnly: true,
        sameSite: 'Lax',
        secure: profile.isTls,
      }));
    }
    const challenge = {
      nonce,
      difficulty,
      vid,
      vidIsNew,
      cookies,
    };
    const response = buildChallengeResponse(ctx, challenge);
    withCookies(response.headers, cookies);
    return { ...response, challenge, cookies };
  }

  function handleVerify(profile, body) {
    metrics.verifies += 1;
    const privacyState = privacy.evaluatePrivacy(profile, config);
    if (privacyState.respectGpc || !config.privacy.enabled ||
        (config.privacy.requireConsent && !privacyState.consented)) {
      return { ok: false, status: 403, reason: 'privacy-restricted' };
    }
    const nowMs = Date.now();
    const data = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const vidCookie = profile.cookies[config.challenge.vidCookieName];
    const vid = isSafeVisitorId(vidCookie) ? vidCookie : isSafeVisitorId(data.vid) ? data.vid : null;
    if (!vid) {
      emit({ type: 'verify', result: 'missing-vid', ip: profile.ip });
      return { ok: false, status: 400, reason: 'missing-vid' };
    }
    const uaHash = hashUa(profile.userAgent);
    const nonceOk = verifyChallengeNonce(data.nonce, config.secret, {
      vid,
      uaHash,
      now: nowMs,
      nonceTtlMs: config.challenge.nonceTtlMs,
    });
    if (!nonceOk) {
      emit({ type: 'verify', result: 'bad-nonce', ip: profile.ip });
      return { ok: false, status: 400, reason: 'bad-nonce' };
    }
    const effectiveDifficulty = challengeNonceDifficulty(data.nonce);
    if (!verifyPow(data.nonce, data.answer, effectiveDifficulty === null ? config.challenge.difficulty : effectiveDifficulty)) {
      emit({ type: 'verify', result: 'bad-pow', ip: profile.ip });
      return { ok: false, status: 400, reason: 'bad-pow' };
    }

    const repKey = reputationKey(vid, profile);
    const signals = data.signals;
    if (!signals || typeof signals !== 'object' || Array.isArray(signals)) {
      reputation.flag(repKey, 'missing-browser-signals', config.reputation.ttlMs);
      metrics.flagged += 1;
      emit({ type: 'verify', result: 'missing-signals', ip: profile.ip, vid });
      return { ok: false, status: 200, flagged: true, reason: 'missing-signals' };
    }

    const evaluation = safeEvaluate(signals, profile);
    if (evaluation.flagged) {
      reputation.flag(repKey, 'browser-signals', config.detectors.browser.reputationTtlMs || config.reputation.ttlMs);
      metrics.flagged += 1;
      emit({ type: 'verify', result: 'flagged', ip: profile.ip, vid, points: evaluation.points, tags: evaluation.tags });
      return {
        ok: false,
        status: 200,
        flagged: true,
        reason: 'automation-signals',
        points: evaluation.points,
        tags: evaluation.tags,
        reasons: evaluation.reasons,
      };
    }

    const payload = { v: vid, e: nowMs + config.challenge.ttlMs };
    if (config.challenge.bindUserAgent) payload.u = uaHash;
    if (config.challenge.bindIp) payload.i = hashIp(profile.ip);
    const token = issueClearanceToken(config.secret, payload);
    const cookie = serializeCookie(config.challenge.cookieName, token, {
      maxAge: Math.floor(config.challenge.ttlMs / 1000),
      path: '/',
      httpOnly: true,
      sameSite: 'Lax',
      secure: profile.isTls,
    });
    const cookies = [cookie];
    if (vidCookie !== vid) {
      cookies.push(serializeCookie(config.challenge.vidCookieName, vid, {
        maxAge: 365 * 24 * 3600,
        path: '/',
        httpOnly: true,
        sameSite: 'Lax',
        secure: profile.isTls,
      }));
    }
    emit({ type: 'verify', result: 'ok', ip: profile.ip, vid, points: evaluation.points });
    return {
      ok: true,
      status: 200,
      token,
      cookie,
      cookies,
      expiresAt: payload.e,
      points: evaluation.points,
      tags: evaluation.tags,
    };
  }

  function handleBeacon(profile, body) {
    if (!privacy.evaluatePrivacy(profile, config).probeAllowed) {
      return { ok: false, flagged: false, reason: 'privacy-restricted' };
    }
    metrics.beacons += 1;
    const data = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const signals = data.signals && typeof data.signals === 'object' && !Array.isArray(data.signals) ? data.signals : null;
    if (!signals) {
      return { ok: false, flagged: false, reason: 'no-signals' };
    }
    const vidCookie = profile.cookies[config.challenge.vidCookieName];
    const vid = isSafeVisitorId(vidCookie) ? vidCookie : isSafeVisitorId(data.vid) ? data.vid : null;
    const evaluation = safeEvaluate(signals, profile);
    if (evaluation.flagged) {
      reputation.flag(reputationKey(vid, profile), 'browser-signals', config.detectors.browser.reputationTtlMs || config.reputation.ttlMs);
      metrics.flagged += 1;
      emit({
        type: 'beacon',
        result: 'flagged',
        ip: profile.ip,
        vid,
        points: evaluation.points,
        tags: evaluation.tags,
        reasons: evaluation.reasons,
      });
    } else {
      emit({ type: 'beacon', result: 'clean', ip: profile.ip, vid, points: evaluation.points, tags: evaluation.tags });
    }
    return {
      ok: true,
      flagged: evaluation.flagged,
      points: evaluation.points,
      tags: evaluation.tags,
      reasons: evaluation.reasons,
    };
  }

  function handleConsent(profile, body) {
    const data = body && typeof body === 'object' && !Array.isArray(body) ? body : {};
    const consent = data.consent === true || data.status === 'granted' || data.consent === 'granted';
    const revoke = data.consent === false || data.status === 'revoked' || data.consent === 'revoked';
    if (!consent && !revoke) return { ok: false, reason: 'invalid-consent-choice' };
    return {
      ok: true,
      cookie: privacy.serializeConsentCookie(config, profile, consent ? 'granted' : 'revoked'),
    };
  }

  const core = {
    config,
    isHostAllowed(host) {
      return config.scope.allowedHosts.length === 0 || hostAllowed(host, config.scope.allowedHosts);
    },
    reputation,
    _crawlerCache: crawlerCache,
    databaseClientKey,
    metrics,
    analyze,
    analyzeProfile,
    buildProfile: makeProfile,
    issueChallenge,
    handleVerify,
    handleBeacon,
    handleConsent,
    transformHtml,
    transformHeaders,
    buildDecoyResponse(ctx, options = {}) {
      return buildDecoyResponse(ctx, options);
    },
    buildChallengeResponse(ctx, challenge) {
      return buildChallengeResponse(ctx, challenge);
    },
    probeScript(ctx) {
      if (ctx && ctx.privacy && !ctx.privacy.probeAllowed) return '';
      const options = ctx && ctx.privacy
        ? { minimal: ctx.privacy.minimalSignals }
        : {};
      return buildProbeScript(config, options);
    },
    challengeScript(ctx) {
      if (ctx && ctx.privacy && (ctx.privacy.respectGpc || !config.privacy.enabled ||
          (config.privacy.requireConsent && !ctx.privacy.consented))) return '';
      const options = ctx && ctx.privacy
        ? {
            minimal: ctx.privacy.minimalSignals,
            difficulty: ctx.privacy.difficulty,
            powBudgetMs: ctx.privacy.powBudgetMs,
          }
        : {};
      return buildChallengeScript(config, options);
    },
    emit,
    getMetrics() {
      return { ...metrics };
    },
    reset() {
      reputation.clear();
      crawlerCache.clear();
      for (const key of Object.keys(metrics)) metrics[key] = 0;
    },
  };

  // Lazy require to avoid a circular dependency at load time.
  const { createMiddleware } = require('./middleware');
  const middleware = createMiddleware(core);
  core.middleware = middleware;
  core.handle = middleware;
  return core;
}

module.exports = { createCore, DETECTORS, reputationKey, clearanceFor, isAllowed, buildOrigin };
