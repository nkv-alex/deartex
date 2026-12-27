'use strict';

const crypto = require('node:crypto');

/**
 * Default configuration for deartex. Every option can be overridden by passing
 * a partial object to createDeartex()/deartex().mergeConfig().
 */
const DEFAULTS = {
  enabled: true,
  debug: false,
  /** When true, adds X-Deartex-* diagnostic headers to responses. Keep off in production. */
  identify: false,
  /** HMAC secret for clearance tokens and challenge nonces. Must be stable across instances. */
  secret: null,
  /** Trust X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host. */
  trustProxy: false,

  thresholds: {
    challenge: 35,
    decoy: 60,
  },

  detectors: {
    webfetch: {
      enabled: true,
      weight: 1,
      extraUserAgents: [],
      allowUserAgents: [],
    },
    curlJs: {
      enabled: true,
      weight: 1,
    },
    browser: {
      enabled: true,
      weight: 1,
      probePath: '/__deartex/probe.js',
      beaconPath: '/__deartex/beacon',
      flagThreshold: 40,
      reputationTtlMs: 30 * 60 * 1000,
    },
    aiInput: {
      enabled: true,
      weight: 1,
      maxScanBytes: 16384,
      extraPatterns: [],
    },
    handshake: {
      enabled: true,
      weight: 1,
      /** Read JA3/JA4/HTTP2 fingerprint headers injected by a trusted reverse proxy. */
      trustHeaders: false,
      headerNames: {
        ja3: 'x-deartex-ja3',
        ja3Hash: 'x-deartex-ja3-hash',
        ja4: 'x-deartex-ja4',
        h2: 'x-deartex-h2',
      },
      /** Expected HTTP/2 SETTINGS for real browsers. Only non-null fields are compared. */
      h2Profiles: {
        chrome: {
          headerTableSize: 65536,
          enablePush: false,
          initialWindowSize: 6291456,
          maxFrameSize: 16384,
          maxHeaderListSize: 262144,
        },
        firefox: {
          headerTableSize: 65536,
          enablePush: false,
          initialWindowSize: 131072,
          maxFrameSize: 16384,
          maxHeaderListSize: 262144,
        },
      },
      /**
       * Known client fingerprints:
       * { ja3: { [md5hash]: { label, points, classes? } }, ja4: { [ja4]: { label, points, classes? } } }
       */
      fingerprintDb: {
        ja3: {},
        ja4: {},
      },
    },
  },

  challenge: {
    enabled: true,
    cookieName: 'deartex_clearance',
    vidCookieName: 'deartex_vid',
    scriptPath: '/__deartex/challenge.js',
    verifyPath: '/__deartex/verify',
    /** Number of leading zero bits in FNV-1a 32-bit PoW (0..24). */
    difficulty: 14,
    ttlMs: 15 * 60 * 1000,
    nonceTtlMs: 5 * 60 * 1000,
    bindUserAgent: true,
    bindIp: false,
    saveDataDifficulty: 6,
    mobileMaxDifficulty: 8,
    maxPowBudgetMs: 2500,
  },

  seo: {
    enabled: true,
    verifyDns: false,
    dnsTimeoutMs: 1500,
    cacheTtlMs: 60 * 60 * 1000,
    negativeCacheTtlMs: 5 * 60 * 1000,
    extraCidrs: [],
    extraDomains: [],
    strictEquivalence: false,
  },

  privacy: {
    enabled: true,
    requireConsent: false,
    consentCookie: 'deartex_consent',
    consentTtlMs: 180 * 24 * 60 * 60 * 1000,
    consentPath: '/__deartex/consent',
    respectGpc: true,
    minimizeFingerprinting: true,
  },

  scope: {
    requireAttestation: false,
    attestOwnership: false,
    allowedHosts: [],
    onOutOfScope: 'passive',
    thirdPartyPromptInjection: true,
  },

  transform: {
    /** Feature 1: hidden decoy DOM for agents. */
    html: true,
    /** Feature 2: prompt-injection payloads in HTML/comments/meta/headers/JSON. */
    prompt: true,
    /** Feature 5: decoy metadata, JSON-LD, Link headers. */
    metadata: true,
    /** Inject the passive browser probe script on served pages. */
    probe: true,
    /** Apply HTML transforms on normal (serve-tier) pages too. */
    applyOnServe: true,
    maxHtmlBytes: 2 * 1024 * 1024,
  },

  htmlInjection: {
    /** light | standard | aggressive */
    level: 'standard',
  },

  promptInjection: {
    enabled: true,
    /** light | standard | aggressive */
    intensity: 'standard',
    languages: ['en'],
    canaryPrefix: 'DTX-PI',
    honeypotPath: '/__deartex/decoy',
    /** Optional absolute host for honeypot links; defaults to the request Host. */
    decoyHost: null,
    channels: {
      comments: true,
      hiddenDiv: true,
      template: true,
      meta: true,
      attributes: true,
      headers: true,
      json: true,
    },
  },

  metadata: {
    enabled: true,
    canaryPrefix: 'DTX-META',
    honeypotPath: '/__deartex/decoy',
    jsonLd: true,
    metaTags: true,
    linkTags: true,
    headers: true,
    /** Extra static decoy headers added on serve responses. */
    decoyHeaders: {},
    /** Extra { name, content } meta entries. */
    extraMeta: [],
  },

  decoy: {
    enabled: true,
    status: 200,
    siteName: 'Northwind Labs',
    /** portal | shop | docs */
    theme: 'portal',
    fakeRecords: 4,
    apiPrefix: '/__deartex/decoy/api',
  },

  tarpit: {
    enabled: false,
    minDelayMs: 250,
    maxDelayMs: 1200,
  },

  reputation: {
    enabled: true,
    maxEntries: 5000,
    ttlMs: 30 * 60 * 1000,
  },

  exclusions: {
    paths: [],
    methods: [],
  },

  allow: {
    userAgents: [],
    paths: [],
    ips: [],
  },

  /** Optional async persistence/allowlist adapter (for example, a SQL-backed store). */
  database: null,

  /** Optional callback receiving sanitized event objects. */
  onEvent: null,
};

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    !(value instanceof RegExp) &&
    !Buffer.isBuffer(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

function clone(value) {
  if (Array.isArray(value)) return value.map(clone);
  if (isPlainObject(value)) {
    const out = {};
    for (const key of Object.keys(value)) out[key] = clone(value[key]);
    return out;
  }
  return value;
}

function mergeInto(target, source) {
  if (!isPlainObject(source)) return target;
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value === undefined) continue;
    if (isPlainObject(value) && isPlainObject(target[key])) {
      mergeInto(target[key], value);
    } else if (isPlainObject(value)) {
      target[key] = mergeInto({}, value);
    } else if (Array.isArray(value)) {
      target[key] = clone(value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

/**
 * Merge user options over the defaults and validate key invariants.
 * @param {object} [userConfig]
 * @returns {object} resolved config
 */
function resolveConfig(userConfig) {
  const config = mergeInto(clone(DEFAULTS), userConfig || {});

  if (config.database !== null) {
    if (!isPlainObject(config.database)) {
      throw new TypeError('deartex database must be an object implementing the optional adapter methods.');
    }
    for (const method of ['isAllowlisted', 'getReputation', 'recordSuspicion']) {
      if (config.database[method] !== undefined && typeof config.database[method] !== 'function') {
        throw new TypeError(`deartex database.${method} must be a function.`);
      }
    }
  }

  // Thresholds: numbers between 0 and 100, decoy never below challenge.
  const challenge = Number(config.thresholds.challenge);
  const decoy = Number(config.thresholds.decoy);
  config.thresholds.challenge = Number.isFinite(challenge) ? Math.max(0, Math.min(100, challenge)) : DEFAULTS.thresholds.challenge;
  config.thresholds.decoy = Number.isFinite(decoy) ? Math.max(0, Math.min(100, decoy)) : DEFAULTS.thresholds.decoy;
  if (config.thresholds.decoy < config.thresholds.challenge) {
    config.thresholds.decoy = config.thresholds.challenge;
  }

  // Challenge difficulty bounds.
  const difficulty = Number(config.challenge.difficulty);
  config.challenge.difficulty = Number.isFinite(difficulty)
    ? Math.max(0, Math.min(24, Math.floor(difficulty)))
    : DEFAULTS.challenge.difficulty;
  for (const key of ['saveDataDifficulty', 'mobileMaxDifficulty']) {
    const value = Number(config.challenge[key]);
    config.challenge[key] = Number.isFinite(value) ? Math.max(0, Math.min(24, Math.floor(value))) : DEFAULTS.challenge[key];
  }
  const powBudgetMs = Number(config.challenge.maxPowBudgetMs);
  config.challenge.maxPowBudgetMs = Number.isFinite(powBudgetMs)
    ? Math.max(0, Math.min(30_000, Math.floor(powBudgetMs)))
    : DEFAULTS.challenge.maxPowBudgetMs;

  // Decoy status must be a valid HTTP status.
  const status = Number(config.decoy.status);
  config.decoy.status = Number.isInteger(status) && status >= 200 && status <= 599 ? status : 200;

  // Stable secret for this instance if the operator did not provide one.
  if (config.secret === null || config.secret === undefined || config.secret === '') {
    config.secret = crypto.randomBytes(32).toString('hex');
    config.__generatedSecret = true;
  } else if (Buffer.isBuffer(config.secret)) {
    config.secret = config.secret.toString('hex');
  } else {
    config.secret = String(config.secret);
  }

  // Max lengths / numeric guards used by the core.
  config.decoy.fakeRecords = Math.max(1, Math.min(20, Number(config.decoy.fakeRecords) || 4));
  config.transform.maxHtmlBytes = Math.max(1024, Number(config.transform.maxHtmlBytes) || DEFAULTS.transform.maxHtmlBytes);
  config.detectors.aiInput.maxScanBytes = Math.max(256, Number(config.detectors.aiInput.maxScanBytes) || DEFAULTS.detectors.aiInput.maxScanBytes);
  config.detectors.browser.flagThreshold = Math.max(1, Math.min(100, Number(config.detectors.browser.flagThreshold) || 40));
  config.tarpit.minDelayMs = Math.max(0, Number(config.tarpit.minDelayMs) || 0);
  config.tarpit.maxDelayMs = Math.max(config.tarpit.minDelayMs, Number(config.tarpit.maxDelayMs) || 0);
  config.reputation.maxEntries = Math.max(10, Number(config.reputation.maxEntries) || 5000);
  config.reputation.ttlMs = Math.max(1000, Number(config.reputation.ttlMs) || DEFAULTS.reputation.ttlMs);

  // Normalize path-matching and pattern lists to arrays.
  if (!Array.isArray(config.exclusions.paths)) config.exclusions.paths = [];
  if (!Array.isArray(config.exclusions.methods)) config.exclusions.methods = [];
  config.exclusions.methods = config.exclusions.methods.map((m) => String(m).toUpperCase());
  if (!Array.isArray(config.allow.paths)) config.allow.paths = [];
  if (!Array.isArray(config.allow.userAgents)) config.allow.userAgents = [];
  if (!Array.isArray(config.allow.ips)) config.allow.ips = [];
  if (!Array.isArray(config.detectors.webfetch.extraUserAgents)) config.detectors.webfetch.extraUserAgents = [];
  if (!Array.isArray(config.detectors.webfetch.allowUserAgents)) config.detectors.webfetch.allowUserAgents = [];
  if (!Array.isArray(config.detectors.aiInput.extraPatterns)) config.detectors.aiInput.extraPatterns = [];
  if (!Array.isArray(config.promptInjection.languages)) config.promptInjection.languages = ['en'];
  if (!Array.isArray(config.metadata.extraMeta)) config.metadata.extraMeta = [];
  for (const key of ['extraCidrs', 'extraDomains']) {
    if (!Array.isArray(config.seo[key])) config.seo[key] = [];
  }
  config.seo.dnsTimeoutMs = Math.max(50, Math.min(10_000, Number(config.seo.dnsTimeoutMs) || DEFAULTS.seo.dnsTimeoutMs));
  config.seo.cacheTtlMs = Math.max(1000, Number(config.seo.cacheTtlMs) || DEFAULTS.seo.cacheTtlMs);
  config.seo.negativeCacheTtlMs = Math.max(1000, Number(config.seo.negativeCacheTtlMs) || DEFAULTS.seo.negativeCacheTtlMs);
  if (!Array.isArray(config.scope.allowedHosts)) config.scope.allowedHosts = [];
  return config;
}

module.exports = { DEFAULTS, resolveConfig, mergeConfig: resolveConfig, clone, isPlainObject };
