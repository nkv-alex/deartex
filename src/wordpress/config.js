'use strict';

const { DEFAULTS, resolveConfig, clone, isPlainObject } = require('../config');
const { WP_SURFACES } = require('./context');

/**
 * WordPress-specific defaults merged on top of deartex DEFAULTS.
 * Note: path patterns use `src/utils/paths.js` prefix semantics (no globs).
 */
const WORDPRESS_DEFAULTS = {
  exclusions: {
    paths: [
      '/wp-cron.php',
      '/wp-admin/admin-ajax.php',
      '/wp-includes',
      '/wp-content/uploads',
      '/favicon.ico',
      '/robots.txt',
    ],
    methods: ['OPTIONS'],
  },
  wordpress: {
    sitePath: '/',
    restApiPath: '/wp-json/',
    excludeWpCron: true,
    excludeAdminAjax: true,
    proxy: {
      upstream: null,
      timeoutMs: 15000,
    },
    bridge: {
      enabled: false,
      path: '/__deartex/wp/decide',
      transformPath: '/__deartex/wp/transform',
      secret: null,
      allowedIps: ['127.0.0.1', '::1'],
      clockSkewMs: 30000,
      maxBodyBytes: 2097152,
    },
  },
};

/**
 * Deep merge with the exact semantics of `mergeInto` from `src/config.js`:
 * plain objects merge recursively, arrays are replaced (cloned), undefined skipped.
 */
function mergeIntoLike(target, source) {
  if (!isPlainObject(source)) return target;
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value === undefined) continue;
    if (isPlainObject(value) && isPlainObject(target[key])) {
      mergeIntoLike(target[key], value);
    } else if (isPlainObject(value)) {
      target[key] = mergeIntoLike({}, value);
    } else if (Array.isArray(value)) {
      target[key] = clone(value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

function validateSitePath(sitePath) {
  if (
    typeof sitePath !== 'string' ||
    !sitePath.startsWith('/') ||
    sitePath.startsWith('//') ||
    sitePath.includes('..') ||
    sitePath.includes('\\')
  ) {
    throw new TypeError('wordpress.sitePath must be an absolute path starting with "/" (not "//") without ".." or "\\".');
  }
}

function validateUpstream(upstream) {
  if (upstream === null || upstream === undefined) return;
  if (typeof upstream !== 'string' || !upstream.trim()) {
    throw new TypeError('wordpress.proxy.upstream must be null or a valid http(s) URL.');
  }
  let parsed;
  try {
    parsed = new URL(upstream);
  } catch {
    throw new TypeError('wordpress.proxy.upstream must be a valid http(s) URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new TypeError('wordpress.proxy.upstream must use http: or https: protocol.');
  }
  if (parsed.username || parsed.password) {
    throw new TypeError('wordpress.proxy.upstream must not contain userinfo (username/password).');
  }
}

function normalizeBridgeConfig(bridge) {
  if (!isPlainObject(bridge)) {
    throw new TypeError('wordpress.bridge must be an object.');
  }
  const defaults = WORDPRESS_DEFAULTS.wordpress.bridge;
  const skew = Number(bridge.clockSkewMs);
  bridge.clockSkewMs = Number.isFinite(skew) ? Math.max(1000, skew) : defaults.clockSkewMs;
  const maxBody = Number(bridge.maxBodyBytes);
  bridge.maxBodyBytes = Number.isFinite(maxBody) ? Math.max(1024, maxBody) : defaults.maxBodyBytes;

  if (!Array.isArray(bridge.allowedIps)) {
    throw new TypeError('wordpress.bridge.allowedIps must be an array.');
  }
  if (bridge.secret !== null && typeof bridge.secret !== 'string') {
    throw new TypeError('wordpress.bridge.secret must be a string or null.');
  }
}

// WordPress options accepted either under `wordpress` or at top level.
const WP_TOP_LEVEL_KEYS = [
  'sitePath',
  'restApiPath',
  'excludeWpCron',
  'excludeAdminAjax',
  'proxy',
  'bridge',
];

/**
 * Resolve deartex + WordPress configuration.
 * @param {object} [userConfig]
 * @returns {object} resolved config (including `config.wordpress`)
 */
function resolveWordPressConfig(userConfig) {
  const merged = mergeIntoLike(clone(DEFAULTS), WORDPRESS_DEFAULTS);
  const input = isPlainObject(userConfig) ? userConfig : {};
  mergeIntoLike(merged, input);

  // Support top-level convenience keys when not overridden inside `wordpress`.
  for (const key of WP_TOP_LEVEL_KEYS) {
    if (input[key] !== undefined && (!isPlainObject(input.wordpress) || input.wordpress[key] === undefined)) {
      if (isPlainObject(input[key]) && isPlainObject(merged.wordpress[key])) {
        mergeIntoLike(merged.wordpress[key], input[key]);
      } else if (Array.isArray(input[key])) {
        merged.wordpress[key] = clone(input[key]);
      } else if (!isPlainObject(input[key])) {
        merged.wordpress[key] = input[key];
      }
    }
  }

  const wp = merged.wordpress || {};
  validateSitePath(wp.sitePath);
  validateUpstream(wp.proxy ? wp.proxy.upstream : null);
  normalizeBridgeConfig(wp.bridge);

  // Allow disabling the built-in wp-cron / admin-ajax exclusions.
  if (!isPlainObject(merged.exclusions)) merged.exclusions = { paths: [], methods: [] };
  if (Array.isArray(merged.exclusions.paths)) {
    let paths = merged.exclusions.paths;
    if (wp.excludeWpCron === false) {
      paths = paths.filter((p) => !(typeof p === 'string' && (p === '/wp-cron.php' || p === '/wp-cron.php/**')));
    }
    if (wp.excludeAdminAjax === false) {
      paths = paths.filter((p) => !(typeof p === 'string' && (p === '/wp-admin/admin-ajax.php' || p === '/wp-admin/admin-ajax.php/**')));
    }
    merged.exclusions.paths = paths;
  }

  // Final validation/normalization delegated to core resolveConfig.
  const resolved = resolveConfig(merged);
  if (!resolved.wordpress) resolved.wordpress = clone(WORDPRESS_DEFAULTS.wordpress);
  return resolved;
}

module.exports = {
  WORDPRESS_DEFAULTS,
  resolveWordPressConfig,
  WP_SURFACES,
};
