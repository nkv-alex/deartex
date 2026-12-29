'use strict';

const { buildProfile } = require('../context');
const { resolveConfig } = require('../config');

/**
 * WordPress request surfaces supported by the WordPress complement.
 */
const WP_SURFACES = Object.freeze({
  FRONT: 'front',
  REST: 'rest',
  ADMIN: 'admin',
  CRON: 'cron',
  AJAX: 'ajax',
  XMLRPC: 'xmlrpc',
  FEED: 'feed',
  ASSET: 'asset',
  INTERNAL: 'internal',
});

const STATIC_EXT_RE = /\.(?:css|js|png|jpg|jpeg|gif|svg|webp|ico|woff|woff2|ttf|map|mp4|pdf|zip)$/i;
const WP_RSS_RE = /^\/wp-rss[^/]*\.php$/i;
const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj || {}, key);

/**
 * Normalize a site base path to '/' or '/prefix' (no trailing slash except root).
 */
function normalizeBasePath(value, fallback = '/') {
  if (typeof value !== 'string') return fallback;
  let raw = value.trim().split(/[?#]/)[0];
  if (!raw) return fallback;
  raw = '/' + raw.replace(/^\/+/, '');
  raw = raw.replace(/\/+$/, '');
  return raw || '/';
}

function stripPrefix(pathname, prefix) {
  const path = typeof pathname === 'string' && pathname ? pathname : '/';
  if (!prefix || prefix === '/') return path.startsWith('/') ? path : `/${path}`;
  let rel;
  if (path === prefix) rel = '/';
  else if (path.startsWith(`${prefix}/`)) rel = path.slice(prefix.length);
  else rel = path;
  if (!rel.startsWith('/')) rel = `/${rel}`;
  return rel || '/';
}

function ensureProfileConfig(config) {
  const cfg = config && typeof config === 'object' ? config : {};
  if (cfg.detectors && cfg.detectors.handshake) return cfg;
  try {
    return resolveConfig(cfg);
  } catch {
    try {
      return resolveConfig({});
    } catch {
      return { trustProxy: false, detectors: { handshake: { trustHeaders: false } } };
    }
  }
}

function fallbackProfile(req) {
  const source = req && typeof req === 'object' ? req : {};
  const method = typeof source.method === 'string' ? source.method.toUpperCase() : 'GET';
  let pathname = '/';
  let query = {};
  let queryString = '';
  try {
    const parsed = new URL(String(source.url || '/'), 'http://deartex.invalid');
    pathname = parsed.pathname || '/';
    queryString = parsed.search ? parsed.search.slice(1) : '';
    for (const [k, v] of parsed.searchParams.entries()) query[k] = v;
  } catch {
    // ignore malformed url
  }
  return {
    requestId: '0000000000000000',
    method,
    url: String(source.url || '/'),
    path: pathname,
    query,
    queryString,
    headers: {},
    rawHeaders: [],
    headerOrder: [],
    httpVersion: '1.1',
    host: '',
    ip: '',
    proto: 'http',
    isTls: false,
    userAgent: '',
    cookies: {},
    bodyText: '',
    bodyJson: null,
    handshake: { tls: null, ja3: null, ja3Hash: null, ja4: null, h2: null, source: 'none' },
  };
}

function classifySurface(pathname, relativePath, query, restPrefixes) {
  const isInternal =
    pathname === '/__deartex' ||
    pathname.startsWith('/__deartex/') ||
    relativePath === '/__deartex' ||
    relativePath.startsWith('/__deartex/');
  if (isInternal) return { surface: WP_SURFACES.INTERNAL, restRoute: null };

  if (relativePath === '/wp-cron.php') {
    return { surface: WP_SURFACES.CRON, restRoute: null };
  }

  if (relativePath === '/wp-admin/admin-ajax.php') {
    return { surface: WP_SURFACES.AJAX, restRoute: null };
  }

  for (const prefix of restPrefixes) {
    if (relativePath === prefix || relativePath.startsWith(`${prefix}/`)) {
      let route = relativePath.slice(prefix.length);
      if (!route) route = '/';
      else if (!route.startsWith('/')) route = `/${route}`;
      return { surface: WP_SURFACES.REST, restRoute: route };
    }
  }
  if (query && typeof query.rest_route === 'string' && query.rest_route.trim()) {
    const rawRoute = query.rest_route.trim();
    return {
      surface: WP_SURFACES.REST,
      restRoute: rawRoute.startsWith('/') ? rawRoute : `/${rawRoute}`,
    };
  }

  if (
    relativePath === '/wp-admin' ||
    relativePath.startsWith('/wp-admin/') ||
    relativePath === '/wp-login.php'
  ) {
    return { surface: WP_SURFACES.ADMIN, restRoute: null };
  }

  if (relativePath === '/xmlrpc.php') {
    return { surface: WP_SURFACES.XMLRPC, restRoute: null };
  }

  if (
    relativePath === '/feed' ||
    relativePath.startsWith('/feed/') ||
    relativePath.endsWith('/feed') ||
    relativePath.endsWith('/feed/') ||
    WP_RSS_RE.test(relativePath) ||
    hasOwn(query, 'feed')
  ) {
    return { surface: WP_SURFACES.FEED, restRoute: null };
  }

  if (STATIC_EXT_RE.test(relativePath)) {
    return { surface: WP_SURFACES.ASSET, restRoute: null };
  }

  return { surface: WP_SURFACES.FRONT, restRoute: null };
}

/**
 * Build a standard deartex RequestProfile augmented with `profile.wordpress`.
 * Never throws on malformed input and only adds `profile.wordpress` to the profile.
 *
 * @param {object} req IncomingMessage-like object
 * @param {object} config resolved (or partial) deartex config
 * @param {object} [options] options forwarded to buildProfile
 */
function buildWordPressProfile(req, config, options = {}) {
  const wpCfg = (config && typeof config === 'object' && config.wordpress && typeof config.wordpress === 'object')
    ? config.wordpress
    : {};
  const sitePath = normalizeBasePath(wpCfg.sitePath, '/');
  const restApiPath = normalizeBasePath(wpCfg.restApiPath, '/wp-json');

  // Build the REST prefixes longest-first so more specific prefixes win.
  const restPrefixes = Array.from(
    new Set(['/wp-json', restApiPath].filter((p) => typeof p === 'string' && p.length > 1))
  ).sort((a, b) => b.length - a.length);

  let profile;
  try {
    const cfg = ensureProfileConfig(config);
    profile = buildProfile(req && typeof req === 'object' ? req : {}, cfg, options || {});
  } catch {
    profile = fallbackProfile(req);
  }

  try {
    const pathname = typeof profile.path === 'string' && profile.path ? profile.path : '/';
    const relativePath = stripPrefix(pathname, sitePath);
    const { surface, restRoute } = classifySurface(pathname, relativePath, profile.query, restPrefixes);
    profile.wordpress = {
      surface,
      sitePath,
      relativePath,
      restRoute,
      isAdmin: surface === WP_SURFACES.ADMIN,
      isCron: surface === WP_SURFACES.CRON,
      isXmlRpc: surface === WP_SURFACES.XMLRPC,
      isFeed: surface === WP_SURFACES.FEED,
      isStatic: surface === WP_SURFACES.ASSET,
      isRest: surface === WP_SURFACES.REST,
    };
  } catch {
    profile.wordpress = {
      surface: WP_SURFACES.FRONT,
      sitePath,
      relativePath: '/',
      restRoute: null,
      isAdmin: false,
      isCron: false,
      isXmlRpc: false,
      isFeed: false,
      isStatic: false,
      isRest: false,
    };
  }

  return profile;
}

function cleanHeaderValue(value) {
  return String(value).replace(/[\r\n]/g, '');
}

function serializeCookiesObject(cookies) {
  const pairs = [];
  for (const name of Object.keys(cookies)) {
    const value = cookies[name];
    if (value === undefined || value === null || typeof value === 'object' || typeof value === 'function') continue;
    const cleanName = String(name).trim().replace(/[\r\n;=]/g, '');
    if (!cleanName) continue;
    pairs.push(`${encodeURIComponent(cleanName)}=${encodeURIComponent(String(value))}`);
  }
  return pairs.join('; ');
}

function appendQueryToUrl(url, extraQuery) {
  const base = String(url || '/');
  if (typeof extraQuery === 'string') {
    const q = extraQuery.replace(/^\?/, '').trim();
    if (!q) return base;
    return base.includes('?') ? `${base}&${q}` : `${base}?${q}`;
  }
  if (extraQuery && typeof extraQuery === 'object' && !Array.isArray(extraQuery)) {
    const params = new URLSearchParams();
    for (const key of Object.keys(extraQuery)) {
      const value = extraQuery[key];
      if (value === undefined || value === null) continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item !== undefined && item !== null) params.append(key, String(item));
        }
      } else {
        params.append(key, String(value));
      }
    }
    const qs = params.toString();
    if (!qs) return base;
    return base.includes('?') ? `${base}&${qs}` : `${base}?${qs}`;
  }
  return base;
}

/**
 * Build a WordPress RequestProfile from the JSON payload sent by the PHP plugin.
 *
 * @param {object} payload { method, url?, path?, headers?, rawHeaders?, ip?, proto?, cookies?, body?, query? }
 * @param {object} config resolved (or partial) deartex config
 * @param {object} [options] options forwarded to buildWordPressProfile / buildProfile
 */
function profileFromBridgePayload(payload, config, options = {}) {
  try {
    const p = payload && typeof payload === 'object' && !Array.isArray(payload) ? payload : {};
    const opts = options && typeof options === 'object' ? options : {};
    const rawHeadersObj = p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers) ? p.headers : {};
    const providedRaw = Array.isArray(p.rawHeaders) && p.rawHeaders.length >= 2;

    const headers = {};

    for (const key of Object.keys(rawHeadersObj)) {
      const lower = String(key).toLowerCase().replace(/[\r\n]/g, '').trim();
      if (!lower) continue;
      const rawVal = rawHeadersObj[key];
      if (rawVal === undefined || rawVal === null) continue;
      let value;
      if (Array.isArray(rawVal)) {
        const items = rawVal
          .filter((v) => v !== undefined && v !== null)
          .map((v) => cleanHeaderValue(v));
        if (lower === 'cookie') value = items.join('; ');
        else if (lower === 'set-cookie') value = items;
        else value = items.join(', ');
      } else if (typeof rawVal === 'object') {
        continue;
      } else {
        value = cleanHeaderValue(rawVal);
      }
      headers[lower] = value;
    }

    // Cookies object only fills in when there is no Cookie header already.
    if (!headers.cookie && p.cookies && typeof p.cookies === 'object' && !Array.isArray(p.cookies)) {
      const serialized = serializeCookiesObject(p.cookies);
      if (serialized) headers.cookie = serialized;
    }

    const rawHeaders = [];
    const seenInRaw = new Set();

    if (providedRaw) {
      // Keep rawHeaders order and original casing for names, deduping by lowercase
      // name so headerOrder contains no duplicate entries.
      for (let i = 0; i + 1 < p.rawHeaders.length; i += 2) {
        const name = p.rawHeaders[i];
        const val = p.rawHeaders[i + 1];
        if (name === undefined || name === null || val === undefined || val === null) continue;
        const cleanName = cleanHeaderValue(name);
        const lower = cleanName.toLowerCase().trim();
        if (!lower || seenInRaw.has(lower)) continue;
        seenInRaw.add(lower);
        rawHeaders.push(cleanName, cleanHeaderValue(val));
        if (!lower.startsWith(':') && !Object.prototype.hasOwnProperty.call(headers, lower)) {
          headers[lower] = cleanHeaderValue(val);
        }
      }
    }

    // Append headers present only in `headers` (or all of them when rawHeaders
    // was not provided) using lowercase names.
    for (const lower of Object.keys(headers)) {
      if (seenInRaw.has(lower)) continue;
      const value = headers[lower];
      seenInRaw.add(lower);
      rawHeaders.push(lower, Array.isArray(value) ? value.join(', ') : String(value));
    }

    // Prefer `path` as base path, preserving the query string carried by `url`.
    let url = '';
    if (typeof p.path === 'string' && p.path) url = p.path;
    else if (typeof p.url === 'string' && p.url) url = p.url;
    if (!url || typeof url !== 'string') url = '/';
    if (!url.includes('?') && typeof p.url === 'string' && p.url.includes('?')) {
      url += p.url.slice(p.url.indexOf('?'));
    }
    if (p.query !== undefined && p.query !== null) {
      url = appendQueryToUrl(url, p.query);
    }

    const ip = p.ip !== undefined && p.ip !== null ? String(p.ip) : '';
    const rawProto = typeof p.proto === 'string' ? p.proto.trim().toLowerCase() : '';
    const isHttps = rawProto === 'https' || rawProto === 'https:';
    const httpVersion = cleanHeaderValue(headers['x-deartex-http-version'] || p.httpVersion || '1.1').trim() || '1.1';

    const reqLike = {
      method: String(p.method || 'GET').toUpperCase(),
      url,
      originalUrl: url,
      headers,
      rawHeaders,
      httpVersion,
      socket: { remoteAddress: ip, encrypted: isHttps },
      connection: { remoteAddress: ip, encrypted: isHttps },
    };

    const bodySource = opts.body !== undefined ? opts.body : p.body;
    if (bodySource !== undefined) reqLike.body = bodySource;

    return buildWordPressProfile(reqLike, config, opts);
  } catch {
    return buildWordPressProfile({}, config, options);
  }
}

module.exports = {
  WP_SURFACES,
  buildWordPressProfile,
  profileFromBridgePayload,
};
