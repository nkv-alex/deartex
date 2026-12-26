'use strict';

const crypto = require('node:crypto');
const { header, parseCookies, normalizeIp, clientIp } = require('./utils/headers');
const { md5Hex, sha256Hex } = require('./utils/random');

const BODY_LIMIT = 64 * 1024;

/** Canonical hash for HTTP/2 SETTINGS fingerprints (first 16 hex of SHA-256). */
function hashH2Settings(settings) {
  if (!settings || typeof settings !== 'object') return null;
  const keys = [
    'headerTableSize',
    'enablePush',
    'initialWindowSize',
    'maxFrameSize',
    'maxConcurrentStreams',
    'maxHeaderListSize',
  ];
  const parts = [];
  for (const key of keys) {
    if (settings[key] === undefined || settings[key] === null) continue;
    let value = settings[key];
    if (typeof value === 'boolean') value = value ? 1 : 0;
    parts.push(`${key}=${Number(value)}`);
  }
  if (parts.length === 0) return null;
  return crypto.createHash('sha256').update(parts.join(';')).digest('hex').slice(0, 16);
}

function parseHeaderOrder(rawHeaders) {
  if (!Array.isArray(rawHeaders) || rawHeaders.length < 2) return [];
  const order = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i]).toLowerCase();
    if (name.startsWith(':')) continue;
    order.push(name);
  }
  return order;
}

function parseH2Header(value) {
  if (!value) return null;
  const raw = String(value).trim();
  if (!raw) return null;
  if (raw.startsWith('{')) {
    try {
      const settings = JSON.parse(raw);
      return { settings, hash: hashH2Settings(settings) };
    } catch {
      return { settings: null, hash: sha256Hex(raw).slice(0, 16) };
    }
  }
  return { settings: null, hash: raw.slice(0, 64) };
}

function readNativeH2(req) {
  try {
    const session = (req.stream && req.stream.session) || req.session || null;
    if (session && session.remoteSettings && typeof session.remoteSettings === 'object') {
      const settings = { ...session.remoteSettings };
      return { settings, hash: hashH2Settings(settings) };
    }
  } catch {
    // ignore
  }
  return null;
}

function buildTlsInfo(req) {
  const sock = req && req.socket;
  if (!sock) return null;
  const encrypted = Boolean(sock.encrypted);
  const hasApi = typeof sock.getProtocol === 'function' || typeof sock.getCipher === 'function';
  if (!encrypted && !hasApi) return null;
  try {
    const cipher = typeof sock.getCipher === 'function' ? sock.getCipher() : null;
    return {
      protocol: typeof sock.getProtocol === 'function' ? sock.getProtocol() : null,
      cipher: cipher ? cipher.name || null : null,
      cipherVersion: cipher ? cipher.version || null : null,
      alpn: sock.alpnProtocol || null,
      sni: sock.servername || null,
      reused: typeof sock.isSessionReused === 'function' ? Boolean(sock.isSessionReused()) : null,
    };
  } catch {
    return null;
  }
}

function bodyToText(body) {
  if (body === undefined || body === null) return '';
  try {
    if (Buffer.isBuffer(body)) return body.subarray(0, BODY_LIMIT).toString('utf8');
    if (typeof body === 'string') return body.slice(0, BODY_LIMIT);
    if (typeof body === 'object') return JSON.stringify(body).slice(0, BODY_LIMIT);
    return String(body).slice(0, BODY_LIMIT);
  } catch {
    return '';
  }
}

/**
 * Build the normalized RequestProfile consumed by every detector/transformer.
 * @param {object} req Node IncomingMessage-like object
 * @param {object} config resolved config
 * @param {object} [options] { body?, handshake?, requestId? }
 */
function buildProfile(req, config, options = {}) {
  const source = req || {};
  const rawHeadersObj = source.headers && typeof source.headers === 'object' ? source.headers : {};
  const headers = {};
  for (const key of Object.keys(rawHeadersObj)) {
    const value = rawHeadersObj[key];
    if (value === undefined) continue;
    headers[String(key).toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
  }

  const rawHeaders = Array.isArray(source.rawHeaders) ? source.rawHeaders.slice() : [];
  let headerOrder = parseHeaderOrder(rawHeaders);
  if (headerOrder.length === 0) headerOrder = Object.keys(headers);

  const rawUrl = source.originalUrl || source.url || '/';
  let parsed;
  try {
    parsed = new URL(String(rawUrl), 'http://deartex.invalid');
  } catch {
    parsed = new URL('http://deartex.invalid/');
  }
  const query = {};
  for (const [key, value] of parsed.searchParams.entries()) query[key] = value;

  let proto = source.socket && source.socket.encrypted ? 'https' : 'http';
  if (config.trustProxy) {
    const forwardedProto = header(headers, 'x-forwarded-proto');
    if (forwardedProto) {
      proto = forwardedProto.split(',')[0].trim().toLowerCase() === 'https' ? 'https' : 'http';
    }
  }

  let host = header(headers, 'host');
  if (config.trustProxy) {
    const forwardedHost = header(headers, 'x-forwarded-host');
    if (forwardedHost) host = forwardedHost.split(',')[0].trim();
  }

  const ip = clientIp(source, headers, config.trustProxy);
  const cookies = parseCookies(header(headers, 'cookie'));

  const bodySource = options.body !== undefined ? options.body : source.body;
  const bodyText = bodyToText(bodySource);
  let bodyJson = null;
  if (bodyText) {
    const trimmed = bodyText.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        bodyJson = JSON.parse(trimmed);
      } catch {
        bodyJson = null;
      }
    }
  }

  const tls = buildTlsInfo(source);

  // Handshake fingerprints: explicit option, req.deartexHandshake, or trusted proxy headers.
  const hsConfig = config.detectors.handshake;
  const hsOverride = options.handshake || source.deartexHandshake || null;
  let ja3 = null;
  let ja3Hash = null;
  let ja4 = null;
  let h2 = null;
  let fpSource = 'none';

  if (hsOverride && typeof hsOverride === 'object') {
    const oJa3 = hsOverride.ja3 || null;
    ja3 = oJa3 ? String(oJa3) : null;
    ja3Hash = hsOverride.ja3Hash ? String(hsOverride.ja3Hash) : ja3 ? md5Hex(ja3) : null;
    ja4 = hsOverride.ja4 ? String(hsOverride.ja4) : null;
    if (hsOverride.h2) {
      if (typeof hsOverride.h2 === 'string') h2 = parseH2Header(hsOverride.h2);
      else if (hsOverride.h2.settings) h2 = { settings: hsOverride.h2.settings, hash: hsOverride.h2.hash || hashH2Settings(hsOverride.h2.settings) };
      else if (hsOverride.h2.hash) h2 = { settings: null, hash: String(hsOverride.h2.hash) };
    }
    if (ja3 || ja4 || h2) fpSource = 'option';
  } else if (hsConfig.trustHeaders) {
    const names = hsConfig.headerNames || {};
    const hJa3 = header(headers, names.ja3 || 'x-deartex-ja3');
    const hJa3Hash = header(headers, names.ja3Hash || 'x-deartex-ja3-hash');
    const hJa4 = header(headers, names.ja4 || 'x-deartex-ja4');
    const hH2 = header(headers, names.h2 || 'x-deartex-h2');
    if (hJa3) ja3 = hJa3.slice(0, 512);
    if (hJa3Hash) ja3Hash = hJa3Hash.slice(0, 128).toLowerCase();
    else if (ja3) ja3Hash = md5Hex(ja3);
    if (hJa4) ja4 = hJa4.slice(0, 256);
    if (hH2) h2 = parseH2Header(hH2);
    if (ja3 || ja4 || h2) fpSource = 'headers';
  }

  if (!h2) {
    const nativeH2 = readNativeH2(source);
    if (nativeH2) {
      h2 = nativeH2;
      if (fpSource === 'none') fpSource = 'socket';
    }
  }
  if (fpSource === 'none' && tls) fpSource = 'socket';

  const handshake = {
    tls,
    ja3,
    ja3Hash,
    ja4,
    h2,
    source: fpSource,
  };

  const requestId = options.requestId || crypto.randomBytes(8).toString('hex');

  return {
    requestId,
    method: String(source.method || 'GET').toUpperCase(),
    url: String(rawUrl),
    path: parsed.pathname || '/',
    query,
    queryString: parsed.search ? parsed.search.slice(1) : '',
    headers,
    rawHeaders,
    headerOrder,
    httpVersion: String(source.httpVersion || (source.httpVersionMajor === 2 ? '2.0' : '1.1')),
    host,
    ip,
    proto,
    isTls: proto === 'https',
    userAgent: header(headers, 'user-agent'),
    cookies,
    bodyText,
    bodyJson,
    handshake,
  };
}

module.exports = { buildProfile, hashH2Settings, parseHeaderOrder, BODY_LIMIT };
