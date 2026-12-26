'use strict';

/** Header, cookie, query and IP helpers. */

function normalizeHeaders(headers) {
  const out = {};
  if (!headers || typeof headers !== 'object') return out;
  for (const key of Object.keys(headers)) {
    const value = headers[key];
    if (value === undefined) continue;
    out[String(key).toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
  }
  return out;
}

function header(headers, name) {
  if (!headers) return '';
  return headers[String(name).toLowerCase()] || '';
}

function hasHeader(headers, name) {
  return Object.prototype.hasOwnProperty.call(headers || {}, String(name).toLowerCase());
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  const parts = String(cookieHeader).split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (!name) continue;
    let value = part.slice(idx + 1).trim();
    if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(String(value))}`];
  if (options.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  if (options.path) parts.push(`Path=${options.path}`);
  if (options.domain) parts.push(`Domain=${options.domain}`);
  if (options.httpOnly !== false) parts.push('HttpOnly');
  parts.push(`SameSite=${options.sameSite || 'Lax'}`);
  if (options.secure) parts.push('Secure');
  return parts.join('; ');
}

function normalizeIp(ip) {
  let value = String(ip || '').trim();
  if (!value) return '';
  // Strip IPv6 zone and IPv4-mapped prefix.
  value = value.replace(/%.*$/, '');
  if (value.toLowerCase().startsWith('::ffff:')) value = value.slice(7);
  return value;
}

function clientIp(req, headers, trustProxy) {
  let ip = '';
  if (trustProxy) {
    const xff = header(headers, 'x-forwarded-for');
    if (xff) ip = xff.split(',')[0].trim();
  }
  if (!ip) {
    ip = (req && req.socket && req.socket.remoteAddress) || (req && req.connection && req.connection.remoteAddress) || (req && req.ip) || '';
  }
  return normalizeIp(ip);
}

function isHtmlContentType(contentType) {
  if (!contentType) return false;
  const ct = String(contentType).toLowerCase().split(';')[0].trim();
  return ct === 'text/html' || ct === 'application/xhtml+xml';
}

function isJsonContentType(contentType) {
  if (!contentType) return false;
  const ct = String(contentType).toLowerCase().split(';')[0].trim();
  return ct === 'application/json' || ct.endsWith('+json');
}

/** Case-insensitive header lookup on a plain object (returns the actual key or null). */
function findHeaderKey(headers, name) {
  if (!headers || typeof headers !== 'object') return null;
  const lower = String(name).toLowerCase();
  for (const key of Object.keys(headers)) {
    if (String(key).toLowerCase() === lower) return key;
  }
  return null;
}

/** Set a header on a plain object, replacing any existing case variant. */
function setHeaderObject(headers, name, value) {
  const existing = findHeaderKey(headers, name);
  if (existing && existing !== name) delete headers[existing];
  headers[existing || name] = value;
  return headers;
}

module.exports = {
  normalizeHeaders,
  header,
  hasHeader,
  parseCookies,
  serializeCookie,
  normalizeIp,
  clientIp,
  isHtmlContentType,
  isJsonContentType,
  findHeaderKey,
  setHeaderObject,
};
