'use strict';

/**
 * Pure TLS ClientHello parsing + JA3 / JA4 fingerprinting.
 * No network, no filesystem, no state. Every function returns null (or a safe
 * default) instead of throwing on malformed input.
 *
 * JA3: https://github.com/salesforce/ja3
 *   SSLVersion,Cipher,SSLExtension,EllipticCurve,EllipticCurvePointFormat
 *   - decimal values, fields joined by '-', lists joined by ','
 *   - GREASE values (RFC 8701) are removed from cipher/extension/curve lists
 *
 * JA4: https://github.com/FoxIO-LLC/ja4 (JA4 TLS spec)
 *   {proto}{version}{sni}{cipher_count}{extension_count}{alpn}_{cipher_hash}_{extension_hash}
 *   Simplifications (documented, deterministic):
 *   - TCP only ('t'); QUIC ('q') is out of scope for this module.
 *   - version is taken from the highest non-GREASE supported_versions entry
 *     when the extension is present, otherwise from the legacy ClientHello
 *     version; known values map to 13/12/11/10/s3, anything else -> '00'.
 *   - cipher/extension hashes are the first 12 hex chars of SHA-256 over the
 *     ascending-sorted 4-hex-digit lowercase values joined by ','.
 *     Extension hash excludes SNI (0x0000) and ALPN (0x0010); GREASE is removed.
 *     Empty lists hash the empty string (no special-cased placeholder).
 *   - SNI indicator is 'i' when the SNI is absent or an IP literal.
 *   - ALPN indicator is first+last lowercase alphanumeric char of the first
 *     ALPN protocol (single char repeats, non-alphanumeric -> '0', none -> '00').
 */

const crypto = require('node:crypto');

const EXT_SNI = 0x0000;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_EC_POINT_FORMATS = 0x000b;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_ALPN = 0x0010;
const EXT_SUPPORTED_VERSIONS = 0x002b;

/** RFC 8701 GREASE: 0x0a0a, 0x1a1a, ..., 0xfafa (16-bit values only). */
function isGrease(value) {
  return Number.isInteger(value) && value >= 0 && value <= 0xffff && (value & 0x0f0f) === 0x0a0a;
}

function toBuffer(input) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  return null;
}

function parseSni(data, out) {
  if (data.length < 2) return;
  const listLen = data.readUInt16BE(0);
  const listEnd = Math.min(data.length, 2 + listLen);
  let p = 2;
  while (p + 3 <= listEnd) {
    const nameType = data[p];
    const nameLen = data.readUInt16BE(p + 1);
    p += 3;
    if (p + nameLen > listEnd) break;
    if (nameType === 0 && out.sni === null && nameLen > 0) {
      // DNS names are case-insensitive; normalize to lowercase without trailing dot.
      out.sni = data.toString('utf8', p, p + nameLen).toLowerCase().replace(/\.$/, '');
    }
    p += nameLen;
  }
}

function parseU16List(data, out, key) {
  if (data.length < 2) return;
  const listLen = data.readUInt16BE(0);
  const listEnd = Math.min(data.length, 2 + listLen);
  for (let p = 2; p + 2 <= listEnd; p += 2) out[key].push(data.readUInt16BE(p));
}

function parseEcPointFormats(data, out) {
  if (data.length < 1) return;
  const len = data[0];
  const listEnd = Math.min(data.length, 1 + len);
  for (let p = 1; p < listEnd; p += 1) out.ecPointFormats.push(data[p]);
}

function parseAlpn(data, out) {
  if (data.length < 2) return;
  const listLen = data.readUInt16BE(0);
  const listEnd = Math.min(data.length, 2 + listLen);
  let p = 2;
  while (p < listEnd) {
    const len = data[p];
    p += 1;
    if (len === 0) continue;
    if (p + len > listEnd) break;
    out.alpn.push(data.toString('latin1', p, p + len));
    p += len;
  }
}

function parseSupportedVersions(data, out) {
  // ClientHello format: 1-byte list length followed by uint16 versions.
  if (data.length < 1) return;
  const listLen = data[0];
  const listEnd = Math.min(data.length, 1 + listLen);
  for (let p = 1; p + 2 <= listEnd; p += 2) out.supportedVersions.push(data.readUInt16BE(p));
}

function parseExtension(type, data, out) {
  try {
    switch (type) {
      case EXT_SNI: parseSni(data, out); break;
      case EXT_SUPPORTED_GROUPS: parseU16List(data, out, 'supportedGroups'); break;
      case EXT_EC_POINT_FORMATS: parseEcPointFormats(data, out); break;
      case EXT_ALPN: parseAlpn(data, out); break;
      case EXT_SIGNATURE_ALGORITHMS: parseU16List(data, out, 'signatureAlgorithms'); break;
      case EXT_SUPPORTED_VERSIONS: parseSupportedVersions(data, out); break;
      default: break;
    }
  } catch {
    // tolerate malformed extension bodies
  }
}

/**
 * Parse a single TLS record containing a complete ClientHello handshake.
 * @param {Buffer|Uint8Array} input
 * @returns {null | { recordVersion, clientVersion, sni, alpn, cipherSuites, extensions,
 *   supportedGroups, ecPointFormats, supportedVersions, signatureAlgorithms, compressionMethods }}
 */
function parseClientHello(input) {
  try {
    const buf = toBuffer(input);
    if (!buf || buf.length < 9) return null;
    if (buf[0] !== 0x16) return null; // handshake record
    const recordVersion = buf.readUInt16BE(1);
    const recordLength = buf.readUInt16BE(3);
    if (recordLength < 4) return null;
    // Require a complete single record; fragmented ClientHellos are not supported.
    if (buf.length < 5 + recordLength) return null;
    const recordEnd = 5 + recordLength;
    if (buf[5] !== 0x01) return null; // ClientHello
    const hsLength = (buf[6] << 16) | (buf[7] << 8) | buf[8];
    if (hsLength < 34) return null;
    if (9 + hsLength > recordEnd) return null;

    const end = 9 + hsLength;
    let offset = 9;
    const clientVersion = buf.readUInt16BE(offset);
    offset += 2;
    offset += 32; // random
    if (offset >= end) return null;

    const sessionIdLen = buf[offset];
    offset += 1;
    if (offset + sessionIdLen > end) return null;
    offset += sessionIdLen;

    if (offset + 2 > end) return null;
    const cipherLen = buf.readUInt16BE(offset);
    offset += 2;
    if (offset + cipherLen > end) return null;
    const cipherSuites = [];
    for (let p = offset; p + 2 <= offset + cipherLen; p += 2) cipherSuites.push(buf.readUInt16BE(p));
    offset += cipherLen;

    if (offset + 1 > end) return null;
    const compLen = buf[offset];
    offset += 1;
    if (offset + compLen > end) return null;
    const compressionMethods = [];
    for (let p = offset; p < offset + compLen; p += 1) compressionMethods.push(buf[p]);
    offset += compLen;

    const out = {
      recordVersion,
      clientVersion,
      sni: null,
      alpn: [],
      cipherSuites,
      extensions: [],
      supportedGroups: [],
      ecPointFormats: [],
      supportedVersions: [],
      signatureAlgorithms: [],
      compressionMethods,
    };

    if (offset + 2 > end) return out; // no extensions block at all
    const extTotal = buf.readUInt16BE(offset);
    offset += 2;
    const extEnd = Math.min(end, offset + extTotal);
    while (offset + 4 <= extEnd) {
      const type = buf.readUInt16BE(offset);
      const len = buf.readUInt16BE(offset + 2);
      offset += 4;
      out.extensions.push(type);
      if (offset + len > extEnd) break; // truncated extension data: keep id, stop
      parseExtension(type, buf.subarray(offset, offset + len), out);
      offset += len;
    }
    return out;
  } catch {
    return null;
  }
}

function md5Hex(data) {
  const text = String(data);
  try {
    return crypto.createHash('md5').update(text).digest('hex');
  } catch {
    // FIPS mode without MD5: truncated SHA-256 marker (cannot match JA3 DB).
    return crypto.createHash('sha256').update(text).digest('hex').slice(0, 32);
  }
}

/**
 * Build the JA3 parts from a parsed ClientHello.
 * Lists are returned as arrays of decimal numbers; `ja3` is the canonical string.
 */
function ja3Parts(parsed) {
  if (!parsed || typeof parsed !== 'object') return null;
  const sslVersion = Number.isInteger(parsed.clientVersion) ? parsed.clientVersion : 0;
  const ciphers = (Array.isArray(parsed.cipherSuites) ? parsed.cipherSuites : []).filter((v) => !isGrease(v));
  const extensions = (Array.isArray(parsed.extensions) ? parsed.extensions : []).filter((v) => !isGrease(v));
  const ellipticCurves = (Array.isArray(parsed.supportedGroups) ? parsed.supportedGroups : []).filter((v) => !isGrease(v));
  const ecPointFormats = (Array.isArray(parsed.ecPointFormats) ? parsed.ecPointFormats : []).slice();
  const ja3 = [
    String(sslVersion),
    ciphers.join('-'),
    extensions.join('-'),
    ellipticCurves.join('-'),
    ecPointFormats.join('-'),
  ].join(',');
  return { sslVersion, ciphers, extensions, ellipticCurves, ecPointFormats, ja3 };
}

function hashJa3(ja3) {
  if (ja3 === null || ja3 === undefined) return null;
  return md5Hex(ja3);
}

function ja3FromClientHello(parsed) {
  const parts = ja3Parts(parsed);
  if (!parts) return null;
  return { ja3: parts.ja3, ja3Hash: hashJa3(parts.ja3) };
}

function computeJa3(buf) {
  const parsed = parseClientHello(buf);
  if (!parsed) return null;
  return ja3FromClientHello(parsed);
}

function maxNonGrease(list) {
  let best = null;
  if (!Array.isArray(list)) return null;
  for (const value of list) {
    if (!Number.isInteger(value) || isGrease(value)) continue;
    if (best === null || value > best) best = value;
  }
  return best;
}

function ja4Version(parsed) {
  let best = maxNonGrease(parsed.supportedVersions);
  if (best === null && Number.isInteger(parsed.clientVersion)) best = parsed.clientVersion;
  switch (best) {
    case 0x0304: return '13';
    case 0x0303: return '12';
    case 0x0302: return '11';
    case 0x0301: return '10';
    case 0x0300: return 's3';
    default: return '00';
  }
}

function isIpLiteral(text) {
  if (!text) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(text)) return true;
  return text.includes(':');
}

function hex4(value) {
  return (value & 0xffff).toString(16).padStart(4, '0');
}

function sortedHexList(list) {
  return list.slice().sort((a, b) => a - b).map(hex4).join(',');
}

function sha256Short(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex').slice(0, 12);
}

function pad2(count) {
  return String(Math.min(99, count)).padStart(2, '0');
}

function alpnCode(alpn) {
  if (!Array.isArray(alpn) || alpn.length === 0) return '00';
  const first = String(alpn[0] || '').toLowerCase();
  if (!first) return '00';
  const pick = (ch) => (/[a-z0-9]/.test(ch) ? ch : '0');
  const a = pick(first[0]);
  const b = pick(first[first.length - 1]);
  return a + b;
}

/**
 * Compute the JA4 string for a parsed ClientHello.
 * @returns {string|null}
 */
function ja4FromClientHello(parsed) {
  try {
    if (!parsed || typeof parsed !== 'object') return null;
    const version = ja4Version(parsed);
    const sni = typeof parsed.sni === 'string' ? parsed.sni.trim().toLowerCase() : '';
    const sniFlag = sni && !isIpLiteral(sni) ? 'd' : 'i';
    const ciphers = (Array.isArray(parsed.cipherSuites) ? parsed.cipherSuites : []).filter((v) => Number.isInteger(v) && !isGrease(v));
    const extensions = (Array.isArray(parsed.extensions) ? parsed.extensions : []).filter((v) => Number.isInteger(v) && !isGrease(v));
    const hashExtensions = extensions.filter((v) => v !== EXT_SNI && v !== EXT_ALPN);
    const partA = `t${version}${sniFlag}${pad2(ciphers.length)}${pad2(extensions.length)}${alpnCode(parsed.alpn)}`;
    const partB = sha256Short(sortedHexList(ciphers));
    const partC = sha256Short(sortedHexList(hashExtensions));
    return `${partA}_${partB}_${partC}`;
  } catch {
    return null;
  }
}

function computeJa4(buf) {
  const parsed = parseClientHello(buf);
  if (!parsed) return null;
  return ja4FromClientHello(parsed);
}

module.exports = {
  parseClientHello,
  isGrease,
  ja3Parts,
  hashJa3,
  ja3FromClientHello,
  computeJa3,
  ja4Version,
  ja4FromClientHello,
  computeJa4,
};
