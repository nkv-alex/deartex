'use strict';

/**
 * Feature 8: handshake analysis.
 *
 * Scores the TLS / HTTP/2 / header-order side of a request:
 *  - configured JA3/JA4 fingerprint database hits (strong, always applied)
 *  - legacy TLS protocol versions (always applied)
 *  - when the UA claims to be a browser (and no valid clearance cookie):
 *    cipher vs UA consistency, SNI vs Host, ALPN, HTTP/2 SETTINGS vs the
 *    expected browser profile, HTTP/1.1 header order, JA4 version/ALPN.
 *  - when the UA is NOT a browser: weak/legacy ciphers and HTTP/2 SETTINGS
 *    that match none of the configured browser profiles are still scored
 *    (tool clients), but SNI is weighted lower (15 vs 25).
 *
 * Clean real browsers must score 0. Never throws; returns a contract finding.
 */

const FALLBACK_FN_POINTS = 75;

/* ------------------------------------------------------------------ */
/* User-Agent family (minimal, duplicated from browser-side heuristics */
/* on purpose to keep detectors decoupled).                            */
/* ------------------------------------------------------------------ */

/**
 * @param {boolean} chromium  Chromium-family UA (sends sec-ch-ua, Chromium header order)
 * @param {boolean} webkitWrapper  iOS browser that is really WebKit (CriOS/EdgiOS/FxiOS):
 *   no Chromium client hints, no Chromium/Firefox HTTP/2 SETTINGS profile.
 */
function makeUaInfo(family, major, chromium, webkitWrapper) {
  if (webkitWrapper) return { family, major, chromium: false, modern: true, h2Profile: null };
  const modern = major === null || major === undefined ? chromium || family === 'firefox' : major >= 100;
  let h2Profile = null;
  if (family === 'firefox') h2Profile = 'firefox';
  else if (chromium && (family === 'chrome' || family === 'edge' || family === 'opera')) h2Profile = 'chrome';
  return { family, major, chromium, modern, h2Profile };
}

/** @returns {null | { family, major, chromium, modern, h2Profile }} */
function parseUa(ua) {
  const s = typeof ua === 'string' ? ua : '';
  if (!s) return null;
  let m;
  if ((m = /\bEdgiOS\/(\d+)/i.exec(s))) return makeUaInfo('edge', Number(m[1]), false, true);
  if ((m = /\b(?:Edg|EdgA)\/(\d+)/i.exec(s))) return makeUaInfo('edge', Number(m[1]), true);
  if ((m = /\bEdge\/(\d+)/i.exec(s))) return makeUaInfo('edge', Number(m[1]), false);
  if ((m = /\bOPR\/(\d+)/i.exec(s))) return makeUaInfo('opera', Number(m[1]), true);
  if (/\bOpera[ /]/i.test(s)) return makeUaInfo('opera', null, false);
  if ((m = /\bCriOS\/(\d+)/i.exec(s))) return makeUaInfo('chrome', Number(m[1]), false, true);
  if ((m = /\b(?:Chrome|Chromium)\/(\d+)/i.exec(s))) return makeUaInfo('chrome', Number(m[1]), true);
  if ((m = /\bFxiOS\/(\d+)/i.exec(s))) return makeUaInfo('firefox', Number(m[1]), false, true);
  if ((m = /\bFirefox\/(\d+)/i.exec(s))) return makeUaInfo('firefox', Number(m[1]), false);
  if (/\bSafari\//i.test(s) && (m = /\bVersion\/(\d+)/i.exec(s))) return makeUaInfo('safari', Number(m[1]), false);
  return null;
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function normalizeHostname(host) {
  let h = typeof host === 'string' ? host.trim().toLowerCase() : '';
  if (!h) return '';
  if (h.startsWith('[')) {
    const end = h.indexOf(']');
    if (end !== -1) h = h.slice(1, end);
  } else {
    const idx = h.lastIndexOf(':');
    if (idx !== -1 && h.indexOf(':') === idx) h = h.slice(0, idx);
  }
  return h.replace(/\.$/, '');
}

function isIpHost(host) {
  if (!host) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
  return host.includes(':');
}

const LEGACY_TLS_RE = /^(?:sslv?[23]|tlsv?1(?:\.0)?|tlsv?1\.1)$/;

function isLegacyProtocol(protocol) {
  return LEGACY_TLS_RE.test(String(protocol || '').trim().toLowerCase());
}

/**
 * Does a negotiated cipher name look impossible / legacy for a browser?
 * Modern AEAD suites (TLS 1.3 TLS_AES_*_GCM_*, CHACHA20, ECDHE-*-GCM-*) pass.
 */
function isWeakCipher(name) {
  const c = String(name || '').trim().toUpperCase();
  if (!c) return false;
  if (c.includes('CCM')) return true; // AES-CCM / CCM8
  if (c.startsWith('TLS_RSA_WITH_')) return true; // static RSA key exchange
  if (c.includes('CBC')) return true; // includes _CBC_ and OpenSSL *-CBC-*
  if (/(?:^|[-_])SHA$/.test(c)) return true; // legacy CBC + SHA1 MAC (e.g. ECDHE-RSA-AES128-SHA, AES256-SHA)
  if (/(?:^|[-_])(?:3DES|DES|DES40|RC4|RC2|NULL|ANON|ADH|AECDH|EXPORT|EXPORT40|EXPORT1024)(?:[-_]|$)/.test(c)) return true;
  return false;
}

function smallValue(value) {
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (value === null || value === undefined) return null;
  return String(value).slice(0, 40);
}

/* ------------------------------------------------------------------ */
/* HTTP/2 SETTINGS comparison                                          */
/* ------------------------------------------------------------------ */

function normalizeH2Value(field, value) {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (field === 'enablePush') {
    const n = Number(value);
    if (!Number.isFinite(n)) return String(value).slice(0, 40);
    return n === 0 ? 0 : 1;
  }
  const n = Number(value);
  if (Number.isFinite(n)) return n;
  return String(value).slice(0, 40);
}

/** Returns [{ field, expected, actual }] for fields present in both objects. */
function compareH2Settings(expected, settings) {
  const mismatches = [];
  for (const field of Object.keys(expected)) {
    const expRaw = expected[field];
    if (expRaw === null || expRaw === undefined) continue;
    if (!Object.prototype.hasOwnProperty.call(settings, field)) continue;
    const actRaw = settings[field];
    if (actRaw === null || actRaw === undefined) continue;
    const exp = normalizeH2Value(field, expRaw);
    const act = normalizeH2Value(field, actRaw);
    if (exp !== act) mismatches.push({ field, expected: smallValue(expRaw), actual: smallValue(actRaw) });
  }
  return mismatches;
}

/* ------------------------------------------------------------------ */
/* Detector                                                            */
/* ------------------------------------------------------------------ */

function detect(profile, config, state) {
  const result = {
    detector: 'handshake',
    points: 0,
    tags: [],
    reasons: [],
    evidence: {},
    classes: ['handshake'],
  };

  try {
    const cfg = config && typeof config === 'object' ? config : {};
    const hsCfg = cfg.detectors && cfg.detectors.handshake && typeof cfg.detectors.handshake === 'object'
      ? cfg.detectors.handshake
      : {};
    if (hsCfg.enabled === false) return result;

    const p = profile && typeof profile === 'object' ? profile : {};
    const st = state && typeof state === 'object' ? state : {};
    const clearanceValid = Boolean(st.clearance && st.clearance.valid === true);

    const hs = p.handshake && typeof p.handshake === 'object' ? p.handshake : {};
    const tls = hs.tls && typeof hs.tls === 'object' ? hs.tls : null;
    const h2 = hs.h2 && typeof hs.h2 === 'object' ? hs.h2 : null;
    const settings = h2 && h2.settings && typeof h2.settings === 'object' && !Array.isArray(h2.settings) ? h2.settings : null;

    const uaInfo = parseUa(typeof p.userAgent === 'string' ? p.userAgent : '');
    const browser = Boolean(uaInfo);

    let points = 0;
    const tags = [];
    const reasons = [];
    const classes = ['handshake'];
    const evidence = {};
    const addTag = (t) => { if (t && !tags.includes(t)) tags.push(t); };
    const addClass = (c) => { if (c && !classes.includes(c)) classes.push(c); };
    const addReason = (r) => { if (r && !reasons.includes(r)) reasons.push(r); };

    /* ---- 1. Fingerprint database (always applied, clearance or not) ---- */
    const fpDb = hsCfg.fingerprintDb && typeof hsCfg.fingerprintDb === 'object' ? hsCfg.fingerprintDb : {};
    const ja3Db = fpDb.ja3 && typeof fpDb.ja3 === 'object' ? fpDb.ja3 : {};
    const ja4Db = fpDb.ja4 && typeof fpDb.ja4 === 'object' ? fpDb.ja4 : {};
    const ja3Hash = nonEmptyString(hs.ja3Hash) ? hs.ja3Hash.trim().toLowerCase() : null;
    const ja4 = nonEmptyString(hs.ja4) ? hs.ja4.trim().toLowerCase() : null;
    const hits = [];
    if (ja3Hash && Object.prototype.hasOwnProperty.call(ja3Db, ja3Hash)) hits.push({ kind: 'ja3', entry: ja3Db[ja3Hash] });
    if (ja4 && Object.prototype.hasOwnProperty.call(ja4Db, ja4)) hits.push({ kind: 'ja4', entry: ja4Db[ja4] });
    const fpEvidence = [];
    for (const hit of hits) {
      let entry = hit.entry;
      if (typeof entry === 'string') entry = { label: entry };
      if (!entry || typeof entry !== 'object') entry = {};
      let pts = entry.points === undefined || entry.points === null || entry.points === '' ? NaN : Number(entry.points);
      if (!Number.isFinite(pts)) pts = FALLBACK_FN_POINTS;
      pts = Math.max(0, Math.min(100, pts));
      const label = nonEmptyString(entry.label) ? entry.label.trim().slice(0, 48) : 'known';
      points += pts;
      addTag(`${hit.kind}:${label}`);
      addClass('fingerprinted');
      if (Array.isArray(entry.classes)) {
        for (const cls of entry.classes) if (nonEmptyString(cls)) addClass(cls.trim().slice(0, 32));
      }
      addReason(`Known ${hit.kind.toUpperCase()} fingerprint: ${label}`);
      fpEvidence.push({ kind: hit.kind, label, points: pts });
    }
    if (fpEvidence.length > 0) evidence.fingerprintDb = fpEvidence;

    /* ---- 2. Legacy TLS protocol version (always applied) ---- */
    let protocol = tls && nonEmptyString(tls.protocol) ? tls.protocol.trim() : '';
    if (!protocol && tls && nonEmptyString(tls.cipherVersion)) protocol = tls.cipherVersion.trim();
    if (protocol && isLegacyProtocol(protocol)) {
      points += 20;
      addTag('tls:legacy');
      addClass('tls-legacy');
      addReason(`Legacy TLS protocol ${protocol}`);
      evidence.tlsProtocol = protocol.slice(0, 24);
    }

    /* ---- 3-8. Browser-consistency heuristics (skipped with clearance) ---- */
    if (!clearanceValid) {
      /* 3. Cipher vs UA */
      const cipherName = tls && nonEmptyString(tls.cipher) ? tls.cipher.trim() : '';
      if (cipherName && isWeakCipher(cipherName)) {
        points += 25;
        addTag('tls:cipher-mismatch');
        addReason(browser
          ? `Cipher ${cipherName.slice(0, 60)} is inconsistent with a browser TLS stack`
          : `Weak/legacy TLS cipher ${cipherName.slice(0, 60)}`);
        addClass(browser ? 'tls-cipher-mismatch' : 'tls-weak-cipher');
        evidence.tlsCipher = cipherName.slice(0, 64);
      }

      /* 4. SNI vs Host */
      if (tls) {
        const hostName = normalizeHostname(p.host);
        if (hostName && !isIpHost(hostName)) {
          const sni = typeof tls.sni === 'string' ? tls.sni.trim().toLowerCase().replace(/\.$/, '') : '';
          if (sni && sni !== hostName) {
            points += browser ? 25 : 15;
            addTag('tls:sni-mismatch');
            addClass('tls-sni-mismatch');
            addReason(`TLS SNI ${sni.slice(0, 80)} does not match Host ${hostName.slice(0, 80)}`);
            evidence.sni = { expected: hostName.slice(0, 120), actual: sni.slice(0, 120) };
          } else if (!sni) {
            points += 15;
            addTag('tls:sni-missing');
            addClass('tls-sni-mismatch');
            addReason(`TLS connection for hostname ${hostName.slice(0, 80)} without SNI`);
            evidence.sni = { expected: hostName.slice(0, 120), actual: null };
          }
        }
      }

      if (browser) {
        const family = uaInfo.family;

        /* 5. ALPN */
        if (tls) {
          const alpn = nonEmptyString(tls.alpn) ? tls.alpn.trim().toLowerCase() : '';
          if (!alpn) {
            points += 12;
            addTag('tls:alpn-missing');
            addClass('tls-alpn-mismatch');
            addReason('Browser UA but no ALPN was negotiated');
            evidence.alpn = null;
          } else if (alpn !== 'h2' && alpn !== 'http/1.1') {
            points += 15;
            addTag('tls:alpn-unexpected');
            addClass('tls-alpn-mismatch');
            addReason(`Unexpected ALPN ${alpn.slice(0, 32)} for a browser UA`);
            evidence.alpn = alpn.slice(0, 40);
          }
        }

        /* 6. HTTP/2 SETTINGS vs expected browser profile */
        if (settings && uaInfo.h2Profile) {
          const profiles = hsCfg.h2Profiles && typeof hsCfg.h2Profiles === 'object' ? hsCfg.h2Profiles : {};
          const expected = profiles[uaInfo.h2Profile];
          if (expected && typeof expected === 'object') {
            const mismatches = compareH2Settings(expected, settings);
            if (mismatches.length > 0) {
              points += mismatches.length === 1 ? 30 : 35;
              addTag('h2:settings-mismatch');
              addClass('h2-nonbrowser');
              addReason(`HTTP/2 SETTINGS differ from the ${uaInfo.h2Profile} profile in ${mismatches.length} field(s)`);
              evidence.h2 = { profile: uaInfo.h2Profile, mismatches };
            }
          }
        }

        /* 7. HTTP/1.1 header order */
        const httpVersion = nonEmptyString(p.httpVersion) ? p.httpVersion.trim() : '1.1';
        if (httpVersion === '1.1' || httpVersion === '1.0') {
          let order = [];
          if (Array.isArray(p.headerOrder) && p.headerOrder.length > 0) {
            order = p.headerOrder.map((name) => String(name).toLowerCase());
          } else if (p.headers && typeof p.headers === 'object') {
            order = Object.keys(p.headers).map((name) => String(name).toLowerCase());
          }
          if (order.length > 0) {
            const index = new Map();
            for (let i = 0; i < order.length; i += 1) if (!index.has(order[i])) index.set(order[i], i);
            const iUA = index.get('user-agent');
            const iHost = index.get('host');
            const iAE = index.get('accept-encoding');
            const iCH = index.get('sec-ch-ua');
            const issues = [];
            if (iUA !== undefined && iHost !== undefined && iUA < iHost) {
              issues.push({ tag: 'header-order:user-agent-before-host', text: 'user-agent header sent before host' });
            }
            if (iAE !== undefined && iUA !== undefined && iAE < iUA) {
              issues.push({ tag: 'header-order:accept-encoding-before-user-agent', text: 'accept-encoding header sent before user-agent' });
            }
            if (uaInfo.chromium && iCH !== undefined && iUA !== undefined && iCH > iUA) {
              issues.push({ tag: 'header-order:sec-ch-ua-after-user-agent', text: 'sec-ch-ua sent after user-agent (non-Chromium order)' });
            }
            if (issues.length > 0) {
              points += 15 * issues.length;
              addTag('header-order:non-browser');
              for (const issue of issues) {
                addTag(issue.tag);
                addReason(`Non-browser header order: ${issue.text}`);
              }
              const head = order.slice(0, 12);
              evidence.headerOrder = head;
              evidence.order = head;
            }
          }
        }

        /* 8. JA4 heuristics */
        if (ja4) {
          const m = /^t(13|12|11|10|s3)([di])(\d{2})(\d{2})([a-z0-9]{2})_/.exec(ja4);
          if (m) {
            const modernFamilies = family === 'chrome' || family === 'edge' || family === 'opera' || family === 'firefox';
            if (m[1] !== '13' && modernFamilies && uaInfo.modern) {
              points += 20;
              addTag('ja4:version-mismatch');
              addClass('ja4-mismatch');
              addReason(`JA4 shows TLS ${m[1]} for a modern ${family} UA`);
              evidence.ja4 = { value: ja4.slice(0, 64), version: m[1] };
            }
            if (m[5] === '00' && (hs.source === 'headers' || hs.source === 'option')) {
              points += 15;
              addTag('ja4:alpn-missing');
              addClass('ja4-mismatch');
              addReason('JA4 shows no ALPN for a browser UA');
              if (!evidence.ja4) evidence.ja4 = { value: ja4.slice(0, 64), alpn: '00' };
            }
          }
        }
      } else if (settings) {
        /* 6b. Non-browser UA: flag SETTINGS that match none of the browser profiles. */
        const profiles = hsCfg.h2Profiles && typeof hsCfg.h2Profiles === 'object' ? hsCfg.h2Profiles : {};
        const names = Object.keys(profiles).filter((name) => profiles[name] && typeof profiles[name] === 'object');
        let best = null;
        for (const name of names) {
          const mismatches = compareH2Settings(profiles[name], settings);
          if (mismatches.length === 0) { best = { name, mismatches }; break; }
          if (!best || mismatches.length < best.mismatches.length) best = { name, mismatches };
        }
        if (best && best.mismatches.length > 0) {
          points += best.mismatches.length === 1 ? 30 : 35;
          addTag('h2:settings-mismatch');
          addClass('h2-nonbrowser');
          addReason(`HTTP/2 SETTINGS match no browser profile (closest ${best.name}: ${best.mismatches.length} field(s) differ)`);
          evidence.h2 = { profile: best.name, mismatches: best.mismatches };
        }
      }
    }

    result.points = Math.max(0, Math.min(100, points));
    result.tags = tags;
    result.reasons = reasons;
    result.classes = classes;
    result.evidence = evidence;
  } catch {
    // Degrade gracefully: never throw from a detector.
  }

  return result;
}

module.exports = {
  name: 'handshake',
  detect,
};
