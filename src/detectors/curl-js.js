'use strict';

/**
 * Feature 3 — curl + JavaScript analysis.
 *
 * Detects command-line HTTP clients (curl, wget, HTTPie), generic HTTP libraries
 * (python-requests, httpx, Go-http-client, ...), scanners and browser UAs that are
 * missing the request headers a real browser would send. Pure, defensive, no I/O.
 *
 * Exports:
 *   - name, detect (contract)
 *   - analyzeUserAgent(ua)            -> browser info (family, major, os, mobile, flags)
 *   - classifyClientUserAgent(ua)     -> { isTool, id, label, kind, points, classes }
 *   - analyzeBrowserHeaders(browser, profile, state) -> { points, tags, reasons, evidence, classes }
 *   - isNavigationRequest(profile)    -> boolean (document-like GET, non-asset path)
 *   - readClearance(state)            -> { valid, invalid, hasToken, reason }
 *   - TOOL_UA_PATTERNS, ASSET_EXT_RE
 */

const ASSET_EXT_RE = /\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|flac|pdf|zip|gz|tgz|bz2|xz|rar|7z|txt|xml|json|jsonld|rss|atom|wasm|webmanifest|manifest)$/i;

/** Clearance reasons that mean "no token was presented", not "a bad token was presented". */
const NO_TOKEN_REASONS = new Set(['no-token', 'challenge-disabled', 'allowlisted', '']);

function asString(value) {
  return typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value);
}

/** Case-insensitive header read that never throws. Values are coerced to strings. */
function h(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const lower = String(name).toLowerCase();
  const direct = headers[lower];
  if (typeof direct === 'string') return direct;
  if (Array.isArray(direct)) return direct.join(', ');
  if (direct !== undefined && direct !== null) return String(direct);
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() !== lower) continue;
    const value = headers[key];
    if (Array.isArray(value)) return value.join(', ');
    return value === undefined || value === null ? '' : String(value);
  }
  return '';
}

function readClearance(state) {
  const out = { valid: false, invalid: false, hasToken: false, reason: 'no-clearance' };
  try {
    const c = state && typeof state === 'object' && state.clearance && typeof state.clearance === 'object' ? state.clearance : null;
    if (!c) return out;
    if (c.valid === true) return { valid: true, invalid: false, hasToken: true, reason: 'ok' };
    const reason = asString(c.reason).slice(0, 60);
    const hasToken = !NO_TOKEN_REASONS.has(reason);
    return { valid: false, invalid: hasToken, hasToken, reason: reason || 'invalid' };
  } catch {
    return out;
  }
}

/** Document-like top-level GET. Non-GET, XHR, subresource destinations and asset paths are excluded. */
function isNavigationRequest(profile) {
  try {
    const p = profile && typeof profile === 'object' ? profile : {};
    const method = asString(p.method || 'GET').toUpperCase();
    if (method !== 'GET') return false;
    const headers = p.headers && typeof p.headers === 'object' ? p.headers : {};
    const path = asString(p.path || '').split('?')[0];
    if (ASSET_EXT_RE.test(path)) return false;
    if (h(headers, 'x-requested-with')) return false;
    const mode = h(headers, 'sec-fetch-mode').trim().toLowerCase();
    if (mode && mode !== 'navigate') return false;
    const dest = h(headers, 'sec-fetch-dest').trim().toLowerCase();
    if (dest && dest !== 'document' && dest !== 'iframe' && dest !== 'frame') return false;
    return true;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* Known tool / scanner / library User-Agent patterns                  */
/* ------------------------------------------------------------------ */

/**
 * kind: 'scanner' | 'tool' | 'library'
 * Scanner UAs are strong signals (80-92), CLI HTTP tools 65-75, libraries 55-70.
 */
const TOOL_UA_PATTERNS = [
  // --- scanners / offensive tooling ---
  { id: 'sqlmap', label: 'sqlmap', kind: 'scanner', points: 90, classes: ['scanner'], re: /\bsqlmap\b/i },
  { id: 'nuclei', label: 'nuclei', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bnuclei\b/i },
  { id: 'nikto', label: 'Nikto', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bnikto\b/i },
  { id: 'nmap', label: 'Nmap', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bnmap\b/i },
  { id: 'masscan', label: 'masscan', kind: 'scanner', points: 90, classes: ['scanner'], re: /\bmasscan\b/i },
  { id: 'zgrab', label: 'ZGrab', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bzgrab\b/i },
  { id: 'ffuf', label: 'ffuf', kind: 'scanner', points: 92, classes: ['scanner'], re: /\bffuf\b/i },
  { id: 'gobuster', label: 'gobuster', kind: 'scanner', points: 90, classes: ['scanner'], re: /\bgobuster\b/i },
  { id: 'feroxbuster', label: 'feroxbuster', kind: 'scanner', points: 90, classes: ['scanner'], re: /\bferoxbuster\b/i },
  { id: 'dirbuster', label: 'DirBuster', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bdirbuster\b/i },
  { id: 'dirb', label: 'dirb', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bdirb\b/i },
  { id: 'dirsearch', label: 'dirsearch', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bdirsearch\b/i },
  { id: 'wpscan', label: 'WPScan', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bwpscan\b/i },
  { id: 'whatweb', label: 'WhatWeb', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bwhatweb\b/i },
  { id: 'wapiti', label: 'Wapiti', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bwapiti\b/i },
  { id: 'acunetix', label: 'Acunetix', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bacunetix\b/i },
  { id: 'nessus', label: 'Nessus', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bnessus\b/i },
  { id: 'openvas', label: 'OpenVAS', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bopenvas\b/i },
  { id: 'burp', label: 'Burp Suite', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bburp\b/i },
  { id: 'zap', label: 'OWASP ZAP', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bzap\b/i },
  { id: 'katana', label: 'katana', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bkatana\b/i },
  { id: 'amass', label: 'amass', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bamass\b/i },
  { id: 'subfinder', label: 'subfinder', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bsubfinder\b/i },
  { id: 'gau', label: 'gau', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bgau\b/i },
  { id: 'dalfox', label: 'dalfox', kind: 'scanner', points: 88, classes: ['scanner'], re: /\bdalfox\b/i },
  { id: 'bbot', label: 'bbot', kind: 'scanner', points: 85, classes: ['scanner'], re: /\bbbot\b/i },
  { id: 'artex', label: 'ARTEX agent', kind: 'scanner', points: 88, classes: ['artex', 'scanner'], re: /artex/i },
  { id: 'norma', label: 'ARTEX/Norma agent', kind: 'scanner', points: 88, classes: ['artex', 'scanner'], re: /\bnorma(?:bot|agent)?\b/i },

  // --- command line HTTP tools ---
  { id: 'libcurl', label: 'libcurl', kind: 'tool', points: 68, classes: ['curl'], re: /\blibcurl\b/i },
  { id: 'curl', label: 'curl', kind: 'tool', points: 70, classes: ['curl'], re: /\bcurl\b/i },
  { id: 'wget', label: 'Wget', kind: 'tool', points: 68, classes: ['curl'], re: /\bwget\b/i },
  { id: 'httpie', label: 'HTTPie', kind: 'tool', points: 70, classes: ['curl'], re: /\bhttpie\b/i },

  // --- generic HTTP libraries / language runtimes ---
  { id: 'python-requests', label: 'python-requests', kind: 'library', points: 58, classes: ['library'], re: /\bpython-requests\b/i },
  { id: 'python-urllib', label: 'python-urllib', kind: 'library', points: 58, classes: ['library'], re: /\bpython-urllib\b/i },
  { id: 'httpx', label: 'httpx', kind: 'library', points: 58, classes: ['library'], re: /\b(?:python-)?httpx\b/i },
  { id: 'aiohttp', label: 'aiohttp', kind: 'library', points: 58, classes: ['library'], re: /\baiohttp\b/i },
  { id: 'go-http-client', label: 'Go-http-client', kind: 'library', points: 60, classes: ['library'], re: /\bgo-http-client\b/i },
  { id: 'node-fetch', label: 'node-fetch', kind: 'library', points: 58, classes: ['library'], re: /\bnode-fetch\b/i },
  { id: 'undici', label: 'undici', kind: 'library', points: 58, classes: ['library'], re: /\bundici\b/i },
  { id: 'node', label: 'Node.js HTTP client', kind: 'library', points: 55, classes: ['library'], re: /^node(?:\.js)?(?:\/[\d.]+)?$/i },
  { id: 'axios', label: 'axios', kind: 'library', points: 58, classes: ['library'], re: /\baxios\b/i },
  { id: 'okhttp', label: 'OkHttp', kind: 'library', points: 60, classes: ['library'], re: /\bokhttp\b/i },
  { id: 'java', label: 'Java HTTP client', kind: 'library', points: 58, classes: ['library'], re: /\bjava\b/i },
  { id: 'apache-httpclient', label: 'Apache HttpClient', kind: 'library', points: 58, classes: ['library'], re: /apache-httpclient/i },
  { id: 'reqwest', label: 'reqwest', kind: 'library', points: 58, classes: ['library'], re: /\breqwest\b/i },
  { id: 'libwww-perl', label: 'libwww-perl', kind: 'library', points: 62, classes: ['library'], re: /\blibwww-perl\b/i },
  { id: 'ruby', label: 'Ruby HTTP client', kind: 'library', points: 60, classes: ['library'], re: /\bruby\b/i },
  { id: 'http-rb', label: 'http.rb', kind: 'library', points: 58, classes: ['library'], re: /\bhttp\.rb\b/i },
  { id: 'php', label: 'PHP HTTP client', kind: 'library', points: 60, classes: ['library'], re: /\bphp\b/i },
  { id: 'guzzle', label: 'Guzzle', kind: 'library', points: 58, classes: ['library'], re: /\bguzzle(?:http)?\b/i },
  { id: 'powershell', label: 'PowerShell', kind: 'library', points: 66, classes: ['library'], re: /powershell/i },
  { id: 'winhttp', label: 'WinHTTP', kind: 'library', points: 62, classes: ['library'], re: /\bwinhttp\b/i },
  { id: 'postmanruntime', label: 'PostmanRuntime', kind: 'library', points: 62, classes: ['library'], re: /\bpostmanruntime\b/i },
  { id: 'insomnia', label: 'Insomnia', kind: 'library', points: 60, classes: ['library'], re: /\binsomnia\b/i },
  { id: 'dart', label: 'Dart HTTP client', kind: 'library', points: 58, classes: ['library'], re: /\bdart(?:\/|:io\b)/i },
  { id: 'restsharp', label: 'RestSharp', kind: 'library', points: 58, classes: ['library'], re: /\brestsharp\b/i },
];

function classifyClientUserAgent(ua) {
  const s = asString(ua);
  const none = { isTool: false, id: null, label: null, kind: null, points: 0, classes: [] };
  if (!s) return none;
  let best = null;
  for (const entry of TOOL_UA_PATTERNS) {
    let matched = false;
    try {
      entry.re.lastIndex = 0;
      matched = entry.re.test(s);
    } catch {
      matched = false;
    }
    if (matched && (!best || entry.points > best.points)) best = entry;
  }
  if (!best) return none;
  return {
    isTool: true,
    id: best.id,
    label: best.label,
    kind: best.kind,
    points: best.points,
    classes: best.classes.slice(),
  };
}

/* ------------------------------------------------------------------ */
/* Browser User-Agent analysis                                         */
/* ------------------------------------------------------------------ */

/**
 * Parse a User-Agent string into browser family/version/OS facts.
 * Returns { isBrowser: false, ... } for non-browser (tool/library) UAs.
 */
function analyzeUserAgent(ua) {
  const s = typeof ua === 'string' ? ua : ua === undefined || ua === null ? '' : String(ua);
  const out = {
    ua: s,
    isBrowser: false,
    family: 'unknown',
    browserName: 'unknown',
    major: null,
    minor: null,
    os: 'unknown',
    isMobile: false,
    isIos: false,
    isIosWebKit: false,
    isWebView: false,
    isDesktop: false,
    isChromium: false,
    isHeadless: false,
    supportsSecFetch: false,
    usesClientHints: false,
  };
  if (!s) return out;

  const looksLikeBrowser =
    /mozilla\//i.test(s) ||
    /applewebkit|gecko\/|chrome\/|chromium\/|firefox\/|safari\/|headlesschrome|electron\//i.test(s);
  if (!looksLikeBrowser) return out;
  out.isBrowser = true;

  // OS
  if (/Windows Phone/i.test(s)) {
    out.os = 'windows';
    out.isMobile = true;
  } else if (/iPhone|iPad|iPod/i.test(s)) {
    out.os = 'ios';
    out.isIos = true;
    out.isMobile = true;
  } else if (/Android/i.test(s)) {
    out.os = 'android';
    out.isMobile = /\bMobile\b/i.test(s);
  } else if (/CrOS/i.test(s)) {
    out.os = 'chromeos';
  } else if (/Windows NT|Win64|Win32|WOW64/i.test(s)) {
    out.os = 'windows';
  } else if (/Macintosh|Mac OS X/i.test(s)) {
    out.os = 'macos';
  } else if (/Linux|X11/i.test(s)) {
    out.os = 'linux';
  }
  out.isDesktop = !out.isMobile && ['windows', 'macos', 'linux', 'chromeos'].includes(out.os);

  // iOS WebKit browsers (Chrome/Firefox/Edge/Opera on iOS): skip UA-CH / Sec-Fetch heuristics,
  // their engine version is not encoded in the UA and WebKit feature availability varies.
  const iosChrome = /\bCriOS\/(\d+)/i.exec(s);
  const iosFirefox = /\bFxiOS\/(\d+)/i.exec(s);
  const iosEdge = /\bEdgiOS\/(\d+)/i.exec(s);
  const iosOpera = /\bOPiOS\/(\d+)/i.exec(s);
  if (iosChrome || iosFirefox || iosEdge || iosOpera) {
    out.isIosWebKit = true;
    out.family = 'safari';
    if (iosChrome) {
      out.browserName = 'ios-chrome';
      out.major = parseInt(iosChrome[1], 10);
    } else if (iosFirefox) {
      out.browserName = 'ios-firefox';
      out.major = parseInt(iosFirefox[1], 10);
    } else if (iosEdge) {
      out.browserName = 'ios-edge';
      out.major = parseInt(iosEdge[1], 10);
    } else {
      out.browserName = 'ios-opera';
      out.major = parseInt(iosOpera[1], 10);
    }
    return out;
  }

  // Android WebView
  if (/;\s*wv\)/i.test(s) || /Version\/[\d.]+ Chrome\/[\d.]+ Mobile Safari/i.test(s)) {
    out.isWebView = true;
    out.family = 'chromium';
    out.isChromium = true;
    out.browserName = 'webview';
    const wv = /Chrome\/(\d+)/.exec(s);
    out.major = wv ? parseInt(wv[1], 10) : null;
    return out;
  }

  // Legacy IE
  if (/MSIE |Trident\//i.test(s)) {
    out.family = 'legacy';
    out.browserName = 'ie';
    const ie = /(?:MSIE |rv:)(\d+)/i.exec(s);
    out.major = ie ? parseInt(ie[1], 10) : null;
    return out;
  }

  // Firefox (desktop / Android)
  const firefox = /\bFirefox\/(\d+)(?:\.(\d+))?/i.exec(s);
  if (firefox) {
    out.family = 'firefox';
    out.browserName = 'firefox';
    out.major = parseInt(firefox[1], 10);
    out.minor = firefox[2] ? parseInt(firefox[2], 10) : null;
    out.supportsSecFetch = out.major >= 90;
    return out;
  }

  // Chromium family (Chrome, Chromium, Edge, Opera, Samsung Internet, HeadlessChrome)
  const edge = /\bEdg(?:A)?\/(\d+)/i.exec(s);
  const opera = /\bOPR\/(\d+)/i.exec(s);
  const samsung = /\bSamsungBrowser\/(\d+(?:\.\d+)?)/i.exec(s);
  const chrome = /\b(?:Headless)?Chrome\/(\d+)(?:\.(\d+))?/i.exec(s);
  const chromium = /\bChromium\/(\d+)/i.exec(s);
  const headless = /\bHeadlessChrome\//i.test(s);
  if (chrome || chromium || edge || opera || samsung || headless) {
    out.family = 'chromium';
    out.isChromium = true;
    let major = null;
    if (chrome) major = parseInt(chrome[1], 10);
    else if (chromium) major = parseInt(chromium[1], 10);
    else if (edge) major = parseInt(edge[1], 10);
    out.major = Number.isFinite(major) ? major : null;
    out.minor = chrome && chrome[2] ? parseInt(chrome[2], 10) : null;
    if (headless) {
      out.browserName = 'headless';
      out.isHeadless = true;
    } else if (edge) {
      out.browserName = 'edge';
    } else if (opera) {
      out.browserName = 'opera';
    } else if (samsung) {
      out.browserName = 'samsung';
    } else {
      out.browserName = 'chrome';
    }
    if (/\bMobile\b/i.test(s)) out.isMobile = true;
    out.isDesktop = !out.isMobile && ['windows', 'macos', 'linux', 'chromeos'].includes(out.os);
    out.supportsSecFetch = out.major !== null && out.major >= 80;
    // Low-entropy client hints are sent on secure contexts by Chromium >= 90 desktop/Android.
    // Samsung Internet is excluded to avoid false positives on older versions.
    out.usesClientHints = out.major !== null && out.major >= 90 && out.browserName !== 'samsung';
    return out;
  }

  // Safari (macOS / iOS / iPadOS)
  if (/\bSafari\//i.test(s) || /AppleWebKit/i.test(s)) {
    const version = /\bVersion\/(\d+)(?:\.(\d+))?/i.exec(s);
    if (version) {
      out.family = 'safari';
      out.browserName = 'safari';
      out.major = parseInt(version[1], 10);
      out.minor = version[2] ? parseInt(version[2], 10) : null;
      // Be conservative: only Safari 17+ is assumed to send Sec-Fetch-*.
      out.supportsSecFetch = out.major >= 17;
      return out;
    }
  }

  // Mozilla-prefixed but unknown (search bots, legacy oddities): leave family 'unknown'.
  return out;
}

function parseChBrandVersions(value) {
  const out = [];
  const re = /v\s*=\s*"(\d+)(?:\.\d+)*"/gi;
  let m;
  while ((m = re.exec(String(value || ''))) !== null) {
    const n = parseInt(m[1], 10);
    if (Number.isFinite(n)) out.push(n);
  }
  return out;
}

function parseChPlatform(value) {
  const m = /"([^"]+)"/.exec(String(value || ''));
  return m ? m[1].trim() : '';
}

function platformOsName(platform) {
  const p = String(platform || '').trim().toLowerCase();
  if (p === 'windows') return 'windows';
  if (p === 'macos' || p === 'mac os x') return 'macos';
  if (p === 'linux') return 'linux';
  if (p === 'android') return 'android';
  if (p === 'ios') return 'ios';
  if (p === 'chrome os' || p === 'chromeos') return 'chromeos';
  return '';
}

function safeProfile(profile) {
  const p = profile && typeof profile === 'object' ? profile : {};
  const headers = p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers) ? p.headers : {};
  return { p, headers };
}

/**
 * Score browser-like UA requests by the headers they are missing or have in an
 * impossible order. A valid clearance token skips all of these heuristics.
 *
 * @param {object} browser result of analyzeUserAgent()
 * @param {object} profile RequestProfile
 * @param {object} state { clearance }
 */
function analyzeBrowserHeaders(browser, profile, state) {
  const result = { points: 0, tags: [], reasons: [], evidence: {}, classes: ['browser'] };
  try {
    const { p, headers } = safeProfile(profile);
    const clearance = readClearance(state);

    if (clearance.valid) {
      result.evidence.clearance = 'valid';
      return result;
    }

    if (clearance.invalid) {
      result.points += 25;
      result.tags.push('js:invalid-clearance');
      result.reasons.push(`Clearance cookie is invalid (${clearance.reason})`);
      result.evidence.clearance = clearance.reason;
    }

    result.points += 12;
    result.tags.push('js:no-clearance');
    result.reasons.push('Browser User-Agent without a valid JS-challenge clearance');
    if (!clearance.invalid) result.evidence.clearance = clearance.reason;

    if (!browser || typeof browser !== 'object') return result;
    const family = browser.family;
    if (family !== 'chromium' && family !== 'firefox' && family !== 'safari' && family !== 'legacy') {
      return result; // unknown Mozilla-like UA: only the missing-clearance signal
    }

    let hygiene = 0;
    const addHygiene = (points, tags, reason) => {
      hygiene += points;
      for (const tag of Array.isArray(tags) ? tags : [tags]) {
        if (!result.tags.includes(tag)) result.tags.push(tag);
        result.evidence[tag] = (result.evidence[tag] || 0) + points;
      }
      result.reasons.push(reason);
    };

    const nav = isNavigationRequest(p);
    const accept = h(headers, 'accept');
    if (nav && !/\btext\/html\b/i.test(accept)) {
      addHygiene(
        15,
        'js:accept-missing',
        accept ? 'Navigation Accept header does not include text/html' : 'Navigation request without an Accept header'
      );
    }

    if (!h(headers, 'accept-language').trim()) {
      addHygiene(15, 'js:no-accept-language', 'Browser User-Agent without Accept-Language');
    }

    const acceptEncoding = h(headers, 'accept-encoding');
    if (!/\b(?:gzip|br|deflate)\b/i.test(acceptEncoding)) {
      addHygiene(
        15,
        'js:no-accept-encoding',
        acceptEncoding ? 'Accept-Encoding lacks gzip/br/deflate' : 'Browser User-Agent without Accept-Encoding'
      );
    }

    let hasSecFetch = false;
    for (const key of Object.keys(headers)) {
      if (String(key).toLowerCase().startsWith('sec-fetch-')) {
        hasSecFetch = true;
        break;
      }
    }
    if (nav && browser.supportsSecFetch && !hasSecFetch) {
      addHygiene(15, 'js:no-sec-fetch', 'Modern browser navigation without Sec-Fetch-* headers');
    }

    // Client hints: only Chromium desktop/Android on TLS, UA major >= 90, no valid clearance.
    const secure = p.isTls === true || p.proto === 'https';
    if (browser.usesClientHints && browser.major !== null && browser.major >= 90 && secure) {
      const chUa = h(headers, 'sec-ch-ua');
      if (!chUa.trim()) {
        addHygiene(15, 'js:missing-ch-ua', 'Chromium User-Agent on TLS without sec-ch-ua client hints');
      } else {
        const versions = parseChBrandVersions(chUa);
        if (versions.length === 0 || !versions.includes(browser.major)) {
          addHygiene(15, 'js:ch-ua-mismatch', 'sec-ch-ua brand versions do not match the User-Agent major version');
        }
        const chPlatform = parseChPlatform(h(headers, 'sec-ch-ua-platform'));
        if (chPlatform && browser.os && browser.os !== 'unknown') {
          const mapped = platformOsName(chPlatform);
          if (mapped && mapped !== browser.os) {
            addHygiene(15, 'js:ch-platform-mismatch', `sec-ch-ua-platform "${chPlatform}" does not match UA OS ${browser.os}`);
          }
        }
      }
    }

    // Header order: only meaningful for HTTP/1.1 and only for Chromium/Firefox
    // (Safari's own wire order differs, so it is never penalized).
    const httpVersion = asString(p.httpVersion || '1.1');
    const isH2 = httpVersion.startsWith('2');
    const order = Array.isArray(p.headerOrder)
      ? p.headerOrder.map((name) => String(name).toLowerCase()).filter(Boolean)
      : [];
    if (!isH2 && order.length >= 2 && (family === 'chromium' || family === 'firefox')) {
      const uaIdx = order.indexOf('user-agent');
      const hostIdx = order.indexOf('host');
      const aeIdx = order.indexOf('accept-encoding');
      const chIdx = order.indexOf('sec-ch-ua');
      if (uaIdx !== -1 && hostIdx !== -1 && uaIdx < hostIdx) {
        addHygiene(15, ['js:header-order-ua-before-host', 'js:header-order'], 'Header order: user-agent sent before host');
      }
      if (aeIdx !== -1 && uaIdx !== -1 && aeIdx < uaIdx) {
        addHygiene(15, ['js:header-order-ae-before-ua', 'js:header-order'], 'Header order: accept-encoding sent before user-agent');
      }
      if (family === 'chromium' && chIdx !== -1 && uaIdx !== -1 && chIdx > uaIdx) {
        addHygiene(15, ['js:header-order-ch-after-ua', 'js:header-order'], 'Header order: sec-ch-ua sent after user-agent');
      }
    }

    // Header-hygiene subtotal is capped so a totally bare spoofed Chrome UA lands at 70,
    // not above, even when every heuristic fires on TLS.
    const HYGIENE_CAP = 58;
    const capped = Math.min(HYGIENE_CAP, hygiene);
    result.points += capped;
    if (hygiene > HYGIENE_CAP) result.evidence.hygieneCapped = true;
    return result;
  } catch {
    return result;
  }
}

/* ------------------------------------------------------------------ */
/* Detector                                                            */
/* ------------------------------------------------------------------ */

function detect(profile, config, state) {
  const result = { detector: 'curlJs', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  try {
    const { p, headers } = safeProfile(profile);
    const ua = asString(typeof p.userAgent === 'string' && p.userAgent ? p.userAgent : h(headers, 'user-agent'));
    if (ua) result.evidence.ua = ua.slice(0, 200);

    // 1) Known tool / scanner / library User-Agent.
    const tool = classifyClientUserAgent(ua);
    if (tool.isTool) {
      result.points = Math.min(100, tool.points);
      result.tags.push(`ua:${tool.id}`);
      for (const cls of tool.classes) {
        result.tags.push(`class:${cls}`);
        if (!result.classes.includes(cls)) result.classes.push(cls);
      }
      result.reasons.push(`User-Agent matches ${tool.label}`);
      result.evidence.tool = tool.id;
      result.evidence.kind = tool.kind;
      return result;
    }

    // 2) Browser-like UA: analyse headers and clearance state.
    const browser = analyzeUserAgent(ua);
    if (browser.isBrowser) {
      const analysis = analyzeBrowserHeaders(browser, { ...p, headers }, state);
      result.points = Math.min(100, analysis.points);
      result.tags = analysis.tags;
      result.reasons = analysis.reasons;
      result.classes = analysis.classes;
      result.evidence = Object.assign(result.evidence, analysis.evidence);
      result.evidence.browser = browser.browserName;
      if (browser.major !== null) result.evidence.major = browser.major;
      if (browser.os !== 'unknown') result.evidence.os = browser.os;
      return result;
    }

    // 3) Non-browser UA we do not know by name.
    if (!ua.trim()) {
      result.points = 40;
      result.tags.push('js:empty-ua');
      result.reasons.push('Request without a User-Agent header');
    } else {
      result.points = 40;
      result.tags.push('js:non-browser-ua');
      result.reasons.push('Non-browser User-Agent that is not a recognized tool');
      result.classes.push('unknown');
    }
    return result;
  } catch {
    return { detector: 'curlJs', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  }
}

module.exports = {
  name: 'curlJs',
  detect,
  TOOL_UA_PATTERNS,
  ASSET_EXT_RE,
  classifyClientUserAgent,
  analyzeUserAgent,
  analyzeBrowserHeaders,
  isNavigationRequest,
  readClearance,
  // exported for browser.js / webfetch.js reuse
  _utils: { asString, h, parseChBrandVersions, parseChPlatform, platformOsName },
};
