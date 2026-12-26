'use strict';

/**
 * Feature 4 — browser analysis.
 *
 *  - detect(profile, config, state): headless/automation UA markers, client-hint
 *    mismatches, missing Sec-Fetch-* / client hints, automation-specific headers,
 *    and an "unverified browser" nudge (browser UA without valid clearance).
 *  - evaluateBrowserSignals(signals, profile, config): pure scoring of the JSON
 *    signals collected by the probe/challenge scripts (beacon + verify endpoints).
 *
 * Browser.js never adds reputation points itself; the orchestrator does that when
 * an evaluation comes back flagged and calls reputation.flag().
 */

const {
  analyzeUserAgent,
  isNavigationRequest,
  readClearance,
  _utils,
} = require('./curl-js');

const { asString, h, parseChBrandVersions, parseChPlatform, platformOsName } = _utils;

/** Explicit headless/automation markers in the User-Agent. */
const HEADLESS_UA_RE = /\b(?:HeadlessChrome|Headless|PhantomJS|SlimerJS|HtmlUnit|Puppeteer|Playwright|Selenium|WebDriver|webdriverio|Cypress|Nightmare|jsdom|happy-dom)\b/i;
const ELECTRON_UA_RE = /\bElectron\b/i;

/** Automation-specific request headers. Generic headers (purpose, sec-purpose, ...) are ignored. */
const AUTOMATION_HEADERS = ['x-puppeteer', 'x-playwright', 'x-automation', 'x-webdriver', 'x-selenium', 'x-cdp'];

function safeProfile(profile) {
  const p = profile && typeof profile === 'object' ? profile : {};
  const headers = p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers) ? p.headers : {};
  return { p, headers };
}

function hasHeader(headers, name) {
  if (!headers || typeof headers !== 'object') return false;
  const lower = String(name).toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, lower)) return true;
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return true;
  }
  return false;
}

function hasAnySecFetch(headers) {
  try {
    for (const key of Object.keys(headers)) {
      if (String(key).toLowerCase().startsWith('sec-fetch-')) return true;
    }
  } catch {
    // ignore
  }
  return false;
}

/* ------------------------------------------------------------------ */
/* detect()                                                             */
/* ------------------------------------------------------------------ */

function detect(profile, config, state) {
  const result = { detector: 'browser', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  try {
    const { p, headers } = safeProfile(profile);
    const ua = asString(typeof p.userAgent === 'string' && p.userAgent ? p.userAgent : h(headers, 'user-agent'));
    if (ua) result.evidence.ua = ua.slice(0, 200);

    const browser = analyzeUserAgent(ua);
    const clearance = readClearance(state);
    let points = 0;
    const seenTags = new Set();
    const seenClasses = new Set();

    const add = (pts, tags, reason, classes) => {
      points += pts;
      for (const tag of Array.isArray(tags) ? tags : [tags]) {
        if (tag && !seenTags.has(tag)) {
          seenTags.add(tag);
          result.tags.push(tag);
        }
      }
      if (reason) result.reasons.push(reason);
      for (const cls of Array.isArray(classes) ? classes : classes ? [classes] : []) {
        if (!seenClasses.has(cls)) {
          seenClasses.add(cls);
          result.classes.push(cls);
        }
      }
    };

    if (browser.isBrowser) {
      if (!seenClasses.has('browser')) {
        seenClasses.add('browser');
        result.classes.push('browser');
      }
      result.evidence.browser = browser.browserName;
      if (browser.major !== null) result.evidence.major = browser.major;
      if (browser.os !== 'unknown') result.evidence.os = browser.os;
    }

    // 1) Headless / automation markers in the User-Agent.
    if (ua) {
      const marker = HEADLESS_UA_RE.exec(ua);
      if (marker) {
        result.evidence.uaMarker = marker[0].slice(0, 40);
        add(70, ['ua:headless', 'class:headless'], `Headless/automation User-Agent marker "${marker[0]}"`, ['headless']);
      }
      if (ELECTRON_UA_RE.test(ua)) {
        result.evidence.uaElectron = true;
        add(30, 'ua:electron', 'Electron User-Agent', ['automation']);
      }
    }

    // 2) Client hints: sec-ch-ua containing HeadlessChrome, or version mismatch with the UA.
    const chUa = h(headers, 'sec-ch-ua');
    if (chUa && /\bHeadlessChrome\b/i.test(chUa)) {
      add(70, ['ch:headless', 'class:headless'], 'sec-ch-ua advertises HeadlessChrome', ['headless']);
    }
    if (chUa && browser.isChromium && browser.major !== null) {
      const versions = parseChBrandVersions(chUa);
      if (versions.length === 0 || !versions.includes(browser.major)) {
        add(25, 'ch:version-mismatch', `sec-ch-ua versions [${versions.join(', ')}] do not match UA major ${browser.major}`);
      }
    }

    // 3) Chromium on TLS with UA major >= 90 must send sec-ch-ua (usesClientHints excludes
    //    iOS WebKit, WebView and Samsung Internet to avoid false positives).
    const secure = p.isTls === true || p.proto === 'https';
    if (browser.usesClientHints && browser.major !== null && browser.major >= 90 && secure && !chUa.trim()) {
      add(20, 'browser:missing-ch', 'Chromium User-Agent on TLS without sec-ch-ua client hints');
    }

    // 4) sec-ch-ua-platform / sec-ch-ua-mobile must agree with the UA.
    if (browser.usesClientHints && browser.major !== null && browser.major >= 90 && chUa.trim()) {
      const chPlatform = parseChPlatform(h(headers, 'sec-ch-ua-platform'));
      if (chPlatform && browser.os !== 'unknown') {
        const mapped = platformOsName(chPlatform);
        if (mapped && mapped !== browser.os) {
          add(20, 'ch:platform-mismatch', `sec-ch-ua-platform "${chPlatform}" does not match UA OS ${browser.os}`);
        }
      }
      const chMobile = h(headers, 'sec-ch-ua-mobile').trim();
      if (chMobile === '?0' && browser.isMobile) {
        add(15, 'ch:mobile-mismatch', 'sec-ch-ua-mobile "?0" on a mobile User-Agent');
      } else if (chMobile === '?1' && !browser.isMobile) {
        add(15, 'ch:mobile-mismatch', 'sec-ch-ua-mobile "?1" on a desktop User-Agent');
      }
    }

    // 5) Browser navigation without any Sec-Fetch-* headers (skipped with valid clearance).
    if (browser.isBrowser && browser.supportsSecFetch && !clearance.valid && !hasAnySecFetch(headers) && isNavigationRequest(p)) {
      add(10, 'browser:no-sec-fetch', 'Browser navigation without Sec-Fetch-* headers');
    }

    // 6) Browser UA without valid clearance.
    if (browser.isBrowser && !clearance.valid) {
      add(8, 'browser:unverified', 'Browser User-Agent without a valid JS-challenge clearance');
    }
    if (clearance.invalid) result.evidence.clearance = clearance.reason;

    // 7) Explicit automation headers.
    const automationHeaders = AUTOMATION_HEADERS.filter((name) => hasHeader(headers, name));
    if (automationHeaders.length > 0) {
      result.evidence.automationHeaders = automationHeaders;
      add(50, ['header:automation', 'class:automation'], `Automation header present: ${automationHeaders.join(', ')}`, ['automation']);
    }

    result.points = Math.min(100, points);
    return result;
  } catch {
    return { detector: 'browser', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  }
}

/* ------------------------------------------------------------------ */
/* evaluateBrowserSignals()                                             */
/* ------------------------------------------------------------------ */

function platformMatchesOs(platform, os) {
  const value = String(platform || '').trim();
  if (!value) return true; // missing platform is scored separately
  switch (os) {
    case 'windows':
      return /^win/i.test(value);
    case 'macos':
      return /^mac/i.test(value);
    case 'linux':
      return /^linux/i.test(value) || /^x11/i.test(value);
    case 'chromeos':
      return /^linux/i.test(value) || /^cros/i.test(value);
    default:
      return true;
  }
}

function flagThresholdOf(config) {
  try {
    const raw = config && config.detectors && config.detectors.browser ? Number(config.detectors.browser.flagThreshold) : NaN;
    if (Number.isFinite(raw) && raw > 0) return Math.max(1, Math.min(100, raw));
  } catch {
    // ignore
  }
  return 40;
}

const SOFTWARE_GL_RE = /swiftshader|llvmpipe|softpipe|software|swangle|basic render driver|mesa offscreen/i;

/**
 * Pure defensive scoring of browser signals collected by the probe/challenge scripts.
 *
 * @param {object} signals plain JSON object (see docs/CONTRACT.md)
 * @param {object} profile RequestProfile (User-Agent is used for consistency checks)
 * @param {object} [config] resolved config (flagThreshold)
 * @returns {{ points: number, tags: string[], reasons: string[], flagged: boolean }}
 */
function evaluateBrowserSignals(signals, profile, config) {
  const out = { points: 0, tags: [], reasons: [], flagged: false };
  try {
    const threshold = flagThresholdOf(config);
    if (!signals || typeof signals !== 'object' || Array.isArray(signals)) return out;

    const { p, headers } = safeProfile(profile);
    const ua = asString(typeof p.userAgent === 'string' && p.userAgent ? p.userAgent : h(headers, 'user-agent'));
    const info = analyzeUserAgent(ua);
    const desktopChromium = info.isChromium && info.isDesktop && !info.isMobile && !info.isIosWebKit && !info.isWebView;
    const desktopBrowser = info.isBrowser && info.isDesktop && !info.isMobile;

    let points = 0;
    const add = (pts, tag, reason) => {
      points += pts;
      if (!out.tags.includes(tag)) out.tags.push(tag);
      out.reasons.push(reason);
    };
    const num = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : null);
    const str = (value) => (typeof value === 'string' ? value : '');

    const privacy = config && config.privacy || {};
    const hasConsent = p.cookies && p.cookies[privacy.consentCookie || 'deartex_consent'] === 'granted';
    const gpc = privacy.respectGpc !== false &&
      (h(headers, 'sec-gpc').trim() === '1' || h(headers, 'dnt').trim() === '1');
    if (privacy.enabled !== false && privacy.minimizeFingerprinting !== false && !hasConsent || gpc) {
      if (signals.webdriver === true) add(70, 'signal:webdriver', 'navigator.webdriver is true');
      if (num(signals.languages) === 0) add(20, 'signal:no-languages', 'navigator.languages is empty');
      out.points = Math.min(100, Math.round(points * 100) / 100);
      out.flagged = out.points >= threshold;
      return out;
    }

    // 1) Direct automation flags.
    if (signals.webdriver === true) {
      add(70, 'signal:webdriver', 'navigator.webdriver is true');
    }
    if (Array.isArray(signals.brands) && signals.brands.some((b) => typeof b === 'string' && /headless/i.test(b))) {
      add(70, 'signal:headless-brands', 'navigator.userAgentData.brands advertises HeadlessChrome');
    }

    // 2) Missing desktop Chromium fingerprints that real Chrome/Edge/Opera always expose.
    if (desktopChromium) {
      if (signals.hasChrome === false) {
        add(20, 'signal:no-window-chrome', 'Chromium UA but window.chrome is missing');
      }
      if (num(signals.plugins) === 0) {
        add(20, 'signal:no-plugins', 'Chromium desktop with navigator.plugins.length === 0');
      }
    }
    if (num(signals.languages) === 0) {
      add(20, 'signal:no-languages', 'navigator.languages is empty');
    }

    // 3) Viewport geometry.
    const outerWidth = num(signals.outerWidth);
    const outerHeight = num(signals.outerHeight);
    const innerWidth = num(signals.innerWidth);
    const innerHeight = num(signals.innerHeight);
    const screenWidth = num(signals.screenWidth);
    if (outerWidth === 0 || outerHeight === 0 || screenWidth === 0) {
      add(30, 'signal:zero-viewport', 'Zero-width/height outer window or screen');
    }
    if (signals.outerEqualsInner === true && innerWidth !== null && innerHeight !== null && innerWidth > 0 && innerHeight > 0) {
      add(15, 'signal:outer-equals-inner', 'outerWidth/outerHeight equal innerWidth/innerHeight (no browser chrome)');
    }

    // 4) WebGL renderer.
    const renderer = str(signals.webglRenderer).trim();
    if (renderer) {
      if (SOFTWARE_GL_RE.test(renderer)) {
        add(25, 'signal:software-webgl', `Software WebGL renderer: ${renderer.slice(0, 80)}`);
      }
    } else {
      add(10, 'signal:no-webgl', 'WebGL renderer unavailable');
    }

    // 5) navigator.platform vs UA OS.
    const platform = str(signals.platform).trim();
    if (desktopBrowser && info.os !== 'unknown') {
      if (!platform) {
        add(10, 'signal:no-platform', 'navigator.platform missing on a desktop browser UA');
      } else if (!platformMatchesOs(platform, info.os)) {
        add(20, 'signal:platform-mismatch', `navigator.platform "${platform.slice(0, 40)}" does not match UA OS ${info.os}`);
      }
    }

    // 6) Touch support vs UA class.
    const touchPoints = num(signals.touchPoints);
    if (touchPoints !== null) {
      if (info.isBrowser && info.isMobile) {
        if (touchPoints === 0) add(15, 'signal:no-touch-mobile', 'Mobile User-Agent with maxTouchPoints === 0');
      } else if (info.isBrowser && desktopBrowser && touchPoints > 0) {
        add(15, 'signal:touch-desktop', 'Desktop non-touch User-Agent with maxTouchPoints > 0');
      }
    }

    // 7) Weak environment signals.
    if (signals.notificationPermission === 'denied') {
      add(10, 'signal:notification-denied', 'Notification.permission is denied');
    }
    const dwellMs = num(signals.dwellMs);
    if (signals.pointerMoved === false && dwellMs !== null && dwellMs >= 1500) {
      add(10, 'signal:no-pointer', 'No pointer movement after more than 1.5s on page');
    }
    if (num(signals.hardwareConcurrency) === 0) {
      add(8, 'signal:no-hardware-concurrency', 'navigator.hardwareConcurrency === 0');
    }
    if (!str(signals.timezone).trim()) {
      add(5, 'signal:no-timezone', 'Timezone missing');
    }

    // 8) User-Agent-CH consistency for the public signals.
    if (info.isBrowser) {
      if (signals.mobile === true && !info.isMobile) {
        add(15, 'signal:mobile-mismatch', 'UA-CH mobile=true on a desktop User-Agent');
      } else if (signals.mobile === false && info.isMobile) {
        add(15, 'signal:mobile-mismatch', 'UA-CH mobile=false on a mobile User-Agent');
      }
    }
    if (info.isChromium && info.major !== null && Array.isArray(signals.brandVersions)) {
      const versions = signals.brandVersions.map((v) => Number(v)).filter((v) => Number.isFinite(v));
      if (versions.length > 0 && !versions.includes(info.major)) {
        add(20, 'signal:brand-version-mismatch', `brandVersions [${versions.join(', ')}] do not include UA major ${info.major}`);
      }
    }

    out.points = Math.min(100, Math.round(points * 100) / 100);
    out.flagged = out.points >= threshold;
    return out;
  } catch {
    return { points: 0, tags: [], reasons: [], flagged: false };
  }
}

module.exports = {
  name: 'browser',
  detect,
  evaluateBrowserSignals,
  HEADLESS_UA_RE,
  AUTOMATION_HEADERS,
  flagThresholdOf,
  _internal: { platformMatchesOs, hasHeader },
};
