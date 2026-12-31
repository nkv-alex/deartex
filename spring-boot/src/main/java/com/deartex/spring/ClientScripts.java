package com.deartex.spring;

import java.net.URI;

/**
 * Browser-side probe and challenge scripts (src/client/scripts.js).
 * The embedded signal collector and FNV-1a PoW solver are verbatim copies of
 * the JS reference implementation so server verification and browser solving match.
 */
public final class ClientScripts {
    /** Verbatim collectSignals.toString() from src/client/scripts.js. */
    public static final String COLLECT_SIGNALS_SOURCE = """
function collectSignals(ctx) {
  var errors = 0;
  var c = ctx && typeof ctx === 'object' ? ctx : {};
  if (c.minimal === true) {
    var minimal = { webdriver: false, languages: 0, pointerMoved: c.pointerMoved === true, dwellMs: 0, scriptErrors: 0 };
    try { minimal.webdriver = navigator.webdriver === true; } catch (e) { errors += 1; }
    try {
      minimal.languages = navigator.languages && typeof navigator.languages.length === 'number' ? navigator.languages.length : 0;
    } catch (e) { errors += 1; }
    var minimalStartedAt = typeof c.startedAt === 'number' && isFinite(c.startedAt) ? c.startedAt : Date.now();
    minimal.dwellMs = Math.max(0, Date.now() - minimalStartedAt);
    minimal.scriptErrors = errors + (typeof c.scriptErrors === 'number' && isFinite(c.scriptErrors) ? c.scriptErrors : 0);
    return minimal;
  }
  var s = {
    webdriver: false,
    languages: 0,
    plugins: 0,
    hasChrome: false,
    brands: null,
    brandVersions: null,
    mobile: null,
    platform: '',
    hardwareConcurrency: 0,
    deviceMemory: 0,
    touchPoints: 0,
    outerWidth: 0,
    outerHeight: 0,
    innerWidth: 0,
    innerHeight: 0,
    screenWidth: 0,
    screenHeight: 0,
    screenDepth: 0,
    webglVendor: '',
    webglRenderer: '',
    timezone: '',
    timezoneOffset: 0,
    notificationPermission: null,
    outerEqualsInner: false,
    pointerMoved: false,
    dwellMs: 0,
    scriptErrors: 0
  };

  try { s.webdriver = navigator.webdriver === true; } catch (e) { errors += 1; }
  try {
    s.languages = navigator.languages && typeof navigator.languages.length === 'number' ? navigator.languages.length : 0;
  } catch (e) { errors += 1; }
  try {
    s.plugins = navigator.plugins && typeof navigator.plugins.length === 'number' ? navigator.plugins.length : 0;
  } catch (e) { errors += 1; }
  try { s.hasChrome = !!window.chrome; } catch (e) { errors += 1; }

  try {
    var uad = navigator.userAgentData;
    if (uad && uad.brands && typeof uad.brands.length === 'number') {
      var brands = [];
      var versions = [];
      for (var i = 0; i < uad.brands.length; i += 1) {
        var item = uad.brands[i];
        if (!item) continue;
        brands.push(String(item.brand));
        var v = parseInt(item.version, 10);
        versions.push(isFinite(v) ? v : 0);
      }
      s.brands = brands;
      s.brandVersions = versions;
      s.mobile = typeof uad.mobile === 'boolean' ? uad.mobile : null;
    }
  } catch (e) { errors += 1; }

  try { s.platform = typeof navigator.platform === 'string' ? navigator.platform : ''; } catch (e) { errors += 1; }
  try {
    var hc = Number(navigator.hardwareConcurrency);
    s.hardwareConcurrency = isFinite(hc) && hc > 0 ? hc : 0;
  } catch (e) { errors += 1; }
  try {
    var dm = Number(navigator.deviceMemory);
    s.deviceMemory = isFinite(dm) && dm > 0 ? dm : 0;
  } catch (e) { errors += 1; }
  try {
    var tp = Number(navigator.maxTouchPoints);
    s.touchPoints = isFinite(tp) && tp > 0 ? tp : 0;
  } catch (e) { errors += 1; }

  try {
    s.outerWidth = Number(window.outerWidth) || 0;
    s.outerHeight = Number(window.outerHeight) || 0;
    s.innerWidth = Number(window.innerWidth) || 0;
    s.innerHeight = Number(window.innerHeight) || 0;
  } catch (e) { errors += 1; }
  try {
    s.screenWidth = Number(screen.width) || 0;
    s.screenHeight = Number(screen.height) || 0;
    s.screenDepth = Number(screen.colorDepth) || 0;
  } catch (e) { errors += 1; }

  try {
    var canvas = document.createElement('canvas');
    var gl = canvas && typeof canvas.getContext === 'function'
      ? canvas.getContext('webgl') || canvas.getContext('experimental-webgl')
      : null;
    if (gl) {
      var debugInfo = null;
      try { debugInfo = gl.getExtension('WEBGL_debug_renderer_info'); } catch (eGl) { debugInfo = null; }
      if (debugInfo) {
        s.webglVendor = String(gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) || '');
        s.webglRenderer = String(gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) || '');
      } else if (typeof gl.VENDOR === 'number') {
        s.webglVendor = String(gl.getParameter(gl.VENDOR) || '');
        s.webglRenderer = String(gl.getParameter(gl.RENDERER) || '');
      }
    }
  } catch (e) { errors += 1; }

  try {
    if (typeof Intl !== 'undefined' && Intl && typeof Intl.DateTimeFormat === 'function') {
      s.timezone = String(Intl.DateTimeFormat().resolvedOptions().timeZone || '');
    }
  } catch (e) { errors += 1; }
  try { s.timezoneOffset = Number(new Date().getTimezoneOffset()) || 0; } catch (e) { errors += 1; }
  try {
    if (typeof Notification !== 'undefined' && Notification) {
      s.notificationPermission = typeof Notification.permission === 'string' ? Notification.permission : null;
    }
  } catch (e) { errors += 1; }

  s.outerEqualsInner = s.outerWidth > 0 && s.outerHeight > 0 && s.outerWidth === s.innerWidth && s.outerHeight === s.innerHeight;
  s.pointerMoved = c.pointerMoved === true;
  var startedAt = typeof c.startedAt === 'number' && isFinite(c.startedAt) ? c.startedAt : Date.now();
  s.dwellMs = Math.max(0, Date.now() - startedAt);
  s.scriptErrors = errors + (typeof c.scriptErrors === 'number' && isFinite(c.scriptErrors) ? c.scriptErrors : 0);
  return s;
}""";

    /** Verbatim utf8Bytes.toString() from src/client/scripts.js. */
    public static final String UTF8_BYTES_SOURCE = """
function utf8Bytes(str) {
  var text = String(str);
  if (typeof TextEncoder !== 'undefined') {
    try { return new TextEncoder().encode(text); } catch (e) { /* fall through to manual encoder */ }
  }
  var out = [];
  for (var i = 0; i < text.length; i += 1) {
    var code = text.charCodeAt(i);
    if (code < 0x80) {
      out.push(code);
    } else if (code < 0x800) {
      out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code >= 0xd800 && code <= 0xdbff) {
      var next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        var cp = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
        i += 1;
      } else {
        out.push(0xef, 0xbf, 0xbd);
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out.push(0xef, 0xbf, 0xbd);
    } else {
      out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return new Uint8Array(out);
}""";

    /** Verbatim solvePow.toString() from src/client/scripts.js. */
    public static final String SOLVE_POW_SOURCE = """
function solvePow(nonce, difficulty, budgetMs) {
  var d = Math.floor(Number(difficulty));
  if (!isFinite(d) || d < 0) d = 0;
  if (d > 32) d = 32;
  var limit = Math.pow(2, 32 - d);
  var prefix = utf8Bytes(String(nonce) + ':');
  var h0 = 0x811c9dc5;
  for (var i = 0; i < prefix.length; i += 1) {
    h0 ^= prefix[i];
    h0 = Math.imul(h0, 0x01000193) >>> 0;
  }
  var MAX_ATTEMPTS = 50000000;
  var budget = Number(budgetMs);
  if (isFinite(budget) && budget <= 0) return -1;
  var startedAt = Date.now();
  var digits = new Uint8Array(16);
  for (var answer = 0; answer < MAX_ATTEMPTS; answer += 1) {
    if (answer % 1024 === 0 && isFinite(budget) && budget >= 0 && Date.now() - startedAt > budget) return -1;
    var x = answer;
    var len = 0;
    if (x === 0) {
      digits[0] = 48;
      len = 1;
    } else {
      while (x > 0) {
        digits[len] = 48 + (x % 10);
        x = Math.floor(x / 10);
        len += 1;
      }
      for (var a = 0, b = len - 1; a < b; a += 1, b -= 1) {
        var tmp = digits[a];
        digits[a] = digits[b];
        digits[b] = tmp;
      }
    }
    var h = h0;
    for (var j = 0; j < len; j += 1) {
      h ^= digits[j];
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    if ((h >>> 0) < limit) return answer;
  }
  return -1;
}""";

    private ClientScripts() {}

    private static String jsString(String value) {
        try {
            return Crypto.JSON.writeValueAsString(String.valueOf(value == null ? "" : value))
                    .replace("<", "\\u003c")
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029");
        } catch (Exception e) {
            return "\"\"";
        }
    }

    private static String resolveEndpoint(String value, String fallback) {
        String raw = value == null || value.isBlank() ? fallback : value.trim();
        if (raw.startsWith("/") && !raw.startsWith("//")) return raw;
        if (raw.startsWith("./")) return "/" + raw.substring(2);
        try {
            URI url = URI.create(raw).resolve(URI.create("http://deartex.local/"));
            String path = url.getRawPath();
            String query = url.getRawQuery();
            return (path == null || path.isEmpty() ? "/" : path) + (query == null ? "" : "?" + query);
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String collectorSource() {
        return "var collectSignals = " + COLLECT_SIGNALS_SOURCE + ";";
    }

    private static String powSource() {
        return "var utf8Bytes = " + UTF8_BYTES_SOURCE + ";\n  var solvePow = " + SOLVE_POW_SOURCE + ";";
    }

    /** Passive probe script served at detectors.browser.probePath. */
    public static String buildProbeScript(DeartexProperties config, boolean minimal) {
        DeartexProperties.Browser browser = config != null ? config.detectors().browser()
                : new DeartexProperties.Detectors(null, null, null, null, null).browser();
        String beaconUrl = resolveEndpoint(browser.beaconPath(), "/__deartex/beacon");
        return String.join("\n",
                "(function () {",
                "  'use strict';",
                "  if (window.__deartexProbe) return;",
                "  window.__deartexProbe = true;",
                "  var BEACON_URL = " + jsString(beaconUrl) + ";",
                "  var state = { pointerMoved: false, startedAt: Date.now(), scriptErrors: 0, minimal: " + minimal + " };",
                "  var sent = false;",
                "  " + collectorSource(),
                "  function send() {",
                "    if (sent) return;",
                "    sent = true;",
                "    try {",
                "      var payload = { v: 1, signals: collectSignals(state), href: String(location.pathname || ''), ts: Date.now() };",
                "      var text = JSON.stringify(payload);",
                "      var blob = null;",
                "      try { blob = new Blob([text], { type: 'application/json' }); } catch (eBlob) { blob = null; }",
                "      if (blob && typeof navigator.sendBeacon === 'function') {",
                "        try { if (navigator.sendBeacon(BEACON_URL, blob)) return; } catch (eBeacon) { /* fall back to fetch */ }",
                "      }",
                "      if (typeof fetch === 'function') {",
                "        var opts = { method: 'POST', credentials: 'same-origin', keepalive: true, headers: { 'Content-Type': 'application/json' }, body: text };",
                "        var request;",
                "        try { request = fetch(BEACON_URL, opts); } catch (eFetch) { request = null; }",
                "        if (request && typeof request.catch === 'function') request.catch(function () {});",
                "      }",
                "    } catch (e) { /* never disturb the page */ }",
                "  }",
                "  function onActivity() {",
                "    state.pointerMoved = true;",
                "    send();",
                "  }",
                "  try {",
                "    var listenerOptions = { passive: true, capture: true };",
                "    window.addEventListener('pointermove', onActivity, listenerOptions);",
                "    window.addEventListener('mousemove', onActivity, listenerOptions);",
                "    window.addEventListener('touchstart', onActivity, listenerOptions);",
                "    window.addEventListener('keydown', onActivity, listenerOptions);",
                "  } catch (eListen) { /* ignore */ }",
                "  try { setTimeout(send, 350); } catch (eTimer) { send(); }",
                "  try {",
                "    window.addEventListener('pagehide', send, false);",
                "    document.addEventListener('visibilitychange', function () {",
                "      try { if (document.visibilityState === 'hidden') send(); } catch (eVis) { /* ignore */ }",
                "    }, false);",
                "  } catch (eLife) { /* ignore */ }",
                "})();",
                "");
    }

    /** Challenge script served at challenge.scriptPath; reads n and d from its own URL. */
    public static String buildChallengeScript(DeartexProperties config, boolean minimal,
                                              Integer difficulty, Long powBudgetMs) {
        DeartexProperties.Challenge challenge = config != null ? config.challenge()
                : new DeartexProperties.Challenge(null, null, null, null, null, null, null, null, null, null, null, null, null);
        String verifyUrl = resolveEndpoint(challenge.verifyPath(), "/__deartex/verify");
        String scriptPath = challenge.scriptPath() == null || challenge.scriptPath().isEmpty()
                ? "/__deartex/challenge.js" : challenge.scriptPath();
        int configuredDifficulty = difficulty != null
                ? Math.max(0, Math.min(24, difficulty)) : challenge.difficulty();
        long budget = powBudgetMs != null ? Math.max(0, powBudgetMs) : 2500L;
        return String.join("\n",
                "(function () {",
                "  'use strict';",
                "  var VERIFY_URL = " + jsString(verifyUrl) + ";",
                "  var SCRIPT_PATH = " + jsString(scriptPath) + ";",
                "  var DEFAULT_DIFFICULTY = " + configuredDifficulty + ";",
                "  var POW_BUDGET_MS = " + budget + ";",
                "  var state = { pointerMoved: false, startedAt: Date.now(), scriptErrors: 0, minimal: " + minimal + " };",
                "  " + collectorSource(),
                "  " + powSource(),
                "  function reloadPage() {",
                "    try { location.reload(); } catch (e) { /* ignore */ }",
                "  }",
                "  function reloadSoon() {",
                "    try { setTimeout(reloadPage, 250); } catch (e) { reloadPage(); }",
                "  }",
                "  function setStatus(text) {",
                "    try {",
                "      var el = document.querySelector('[data-deartex-status]') || document.querySelector('main p') || document.querySelector('p');",
                "      if (el) { el.textContent = text; return; }",
                "      if (document.body) {",
                "        var note = document.createElement('p');",
                "        note.textContent = text;",
                "        document.body.appendChild(note);",
                "      }",
                "    } catch (e) { /* ignore */ }",
                "  }",
                "  function readParams() {",
                "    var src = '';",
                "    try { if (document.currentScript && document.currentScript.src) src = String(document.currentScript.src); } catch (e1) { src = ''; }",
                "    if (!src) {",
                "      try {",
                "        var scripts = document.getElementsByTagName('script');",
                "        for (var i = scripts.length - 1; i >= 0; i -= 1) {",
                "          var el = scripts[i];",
                "          if (!el || !el.src) continue;",
                "          var marked = false;",
                "          try { marked = !!(el.getAttribute && el.getAttribute('data-deartex-challenge') !== null); } catch (e2) { marked = false; }",
                "          if (marked || String(el.src).indexOf(SCRIPT_PATH.split('?')[0]) !== -1) { src = String(el.src); break; }",
                "        }",
                "      } catch (e3) { /* ignore */ }",
                "    }",
                "    var nonce = '';",
                "    var difficulty = DEFAULT_DIFFICULTY;",
                "    try {",
                "      var url = new URL(src || location.href, location.href);",
                "      nonce = url.searchParams.get('n') || '';",
                "      var d = parseInt(url.searchParams.get('d'), 10);",
                "      if (isFinite(d)) difficulty = d;",
                "    } catch (e4) { /* ignore */ }",
                "    return { nonce: nonce, difficulty: difficulty };",
                "  }",
                "  function submit(attempt) {",
                "    var params = readParams();",
                "    if (!params.nonce) { setStatus('Verification is unavailable. Please reload the page.'); return; }",
                "    var answer = solvePow(params.nonce, params.difficulty, POW_BUDGET_MS);",
                "    if (answer < 0) { setStatus('Verification is taking too long. Please reload the page.'); reloadSoon(); return; }",
                "    var payload = { nonce: params.nonce, answer: answer, signals: collectSignals(state) };",
                "    var text;",
                "    try { text = JSON.stringify(payload); } catch (eJson) { setStatus('Verification failed. Please reload the page.'); return; }",
                "    if (typeof fetch !== 'function') { setStatus('Verification requires a modern browser. Please reload the page.'); return; }",
                "    var request;",
                "    try {",
                "      request = fetch(VERIFY_URL, {",
                "        method: 'POST',",
                "        credentials: 'same-origin',",
                "        headers: { 'Content-Type': 'application/json' },",
                "        body: text",
                "      });",
                "    } catch (eFetch) {",
                "      if (attempt < 1) { submit(attempt + 1); return; }",
                "      setStatus('Verification failed. Please check your connection and reload the page.');",
                "      return;",
                "    }",
                "    Promise.resolve(request).then(function (res) {",
                "      var ok = false;",
                "      try { ok = !!(res && res.ok); } catch (eOk) { ok = false; }",
                "      var parsed = null;",
                "      try { parsed = res && typeof res.json === 'function' ? res.json() : null; } catch (eParse) { parsed = null; }",
                "      return Promise.resolve(parsed).then(",
                "        function (data) { return { ok: ok, data: data && typeof data === 'object' ? data : {} }; },",
                "        function () { return { ok: ok, data: {} }; }",
                "      );",
                "    }).then(function (result) {",
                "      if (result.ok && result.data && result.data.ok === true) { reloadPage(); return; }",
                "      if (result.data && result.data.flagged === true) { reloadSoon(); return; }",
                "      if (attempt < 1) { submit(attempt + 1); return; }",
                "      setStatus('Verification failed. Please reload the page.');",
                "    }).catch(function () {",
                "      if (attempt < 1) { submit(attempt + 1); return; }",
                "      setStatus('Verification failed. Please check your connection and reload the page.');",
                "    });",
                "  }",
                "  function onPointer() { state.pointerMoved = true; }",
                "  try {",
                "    window.addEventListener('pointermove', onPointer, { passive: true, capture: true });",
                "    window.addEventListener('mousemove', onPointer, { passive: true, capture: true });",
                "    window.addEventListener('touchstart', onPointer, { passive: true, capture: true });",
                "  } catch (eListen) { /* ignore */ }",
                "  submit(0);",
                "})();",
                "");
    }
}
