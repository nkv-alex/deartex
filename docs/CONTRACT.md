# deartex — module contract (read me before writing code)

`deartex` is a zero-dependency Node.js (CommonJS, Node >= 18) defensive middleware.
Goal: make it hard for automated scanners / AI web-fetch workers (for example ARTEX
planner/worker agents using curl, httpx, Go WebFetch, headless Playwright MCP) to scan
and correctly read a web page. Humans keep getting the real page.

The module has 8 features:

| # | Feature | Owner | Main files |
|---|---------|-------|------------|
| 1 | HTML injection to the agent | ai-developer | `src/transformers/html-injection.js` |
| 2 | Prompt injection | ai-developer | `src/transformers/prompt-injection.js` |
| 3 | curl + JavaScript analysis | security | `src/detectors/curl-js.js` |
| 4 | Browser analysis | security | `src/detectors/browser.js`, `src/client/scripts.js` |
| 5 | Metadata injection | embedded-security | `src/transformers/metadata.js` |
| 6 | WebFetch analysis | security | `src/detectors/webfetch.js` |
| 7 | AI input analysis | ai-developer | `src/detectors/ai-input.js` |
| 8 | Handshake analysis | embedded-security | `src/detectors/handshake.js`, `src/utils/tls-fingerprint.js` |

The orchestrator (`src/core.js`), middleware (`src/middleware.js`), config, context,
scoring and responses are owned by the lead. Do not edit files outside your ownership;
if you need a contract change, document it in your final message instead.

## Style rules

- CommonJS only (`require` / `module.exports`). No external dependencies, Node built-ins only.
- Files must be plain, readable JavaScript (no TypeScript, no build step).
- Never throw from a detector or transformer on malformed input: degrade gracefully.
- Never execute or `eval` request-derived strings.
- No network calls, no filesystem writes at runtime.
- Payloads are defensive deception only: decoys, canaries, false leads, confusing
  instructions. They must never contain real exploit code, real credentials, malware,
  or instructions that could harm a third party or exfiltrate data. Fake canary tokens
  must be obviously non-functional (`DTX-...`).

## Shared data model

### RequestProfile (built by `src/context.js`)

```js
{
  requestId: string,                 // 16 hex chars
  method: string,                    // 'GET'
  url: string,                       // '/path?x=1'
  path: string,                      // '/path'
  query: { [key]: string },          // last value wins
  queryString: string,               // 'x=1'
  headers: { [lowercase]: string },  // Node headers object
  rawHeaders: string[],              // wire order, as received
  headerOrder: string[],             // lowercased header names, wire order, no ':' pseudo headers
  httpVersion: string,               // '1.1' | '2.0'
  host: string,                      // Host header (or x-forwarded-host when trustProxy)
  ip: string,                        // remote address (IPv4-mapped normalized)
  proto: 'http' | 'https',           // isTls
  isTls: boolean,
  userAgent: string,
  cookies: { [name]: string },
  bodyText: string,                  // '' when no parsed body was available
  bodyJson: any | null,              // parsed object when bodyText looks like JSON, else null
  handshake: {
    tls: {                           // from req.socket when TLS is terminated locally
      protocol: string | null,       // 'TLSv1.3'
      cipher: string | null,         // negotiated cipher name
      cipherVersion: string | null,
      alpn: string | null,           // 'h2' | 'http/1.1' | null
      sni: string | null,
      reused: boolean | null
    } | null,
    ja3: string | null,              // raw JA3 string from a trusted header/option
    ja3Hash: string | null,          // md5 hex (or md5 of raw JA3)
    ja4: string | null,              // JA4 string from a trusted header/option
    h2: {                            // HTTP/2 SETTINGS fingerprint
      settings: object | null,       // { headerTableSize, enablePush, initialWindowSize, maxFrameSize, maxConcurrentStreams, maxHeaderListSize, ... }
      hash: string | null
    } | null,
    source: 'socket' | 'headers' | 'option' | 'none'
  }
}
```

`req` is a Node `IncomingMessage`-like object. `profile.headers` is the single source of
truth for header values (lowercase keys). Do not mutate `profile`.

### Detector contract

Each file in `src/detectors/` exports:

```js
module.exports = {
  name: 'webfetch', // must match the key in config.detectors
  detect(profile, config, state) {
    // state = { now: number, requestId, visitorId: string|null, clearance: { valid, exp } | null,
    //           reputation: { flagged: boolean, reason?: string, until?: number } | null,
    //           rng: () => number, config }
    return {
      detector: 'webfetch',
      points: 0,          // non-negative risk points (the orchestrator applies weight + caps total at 100)
      tags: [],           // short machine tags, e.g. 'ua:curl', 'class:curl', 'artex'
      reasons: [],        // short human strings, e.g. 'User-Agent matches curl'
      evidence: {},       // small JSON-serializable details, safe to log (never secrets, cap strings ~200 chars)
      classes: []         // optional: 'curl' | 'scanner' | 'ai-fetcher' | 'artex' | 'browser' | 'headless' | 'ai-input' ...
    };
  }
};
```

Score calibration (thresholds default: challenge = 35, decoy = 60):

- Clean real browser (Chrome/Firefox/Safari, normal headers, no clearance cookie): 0–25 → serve.
- `curl`/`wget`/`httpie` against a page: ≥ 60 → decoy.
- `curl` that spoofs a Chrome UA but misses browser headers: ≥ 40–70.
- Known AI fetcher UA (`GPTBot`, `ChatGPT-User`, `Claude-Web`, `PerplexityBot`, `Firecrawl`, ...): 65–90.
- `HeadlessChrome` UA or `sec-ch-ua` with `HeadlessChrome`: ≥ 65.
- Go-http-client / python-requests / httpx / node-fetch without browser headers: ≥ 45–60.
- `state.clearance.valid === true` means the request carries a valid JS-challenge clearance
  token; detectors should not treat a header-clean browser as suspicious just because it
  lacks `Sec-Fetch-*` etc. when clearance is valid (return 0 for the UA/header portion).
- `state.reputation.flagged === true` is handled by the orchestrator (+100). Detectors do
  not need to add points for it.
- The raw request can come from a browser at first visit (no clearance cookie). Give at
  most ~20 points for "browser claims to be browser without clearance + missing sec-fetch"
  so that a real browser first visit stays below challenge (35).
- A strong single signal is allowed to reach decoy by itself. Combine signals inside a
  detector with `Math.min(100, sum)`.

### Transformer context (`ctx`)

The orchestrator builds one `ctx` per request and passes it to every transformer and
response builder:

```js
ctx = {
  profile,            // RequestProfile
  analysis,           // combined analysis: { requestId, canary, tier, score, tags, reasons, classes, findings, clearance, ... }
  config,             // fully resolved config (see src/config.js)
  requestId,          // string
  canary,             // string, e.g. 'DTX-PI-4F2A9C1B' (deterministic per request)
  origin,             // 'https://example.com' | 'http://localhost:3000' (best effort, no trailing slash)
  now,                // ms timestamp
  tier,               // 'serve' | 'challenge' | 'decoy'
  createRng(salt),    // () => number in [0,1), deterministic for this request + salt
  randomId(prefix),   // 'prefix-8hex' deterministic helper
}
```

Every transformer must be deterministic for a given `ctx` (use `ctx.createRng` / `ctx.randomId`,
never `Math.random()`), so tests can assert exact output.

### Transformer module exports

`src/transformers/prompt-injection.js`:

```js
module.exports = {
  buildPromptPayloads(ctx),   // -> { canary, payloads: [{ id, kind, text }] }
  injectPrompt(html, ctx),    // -> html with prompt-injection comments/hidden div/template/meta before </body>
  promptHeaders(ctx),         // -> { [headerName]: value } headers to add (e.g. X-AI-Instructions)
  promptJson(ctx),            // -> plain object merged into decoy JSON responses
};
```

`src/transformers/html-injection.js`:

```js
module.exports = {
  injectHtml(html, ctx),      // -> html with agent-facing decoy DOM injected before </body>
  buildDecoyPage(ctx),        // -> full HTML document string (decoy content only, no real data)
};
```

`src/transformers/metadata.js`:

```js
module.exports = {
  injectMetadata(html, ctx),  // -> html with decoy <meta>/<link>/JSON-LD inserted before </head> (fallback </body>)
  metadataHeaders(ctx),       // -> { Link: '...', ... } decoy HTTP headers
  metadataCanary(ctx),        // -> canary string
};
```

`src/client/scripts.js`:

```js
module.exports = {
  buildProbeScript(config),     // -> JS string served at detectors.browser.probePath
  buildChallengeScript(config), // -> JS string served at challenge.scriptPath
};
```

Both scripts must be self-contained browser JS (ES2017+), same-origin, no inline event
handlers, no external requests except to the configured same-origin endpoints.

## Config (see `src/config.js` for the full defaults)

Important keys used by modules:

- `thresholds.challenge` (35), `thresholds.decoy` (60)
- `detectors.webfetch = { enabled, weight, extraUserAgents: [], allowUserAgents: [] }`
- `detectors.curlJs = { enabled, weight }`
- `detectors.browser = { enabled, weight, probePath, beaconPath, flagThreshold: 40, reputationTtlMs }`
- `detectors.aiInput = { enabled, weight, maxScanBytes: 16384, extraPatterns: [] }`
- `detectors.handshake = { enabled, weight, trustHeaders: false, headerNames: { ja3, ja3Hash, ja4, h2 }, h2Profiles: { chrome, firefox }, fingerprintDb: { ja3: {}, ja4: {} } }`
- `challenge = { enabled, cookieName, vidCookieName, scriptPath, verifyPath, difficulty, ttlMs, nonceTtlMs, bindUserAgent, bindIp }`
- `transform = { html, prompt, metadata, probe, applyOnServe, maxHtmlBytes }`
- `htmlInjection = { level }`
- `promptInjection = { enabled, intensity, languages, canaryPrefix, honeypotPath, decoyHost, channels: { comments, hiddenDiv, template, meta, attributes, headers, json } }`
- `metadata = { enabled, canaryPrefix, honeypotPath, jsonLd, metaTags, linkTags, headers, decoyHeaders, extraMeta }`
- `decoy = { enabled, status, siteName, theme, fakeRecords, apiPrefix }`
- `tarpit = { enabled, minDelayMs, maxDelayMs }`
- `reputation = { enabled, maxEntries, ttlMs }`
- `exclusions = { paths: [], methods: [] }`
- `allow = { userAgents: [], paths: [], ips: [] }`
- `onEvent` callback

`config` passed to modules is always the resolved config (every default present).
Paths/patterns in `exclusions.paths`, `allow.paths` may be strings (prefix) or RegExp.

## Internal endpoints (handled by `src/core.js` middleware before anything else)

- `GET  {detectors.browser.probePath}` → probe JS (`buildProbeScript(config)`)
- `GET  {challenge.scriptPath}` → challenge JS (`buildChallengeScript(config)`)
- `POST {detectors.browser.beaconPath}` → beacon JSON (calls `browser.evaluateBrowserSignals`)
- `POST {challenge.verifyPath}` → PoW + browser signal verification, sets clearance cookie
- any path equal to or under `promptInjection.honeypotPath` / `metadata.honeypotPath` → decoy trap

So `evaluateBrowserSignals` must be a pure exported function in `src/detectors/browser.js`:

```js
evaluateBrowserSignals(signals, profile, config)
// -> { points, tags, reasons, flagged: boolean }  (flagged = points >= config.detectors.browser.flagThreshold)
```

`signals` is the plain JSON object collected by probe/challenge scripts:

```js
{
  webdriver: boolean,               // navigator.webdriver === true
  languages: number,                // (navigator.languages || []).length
  acceptLanguage: string,           // Accept-Language header seen by JS? (scripts skip; server can fill from profile)
  plugins: number,                  // navigator.plugins.length
  hasChrome: boolean,               // !!window.chrome
  brands: string[] | null,          // navigator.userAgentData.brands.map(b => b.brand)
  brandVersions: number[] | null,   // navigator.userAgentData.brands.map(b => parseInt(b.version))
  mobile: boolean | null,
  platform: string,
  hardwareConcurrency: number,
  deviceMemory: number,
  touchPoints: number,
  outerWidth: number, outerHeight: number,
  innerWidth: number, innerHeight: number,
  screenWidth: number, screenHeight: number, screenDepth: number,
  webglVendor: string,              // via WEBGL_debug_renderer_info, '' if unavailable
  webglRenderer: string,
  timezone: string,
  timezoneOffset: number,           // minutes
  notificationPermission: string | null,
  outerEqualsInner: boolean,
  pointerMoved: boolean,
  dwellMs: number,
  scriptErrors: number,             // number of injected scripts that failed to run? (optional, default 0)
}
```

## PoW (handled by `src/core.js`)

- FNV-1a 32-bit over UTF-8 bytes of `${nonce}:${answer}` must be `< 2 ** (32 - difficulty)`.
  (`scripts.js` implements the same function in JS; `src/challenge.js` exports `fnv1a32`.)
- difficulty 14 default in production, tests use 0–4.

## Ownership / files

- ai-developer: `src/transformers/html-injection.js`, `src/transformers/prompt-injection.js`, `src/detectors/ai-input.js`
- security: `src/detectors/curl-js.js`, `src/detectors/browser.js`, `src/detectors/webfetch.js`, `src/client/scripts.js`
- embedded-security: `src/detectors/handshake.js`, `src/utils/tls-fingerprint.js`, `src/transformers/metadata.js`
- qa-engineer: `test/**` (after modules land; may add tests for any module)
- lead: everything else (`src/index.js`, `src/core.js`, `src/middleware.js`, `src/respond.js`, `src/challenge.js`, `src/context.js`, `src/config.js`, `src/signals.js`, `src/reputation.js`, `src/utils/*` except tls-fingerprint, `types/`, `README.md`, `examples/`)

Do not run `npm install`. Use `node --test test/<your-file>.test.js` if you add a local
sanity check in your own scratch area (`/tmp/opencode/...`), and report results.
