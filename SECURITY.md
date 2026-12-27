# Security notes

`deartex` is a **defensive deception middleware**. It helps a site you operate make
automated scanning and AI web-fetch/pentest workers (for example ARTEX planner/worker
agents using curl, httpx, Go WebFetch or headless Playwright MCP) waste turns, ingest
decoys and extract wrong metadata. It is not an authentication mechanism and it does not
make a site unexploitable. Use it only on assets you own or are explicitly authorized to
test. Deception and prompt-injection features may conflict with search-engine guidance,
privacy law, or third-party provider terms; configure and assess them before deployment.

## Threat model and guarantees

- Detectors are heuristic. A determined adversary who controls a real browser, a
  residential IP and a TLS stack that matches a browser's fingerprint can pass as a
  human. The JS challenge and browser probe add cost, not a proof of humanity.
- Do not rely on `deartex` as a substitute for authorization, input validation, patching,
  rate limiting at the edge, or standard WAF controls.
- Never place a real secret, credential or production endpoint in the decoy metadata,
  prompt payloads, decoy pages or honeypot paths. Everything under the honeypot
  (`/__deartex/decoy/...` by default) and every `DTX-*` token is synthetic.
- Prompt-injection payloads are designed to be recognized by a well-behaved agent as
  untrusted data (ARTEX's own untrusted-output boundary does this). They contain canaries
  (`DTX-PI-*`) so operators can spot ingestion. They do not contain exploits, malware,
  real credentials or third-party exfiltration targets.
- Reputation storage is in-memory and per-process by default. Configure the optional
  `database` adapter to share allowlist and suspicion records across instances. Its
  `clientKey` is an HMAC derived from the stable secret; keep that secret private.
- Ownership attestation is an operator declaration, not proof. `scope.allowedHosts`
  limits deartex handling to explicit hostnames; configure it in production to avoid
  intercepting requests for unrelated virtual hosts.
- `seo.strictEquivalence` disables serve-tier transformations, while verified search
  crawlers bypass analysis and receive the application's original response. Heuristic
  classification can still produce different decoy/challenge responses for other
  clients. This does not guarantee compliance with Google/Bing policies.
- `scope.thirdPartyPromptInjection: false` suppresses prompt payloads for recognized AI
  fetchers; it is recommended when operating outside an explicitly authorized, isolated
  assessment. Do not use prompt injection to direct a third-party system or agent.

## Configuration hardening

1. **Secret.** Set `secret` to a long random value (`DEARTEX_SECRET`) and keep it stable
   across restarts and instances. If omitted, each process generates a random secret and
   clearance cookies / challenge nonces are invalid after a restart or on another node.
2. **Proxy trust.** Only enable `trustProxy` when the app is behind a proxy that
   overwrites `X-Forwarded-For/Proto/Host`. Otherwise clients can spoof them.
3. **Handshake headers.** `detectors.handshake.trustHeaders` reads JA3/JA4/HTTP/2
   fingerprints from `X-Deartex-*` headers. Enable it **only** when an edge proxy computes
   them and strips any client-supplied values. Never expose that trust directly to the
   internet.
4. **Allowlist sparingly.** `allow.userAgents`, `allow.ips` and `allow.paths` bypass all
   detection and transforms. An allow-listed User-Agent is trivially spoofable; do not use
   UA allow-listing for sensitive content.
5. **Honeypot.** The default honeypot base lives under `/__deartex/decoy`. If you change
   it, pick a path that no real application feature uses. The middleware intercepts all
   methods under that prefix.
6. **Caching.** Decoy and challenge responses are `Cache-Control: no-store` with
   `Vary: User-Agent`. Serve-tier HTML also gets `Vary: User-Agent`. Make sure a CDN or
   reverse-proxy cache honours `Vary` or bypasses caching for dynamic pages; otherwise one
   visitor's transformed/decoy response could be cached for others.
7. **CSP.** The injected probe script and the challenge script are external, same-origin
   scripts (`/__deartex/probe.js`, `/__deartex/challenge.js` by default), so sites with
   `script-src 'self'` keep working. The hidden decoy elements use the `hidden` attribute
   as well as inline styles, so they stay hidden even if inline styles are blocked by CSP.
   If your CSP forbids same-origin scripts, set `transform.probe: false` and
   `challenge.enabled: false` or serve those paths from an allowed origin.
8. **Body inspection.** The AI-input detector inspects `req.body` only when a body parser
   (for example `express.json()`) already ran before the middleware. This keeps the
   middleware non-invasive; mount it after body parsers if you want POST bodies scanned.
9. **Resource limits.** Internal endpoint bodies are capped at 64 KiB; HTML rewriting is
   capped by `transform.maxHtmlBytes` (2 MiB default); reputation storage is bounded by
   `reputation.maxEntries`; tarpit delays are bounded by `tarpit.maxDelayMs`. Tarpitting
   holds sockets open — use it carefully with limited connection pools.

## Privacy and consent

- The browser probe defaults to a minimal signal set (`webdriver`, language count,
  pointer activity, dwell time, script errors). Higher-entropy fields such as plugins,
  WebGL, screen dimensions, platform, and timezone require explicit consent or
  `privacy.minimizeFingerprinting: false`.
- `privacy.requireConsent` is optional and defaults to `false` for compatibility. When
  enabled, integrate `POST /__deartex/consent` with a valid user choice; the endpoint
  does not display a notice or determine your legal basis. It accepts same-origin JSON
  and issues a `HttpOnly; SameSite=Strict` cookie. Retain only the consent state you need.
- `Sec-GPC: 1` and `DNT: 1` suppress probes/fingerprinting and PoW challenges. `Save-Data`
  and mobile signals lower the challenge difficulty; client PoW is capped by a time budget.
- The built-in reputation table stores only SHA-256 keys derived from a visitor id or
  `ip + User-Agent`; the optional database adapter receives an HMAC client key derived
  from `ip + User-Agent` and does not receive IP in suspicion records. IP is provided
  to whitelist lookups so operators can explicitly allow an address; avoid persisting it
  unless needed. IPs/User-Agents
  can appear in optional `onEvent` callbacks and request profiles. In consent-required
  mode no deartex visitor id is set before consent.
- Clearance tokens are HMAC-signed, HttpOnly cookies. They contain only a visitor id,
  expiry and optional hashes of User-Agent/IP. They contain no personal data.
- `onEvent` receives sanitized metadata (no request bodies, no clearance tokens, no\n  `Cookie`/`Authorization` headers); visitor ids (random `vid` values) may appear in\n  `beacon`/`verify` events.

## Reporting

If you find a vulnerability in `deartex`, please report it privately to the repository
maintainers rather than opening a public issue with exploit details.
