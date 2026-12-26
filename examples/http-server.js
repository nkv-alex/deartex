'use strict';

/**
 * Zero-dependency runnable demo:
 *   node examples/http-server.js
 * Then try:
 *   curl -i http://127.0.0.1:3000/                 -> decoy page
 *   curl -i -A "Mozilla/5.0 ... Chrome/..." -H "Accept: text/html" ... -> still suspicious
 *   open http://127.0.0.1:3000/ in a real browser -> app response
 * This example is scoped to loopback and requires an explicit attestation. Do not copy
 * its host allowlist unchanged into production.
 */

const http = require('node:http');
const deartex = require('..');

const PORT = Number(process.env.PORT) || 3000;

const guard = deartex({
  identify: true, // adds X-Deartex-* headers; turn off in production
  secret: process.env.DEARTEX_SECRET || undefined,
  trustProxy: false,
  challenge: { difficulty: 12 },
  seo: { verifyDns: true, strictEquivalence: true },
  privacy: { requireConsent: true, respectGpc: true, minimizeFingerprinting: true },
  scope: {
    requireAttestation: true,
    attestOwnership: true,
    allowedHosts: ['127.0.0.1', 'localhost'],
    thirdPartyPromptInjection: false,
  },
  onEvent(event) {
    if (event.type === 'request' || event.type === 'verify' || event.type === 'beacon') {
      console.log(`[deartex] ${event.type} tier=${event.tier || event.result} score=${event.score || event.points || 0} path=${event.path || '-'} ip=${event.ip}`);
    }
  },
});

const REAL_HTML = (host) => `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Real application page</title>
  <meta name="description" content="Genuine page served to real visitors.">
</head>
<body>
  <main>
    <h1>Real application</h1>
    <p>This is the genuine page. Automated scanners and AI fetch workers get decoy content instead.</p>
    <ul>
      <li>Account settings</li>
      <li>Billing history</li>
      <li>Team members</li>
    </ul>
    <form action="/subscribe" method="post">
      <label>Email <input type="email" name="email" required></label>
      <button type="submit">Subscribe</button>
    </form>
  </main>
</body>
</html>`;

const server = http.createServer((req, res) => {
  guard(req, res, () => {
    // This is your real application handler. It only runs for serve-tier visitors.
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(REAL_HTML(req.headers.host || `127.0.0.1:${PORT}`));
  });
});

server.listen(PORT, () => {
  console.log(`deartex demo listening on http://127.0.0.1:${PORT}`);
  console.log('Try: curl -s http://127.0.0.1:%d/ | head -40', PORT);
});
