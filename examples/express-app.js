'use strict';

/**
 * Express example (requires express to be installed in your own app):
 *   npm install express
 *   node examples/express-app.js
 *
 * This file is illustrative; deartex itself has zero dependencies.
 */

const express = require('express');
const deartex = require('..');

const app = express();

// Optional: mount a body parser BEFORE deartex if you want the AI-input
// detector (feature 7) to inspect parsed JSON bodies.
app.use(express.json({ limit: '32kb' }));

const guard = deartex({
  secret: process.env.DEARTEX_SECRET, // set a stable secret in production
  identify: true, // diagnostic headers; turn off in production
  // trustProxy: true, // only behind a proxy that rewrites X-Forwarded-*
  challenge: { difficulty: 14 },
  seo: { verifyDns: true, strictEquivalence: true },
  privacy: { requireConsent: true, respectGpc: true, minimizeFingerprinting: true },
  scope: {
    requireAttestation: true,
    attestOwnership: true,
    allowedHosts: ['127.0.0.1', 'localhost'],
    thirdPartyPromptInjection: false,
  },
  onEvent(event) {
    if (event.type === 'request') {
      console.log(`[deartex] tier=${event.tier} score=${event.score} path=${event.path}`);
    }
  },
});

app.use(guard);

app.get('/', (req, res) => {
  res.send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Express demo</title>
</head>
<body>
  <main>
    <h1>Real application page</h1>
    <p>Humans see this. Bots and AI fetch workers get decoys instead.</p>
  </main>
</body>
</html>`);
});

app.get('/health', (req, res) => res.json({ ok: true }));

const port = Number(process.env.PORT) || 3000;
app.listen(port, () => {
  console.log(`deartex express demo listening on http://127.0.0.1:${port}`);
});
