'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {
  createBridgeClient,
  createWordPressBridgeServer,
} = require('../src/wordpress');

const BRIDGE_SECRET = 'test-wordpress-bridge-secret-0123456789';

function getText(port, path) {
  return new Promise((resolve, reject) => {
    const req = http.get({ host: '127.0.0.1', port, path }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({
        status: res.statusCode,
        contentType: res.headers['content-type'],
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
  });
}

test('WordPress bridge server starts, serves signed decisions and internal scripts', async (t) => {
  const runtime = createWordPressBridgeServer({
    DEARTEX_BRIDGE_SECRET: BRIDGE_SECRET,
  });
  await new Promise((resolve, reject) => {
    runtime.server.once('error', reject);
    runtime.server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve) => runtime.server.close(resolve)));

  const port = runtime.server.address().port;
  const client = createBridgeClient({
    url: `http://127.0.0.1:${port}`,
    secret: BRIDGE_SECRET,
  });
  const decision = await client.decide({
    method: 'GET',
    path: '/',
    headers: {
      host: 'blog.example.test',
      'user-agent': 'Mozilla/5.0',
    },
  });

  assert.equal(decision.status, 200);
  assert.equal(decision.body.ok, true);
  assert.ok(['serve', 'challenge', 'decoy'].includes(decision.body.tier));

  const probe = await getText(port, '/__deartex/probe.js');
  assert.equal(probe.status, 200);
  assert.match(probe.contentType, /javascript/);
  assert.match(probe.body, /collectSignals/);
});

test('WordPress bridge server rejects missing secrets and invalid network settings', () => {
  assert.throws(() => createWordPressBridgeServer({}), /Set DEARTEX_BRIDGE_SECRET/);
  assert.throws(
    () => createWordPressBridgeServer({
      DEARTEX_SECRET: BRIDGE_SECRET,
      DEARTEX_BRIDGE_PORT: '70000',
    }),
    /DEARTEX_BRIDGE_PORT/
  );
  assert.throws(
    () => createWordPressBridgeServer({
      DEARTEX_SECRET: BRIDGE_SECRET,
      DEARTEX_BRIDGE_ALLOWED_IPS: '*',
    }),
    /DEARTEX_BRIDGE_ALLOWED_IPS/
  );
});

test('WordPress bridge server blocks peers outside its exact IP allowlist', async (t) => {
  const runtime = createWordPressBridgeServer({
    DEARTEX_SECRET: BRIDGE_SECRET,
    DEARTEX_BRIDGE_ALLOWED_IPS: '127.0.0.2',
  });
  await new Promise((resolve, reject) => {
    runtime.server.once('error', reject);
    runtime.server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise((resolve) => runtime.server.close(resolve)));

  const response = await getText(runtime.server.address().port, '/__deartex/probe.js');
  assert.equal(response.status, 403);
  assert.equal(response.body, 'Forbidden');
});
