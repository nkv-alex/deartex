'use strict';

const http = require('node:http');
const net = require('node:net');
const { createWordPressGuard } = require('./adapter');
const { normalizeIp } = require('../utils/headers');

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 4310;
const DEFAULT_ALLOWED_IPS = ['127.0.0.1', '::1'];

function parsePort(value) {
  if (value === undefined || value === '') return DEFAULT_PORT;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new TypeError('DEARTEX_BRIDGE_PORT must be an integer from 1 to 65535');
  }
  return port;
}

function parseAllowedIps(value) {
  if (value === undefined || value.trim() === '') return DEFAULT_ALLOWED_IPS;
  const ips = value.split(',').map((ip) => ip.trim()).filter(Boolean);
  if (ips.length === 0 || ips.some((ip) => net.isIP(ip) === 0)) {
    throw new TypeError('DEARTEX_BRIDGE_ALLOWED_IPS must be a comma-separated list of IP addresses');
  }
  return [...new Set(ips)];
}

function sendFallback(res, status, message) {
  if (res.headersSent || res.writableEnded) return;
  res.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(message);
}

function createWordPressBridgeServer(env = process.env) {
  const bridgeSecret = String(env.DEARTEX_BRIDGE_SECRET || env.DEARTEX_SECRET || '').trim();
  if (!bridgeSecret) {
    throw new TypeError('Set DEARTEX_BRIDGE_SECRET or DEARTEX_SECRET before starting the bridge');
  }

  const coreSecret = String(env.DEARTEX_SECRET || bridgeSecret).trim();
  const host = String(env.DEARTEX_BRIDGE_HOST || DEFAULT_HOST).trim();
  const port = parsePort(env.DEARTEX_BRIDGE_PORT);
  const allowedIps = parseAllowedIps(env.DEARTEX_BRIDGE_ALLOWED_IPS);
  if (!host) throw new TypeError('DEARTEX_BRIDGE_HOST must not be empty');

  const guard = createWordPressGuard({
    secret: coreSecret,
    wordpress: {
      bridge: {
        enabled: true,
        secret: bridgeSecret,
        allowedIps,
      },
    },
  });

  const server = http.createServer((req, res) => {
    const remoteIp = normalizeIp(req.socket && req.socket.remoteAddress);
    if (!remoteIp || !allowedIps.some((ip) => normalizeIp(ip) === remoteIp)) {
      sendFallback(res, 403, 'Forbidden');
      return;
    }

    guard.decisionService(req, res, (bridgeError) => {
      if (bridgeError) {
        sendFallback(res, 500, 'Internal Server Error');
        return;
      }

      guard(req, res, (guardError) => {
        if (guardError) {
          sendFallback(res, 500, 'Internal Server Error');
          return;
        }
        sendFallback(res, 404, 'Not Found');
      });
    });
  });

  return { server, guard, host, port };
}

if (require.main === module) {
  try {
    const bridge = createWordPressBridgeServer();
    bridge.server.once('error', (error) => {
      console.error(`Deartex WordPress bridge failed: ${error.message}`);
      process.exitCode = 1;
    });
    bridge.server.listen(bridge.port, bridge.host, () => {
      console.log(`Deartex WordPress bridge listening on ${bridge.host}:${bridge.port}`);
    });
  } catch (error) {
    console.error(`Deartex WordPress bridge failed: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { createWordPressBridgeServer };
