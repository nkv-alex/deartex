'use strict';

const { createCore } = require('./core');
const { resolveConfig, DEFAULTS } = require('./config');
const { buildProfile } = require('./context');
const challenge = require('./challenge');
const transformers = require('./transformers');
const webfetch = require('./detectors/webfetch');
const curlJs = require('./detectors/curl-js');
const browser = require('./detectors/browser');
const aiInput = require('./detectors/ai-input');
const handshake = require('./detectors/handshake');
const tlsFingerprint = require('./utils/tls-fingerprint');
const clientScripts = require('./client/scripts');
const seo = require('./seo');
const privacy = require('./privacy');
const wordpress = require('./wordpress');
const pkg = require('../package.json');

/**
 * Create the deartex middleware (connect/Express compatible).
 *
 *   const deartex = require('deartex');
 *   app.use(deartex({ secret: process.env.DEARTEX_SECRET }));
 *
 * The returned function is `(req, res, next)` and also exposes `.core` with the
 * analysis, challenge and beacon helpers plus convenience methods.
 *
 * @param {object} [userConfig]
 * @returns {Function} middleware
 */
function deartex(userConfig) {
  const core = createCore(userConfig);
  const middleware = core.middleware;

  middleware.core = core;
  middleware.config = core.config;
  middleware.analyze = core.analyze;
  middleware.analyzeProfile = core.analyzeProfile;
  middleware.buildProfile = core.buildProfile;
  middleware.issueChallenge = core.issueChallenge;
  middleware.handleVerify = core.handleVerify;
  middleware.handleBeacon = core.handleBeacon;
  middleware.handleConsent = core.handleConsent;
  middleware.transformHtml = core.transformHtml;
  middleware.transformHeaders = core.transformHeaders;
  middleware.buildDecoyResponse = core.buildDecoyResponse;
  middleware.reset = core.reset;
  middleware.getMetrics = core.getMetrics;
  return middleware;
}

deartex.create = deartex;
deartex.express = deartex;
deartex.connect = deartex;
deartex.createCore = createCore;
deartex.resolveConfig = resolveConfig;
deartex.DEFAULTS = DEFAULTS;
deartex.buildProfile = buildProfile;
deartex.challenge = challenge;
deartex.transformers = transformers;
deartex.clientScripts = clientScripts;
deartex.seo = seo;
deartex.privacy = privacy;
deartex.detectors = { webfetch, curlJs, browser, aiInput, handshake };
deartex.tlsFingerprint = tlsFingerprint;
deartex.wordpress = wordpress;
deartex.version = pkg.version;

module.exports = deartex;
module.exports.default = deartex;
