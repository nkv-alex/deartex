'use strict';

const { createCore } = require('../core');
const { pathMatches, stripQuery } = require('../utils/paths');
const { requestPath } = require('../middleware');
const { resolveWordPressConfig } = require('./config');
const { createDecisionService } = require('./bridge');

const CORE_HELPERS = [
  'analyze',
  'analyzeProfile',
  'buildProfile',
  'transformHtml',
  'transformHeaders',
  'buildDecoyResponse',
  'issueChallenge',
  'handleVerify',
  'handleBeacon',
  'handleConsent',
  'getMetrics',
  'reset',
];

/**
 * Create a Node/Express middleware guard preconfigured for WordPress.
 * Exclusions and config come from WordPress defaults merged with userConfig.
 */
function createWordPressGuard(userConfig) {
  const config = resolveWordPressConfig(userConfig);
  const core = createCore(config);
  const decisionService = createDecisionService(core, config.wordpress.bridge);

  function guard(req, res, next) {
    const forward = typeof next === 'function' ? next : function noop() {};

    if (!config.enabled) {
      forward();
      return;
    }

    const method = String((req && req.method) || 'GET').toUpperCase();
    if (Array.isArray(config.exclusions.methods) && config.exclusions.methods.includes(method)) {
      forward();
      return;
    }

    const rawPath = stripQuery(requestPath(req || {}));
    if (pathMatches(rawPath, config.exclusions.paths)) {
      forward();
      return;
    }

    try {
      core.middleware(req, res, forward);
    } catch (err) {
      forward(err);
    }
  }

  guard.core = core;
  guard.config = config;
  guard.wordpress = config.wordpress;
  guard.decisionService = decisionService;
  for (const name of CORE_HELPERS) {
    guard[name] = core[name];
  }

  return guard;
}

module.exports = { createWordPressGuard };
