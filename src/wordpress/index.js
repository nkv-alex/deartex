'use strict';

const { createCore } = require('../core');
const {
  WORDPRESS_DEFAULTS,
  resolveWordPressConfig,
} = require('./config');
const {
  WP_SURFACES,
  buildWordPressProfile,
  profileFromBridgePayload,
} = require('./context');
const {
  signBridgeRequest,
  verifyBridgeRequest,
  createDecisionService,
  createBridgeClient,
} = require('./bridge');
const { createWordPressGuard } = require('./adapter');
const { createWordPressProxy } = require('./proxy');
const { createWordPressBridgeServer } = require('./server');

module.exports = {
  WORDPRESS_DEFAULTS,
  resolveWordPressConfig,
  WP_SURFACES,
  buildWordPressProfile,
  profileFromBridgePayload,
  signBridgeRequest,
  verifyBridgeRequest,
  createDecisionService,
  createBridgeClient,
  createWordPressGuard,
  createWordPressProxy,
  createWordPressBridgeServer,
  createCore,
};
