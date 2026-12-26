'use strict';

const promptInjection = require('./prompt-injection');
const htmlInjection = require('./html-injection');
const metadata = require('./metadata');
const { insertBeforeClosingTag, escapeAttr } = require('../utils/html');
const { findHeaderKey, setHeaderObject } = require('../utils/headers');

/**
 * Compose all HTML transformers for a request context.
 * Order: metadata (head) -> prompt injection (body) -> hidden HTML decoys (body) -> probe script (serve only).
 * @param {string} html
 * @param {object} ctx
 * @returns {string}
 */
function transformHtml(html, ctx) {
  if (typeof html !== 'string' || html.length === 0) return html;
  if (!ctx || typeof ctx !== 'object' || !ctx.config) return html;
  const { config, tier } = ctx;
  const isServe = tier === 'serve';
  if (ctx.verifiedCrawler || (ctx.analysis && ctx.analysis.tags && ctx.analysis.tags.includes('scope:out-of-scope'))) return html;
  if (isServe && config.seo && config.seo.strictEquivalence) return html;
  const applyContent = !isServe || config.transform.applyOnServe;
  let out = html;

  if (applyContent) {
    if (config.transform.metadata && config.metadata.enabled) {
      out = metadata.injectMetadata(out, ctx);
    }
    if (config.transform.prompt && config.promptInjection.enabled) {
      out = promptInjection.injectPrompt(out, ctx);
    }
    if (config.transform.html) {
      out = htmlInjection.injectHtml(out, ctx);
    }
  }

  if (ctx.tier === 'serve' && (!ctx.privacy || ctx.privacy.probeAllowed) &&
      config.transform.probe && ctx.config.detectors.browser && ctx.config.detectors.browser.enabled) {
    const probePath = ctx.config.detectors.browser.probePath;
    if (probePath && !out.includes('data-deartex-probe')) {
      const tag = `<script src="${escapeAttr(probePath)}" defer data-deartex-probe="1"></script>`;
      out = insertBeforeClosingTag(out, 'body', tag);
    }
  }
  return out;
}

/**
 * Add decoy metadata + prompt-injection headers to a plain headers object (not mutating the input).
 * Existing headers win, except Link which is appended.
 * @param {object} headers
 * @param {object} ctx
 * @returns {object}
 */
function transformHeaders(headers, ctx) {
  const out = {};
  if (headers && typeof headers === 'object') {
    for (const key of Object.keys(headers)) out[key] = headers[key];
  }
  if (!ctx || typeof ctx !== 'object' || !ctx.config) return out;
  const { config } = ctx;
  if (ctx.verifiedCrawler || (ctx.tier === 'serve' && config.seo && config.seo.strictEquivalence) ||
      (ctx.analysis && ctx.analysis.tags && ctx.analysis.tags.includes('scope:out-of-scope'))) return out;

  const additions = [];

  if (config.transform.metadata && config.metadata.enabled && config.metadata.headers) {
    try {
      const metaHeaders = metadata.metadataHeaders(ctx) || {};
      for (const key of Object.keys(metaHeaders)) {
        if (key.toLowerCase() === 'link') {
          const existingKey = findHeaderKey(out, 'link');
          if (existingKey) {
            const existing = Array.isArray(out[existingKey]) ? out[existingKey].join(', ') : String(out[existingKey]);
            const value = String(metaHeaders[key]);
            if (!existing.includes(value)) out[existingKey] = `${existing}, ${value}`;
          } else {
            additions.push([key, metaHeaders[key]]);
          }
        } else {
          additions.push([key, metaHeaders[key]]);
        }
      }
    } catch {
      // transformer failure must never break responses
    }
  }

  if (config.transform.prompt && config.promptInjection.enabled && config.promptInjection.channels && config.promptInjection.channels.headers) {
    try {
      const promptHeaders = promptInjection.promptHeaders(ctx) || {};
      for (const key of Object.keys(promptHeaders)) additions.push([key, promptHeaders[key]]);
    } catch {
      // ignore
    }
  }

  for (const [key, value] of additions) {
    if (value === undefined || value === null) continue;
    const existing = findHeaderKey(out, key);
    if (existing) continue; // never overwrite a real response header
    setHeaderObject(out, key, value);
  }
  return out;
}

module.exports = {
  transformHtml,
  transformHeaders,
  promptInjection,
  htmlInjection,
  metadata,
};
