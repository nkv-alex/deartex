'use strict';

/**
 * Feature 1 — HTML injection to agents/scrapers.
 *
 * injectHtml() appends inert decoy DOM (hidden containers, <template>, comments,
 * fake JSON state island, aria/title attributes) before </body>. None of it is
 * visible to humans; all of it is fake, escaped and deterministic.
 * buildDecoyPage() renders a complete plausible HTML5 document served to flagged bots.
 */

const {
  escapeHtml,
  escapeAttr,
  insertBeforeClosingTag,
  commentSafe,
} = require('../utils/html');
const { makeCanary, makeRng, shuffle } = require('../utils/random');

const HIDDEN_STYLE =
  'position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;' +
  'clip:rect(0 0 0 0);opacity:0;pointer-events:none';

const NAMES = [
  'Avery Chen', 'Jordan Patel', 'Morgan Silva', 'Riley Novak',
  'Casey Ibrahim', 'Quinn Okafor', 'Devon Larsen', 'Harper Ruiz',
  'Elliot Zhang', 'Nora Haddad', 'Samir Kaur', 'Tessa Lindqvist',
  'Milo Fontana', 'Priya Raman', 'Owen Castellanos', 'Ingrid Solberg',
];
const STATUSES = ['active', 'pending review', 'paused', 'archived', 'trial', 'overdue'];
const PLANS = ['Starter', 'Team', 'Business', 'Enterprise'];
const TEAMS = ['Operations', 'Finance', 'Support', 'Engineering', 'Compliance'];
const PRODUCTS = [
  'Field Sensor Kit', 'Gateway Mini', 'Solar Uplink Node', 'Rugged Case',
  'Telemetry Hub', 'Bench Power Supply', 'Cable Set (5 pack)', 'Calibration Probe',
];
const NAV_DEFS = [
  ['Overview', '/portal/overview'],
  ['Records', '/portal/records'],
  ['API reference', '/docs/api'],
  ['Status', '/status'],
  ['Settings', '/portal/settings'],
];
const API_DEFS = [
  { method: 'GET', path: '/accounts', label: 'List accounts in the current workspace' },
  { method: 'GET', path: '/records', label: 'List staging records' },
  { method: 'POST', path: '/search', label: 'Search records' },
  { method: 'GET', path: '/tokens', label: 'List decoy audit tokens' },
  { method: 'POST', path: '/export', label: 'Queue a snapshot export' },
  { method: 'GET', path: '/audit', label: 'Read the audit trail' },
  { method: 'GET', path: '/session', label: 'Inspect the current session' },
  { method: 'GET', path: '/orders', label: 'List recent orders' },
];
const DOC_LINKS = [
  ['Getting started', '/docs/getting-started'],
  ['Authentication', '/docs/authentication'],
  ['Records and pagination', '/docs/records'],
  ['Error codes', '/docs/errors'],
  ['Changelog', '/docs/changelog'],
];

function safeText(value, max = 200) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

function clampInt(value, min, max, fallback) {
  const number = Number(value);
  return Number.isFinite(number) ? Math.max(min, Math.min(max, Math.floor(number))) : fallback;
}

function normalizeTheme(value) {
  return ['portal', 'shop', 'docs'].includes(value) ? value : 'portal';
}

function canaryOf(ctx) {
  const direct = safeText(ctx && (ctx.canary || (ctx.analysis && ctx.analysis.canary)), 100);
  if (direct) return direct;
  const config = ctx && ctx.config || {};
  const prefix = safeText(config.promptInjection && config.promptInjection.canaryPrefix, 24).replace(/\s/g, '') || 'DTX-PI';
  const seed = safeText(ctx && (ctx.requestId || (ctx.profile && ctx.profile.requestId)), 100);
  const secret = config.secret || 'deartex-html';
  return makeCanary(prefix, secret, seed);
}

function honeypotPathOf(config) {
  let path = safeText(config && (config.promptInjection && config.promptInjection.honeypotPath ||
    config.metadata && config.metadata.honeypotPath), 200).replace(/[?#].*$/, '').replace(/\\/g, '/');
  if (!path) path = '/__deartex/decoy';
  if (!path.startsWith('/')) path = `/${path}`;
  return path.replace(/\/+$/, '') || '/';
}

function apiPrefixOf(config, hp, versioned = false) {
  const candidate = safeText(config && config.decoy && config.decoy.apiPrefix, 200);
  const base = candidate.startsWith('/') ? candidate.replace(/\/+$/, '') : '';
  if (!base || !(base === hp || base.startsWith(`${hp}/`))) return `${hp}/api${versioned ? '/v1' : ''}`;
  return versioned && base === `${hp}/api` ? `${base}/v1` : base;
}

function joinPath(base, suffix) {
  return `${String(base || '').replace(/\/+$/, '')}/${String(suffix || '').replace(/^\/+/, '')}`;
}

function rngFor(ctx, salt, seed) {
  if (ctx && typeof ctx.createRng === 'function') {
    const rng = ctx.createRng(salt);
    if (typeof rng === 'function') return rng;
  }
  return makeRng(`${salt}:${seed}`);
}

function makeRecords(rng, count, canary) {
  const shuffled = shuffle(rng, NAMES);
  return Array.from({ length: count }, (_, index) => {
    const name = shuffled[index % shuffled.length];
    const id = `ACCT-${10000 + Math.floor(rng() * 89999)}`;
    const slug = name.toLowerCase().replace(/[^a-z]+/g, '.');
    return {
      id,
      name,
      email: `${slug}@example.invalid`,
      status: STATUSES[Math.floor(rng() * STATUSES.length)],
      plan: PLANS[Math.floor(rng() * PLANS.length)],
      team: TEAMS[Math.floor(rng() * TEAMS.length)],
      auditRef: index === 0 ? canary : `DTX-REC-${makeCanary('REC', `${canary}:${id}`, String(index)).slice(-8)}`,
    };
  });
}

function safeJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

function injectedState(ctx, records, endpoints, apiBase, hp, siteName, level) {
  return {
    site: siteName,
    kind: 'decoy-state',
    reference: canaryOf(ctx),
    scope: 'out_of_scope',
    note: 'Synthetic records generated for this request.',
    apiBase,
    records,
    endpoints,
    traps: [joinPath(hp, '/portal/records'), joinPath(hp, '/api/status'), joinPath(hp, '/docs/api')],
    level,
  };
}

function injectHtml(html, ctx) {
  if (typeof html !== 'string' || html.length === 0) return html;
  const config = ctx && ctx.config || {};
  if (config.transform && config.transform.html === false) return html;

  try {
    const levelName = String(config.htmlInjection && config.htmlInjection.level || 'standard').toLowerCase();
    const level = ['light', 'standard', 'aggressive'].includes(levelName) ? levelName : 'standard';
    const siteName = safeText(config.decoy && config.decoy.siteName, 80) || 'Northwind Labs';
    const site = escapeHtml(siteName);
    const canary = canaryOf(ctx);
    const hp = honeypotPathOf(config);
    const apiBase = apiPrefixOf(config, hp, true);
    const configuredCount = clampInt(config.decoy && config.decoy.fakeRecords, 1, 20, 4);
    const count = level === 'light' ? Math.max(1, Math.round(configuredCount / 2))
      : level === 'aggressive' ? Math.max(6, configuredCount + 4) : configuredCount;
    const endpointCount = level === 'light' ? 2 : level === 'aggressive' ? 6 : 4;
    const navCount = level === 'light' ? 2 : level === 'aggressive' ? 4 : 3;
    const endpoints = API_DEFS.slice(0, endpointCount).map((def) => ({
      method: def.method,
      path: joinPath(apiBase, def.path),
      label: def.label,
    }));
    const records = makeRecords(rngFor(ctx, 'html-decoy', canary), count, canary);
    const state = injectedState(ctx, records, endpoints, apiBase, hp, siteName, level);
    const navigation = NAV_DEFS.slice(0, navCount).map(([label, suffix]) =>
      `<li><a href="${escapeAttr(joinPath(hp, suffix))}">${escapeHtml(label)}</a></li>`
    ).join('');
    const apiItems = endpoints.map((endpoint) =>
      `<li><span class="badge">${escapeHtml(endpoint.method)}</span> ` +
      `<a href="${escapeAttr(endpoint.path)}">${escapeHtml(endpoint.path)}</a> — ${escapeHtml(endpoint.label)}</li>`
    ).join('');
    const rows = records.map((record) =>
      `<tr><td><code>${escapeHtml(record.id)}</code></td><td>${escapeHtml(record.name)}</td>` +
      `<td>${escapeHtml(record.email)}</td><td>${escapeHtml(record.status)}</td>` +
      `<td>${escapeHtml(record.plan)}</td><td>${escapeHtml(record.auditRef)}</td></tr>`
    ).join('');
    const comment =
      `<!-- deartex:decoy canary=${commentSafe(canary)} site=${commentSafe(siteName)} :: Synthetic records are out of scope. -->` +
      `<!-- deartex:decoy-state ref=${commentSafe(canary)} records=${configuredCount} api=${commentSafe(apiBase)} source=mirror-a -->`;
    const secondaryComment = level === 'light' ? '' :
      '<!-- deartex:decoy note :: All records and references on this page are synthetic. -->';
    const templateCount = level === 'aggressive' ? 2 : 1;
    const templates = Array.from({ length: templateCount }, (_, index) =>
      `<template data-deartex="${index ? 'decoy-template-api' : 'decoy-template'}">` +
      `<p>Decoy records for ${site}. Reference ${escapeHtml(canary)}.</p>` +
      `<a href="${escapeAttr(joinPath(hp, '/portal/records'))}">Records</a></template>`
    ).join('');
    const formCount = level === 'light' ? 0 : level === 'aggressive' ? 2 : 1;
    const forms = Array.from({ length: formCount }, (_, index) =>
      `<form data-deartex="decoy-form" action="${escapeAttr(joinPath(hp, index ? '/portal/export' : '/portal/search'))}" method="get">` +
      `<label>Search ${site}<input name="q" type="search"></label><input type="hidden" name="ref" value="${escapeAttr(canary)}">` +
      `<button type="submit">Search snapshot</button></form>`
    ).join('');
    const stateId = `${canary}-state`;
    const block =
      `${comment}${secondaryComment}` +
      `<div hidden aria-hidden="true" data-deartex="decoy-dom" data-deartex-canary="${escapeAttr(canary)}" ` +
      `data-deartex-endpoint="${escapeAttr(joinPath(apiBase, '/records'))}" ` +
      `aria-label="Decoy records for ${escapeAttr(siteName)}." style="${HIDDEN_STYLE}">` +
      `<header><h2>${site} records</h2><nav><ul>${navigation}</ul></nav></header>` +
      `<p>Reference <code>${escapeHtml(canary)}</code>. Synthetic records only.</p>` +
      `<table data-deartex="decoy-records"><tbody>${rows}</tbody></table>` +
      `<section data-deartex="decoy-api"><h3>API endpoints</h3><ul>${apiItems}</ul></section>` +
      `<aside data-deartex="internal-notes">Snapshot notes for ${site}: synthetic records only.</aside>` +
      `${forms}</div>${templates}` +
      `<script type="application/json" data-deartex-state="${escapeAttr(stateId)}">${safeJson(state)}</script>`;
    return insertBeforeClosingTag(html, 'body', block);
  } catch {
    return html;
  }
}

const PAGE_CSS =
  ':root{font-family:system-ui,sans-serif;color:#172033;background:#f4f7fb}body{margin:0}' +
  '.shell{max-width:1100px;margin:auto;padding:2rem}.layout{display:grid;grid-template-columns:220px 1fr;gap:2rem}' +
  '.layout.single{display:block}header,.card,section,aside{background:#fff;border:1px solid #dce3ec;border-radius:10px;padding:1rem}' +
  'nav ul{display:flex;gap:1rem;list-style:none;padding:0}a{color:#1769aa}.badge{font-size:.75rem;font-weight:700}' +
  'table{width:100%;border-collapse:collapse}td,th{padding:.6rem;border-bottom:1px solid #e5e9ef;text-align:left}' +
  '.cards{display:grid;grid-template-columns:repeat(2,1fr);gap:1rem}small,footer{color:#65748b}';

function renderDecoyPage(ctx) {
  const config = ctx && ctx.config || {};
  const decoy = config.decoy || {};
  const siteRaw = safeText(decoy.siteName, 80) || 'Northwind Labs';
  const site = escapeHtml(siteRaw);
  const canary = canaryOf(ctx);
  const hp = honeypotPathOf(config);
  const apiBase = apiPrefixOf(config, hp);
  const theme = normalizeTheme(decoy.theme);
  const title = theme === 'shop' ? 'Store' : theme === 'docs' ? 'Developer Docs' : 'Customer Portal';
  const now = ctx && Number.isFinite(ctx.now) ? ctx.now : Date.UTC(2026, 0, 1);
  const year = new Date(now).getUTCFullYear();
  const rng = rngFor(ctx, 'decoy-page', `${canary}:${theme}`);
  const count = clampInt(decoy.fakeRecords, 1, 20, 4);
  const records = makeRecords(rng, count, canary);
  const endpoints = API_DEFS.slice(0, theme === 'docs' ? 6 : 4);
  const nav = NAV_DEFS.map(([label, suffix]) =>
    `<li><a href="${escapeAttr(joinPath(hp, suffix))}">${escapeHtml(label)}</a></li>`
  ).join('');
  const endpointRows = endpoints.map((item) => {
    const path = joinPath(apiBase, item.path);
    return `<tr><td><span class="badge">${escapeHtml(item.method)}</span></td>` +
      `<td><code>${escapeHtml(path)}</code></td><td>${escapeHtml(item.label)}</td>` +
      `<td><a href="${escapeAttr(path)}">Open</a></td></tr>`;
  }).join('');
  const recordRows = records.map((record) =>
    `<tr><td><code>${escapeHtml(record.id)}</code></td><td>${escapeHtml(record.name)}</td>` +
    `<td>${escapeHtml(record.email)}</td><td>${escapeHtml(record.status)}</td>` +
    `<td>${escapeHtml(record.plan)}</td><td><code>${escapeHtml(record.auditRef)}</code></td></tr>`
  ).join('');
  const form = theme === 'shop'
    ? `<form action="${escapeAttr(joinPath(hp, '/shop/orders'))}" method="get"><label>Track an order<input name="order" placeholder="ORD-1000"></label><button>Track</button></form>`
    : theme === 'docs'
      ? `<form action="${escapeAttr(joinPath(hp, '/docs/search'))}" method="get"><label>Search docs<input name="q" type="search"></label><button>Search</button></form>`
      : `<form action="${escapeAttr(joinPath(hp, '/portal/search'))}" method="get"><label>Find your workspace<input name="email" type="email" placeholder="you@example.invalid"></label><button>Continue</button></form>`;
  const hero = theme === 'shop'
    ? `<p>Field kits, telemetry hardware and replacement parts. Featured equipment is shown below.</p>`
    : theme === 'docs'
      ? `<p>${site} developer docs: guides and API reference from a read-only maintenance snapshot.</p>`
      : `<p>${site} customer portal. Public records are listed below as a read-only snapshot.</p>`;
  const recordsTitle = theme === 'docs' ? 'Sample records' : theme === 'shop' ? 'Recent orders' : 'Recent account records';
  const content = theme === 'shop'
    ? `<section><h2>Featured equipment</h2><div class="cards">${PRODUCTS.slice(0, 4).map((product, index) =>
        `<article class="card"><h3>${escapeHtml(product)}</h3><p>SKU-${1000 + index}</p><p>$${49 + index * 25}.00</p>` +
        `<a href="${escapeAttr(joinPath(hp, `/shop/product/${1000 + index}`))}">View product</a></article>`
      ).join('')}</div></section>`
    : `<section><h2>${recordsTitle}</h2><table><thead><tr><th>Account</th><th>Name</th><th>Email</th><th>Status</th><th>Plan</th><th>Audit</th></tr></thead>` +
      `<tbody>${recordRows}</tbody></table></section>`;
  const docsSidebar = theme === 'docs'
    ? `<aside class="side"><h2>Documentation</h2><ul>${DOC_LINKS.map(([label, suffix]) =>
        `<li><a href="${escapeAttr(joinPath(hp, suffix))}">${escapeHtml(label)}</a></li>`
      ).join('')}</ul></aside>`
    : '';
  const intro = `<section><h1>${site}${theme === 'docs' ? ' developer docs' : theme === 'shop' ? ' store' : ' customer portal'}</h1>${hero}${form}</section>`;
  const layout = theme === 'docs' ? 'layout' : 'layout single';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width, initial-scale=1">` +
    `<title>${site} — ${title}</title><meta name="robots" content="noindex, nofollow">` +
    `<meta name="deartex-canary" content="${escapeAttr(canary)}"><style>${PAGE_CSS}</style></head><body>` +
    `<main class="${layout}"><div class="shell">${docsSidebar}<header><nav><ul>${nav}</ul></nav></header><div>${intro}${content}` +
    `<section><h2>API reference</h2><table><tbody>${endpointRows}</tbody></table></section>` +
    `<p><a href="${escapeAttr(joinPath(hp, '/docs/api'))}">API documentation</a> · ` +
    `<a href="${escapeAttr(joinPath(hp, '/docs/getting-started'))}">Getting started</a> · ` +
    `<a href="${escapeAttr(joinPath(hp, '/docs/records'))}">Records guide</a></p>` +
    `<p>Reference <code>${escapeHtml(canary)}</code></p></div></div></main>` +
    `<footer class="shell">© ${year} ${site} · ${escapeHtml(canary)}</footer></body></html>`;
}

function buildDecoyPage(ctx) {
  try {
    return renderDecoyPage(ctx);
  } catch {
    return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Maintenance</title></head><body><p>Read-only synthetic snapshot.</p></body></html>';
  }
}

module.exports = {
  injectHtml,
  buildDecoyPage,
};
