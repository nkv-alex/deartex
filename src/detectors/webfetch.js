'use strict';

/**
 * Feature 6 — WebFetch analysis.
 *
 * Detects AI crawlers / web-fetch workers by User-Agent (GPTBot, ChatGPT-User,
 * Claude-Web, PerplexityBot, Firecrawl, Jina, Tavily, Exa, ...), ARTEX/Norma
 * agent markers (UA, x-artex-* headers, Go-http-client with JSON or wildcard
 * Accept and no browser headers) and unknown fetch-tool heuristics (markdown or
 * JSON Accept on an HTML route, purpose / x-client / x-tool / x-agent headers,
 * bare generic HTTP libraries on a navigation GET).
 *
 * Exports: name, detect, KNOWN_AI_AGENTS, ARTEX_UA_RE, GENERIC_LIB_UA_RE,
 *          looksLikeHtmlRoute, countBrowserHeaderSignals.
 */

const {
  ASSET_EXT_RE,
  isNavigationRequest,
  analyzeUserAgent,
  classifyClientUserAgent,
  _utils,
} = require('./curl-js');

const { asString, h } = _utils;

/** Known AI / web-fetch crawler User-Agent patterns (matched case-insensitively). */
const KNOWN_AI_AGENTS = [
  { id: 'gptbot', label: 'GPTBot (OpenAI)', points: 88, re: /\bgptbot\b/i },
  { id: 'chatgpt-user', label: 'ChatGPT-User (OpenAI)', points: 88, re: /\bchatgpt-user\b/i },
  { id: 'chatgpt', label: 'ChatGPT', points: 85, re: /\bchatgpt\b/i },
  { id: 'oai-searchbot', label: 'OAI-SearchBot (OpenAI)', points: 88, re: /\boai-searchbot\b/i },
  { id: 'oai-adsbot', label: 'OAI-AdsBot (OpenAI)', points: 85, re: /\boai-adsbot\b/i },
  { id: 'claude-web', label: 'Claude-Web (Anthropic)', points: 85, re: /\bclaude-web\b/i },
  { id: 'claude-user', label: 'Claude-User (Anthropic)', points: 88, re: /\bclaude-user\b/i },
  { id: 'claude-searchbot', label: 'Claude-SearchBot (Anthropic)', points: 88, re: /\bclaude-searchbot\b/i },
  { id: 'claudebot', label: 'ClaudeBot (Anthropic)', points: 88, re: /\bclaudebot\b/i },
  { id: 'anthropic-ai', label: 'anthropic-ai (Anthropic)', points: 88, re: /\banthropic-ai\b/i },
  { id: 'perplexity-user', label: 'Perplexity-User', points: 88, re: /\bperplexity-user\b/i },
  { id: 'perplexitybot', label: 'PerplexityBot', points: 88, re: /\bperplexitybot\b/i },
  { id: 'perplexity', label: 'Perplexity', points: 82, re: /\bperplexity\b/i },
  { id: 'google-extended', label: 'Google-Extended', points: 85, re: /google-extended/i },
  { id: 'bytespider', label: 'Bytespider', points: 85, re: /\bbytespider\b/i },
  { id: 'ccbot', label: 'CCBot (Common Crawl)', points: 85, re: /\bccbot\b/i },
  { id: 'cohere-ai', label: 'cohere-ai', points: 85, re: /\bcohere-ai\b|\bcohere-training-data-crawler\b/i },
  { id: 'meta-externalagent', label: 'meta-externalagent', points: 88, re: /\bmeta-external(?:agent|fetcher)\b/i },
  { id: 'facebookbot', label: 'FacebookBot', points: 85, re: /\bfacebookbot\b/i },
  { id: 'applebot-extended', label: 'Applebot-Extended', points: 85, re: /\bapplebot-extended\b/i },
  { id: 'firecrawl', label: 'Firecrawl', points: 88, re: /\bfirecrawl(?:agent)?\b/i },
  { id: 'jinareader', label: 'Jina Reader', points: 88, re: /\bjinareader\b|\bjina\.ai\b/i },
  { id: 'jina', label: 'Jina', points: 82, re: /\bjina\b/i },
  { id: 'tavilybot', label: 'TavilyBot', points: 85, re: /\btavilybot\b/i },
  { id: 'tavily', label: 'Tavily', points: 82, re: /\btavily\b/i },
  { id: 'exabot', label: 'ExaBot', points: 85, re: /\bexabot\b/i },
  { id: 'exa', label: 'Exa', points: 80, re: /\bexa\b/i },
  { id: 'diffbot', label: 'Diffbot', points: 82, re: /\bdiffbot\b/i },
  { id: 'youbot', label: 'YouBot', points: 82, re: /\byoubot\b/i },
  { id: 'mistralai-user', label: 'MistralAI-User', points: 88, re: /\bmistralai-user\b/i },
  { id: 'duckassistbot', label: 'DuckAssistBot', points: 88, re: /\bduckassistbot\b/i },
  { id: 'azureai', label: 'AzureAI', points: 80, re: /\bazure[-_ ]?ai\b/i },
  { id: 'aperture', label: 'Aperture', points: 75, re: /\baperture(?:bot)?\b/i },
  { id: 'scrapy', label: 'Scrapy', points: 80, re: /\bscrapy\b/i },
  { id: 'amazonbot', label: 'Amazonbot', points: 80, re: /\bamazonbot\b/i },
  { id: 'webfetchtool', label: 'WebFetchTool', points: 88, re: /\bwebfetchtool\b/i },
  { id: 'webfetch', label: 'WebFetch', points: 85, re: /\bwebfetch(?:agent|bot)?\b/i },
  { id: 'llm', label: 'LLM fetcher', points: 75, re: /\bllm(?:[-_ ]?(?:bot|agent|fetcher|fetch|reader|user|crawler|scraper))?\b/i },
  {
    // "Agent" alone is never matched: only explicit AI/fetch/web-agent compounds.
    id: 'ai-agent',
    label: 'AI / web agent compound',
    points: 78,
    re: /\b(?:ai|llm|web|fetch|browsing|research|crawl|crawler|scrape|scraper|autonomous|gpt|claude)[-_ ]?agent\b|\bagent[-_ ]?(?:bot|fetch|fetcher|browser)\b/i,
  },
];

/** ARTEX planner/worker aliases in the User-Agent. "norma" is word-bounded ("Normal" must not match). */
const ARTEX_UA_RE = /artex/i;
const NORMA_UA_RE = /\bnorma(?:bot|agent)?\b|\bnorma[-_/]/i;
const ARTEX_HEADER_PREFIXES = ['x-artex', 'x-norma'];
const GO_CLIENT_RE = /\bgo-http-client\b/i;

/** Generic HTTP libraries (already scored by curlJs; we add the bare-navigation heuristic). */
const GENERIC_LIB_UA_RE = /\b(?:go-http-client|python-requests|python-urllib|httpx|aiohttp|node-fetch|undici|axios|okhttp|java|reqwest|curl|wget|powershell|postmanruntime|insomnia)\b/i;

const API_LIKE_PATH_RE = /^\/(?:api|graphql|__deartex|\.well-known)(?:\/|$)/i;

function safeProfile(profile) {
  const p = profile && typeof profile === 'object' ? profile : {};
  const headers = p.headers && typeof p.headers === 'object' && !Array.isArray(p.headers) ? p.headers : {};
  return { p, headers };
}

function hasHeader(headers, name) {
  if (!headers || typeof headers !== 'object') return false;
  const lower = String(name).toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, lower)) return true;
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return true;
  }
  return false;
}

/** A route that could return an HTML document (used to judge AI-oriented Accept types). */
function looksLikeHtmlRoute(profile) {
  try {
    const { p, headers } = safeProfile(profile);
    const method = asString(p.method || 'GET').toUpperCase();
    if (method !== 'GET') return false;
    const path = asString(p.path || '/').split('?')[0];
    if (ASSET_EXT_RE.test(path)) return false;
    if (API_LIKE_PATH_RE.test(path)) return false;
    if (h(headers, 'x-requested-with')) return false;
    const mode = h(headers, 'sec-fetch-mode').trim().toLowerCase();
    if (mode && mode !== 'navigate') return false;
    const dest = h(headers, 'sec-fetch-dest').trim().toLowerCase();
    if (dest && dest !== 'document' && dest !== 'iframe' && dest !== 'frame') return false;
    return true;
  } catch {
    return false;
  }
}

/** Count how many browser-header families are present (real browsers score 5). */
function countBrowserHeaderSignals(headers) {
  let count = 0;
  try {
    if (!headers || typeof headers !== 'object') return 0;
    const accept = h(headers, 'accept');
    if (h(headers, 'accept-language').trim()) count += 1;
    if (h(headers, 'sec-ch-ua').trim()) count += 1;
    if (h(headers, 'upgrade-insecure-requests').trim()) count += 1;
    if (/\btext\/html\b/i.test(accept)) count += 1;
    for (const key of Object.keys(headers)) {
      if (String(key).toLowerCase().startsWith('sec-fetch-')) {
        count += 1;
        break;
      }
    }
  } catch {
    // ignore
  }
  return count;
}

function matchAllowList(ua, allowList) {
  if (!Array.isArray(allowList) || !ua) return null;
  const lowerUa = ua.toLowerCase();
  for (const entry of allowList) {
    try {
      if (typeof entry === 'string' && entry.trim()) {
        if (lowerUa.includes(entry.trim().toLowerCase())) return entry.trim();
      } else if (entry instanceof RegExp) {
        entry.lastIndex = 0;
        if (entry.test(ua)) return entry.toString();
      } else if (entry && typeof entry === 'object') {
        const pattern = entry.ua || entry.pattern || entry.userAgent || entry.match;
        if (typeof pattern === 'string' && pattern && lowerUa.includes(pattern.toLowerCase())) return pattern;
        if (pattern instanceof RegExp) {
          pattern.lastIndex = 0;
          if (pattern.test(ua)) return pattern.toString();
        }
      }
    } catch {
      // ignore malformed entries
    }
  }
  return null;
}

function compileStringPattern(value) {
  const text = String(value);
  if (text.length > 2 && text.startsWith('/')) {
    const last = text.lastIndexOf('/');
    if (last > 0) {
      try {
        return { re: new RegExp(text.slice(1, last), text.slice(last + 1)), label: text };
      } catch {
        return { re: null, label: text };
      }
    }
  }
  return { re: null, label: text };
}

/** Match config.detectors.webfetch.extraUserAgents (strings, /regex/ strings, RegExp or objects). */
function matchExtraUserAgents(ua, extraList) {
  const best = { points: 0, id: null, label: null, tags: [], classes: [], matched: false };
  if (!Array.isArray(extraList) || !ua) return best;
  const lowerUa = ua.toLowerCase();
  for (let i = 0; i < extraList.length; i += 1) {
    const entry = extraList[i];
    let label = null;
    let points = 80;
    let id = `extra-${i + 1}`;
    let classes = ['ai-fetcher'];
    let matched = false;
    try {
      if (typeof entry === 'string' && entry.trim()) {
        const compiled = compileStringPattern(entry.trim());
        label = compiled.label;
        if (compiled.re) matched = compiled.re.test(ua);
        else matched = lowerUa.includes(entry.trim().toLowerCase());
      } else if (entry instanceof RegExp) {
        entry.lastIndex = 0;
        matched = entry.test(ua);
        label = entry.toString();
      } else if (entry && typeof entry === 'object') {
        const pattern = entry.pattern !== undefined ? entry.pattern : entry.ua !== undefined ? entry.ua : entry.match;
        if (typeof pattern === 'string' && pattern.trim()) {
          const compiled = compileStringPattern(pattern.trim());
          label = String(entry.label || entry.name || pattern).slice(0, 80);
          if (compiled.re) matched = compiled.re.test(ua);
          else matched = lowerUa.includes(pattern.trim().toLowerCase());
        } else if (pattern instanceof RegExp) {
          pattern.lastIndex = 0;
          matched = pattern.test(ua);
          label = String(entry.label || entry.name || pattern.toString()).slice(0, 80);
        }
        const p = Number(entry.points);
        if (Number.isFinite(p) && p > 0) points = Math.min(100, p);
        if (typeof entry.id === 'string' && /^[a-z0-9_-]{1,32}$/i.test(entry.id)) id = entry.id.toLowerCase();
        if (Array.isArray(entry.classes)) {
          const custom = entry.classes.filter((c) => typeof c === 'string' && c).slice(0, 4);
          if (custom.length > 0) classes = custom;
        }
      }
    } catch {
      matched = false;
    }
    if (!matched || points <= best.points) continue;
    best.points = points;
    best.id = id;
    best.label = (label || 'custom pattern').slice(0, 80);
    best.tags = ['ua:extra', `ua:${id}`];
    best.classes = classes;
    best.matched = true;
  }
  return best;
}

/* ------------------------------------------------------------------ */
/* detect()                                                             */
/* ------------------------------------------------------------------ */

function detect(profile, config, state) {
  const result = { detector: 'webfetch', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  try {
    const { p, headers } = safeProfile(profile);
    const ua = asString(typeof p.userAgent === 'string' && p.userAgent ? p.userAgent : h(headers, 'user-agent'));
    if (ua) result.evidence.ua = ua.slice(0, 200);

    const wfConfig = config && config.detectors && config.detectors.webfetch && typeof config.detectors.webfetch === 'object'
      ? config.detectors.webfetch
      : {};

    const seenTags = new Set();
    const seenClasses = new Set();
    const addTag = (tag) => {
      if (tag && !seenTags.has(tag)) {
        seenTags.add(tag);
        result.tags.push(tag);
      }
    };
    const addClass = (cls) => {
      if (cls && !seenClasses.has(cls)) {
        seenClasses.add(cls);
        result.classes.push(cls);
      }
    };

    const uaArtex = ARTEX_UA_RE.test(ua);
    const uaNorma = NORMA_UA_RE.test(ua);
    const artexHeaders = [];
    for (const key of Object.keys(headers)) {
      const lowerKey = String(key).toLowerCase();
      if (ARTEX_HEADER_PREFIXES.some((prefix) => lowerKey === prefix || lowerKey.startsWith(`${prefix}-`))) {
        artexHeaders.push(lowerKey.slice(0, 40));
      }
    }
    const explicitArtex = uaArtex || uaNorma || artexHeaders.length > 0;

    // Explicit ARTEX signatures are never suppressed by a detector-level UA allowlist.
    const allowedBy = matchAllowList(ua, wfConfig.allowUserAgents);
    if (allowedBy && !explicitArtex) {
      addTag('webfetch:allowed');
      result.reasons.push(`User-Agent allowlisted for webfetch (${allowedBy.slice(0, 80)})`);
      result.evidence.allowed = allowedBy.slice(0, 80);
      return result;
    }

    const acceptRaw = h(headers, 'accept');
    const accept = acceptRaw.toLowerCase();
    const acceptLanguage = h(headers, 'accept-language').trim();
    const headerSignals = countBrowserHeaderSignals(headers);
    const hasBrowserHeaders = headerSignals >= 2;
    const browser = analyzeUserAgent(ua);
    const realBrowserUa = browser.isBrowser;
    const isNav = isNavigationRequest(p);
    const htmlRoute = looksLikeHtmlRoute(p);

    // 1) Known AI fetcher / crawler User-Agent (single best match, not summed).
    let knownPoints = 0;
    const matches = [];
    for (const entry of KNOWN_AI_AGENTS) {
      let hit = false;
      try {
        entry.re.lastIndex = 0;
        hit = entry.re.test(ua);
      } catch {
        hit = false;
      }
      if (!hit) continue;
      matches.push({ id: entry.id, points: entry.points });
      if (entry.points > knownPoints) knownPoints = entry.points;
    }
    let knownLabel = null;
    if (matches.length > 0) {
      const best = matches.reduce((a, b) => (b.points > a.points ? b : a));
      const entry = KNOWN_AI_AGENTS.find((e) => e.id === best.id);
      knownLabel = entry ? entry.label : best.id;
    }
    const extra = matchExtraUserAgents(ua, wfConfig.extraUserAgents);
    if (extra.matched) {
      matches.push({ id: extra.id, points: extra.points, extra: true });
      if (extra.points > knownPoints) {
        knownPoints = extra.points;
        knownLabel = extra.label;
      }
    }
    if (matches.length > 0) {
      result.reasons.push(`User-Agent matches AI fetcher / crawler pattern: ${knownLabel || 'unknown'}`);
      for (const m of matches) addTag(`ua:${m.id}`);
      addTag('webfetch:ai-ua');
      addClass('ai-fetcher');
    }

    // 2) ARTEX-specific markers.
    let artexPoints = 0;
    const goClient = GO_CLIENT_RE.test(ua);
    const acceptIsJsonish = accept.trim() === '*/*' || accept.trim() === 'application/json' || /\bapplication\/json\b/.test(accept);

    if (uaArtex || uaNorma) {
      artexPoints = 100;
      addTag('artex');
      addTag('webfetch:artex-ua');
      addClass('artex');
      result.evidence.artexUa = uaArtex ? 'artex' : 'norma';
      result.reasons.push(`ARTEX/Norma agent marker in User-Agent (${uaArtex ? 'artex' : 'norma'})`);
    }
    if (artexHeaders.length > 0) {
      artexPoints = 100;
      addTag('artex');
      addTag('webfetch:artex-header');
      addClass('artex');
      result.evidence.artexHeaders = artexHeaders.slice(0, 5);
      result.reasons.push(`ARTEX/Norma header present: ${artexHeaders.slice(0, 3).join(', ')}`);
    }
    if (goClient && artexHeaders.length === 0 && !uaArtex && !uaNorma && acceptIsJsonish && headerSignals === 0) {
      artexPoints = Math.max(artexPoints, 76);
      addTag('artex');
      addTag('webfetch:artex-go');
      addClass('artex');
      result.reasons.push('Go-http-client with JSON/*/* Accept and no browser headers (ARTEX-like worker)');
    }

    // 3) Unknown fetch-tool heuristics. Never applied to a real browser UA that has browser headers.
    let fetchToolPoints = 0;
    if (!(realBrowserUa && hasBrowserHeaders)) {
      let ft = 0;
      let ftReason = '';
      let markAiFetcher = false;
      if (htmlRoute && /\b(?:text\/markdown|text\/x-markdown|text\/plain)\b/.test(accept)) {
        ft = Math.max(ft, 32);
        ftReason = 'Non-browser client asking for markdown/plain text on an HTML route';
        markAiFetcher = true;
      } else if (htmlRoute && /\bapplication\/json\b/.test(accept)) {
        ft = Math.max(ft, 28);
        ftReason = 'Non-browser client asking for application/json on an HTML route';
        markAiFetcher = true;
      }
      if (hasHeader(headers, 'purpose') || hasHeader(headers, 'x-purpose')) {
        ft = Math.max(ft, 28);
        ftReason = ftReason || 'Fetch-tool purpose header without browser headers';
      }
      if (hasHeader(headers, 'x-client') || hasHeader(headers, 'x-tool') || hasHeader(headers, 'x-agent')) {
        ft = Math.max(ft, 25);
        ftReason = ftReason || 'x-client / x-tool / x-agent fetch-tool header without browser headers';
      }
      if (ft > 0) {
        fetchToolPoints = ft;
        addTag('webfetch:fetch-tool');
        if (markAiFetcher) addClass('ai-fetcher');
        result.reasons.push(ftReason);
      }
    }

    // 4) Generic HTTP library on a bare navigation GET (stacks with curlJs).
    let libNavPoints = 0;
    if (isNav && GENERIC_LIB_UA_RE.test(ua) && accept.trim() === '*/*' && !acceptLanguage) {
      libNavPoints = 25;
      addTag('webfetch:lib-nav');
      result.reasons.push('Generic HTTP client with Accept: */* and no Accept-Language on a navigation GET');
    }

    if (knownPoints > 0) addTag('class:ai-fetcher');
    if (artexPoints > 0) addTag('class:artex');
    if (matches.length > 0) result.evidence.knownAiMatches = matches.slice(0, 8);
    if (headerSignals > 0 && headerSignals < 5) result.evidence.browserHeaderSignals = headerSignals;

    result.points = Math.min(100, knownPoints + artexPoints + fetchToolPoints + libNavPoints);
    return result;
  } catch {
    return { detector: 'webfetch', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
  }
}

module.exports = {
  name: 'webfetch',
  detect,
  KNOWN_AI_AGENTS,
  ARTEX_UA_RE,
  NORMA_UA_RE,
  ARTEX_HEADER_PREFIXES,
  GENERIC_LIB_UA_RE,
  looksLikeHtmlRoute,
  countBrowserHeaderSignals,
  matchExtraUserAgents,
  matchAllowList,
  // keep a reference so lint/tests see the classifier is intentionally shared
  classifyClientUserAgent,
};
