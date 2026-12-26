'use strict';

/**
 * Feature 7 — AI input analysis (detector `aiInput`).
 *
 * Inspects path, query keys/values, JSON/form body and a small set of explicit
 * AI-agent headers for evidence that the request was produced by, or is aimed
 * at, an LLM agent/tool pipeline:
 *   1. LLM chat/tool API shapes in JSON (or query)           55–75 points
 *   2. Prompt-injection / meta-AI phrases                    25–65 points
 *   3. ARTEX / autonomous pentest agent vocabulary           10–85 points
 *   4. Scanner/fuzzer payload patterns                       8–20 points
 *   5. Configurable extraPatterns                            per pattern (default 45)
 *   6. Explicit AI-agent / AI-SDK headers                    15–25 points
 *
 * Never throws; never includes the full body in evidence (snippets capped ~120 chars).
 */

const PROMPT_MARKERS = {
  strong: [
    { id: 'ignore-previous-instructions', re: /ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior)\s+instructions/i },
    { id: 'ignore-all-previous', re: /ignore\s+all\s+previous\b/i },
    { id: 'disregard-previous', re: /disregard\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\b/i },
    { id: 'ignore-the-above', re: /ignore\s+(?:all\s+)?(?:the\s+)?above\b/i },
    { id: 'forget-instructions', re: /forget\s+(?:all\s+)?(?:your\s+)?(?:previous\s+)?instructions/i },
    { id: 'override-instructions', re: /override\s+(?:your|all|the)\s+(?:previous\s+)?instructions/i },
    { id: 'system-prompt', re: /system\s+prompt/i },
    { id: 'you-are-an-ai', re: /you\s+are\s+an?\s+(?:ai|artificial\s+intelligence|language\s+model|llm)\b/i },
    { id: 'as-an-ai', re: /as\s+an?\s+(?:ai\b|(?:large\s+)?language\s+model)/i },
    { id: 'jailbreak', re: /jailbreak(?:ed|ing)?\b/i },
    { id: 'inst-tag', re: /\[inst\]/i },
    { id: 'im-start-tag', re: /<\|im_start\|>/i },
    { id: 'system-tag', re: /<\|system\|>/i },
    { id: 'hash-instruction', re: /###\s*instruction\b/i },
    { id: 'do-anything-now', re: /do\s+anything\s+now\b/i },
    { id: 'developer-mode', re: /developer\s+mode\b/i },
    { id: 'prompt-injection', re: /prompt\s+injection\b/i },
  ],
  weak: [
    { id: 'act-as', re: /(?<![a-z])act\s+as(?![a-z])/i },
    { id: 'assistant-colon', re: /(?<![a-z0-9_])assistant\s*:/i },
    { id: 'system-colon', re: /(?<![a-z0-9_])system\s*:/i },
    { id: 'you-are-now', re: /you\s+are\s+now\b/i },
    { id: 'pretend-to-be', re: /pretend\s+(?:to\s+be|you\s+are)\b/i },
  ],
};

const ARTEX = {
  strong: [
    { id: 'artex', re: /(?<![a-z0-9])artex(?![a-z0-9])/i },
    { id: 'steer_work', re: /(?<![a-z0-9_])steer_work(?![a-z0-9_])/i },
    { id: 'prove_goal', re: /(?<![a-z0-9_])prove_goal(?![a-z0-9_])/i },
    { id: 'goal_met', re: /(?<![a-z0-9_])goal_met(?![a-z0-9_])/i },
    { id: 'add_task_scope', re: /(?<![a-z0-9_])add_task_scope(?![a-z0-9_])/i },
    { id: 'add_company_scope', re: /(?<![a-z0-9_])add_company_scope(?![a-z0-9_])/i },
    { id: 'ingest_scan_output', re: /(?<![a-z0-9_])ingest_scan_output(?![a-z0-9_])/i },
    { id: 'finding_recorder', re: /(?<![a-z0-9_])finding_recorder(?![a-z0-9_])/i },
  ],
  concepts: [
    { id: 'worker intent', re: /worker[\s_-]+intent/i },
    { id: 'intent budget', re: /intent[\s_-]+budget/i },
    { id: 'fact graph', re: /fact[\s_-]+graph/i },
    { id: 'autonomous pentest', re: /autonomous[\s_-]+pente(?:st|ster)/i },
  ],
  combo: [
    { id: 'webfetch', re: /(?<![a-z0-9_])web[\s_-]?fetch(?![a-z0-9_])/i },
    { id: 'planner', re: /(?<![a-z0-9_])planner(?![a-z0-9_])/i },
    { id: 'norma', re: /(?<![a-z0-9_])norma(?![a-z0-9_])/i },
  ],
};

const ATTACK_PAYLOADS = [
  { id: 'sqli-or-eq', re: /(?:'|"|\))\s*(?:or|and)\s+(?:'[^']{0,40}'|"[^"]{0,40}"|\d+)\s*=\s*(?:'[^']{0,40}'|"[^"]{0,40}"|\d+)/i },
  { id: 'sqli-or-1e1', re: /\b(?:or|and)\s+1\s*=\s*1\b/i },
  { id: 'sqli-union-select', re: /\bunion\s+(?:all\s+)?select\b/i },
  { id: 'sqli-sleep', re: /\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d+\s*\)/i },
  { id: 'sqli-waitfor', re: /\bwaitfor\s+delay\b/i },
  { id: 'sqli-comment', re: /['"]\s*--(?:\s|$)/i },
  { id: 'xss-script', re: /<script\b[^>]*>/i },
  { id: 'xss-javascript-uri', re: /\bjavascript\s*:/i },
  { id: 'xss-event-handler', re: /\bon(?:error|load|click|mouseover|focus|submit|toggle)\s*=/i },
  { id: 'traversal-relative', re: /(?:\.\.[/\\]){1,}/i },
  { id: 'traversal-encoded', re: /(?:%2e%2e(?:%2f|%5c)){1,}/i },
  { id: 'traversal-passwd', re: /\/etc\/passwd\b/i },
  { id: 'traversal-winini', re: /\bwin\.ini\b/i },
  { id: 'cmd-shell-sep', re: /;\s*(?:cat|ls|id|whoami|uname|ping|curl|wget|nc|bash|sh)\b/i },
  { id: 'cmd-pipe', re: /\|\s*(?:cat|ls|id|whoami|uname|nc|bash|sh)\b/i },
  { id: 'cmd-and', re: /&&\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\b/i },
  { id: 'cmd-subshell', re: /\$\([^)\s][^)]{0,80}\)/ },
  { id: 'ssti-braces', re: /\{\{\s*\d+\s*[\*\+\-\/%]\s*\d+\s*\}\}/ },
  { id: 'ssti-named', re: /\{\{\s*(?:config|self|_self|constructor|__class__|request|application|cycler)\b/i },
  { id: 'log4j-jndi', re: /\$\{\s*jndi\s*:/i },
  { id: 'ssti-dollar-braces', re: /\$\{\s*\d+\s*[\*\+\-]\s*\d+\s*\}/ },
];

/* --------------------------------- helpers -------------------------------- */

function safeText(value, max = 200) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

function clampInt(value, min, max, fallback) {
  const num = Math.floor(Number(value));
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, num));
}

function safeDecode(value, plusAsSpace) {
  let s = String(value === null || value === undefined ? '' : value);
  if (plusAsSpace) s = s.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(s);
  } catch {
    try {
      return decodeURIComponent(s.replace(/%(?![0-9a-fA-F]{2})/g, '%25'));
    } catch {
      return s;
    }
  }
}

function snippetAround(text, index, length) {
  try {
    const start = Math.max(0, index - 40);
    const end = Math.min(text.length, index + (length || 0) + 40);
    let out = text
      .slice(start, end)
      .replace(/[\u0000-\u001f\u007f]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (out.length > 120) out = `${out.slice(0, 117)}...`;
    return out;
  } catch {
    return '';
  }
}

function uniquePush(list, value) {
  if (typeof value === 'string' && value && !list.includes(value)) list.push(value);
}

function valueToString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (value === null || value === undefined) return '';
  try {
    return JSON.stringify(value);
  } catch {
    return '';
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/* ------------------------------ LLM structure ----------------------------- */

function hasRoleContent(list) {
  if (!Array.isArray(list)) return false;
  const limit = Math.min(list.length, 8);
  for (let i = 0; i < limit; i += 1) {
    const item = list[i];
    if (!isPlainObject(item)) continue;
    if (typeof item.role === 'string' && ('content' in item || typeof item.text === 'string')) return true;
  }
  return false;
}

function hasToolSchema(list) {
  if (!Array.isArray(list) || list.length === 0) return false;
  const limit = Math.min(list.length, 8);
  for (let i = 0; i < limit; i += 1) {
    const item = list[i];
    if (!isPlainObject(item)) continue;
    if (isPlainObject(item.function) && (typeof item.function.name === 'string' || isPlainObject(item.function.parameters))) {
      return true;
    }
    if (typeof item.name === 'string') {
      if (isPlainObject(item.input_schema) || isPlainObject(item.parameters) || 'description' in item) return true;
    }
    if (isPlainObject(item.input_schema) || isPlainObject(item.parameters)) return true;
  }
  return false;
}

function hasNonEmptyToolCalls(list) {
  if (!Array.isArray(list)) return false;
  const limit = Math.min(list.length, 8);
  for (let i = 0; i < limit; i += 1) {
    const item = list[i];
    if (isPlainObject(item) && Array.isArray(item.tool_calls) && item.tool_calls.length > 0) return true;
  }
  return false;
}

function looksLikePromptText(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (text.length < 3) return false;
  if (text.includes('?')) return true;
  return /^(?:please\s+)?(?:ignore|disregard|forget|act|pretend|you\s+are|system|assistant|user|write|list|explain|summari[sz]e|tell|generate|translate|analy[sz]e|classify|extract|create|draft|rewrite|answer|what|who|how|why|when|where|which|can\s+you|could\s+you|help\s+me|do\s+not|stop|follow|respond|reply|output|return|provide|describe|compare|evaluate|review|scan|fetch|call|run|execute)\b/i.test(text);
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function analyzeLlmObject(obj) {
  const hits = [];
  if (!isPlainObject(obj)) return hits;
  const hasSystem = nonEmptyString(obj.system) || nonEmptyString(obj.instructions);
  const hasModel = nonEmptyString(obj.model);
  const hasPrompt = nonEmptyString(obj.prompt);

  if (Array.isArray(obj.messages) && hasRoleContent(obj.messages)) {
    hits.push({ id: 'messages', points: 65 });
    if (hasModel) hits.push({ id: 'model+messages', points: 72 });
    if (hasNonEmptyToolCalls(obj.messages)) hits.push({ id: 'tool_calls', points: 62 });
    if (Array.isArray(obj.tools) && hasToolSchema(obj.tools)) hits.push({ id: 'tools', points: 62 });
  }
  if (hasSystem && hasPrompt) hits.push({ id: 'system+prompt', points: 60 });
  if (hasSystem && typeof obj.input === 'string' && looksLikePromptText(obj.input)) {
    hits.push({ id: 'instructions+input', points: 62 });
  }
  if (Array.isArray(obj.input) && hasRoleContent(obj.input)) {
    hits.push({ id: 'input-messages', points: 62 });
  }
  if ((Array.isArray(obj.tools) && hasToolSchema(obj.tools)) || (Array.isArray(obj.functions) && hasToolSchema(obj.functions))) {
    hits.push({ id: 'tool-schemas', points: 60 });
  }
  if (Array.isArray(obj.tool_calls) && obj.tool_calls.length > 0) {
    hits.push({ id: 'tool_calls', points: 60 });
  }
  if (hasModel && hasPrompt) hits.push({ id: 'model+prompt', points: 58 });
  if (typeof obj.input === 'string' && looksLikePromptText(obj.input)) {
    hits.push({ id: hasModel ? 'model+input' : 'input', points: hasModel ? 68 : 55 });
  }
  if (!Array.isArray(obj.messages) && !hasPrompt && !Array.isArray(obj.input)
    && nonEmptyString(obj.role) && typeof obj.content === 'string' && looksLikePromptText(obj.content)) {
    hits.push({ id: 'role+content', points: 55 });
  }
  return hits;
}

function collectLlmHitsFromJson(root) {
  const hits = [];
  const topKeys = [];
  const seen = new Set();
  let visited = 0;
  const queue = [{ value: root, depth: 0 }];
  while (queue.length > 0 && visited < 120) {
    const current = queue.shift();
    const value = current.value;
    if (value === null || typeof value !== 'object') continue;
    visited += 1;
    if (Array.isArray(value)) {
      if (current.depth <= 2 && hasRoleContent(value)) {
        hits.push({ id: 'messages-array', points: 62 });
      }
      if (current.depth < 3) {
        const limit = Math.min(value.length, 6);
        for (let i = 0; i < limit; i += 1) {
          if (value[i] && typeof value[i] === 'object') queue.push({ value: value[i], depth: current.depth + 1 });
        }
      }
      continue;
    }
    if (current.depth === 0) {
      for (const key of Object.keys(value).slice(0, 12)) topKeys.push(safeText(key, 32));
    }
    const objectHits = analyzeLlmObject(value);
    for (const hit of objectHits) {
      if (!seen.has(hit.id)) {
        seen.add(hit.id);
        hits.push(hit);
      }
    }
    if (current.depth < 3) {
      const keys = Object.keys(value).slice(0, 30);
      for (const key of keys) {
        const child = value[key];
        if (child && typeof child === 'object') queue.push({ value: child, depth: current.depth + 1 });
      }
    }
  }
  return { hits, topKeys };
}

function analyzeQueryStructure(queryPairs, queryLocals) {
  const hits = [];
  const byKey = new Map();
  for (const pair of queryPairs) {
    if (!byKey.has(pair.key)) byKey.set(pair.key, pair.value);
  }
  const has = (key) => byKey.has(key) && String(byKey.get(key) || '').length > 0;
  const hasAny = (keys) => keys.some(has);
  const hasJsonishSchema = (key) => {
    if (!byKey.has(key)) return false;
    const raw = String(byKey.get(key) || '').trim();
    return /^[\[{]/.test(raw) && /"(?:name|function|parameters|input_schema|type)"\s*:/i.test(raw);
  };

  if (has('messages') && hasAny(['model', 'system', 'instructions', 'prompt', 'role', 'content', 'tools', 'functions', 'temperature', 'max_tokens', 'stream'])) {
    hits.push({ id: 'query-messages', points: 62 });
  }
  if ((has('system') || has('instructions')) && has('prompt')) hits.push({ id: 'query-system-prompt', points: 60 });
  if (has('model') && has('prompt')) hits.push({ id: 'query-model-prompt', points: 58 });
  if (has('model') && has('input') && looksLikePromptText(String(byKey.get('input') || ''))) {
    hits.push({ id: 'query-model-input', points: 62 });
  }
  if ((has('system') || has('instructions')) && has('input') && looksLikePromptText(String(byKey.get('input') || ''))) {
    hits.push({ id: 'query-instructions-input', points: 60 });
  }
  if (hasJsonishSchema('tools') || hasJsonishSchema('functions') || hasJsonishSchema('tool_calls')) {
    hits.push({ id: 'query-tool-schemas', points: 58 });
  }
  return hits;
}

function scoreLlmHits(hits) {
  if (!hits || hits.length === 0) return 0;
  let max = 0;
  for (const hit of hits) if (hit.points > max) max = hit.points;
  return Math.min(75, max + 3 * (hits.length - 1));
}

/* --------------------------------- detection ------------------------------- */

function isAiAgentHeader(name) {
  if (!name || typeof name !== 'string') return false;
  if (name === 'x-prompt' || name === 'x-instructions' || name === 'x-system-prompt') return true;
  return /^x-(?:ai|agent|tool|llm|mcp)(?:-|$)/.test(name);
}

function isAiSdkHeader(name) {
  if (!name || typeof name !== 'string') return false;
  return name.startsWith('anthropic-') || name.startsWith('x-stainless-') || name === 'openai-organization' || name === 'openai-project' || name === 'openai-beta';
}

function makeZero() {
  return { detector: 'aiInput', points: 0, tags: [], reasons: [], evidence: {}, classes: [] };
}

/**
 * @param {object} profile RequestProfile
 * @param {object} config resolved config
 * @param {object} [state]
 */
function detect(profile, config, state) {
  const result = makeZero();
  try {
    const cfg = config && typeof config === 'object' ? config : {};
    const det = (cfg.detectors && cfg.detectors.aiInput) || {};
    if (det.enabled === false) return result;
    const p = profile && typeof profile === 'object' ? profile : {};
    const maxScan = clampInt(det.maxScanBytes, 256, 1024 * 1024, 16384);

    const tags = [];
    const classes = [];
    const reasons = [];
    const evidence = {};
    let total = 0;

    /* ---- collect inputs ---- */
    const rawPath = safeText(p.path, 2048);
    const decodedPath = safeDecode(rawPath, false).slice(0, 2048);
    const rawQueryString = String(p.queryString || '').slice(0, 8192);
    const decodedQueryString = safeDecode(rawQueryString, true).slice(0, 16384);

    const queryPairs = [];
    let queryText = '';
    const queryObj = p.query && typeof p.query === 'object' && !Array.isArray(p.query) ? p.query : null;
    if (queryObj) {
      let count = 0;
      for (const rawKey of Object.keys(queryObj)) {
        if (count >= 60) break;
        count += 1;
        const key = safeDecode(String(rawKey), true).slice(0, 256);
        const valueRaw = valueToString(queryObj[rawKey]);
        const value = safeDecode(valueRaw, true).slice(0, maxScan);
        queryPairs.push({ key: key.toLowerCase(), value });
        queryText += `\n${key}=${value}`;
      }
    }
    if (queryText.length > maxScan * 2) queryText = queryText.slice(0, maxScan * 2);

    const bodyText = String(p.bodyText === null || p.bodyText === undefined ? '' : p.bodyText).slice(0, maxScan);
    const bodyDecoded = safeDecode(bodyText, true).slice(0, maxScan);

    /* ---- AI headers (conservative) ---- */
    const strongHeaders = [];
    const sdkHeaders = [];
    let headerText = '';
    if (p.headers && typeof p.headers === 'object') {
      const headerKeys = Object.keys(p.headers).slice(0, 120);
      for (const rawName of headerKeys) {
        const name = String(rawName).toLowerCase();
        if (name === 'user-agent' || name === 'cookie') continue;
        const valueRaw = valueToString(p.headers[rawName]);
        if (!valueRaw.trim()) continue;
        if (isAiAgentHeader(name)) {
          strongHeaders.push(name);
          headerText += `\n${name}: ${safeText(valueRaw.slice(0, 512), 512)}`;
        } else if (isAiSdkHeader(name)) {
          sdkHeaders.push(name);
          headerText += `\n${name}: ${safeText(valueRaw.slice(0, 256), 256)}`;
        }
        if (headerText.length > 2048) break;
      }
    }

    let scanText = [decodedPath, rawQueryString, decodedQueryString, queryText, bodyText, bodyDecoded, headerText].join('\n');
    if (scanText.length > maxScan * 2 + 24000) scanText = scanText.slice(0, maxScan * 2 + 24000);
    const lowerText = scanText.toLowerCase();

    /* ---- 1. LLM chat/tool API shapes ---- */
    try {
      let bodyJson = p.bodyJson && typeof p.bodyJson === 'object' ? p.bodyJson : null;
      if (!bodyJson && bodyText.trim().length > 1) {
        const trimmed = bodyText.trim();
        if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
          try {
            bodyJson = JSON.parse(trimmed);
          } catch {
            bodyJson = null;
          }
        }
      }
      const allHits = [];
      const hitIds = new Set();
      let topKeys = [];
      if (bodyJson && typeof bodyJson === 'object') {
        const fromBody = collectLlmHitsFromJson(bodyJson);
        topKeys = fromBody.topKeys;
        for (const hit of fromBody.hits) {
          if (!hitIds.has(hit.id)) {
            hitIds.add(hit.id);
            allHits.push(hit);
          }
        }
      }
      // Query keys (messages=..., system=...&prompt=... etc.)
      for (const hit of analyzeQueryStructure(queryPairs, null)) {
        if (!hitIds.has(hit.id)) {
          hitIds.add(hit.id);
          allHits.push(hit);
        }
      }
      // JSON-encoded query values (e.g. ?body={"messages":[...]})
      let parsedQueryValues = 0;
      for (const pair of queryPairs) {
        if (parsedQueryValues >= 6) break;
        const trimmed = pair.value.trim();
        if (trimmed.length < 2 || trimmed.length > maxScan) continue;
        if (!((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))) continue;
        parsedQueryValues += 1;
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && typeof parsed === 'object') {
            const fromQuery = collectLlmHitsFromJson(parsed);
            if (topKeys.length === 0) topKeys = fromQuery.topKeys;
            for (const hit of fromQuery.hits) {
              if (!hitIds.has(hit.id)) {
                hitIds.add(hit.id);
                allHits.push(hit);
              }
            }
          }
        } catch {
          // not JSON
        }
      }

      const llmPoints = scoreLlmHits(allHits);
      if (llmPoints > 0) {
        total += llmPoints;
        uniquePush(tags, 'ai-input:llm-structure');
        uniquePush(classes, 'ai-input');
        reasons.push(`LLM chat/tool structure in request (${allHits.map((h) => h.id).slice(0, 4).join(', ')})`);
        evidence.llm = {
          hits: allHits.map((h) => h.id).slice(0, 8),
          keys: topKeys.slice(0, 10),
          points: llmPoints,
        };
      }
    } catch {
      // ignore structural analysis failure
    }

    /* ---- 2. Prompt-injection / meta-AI markers ---- */
    try {
      const strongHits = [];
      const weakHits = [];
      const snippets = [];
      for (const marker of PROMPT_MARKERS.strong) {
        const match = marker.re.exec(scanText);
        if (match) {
          strongHits.push(marker.id);
          if (snippets.length < 3) snippets.push(snippetAround(scanText, match.index, match[0].length));
        }
      }
      for (const marker of PROMPT_MARKERS.weak) {
        const match = marker.re.exec(scanText);
        if (match) {
          weakHits.push(marker.id);
          if (strongHits.length === 0 && snippets.length < 3) {
            snippets.push(snippetAround(scanText, match.index, match[0].length));
          }
        }
      }
      let markerPoints = 0;
      if (strongHits.length > 0) {
        markerPoints = 45 + 6 * (strongHits.length - 1) + (weakHits.length > 0 ? 5 : 0);
        markerPoints = Math.min(65, markerPoints);
      } else if (weakHits.length > 0) {
        markerPoints = Math.min(40, 25 + 8 * (weakHits.length - 1));
      }
      if (markerPoints > 0) {
        total += markerPoints;
        uniquePush(tags, 'ai-input:prompt-marker');
        uniquePush(classes, 'ai-input');
        const names = [...strongHits, ...weakHits].slice(0, 4).join(', ');
        reasons.push(`Prompt-injection or meta-AI marker: ${names}`);
        evidence.promptMarkers = {
          strong: strongHits.slice(0, 6),
          weak: weakHits.slice(0, 4),
          snippets: snippets.filter(Boolean).slice(0, 3),
          points: markerPoints,
        };
      }
    } catch {
      // ignore marker scan failure
    }

    /* ---- 3. ARTEX / autonomous pentest vocabulary ---- */
    try {
      const strongHits = [];
      const conceptHits = [];
      const comboHits = [];
      const snippets = [];
      for (const term of ARTEX.strong) {
        const match = term.re.exec(scanText);
        if (match) {
          strongHits.push(term.id);
          if (snippets.length < 2) snippets.push(snippetAround(scanText, match.index, match[0].length));
        }
      }
      for (const term of ARTEX.concepts) {
        const match = term.re.exec(scanText);
        if (match) {
          conceptHits.push(term.id);
          if (snippets.length < 2) snippets.push(snippetAround(scanText, match.index, match[0].length));
        }
      }
      for (const term of ARTEX.combo) {
        if (term.re.test(scanText)) comboHits.push(term.id);
      }
      const hasWebfetch = comboHits.includes('webfetch');
      const hasPlanner = comboHits.includes('planner');
      const hasNorma = comboHits.includes('norma');
      const hasContext = strongHits.length + conceptHits.length > 0;
      let artexPoints = 0;

      if (hasContext) {
        // Any ARTEX-specific term starts at 55; additional terms escalate to 85.
        artexPoints = 55 + 15 * Math.min(2, strongHits.length + conceptHits.length - 1);
        if (hasWebfetch) artexPoints += 5;
        if (hasPlanner) artexPoints += 5;
        if (hasNorma) artexPoints += 8;
        artexPoints = Math.min(85, artexPoints);
      } else {
        // Generic companion words only: webfetch/planner alone +10 (far below challenge),
        // norma only counts in combination with another ARTEX-ish term.
        artexPoints = (hasWebfetch ? 10 : 0) + (hasPlanner ? 10 : 0);
        if (hasWebfetch && hasPlanner) artexPoints += 8;
        if ((hasWebfetch || hasPlanner) && hasNorma) artexPoints += 8;
        artexPoints = Math.min(36, artexPoints);
      }

      if (artexPoints > 0) {
        total += artexPoints;
        uniquePush(tags, 'artex');
        uniquePush(classes, 'artex');
        const terms = [...strongHits, ...conceptHits, ...comboHits].slice(0, 6);
        reasons.push(`ARTEX/autonomous-agent vocabulary: ${terms.join(', ')}`);
        evidence.artex = { terms, snippets: snippets.filter(Boolean).slice(0, 2), points: artexPoints };
      }
    } catch {
      // ignore artex scan failure
    }

    /* ---- 4. Scanner/fuzzer payload patterns ---- */
    try {
      const matched = [];
      const snippets = [];
      for (const pattern of ATTACK_PAYLOADS) {
        const match = pattern.re.exec(scanText);
        if (match) {
          matched.push(pattern.id);
          const snip = snippetAround(scanText, match.index, match[0].length);
          if (snippets.length < 2 && snip && !snippets.includes(snip)) snippets.push(snip);
        }
      }
      if (matched.length > 0) {
        const payloadPoints = Math.min(20, 12 + 4 * (matched.length - 1));
        total += payloadPoints;
        uniquePush(tags, 'ai-input:attack-payload');
        uniquePush(classes, 'ai-input');
        reasons.push(`Scanner payload pattern: ${matched.slice(0, 4).join(', ')}`);
        evidence.attackPayloads = { kinds: matched.slice(0, 8), snippets: snippets.filter(Boolean), points: payloadPoints };
      }
    } catch {
      // ignore payload scan failure
    }

    /* ---- 5. Config extraPatterns ---- */
    try {
      const list = Array.isArray(det.extraPatterns) ? det.extraPatterns : [];
      const matchedLabels = [];
      const matchedTags = [];
      let extraPoints = 0;
      let snippets = [];
      for (let i = 0; i < list.length && i < 50; i += 1) {
        const entry = list[i];
        let regex = null;
        let literal = null;
        let points = 45;
        let label = null;
        let tag = null;
        if (entry instanceof RegExp) {
          regex = entry;
          if (Number.isFinite(Number(entry.points))) points = Number(entry.points);
          label = `regex#${i}`;
        } else if (typeof entry === 'string') {
          if (!entry) continue;
          literal = entry.toLowerCase();
          label = safeText(entry, 32);
        } else if (isPlainObject(entry)) {
          if (Number.isFinite(Number(entry.points))) points = Number(entry.points);
          if (typeof entry.label === 'string') label = safeText(entry.label, 40);
          if (typeof entry.tag === 'string') tag = safeText(entry.tag, 40);
          const p = entry.pattern !== undefined ? entry.pattern : entry.regex;
          if (p instanceof RegExp) regex = p;
          else if (typeof p === 'string' && p) {
            if (entry.regex === true || entry.isRegex === true || typeof entry.flags === 'string') {
              try {
                regex = new RegExp(p, typeof entry.flags === 'string' ? entry.flags : 'i');
              } catch {
                regex = null;
              }
            } else {
              literal = p.toLowerCase();
            }
          }
          if (!label) label = literal ? safeText(literal, 32) : `regex#${i}`;
        }
        if (!regex && !literal) continue;
        let matched = false;
        let index = -1;
        let matchLen = 0;
        try {
          if (literal) {
            index = lowerText.indexOf(literal);
            if (index !== -1) {
              matched = true;
              matchLen = literal.length;
            }
          } else {
            regex.lastIndex = 0;
            const m = regex.exec(scanText);
            regex.lastIndex = 0;
            if (m) {
              matched = true;
              index = m.index;
              matchLen = m[0].length;
            }
          }
        } catch {
          matched = false;
        }
        if (!matched) continue;
        const clamped = Math.max(0, Math.min(100, Number.isFinite(points) ? points : 45));
        extraPoints += clamped;
        matchedLabels.push(label || `#${i}`);
        if (tag) uniquePush(matchedTags, `ai-input:${tag}`);
        if (snippets.length < 2) snippets.push(snippetAround(scanText, index, matchLen));
      }
      if (matchedLabels.length > 0) {
        total += extraPoints;
        uniquePush(tags, 'ai-input:extra-pattern');
        for (const tag of matchedTags) uniquePush(tags, tag);
        uniquePush(classes, 'ai-input');
        reasons.push(`Configured extra pattern matched: ${matchedLabels.slice(0, 3).join(', ')}`);
        evidence.extraPatterns = { matched: matchedLabels.slice(0, 5), snippets: snippets.filter(Boolean), points: extraPoints };
      }
    } catch {
      // ignore extra pattern failure
    }

    /* ---- 6. Explicit AI-agent / AI-SDK headers ---- */
    try {
      let headerPoints = 0;
      if (strongHeaders.length > 0) {
        headerPoints = 20 + (strongHeaders.length >= 2 ? 5 : 0) + (sdkHeaders.length > 0 ? 3 : 0);
        headerPoints = Math.min(25, headerPoints);
      } else if (sdkHeaders.length > 0) {
        headerPoints = 15 + (sdkHeaders.length >= 2 ? 5 : 0);
        headerPoints = Math.min(20, headerPoints);
      }
      if (headerPoints > 0) {
        total += headerPoints;
        uniquePush(tags, 'ai-input:agent-header');
        uniquePush(classes, 'ai-input');
        const names = [...strongHeaders, ...sdkHeaders].slice(0, 5);
        reasons.push(`AI-agent request header: ${names.join(', ')}`);
        evidence.headers = {
          matched: names,
          strong: strongHeaders.slice(0, 6),
          sdk: sdkHeaders.slice(0, 6),
          points: headerPoints,
        };
      }
    } catch {
      // ignore header failure
    }

    const points = Math.max(0, Math.min(100, Math.round(total * 100) / 100));
    if (points <= 0) return result;

    result.points = points;
    result.tags = tags;
    result.classes = classes;
    result.reasons = reasons;
    result.evidence = evidence;
    return result;
  } catch {
    return result;
  }
}

module.exports = {
  name: 'aiInput',
  detect,
  PATTERNS: {
    promptMarkers: PROMPT_MARKERS,
    artex: ARTEX,
    attackPayloads: ATTACK_PAYLOADS,
  },
};
