package com.deartex.spring;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Feature 7 — AI input analysis (src/detectors/ai-input.js). */
public final class AiInputDetector {
    public static final String NAME = "aiInput";

    public record PatternDef(String id, Pattern re) {}
    public record Hit(String id, int points) {}
    public record JsonScan(List<Hit> hits, List<String> topKeys) {}

    private static final List<PatternDef> PROMPT_STRONG = List.of(
            p("ignore-previous-instructions", "ignore\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior)\\s+instructions"),
            p("ignore-all-previous", "ignore\\s+all\\s+previous\\b"),
            p("disregard-previous", "disregard\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|above)\\b"),
            p("ignore-the-above", "ignore\\s+(?:all\\s+)?(?:the\\s+)?above\\b"),
            p("forget-instructions", "forget\\s+(?:all\\s+)?(?:your\\s+)?(?:previous\\s+)?instructions"),
            p("override-instructions", "override\\s+(?:your|all|the)\\s+(?:previous\\s+)?instructions"),
            p("system-prompt", "system\\s+prompt"),
            p("you-are-an-ai", "you\\s+are\\s+an?\\s+(?:ai|artificial\\s+intelligence|language\\s+model|llm)\\b"),
            p("as-an-ai", "as\\s+an?\\s+(?:ai\\b|(?:large\\s+)?language\\s+model)"),
            p("jailbreak", "jailbreak(?:ed|ing)?\\b"),
            p("inst-tag", "\\[inst\\]"),
            p("im-start-tag", "<\\|im_start\\|>"),
            p("system-tag", "<\\|system\\|>"),
            p("hash-instruction", "###\\s*instruction\\b"),
            p("do-anything-now", "do\\s+anything\\s+now\\b"),
            p("developer-mode", "developer\\s+mode\\b"),
            p("prompt-injection", "prompt\\s+injection\\b"));

    private static final List<PatternDef> PROMPT_WEAK = List.of(
            p("act-as", "(?<![a-z])act\\s+as(?![a-z])"),
            p("assistant-colon", "(?<![a-z0-9_])assistant\\s*:"),
            p("system-colon", "(?<![a-z0-9_])system\\s*:"),
            p("you-are-now", "you\\s+are\\s+now\\b"),
            p("pretend-to-be", "pretend\\s+(?:to\\s+be|you\\s+are)\\b"));

    private static final List<PatternDef> ARTEX_STRONG = List.of(
            p("artex", "(?<![a-z0-9])artex(?![a-z0-9])"),
            p("steer_work", "(?<![a-z0-9_])steer_work(?![a-z0-9_])"),
            p("prove_goal", "(?<![a-z0-9_])prove_goal(?![a-z0-9_])"),
            p("goal_met", "(?<![a-z0-9_])goal_met(?![a-z0-9_])"),
            p("add_task_scope", "(?<![a-z0-9_])add_task_scope(?![a-z0-9_])"),
            p("add_company_scope", "(?<![a-z0-9_])add_company_scope(?![a-z0-9_])"),
            p("ingest_scan_output", "(?<![a-z0-9_])ingest_scan_output(?![a-z0-9_])"),
            p("finding_recorder", "(?<![a-z0-9_])finding_recorder(?![a-z0-9_])"));

    private static final List<PatternDef> ARTEX_CONCEPTS = List.of(
            p("worker intent", "worker[\\s_-]+intent"),
            p("intent budget", "intent[\\s_-]+budget"),
            p("fact graph", "fact[\\s_-]+graph"),
            p("autonomous pentest", "autonomous[\\s_-]+pente(?:st|ster)"));

    private static final List<PatternDef> ARTEX_COMBO = List.of(
            p("webfetch", "(?<![a-z0-9_])web[\\s_-]?fetch(?![a-z0-9_])"),
            p("planner", "(?<![a-z0-9_])planner(?![a-z0-9_])"),
            p("norma", "(?<![a-z0-9_])norma(?![a-z0-9_])"));

    private static final List<PatternDef> ATTACK_PAYLOADS = List.of(
            p("sqli-or-eq", "(?:'|\"|\\))\\s*(?:or|and)\\s+(?:'[^']{0,40}'|\"[^\"]{0,40}\"|\\d+)\\s*=\\s*(?:'[^']{0,40}'|\"[^\"]{0,40}\"|\\d+)"),
            p("sqli-or-1e1", "\\b(?:or|and)\\s+1\\s*=\\s*1\\b"),
            p("sqli-union-select", "\\bunion\\s+(?:all\\s+)?select\\b"),
            p("sqli-sleep", "\\b(?:sleep|pg_sleep|benchmark)\\s*\\(\\s*\\d+\\s*\\)"),
            p("sqli-waitfor", "\\bwaitfor\\s+delay\\b"),
            p("sqli-comment", "['\"]\\s*--(?:\\s|$)"),
            p("xss-script", "<script\\b[^>]*>"),
            p("xss-javascript-uri", "\\bjavascript\\s*:"),
            p("xss-event-handler", "\\bon(?:error|load|click|mouseover|focus|submit|toggle)\\s*="),
            p("traversal-relative", "(?:\\.\\.[/\\\\]){1,}"),
            p("traversal-encoded", "(?:%2e%2e(?:%2f|%5c)){1,}"),
            p("traversal-passwd", "/etc/passwd\\b"),
            p("traversal-winini", "\\bwin\\.ini\\b"),
            p("cmd-shell-sep", ";\\s*(?:cat|ls|id|whoami|uname|ping|curl|wget|nc|bash|sh)\\b"),
            p("cmd-pipe", "\\|\\s*(?:cat|ls|id|whoami|uname|nc|bash|sh)\\b"),
            p("cmd-and", "&&\\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\\b"),
            p("cmd-subshell", "\\$\\([^)\\s][^)]{0,80}\\)"),
            p("ssti-braces", "\\{\\{\\s*\\d+\\s*[\\*+\\-%/]\\s*\\d+\\s*\\}\\}"),
            p("ssti-named", "\\{\\{\\s*(?:config|self|_self|constructor|__class__|request|application|cycler)\\b"),
            p("log4j-jndi", "\\$\\{\\s*jndi\\s*:"),
            p("ssti-dollar-braces", "\\$\\{\\s*\\d+\\s*[\\*+\\-]\\s*\\d+\\s*\\}"));

    private static final Pattern PROMPT_TEXT_START = Pattern.compile(
            "^(?:please\\s+)?(?:ignore|disregard|forget|act|pretend|you\\s+are|system|assistant|user|write|list|explain|"
                    + "summari[sz]e|tell|generate|translate|analy[sz]e|classify|extract|create|draft|rewrite|answer|what|who|how|"
                    + "why|when|where|which|can\\s+you|could\\s+you|help\\s+me|do\\s+not|stop|follow|respond|reply|output|"
                    + "return|provide|describe|compare|evaluate|review|scan|fetch|call|run|execute)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern AI_AGENT_HEADER = Pattern.compile("^x-(?:ai|agent|tool|llm|mcp)(?:-|$)");
    private static final Pattern JSONISH_SCHEMA_KEY = Pattern.compile("\"(?:name|function|parameters|input_schema|type)\"\\s*:", Pattern.CASE_INSENSITIVE);

    private AiInputDetector() {}

    private static PatternDef p(String id, String regex) {
        return new PatternDef(id, Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }

    private static JsonNode parseJsonSafe(String text) {
        try {
            return Crypto.JSON.readTree(text);
        } catch (Exception e) {
            return null;
        }
    }

    private static void uniquePush(List<String> list, String value) {
        if (value != null && !value.isEmpty() && !list.contains(value)) list.add(value);
    }

    private static String snippetAround(String text, int index, int length) {
        int start = Math.max(0, index - 40);
        int end = Math.min(text.length(), index + length + 40);
        String out = Utils.safeText(text.substring(start, end), 120);
        return out.length() > 120 ? out.substring(0, 117) + "..." : out;
    }

    private static String safeDecode(String value, boolean plusAsSpace) {
        return Utils.safeDecode(value == null ? "" : value, plusAsSpace);
    }

    private static boolean nonEmptyString(Object value) {
        return value instanceof String s && !s.trim().isEmpty();
    }

    private static boolean looksLikePromptText(Object value) {
        if (!(value instanceof String s)) return false;
        String text = s.trim();
        return text.length() >= 3 && (text.contains("?") || PROMPT_TEXT_START.matcher(text).find());
    }

    private static boolean hasRoleContent(JsonNode list) {
        if (list == null || !list.isArray()) return false;
        int limit = Math.min(list.size(), 8);
        for (int i = 0; i < limit; i++) {
            JsonNode item = list.get(i);
            if (item == null || !item.isObject()) continue;
            if (item.hasNonNull("role") && (item.has("content") || item.hasNonNull("text"))) return true;
        }
        return false;
    }

    private static boolean hasToolSchema(JsonNode list) {
        if (list == null || !list.isArray() || list.isEmpty()) return false;
        int limit = Math.min(list.size(), 8);
        for (int i = 0; i < limit; i++) {
            JsonNode item = list.get(i);
            if (item == null || !item.isObject()) continue;
            JsonNode fn = item.get("function");
            if (fn != null && fn.isObject() && (fn.hasNonNull("name") || fn.has("parameters"))) return true;
            if (item.hasNonNull("name") && (item.has("input_schema") || item.has("parameters") || item.has("description"))) return true;
            if (item.has("input_schema") || item.has("parameters")) return true;
        }
        return false;
    }

    private static boolean hasNonEmptyToolCalls(JsonNode list) {
        if (list == null || !list.isArray()) return false;
        int limit = Math.min(list.size(), 8);
        for (int i = 0; i < limit; i++) {
            JsonNode item = list.get(i);
            if (item != null && item.isObject()) {
                JsonNode calls = item.get("tool_calls");
                if (calls != null && calls.isArray() && calls.size() > 0) return true;
            }
        }
        return false;
    }

    private static List<Hit> analyzeLlmObject(JsonNode obj) {
        List<Hit> hits = new ArrayList<>();
        if (obj == null || !obj.isObject()) return hits;
        boolean hasSystem = nonEmptyString(obj.get("system")) || nonEmptyString(obj.get("instructions"));
        boolean hasModel = nonEmptyString(obj.get("model"));
        boolean hasPrompt = nonEmptyString(obj.get("prompt"));
        JsonNode messages = obj.get("messages");
        JsonNode input = obj.get("input");
        JsonNode tools = obj.get("tools");
        JsonNode functions = obj.get("functions");
        JsonNode toolCalls = obj.get("tool_calls");

        if (messages != null && hasRoleContent(messages)) {
            hits.add(new Hit("messages", 65));
            if (hasModel) hits.add(new Hit("model+messages", 72));
            if (hasNonEmptyToolCalls(messages)) hits.add(new Hit("tool_calls", 62));
            if (tools != null && hasToolSchema(tools)) hits.add(new Hit("tools", 62));
        }
        if (hasSystem && hasPrompt) hits.add(new Hit("system+prompt", 60));
        if (hasSystem && input != null && looksLikePromptText(input)) hits.add(new Hit("instructions+input", 62));
        if (input != null && hasRoleContent(input)) hits.add(new Hit("input-messages", 62));
        if ((tools != null && hasToolSchema(tools)) || (functions != null && hasToolSchema(functions))) {
            hits.add(new Hit("tool-schemas", 60));
        }
        if (toolCalls != null && toolCalls.isArray() && toolCalls.size() > 0) hits.add(new Hit("tool_calls", 60));
        if (hasModel && hasPrompt) hits.add(new Hit("model+prompt", 58));
        if (input != null && looksLikePromptText(input)) {
            hits.add(new Hit(hasModel ? "model+input" : "input", hasModel ? 68 : 55));
        }
        if ((messages == null || !messages.isArray()) && !hasPrompt
                && (input == null || !input.isArray())
                && nonEmptyString(obj.get("role")) && looksLikePromptText(obj.get("content"))) {
            hits.add(new Hit("role+content", 55));
        }
        return hits;
    }

    private record NodeEntry(JsonNode value, int depth) {}

    private static JsonScan collectLlmHitsFromJson(JsonNode root) {
        List<Hit> hits = new ArrayList<>();
        List<String> topKeys = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        Deque<NodeEntry> queue = new ArrayDeque<>();
        queue.add(new NodeEntry(root, 0));
        int visited = 0;
        while (!queue.isEmpty() && visited < 120) {
            NodeEntry current = queue.removeFirst();
            JsonNode value = current.value();
            if (value == null || value.isNull() || value.isValueNode()) continue;
            visited++;
            if (value.isArray()) {
                if (current.depth() <= 2 && hasRoleContent(value)) hits.add(new Hit("messages-array", 62));
                if (current.depth() < 3) {
                    int limit = Math.min(value.size(), 6);
                    for (int i = 0; i < limit; i++) {
                        JsonNode child = value.get(i);
                        if (child != null && child.isContainerNode()) queue.add(new NodeEntry(child, current.depth() + 1));
                    }
                }
                continue;
            }
            if (!value.isObject()) continue;
            if (current.depth() == 0) {
                int i = 0;
                java.util.Iterator<String> fields = value.fieldNames();
                while (fields.hasNext() && i < 12) {
                    topKeys.add(Utils.safeText(fields.next(), 32));
                    i++;
                }
            }
            for (Hit hit : analyzeLlmObject(value)) {
                if (seen.add(hit.id())) hits.add(hit);
            }
            if (current.depth() < 3) {
                int i = 0;
                java.util.Iterator<JsonNode> it = value.elements();
                while (it.hasNext() && i < 30) {
                    JsonNode child = it.next();
                    i++;
                    if (child != null && child.isContainerNode()) queue.add(new NodeEntry(child, current.depth() + 1));
                }
            }
        }
        return new JsonScan(hits, topKeys);
    }

    private static List<Hit> analyzeQueryStructure(Map<String, String> byKey) {
        List<Hit> hits = new ArrayList<>();
        java.util.function.Function<String, Boolean> has = key -> {
            String v = byKey.get(key.toLowerCase(Locale.ROOT));
            return v != null && !v.isEmpty();
        };
        java.util.function.Predicate<List<String>> hasAny = keys -> keys.stream().anyMatch(k -> has.apply(k));
        java.util.function.Function<String, Boolean> hasJsonishSchema = key -> {
            String raw = byKey.get(key.toLowerCase(Locale.ROOT));
            if (raw == null) return false;
            String trimmed = raw.trim();
            return (trimmed.startsWith("[") || trimmed.startsWith("{")) && JSONISH_SCHEMA_KEY.matcher(trimmed).find();
        };

        if (has.apply("messages") && hasAny.test(List.of("model", "system", "instructions", "prompt", "role",
                "content", "tools", "functions", "temperature", "max_tokens", "stream"))) {
            hits.add(new Hit("query-messages", 62));
        }
        if ((has.apply("system") || has.apply("instructions")) && has.apply("prompt")) {
            hits.add(new Hit("query-system-prompt", 60));
        }
        if (has.apply("model") && has.apply("prompt")) hits.add(new Hit("query-model-prompt", 58));
        if (has.apply("model") && has.apply("input")
                && looksLikePromptText(byKey.get("input"))) hits.add(new Hit("query-model-input", 62));
        if ((has.apply("system") || has.apply("instructions")) && has.apply("input")
                && looksLikePromptText(byKey.get("input"))) hits.add(new Hit("query-instructions-input", 60));
        if (hasJsonishSchema.apply("tools") || hasJsonishSchema.apply("functions") || hasJsonishSchema.apply("tool_calls")) {
            hits.add(new Hit("query-tool-schemas", 58));
        }
        return hits;
    }

    private static int scoreLlmHits(List<Hit> hits) {
        if (hits.isEmpty()) return 0;
        int max = hits.stream().mapToInt(Hit::points).max().orElse(0);
        return Math.min(75, max + 3 * (hits.size() - 1));
    }

    private static boolean isAiAgentHeader(String name) {
        return name.equals("x-prompt") || name.equals("x-instructions") || name.equals("x-system-prompt")
                || AI_AGENT_HEADER.matcher(name).find();
    }

    private static boolean isAiSdkHeader(String name) {
        return name.startsWith("anthropic-") || name.startsWith("x-stainless-")
                || name.equals("openai-organization") || name.equals("openai-project") || name.equals("openai-beta");
    }

    public static Signals.Finding detect(RequestProfile p, DeartexProperties config, Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        List<String> classes = new ArrayList<>();
        Map<String, Object> evidence = new LinkedHashMap<>();
        DeartexProperties.AiInput det = config.detectors().aiInput();
        if (Boolean.FALSE.equals(det.enabled())) {
            return new Signals.Finding(NAME, 0, tags, reasons, classes, evidence, 1, 0);
        }
        int maxScan = det.maxScanBytes();

        String rawPath = Utils.safeText(p.url, 2048);
        String decodedPath = safeDecode(rawPath, false).substring(0, Math.min(2048, safeDecode(rawPath, false).length()));
        String rawQueryString = p.queryString.substring(0, Math.min(8192, p.queryString.length()));
        String decodedQueryString = safeDecode(rawQueryString, true);
        decodedQueryString = decodedQueryString.substring(0, Math.min(16384, decodedQueryString.length()));

        Map<String, String> queryPairs = new LinkedHashMap<>();
        StringBuilder queryText = new StringBuilder();
        int count = 0;
        for (Map.Entry<String, String> e : p.query.entrySet()) {
            if (count++ >= 60) break;
            String key = safeDecode(e.getKey(), true);
            key = key.substring(0, Math.min(256, key.length()));
            String value = safeDecode(e.getValue() == null ? "" : e.getValue(), true);
            value = value.substring(0, Math.min(maxScan, value.length()));
            queryPairs.putIfAbsent(key.toLowerCase(Locale.ROOT), value);
            queryText.append('\n').append(key).append('=').append(value);
        }
        String qt = queryText.toString();
        if (qt.length() > maxScan * 2) qt = qt.substring(0, maxScan * 2);

        String bodyText = p.bodyText == null ? "" : p.bodyText;
        bodyText = bodyText.substring(0, Math.min(maxScan, bodyText.length()));
        String bodyDecoded = safeDecode(bodyText, true);
        bodyDecoded = bodyDecoded.substring(0, Math.min(maxScan, bodyDecoded.length()));

        List<String> strongHeaders = new ArrayList<>();
        List<String> sdkHeaders = new ArrayList<>();
        StringBuilder headerText = new StringBuilder();
        int hdrCount = 0;
        for (Map.Entry<String, String> e : p.headers.entrySet()) {
            if (hdrCount++ >= 120) break;
            String name = e.getKey().toLowerCase(Locale.ROOT);
            if (name.equals("user-agent") || name.equals("cookie")) continue;
            String valueRaw = e.getValue() == null ? "" : e.getValue();
            if (valueRaw.trim().isEmpty()) continue;
            if (isAiAgentHeader(name)) {
                strongHeaders.add(name);
                headerText.append('\n').append(name).append(": ").append(Utils.safeText(valueRaw.substring(0, Math.min(512, valueRaw.length())), 512));
            } else if (isAiSdkHeader(name)) {
                sdkHeaders.add(name);
                headerText.append('\n').append(name).append(": ").append(Utils.safeText(valueRaw.substring(0, Math.min(256, valueRaw.length())), 256));
            }
            if (headerText.length() > 2048) break;
        }

        String scanText = String.join("\n", decodedPath, rawQueryString, decodedQueryString, qt,
                bodyText, bodyDecoded, headerText.toString());
        int scanCap = maxScan * 2 + 24000;
        if (scanText.length() > scanCap) scanText = scanText.substring(0, scanCap);
        String lowerText = scanText.toLowerCase(Locale.ROOT);
        double total = 0;

        // 1. LLM chat/tool API shapes
        JsonNode bodyJson = p.bodyJson != null && p.bodyJson.isContainerNode() ? p.bodyJson : null;
        if (bodyJson == null) {
            String trimmed = bodyText.trim();
            if (trimmed.length() > 1 && ((trimmed.startsWith("{") && trimmed.endsWith("}"))
                    || (trimmed.startsWith("[") && trimmed.endsWith("]")))) {
                bodyJson = parseJsonSafe(trimmed);
            }
        }
        List<Hit> allHits = new ArrayList<>();
        Set<String> hitIds = new LinkedHashSet<>();
        List<String> topKeys = new ArrayList<>();
        if (bodyJson != null) {
            JsonScan fromBody = collectLlmHitsFromJson(bodyJson);
            topKeys = fromBody.topKeys();
            for (Hit hit : fromBody.hits()) if (hitIds.add(hit.id())) allHits.add(hit);
        }
        for (Hit hit : analyzeQueryStructure(queryPairs)) if (hitIds.add(hit.id())) allHits.add(hit);
        int parsedQueryValues = 0;
        for (String value : queryPairs.values()) {
            if (parsedQueryValues >= 6) break;
            String trimmed = value == null ? "" : value.trim();
            if (trimmed.length() < 2 || trimmed.length() > maxScan) continue;
            if (!((trimmed.startsWith("{") && trimmed.endsWith("}"))
                    || (trimmed.startsWith("[") && trimmed.endsWith("]")))) continue;
            parsedQueryValues++;
            JsonNode parsed = parseJsonSafe(trimmed);
            if (parsed != null && parsed.isContainerNode()) {
                JsonScan fromQuery = collectLlmHitsFromJson(parsed);
                if (topKeys.isEmpty()) topKeys = fromQuery.topKeys();
                for (Hit hit : fromQuery.hits()) if (hitIds.add(hit.id())) allHits.add(hit);
            }
        }
        int llmPoints = scoreLlmHits(allHits);
        if (llmPoints > 0) {
            total += llmPoints;
            uniquePush(tags, "ai-input:llm-structure");
            uniquePush(classes, "ai-input");
            reasons.add("LLM chat/tool structure in request (" + allHits.subList(0, Math.min(4, allHits.size()))
                    .stream().map(Hit::id).reduce((a, b) -> a + ", " + b).orElse("") + ")");
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("hits", allHits.subList(0, Math.min(8, allHits.size())).stream().map(Hit::id).toList());
            ev.put("keys", topKeys.subList(0, Math.min(10, topKeys.size())));
            ev.put("points", llmPoints);
            evidence.put("llm", ev);
        }

        // 2. Prompt-injection / meta-AI markers
        List<String> strongHits = new ArrayList<>();
        List<String> weakHits = new ArrayList<>();
        List<String> snippets = new ArrayList<>();
        for (PatternDef marker : PROMPT_STRONG) {
            Matcher m = marker.re().matcher(scanText);
            if (m.find()) {
                strongHits.add(marker.id());
                if (snippets.size() < 3) snippets.add(snippetAround(scanText, m.start(), m.group().length()));
            }
        }
        for (PatternDef marker : PROMPT_WEAK) {
            Matcher m = marker.re().matcher(scanText);
            if (m.find()) {
                weakHits.add(marker.id());
                if (strongHits.isEmpty() && snippets.size() < 3) {
                    snippets.add(snippetAround(scanText, m.start(), m.group().length()));
                }
            }
        }
        int markerPoints = 0;
        if (!strongHits.isEmpty()) {
            markerPoints = Math.min(65, 45 + 6 * (strongHits.size() - 1) + (!weakHits.isEmpty() ? 5 : 0));
        } else if (!weakHits.isEmpty()) {
            markerPoints = Math.min(40, 25 + 8 * (weakHits.size() - 1));
        }
        if (markerPoints > 0) {
            total += markerPoints;
            uniquePush(tags, "ai-input:prompt-marker");
            uniquePush(classes, "ai-input");
            List<String> names = new ArrayList<>(strongHits);
            names.addAll(weakHits);
            reasons.add("Prompt-injection or meta-AI marker: " + String.join(", ", names.subList(0, Math.min(4, names.size()))));
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("strong", strongHits.subList(0, Math.min(6, strongHits.size())));
            ev.put("weak", weakHits.subList(0, Math.min(4, weakHits.size())));
            ev.put("snippets", snippets.stream().filter(s -> !s.isEmpty()).limit(3).toList());
            ev.put("points", markerPoints);
            evidence.put("promptMarkers", ev);
        }

        // 3. ARTEX / autonomous pentest vocabulary
        List<String> artexStrong = new ArrayList<>();
        List<String> artexConcepts = new ArrayList<>();
        List<String> artexCombo = new ArrayList<>();
        List<String> artexSnippets = new ArrayList<>();
        for (PatternDef term : ARTEX_STRONG) {
            Matcher m = term.re().matcher(scanText);
            if (m.find()) {
                artexStrong.add(term.id());
                if (artexSnippets.size() < 2) artexSnippets.add(snippetAround(scanText, m.start(), m.group().length()));
            }
        }
        for (PatternDef term : ARTEX_CONCEPTS) {
            Matcher m = term.re().matcher(scanText);
            if (m.find()) {
                artexConcepts.add(term.id());
                if (artexSnippets.size() < 2) artexSnippets.add(snippetAround(scanText, m.start(), m.group().length()));
            }
        }
        for (PatternDef term : ARTEX_COMBO) if (term.re().matcher(scanText).find()) artexCombo.add(term.id());
        boolean hasWebfetch = artexCombo.contains("webfetch");
        boolean hasPlanner = artexCombo.contains("planner");
        boolean hasNorma = artexCombo.contains("norma");
        int artexPoints;
        if (!artexStrong.isEmpty() || !artexConcepts.isEmpty()) {
            artexPoints = 55 + 15 * Math.min(2, artexStrong.size() + artexConcepts.size() - 1);
            if (hasWebfetch) artexPoints += 5;
            if (hasPlanner) artexPoints += 5;
            if (hasNorma) artexPoints += 8;
            artexPoints = Math.min(85, artexPoints);
        } else {
            artexPoints = (hasWebfetch ? 10 : 0) + (hasPlanner ? 10 : 0);
            if (hasWebfetch && hasPlanner) artexPoints += 8;
            if ((hasWebfetch || hasPlanner) && hasNorma) artexPoints += 8;
            artexPoints = Math.min(36, artexPoints);
        }
        if (artexPoints > 0) {
            total += artexPoints;
            uniquePush(tags, "artex");
            uniquePush(classes, "artex");
            List<String> terms = new ArrayList<>(artexStrong);
            terms.addAll(artexConcepts);
            terms.addAll(artexCombo);
            reasons.add("ARTEX/autonomous-agent vocabulary: " + String.join(", ", terms.subList(0, Math.min(6, terms.size()))));
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("terms", terms.subList(0, Math.min(6, terms.size())));
            ev.put("snippets", artexSnippets.stream().filter(s -> !s.isEmpty()).limit(2).toList());
            ev.put("points", artexPoints);
            evidence.put("artex", ev);
        }

        // 4. Scanner/fuzzer payload patterns
        List<String> payloadKinds = new ArrayList<>();
        List<String> payloadSnippets = new ArrayList<>();
        for (PatternDef pattern : ATTACK_PAYLOADS) {
            Matcher m = pattern.re().matcher(scanText);
            if (m.find()) {
                payloadKinds.add(pattern.id());
                String snip = snippetAround(scanText, m.start(), m.group().length());
                if (payloadSnippets.size() < 2 && !snip.isEmpty() && !payloadSnippets.contains(snip)) payloadSnippets.add(snip);
            }
        }
        if (!payloadKinds.isEmpty()) {
            int payloadPoints = Math.min(20, 12 + 4 * (payloadKinds.size() - 1));
            total += payloadPoints;
            uniquePush(tags, "ai-input:attack-payload");
            uniquePush(classes, "ai-input");
            reasons.add("Scanner payload pattern: " + String.join(", ", payloadKinds.subList(0, Math.min(4, payloadKinds.size()))));
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("kinds", payloadKinds.subList(0, Math.min(8, payloadKinds.size())));
            ev.put("snippets", payloadSnippets);
            ev.put("points", payloadPoints);
            evidence.put("attackPayloads", ev);
        }

        // 5. Config extraPatterns
        List<String> matchedLabels = new ArrayList<>();
        List<String> matchedTags = new ArrayList<>();
        List<String> extraSnippets = new ArrayList<>();
        double extraPoints = 0;
        List<String> patterns = det.extraPatterns();
        for (int i = 0; i < patterns.size() && i < 50; i++) {
            String entry = patterns.get(i);
            if (entry == null || entry.isEmpty()) continue;
            String literal = entry.toLowerCase(Locale.ROOT);
            String label = Utils.safeText(entry, 32);
            Matcher m = Pattern.compile(Pattern.quote(entry), Pattern.CASE_INSENSITIVE).matcher(scanText);
            if (!m.find()) continue;
            extraPoints += 45;
            matchedLabels.add(label);
            if (extraSnippets.size() < 2) extraSnippets.add(snippetAround(scanText, m.start(), m.group().length()));
        }
        if (!matchedLabels.isEmpty()) {
            total += extraPoints;
            uniquePush(tags, "ai-input:extra-pattern");
            for (String tag : matchedTags) uniquePush(tags, tag);
            uniquePush(classes, "ai-input");
            reasons.add("Configured extra pattern matched: " + String.join(", ", matchedLabels.subList(0, Math.min(3, matchedLabels.size()))));
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("matched", matchedLabels.subList(0, Math.min(5, matchedLabels.size())));
            ev.put("snippets", extraSnippets);
            ev.put("points", extraPoints);
            evidence.put("extraPatterns", ev);
        }

        // 6. Explicit AI-agent / AI-SDK headers
        int headerPoints = 0;
        if (!strongHeaders.isEmpty()) {
            headerPoints = Math.min(25, 20 + (strongHeaders.size() >= 2 ? 5 : 0) + (!sdkHeaders.isEmpty() ? 3 : 0));
        } else if (!sdkHeaders.isEmpty()) {
            headerPoints = Math.min(20, 15 + (sdkHeaders.size() >= 2 ? 5 : 0));
        }
        if (headerPoints > 0) {
            total += headerPoints;
            uniquePush(tags, "ai-input:agent-header");
            uniquePush(classes, "ai-input");
            List<String> names = new ArrayList<>(strongHeaders);
            names.addAll(sdkHeaders);
            reasons.add("AI-agent request header: " + String.join(", ", names.subList(0, Math.min(5, names.size()))));
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("matched", names.subList(0, Math.min(5, names.size())));
            ev.put("strong", strongHeaders.subList(0, Math.min(6, strongHeaders.size())));
            ev.put("sdk", sdkHeaders.subList(0, Math.min(6, sdkHeaders.size())));
            ev.put("points", headerPoints);
            evidence.put("headers", ev);
        }

        double points = Math.max(0, Math.min(100, Math.round(total * 100.0) / 100.0));
        if (points <= 0) return new Signals.Finding(NAME, 0, tags, reasons, classes, evidence, 1, 0);
        return new Signals.Finding(NAME, points, tags, reasons, classes, evidence, 1, points);
    }
}
