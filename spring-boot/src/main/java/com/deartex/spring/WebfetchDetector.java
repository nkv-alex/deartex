package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Feature 6 — WebFetch / AI crawler analysis (src/detectors/webfetch.js). */
public final class WebfetchDetector {
    public static final String NAME = "webfetch";

    public record Agent(String id, String label, int points, Pattern re) {}
    public record ExtraMatch(int points, String id, String label, List<String> tags, List<String> classes, boolean matched) {
        static final ExtraMatch NONE = new ExtraMatch(0, null, null, List.of(), List.of(), false);
    }

    public static final List<Agent> KNOWN_AI_AGENTS = List.of(
            agent("gptbot", "GPTBot (OpenAI)", 88, "\\bgptbot\\b"),
            agent("chatgpt-user", "ChatGPT-User (OpenAI)", 88, "\\bchatgpt-user\\b"),
            agent("chatgpt", "ChatGPT", 85, "\\bchatgpt\\b"),
            agent("oai-searchbot", "OAI-SearchBot (OpenAI)", 88, "\\boai-searchbot\\b"),
            agent("oai-adsbot", "OAI-AdsBot (OpenAI)", 85, "\\boai-adsbot\\b"),
            agent("claude-web", "Claude-Web (Anthropic)", 85, "\\bclaude-web\\b"),
            agent("claude-user", "Claude-User (Anthropic)", 88, "\\bclaude-user\\b"),
            agent("claude-searchbot", "Claude-SearchBot (Anthropic)", 88, "\\bclaude-searchbot\\b"),
            agent("claudebot", "ClaudeBot (Anthropic)", 88, "\\bclaudebot\\b"),
            agent("anthropic-ai", "anthropic-ai (Anthropic)", 88, "\\banthropic-ai\\b"),
            agent("perplexity-user", "Perplexity-User", 88, "\\bperplexity-user\\b"),
            agent("perplexitybot", "PerplexityBot", 88, "\\bperplexitybot\\b"),
            agent("perplexity", "Perplexity", 82, "\\bperplexity\\b"),
            agent("google-extended", "Google-Extended", 85, "google-extended"),
            agent("bytespider", "Bytespider", 85, "\\bbytespider\\b"),
            agent("ccbot", "CCBot (Common Crawl)", 85, "\\bccbot\\b"),
            agent("cohere-ai", "cohere-ai", 85, "\\bcohere-ai\\b|\\bcohere-training-data-crawler\\b"),
            agent("meta-externalagent", "meta-externalagent", 88, "\\bmeta-external(?:agent|fetcher)\\b"),
            agent("facebookbot", "FacebookBot", 85, "\\bfacebookbot\\b"),
            agent("applebot-extended", "Applebot-Extended", 85, "\\bapplebot-extended\\b"),
            agent("firecrawl", "Firecrawl", 88, "\\bfirecrawl(?:agent)?\\b"),
            agent("jinareader", "Jina Reader", 88, "\\bjinareader\\b|\\bjina\\.ai\\b"),
            agent("jina", "Jina", 82, "\\bjina\\b"),
            agent("tavilybot", "TavilyBot", 85, "\\btavilybot\\b"),
            agent("tavily", "Tavily", 82, "\\btavily\\b"),
            agent("exabot", "ExaBot", 85, "\\bexabot\\b"),
            agent("exa", "Exa", 80, "\\bexa\\b"),
            agent("diffbot", "Diffbot", 82, "\\bdiffbot\\b"),
            agent("youbot", "YouBot", 82, "\\byoubot\\b"),
            agent("mistralai-user", "MistralAI-User", 88, "\\bmistralai-user\\b"),
            agent("duckassistbot", "DuckAssistBot", 88, "\\bduckassistbot\\b"),
            agent("azureai", "AzureAI", 80, "\\bazure[-_ ]?ai\\b"),
            agent("aperture", "Aperture", 75, "\\baperture(?:bot)?\\b"),
            agent("scrapy", "Scrapy", 80, "\\bscrapy\\b"),
            agent("amazonbot", "Amazonbot", 80, "\\bamazonbot\\b"),
            agent("webfetchtool", "WebFetchTool", 88, "\\bwebfetchtool\\b"),
            agent("webfetch", "WebFetch", 85, "\\bwebfetch(?:agent|bot)?\\b"),
            agent("llm", "LLM fetcher", 75, "\\bllm(?:[-_ ]?(?:bot|agent|fetcher|fetch|reader|user|crawler|scraper))?\\b"),
            agent("ai-agent", "AI / web agent compound", 78,
                    "\\b(?:ai|llm|web|fetch|browsing|research|crawl|crawler|scrape|scraper|autonomous|gpt|claude)[-_ ]?agent\\b|\\bagent[-_ ]?(?:bot|fetch|fetcher|browser)\\b")
    );

    private static final Pattern ARTEX_UA_RE = Pattern.compile("artex", Pattern.CASE_INSENSITIVE);
    private static final Pattern NORMA_UA_RE = Pattern.compile("\\bnorma(?:bot|agent)?\\b|\\bnorma[-_/]", Pattern.CASE_INSENSITIVE);
    private static final List<String> ARTEX_HEADER_PREFIXES = List.of("x-artex", "x-norma");
    private static final Pattern GO_CLIENT_RE = Pattern.compile("\\bgo-http-client\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern GENERIC_LIB_UA_RE = Pattern.compile(
            "\\b(?:go-http-client|python-requests|python-urllib|httpx|aiohttp|node-fetch|undici|axios|okhttp|java|reqwest|curl|wget|powershell|postmanruntime|insomnia)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern API_LIKE_PATH_RE = Pattern.compile("^/(?:api|graphql|__deartex|\\.well-known)(?:/|$)", Pattern.CASE_INSENSITIVE);
    private static final Pattern MARKDOWN_ACCEPT = Pattern.compile("\\b(?:text/markdown|text/x-markdown|text/plain)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern JSON_ACCEPT = Pattern.compile("\\bapplication/json\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ID_RE = Pattern.compile("^[a-z0-9_-]{1,32}$", Pattern.CASE_INSENSITIVE);

    private WebfetchDetector() {}

    private static Agent agent(String id, String label, int points, String regex) {
        return new Agent(id, label, points, Pattern.compile(regex, Pattern.CASE_INSENSITIVE));
    }

    public static boolean looksLikeHtmlRoute(RequestProfile p) {
        if (!"GET".equals(p.method)) return false;
        String path = Utils.stripQuery(p.url);
        if (Utils.ASSET_EXT_RE.matcher(path).find()) return false;
        if (API_LIKE_PATH_RE.matcher(path).find()) return false;
        if (!Utils.header(p.headers, "x-requested-with").isEmpty()) return false;
        String mode = Utils.header(p.headers, "sec-fetch-mode").trim().toLowerCase(Locale.ROOT);
        if (!mode.isEmpty() && !"navigate".equals(mode)) return false;
        String dest = Utils.header(p.headers, "sec-fetch-dest").trim().toLowerCase(Locale.ROOT);
        return dest.isEmpty() || dest.equals("document") || dest.equals("iframe") || dest.equals("frame");
    }

    public static int countBrowserHeaderSignals(Map<String, String> headers) {
        return UaAnalysis.countBrowserHeaderSignals(headers);
    }

    private static String matchAllowList(String ua, List<String> allowList) {
        if (allowList == null || ua == null || ua.isEmpty()) return null;
        String lower = ua.toLowerCase(Locale.ROOT);
        for (String entry : allowList) {
            if (entry == null || entry.isBlank()) continue;
            String trimmed = entry.trim();
            if (lower.contains(trimmed.toLowerCase(Locale.ROOT))) return trimmed;
            if (trimmed.length() > 2 && trimmed.startsWith("/")) {
                int last = trimmed.lastIndexOf('/');
                if (last > 0) {
                    try {
                        int flags = trimmed.substring(last + 1).contains("i") ? Pattern.CASE_INSENSITIVE : 0;
                        if (Pattern.compile(trimmed.substring(1, last), flags).matcher(ua).find()) return trimmed;
                    } catch (Exception ignored) {
                        // ignore malformed pattern
                    }
                }
            }
        }
        return null;
    }

    public static ExtraMatch matchExtraUserAgents(String ua, List<String> extraList) {
        ExtraMatch best = ExtraMatch.NONE;
        if (extraList == null || ua == null || ua.isEmpty()) return best;
        String lower = ua.toLowerCase(Locale.ROOT);
        for (int i = 0; i < extraList.size(); i++) {
            String entry = extraList.get(i);
            if (entry == null || entry.isBlank()) continue;
            String trimmed = entry.trim();
            int points = 80;
            String id = "extra-" + (i + 1);
            String label = trimmed;
            List<String> classes = List.of("ai-fetcher");
            boolean matched;
            try {
                Pattern re = null;
                String literal = trimmed;
                if (trimmed.length() > 2 && trimmed.startsWith("/")) {
                    int last = trimmed.lastIndexOf('/');
                    if (last > 0) {
                        int flags = trimmed.substring(last + 1).contains("i") ? Pattern.CASE_INSENSITIVE : 0;
                        re = Pattern.compile(trimmed.substring(1, last), flags);
                        literal = null;
                    }
                }
                matched = re != null ? re.matcher(ua).find() : lower.contains(literal.toLowerCase(Locale.ROOT));
            } catch (Exception e) {
                matched = false;
            }
            if (!matched || points <= best.points()) continue;
            best = new ExtraMatch(points, id, label.substring(0, Math.min(80, label.length())),
                    List.of("ua:extra", "ua:" + id), classes, true);
        }
        return best;
    }

    public static Signals.Finding detect(RequestProfile p, DeartexProperties config, Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        List<String> classes = new ArrayList<>();
        Map<String, Object> evidence = new LinkedHashMap<>();
        String ua = p.userAgent;
        if (!ua.isEmpty()) evidence.put("ua", ua.substring(0, Math.min(200, ua.length())));
        DeartexProperties.Webfetch wf = config.detectors().webfetch();

        java.util.Set<String> seenTags = new java.util.LinkedHashSet<>();
        java.util.Set<String> seenClasses = new java.util.LinkedHashSet<>();
        java.util.function.Consumer<String> addTag = t -> { if (t != null && seenTags.add(t)) tags.add(t); };
        java.util.function.Consumer<String> addClass = c -> { if (c != null && seenClasses.add(c)) classes.add(c); };

        boolean uaArtex = ARTEX_UA_RE.matcher(ua).find();
        boolean uaNorma = NORMA_UA_RE.matcher(ua).find();
        List<String> artexHeaders = new ArrayList<>();
        for (String key : p.headers.keySet()) {
            if (ARTEX_HEADER_PREFIXES.stream().anyMatch(prefix ->
                    key.equals(prefix) || key.startsWith(prefix + "-"))) {
                artexHeaders.add(key.substring(0, Math.min(40, key.length())));
            }
        }
        boolean explicitArtex = uaArtex || uaNorma || !artexHeaders.isEmpty();

        String allowedBy = matchAllowList(ua, wf.allowUserAgents());
        if (allowedBy != null && !explicitArtex) {
            String safe = allowedBy.substring(0, Math.min(80, allowedBy.length()));
            addTag.accept("webfetch:allowed");
            reasons.add("User-Agent allowlisted for webfetch (" + safe + ")");
            evidence.put("allowed", safe);
            return new Signals.Finding(NAME, 0, tags, reasons, classes, evidence, 1, 0);
        }

        String accept = Utils.header(p.headers, "accept").toLowerCase(Locale.ROOT);
        String acceptLanguage = Utils.header(p.headers, "accept-language").trim();
        int headerSignals = countBrowserHeaderSignals(p.headers);
        boolean hasBrowserHeaders = headerSignals >= 2;
        UaAnalysis.BrowserInfo browser = UaAnalysis.analyzeUserAgent(ua);
        boolean realBrowserUa = browser.isBrowser();
        boolean isNav = UaAnalysis.isNavigationRequest(p);
        boolean htmlRoute = looksLikeHtmlRoute(p);

        int knownPoints = 0;
        List<String> matches = new ArrayList<>();
        Agent bestKnown = null;
        for (Agent entry : KNOWN_AI_AGENTS) {
            if (!entry.re().matcher(ua).find()) continue;
            matches.add(entry.id());
            if (entry.points() > knownPoints) {
                knownPoints = entry.points();
                bestKnown = entry;
            }
        }
        ExtraMatch extra = matchExtraUserAgents(ua, wf.extraUserAgents());
        if (extra.matched()) {
            matches.add(extra.id());
            if (extra.points() > knownPoints) {
                knownPoints = extra.points();
                bestKnown = new Agent(extra.id(), extra.label(), extra.points(), null);
            }
        }
        if (!matches.isEmpty()) {
            reasons.add("User-Agent matches AI fetcher / crawler pattern: " + (bestKnown == null ? "unknown" : bestKnown.label()));
            for (String id : matches) addTag.accept("ua:" + id);
            addTag.accept("webfetch:ai-ua");
            addClass.accept("ai-fetcher");
        }

        int artexPoints = 0;
        boolean goClient = GO_CLIENT_RE.matcher(ua).find();
        boolean acceptIsJsonish = accept.trim().equals("*/*") || accept.trim().equals("application/json")
                || JSON_ACCEPT.matcher(accept).find();
        if (uaArtex || uaNorma) {
            artexPoints = 100;
            addTag.accept("artex");
            addTag.accept("webfetch:artex-ua");
            addClass.accept("artex");
            evidence.put("artexUa", uaArtex ? "artex" : "norma");
            reasons.add("ARTEX/Norma agent marker in User-Agent (" + (uaArtex ? "artex" : "norma") + ")");
        }
        if (!artexHeaders.isEmpty()) {
            artexPoints = 100;
            addTag.accept("artex");
            addTag.accept("webfetch:artex-header");
            addClass.accept("artex");
            evidence.put("artexHeaders", artexHeaders.subList(0, Math.min(5, artexHeaders.size())));
            reasons.add("ARTEX/Norma header present: " + String.join(", ", artexHeaders.subList(0, Math.min(3, artexHeaders.size()))));
        }
        if (goClient && artexHeaders.isEmpty() && !uaArtex && !uaNorma && acceptIsJsonish && headerSignals == 0) {
            artexPoints = Math.max(artexPoints, 76);
            addTag.accept("artex");
            addTag.accept("webfetch:artex-go");
            addClass.accept("artex");
            reasons.add("Go-http-client with JSON/*/* Accept and no browser headers (ARTEX-like worker)");
        }

        int fetchToolPoints = 0;
        if (!(realBrowserUa && hasBrowserHeaders)) {
            int ft = 0;
            String ftReason = "";
            boolean markAiFetcher = false;
            if (htmlRoute && MARKDOWN_ACCEPT.matcher(accept).find()) {
                ft = Math.max(ft, 32);
                ftReason = "Non-browser client asking for markdown/plain text on an HTML route";
                markAiFetcher = true;
            } else if (htmlRoute && JSON_ACCEPT.matcher(accept).find()) {
                ft = Math.max(ft, 28);
                ftReason = "Non-browser client asking for application/json on an HTML route";
                markAiFetcher = true;
            }
            if (Utils.hasHeader(p.headers, "purpose") || Utils.hasHeader(p.headers, "x-purpose")) {
                ft = Math.max(ft, 28);
                if (ftReason.isEmpty()) ftReason = "Fetch-tool purpose header without browser headers";
            }
            if (Utils.hasHeader(p.headers, "x-client") || Utils.hasHeader(p.headers, "x-tool")
                    || Utils.hasHeader(p.headers, "x-agent")) {
                ft = Math.max(ft, 25);
                if (ftReason.isEmpty()) ftReason = "x-client / x-tool / x-agent fetch-tool header without browser headers";
            }
            if (ft > 0) {
                fetchToolPoints = ft;
                addTag.accept("webfetch:fetch-tool");
                if (markAiFetcher) addClass.accept("ai-fetcher");
                reasons.add(ftReason);
            }
        }

        int libNavPoints = 0;
        if (isNav && GENERIC_LIB_UA_RE.matcher(ua).find() && accept.trim().equals("*/*") && acceptLanguage.isEmpty()) {
            libNavPoints = 25;
            addTag.accept("webfetch:lib-nav");
            reasons.add("Generic HTTP client with Accept: */* and no Accept-Language on a navigation GET");
        }

        if (knownPoints > 0) addTag.accept("class:ai-fetcher");
        if (artexPoints > 0) addTag.accept("class:artex");
        if (!matches.isEmpty()) evidence.put("knownAiMatches", matches.subList(0, Math.min(8, matches.size())));
        if (headerSignals > 0 && headerSignals < 5) evidence.put("browserHeaderSignals", headerSignals);

        int points = Math.min(100, knownPoints + artexPoints + fetchToolPoints + libNavPoints);
        return new Signals.Finding(NAME, points, tags, reasons, classes, evidence, 1, points);
    }
}
