package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Standalone detection/defense core (src/core.js): profile analysis, challenge
 * issuance and verification, beacon/consent handling and response building.
 * Pure Java; no Node.js or Express runtime is required.
 */
public final class DeartexCore {
    /** Optional external database hooks (mirrors config.database in the Node package). */
    public interface Database {
        boolean isAllowlisted(Map<String, Object> client);
        Ctx.ReputationState getReputation(Map<String, Object> client);
        void recordSuspicion(Map<String, Object> record);
    }

    public record AnalyzeOptions(Long now, String forceTier, List<String> extraTags,
                                 List<String> extraReasons, Seo.Result verifiedCrawler,
                                 boolean databaseAllowlisted, Ctx.ReputationState databaseReputation,
                                 boolean skipAllow, double extraPoints) {
        public static AnalyzeOptions none() {
            return new AnalyzeOptions(null, null, List.of(), List.of(), null, false, null, false, 0);
        }
    }

    public record VerifyResult(boolean ok, int status, boolean flagged, String reason, String token,
                               String cookie, List<String> cookies, Long expiresAt,
                               Double points, List<String> tags, List<String> reasons) {}

    public record BeaconResult(boolean ok, boolean flagged, String reason,
                               Double points, List<String> tags, List<String> reasons) {}

    public record ConsentResult(boolean ok, String cookie, String reason) {}

    public static final class Metrics {
        private final Map<String, AtomicLong> counters = new ConcurrentHashMap<>();
        public Metrics() { reset(); }
        public void increment(String key) {
            counters.computeIfAbsent(key, k -> new AtomicLong()).incrementAndGet();
        }
        public long get(String key) {
            AtomicLong value = counters.get(key);
            return value == null ? 0 : value.get();
        }
        public Map<String, Long> snapshot() {
            Map<String, Long> out = new LinkedHashMap<>();
            for (Map.Entry<String, AtomicLong> e : counters.entrySet()) out.put(e.getKey(), e.getValue().get());
            return out;
        }
        public void reset() {
            for (String key : List.of("requests", "serve", "challenge", "decoy", "allowed",
                    "beacons", "verifies", "flagged")) counters.put(key, new AtomicLong());
        }
    }

    private static final java.util.regex.Pattern SAFE_VID = java.util.regex.Pattern.compile("^[A-Za-z0-9_-]{8,64}$");

    public final DeartexProperties config;
    public final Metrics metrics = new Metrics();
    public final Reputation reputation;
    public final Seo.CrawlerCache crawlerCache;
    private volatile Consumer<Map<String, Object>> eventConsumer;
    private volatile Database database;

    public DeartexCore(DeartexProperties config) {
        if (Boolean.TRUE.equals(config.scope().requireAttestation())
                && !Boolean.TRUE.equals(config.scope().attestOwnership())) {
            throw new IllegalStateException(
                    "deartex requires explicit ownership attestation: set deartex.scope.attest-ownership=true.");
        }
        this.config = config.secret() == null || config.secret().isEmpty()
                ? config.withSecret(Crypto.randomHex(32)) : config;
        this.reputation = new Reputation(this.config.reputation().maxEntries(), this.config.reputation().ttlMs());
        this.crawlerCache = new Seo.CrawlerCache(this.config.seo().cacheTtlMs(), this.config.seo().negativeCacheTtlMs());
    }

    public void setEventConsumer(Consumer<Map<String, Object>> consumer) { this.eventConsumer = consumer; }
    public void setDatabase(Database database) { this.database = database; }
    public Database getDatabase() { return database; }

    public void emit(Map<String, Object> event) {
        Consumer<Map<String, Object>> consumer = eventConsumer;
        if (consumer == null) return;
        try {
            Map<String, Object> copy = new LinkedHashMap<>(event);
            copy.put("ts", System.currentTimeMillis());
            consumer.accept(copy);
        } catch (Exception ignored) {
            // user callback errors must never break the request path
        }
    }

    public static boolean isSafeVid(String value) {
        return value != null && SAFE_VID.matcher(value).matches();
    }

    public static String reputationKey(String vid, RequestProfile profile) {
        String raw = vid != null ? "vid:" + vid
                : "ipua:" + nz(profile == null ? "" : profile.ip) + "|" + nz(profile == null ? "" : profile.userAgent);
        return Crypto.sha256Hex(raw);
    }

    public String databaseClientKey(RequestProfile profile) {
        String identity = "ipua:" + nz(profile.ip) + "|" + nz(profile.userAgent);
        return Crypto.hmacHex(Crypto.keyBytes(config.secret()), identity);
    }

    public static boolean isAllowed(RequestProfile profile, DeartexProperties config) {
        DeartexProperties.Allow allow = config.allow();
        if (!allow.ips().isEmpty() && (allow.ips().contains("*") || allow.ips().contains(profile.ip))) return true;
        String ua = nz(profile.userAgent).toLowerCase(Locale.ROOT);
        for (String pattern : allow.userAgents()) {
            if (!pattern.isEmpty() && ua.contains(pattern.toLowerCase(Locale.ROOT))) return true;
        }
        if (!allow.paths().isEmpty() && Utils.pathMatches(profile.path, allow.paths())) return true;
        return false;
    }

    public static boolean isHostAllowed(String host, DeartexProperties config) {
        List<String> patterns = config.scope().allowedHosts();
        if (patterns.isEmpty()) return true;
        String hostname = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (hostname.isEmpty() || hostname.matches(".*[/\\\\@?#\\s].*")) return false;
        if (hostname.endsWith(".")) hostname = hostname.substring(0, hostname.length() - 1);
        if (hostname.contains(":")) {
            try {
                java.net.URI uri = java.net.URI.create("http://" + hostname);
                if (uri.getUserInfo() != null || uri.getRawPath() != null || uri.getRawQuery() != null
                        || uri.getRawFragment() != null) return false;
                hostname = uri.getHost();
                if (hostname == null) return false;
            } catch (Exception e) {
                return false;
            }
        }
        hostname = hostname.toLowerCase(Locale.ROOT).replaceFirst("\\.$", "");
        if (hostname.isEmpty()) return false;
        for (String raw : patterns) {
            String value = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
            if (value.isEmpty()) continue;
            if (value.startsWith("*.")) {
                String suffix = value.substring(2).replaceFirst("\\.$", "");
                if (!suffix.isEmpty() && !hostname.equals(suffix) && hostname.endsWith("." + suffix)) return true;
            } else if (hostname.equals(value.replaceFirst("\\.$", ""))) {
                return true;
            }
        }
        return false;
    }

    public static Ctx.ClearanceState clearanceFor(RequestProfile profile, DeartexProperties config, long nowMs) {
        if (!Boolean.TRUE.equals(config.challenge().enabled())) {
            return new Ctx.ClearanceState(false, "challenge-disabled", null);
        }
        String token = profile.cookies.get(config.challenge().cookieName());
        if (token == null || token.isEmpty()) return new Ctx.ClearanceState(false, "no-token", null);
        String vid = profile.cookies.get(config.challenge().vidCookieName());
        String uaHash = Boolean.TRUE.equals(config.challenge().bindUserAgent())
                ? Crypto.hashUa(profile.userAgent) : null;
        String ipHash = Boolean.TRUE.equals(config.challenge().bindIp())
                ? Crypto.hashIp(profile.ip) : null;
        Crypto.TokenResult result = Crypto.verifyClearanceToken(token, config.secret(), nowMs,
                vid == null || vid.isEmpty() ? "" : vid, uaHash, ipHash);
        if (result.valid()) {
            Object exp = result.payload().get("e");
            Long expLong = exp instanceof Number n ? n.longValue() : null;
            return new Ctx.ClearanceState(true, "ok", expLong);
        }
        return new Ctx.ClearanceState(false, result.reason() == null ? "invalid" : result.reason(), null);
    }

    public Ctx createCtx(RequestProfile profile, long nowMs) {
        return new Ctx(profile, config, nowMs);
    }

    public static Signals.Finding detect(String name, RequestProfile profile,
                                         DeartexProperties config, Map<String, Object> state) {
        return switch (name) {
            case "webfetch" -> WebfetchDetector.detect(profile, config, state);
            case "curlJs" -> CurlJsDetector.detect(profile, config, state);
            case "browser" -> BrowserDetector.detect(profile, config, state);
            case "aiInput" -> AiInputDetector.detect(profile, config, state);
            case "handshake" -> HandshakeDetector.detect(profile, config, state);
            default -> null;
        };
    }

    private static BrowserDetector.SignalsResult safeEvaluate(Map<String, Object> signals,
                                                              RequestProfile profile,
                                                              DeartexProperties config) {
        try {
            BrowserDetector.SignalsResult result = BrowserDetector.evaluateBrowserSignals(signals, profile, config);
            if (result != null) return result;
        } catch (Exception ignored) {
            // fall through
        }
        return new BrowserDetector.SignalsResult(0, List.of(), List.of("evaluator-error"), false);
    }

    private static Ctx.Analysis analysis(Ctx ctx, String tier, double score, List<String> tags,
                                         List<String> reasons, List<String> classes,
                                         Map<String, Signals.Finding> detectors,
                                         Ctx.ClearanceState clearance, Ctx.ReputationState reputation,
                                         boolean allowed, boolean forced, String handshakeSource,
                                         Seo.Result crawler) {
        return new Ctx.Analysis(ctx.requestId, ctx.canary, tier, score, tags, reasons, classes,
                detectors, clearance, reputation, allowed, forced, handshakeSource,
                crawler != null && crawler.verified(), ctx.privacy);
    }

    public Ctx analyzeProfile(RequestProfile profile, AnalyzeOptions options) {
        AnalyzeOptions opts = options == null ? AnalyzeOptions.none() : options;
        long nowMs = opts.now() != null ? opts.now() : System.currentTimeMillis();
        Ctx ctx = createCtx(profile, nowMs);
        List<String> extraTags = opts.extraTags() == null ? List.of() : opts.extraTags();
        List<String> extraReasons = opts.extraReasons() == null ? List.of() : opts.extraReasons();

        if (opts.verifiedCrawler() != null && opts.verifiedCrawler().verified()) {
            ctx.tier = "serve";
            ctx.verifiedCrawler = true;
            ctx.analysis = analysis(ctx, "serve", 0, List.of("seo:verified-crawler"),
                    List.of("verified search crawler"), List.of("verified-crawler"), Map.of(),
                    new Ctx.ClearanceState(false, "verified-crawler", null), null, true, false,
                    "none", opts.verifiedCrawler());
            return ctx;
        }

        if (!config.scope().allowedHosts().isEmpty() && !isHostAllowed(profile.host, config)) {
            if ("error".equals(config.scope().onOutOfScope())) {
                throw new IllegalStateException(
                        "deartex request host is outside scope.allowedHosts: " + nz(profile.host) + " (missing Host)");
            }
            ctx.tier = "serve";
            ctx.analysis = analysis(ctx, "serve", 0, List.of("scope:out-of-scope"),
                    List.of("request host is outside configured scope"), List.of("out-of-scope"), Map.of(),
                    new Ctx.ClearanceState(false, "out-of-scope", null), null, true, false, "none", null);
            return ctx;
        }

        if (opts.databaseAllowlisted() && opts.forceTier() == null && !opts.skipAllow()) {
            ctx.tier = "serve";
            ctx.analysis = analysis(ctx, "serve", 0, List.of("database:allowlisted"),
                    List.of("client is present in the database allowlist"), List.of("allow"), Map.of(),
                    new Ctx.ClearanceState(false, "database-allowlisted", null), null, true, false, "none", null);
            return ctx;
        }

        if (!opts.skipAllow() && isAllowed(profile, config)) {
            ctx.tier = "serve";
            ctx.analysis = analysis(ctx, "serve", 0, List.of("allow"), List.of("allowlisted"),
                    List.of("allow"), Map.of(), new Ctx.ClearanceState(false, "allowlisted", null),
                    null, true, false, "none", null);
            return ctx;
        }

        String vidCookie = profile.cookies.get(config.challenge().vidCookieName());
        String vid = isSafeVid(vidCookie) ? vidCookie : null;
        Ctx.ClearanceState clearance = clearanceFor(profile, config, nowMs);
        String repKey = reputationKey(vid, profile);
        Ctx.ReputationState repEntry = null;
        if (Boolean.TRUE.equals(config.reputation().enabled())) {
            Reputation.Entry e = reputation.get(repKey);
            if (e != null) repEntry = new Ctx.ReputationState(e.flagged(), e.reason(), e.until());
        }
        Ctx.ReputationState reputationState = repEntry != null
                ? new Ctx.ReputationState(repEntry.flagged(), repEntry.reason(), repEntry.until()) : null;
        Ctx.ReputationState databaseReputation = opts.databaseReputation() != null
                && opts.databaseReputation().flagged() ? opts.databaseReputation() : null;

        Map<String, Object> clearanceMap = new LinkedHashMap<>();
        clearanceMap.put("valid", clearance.valid());
        clearanceMap.put("reason", clearance.reason());
        clearanceMap.put("exp", clearance.exp());
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("now", nowMs);
        state.put("requestId", profile.requestId);
        state.put("visitorId", vid);
        state.put("clearance", clearanceMap);
        state.put("reputation", reputationState == null ? null : Map.of(
                "flagged", reputationState.flagged(),
                "reason", nz(reputationState.reason()),
                "until", reputationState.until() == null ? 0L : reputationState.until()));
        state.put("rng", Crypto.makeRng(Crypto.deriveSeed(config.secret(), "detect", profile.requestId)));
        state.put("config", config);

        List<Signals.Finding> findings = new ArrayList<>();
        DeartexProperties.Detectors detCfg = config.detectors();
        Map<String, Boolean> enabled = Map.of(
                "webfetch", detCfg.webfetch().enabled(),
                "curlJs", detCfg.curlJs().enabled(),
                "browser", detCfg.browser().enabled(),
                "aiInput", detCfg.aiInput().enabled(),
                "handshake", detCfg.handshake().enabled());
        for (String name : Signals.DETECTOR_NAMES) {
            if (!Boolean.TRUE.equals(enabled.get(name))) continue;
            try {
                Signals.Finding finding = detect(name, profile, config, state);
                if (finding != null) findings.add(finding);
            } catch (Exception e) {
                findings.add(new Signals.Finding(name, 0, List.of("detector-error"),
                        List.of(name + ": " + (e.getMessage() == null ? "error" : e.getMessage())),
                        List.of(), Map.of(), 1, 0));
            }
        }

        if (!Boolean.TRUE.equals(config.scope().thirdPartyPromptInjection())) {
            for (Signals.Finding f : findings) {
                if (f.classes().contains("ai-fetcher") || f.tags().contains("webfetch:known-ai")) {
                    ctx.allowPromptInjection = false;
                    break;
                }
            }
        }

        List<String> addTags = new ArrayList<>();
        List<String> addReasons = new ArrayList<>();
        double addPoints = opts.extraPoints();
        boolean explicitArtex = false;
        for (Signals.Finding f : findings) {
            if ("webfetch".equals(f.detector()) && f.classes().contains("artex")) {
                explicitArtex = true;
                break;
            }
        }
        if (reputationState != null && reputationState.flagged()) {
            addPoints += 100;
            addTags.add("reputation:flagged");
            addReasons.add("reputation flagged: " + nz(reputationState.reason()));
        }
        if (databaseReputation != null) {
            addPoints += 100;
            addTags.add("database:reputation-flagged");
            addReasons.add("client has a persistent suspicious-behavior record");
        }
        if (explicitArtex) {
            addTags.add("artex:forced-decoy");
            addReasons.add("explicit ARTEX/Norma signature forced the decoy tier");
        }

        String forceTier = opts.forceTier() != null ? opts.forceTier()
                : (explicitArtex || databaseReputation != null ? "decoy" : null);
        addTags.addAll(extraTags);
        addReasons.addAll(extraReasons);
        Signals.Decision decision = Signals.combineFindings(findings, config,
                new Signals.Options(forceTier, addPoints, addTags, addReasons));

        ctx.tier = decision.tier();
        Object handshakeSource = profile.handshake.get("source");
        ctx.analysis = analysis(ctx, decision.tier(), decision.score(), decision.tags(),
                decision.reasons(), decision.classes(), decision.detectors(),
                clearance, reputationState != null
                        ? new Ctx.ReputationState(true, reputationState.reason(), reputationState.until())
                        : databaseReputation != null
                                ? new Ctx.ReputationState(true, "database-record", databaseReputation.until())
                                : null,
                false, forceTier != null,
                handshakeSource == null ? "none" : String.valueOf(handshakeSource), null);
        return ctx;
    }

    public Ctx analyzeProfile(RequestProfile profile) {
        return analyzeProfile(profile, AnalyzeOptions.none());
    }

    public Ctx.ReputationState flagReputation(String key, String reason, Long ttlMs) {
        reputation.flag(key, reason, ttlMs == null ? config.reputation().ttlMs() : ttlMs);
        metrics.increment("flagged");
        Reputation.Entry entry = reputation.get(key);
        return new Ctx.ReputationState(true,
                entry != null ? entry.reason() : reason,
                entry != null ? entry.until() : null);
    }

    /** Challenge metadata without producing an HTTP body. */
    public record IssuedChallenge(String nonce, int difficulty, String vid, boolean vidIsNew,
                                  List<String> cookies, Respond.Challenge descriptor) {}

    public IssuedChallenge issueChallenge(Ctx ctx) {
        RequestProfile profile = ctx.profile;
        String existingVid = profile.cookies.get(config.challenge().vidCookieName());
        String vid = isSafeVid(existingVid) ? existingVid : Crypto.randomHex(16);
        boolean vidIsNew = !vid.equals(existingVid);
        long nowMs = ctx.now;
        String uaHash = Crypto.hashUa(profile.userAgent);
        int difficulty = ctx.privacy.difficulty();
        String nonce = Crypto.buildChallengeNonce(config.secret(), vid, uaHash, nowMs, difficulty);
        List<String> cookies = new ArrayList<>();
        if (vidIsNew) {
            cookies.add(Utils.serializeCookie(config.challenge().vidCookieName(), vid,
                    365 * 24 * 3600, "/", true, "Lax", profile.isTls));
        }
        return new IssuedChallenge(nonce, difficulty, vid, vidIsNew, cookies,
                new Respond.Challenge(nonce, difficulty, vid, vidIsNew, cookies));
    }

    public VerifyResult handleVerify(RequestProfile profile, Map<String, Object> body) {
        metrics.increment("verifies");
        Privacy.State privacyState = Privacy.evaluatePrivacy(profile, config);
        if (privacyState.respectGpc() || !Boolean.TRUE.equals(config.privacy().enabled())
                || (Boolean.TRUE.equals(config.privacy().requireConsent()) && !privacyState.consented())) {
            return new VerifyResult(false, 403, false, "privacy-restricted", null, null, List.of(),
                    null, null, List.of(), List.of());
        }
        long nowMs = System.currentTimeMillis();
        Map<String, Object> data = body == null ? Map.of() : body;
        String vidCookie = profile.cookies.get(config.challenge().vidCookieName());
        String dataVid = data.get("vid") instanceof String s ? s : null;
        String vid = isSafeVid(vidCookie) ? vidCookie : isSafeVid(dataVid) ? dataVid : null;
        if (vid == null) {
            emit(Map.of("type", "verify", "result", "missing-vid", "ip", nz(profile.ip)));
            return new VerifyResult(false, 400, false, "missing-vid", null, null, List.of(),
                    null, null, List.of(), List.of());
        }
        String uaHash = Crypto.hashUa(profile.userAgent);
        String nonce = data.get("nonce") instanceof String s ? s : null;
        boolean nonceOk = Crypto.verifyChallengeNonce(nonce, config.secret(), vid, uaHash,
                nowMs, config.challenge().nonceTtlMs());
        if (!nonceOk) {
            emit(Map.of("type", "verify", "result", "bad-nonce", "ip", nz(profile.ip)));
            return new VerifyResult(false, 400, false, "bad-nonce", null, null, List.of(),
                    null, null, List.of(), List.of());
        }
        Integer effectiveDifficulty = Crypto.challengeNonceDifficulty(nonce);
        int difficulty = effectiveDifficulty == null ? config.challenge().difficulty() : effectiveDifficulty;
        Object rawAnswer = data.get("answer");
        String answer = rawAnswer instanceof Number ? String.valueOf(rawAnswer)
                : rawAnswer instanceof String s ? s : null;
        if (!Crypto.verifyPow(nonce, answer, difficulty)) {
            emit(Map.of("type", "verify", "result", "bad-pow", "ip", nz(profile.ip)));
            return new VerifyResult(false, 400, false, "bad-pow", null, null, List.of(),
                    null, null, List.of(), List.of());
        }

        String repKey = reputationKey(vid, profile);
        if (!(data.get("signals") instanceof Map<?, ?> rawSignals)) {
            flagReputation(repKey, "missing-browser-signals", null);
            emit(Map.of("type", "verify", "result", "missing-signals", "ip", nz(profile.ip), "vid", vid));
            return new VerifyResult(false, 200, true, "missing-signals", null, null, List.of(),
                    null, null, List.of(), List.of());
        }
        BrowserDetector.SignalsResult evaluation = safeEvaluate(Utils.stringKeyMap(rawSignals), profile, config);
        if (evaluation.flagged()) {
            flagReputation(repKey, "browser-signals", config.detectors().browser().reputationTtlMs());
            emit(Map.of("type", "verify", "result", "flagged", "ip", nz(profile.ip), "vid", vid,
                    "points", evaluation.points(), "tags", evaluation.tags()));
            return new VerifyResult(false, 200, true, "automation-signals", null, null, List.of(),
                    null, evaluation.points(), evaluation.tags(), evaluation.reasons());
        }

        long expiresAt = nowMs + config.challenge().ttlMs();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("v", vid);
        payload.put("e", expiresAt);
        if (Boolean.TRUE.equals(config.challenge().bindUserAgent())) payload.put("u", uaHash);
        if (Boolean.TRUE.equals(config.challenge().bindIp())) payload.put("i", Crypto.hashIp(profile.ip));
        String token = Crypto.issueClearanceToken(config.secret(), payload);
        String cookie = Utils.serializeCookie(config.challenge().cookieName(), token,
                (int) (config.challenge().ttlMs() / 1000), "/", true, "Lax", profile.isTls);
        List<String> cookies = new ArrayList<>();
        cookies.add(cookie);
        if (!vid.equals(vidCookie)) {
            cookies.add(Utils.serializeCookie(config.challenge().vidCookieName(), vid,
                    365 * 24 * 3600, "/", true, "Lax", profile.isTls));
        }
        emit(Map.of("type", "verify", "result", "ok", "ip", nz(profile.ip), "vid", vid,
                "points", evaluation.points()));
        return new VerifyResult(true, 200, false, null, token, cookie, cookies, expiresAt,
                evaluation.points(), evaluation.tags(), evaluation.reasons());
    }

    public BeaconResult handleBeacon(RequestProfile profile, Map<String, Object> body) {
        if (!Privacy.evaluatePrivacy(profile, config).probeAllowed()) {
            return new BeaconResult(false, false, "privacy-restricted", null, List.of(), List.of());
        }
        metrics.increment("beacons");
        Map<String, Object> data = body == null ? Map.of() : body;
        if (!(data.get("signals") instanceof Map<?, ?> rawSignals)) {
            return new BeaconResult(false, false, "no-signals", null, List.of(), List.of());
        }
        String vidCookie = profile.cookies.get(config.challenge().vidCookieName());
        String dataVid = data.get("vid") instanceof String s ? s : null;
        String vid = isSafeVid(vidCookie) ? vidCookie : isSafeVid(dataVid) ? dataVid : null;
        BrowserDetector.SignalsResult evaluation = safeEvaluate(Utils.stringKeyMap(rawSignals), profile, config);
        if (evaluation.flagged()) {
            flagReputation(reputationKey(vid, profile), "browser-signals",
                    config.detectors().browser().reputationTtlMs());
            emit(Map.of("type", "beacon", "result", "flagged", "ip", nz(profile.ip), "vid", nz(vid),
                    "points", evaluation.points(), "tags", evaluation.tags(), "reasons", evaluation.reasons()));
        } else {
            emit(Map.of("type", "beacon", "result", "clean", "ip", nz(profile.ip), "vid", nz(vid),
                    "points", evaluation.points(), "tags", evaluation.tags()));
        }
        return new BeaconResult(true, evaluation.flagged(), null,
                evaluation.points(), evaluation.tags(), evaluation.reasons());
    }

    public ConsentResult handleConsent(RequestProfile profile, Map<String, Object> body) {
        Map<String, Object> data = body == null ? Map.of() : body;
        Boolean consentFlag = data.get("consent") instanceof Boolean b ? b : null;
        String consentStr = data.get("consent") instanceof String s ? s : null;
        String status = data.get("status") instanceof String s ? s : null;
        boolean consent = Boolean.TRUE.equals(consentFlag) || "granted".equals(status) || "granted".equals(consentStr);
        boolean revoke = Boolean.FALSE.equals(consentFlag) || "revoked".equals(status) || "revoked".equals(consentStr);
        if (!consent && !revoke) return new ConsentResult(false, null, "invalid-consent-choice");
        return new ConsentResult(true, Privacy.serializeConsentCookie(config, profile, consent ? "granted" : "revoked"), null);
    }

    public String probeScript(Ctx ctx) {
        if (ctx != null && !ctx.privacy.probeAllowed()) return "";
        return ClientScripts.buildProbeScript(config, ctx != null && ctx.privacy.minimalSignals());
    }

    public String challengeScript(Ctx ctx) {
        if (ctx != null && (ctx.privacy.respectGpc() || !Boolean.TRUE.equals(config.privacy().enabled())
                || (Boolean.TRUE.equals(config.privacy().requireConsent()) && !ctx.privacy.consented()))) {
            return "";
        }
        return ClientScripts.buildChallengeScript(config,
                ctx != null && ctx.privacy.minimalSignals(),
                ctx == null ? null : ctx.privacy.difficulty(),
                ctx == null ? null : ctx.privacy.powBudgetMs());
    }

    public String transformHtml(String html, Ctx ctx) {
        return Transformers.transformHtml(html, ctx);
    }

    public Map<String, String> transformHeaders(Ctx ctx) {
        return Transformers.transformHeaders(ctx);
    }

    public Respond.BuiltResponse buildDecoyResponse(Ctx ctx, Boolean json) {
        return Respond.buildDecoyResponse(ctx, json);
    }

    public Respond.BuiltResponse buildChallengeResponse(Ctx ctx, Respond.Challenge challenge) {
        return Respond.buildChallengeResponse(ctx, challenge);
    }

    public void reset() {
        reputation.clear();
        crawlerCache.clear();
        metrics.reset();
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }
}
