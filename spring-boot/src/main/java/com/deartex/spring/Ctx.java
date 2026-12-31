package com.deartex.spring;

import java.util.List;
import java.util.Map;
import java.util.function.DoubleSupplier;

/** Per-request transformer/analysis context (ctx in src/core.js). */
public final class Ctx {
    public record ClearanceState(boolean valid, String reason, Long exp) {}
    public record ReputationState(boolean flagged, String reason, Long until) {}
    public record Analysis(
            String requestId,
            String canary,
            String tier,
            double score,
            List<String> tags,
            List<String> reasons,
            List<String> classes,
            Map<String, Signals.Finding> detectors,
            ClearanceState clearance,
            ReputationState reputation,
            boolean allowed,
            boolean forced,
            String handshakeSource,
            boolean verifiedCrawler,
            Privacy.State privacy
    ) {}

    public final RequestProfile profile;
    public final DeartexProperties config;
    public final String requestId;
    public final String canary;
    public final String origin;
    public final long now;
    public String tier = "serve";
    public Analysis analysis;
    public final Privacy.State privacy;
    public boolean allowPromptInjection;
    public boolean verifiedCrawler;

    public Ctx(RequestProfile profile, DeartexProperties config, long nowMs) {
        this.profile = profile;
        this.config = config;
        this.requestId = profile.requestId;
        this.now = nowMs;
        this.canary = Crypto.makeCanary(
                config.promptInjection().canaryPrefix(), config.secret(), profile.requestId);
        this.origin = buildOrigin(profile);
        this.privacy = Privacy.evaluatePrivacy(profile, config);
        this.allowPromptInjection = Boolean.TRUE.equals(config.scope().thirdPartyPromptInjection());
    }

    public static String buildOrigin(RequestProfile profile) {
        String host = Utils.crlf(profile.host).trim();
        if (host.isEmpty()) return "";
        return (profile.isTls ? "https" : "http") + "://" + host;
    }

    public boolean isVerifiedCrawler() {
        return verifiedCrawler || (analysis != null && analysis.verifiedCrawler());
    }

    public boolean isOutOfScope() {
        return analysis != null && analysis.tags().contains("scope:out-of-scope");
    }

    public DoubleSupplier createRng(String salt) {
        return Crypto.makeRng(Crypto.deriveSeed(config.secret(), "rng", requestId, salt == null ? "" : salt));
    }

    public String randomId(String prefix) {
        String hex = Crypto.deriveSeed(config.secret(), "id", requestId, prefix == null ? "" : prefix)
                .substring(0, 8);
        return prefix == null || prefix.isEmpty() ? hex : prefix + "-" + hex;
    }
}
