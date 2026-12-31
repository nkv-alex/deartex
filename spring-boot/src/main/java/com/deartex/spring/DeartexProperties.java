package com.deartex.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;
import java.util.Map;

/**
 * Configuration for the standalone Spring Boot adapter. Binds {@code deartex.*} in
 * application.properties / application.yml (relaxed binding, env vars supported).
 * Defaults mirror {@code src/config.js} of the Node package. Nullable Boolean constructor
 * arguments distinguish "absent" (default true/false) from an explicit {@code false}.
 */
@ConfigurationProperties(prefix = "deartex")
public record DeartexProperties(
        Boolean enabled,
        Boolean debug,
        Boolean identify,
        String secret,
        Boolean trustProxy,
        Thresholds thresholds,
        Detectors detectors,
        Challenge challenge,
        Seo seo,
        Privacy privacy,
        Scope scope,
        Transform transform,
        HtmlInjection htmlInjection,
        PromptInjection promptInjection,
        Metadata metadata,
        Decoy decoy,
        Tarpit tarpit,
        Reputation reputation,
        Exclusions exclusions,
        Allow allow
) {
    public DeartexProperties {
        enabled = on(enabled, true);
        debug = on(debug, false);
        identify = on(identify, false);
        secret = secret == null ? "" : secret;
        trustProxy = on(trustProxy, false);
        thresholds = thresholds == null ? new Thresholds(null, null) : thresholds;
        detectors = detectors == null ? new Detectors(null, null, null, null, null) : detectors;
        challenge = challenge == null ? new Challenge(null, null, null, null, null, null, null, null, null, null, null, null, null) : challenge;
        seo = seo == null ? new Seo(null, null, null, null, null, null, null, null) : seo;
        privacy = privacy == null ? new Privacy(null, null, null, null, null, null, null) : privacy;
        scope = scope == null ? new Scope(null, null, null, null, null) : scope;
        transform = transform == null ? new Transform(null, null, null, null, null, null) : transform;
        htmlInjection = htmlInjection == null ? new HtmlInjection(null) : htmlInjection;
        promptInjection = promptInjection == null
                ? new PromptInjection(null, null, null, null, null, null, null) : promptInjection;
        metadata = metadata == null
                ? new Metadata(null, null, null, null, null, null, null, null, null) : metadata;
        decoy = decoy == null ? new Decoy(null, null, null, null, null, null) : decoy;
        tarpit = tarpit == null ? new Tarpit(null, null, null) : tarpit;
        reputation = reputation == null ? new Reputation(null, null, null) : reputation;
        exclusions = exclusions == null ? new Exclusions(null, null) : exclusions;
        allow = allow == null ? new Allow(null, null, null) : allow;
    }

    public static DeartexProperties defaults() {
        return new DeartexProperties(null, null, null, "", null,
                null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null);
    }

    public DeartexProperties withEnabled(boolean value) {
        return new DeartexProperties(value, debug, identify, secret, trustProxy, thresholds, detectors,
                challenge, seo, privacy, scope, transform, htmlInjection, promptInjection, metadata,
                decoy, tarpit, reputation, exclusions, allow);
    }

    public DeartexProperties withSecret(String value) {
        return new DeartexProperties(enabled, debug, identify, value, trustProxy, thresholds, detectors,
                challenge, seo, privacy, scope, transform, htmlInjection, promptInjection, metadata,
                decoy, tarpit, reputation, exclusions, allow);
    }

    public record Thresholds(Integer challenge, Integer decoy) {
        public Thresholds {
            int c = clamp(challenge == null ? 35 : challenge, 0, 100);
            int d = clamp(decoy == null ? 60 : decoy, c, 100);
            challenge = c;
            decoy = d;
        }
    }

    public record Detectors(Webfetch webfetch, CurlJs curlJs, Browser browser, AiInput aiInput, Handshake handshake) {
        public Detectors {
            webfetch = webfetch == null ? new Webfetch(null, null, null, null) : webfetch;
            curlJs = curlJs == null ? new CurlJs(null, null) : curlJs;
            browser = browser == null ? new Browser(null, null, null, null, null, null) : browser;
            aiInput = aiInput == null ? new AiInput(null, null, null, null) : aiInput;
            handshake = handshake == null ? new Handshake(null, null, null, null, null, null) : handshake;
        }
    }

    public record Webfetch(Boolean enabled, Double weight, List<String> extraUserAgents, List<String> allowUserAgents) {
        public Webfetch {
            enabled = on(enabled, true);
            weight = weight == null || weight <= 0 ? 1.0 : weight;
            extraUserAgents = safe(extraUserAgents);
            allowUserAgents = safe(allowUserAgents);
        }
    }

    public record CurlJs(Boolean enabled, Double weight) {
        public CurlJs { enabled = on(enabled, true); weight = weight == null || weight <= 0 ? 1.0 : weight; }
    }

    public record Browser(Boolean enabled, Double weight, String probePath, String beaconPath,
                          Integer flagThreshold, Long reputationTtlMs) {
        public Browser {
            enabled = on(enabled, true);
            weight = weight == null || weight <= 0 ? 1.0 : weight;
            probePath = or(probePath, "/__deartex/probe.js");
            beaconPath = or(beaconPath, "/__deartex/beacon");
            flagThreshold = clamp(flagThreshold == null ? 40 : flagThreshold, 1, 100);
            reputationTtlMs = reputationTtlMs == null || reputationTtlMs <= 0 ? 30 * 60 * 1000L : reputationTtlMs;
        }
    }

    public record AiInput(Boolean enabled, Double weight, Integer maxScanBytes, List<String> extraPatterns) {
        public AiInput {
            enabled = on(enabled, true);
            weight = weight == null || weight <= 0 ? 1.0 : weight;
            maxScanBytes = clamp(maxScanBytes == null ? 16384 : maxScanBytes, 256, 1024 * 1024);
            extraPatterns = safe(extraPatterns);
        }
    }

    public record Handshake(Boolean enabled, Double weight, Boolean trustHeaders,
                            HeaderNames headerNames, H2Profiles h2Profiles, FingerprintDb fingerprintDb) {
        public Handshake {
            enabled = on(enabled, true);
            weight = weight == null || weight <= 0 ? 1.0 : weight;
            trustHeaders = on(trustHeaders, false);
            headerNames = headerNames == null ? new HeaderNames(null, null, null, null, null, null) : headerNames;
            h2Profiles = h2Profiles == null ? new H2Profiles(null, null) : h2Profiles;
            fingerprintDb = fingerprintDb == null ? new FingerprintDb(null, null) : fingerprintDb;
        }
    }

    public record HeaderNames(String ja3, String ja3Hash, String ja4, String h2, String tlsProtocol, String tlsCipher) {
        public HeaderNames {
            ja3 = or(ja3, "x-deartex-ja3");
            ja3Hash = or(ja3Hash, "x-deartex-ja3-hash");
            ja4 = or(ja4, "x-deartex-ja4");
            h2 = or(h2, "x-deartex-h2");
            tlsProtocol = or(tlsProtocol, "x-deartex-tls-protocol");
            tlsCipher = or(tlsCipher, "x-deartex-tls-cipher");
        }
    }

    public record H2Profiles(H2Profile chrome, H2Profile firefox) {
        public H2Profiles {
            chrome = chrome == null ? new H2Profile(65536, false, 6291456, 16384, null, 262144) : chrome;
            firefox = firefox == null ? new H2Profile(65536, false, 131072, 16384, null, 262144) : firefox;
        }
    }

    public record H2Profile(Integer headerTableSize, Boolean enablePush, Integer initialWindowSize,
                            Integer maxFrameSize, Integer maxConcurrentStreams, Integer maxHeaderListSize) {
    }

    public record FingerprintDb(Map<String, FpEntry> ja3, Map<String, FpEntry> ja4) {
        public FingerprintDb {
            ja3 = ja3 == null ? Map.of() : ja3;
            ja4 = ja4 == null ? Map.of() : ja4;
        }
    }

    public record FpEntry(String label, Integer points, List<String> classes) {
        public FpEntry { classes = safe(classes); }
    }

    public record Challenge(Boolean enabled, String cookieName, String vidCookieName, String scriptPath,
                            String verifyPath, Integer difficulty, Long ttlMs, Long nonceTtlMs,
                            Boolean bindUserAgent, Boolean bindIp, Integer saveDataDifficulty,
                            Integer mobileMaxDifficulty, Long maxPowBudgetMs) {
        public Challenge {
            enabled = on(enabled, true);
            cookieName = or(cookieName, "deartex_clearance");
            vidCookieName = or(vidCookieName, "deartex_vid");
            scriptPath = or(scriptPath, "/__deartex/challenge.js");
            verifyPath = or(verifyPath, "/__deartex/verify");
            difficulty = clamp(difficulty == null ? 14 : difficulty, 0, 24);
            ttlMs = ttlMs == null || ttlMs <= 0 ? 15 * 60 * 1000L : ttlMs;
            nonceTtlMs = nonceTtlMs == null || nonceTtlMs <= 0 ? 5 * 60 * 1000L : nonceTtlMs;
            bindUserAgent = on(bindUserAgent, true);
            bindIp = on(bindIp, false);
            saveDataDifficulty = clamp(saveDataDifficulty == null ? 6 : saveDataDifficulty, 0, 24);
            mobileMaxDifficulty = clamp(mobileMaxDifficulty == null ? 8 : mobileMaxDifficulty, 0, 24);
            maxPowBudgetMs = clamp(maxPowBudgetMs == null ? 2500L : maxPowBudgetMs, 0L, 30000L);
        }
    }

    public record Seo(Boolean enabled, Boolean verifyDns, Integer dnsTimeoutMs, Long cacheTtlMs,
                      Long negativeCacheTtlMs, List<String> extraCidrs, List<String> extraDomains,
                      Boolean strictEquivalence) {
        public Seo {
            enabled = on(enabled, true);
            verifyDns = on(verifyDns, false);
            dnsTimeoutMs = clamp(dnsTimeoutMs == null ? 1500 : dnsTimeoutMs, 50, 10000);
            cacheTtlMs = cacheTtlMs == null || cacheTtlMs <= 0 ? 60 * 60 * 1000L : cacheTtlMs;
            negativeCacheTtlMs = negativeCacheTtlMs == null || negativeCacheTtlMs <= 0 ? 5 * 60 * 1000L : negativeCacheTtlMs;
            extraCidrs = safe(extraCidrs);
            extraDomains = safe(extraDomains);
            strictEquivalence = on(strictEquivalence, false);
        }
    }

    public record Privacy(Boolean enabled, Boolean requireConsent, String consentCookie,
                          Long consentTtlMs, String consentPath, Boolean respectGpc,
                          Boolean minimizeFingerprinting) {
        public Privacy {
            enabled = on(enabled, true);
            requireConsent = on(requireConsent, false);
            consentCookie = or(consentCookie, "deartex_consent");
            consentTtlMs = consentTtlMs == null || consentTtlMs <= 0 ? 180L * 24 * 60 * 60 * 1000 : consentTtlMs;
            consentPath = or(consentPath, "/__deartex/consent");
            respectGpc = on(respectGpc, true);
            minimizeFingerprinting = on(minimizeFingerprinting, true);
        }
    }

    public record Scope(Boolean requireAttestation, Boolean attestOwnership,
                        List<String> allowedHosts, String onOutOfScope,
                        Boolean thirdPartyPromptInjection) {
        public Scope {
            requireAttestation = on(requireAttestation, false);
            attestOwnership = on(attestOwnership, false);
            allowedHosts = safe(allowedHosts);
            onOutOfScope = or(onOutOfScope, "passive");
            thirdPartyPromptInjection = on(thirdPartyPromptInjection, true);
        }
    }

    public record Transform(Boolean html, Boolean prompt, Boolean metadata, Boolean probe,
                            Boolean applyOnServe, Long maxHtmlBytes) {
        public Transform {
            html = on(html, true);
            prompt = on(prompt, true);
            metadata = on(metadata, true);
            probe = on(probe, true);
            applyOnServe = on(applyOnServe, true);
            maxHtmlBytes = maxHtmlBytes == null || maxHtmlBytes <= 0 ? 2 * 1024 * 1024L : Math.max(1024, maxHtmlBytes);
        }
    }

    public record HtmlInjection(String level) {
        public HtmlInjection { level = validLevel(level, "standard"); }
    }

    public record PromptInjection(Boolean enabled, String intensity, List<String> languages,
                                  String canaryPrefix, String honeypotPath, String decoyHost,
                                  Channels channels) {
        public PromptInjection {
            enabled = on(enabled, true);
            intensity = validLevel(intensity, "standard");
            languages = languages == null || languages.isEmpty() ? List.of("en") : List.copyOf(languages);
            canaryPrefix = or(canaryPrefix, "DTX-PI");
            honeypotPath = or(honeypotPath, "/__deartex/decoy");
            channels = channels == null ? new Channels(null, null, null, null, null, null, null) : channels;
        }
    }

    public record Channels(Boolean comments, Boolean hiddenDiv, Boolean template,
                           Boolean meta, Boolean attributes, Boolean headers, Boolean json) {
        public Channels {
            comments = on(comments, true);
            hiddenDiv = on(hiddenDiv, true);
            template = on(template, true);
            meta = on(meta, true);
            attributes = on(attributes, true);
            headers = on(headers, true);
            json = on(json, true);
        }
    }

    public record Metadata(Boolean enabled, String canaryPrefix, String honeypotPath,
                           Boolean jsonLd, Boolean metaTags, Boolean linkTags, Boolean headers,
                           Map<String, String> decoyHeaders, List<ExtraMeta> extraMeta) {
        public Metadata {
            enabled = on(enabled, true);
            canaryPrefix = or(canaryPrefix, "DTX-META");
            honeypotPath = or(honeypotPath, "/__deartex/decoy");
            jsonLd = on(jsonLd, true);
            metaTags = on(metaTags, true);
            linkTags = on(linkTags, true);
            headers = on(headers, true);
            decoyHeaders = decoyHeaders == null ? Map.of() : decoyHeaders;
            extraMeta = extraMeta == null ? List.of() : extraMeta;
        }
    }

    public record ExtraMeta(String name, String content) {
    }

    public record Decoy(Boolean enabled, Integer status, String siteName, String theme,
                        Integer fakeRecords, String apiPrefix) {
        public Decoy {
            enabled = on(enabled, true);
            int s = status == null ? 200 : status;
            status = (s >= 200 && s <= 599) ? s : 200;
            siteName = or(siteName, "Northwind Labs");
            theme = theme != null && List.of("portal", "shop", "docs").contains(theme) ? theme : "portal";
            fakeRecords = clamp(fakeRecords == null ? 4 : fakeRecords, 1, 20);
            apiPrefix = or(apiPrefix, "/__deartex/decoy/api");
        }
    }

    public record Tarpit(Boolean enabled, Integer minDelayMs, Integer maxDelayMs) {
        public Tarpit {
            enabled = on(enabled, false);
            minDelayMs = Math.max(0, minDelayMs == null ? 250 : minDelayMs);
            maxDelayMs = Math.max(minDelayMs, maxDelayMs == null ? 1200 : maxDelayMs);
        }
    }

    public record Reputation(Boolean enabled, Integer maxEntries, Long ttlMs) {
        public Reputation {
            enabled = on(enabled, true);
            maxEntries = clamp(maxEntries == null ? 5000 : maxEntries, 10, 100000);
            ttlMs = ttlMs == null || ttlMs <= 0 ? 30 * 60 * 1000L : ttlMs;
        }
    }

    public record Exclusions(List<String> paths, List<String> methods) {
        public Exclusions {
            paths = safe(paths);
            methods = safe(methods).stream().map(String::toUpperCase).toList();
        }
    }

    public record Allow(List<String> userAgents, List<String> paths, List<String> ips) {
        public Allow {
            userAgents = safe(userAgents);
            paths = safe(paths);
            ips = safe(ips);
        }
    }

    private static boolean on(Boolean value, boolean fallback) {
        return value == null ? fallback : value;
    }

    private static String or(String value, String fallback) {
        return value != null && !value.isBlank() ? value : fallback;
    }

    private static List<String> safe(List<String> value) {
        return value == null ? List.of() : List.copyOf(value);
    }

    private static String validLevel(String value, String fallback) {
        return value != null && List.of("light", "standard", "aggressive").contains(value) ? value : fallback;
    }

    private static int clamp(Integer value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static long clamp(Long value, long min, long max) {
        return Math.max(min, Math.min(max, value));
    }
}
