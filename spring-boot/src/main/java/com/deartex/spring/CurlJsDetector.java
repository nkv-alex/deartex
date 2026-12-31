package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Feature 3 — curl + JavaScript analysis (src/detectors/curl-js.js). */
public final class CurlJsDetector {
    public static final String NAME = "curlJs";

    private CurlJsDetector() {}

    public static Signals.Finding analyzeBrowserHeaders(UaAnalysis.BrowserInfo browser,
                                                          RequestProfile profile,
                                                          Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        Map<String, Object> evidence = new LinkedHashMap<>();
        int points = 0;
        Map<String, String> headers = profile.headers;
        UaAnalysis.Clearance clearance = UaAnalysis.readClearance(state);

        if (clearance.valid()) {
            evidence.put("clearance", "valid");
            return new Signals.Finding(NAME, 0, tags, reasons, List.of("browser"), evidence, 1, 0);
        }
        if (clearance.invalid()) {
            points += 25;
            tags.add("js:invalid-clearance");
            reasons.add("Clearance cookie is invalid (" + clearance.reason() + ")");
            evidence.put("clearance", clearance.reason());
        }
        points += 12;
        tags.add("js:no-clearance");
        reasons.add("Browser User-Agent without a valid JS-challenge clearance");
        if (!clearance.invalid()) evidence.put("clearance", clearance.reason());

        if (browser == null) {
            return new Signals.Finding(NAME, points, tags, reasons, List.of("browser"), evidence, 1, points);
        }
        String family = browser.family();
        if (!List.of("chromium", "firefox", "safari", "legacy").contains(family)) {
            return new Signals.Finding(NAME, points, tags, reasons, List.of("browser"), evidence, 1, points);
        }

        int[] hygiene = {0};
        java.util.function.BiConsumer<Double, String> addHygiene = (pts, tag) -> {
            hygiene[0] += pts.intValue();
            if (!tags.contains(tag)) tags.add(tag);
            evidence.put(tag, ((Number) evidence.getOrDefault(tag, 0)).intValue() + pts.intValue());
        };

        boolean nav = UaAnalysis.isNavigationRequest(profile);
        String accept = Utils.header(headers, "accept");
        if (nav && !Utils.CI_HTML.matcher(accept).find()) {
            int p = 15;
            hygiene[0] += p;
            String tag = "js:accept-missing";
            if (!tags.contains(tag)) tags.add(tag);
            evidence.put(tag, ((Number) evidence.getOrDefault(tag, 0)).intValue() + p);
            reasons.add(accept.isEmpty()
                    ? "Navigation request without an Accept header"
                    : "Navigation Accept header does not include text/html");
        }
        if (Utils.header(headers, "accept-language").trim().isEmpty()) {
            addHygiene.accept(15.0, "js:no-accept-language");
            reasons.add("Browser User-Agent without Accept-Language");
        }
        String acceptEncoding = Utils.header(headers, "accept-encoding");
        if (!Utils.CI_ENCODING.matcher(acceptEncoding).find()) {
            addHygiene.accept(15.0, "js:no-accept-encoding");
            reasons.add(acceptEncoding.isEmpty()
                    ? "Browser User-Agent without Accept-Encoding"
                    : "Accept-Encoding lacks gzip/br/deflate");
        }
        boolean hasSecFetch = headers.keySet().stream().anyMatch(k -> k.startsWith("sec-fetch-"));
        if (nav && browser.supportsSecFetch() && !hasSecFetch) {
            addHygiene.accept(15.0, "js:no-sec-fetch");
            reasons.add("Modern browser navigation without Sec-Fetch-* headers");
        }

        boolean secure = profile.isTls || "https".equals(profile.proto);
        if (browser.usesClientHints() && browser.major() != null && browser.major() >= 90 && secure) {
            String chUa = Utils.header(headers, "sec-ch-ua");
            if (chUa.trim().isEmpty()) {
                addHygiene.accept(15.0, "js:missing-ch-ua");
                reasons.add("Chromium User-Agent on TLS without sec-ch-ua client hints");
            } else {
                List<Integer> versions = UaAnalysis.parseChBrandVersions(chUa);
                if (versions.isEmpty() || !versions.contains(browser.major())) {
                    addHygiene.accept(15.0, "js:ch-ua-mismatch");
                    reasons.add("sec-ch-ua brand versions do not match the User-Agent major version");
                }
                String chPlatform = UaAnalysis.parseChPlatform(Utils.header(headers, "sec-ch-ua-platform"));
                if (!chPlatform.isEmpty() && browser.os() != null && !"unknown".equals(browser.os())) {
                    String mapped = UaAnalysis.platformOsName(chPlatform);
                    if (!mapped.isEmpty() && !mapped.equals(browser.os())) {
                        addHygiene.accept(15.0, "js:ch-platform-mismatch");
                        reasons.add("sec-ch-ua-platform \"" + chPlatform + "\" does not match UA OS " + browser.os());
                    }
                }
            }
        }

        boolean isH2 = profile.httpVersion != null && profile.httpVersion.startsWith("2");
        List<String> order = profile.headerOrder;
        if (!isH2 && order.size() >= 2 && ("chromium".equals(family) || "firefox".equals(family))) {
            int uaIdx = order.indexOf("user-agent");
            int hostIdx = order.indexOf("host");
            int aeIdx = order.indexOf("accept-encoding");
            int chIdx = order.indexOf("sec-ch-ua");
            if (uaIdx != -1 && hostIdx != -1 && uaIdx < hostIdx) {
                addHygiene.accept(15.0, "js:header-order-ua-before-host");
                addHygiene.accept(0.0, "js:header-order");
                reasons.add("Header order: user-agent sent before host");
            }
            if (aeIdx != -1 && uaIdx != -1 && aeIdx < uaIdx) {
                addHygiene.accept(15.0, "js:header-order-ae-before-ua");
                addHygiene.accept(0.0, "js:header-order");
                reasons.add("Header order: accept-encoding sent before user-agent");
            }
            if ("chromium".equals(family) && chIdx != -1 && uaIdx != -1 && chIdx > uaIdx) {
                addHygiene.accept(15.0, "js:header-order-ch-after-ua");
                addHygiene.accept(0.0, "js:header-order");
                reasons.add("Header order: sec-ch-ua sent after user-agent");
            }
        }

        final int HYGIENE_CAP = 58;
        int capped = Math.min(HYGIENE_CAP, hygiene[0]);
        points += capped;
        if (hygiene[0] > HYGIENE_CAP) evidence.put("hygieneCapped", true);
        return new Signals.Finding(NAME, points, tags, reasons, List.of("browser"), evidence, 1, points);
    }

    public static Signals.Finding detect(RequestProfile profile, DeartexProperties config, Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        List<String> classes = new ArrayList<>();
        Map<String, Object> evidence = new LinkedHashMap<>();
        String ua = profile.userAgent;
        if (!ua.isEmpty()) evidence.put("ua", ua.substring(0, Math.min(200, ua.length())));

        UaAnalysis.ToolMatch tool = UaAnalysis.classifyClientUserAgent(ua);
        if (tool.isTool()) {
            int points = Math.min(100, tool.points());
            tags.add("ua:" + tool.id());
            for (String cls : tool.classes()) {
                tags.add("class:" + cls);
                if (!classes.contains(cls)) classes.add(cls);
            }
            reasons.add("User-Agent matches " + tool.label());
            evidence.put("tool", tool.id());
            evidence.put("kind", tool.kind());
            return new Signals.Finding(NAME, points, tags, reasons, classes, evidence, 1, points);
        }

        UaAnalysis.BrowserInfo browser = UaAnalysis.analyzeUserAgent(ua);
        if (browser.isBrowser()) {
            Signals.Finding analysis = analyzeBrowserHeaders(browser, profile, state);
            Map<String, Object> ev = new LinkedHashMap<>(analysis.evidence());
            ev.put("browser", browser.browserName());
            if (browser.major() != null) ev.put("major", browser.major());
            if (!"unknown".equals(browser.os())) ev.put("os", browser.os());
            return new Signals.Finding(NAME, Math.min(100, analysis.points()),
                    analysis.tags(), analysis.reasons(), analysis.classes(), ev, 1, analysis.points());
        }

        String tag = ua.trim().isEmpty() ? "js:empty-ua" : "js:non-browser-ua";
        tags.add(tag);
        reasons.add(ua.trim().isEmpty()
                ? "Request without a User-Agent header"
                : "Non-browser User-Agent that is not a recognized tool");
        if (!ua.trim().isEmpty()) classes.add("unknown");
        return new Signals.Finding(NAME, 40, tags, reasons, classes, evidence, 1, 40);
    }
}
