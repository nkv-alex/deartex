package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Feature 4 — browser analysis and browser-signal scoring (src/detectors/browser.js). */
public final class BrowserDetector {
    public static final String NAME = "browser";

    private static final Pattern HEADLESS_UA_RE = Pattern.compile(
            "\\b(?:HeadlessChrome|Headless|PhantomJS|SlimerJS|HtmlUnit|Puppeteer|Playwright|Selenium|WebDriver|webdriverio|Cypress|Nightmare|jsdom|happy-dom)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern HEADLESS_CH_BRAND_RE = Pattern.compile("\\bHeadlessChrome\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ELECTRON_UA_RE = Pattern.compile("\\bElectron\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern SOFTWARE_GL_RE = Pattern.compile(
            "swiftshader|llvmpipe|softpipe|software|swangle|basic render driver|mesa offscreen",
            Pattern.CASE_INSENSITIVE);
    private static final List<String> AUTOMATION_HEADERS = List.of(
            "x-puppeteer", "x-playwright", "x-automation", "x-webdriver", "x-selenium", "x-cdp");

    public record SignalsResult(double points, List<String> tags, List<String> reasons, boolean flagged) {}

    private BrowserDetector() {}

    public static Signals.Finding detect(RequestProfile p, DeartexProperties config, Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        List<String> classes = new ArrayList<>();
        Map<String, Object> evidence = new LinkedHashMap<>();
        String ua = p.userAgent;
        if (!ua.isEmpty()) evidence.put("ua", ua.substring(0, Math.min(200, ua.length())));

        UaAnalysis.BrowserInfo browser = UaAnalysis.analyzeUserAgent(ua);
        UaAnalysis.Clearance clearance = UaAnalysis.readClearance(state);
        int[] points = {0};
        java.util.Set<String> seenTags = new java.util.LinkedHashSet<>();
        java.util.Set<String> seenClasses = new java.util.LinkedHashSet<>();

        // local helper with mutable captures
        class Add {
            void apply(int pts, List<String> ts, String reason, List<String> cs) {
                points[0] += pts;
                for (String t : ts) if (t != null && seenTags.add(t)) tags.add(t);
                if (reason != null && !reason.isEmpty()) reasons.add(reason);
                if (cs != null) for (String c : cs) if (seenClasses.add(c)) classes.add(c);
            }
        }
        Add add = new Add();

        if (browser.isBrowser()) {
            if (seenClasses.add("browser")) classes.add("browser");
            evidence.put("browser", browser.browserName());
            if (browser.major() != null) evidence.put("major", browser.major());
            if (!"unknown".equals(browser.os())) evidence.put("os", browser.os());
        }

        if (!ua.isEmpty()) {
            Matcher marker = HEADLESS_UA_RE.matcher(ua);
            if (marker.find()) {
                String token = marker.group();
                evidence.put("uaMarker", token.substring(0, Math.min(40, token.length())));
                add.apply(70, List.of("ua:headless", "class:headless"),
                        "Headless/automation User-Agent marker \"" + token + "\"", List.of("headless"));
            }
            if (ELECTRON_UA_RE.matcher(ua).find()) {
                evidence.put("uaElectron", true);
                add.apply(30, List.of("ua:electron"), "Electron User-Agent", List.of("automation"));
            }
        }

        String chUa = Utils.header(p.headers, "sec-ch-ua");
        if (!chUa.isEmpty() && HEADLESS_CH_BRAND_RE.matcher(chUa).find()) {
            add.apply(70, List.of("ch:headless", "class:headless"),
                    "sec-ch-ua advertises HeadlessChrome", List.of("headless"));
        }
        if (!chUa.isEmpty() && browser.isChromium() && browser.major() != null) {
            List<Integer> versions = UaAnalysis.parseChBrandVersions(chUa);
            if (versions.isEmpty() || !versions.contains(browser.major())) {
                add.apply(25, List.of("ch:version-mismatch"),
                        "sec-ch-ua versions [" + versions + "] do not match UA major " + browser.major(), List.of());
            }
        }

        boolean secure = p.isTls || "https".equals(p.proto);
        if (browser.usesClientHints() && browser.major() != null && browser.major() >= 90 && secure && chUa.trim().isEmpty()) {
            add.apply(20, List.of("browser:missing-ch"),
                    "Chromium User-Agent on TLS without sec-ch-ua client hints", List.of());
        }
        if (browser.usesClientHints() && browser.major() != null && browser.major() >= 90 && !chUa.trim().isEmpty()) {
            String chPlatform = UaAnalysis.parseChPlatform(Utils.header(p.headers, "sec-ch-ua-platform"));
            if (!chPlatform.isEmpty() && !"unknown".equals(browser.os())) {
                String mapped = UaAnalysis.platformOsName(chPlatform);
                if (!mapped.isEmpty() && !mapped.equals(browser.os())) {
                    add.apply(20, List.of("ch:platform-mismatch"),
                            "sec-ch-ua-platform \"" + chPlatform + "\" does not match UA OS " + browser.os(), List.of());
                }
            }
            String chMobile = Utils.header(p.headers, "sec-ch-ua-mobile").trim();
            if ("?0".equals(chMobile) && browser.isMobile()) {
                add.apply(15, List.of("ch:mobile-mismatch"), "sec-ch-ua-mobile \"?0\" on a mobile User-Agent", List.of());
            } else if ("?1".equals(chMobile) && !browser.isMobile()) {
                add.apply(15, List.of("ch:mobile-mismatch"), "sec-ch-ua-mobile \"?1\" on a desktop User-Agent", List.of());
            }
        }

        boolean hasAnySecFetch = p.headers.keySet().stream().anyMatch(k -> k.startsWith("sec-fetch-"));
        if (browser.isBrowser() && browser.supportsSecFetch() && !clearance.valid()
                && !hasAnySecFetch && UaAnalysis.isNavigationRequest(p)) {
            add.apply(10, List.of("browser:no-sec-fetch"), "Browser navigation without Sec-Fetch-* headers", List.of());
        }
        if (browser.isBrowser() && !clearance.valid()) {
            add.apply(8, List.of("browser:unverified"),
                    "Browser User-Agent without a valid JS-challenge clearance", List.of());
        }
        if (clearance.invalid()) evidence.put("clearance", clearance.reason());

        List<String> automationHeaders = new ArrayList<>();
        for (String name : AUTOMATION_HEADERS) if (Utils.hasHeader(p.headers, name)) automationHeaders.add(name);
        if (!automationHeaders.isEmpty()) {
            evidence.put("automationHeaders", automationHeaders);
            add.apply(50, List.of("header:automation", "class:automation"),
                    "Automation header present: " + String.join(", ", automationHeaders), List.of("automation"));
        }

        int total = Math.min(100, points[0]);
        return new Signals.Finding(NAME, total, tags, reasons, classes, evidence, 1, total);
    }

    private static boolean platformMatchesOs(String platform, String os) {
        String value = platform == null ? "" : platform.trim();
        if (value.isEmpty()) return true;
        return switch (os) {
            case "windows" -> value.toLowerCase(Locale.ROOT).startsWith("win");
            case "macos" -> value.toLowerCase(Locale.ROOT).startsWith("mac");
            case "linux" -> value.toLowerCase(Locale.ROOT).startsWith("linux") || value.toLowerCase(Locale.ROOT).startsWith("x11");
            case "chromeos" -> value.toLowerCase(Locale.ROOT).startsWith("linux") || value.toLowerCase(Locale.ROOT).startsWith("cros");
            default -> true;
        };
    }

    private static Double num(Object value) {
        return value instanceof Number n && Double.isFinite(n.doubleValue()) ? n.doubleValue() : null;
    }

    private static String str(Object value) {
        return value instanceof String s ? s : "";
    }

    private static boolean matches(Object value, Pattern pattern) {
        return value instanceof String s && pattern.matcher(s).find();
    }

    public static SignalsResult evaluateBrowserSignals(Map<String, Object> signals,
                                                        RequestProfile profile, DeartexProperties config) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        if (signals == null) return new SignalsResult(0, tags, reasons, false);
        int threshold = config == null ? 40 : config.detectors().browser().flagThreshold();
        UaAnalysis.BrowserInfo info = UaAnalysis.analyzeUserAgent(profile.userAgent);
        boolean desktopChromium = info.isChromium() && info.isDesktop() && !info.isMobile()
                && !info.isIosWebKit() && !info.isWebView();
        boolean desktopBrowser = info.isBrowser() && info.isDesktop() && !info.isMobile();

        double[] points = {0};
        class Add {
            void apply(double pts, String tag, String reason) {
                points[0] += pts;
                if (!tags.contains(tag)) tags.add(tag);
                reasons.add(reason);
            }
        }
        Add add = new Add();

        DeartexProperties.Privacy privacy = config == null ? DeartexProperties.defaults().privacy() : config.privacy();
        boolean hasConsent = "granted".equals(profile.cookies.get(privacy.consentCookie()));
        boolean gpc = Boolean.TRUE.equals(privacy.respectGpc())
                && ("1".equals(Utils.header(profile.headers, "sec-gpc").trim())
                    || "1".equals(Utils.header(profile.headers, "dnt").trim()));
        boolean minimize = Boolean.TRUE.equals(privacy.enabled()) && Boolean.TRUE.equals(privacy.minimizeFingerprinting());
        if ((minimize && !hasConsent) || gpc) {
            if (Boolean.TRUE.equals(signals.get("webdriver"))) add.apply(70, "signal:webdriver", "navigator.webdriver is true");
            if (num(signals.get("languages")) != null && num(signals.get("languages")) == 0) {
                add.apply(20, "signal:no-languages", "navigator.languages is empty");
            }
            double p = Math.min(100, Math.round(points[0] * 100.0) / 100.0);
            return new SignalsResult(p, tags, reasons, p >= threshold);
        }

        if (Boolean.TRUE.equals(signals.get("webdriver"))) add.apply(70, "signal:webdriver", "navigator.webdriver is true");
        if (signals.get("brands") instanceof List<?> brands && brands.stream().anyMatch(b -> matches(b, Pattern.compile("headless", Pattern.CASE_INSENSITIVE)))) {
            add.apply(70, "signal:headless-brands", "navigator.userAgentData.brands advertises HeadlessChrome");
        }
        if (desktopChromium) {
            if (Boolean.FALSE.equals(signals.get("hasChrome"))) {
                add.apply(20, "signal:no-window-chrome", "Chromium UA but window.chrome is missing");
            }
            Double plugins = num(signals.get("plugins"));
            if (plugins != null && plugins == 0) {
                add.apply(20, "signal:no-plugins", "Chromium desktop with navigator.plugins.length === 0");
            }
        }
        Double languages = num(signals.get("languages"));
        if (languages != null && languages == 0) add.apply(20, "signal:no-languages", "navigator.languages is empty");

        Double outerWidth = num(signals.get("outerWidth"));
        Double outerHeight = num(signals.get("outerHeight"));
        Double innerWidth = num(signals.get("innerWidth"));
        Double innerHeight = num(signals.get("innerHeight"));
        Double screenWidth = num(signals.get("screenWidth"));
        if ((outerWidth != null && outerWidth == 0) || (outerHeight != null && outerHeight == 0)
                || (screenWidth != null && screenWidth == 0)) {
            add.apply(30, "signal:zero-viewport", "Zero-width/height outer window or screen");
        }
        if (Boolean.TRUE.equals(signals.get("outerEqualsInner")) && innerWidth != null && innerHeight != null
                && innerWidth > 0 && innerHeight > 0) {
            add.apply(15, "signal:outer-equals-inner", "outerWidth/outerHeight equal innerWidth/innerHeight (no browser chrome)");
        }

        String renderer = str(signals.get("webglRenderer")).trim();
        if (!renderer.isEmpty()) {
            if (SOFTWARE_GL_RE.matcher(renderer).find()) {
                add.apply(25, "signal:software-webgl", "Software WebGL renderer: " + renderer.substring(0, Math.min(80, renderer.length())));
            }
        } else {
            add.apply(10, "signal:no-webgl", "WebGL renderer unavailable");
        }

        String platform = str(signals.get("platform")).trim();
        if (desktopBrowser && !"unknown".equals(info.os())) {
            if (platform.isEmpty()) {
                add.apply(10, "signal:no-platform", "navigator.platform missing on a desktop browser UA");
            } else if (!platformMatchesOs(platform, info.os())) {
                add.apply(20, "signal:platform-mismatch",
                        "navigator.platform \"" + platform.substring(0, Math.min(40, platform.length()))
                                + "\" does not match UA OS " + info.os());
            }
        }

        Double touchPoints = num(signals.get("touchPoints"));
        if (touchPoints != null) {
            if (info.isBrowser() && info.isMobile()) {
                if (touchPoints == 0) add.apply(15, "signal:no-touch-mobile", "Mobile User-Agent with maxTouchPoints === 0");
            } else if (info.isBrowser() && desktopBrowser && touchPoints > 0) {
                add.apply(15, "signal:touch-desktop", "Desktop non-touch User-Agent with maxTouchPoints > 0");
            }
        }

        if ("denied".equals(signals.get("notificationPermission"))) {
            add.apply(10, "signal:notification-denied", "Notification.permission is denied");
        }
        Double dwellMs = num(signals.get("dwellMs"));
        if (Boolean.FALSE.equals(signals.get("pointerMoved")) && dwellMs != null && dwellMs >= 1500) {
            add.apply(10, "signal:no-pointer", "No pointer movement after more than 1.5s on page");
        }
        if (num(signals.get("hardwareConcurrency")) != null && num(signals.get("hardwareConcurrency")) == 0) {
            add.apply(8, "signal:no-hardware-concurrency", "navigator.hardwareConcurrency === 0");
        }
        if (str(signals.get("timezone")).trim().isEmpty()) add.apply(5, "signal:no-timezone", "Timezone missing");

        if (info.isBrowser()) {
            if (Boolean.TRUE.equals(signals.get("mobile")) && !info.isMobile()) {
                add.apply(15, "signal:mobile-mismatch", "UA-CH mobile=true on a desktop User-Agent");
            } else if (Boolean.FALSE.equals(signals.get("mobile")) && info.isMobile()) {
                add.apply(15, "signal:mobile-mismatch", "UA-CH mobile=false on a mobile User-Agent");
            }
        }
        if (info.isChromium() && info.major() != null && signals.get("brandVersions") instanceof List<?> list) {
            List<Integer> versions = new ArrayList<>();
            for (Object v : list) if (v instanceof Number n) versions.add(n.intValue());
            if (!versions.isEmpty() && !versions.contains(info.major())) {
                add.apply(20, "signal:brand-version-mismatch",
                        "brandVersions [" + versions + "] do not include UA major " + info.major());
            }
        }

        double total = Math.min(100, Math.round(points[0] * 100.0) / 100.0);
        return new SignalsResult(total, tags, reasons, total >= threshold);
    }
}
