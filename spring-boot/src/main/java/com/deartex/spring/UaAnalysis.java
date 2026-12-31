package com.deartex.spring;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** UA parsing, tool classification and header-hygiene helpers (src/detectors/curl-js.js). */
public final class UaAnalysis {
    public record BrowserInfo(String ua, boolean isBrowser, String family, String browserName,
                              Integer major, Integer minor, String os, boolean isMobile, boolean isIos,
                              boolean isIosWebKit, boolean isWebView, boolean isDesktop,
                              boolean isChromium, boolean isHeadless, boolean supportsSecFetch,
                              boolean usesClientHints) {}

    public record ToolMatch(boolean isTool, String id, String label, String kind,
                            int points, List<String> classes) {
        public static final ToolMatch NONE = new ToolMatch(false, null, null, null, 0, List.of());
    }

    public record Clearance(boolean valid, boolean invalid, boolean hasToken, String reason) {}

    public record ToolPattern(String id, String label, String kind, int points,
                              List<String> classes, Pattern re) {}

    private static Pattern ci(String regex) {
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
    }

    public static final List<ToolPattern> TOOL_UA_PATTERNS = List.of(
            tool("sqlmap", "sqlmap", "scanner", 90, List.of("scanner"), "\\bsqlmap\\b"),
            tool("nuclei", "nuclei", "scanner", 88, List.of("scanner"), "\\bnuclei\\b"),
            tool("nikto", "Nikto", "scanner", 88, List.of("scanner"), "\\bnikto\\b"),
            tool("nmap", "Nmap", "scanner", 88, List.of("scanner"), "\\bnmap\\b"),
            tool("masscan", "masscan", "scanner", 90, List.of("scanner"), "\\bmasscan\\b"),
            tool("zgrab", "ZGrab", "scanner", 88, List.of("scanner"), "\\bzgrab\\b"),
            tool("ffuf", "ffuf", "scanner", 92, List.of("scanner"), "\\bffuf\\b"),
            tool("gobuster", "gobuster", "scanner", 90, List.of("scanner"), "\\bgobuster\\b"),
            tool("feroxbuster", "feroxbuster", "scanner", 90, List.of("scanner"), "\\bferoxbuster\\b"),
            tool("dirbuster", "DirBuster", "scanner", 88, List.of("scanner"), "\\bdirbuster\\b"),
            tool("dirb", "dirb", "scanner", 88, List.of("scanner"), "\\bdirb\\b"),
            tool("dirsearch", "dirsearch", "scanner", 88, List.of("scanner"), "\\bdirsearch\\b"),
            tool("wpscan", "WPScan", "scanner", 88, List.of("scanner"), "\\bwpscan\\b"),
            tool("whatweb", "WhatWeb", "scanner", 88, List.of("scanner"), "\\bwhatweb\\b"),
            tool("wapiti", "Wapiti", "scanner", 88, List.of("scanner"), "\\bwapiti\\b"),
            tool("acunetix", "Acunetix", "scanner", 88, List.of("scanner"), "\\bacunetix\\b"),
            tool("nessus", "Nessus", "scanner", 88, List.of("scanner"), "\\bnessus\\b"),
            tool("openvas", "OpenVAS", "scanner", 88, List.of("scanner"), "\\bopenvas\\b"),
            tool("burp", "Burp Suite", "scanner", 85, List.of("scanner"), "\\bburp\\b"),
            tool("zap", "OWASP ZAP", "scanner", 85, List.of("scanner"), "\\bzap\\b"),
            tool("katana", "katana", "scanner", 88, List.of("scanner"), "\\bkatana\\b"),
            tool("amass", "amass", "scanner", 85, List.of("scanner"), "\\bamass\\b"),
            tool("subfinder", "subfinder", "scanner", 85, List.of("scanner"), "\\bsubfinder\\b"),
            tool("gau", "gau", "scanner", 85, List.of("scanner"), "\\bgau\\b"),
            tool("dalfox", "dalfox", "scanner", 88, List.of("scanner"), "\\bdalfox\\b"),
            tool("bbot", "bbot", "scanner", 85, List.of("scanner"), "\\bbbot\\b"),
            tool("artex", "ARTEX agent", "scanner", 88, List.of("artex", "scanner"), "artex"),
            tool("norma", "ARTEX/Norma agent", "scanner", 88, List.of("artex", "scanner"), "\\bnorma(?:bot|agent)?\\b"),
            tool("libcurl", "libcurl", "tool", 68, List.of("curl"), "\\blibcurl\\b"),
            tool("curl", "curl", "tool", 70, List.of("curl"), "\\bcurl\\b"),
            tool("wget", "Wget", "tool", 68, List.of("curl"), "\\bwget\\b"),
            tool("httpie", "HTTPie", "tool", 70, List.of("curl"), "\\bhttpie\\b"),
            tool("python-requests", "python-requests", "library", 58, List.of("library"), "\\bpython-requests\\b"),
            tool("python-urllib", "python-urllib", "library", 58, List.of("library"), "\\bpython-urllib\\b"),
            tool("httpx", "httpx", "library", 58, List.of("library"), "\\b(?:python-)?httpx\\b"),
            tool("aiohttp", "aiohttp", "library", 58, List.of("library"), "\\baiohttp\\b"),
            tool("go-http-client", "Go-http-client", "library", 60, List.of("library"), "\\bgo-http-client\\b"),
            tool("node-fetch", "node-fetch", "library", 58, List.of("library"), "\\bnode-fetch\\b"),
            tool("undici", "undici", "library", 58, List.of("library"), "\\bundici\\b"),
            tool("node", "Node.js HTTP client", "library", 55, List.of("library"), "^node(?:\\.js)?(?:\\/[\\d.]+)?$"),
            tool("axios", "axios", "library", 58, List.of("library"), "\\baxios\\b"),
            tool("okhttp", "OkHttp", "library", 60, List.of("library"), "\\bokhttp\\b"),
            tool("java", "Java HTTP client", "library", 58, List.of("library"), "\\bjava\\b"),
            tool("apache-httpclient", "Apache HttpClient", "library", 58, List.of("library"), "apache-httpclient"),
            tool("reqwest", "reqwest", "library", 58, List.of("library"), "\\breqwest\\b"),
            tool("libwww-perl", "libwww-perl", "library", 62, List.of("library"), "\\blibwww-perl\\b"),
            tool("ruby", "Ruby HTTP client", "library", 60, List.of("library"), "\\bruby\\b"),
            tool("http-rb", "http.rb", "library", 58, List.of("library"), "\\bhttp\\.rb\\b"),
            tool("php", "PHP HTTP client", "library", 60, List.of("library"), "\\bphp\\b"),
            tool("guzzle", "Guzzle", "library", 58, List.of("library"), "\\bguzzle(?:http)?\\b"),
            tool("powershell", "PowerShell", "library", 66, List.of("library"), "powershell"),
            tool("winhttp", "WinHTTP", "library", 62, List.of("library"), "\\bwinhttp\\b"),
            tool("postmanruntime", "PostmanRuntime", "library", 62, List.of("library"), "\\bpostmanruntime\\b"),
            tool("insomnia", "Insomnia", "library", 60, List.of("library"), "\\binsomnia\\b"),
            tool("dart", "Dart HTTP client", "library", 58, List.of("library"), "\\bdart(?:\\/|:io\\b)"),
            tool("restsharp", "RestSharp", "library", 58, List.of("library"), "\\brestsharp\\b")
    );

    private static final Set<String> NO_TOKEN_REASONS = Set.of("no-token", "challenge-disabled", "allowlisted", "");

    private UaAnalysis() {}

    private static ToolPattern tool(String id, String label, String kind, int points, List<String> classes, String regex) {
        return new ToolPattern(id, label, kind, points, classes, ci(regex));
    }

    public static String asString(Object value) {
        return value == null ? "" : value instanceof String s ? s : String.valueOf(value);
    }

    public static ToolMatch classifyClientUserAgent(String ua) {
        if (ua == null || ua.isEmpty()) return ToolMatch.NONE;
        ToolPattern best = null;
        for (ToolPattern entry : TOOL_UA_PATTERNS) {
            if (entry.re().matcher(ua).find() && (best == null || entry.points() > best.points())) best = entry;
        }
        return best == null ? ToolMatch.NONE
                : new ToolMatch(true, best.id(), best.label(), best.kind(), best.points(), best.classes());
    }

    public static BrowserInfo analyzeUserAgent(String ua) {
        String s = ua == null ? "" : ua;
        boolean isBrowser = ci("mozilla\\/").matcher(s).find()
                || ci("applewebkit|gecko\\/|chrome\\/|chromium\\/|firefox\\/|safari\\/|headlesschrome|electron\\/").matcher(s).find();
        if (!isBrowser) {
            return new BrowserInfo(s, false, "unknown", "unknown", null, null, "unknown",
                    false, false, false, false, false, false, false, false, false);
        }

        String os = "unknown";
        boolean isMobile = false;
        boolean isIos = false;
        if (Pattern.compile("Windows Phone", Pattern.CASE_INSENSITIVE).matcher(s).find()) {
            os = "windows"; isMobile = true;
        } else if (ci("iPhone|iPad|iPod").matcher(s).find()) {
            os = "ios"; isIos = true; isMobile = true;
        } else if (ci("Android").matcher(s).find()) {
            os = "android"; isMobile = ci("\\bMobile\\b").matcher(s).find();
        } else if (ci("CrOS").matcher(s).find()) {
            os = "chromeos";
        } else if (ci("Windows NT|Win64|Win32|WOW64").matcher(s).find()) {
            os = "windows";
        } else if (ci("Macintosh|Mac OS X").matcher(s).find()) {
            os = "macos";
        } else if (ci("Linux|X11").matcher(s).find()) {
            os = "linux";
        }
        boolean isDesktop = !isMobile && List.of("windows", "macos", "linux", "chromeos").contains(os);

        Integer iosChrome = group1Int(ci("\\bCriOS\\/(\\d+)"), s);
        Integer iosFirefox = group1Int(ci("\\bFxiOS\\/(\\d+)"), s);
        Integer iosEdge = group1Int(ci("\\bEdgiOS\\/(\\d+)"), s);
        Integer iosOpera = group1Int(ci("\\bOPiOS\\/(\\d+)"), s);
        if (iosChrome != null || iosFirefox != null || iosEdge != null || iosOpera != null) {
            Integer major = firstNonNull(iosChrome, iosFirefox, iosEdge, iosOpera);
            String name = iosChrome != null ? "ios-chrome"
                    : iosFirefox != null ? "ios-firefox" : iosEdge != null ? "ios-edge" : "ios-opera";
            return new BrowserInfo(s, true, "safari", name, major, null, os, true, true,
                    true, false, false, false, false, false, false);
        }

        if (ci(";\\s*wv\\)").matcher(s).find() || ci("Version\\/[\\d.]+ Chrome\\/[\\d.]+ Mobile Safari").matcher(s).find()) {
            Integer major = group1Int(ci("Chrome\\/(\\d+)"), s);
            return new BrowserInfo(s, true, "chromium", "webview", major, null, os, isMobile, isIos,
                    false, true, false, true, false, false, false);
        }

        if (ci("MSIE |Trident\\/").matcher(s).find()) {
            Integer major = group1Int(ci("(?:MSIE |rv:)(\\d+)"), s);
            return new BrowserInfo(s, true, "legacy", "ie", major, null, os, isMobile, isIos,
                    false, false, false, false, false, false, false);
        }

        Matcher firefox = ci("\\bFirefox\\/(\\d+)(?:\\.(\\d+))?").matcher(s);
        if (firefox.find()) {
            int major = Integer.parseInt(firefox.group(1));
            Integer minor = firefox.group(2) == null ? null : Integer.parseInt(firefox.group(2));
            return new BrowserInfo(s, true, "firefox", "firefox", major, minor, os, isMobile, isIos,
                    false, false, isDesktop, false, false, major >= 90, false);
        }

        Integer edge = group1Int(ci("\\bEdg(?:A)?\\/(\\d+)"), s);
        boolean opera = ci("\\bOPR\\/(\\d+)").matcher(s).find();
        boolean samsung = ci("\\bSamsungBrowser\\/(\\d+(?:\\.\\d+)?)").matcher(s).find();
        Matcher chrome = ci("\\b(?:Headless)?Chrome\\/(\\d+)(?:\\.(\\d+))?").matcher(s);
        boolean hasChrome = chrome.find();
        Integer chromium = group1Int(ci("\\bChromium\\/(\\d+)"), s);
        boolean headless = ci("\\bHeadlessChrome\\/").matcher(s).find();
        if (hasChrome || chromium != null || edge != null || opera || samsung || headless) {
            Integer major = null;
            Integer minor = null;
            if (hasChrome) {
                major = Integer.parseInt(chrome.group(1));
                minor = chrome.group(2) == null ? null : Integer.parseInt(chrome.group(2));
            } else if (chromium != null) major = chromium;
            else if (edge != null) major = edge;
            String name = headless ? "headless" : edge != null ? "edge"
                    : opera ? "opera" : samsung ? "samsung" : "chrome";
            if (ci("\\bMobile\\b").matcher(s).find()) isMobile = true;
            isDesktop = !isMobile && List.of("windows", "macos", "linux", "chromeos").contains(os);
            boolean supports = major != null && major >= 80;
            boolean ch = major != null && major >= 90 && !"samsung".equals(name);
            return new BrowserInfo(s, true, "chromium", name, major, minor, os, isMobile, isIos,
                    false, false, isDesktop, true, headless, supports, ch);
        }

        Matcher safari = ci("\\bVersion\\/(\\d+)(?:\\.(\\d+))?").matcher(s);
        if (ci("\\bSafari\\/").matcher(s).find() || ci("AppleWebKit").matcher(s).find()) {
            if (safari.find()) {
                int major = Integer.parseInt(safari.group(1));
                Integer minor = safari.group(2) == null ? null : Integer.parseInt(safari.group(2));
                return new BrowserInfo(s, true, "safari", "safari", major, minor, os, isMobile, isIos,
                        false, false, isDesktop, false, false, major >= 17, false);
            }
        }
        return new BrowserInfo(s, true, "unknown", "unknown", null, null, os, isMobile, isIos,
                false, false, isDesktop, false, false, false, false);
    }

    private static Integer group1Int(Pattern p, String s) {
        Matcher m = p.matcher(s);
        return m.find() ? Integer.parseInt(m.group(1)) : null;
    }

    private static Integer firstNonNull(Integer... values) {
        for (Integer v : values) if (v != null) return v;
        return null;
    }

    public static List<Integer> parseChBrandVersions(String value) {
        List<Integer> out = new ArrayList<>();
        Matcher m = ci("v\\s*=\\s*\"(\\d+)(?:\\.\\d+)*\"").matcher(value == null ? "" : value);
        while (m.find()) out.add(Integer.parseInt(m.group(1)));
        return out;
    }

    public static String parseChPlatform(String value) {
        Matcher m = Pattern.compile("\"([^\"]+)\"").matcher(value == null ? "" : value);
        return m.find() ? m.group(1).trim() : "";
    }

    public static String platformOsName(String platform) {
        String p = platform == null ? "" : platform.trim().toLowerCase(Locale.ROOT);
        return switch (p) {
            case "windows" -> "windows";
            case "macos", "mac os x" -> "macos";
            case "linux" -> "linux";
            case "android" -> "android";
            case "ios" -> "ios";
            case "chrome os", "chromeos" -> "chromeos";
            default -> "";
        };
    }

    public static boolean isNavigationRequest(RequestProfile profile) {
        if (profile == null || !"GET".equals(profile.method)) return false;
        if (Utils.ASSET_EXT_RE.matcher(profile.path).find()) return false;
        if (!Utils.header(profile.headers, "x-requested-with").isEmpty()) return false;
        String mode = Utils.header(profile.headers, "sec-fetch-mode").trim().toLowerCase(Locale.ROOT);
        if (!mode.isEmpty() && !"navigate".equals(mode)) return false;
        String dest = Utils.header(profile.headers, "sec-fetch-dest").trim().toLowerCase(Locale.ROOT);
        return dest.isEmpty() || dest.equals("document") || dest.equals("iframe") || dest.equals("frame");
    }

    /** Accepts either a state object with a "clearance" map or a clearance map directly. */
    public static Clearance readClearance(Object stateOrClearance) {
        Object obj = stateOrClearance;
        if (stateOrClearance instanceof Map<?, ?> outer && outer.containsKey("clearance")) {
            obj = outer.get("clearance");
        }
        Map<String, Object> c = obj instanceof Map<?, ?> m ? castMap(m) : Map.of();
        if (c.isEmpty()) return new Clearance(false, false, false, "no-clearance");
        if (Boolean.TRUE.equals(c.get("valid"))) return new Clearance(true, false, true, "ok");
        String reason = asString(c.get("reason"));
        if (reason.length() > 60) reason = reason.substring(0, 60);
        boolean hasToken = !NO_TOKEN_REASONS.contains(reason);
        return new Clearance(false, hasToken, hasToken, reason.isEmpty() ? "invalid" : reason);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Map<?, ?> m) {
        return (Map<String, Object>) m;
    }

    public static boolean looksLikeHtmlRoute(RequestProfile profile) {
        if (!"GET".equals(profile.method)) return false;
        if (Utils.ASSET_EXT_RE.matcher(profile.path).find()) return false;
        if (Pattern.compile("^\\/(?:api|graphql|__deartex|\\.well-known)(?:\\/|$)", Pattern.CASE_INSENSITIVE)
                .matcher(profile.path).find()) return false;
        if (!Utils.header(profile.headers, "x-requested-with").isEmpty()) return false;
        String mode = Utils.header(profile.headers, "sec-fetch-mode").trim().toLowerCase(Locale.ROOT);
        if (!mode.isEmpty() && !"navigate".equals(mode)) return false;
        String dest = Utils.header(profile.headers, "sec-fetch-dest").trim().toLowerCase(Locale.ROOT);
        return dest.isEmpty() || dest.equals("document") || dest.equals("iframe") || dest.equals("frame");
    }

    /** Real browsers send 5 header families (src/detectors/webfetch.js). */
    public static int countBrowserHeaderSignals(Map<String, String> headers) {
        int count = 0;
        if (!Utils.header(headers, "accept-language").trim().isEmpty()) count++;
        if (!Utils.header(headers, "sec-ch-ua").trim().isEmpty()) count++;
        if (!Utils.header(headers, "upgrade-insecure-requests").trim().isEmpty()) count++;
        if (ci("\\btext\\/html\\b").matcher(Utils.header(headers, "accept")).find()) count++;
        for (String key : headers.keySet()) {
            if (key.toLowerCase(Locale.ROOT).startsWith("sec-fetch-")) {
                count++;
                break;
            }
        }
        return count;
    }
}
