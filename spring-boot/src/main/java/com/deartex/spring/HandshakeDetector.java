package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Feature 8 — TLS / HTTP/2 / header-order handshake analysis (src/detectors/handshake.js). */
public final class HandshakeDetector {
    public static final String NAME = "handshake";
    private static final int FALLBACK_FN_POINTS = 75;
    private static final Pattern LEGACY_TLS_RE = Pattern.compile(
            "^(?:sslv?[23]|tlsv?1(?:\\.0)?|tlsv?1\\.1)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHA_SUFFIX = Pattern.compile("(?:^|[-_])SHA$");
    private static final Pattern WEAK_TOKEN = Pattern.compile(
            "(?:^|[-_])(?:3DES|DES|DES40|RC4|RC2|NULL|ANON|ADH|AECDH|EXPORT|EXPORT40|EXPORT1024)(?:[-_]|$)");
    private static final Pattern JA4_RE = Pattern.compile("^t(13|12|11|10|s3)([di])(\\d{2})(\\d{2})([a-z0-9]{2})_");
    private static final Pattern IPV4_RE = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    public record UaInfo(String family, Integer major, boolean chromium, boolean modern, String h2Profile) {}
    public record Mismatch(String field, Object expected, Object actual) {}
    public record OrderIssue(String tag, String text) {}

    private HandshakeDetector() {}

    private static UaInfo makeUaInfo(String family, Integer major, boolean chromium, boolean webkitWrapper) {
        if (webkitWrapper) return new UaInfo(family, major, false, true, null);
        boolean modern = major == null ? (chromium || "firefox".equals(family)) : major >= 100;
        String h2Profile = null;
        if ("firefox".equals(family)) h2Profile = "firefox";
        else if (chromium && List.of("chrome", "edge", "opera").contains(family)) h2Profile = "chrome";
        return new UaInfo(family, major, chromium, modern, h2Profile);
    }

    public static UaInfo parseUa(String s) {
        if (s == null || s.isEmpty()) return null;
        Integer m;
        if ((m = group1("\\bEdgiOS/(\\d+)", s)) != null) return makeUaInfo("edge", m, false, true);
        if ((m = group1("\\b(?:Edg|EdgA)/(\\d+)", s)) != null) return makeUaInfo("edge", m, true, false);
        if ((m = group1("\\bEdge/(\\d+)", s)) != null) return makeUaInfo("edge", m, false, false);
        if ((m = group1("\\bOPR/(\\d+)", s)) != null) return makeUaInfo("opera", m, true, false);
        if (Pattern.compile("\\bOpera[ /]", Pattern.CASE_INSENSITIVE).matcher(s).find()) return makeUaInfo("opera", null, false, false);
        if ((m = group1("\\bCriOS/(\\d+)", s)) != null) return makeUaInfo("chrome", m, false, true);
        if ((m = group1("\\b(?:Chrome|Chromium)/(\\d+)", s)) != null) return makeUaInfo("chrome", m, true, false);
        if ((m = group1("\\bFxiOS/(\\d+)", s)) != null) return makeUaInfo("firefox", m, false, true);
        if ((m = group1("\\bFirefox/(\\d+)", s)) != null) return makeUaInfo("firefox", m, false, false);
        if (Pattern.compile("\\bSafari/", Pattern.CASE_INSENSITIVE).matcher(s).find()
                && (m = group1("\\bVersion/(\\d+)", s)) != null) return makeUaInfo("safari", m, false, false);
        return null;
    }

    private static Integer group1(String regex, String s) {
        Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(s);
        return m.find() ? Integer.parseInt(m.group(1)) : null;
    }

    private static String nonEmptyString(Object v) {
        return v instanceof String s && !s.trim().isEmpty() ? s.trim() : "";
    }

    private static String normalizeHostname(String host) {
        String h = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (h.isEmpty()) return "";
        if (h.startsWith("[")) {
            int end = h.indexOf(']');
            if (end != -1) h = h.substring(1, end);
        } else {
            int idx = h.lastIndexOf(':');
            if (idx != -1 && h.indexOf(':') == idx) h = h.substring(0, idx);
        }
        return h.replaceFirst("\\.$", "");
    }

    private static boolean isIpHost(String host) {
        return !host.isEmpty() && (IPV4_RE.matcher(host).matches() || host.contains(":"));
    }

    private static boolean isWeakCipher(String name) {
        String c = name.trim().toUpperCase(Locale.ROOT);
        if (c.isEmpty()) return false;
        if (c.contains("CCM")) return true;
        if (c.startsWith("TLS_RSA_WITH_")) return true;
        if (c.contains("CBC")) return true;
        if (SHA_SUFFIX.matcher(c).find()) return true;
        return WEAK_TOKEN.matcher(c).find();
    }

    private static Object smallValue(Object value) {
        if (value instanceof Number || value instanceof Boolean) return value;
        if (value == null) return null;
        return String.valueOf(value).substring(0, Math.min(40, String.valueOf(value).length()));
    }

    private static Object normalizeH2Value(String field, Object value) {
        if (value == null) return null;
        if (value instanceof Boolean b) return b ? 1 : 0;
        if ("enablePush".equals(field)) {
            Double n = toDouble(value);
            return n == null ? String.valueOf(value).substring(0, Math.min(40, String.valueOf(value).length()))
                    : (n == 0 ? 0 : 1);
        }
        Double n = toDouble(value);
        return n != null ? n : String.valueOf(value).substring(0, Math.min(40, String.valueOf(value).length()));
    }

    private static Double toDouble(Object value) {
        if (value instanceof Number n) return n.doubleValue();
        if (value instanceof String s) {
            try { return Double.parseDouble(s.trim()); } catch (NumberFormatException ignored) { return null; }
        }
        return null;
    }

    private static List<Mismatch> compareH2Settings(DeartexProperties.H2Profile expected, Map<String, Object> settings) {
        List<Mismatch> out = new ArrayList<>();
        if (expected == null || settings == null) return out;
        Map<String, Object> expMap = new LinkedHashMap<>();
        expMap.put("headerTableSize", expected.headerTableSize());
        expMap.put("enablePush", expected.enablePush());
        expMap.put("initialWindowSize", expected.initialWindowSize());
        expMap.put("maxFrameSize", expected.maxFrameSize());
        expMap.put("maxConcurrentStreams", expected.maxConcurrentStreams());
        expMap.put("maxHeaderListSize", expected.maxHeaderListSize());
        for (Map.Entry<String, Object> e : expMap.entrySet()) {
            Object expRaw = e.getValue();
            if (expRaw == null || !settings.containsKey(e.getKey())) continue;
            Object actRaw = settings.get(e.getKey());
            if (actRaw == null) continue;
            Object exp = normalizeH2Value(e.getKey(), expRaw);
            Object act = normalizeH2Value(e.getKey(), actRaw);
            if (!java.util.Objects.equals(exp, act)) {
                out.add(new Mismatch(e.getKey(), smallValue(expRaw), smallValue(actRaw)));
            }
        }
        return out;
    }

    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map<?, ?> m ? Utils.stringKeyMap(m) : Map.of();
    }

    public static Signals.Finding detect(RequestProfile p, DeartexProperties config, Map<String, Object> state) {
        List<String> tags = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        List<String> classes = new ArrayList<>(List.of("handshake"));
        Map<String, Object> evidence = new LinkedHashMap<>();
        DeartexProperties.Handshake hsCfg = config.detectors().handshake();
        if (Boolean.FALSE.equals(hsCfg.enabled())) {
            return new Signals.Finding(NAME, 0, tags, reasons, classes, evidence, 1, 0);
        }
        boolean clearanceValid = state != null && state.get("clearance") instanceof Map<?, ?> c
                && Boolean.TRUE.equals(c.get("valid"));

        Map<String, Object> hs = p.handshake == null ? Map.of() : p.handshake;
        Map<String, Object> tls = hs.get("tls") instanceof Map<?, ?> ? asMap(hs.get("tls")) : null;
        Map<String, Object> h2 = hs.get("h2") instanceof Map<?, ?> ? asMap(hs.get("h2")) : null;
        Map<String, Object> settings = h2 != null && h2.get("settings") instanceof Map<?, ?>
                ? asMap(h2.get("settings")) : null;
        UaInfo uaInfo = parseUa(p.userAgent);
        boolean browser = uaInfo != null;

        int[] points = {0};
        java.util.function.Consumer<String> addTag = t -> { if (t != null && !tags.contains(t)) tags.add(t); };
        java.util.function.Consumer<String> addClass = c -> { if (c != null && !classes.contains(c)) classes.add(c); };
        java.util.function.Consumer<String> addReason = r -> { if (r != null && !reasons.contains(r)) reasons.add(r); };

        // 1. Fingerprint database (always applied)
        DeartexProperties.FingerprintDb fpDb = hsCfg.fingerprintDb();
        String ja3Hash = nonEmptyString(hs.get("ja3Hash")).toLowerCase(Locale.ROOT);
        String ja4 = nonEmptyString(hs.get("ja4")).toLowerCase(Locale.ROOT);
        List<Map<String, Object>> fpEvidence = new ArrayList<>();
        if (!ja3Hash.isEmpty() && fpDb.ja3().containsKey(ja3Hash)) applyFp("ja3", fpDb.ja3().get(ja3Hash), points, addTag, addClass, addReason, fpEvidence);
        if (!ja4.isEmpty() && fpDb.ja4().containsKey(ja4)) applyFp("ja4", fpDb.ja4().get(ja4), points, addTag, addClass, addReason, fpEvidence);
        if (!fpEvidence.isEmpty()) evidence.put("fingerprintDb", fpEvidence);

        // 2. Legacy TLS protocol version
        String protocol = tls == null ? "" : nonEmptyString(tls.get("protocol"));
        if (protocol.isEmpty() && tls != null) protocol = nonEmptyString(tls.get("cipherVersion"));
        if (!protocol.isEmpty() && LEGACY_TLS_RE.matcher(protocol).matches()) {
            points[0] += 20;
            addTag.accept("tls:legacy");
            addClass.accept("tls-legacy");
            addReason.accept("Legacy TLS protocol " + protocol);
            evidence.put("tlsProtocol", protocol.substring(0, Math.min(24, protocol.length())));
        }

        if (!clearanceValid) {
            // 3. Cipher vs UA
            String cipherName = tls == null ? "" : nonEmptyString(tls.get("cipher"));
            if (!cipherName.isEmpty() && isWeakCipher(cipherName)) {
                points[0] += 25;
                addTag.accept("tls:cipher-mismatch");
                String shortCipher = cipherName.substring(0, Math.min(60, cipherName.length()));
                addReason.accept(browser
                        ? "Cipher " + shortCipher + " is inconsistent with a browser TLS stack"
                        : "Weak/legacy TLS cipher " + shortCipher);
                addClass.accept(browser ? "tls-cipher-mismatch" : "tls-weak-cipher");
                evidence.put("tlsCipher", cipherName.substring(0, Math.min(64, cipherName.length())));
            }

            // 4. SNI vs Host
            if (tls != null) {
                String hostName = normalizeHostname(p.host);
                if (!hostName.isEmpty() && !isIpHost(hostName)) {
                    String sni = tls.get("sni") instanceof String s
                            ? s.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$", "") : "";
                    if (!sni.isEmpty() && !sni.equals(hostName)) {
                        points[0] += browser ? 25 : 15;
                        addTag.accept("tls:sni-mismatch");
                        addClass.accept("tls-sni-mismatch");
                        addReason.accept("TLS SNI " + sni.substring(0, Math.min(80, sni.length()))
                                + " does not match Host " + hostName.substring(0, Math.min(80, hostName.length())));
                        evidence.put("sni", Map.of("expected", hostName.substring(0, Math.min(120, hostName.length())),
                                "actual", sni.substring(0, Math.min(120, sni.length()))));
                    } else if (sni.isEmpty()) {
                        points[0] += 15;
                        addTag.accept("tls:sni-missing");
                        addClass.accept("tls-sni-mismatch");
                        addReason.accept("TLS connection for hostname " + hostName.substring(0, Math.min(80, hostName.length()))
                                + " without SNI");
                        Map<String, Object> sniEvidence = new LinkedHashMap<>();
                        sniEvidence.put("expected", hostName.substring(0, Math.min(120, hostName.length())));
                        sniEvidence.put("actual", null);
                        evidence.put("sni", sniEvidence);
                    }
                }
            }

            if (browser) {
                String family = uaInfo.family();
                // 5. ALPN
                if (tls != null) {
                    String alpn = nonEmptyString(tls.get("alpn")).toLowerCase(Locale.ROOT);
                    if (alpn.isEmpty()) {
                        points[0] += 12;
                        addTag.accept("tls:alpn-missing");
                        addClass.accept("tls-alpn-mismatch");
                        addReason.accept("Browser UA but no ALPN was negotiated");
                        evidence.put("alpn", null);
                    } else if (!alpn.equals("h2") && !alpn.equals("http/1.1")) {
                        points[0] += 15;
                        addTag.accept("tls:alpn-unexpected");
                        addClass.accept("tls-alpn-mismatch");
                        addReason.accept("Unexpected ALPN " + alpn.substring(0, Math.min(32, alpn.length()))
                                + " for a browser UA");
                        evidence.put("alpn", alpn.substring(0, Math.min(40, alpn.length())));
                    }
                }

                // 6. HTTP/2 SETTINGS
                if (settings != null && uaInfo.h2Profile() != null) {
                    DeartexProperties.H2Profile expected = "firefox".equals(uaInfo.h2Profile())
                            ? hsCfg.h2Profiles().firefox() : hsCfg.h2Profiles().chrome();
                    List<Mismatch> mismatches = compareH2Settings(expected, settings);
                    if (!mismatches.isEmpty()) {
                        points[0] += mismatches.size() == 1 ? 30 : 35;
                        addTag.accept("h2:settings-mismatch");
                        addClass.accept("h2-nonbrowser");
                        addReason.accept("HTTP/2 SETTINGS differ from the " + uaInfo.h2Profile()
                                + " profile in " + mismatches.size() + " field(s)");
                        evidence.put("h2", Map.of("profile", uaInfo.h2Profile(), "mismatches", mismatches));
                    }
                }

                // 7. HTTP/1.1 header order
                String httpVersion = nonEmptyString(p.httpVersion).isEmpty() ? "1.1" : p.httpVersion.trim();
                if ("1.1".equals(httpVersion) || "1.0".equals(httpVersion)) {
                    List<String> order = new ArrayList<>();
                    if (!p.headerOrder.isEmpty()) {
                        for (String n : p.headerOrder) order.add(n.toLowerCase(Locale.ROOT));
                    } else {
                        for (String n : p.headers.keySet()) order.add(n.toLowerCase(Locale.ROOT));
                    }
                    if (!order.isEmpty()) {
                        Map<String, Integer> index = new LinkedHashMap<>();
                        for (int i = 0; i < order.size(); i++) index.putIfAbsent(order.get(i), i);
                        Integer iUA = index.get("user-agent"), iHost = index.get("host"),
                                iAE = index.get("accept-encoding"), iCH = index.get("sec-ch-ua");
                        List<OrderIssue> issues = new ArrayList<>();
                        if (iUA != null && iHost != null && iUA < iHost) {
                            issues.add(new OrderIssue("header-order:user-agent-before-host", "user-agent header sent before host"));
                        }
                        if (iAE != null && iUA != null && iAE < iUA) {
                            issues.add(new OrderIssue("header-order:accept-encoding-before-user-agent", "accept-encoding header sent before user-agent"));
                        }
                        if (uaInfo.chromium() && iCH != null && iUA != null && iCH > iUA) {
                            issues.add(new OrderIssue("header-order:sec-ch-ua-after-user-agent", "sec-ch-ua sent after user-agent (non-Chromium order)"));
                        }
                        if (!issues.isEmpty()) {
                            points[0] += 15 * issues.size();
                            addTag.accept("header-order:non-browser");
                            for (OrderIssue issue : issues) {
                                addTag.accept(issue.tag());
                                addReason.accept("Non-browser header order: " + issue.text());
                            }
                            List<String> head = order.subList(0, Math.min(12, order.size()));
                            evidence.put("headerOrder", head);
                            evidence.put("order", head);
                        }
                    }
                }

                // 8. JA4 heuristics
                if (!ja4.isEmpty()) {
                    Matcher m = JA4_RE.matcher(ja4);
                    if (m.find()) {
                        boolean modernFamilies = List.of("chrome", "edge", "opera", "firefox").contains(family);
                        if (!"13".equals(m.group(1)) && modernFamilies && uaInfo.modern()) {
                            points[0] += 20;
                            addTag.accept("ja4:version-mismatch");
                            addClass.accept("ja4-mismatch");
                            addReason.accept("JA4 shows TLS " + m.group(1) + " for a modern " + family + " UA");
                            evidence.put("ja4", Map.of("value", ja4.substring(0, Math.min(64, ja4.length())), "version", m.group(1)));
                        }
                        if ("00".equals(m.group(5)) && ("headers".equals(hs.get("source")) || "option".equals(hs.get("source")))) {
                            points[0] += 15;
                            addTag.accept("ja4:alpn-missing");
                            addClass.accept("ja4-mismatch");
                            addReason.accept("JA4 shows no ALPN for a browser UA");
                            if (!evidence.containsKey("ja4")) {
                                evidence.put("ja4", Map.of("value", ja4.substring(0, Math.min(64, ja4.length())), "alpn", "00"));
                            }
                        }
                    }
                }
            } else if (settings != null) {
                Map<String, DeartexProperties.H2Profile> profiles = Map.of(
                        "chrome", hsCfg.h2Profiles().chrome(), "firefox", hsCfg.h2Profiles().firefox());
                String bestName = null;
                List<Mismatch> best = null;
                for (Map.Entry<String, DeartexProperties.H2Profile> e : profiles.entrySet()) {
                    List<Mismatch> mismatches = compareH2Settings(e.getValue(), settings);
                    if (mismatches.isEmpty()) { bestName = e.getKey(); best = mismatches; break; }
                    if (best == null || mismatches.size() < best.size()) { bestName = e.getKey(); best = mismatches; }
                }
                if (best != null && !best.isEmpty()) {
                    points[0] += best.size() == 1 ? 30 : 35;
                    addTag.accept("h2:settings-mismatch");
                    addClass.accept("h2-nonbrowser");
                    addReason.accept("HTTP/2 SETTINGS match no browser profile (closest " + bestName
                            + ": " + best.size() + " field(s) differ)");
                    evidence.put("h2", Map.of("profile", bestName, "mismatches", best));
                }
            }
        }

        int total = Math.max(0, Math.min(100, points[0]));
        return new Signals.Finding(NAME, total, tags, reasons, classes, evidence, 1, total);
    }

    private static void applyFp(String kind, DeartexProperties.FpEntry entry, int[] points,
                                java.util.function.Consumer<String> addTag,
                                java.util.function.Consumer<String> addClass,
                                java.util.function.Consumer<String> addReason,
                                List<Map<String, Object>> fpEvidence) {
        int pts = entry == null || entry.points() == null ? FALLBACK_FN_POINTS
                : Math.max(0, Math.min(100, entry.points()));
        String label = entry != null && entry.label() != null && !entry.label().trim().isEmpty()
                ? entry.label().trim().substring(0, Math.min(48, entry.label().trim().length())) : "known";
        points[0] += pts;
        addTag.accept(kind + ":" + label);
        addClass.accept("fingerprinted");
        if (entry != null) {
            for (String cls : entry.classes()) {
                if (cls != null && !cls.trim().isEmpty()) addClass.accept(cls.trim().substring(0, Math.min(32, cls.trim().length())));
            }
        }
        addReason.accept("Known " + kind.toUpperCase(Locale.ROOT) + " fingerprint: " + label);
        fpEvidence.add(Map.of("kind", kind, "label", label, "points", pts));
    }
}
