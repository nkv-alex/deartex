package com.deartex.spring;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Verified search crawler CIDR lists, rDNS verification and cache (src/seo.js). */
public final class Seo {
    public record Crawler(String name, List<String> cidrs, List<Pattern> uaPatterns, List<String> dnsSuffixes) {}
    public record Result(boolean verified, String crawler, String method, String range, String ptr) {}

    private static final Pattern GOOGLEBOT_UA = Pattern.compile("\\bGooglebot(?:-[A-Za-z]+)?\\b|\\bGoogle-InspectionTool\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern BINGBOT_UA = Pattern.compile("\\bbingbot\\b", Pattern.CASE_INSENSITIVE);

    public static final List<Crawler> VERIFIED_CRAWLERS = List.of(
            new Crawler("googlebot", List.of(
                    "34.22.85.0/27", "34.64.82.64/28", "34.65.242.112/28", "34.80.50.80/28",
                    "34.88.194.0/28", "34.89.10.80/28", "34.89.198.80/28", "34.96.162.48/28",
                    "34.100.182.96/28", "34.101.50.144/28", "34.118.66.0/28", "34.118.254.0/28",
                    "34.126.178.96/28", "34.146.150.144/28", "34.147.110.144/28", "34.151.74.144/28",
                    "34.152.50.64/28", "34.154.114.144/28", "34.155.98.32/28", "34.165.18.176/28",
                    "34.175.160.64/28", "34.176.130.16/28", "35.247.243.240/28",
                    "66.249.64.0/23", "66.249.66.0/24", "66.249.67.0/26", "66.249.67.64/27",
                    "66.249.68.0/22", "66.249.72.0/22", "66.249.76.0/23", "66.249.78.0/24",
                    "66.249.79.0/26", "66.249.79.64/27", "66.249.79.128/25",
                    "192.178.4.0/24", "192.178.5.0/27", "192.178.6.0/23",
                    "2001:4860:4801:2::/64", "2001:4860:4801:c::/64", "2001:4860:4801:f::/64",
                    "2001:4860:4801:10::/60", "2001:4860:4801:20::/59", "2001:4860:4801:40::/61",
                    "2001:4860:4801:48::/62", "2001:4860:4801:4c::/63", "2001:4860:4801:4e::/64",
                    "2001:4860:4801:50::/61", "2001:4860:4801:58::/63", "2001:4860:4801:60::/59",
                    "2001:4860:4801:80::/61", "2001:4860:4801:88::/64", "2001:4860:4801:90::/61",
                    "2001:4860:4801:a0::/61", "2001:4860:4801:a8::/62", "2001:4860:4801:ac::/63",
                    "2001:4860:4801:ae::/64", "2001:4860:4801:b0::/62", "2001:4860:4801:b4::/63",
                    "2001:4860:4801:b6::/64"),
                    List.of(GOOGLEBOT_UA), List.of("googlebot.com", "google.com")),
            new Crawler("bingbot", List.of(
                    "157.55.39.0/24", "207.46.13.0/24", "40.77.167.0/24", "13.66.139.0/24",
                    "13.66.144.0/24", "52.167.144.0/24", "13.67.10.16/28", "13.69.66.240/28",
                    "13.71.172.224/28", "139.217.52.0/28", "52.130.224.112/28", "191.233.204.224/28",
                    "20.36.108.32/28", "20.43.120.16/28", "40.79.131.208/28", "40.79.186.176/28",
                    "52.231.148.0/28", "20.79.107.240/28", "51.105.67.0/28", "20.125.163.80/28",
                    "40.77.188.0/22", "65.55.210.0/24", "199.30.24.0/23", "40.77.202.0/24",
                    "40.77.139.0/25", "20.74.197.0/28", "20.15.133.160/27", "40.77.177.0/24",
                    "40.77.178.0/23"),
                    List.of(BINGBOT_UA), List.of("search.msn.com"))
    );

    private Seo() {}

    /** Parse an IPv4 or IPv6 address into an unsigned integer. */
    public static BigInteger ipNumber(String ip) {
        if (ip == null || ip.isBlank()) return null;
        try {
            InetAddress addr = InetAddress.getByName(ip);
            byte[] bytes = addr.getAddress();
            if (bytes.length != 4 && bytes.length != 16) return null;
            return new BigInteger(1, bytes);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    public static boolean cidrContains(String ip, String cidr) {
        if (cidr == null || cidr.isBlank()) return false;
        int slash = cidr.indexOf('/');
        String rawBase = slash < 0 ? cidr : cidr.substring(0, slash);
        String rawBits = slash < 0 ? null : cidr.substring(slash + 1);
        String candidate = Utils.normalizeIp(ip);
        String base = Utils.normalizeIp(rawBase);
        BigInteger candidateNum = ipNumber(candidate);
        BigInteger baseNum = ipNumber(base);
        if (candidateNum == null || baseNum == null) return false;
        int width = candidate.contains(":") ? 128 : 32;
        if (base.contains(":") != candidate.contains(":")) return false;
        int bits;
        try {
            bits = rawBits == null ? width : Integer.parseInt(rawBits);
        } catch (NumberFormatException e) {
            return false;
        }
        if (bits < 0 || bits > width) return false;
        BigInteger mask = bits == 0 ? BigInteger.ZERO
                : BigInteger.ONE.shiftLeft(width).subtract(BigInteger.ONE)
                        .shiftLeft(width - bits);
        return candidateNum.and(mask).equals(baseNum.and(mask));
    }

    public static Crawler matchesCrawlerUserAgent(String ua) {
        String value = ua == null ? "" : ua;
        for (Crawler crawler : VERIFIED_CRAWLERS) {
            for (Pattern p : crawler.uaPatterns) {
                if (p.matcher(value).find()) return crawler;
            }
        }
        return null;
    }

    public static Result verifyCrawlerSync(RequestProfile profile, DeartexProperties.Seo cfg) {
        for (String cidr : cfg.extraCidrs()) {
            if (cidrContains(profile.ip, cidr)) return new Result(true, "custom", "cidr", cidr, null);
        }
        Crawler uaCrawler = matchesCrawlerUserAgent(profile.userAgent);
        if (uaCrawler == null) return new Result(false, null, null, null, null);
        for (String cidr : uaCrawler.cidrs()) {
            if (cidrContains(profile.ip, cidr)) return new Result(true, uaCrawler.name(), "cidr", cidr, null);
        }
        return new Result(false, null, null, null, null);
    }

    private static boolean matchesSuffix(String host, String suffix) {
        String name = host == null ? "" : host.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$", "");
        String allowed = suffix == null ? "" : suffix.trim().toLowerCase(Locale.ROOT).replaceFirst("^\\.", "").replaceFirst("\\.$", "");
        return !allowed.isEmpty() && (name.equals(allowed) || name.endsWith("." + allowed));
    }

    private static final ExecutorService DNS_EXECUTOR = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "deartex-dns");
        t.setDaemon(true);
        return t;
    });

    /** Reverse DNS + forward confirmation, bounded by dnsTimeoutMs. */
    public static Result verifyCrawlerDns(RequestProfile profile, DeartexProperties.Seo cfg) {
        Crawler crawler = matchesCrawlerUserAgent(profile.userAgent);
        String candidate = Utils.normalizeIp(profile.ip);
        if (crawler == null || ipNumber(candidate) == null) return new Result(false, null, null, null, null);
        List<String> suffixes = new ArrayList<>(crawler.dnsSuffixes());
        suffixes.addAll(cfg.extraDomains());
        long timeoutMs = cfg.dnsTimeoutMs();
        try {
            String ptr = CompletableFuture.supplyAsync(() -> {
                try {
                    return InetAddress.getByName(candidate).getCanonicalHostName();
                } catch (Exception e) {
                    return "";
                }
            }, DNS_EXECUTOR).get(timeoutMs, TimeUnit.MILLISECONDS);
            if (!suffixes.stream().anyMatch(s -> matchesSuffix(ptr, s))) {
                return new Result(false, null, null, null, null);
            }
            String host = ptr.replaceFirst("\\.$", "");
            String[] forward = CompletableFuture.supplyAsync(() -> {
                try {
                    InetAddress[] addresses = InetAddress.getAllByName(host);
                    String[] out = new String[addresses.length];
                    for (int i = 0; i < addresses.length; i++) out[i] = Utils.normalizeIp(addresses[i].getHostAddress());
                    return out;
                } catch (Exception e) {
                    return new String[0];
                }
            }, DNS_EXECUTOR).get(timeoutMs, TimeUnit.MILLISECONDS);
            for (String resolved : forward) {
                if (candidate.equals(resolved)) {
                    return new Result(true, crawler.name(), "rdns+forward", null, host);
                }
            }
        } catch (Exception ignored) {
            // DNS errors / timeouts are treated as unverified
        }
        return new Result(false, null, null, null, null);
    }

    /** Bounded TTL cache of crawler verification results (positive and negative). */
    public static final class CrawlerCache {
        private record Entry(Result value, long expiresAt) {}
        private final Map<String, Entry> entries = new ConcurrentHashMap<>();
        private final long positiveTtl;
        private final long negativeTtl;
        private static final int MAX_ENTRIES = 5000;

        public CrawlerCache(long positiveTtl, long negativeTtl) {
            this.positiveTtl = Math.max(0, positiveTtl);
            this.negativeTtl = Math.max(0, negativeTtl);
        }

        public Result get(String key) {
            Entry entry = entries.get(key);
            if (entry == null) return null;
            if (entry.expiresAt() <= System.currentTimeMillis()) {
                entries.remove(key);
                return null;
            }
            return entry.value();
        }

        public void set(String key, Result value) {
            long ttl = value.verified() ? positiveTtl : negativeTtl;
            if (ttl == 0) {
                entries.remove(key);
                return;
            }
            if (entries.size() >= MAX_ENTRIES && !entries.containsKey(key)) {
                String oldest = entries.keySet().iterator().next();
                entries.remove(oldest);
            }
            entries.put(key, new Entry(value, System.currentTimeMillis() + ttl));
        }

        public void clear() {
            entries.clear();
        }
    }
}
