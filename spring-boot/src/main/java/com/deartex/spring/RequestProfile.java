package com.deartex.spring;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

/** Immutable-ish request view built from a Jakarta Servlet request (matches RequestProfile). */
public final class RequestProfile {
    public final String requestId;
    public final String method;
    public final String url;
    public final String path;
    public final String queryString;
    public final Map<String, String> query;
    public final Map<String, String> headers;
    public final List<String> rawHeaders;
    public final List<String> headerOrder;
    public final String httpVersion;
    public final String host;
    public final String ip;
    public final String proto;
    public final boolean isTls;
    public final String userAgent;
    public final Map<String, String> cookies;
    public final String bodyText;
    public final JsonNode bodyJson;
    public final Map<String, Object> handshake;

    private RequestProfile(Builder b) {
        this.requestId = b.requestId;
        this.method = b.method;
        this.url = b.url;
        this.path = b.path;
        this.queryString = b.queryString;
        this.query = Collections.unmodifiableMap(b.query);
        this.headers = Collections.unmodifiableMap(b.headers);
        this.rawHeaders = Collections.unmodifiableList(b.rawHeaders);
        this.headerOrder = Collections.unmodifiableList(b.headerOrder);
        this.httpVersion = b.httpVersion;
        this.host = b.host;
        this.ip = b.ip;
        this.proto = b.proto;
        this.isTls = b.isTls;
        this.userAgent = b.userAgent;
        this.cookies = Collections.unmodifiableMap(b.cookies);
        this.bodyText = b.bodyText;
        this.bodyJson = b.bodyJson;
        this.handshake = Collections.unmodifiableMap(b.handshake);
    }

    public static RequestProfile from(HttpServletRequest req, DeartexProperties config, byte[] body) {
        Builder b = new Builder();
        b.requestId = Crypto.randomHex(8);
        b.method = req.getMethod() == null ? "GET" : req.getMethod().toUpperCase(Locale.ROOT);
        String uri = req.getRequestURI();
        b.queryString = req.getQueryString() == null ? "" : req.getQueryString();
        b.url = (uri == null ? "/" : uri) + (b.queryString.isEmpty() ? "" : "?" + b.queryString);
        b.path = Utils.stripQuery(b.url);

        b.trustProxy = Boolean.TRUE.equals(config.trustProxy());
        EnumerationWrapper.accept(req, b);

        String xff = b.trustProxy ? Utils.header(b.headers, "x-forwarded-for") : "";
        b.ip = Utils.normalizeIp(!xff.isEmpty() ? xff.split(",")[0].trim() : req.getRemoteAddr());
        String xfp = b.trustProxy ? Utils.header(b.headers, "x-forwarded-proto") : "";
        String xhf = b.trustProxy ? Utils.header(b.headers, "x-forwarded-host") : "";
        b.isTls = req.isSecure() || "https".equalsIgnoreCase(xfp) || "on".equalsIgnoreCase(req.getHeader("HTTPS"));
        b.proto = b.isTls ? "https" : "http";
        b.host = Utils.crlf(!xhf.isEmpty() ? xhf : req.getServerName());
        if (req.getServerPort() > 0 && !b.host.contains(":")) {
            boolean defaultPort = (b.isTls && req.getServerPort() == 443) || (!b.isTls && req.getServerPort() == 80);
            if (!defaultPort) b.host = b.host + ":" + req.getServerPort();
        }
        b.userAgent = Utils.header(b.headers, "user-agent");
        b.httpVersion = req.getProtocol() == null ? "HTTP/1.1" : req.getProtocol().replaceFirst("^HTTP/", "");

        if (req.getCookies() != null) {
            for (Cookie cookie : req.getCookies()) {
                if (cookie != null && cookie.getName() != null) b.cookies.put(cookie.getName(), cookie.getValue());
            }
        }
        if (b.cookies.isEmpty()) b.cookies.putAll(Utils.parseCookies(Utils.header(b.headers, "cookie")));

        if (body != null && !"GET".equals(b.method) && !"HEAD".equals(b.method)) {
            b.bodyText = new String(body, StandardCharsets.UTF_8);
        } else {
            b.bodyText = "";
        }
        b.bodyJson = parseJson(b.bodyText);

        DeartexProperties.Handshake hsConfig = config.detectors().handshake();
        Map<String, Object> hs = new LinkedHashMap<>();
        hs.put("tls", null);
        hs.put("ja3", null);
        hs.put("ja3Hash", null);
        hs.put("ja4", null);
        hs.put("h2", null);
        hs.put("source", "none");
        if (Boolean.TRUE.equals(hsConfig.trustHeaders())) {
            DeartexProperties.HeaderNames names = hsConfig.headerNames();
            String ja3 = Utils.header(b.headers, names.ja3());
            String ja3Hash = Utils.header(b.headers, names.ja3Hash());
            String ja4 = Utils.header(b.headers, names.ja4());
            String h2 = Utils.header(b.headers, names.h2());
            String tlsProtocol = Utils.header(b.headers, names.tlsProtocol());
            String tlsCipher = Utils.header(b.headers, names.tlsCipher());
            if (!ja3.isEmpty() || !ja3Hash.isEmpty() || !ja4.isEmpty() || !h2.isEmpty()
                    || !tlsProtocol.isEmpty() || !tlsCipher.isEmpty()) {
                hs.put("source", "headers");
                hs.put("ja3", ja3.isEmpty() ? null : ja3);
                hs.put("ja3Hash", ja3Hash.isEmpty() ? null : ja3Hash.toLowerCase(Locale.ROOT));
                hs.put("ja4", ja4.isEmpty() ? null : ja4.toLowerCase(Locale.ROOT));
                if (!tlsProtocol.isEmpty() || !tlsCipher.isEmpty()) {
                    Map<String, Object> tls = new LinkedHashMap<>();
                    tls.put("protocol", tlsProtocol.isEmpty() ? null : tlsProtocol);
                    tls.put("cipher", tlsCipher.isEmpty() ? null : tlsCipher);
                    tls.put("sni", null);
                    tls.put("alpn", b.httpVersion.startsWith("2") ? "h2" : null);
                    hs.put("tls", tls);
                }
                if (!h2.isEmpty()) {
                    JsonNode node = parseJson(h2);
                    if (node != null && node.isObject()) {
                        Map<String, Object> h2Map = new LinkedHashMap<>();
                        h2Map.put("settings", toMap(node));
                        h2Map.put("hash", null);
                        hs.put("h2", h2Map);
                    }
                }
            }
        }
        b.handshake = hs;
        return new Builder().copy(b).build();
    }

    private static JsonNode parseJson(String text) {
        if (text == null) return null;
        String trimmed = text.trim();
        if (!(trimmed.startsWith("{") || trimmed.startsWith("["))) return null;
        try {
            return Crypto.JSON.readTree(trimmed);
        } catch (Exception e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> toMap(JsonNode node) {
        return Crypto.JSON.convertValue(node, Map.class);
    }

    public static byte[] readBody(InputStream in, int limit) {
        if (in == null) return new byte[0];
        try {
            long maxBytes = Math.max(0L, (long) limit);
            long maxRead = maxBytes + 1;
            ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(maxRead, 8192));
            byte[] buffer = new byte[8192];
            long total = 0;
            while (total < maxRead) {
                int count = in.read(buffer, 0, (int) Math.min(buffer.length, maxRead - total));
                if (count < 0) break;
                if (count == 0) {
                    int value = in.read();
                    if (value < 0) break;
                    out.write(value);
                    total++;
                } else {
                    out.write(buffer, 0, count);
                    total += count;
                }
            }
            return total > maxBytes ? new byte[0] : out.toByteArray();
        } catch (IOException e) {
            return new byte[0];
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        String requestId = Crypto.randomHex(8);
        String method = "GET";
        String url = "/";
        String path = "/";
        String queryString = "";
        Map<String, String> query = new LinkedHashMap<>();
        Map<String, String> headers = new LinkedHashMap<>();
        List<String> rawHeaders = new ArrayList<>();
        List<String> headerOrder = new ArrayList<>();
        String httpVersion = "1.1";
        String host = "";
        String ip = "";
        String proto = "http";
        boolean isTls = false;
        String userAgent = "";
        Map<String, String> cookies = new LinkedHashMap<>();
        String bodyText = "";
        JsonNode bodyJson = null;
        Map<String, Object> handshake = new LinkedHashMap<>();
        boolean trustProxy = false;

        Builder copy(Builder o) {
            requestId = o.requestId; method = o.method; url = o.url; path = o.path;
            queryString = o.queryString; query = o.query; headers = o.headers;
            rawHeaders = o.rawHeaders; headerOrder = o.headerOrder; httpVersion = o.httpVersion;
            host = o.host; ip = o.ip; proto = o.proto; isTls = o.isTls; userAgent = o.userAgent;
            cookies = o.cookies; bodyText = o.bodyText; bodyJson = o.bodyJson; handshake = o.handshake;
            return this;
        }

        public Builder requestId(String v) { this.requestId = v; return this; }
        public Builder method(String v) { this.method = v; return this; }
        public Builder url(String v) {
            this.url = v == null ? "/" : v;
            this.path = Utils.stripQuery(this.url);
            int q = this.url.indexOf('?');
            this.queryString = q < 0 ? "" : this.url.substring(q + 1);
            this.query.putAll(Utils.parseQuery(this.queryString));
            return this;
        }
        public Builder header(String name, String value) {
            String lower = name.toLowerCase(Locale.ROOT);
            this.headers.put(lower, value);
            this.headerOrder.add(lower);
            if ("user-agent".equals(lower)) this.userAgent = value;
            if ("cookie".equals(lower)) this.cookies.putAll(Utils.parseCookies(value));
            return this;
        }
        public Builder cookie(String name, String value) { this.cookies.put(name, value); return this; }
        public Builder ip(String v) { this.ip = v; return this; }
        public Builder host(String v) { this.host = v; return this; }
        public Builder isTls(boolean v) { this.isTls = v; this.proto = v ? "https" : "http"; return this; }
        public Builder httpVersion(String v) { this.httpVersion = v; return this; }
        public Builder body(String text, JsonNode json) { this.bodyText = text == null ? "" : text; this.bodyJson = json; return this; }
        public Builder handshake(Map<String, Object> v) { this.handshake = v; return this; }
        public RequestProfile build() { return new RequestProfile(this); }
    }

    /** Reads servlet headers in wire order without mutating the request. */
    private static final class EnumerationWrapper {
        static void accept(HttpServletRequest req, Builder b) {
            java.util.Enumeration<String> names = req.getHeaderNames();
            if (names == null) return;
            while (names.hasMoreElements()) {
                String raw = names.nextElement();
                if (raw == null) continue;
                String lower = raw.toLowerCase(Locale.ROOT);
                java.util.Enumeration<String> values = req.getHeaders(raw);
                List<String> list = new ArrayList<>();
                if (values != null) {
                    while (values.hasMoreElements()) list.add(values.nextElement());
                }
                String joined = String.join(", ", list);
                b.headers.put(lower, joined);
                b.rawHeaders.add(raw + ": " + joined);
                if (!lower.startsWith(":")) b.headerOrder.add(lower);
            }
            if (b.headers.containsKey("content-type") && !b.headerOrder.contains("content-type")) {
                b.headerOrder.add("content-type");
            }
            if (b.headers.containsKey("content-length") && !b.headerOrder.contains("content-length")) {
                b.headerOrder.add("content-length");
            }
            if (!b.queryString.isEmpty()) b.query.putAll(Utils.parseQuery(b.queryString));
        }
    }
}
