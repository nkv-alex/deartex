package com.deartex.spring;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Header/cookie/path/HTML helpers shared by the Spring Boot adapter. */
public final class Utils {
    public static final Pattern ASSET_EXT_RE = Pattern.compile(
            "(?:\\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|otf|eot|mp[34]|webm|ogg|wav|flac|pdf|zip|gz|tgz|bz2|xz|rar|7z|txt|xml|json|jsonld|rss|atom|wasm|webmanifest|manifest))$",
            Pattern.CASE_INSENSITIVE);
    public static final Pattern CI_HTML = Pattern.compile("\\btext/html\\b", Pattern.CASE_INSENSITIVE);
    public static final Pattern CI_ENCODING = Pattern.compile("\\b(?:gzip|br|deflate)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern HEADER_NAME_RE = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$");
    private static final Pattern CRLF = Pattern.compile("[\\r\\n]");

    private Utils() {}

    /** Cast a Map<?,?> to Map<String,Object> with stringified keys. */
    public static Map<String, Object> stringKeyMap(Map<?, ?> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : raw.entrySet()) {
            if (e.getKey() != null) out.put(String.valueOf(e.getKey()), e.getValue());
        }
        return out;
    }

    public static String header(Map<String, String> headers, String name) {
        if (headers == null) return "";
        String direct = headers.get(name.toLowerCase(Locale.ROOT));
        return direct == null ? "" : direct;
    }

    public static boolean hasHeader(Map<String, String> headers, String name) {
        return headers != null && headers.containsKey(name.toLowerCase(Locale.ROOT));
    }

    public static Map<String, String> parseCookies(String cookieHeader) {
        Map<String, String> out = new LinkedHashMap<>();
        if (cookieHeader == null || cookieHeader.isEmpty()) return out;
        for (String part : cookieHeader.split(";")) {
            int idx = part.indexOf('=');
            if (idx < 1) continue;
            String name = part.substring(0, idx).trim();
            String value = part.substring(idx + 1).trim();
            if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                value = value.substring(1, value.length() - 1);
            }
            try {
                out.put(name, URLDecoder.decode(value, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                out.put(name, value);
            }
        }
        return out;
    }

    public static String serializeCookie(String name, String value, int maxAge, String path,
                                         boolean httpOnly, String sameSite, boolean secure) {
        String safeName = CRLF.matcher(name).replaceAll("");
        String safeValue = CRLF.matcher(value).replaceAll("").replace(";", "%3B");
        StringBuilder sb = new StringBuilder();
        sb.append(safeName).append('=').append(urlEncode(safeValue));
        if (maxAge >= 0) sb.append("; Max-Age=").append(maxAge);
        if (path != null && !path.isEmpty()) sb.append("; Path=").append(path);
        if (httpOnly) sb.append("; HttpOnly");
        sb.append("; SameSite=").append(sameSite == null ? "Lax" : sameSite);
        if (secure) sb.append("; Secure");
        return sb.toString();
    }

    public static String urlEncode(String value) {
        StringBuilder out = new StringBuilder();
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        for (byte b : bytes) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                out.append((char) c);
            } else {
                out.append('%').append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xf, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return out.toString();
    }

    public static String safeDecode(String value, boolean plusAsSpace) {
        String input = plusAsSpace ? value.replace('+', ' ') : value;
        try {
            return URLDecoder.decode(input, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return input.replaceAll("%(?![0-9a-fA-F]{2})", "%25");
        }
    }

    public static String crlf(String value) {
        return value == null ? "" : CRLF.matcher(value).replaceAll("");
    }

    public static String normalizeIp(String ip) {
        String value = crlf(ip).trim();
        int zone = value.indexOf('%');
        if (zone >= 0) value = value.substring(0, zone);
        if (value.toLowerCase(Locale.ROOT).startsWith("::ffff:")) value = value.substring(7);
        return value;
    }

    public static String stripQuery(String url) {
        String value = url == null ? "/" : url;
        int idx = value.indexOf('?');
        return idx < 0 ? value : value.substring(0, idx);
    }

    public static String normalizePath(String path) {
        String value = path == null || path.isEmpty() ? "/" : path;
        return value.length() > 1 && value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    public static boolean isUnderPrefix(String path, String prefix) {
        if (prefix == null || prefix.isEmpty()) return false;
        String p = path == null ? "/" : path;
        String base = normalizePath(prefix);
        return p.equals(base) || p.startsWith(base + "/");
    }

    /** Boundary-aware prefix matching, or /regex/flags patterns. */
    public static boolean pathMatches(String path, List<String> patterns) {
        if (patterns == null || patterns.isEmpty()) return false;
        String p = path == null ? "/" : path;
        for (String pattern : patterns) {
            if (pattern == null || pattern.isEmpty()) continue;
            if (pattern.length() > 2 && pattern.startsWith("/")) {
                int last = pattern.lastIndexOf('/');
                if (last > 0) {
                    try {
                        int flags = 0;
                        String f = pattern.substring(last + 1);
                        if (f.contains("i")) flags |= Pattern.CASE_INSENSITIVE;
                        if (Pattern.compile(pattern.substring(1, last), flags).matcher(p).find()) return true;
                        continue;
                    } catch (PatternSyntaxException ignored) {
                        // fall through to literal prefix
                    }
                }
            }
            if (isUnderPrefix(p, pattern)) return true;
        }
        return false;
    }

    public static String appendVary(String existing, String value) {
        if (value == null || value.isBlank()) return existing == null ? "" : existing;
        String current = existing == null ? "" : existing.trim();
        if (current.isEmpty()) return value;
        List<String> have = new ArrayList<>();
        for (String part : current.split(",")) have.add(part.trim().toLowerCase(Locale.ROOT));
        List<String> add = new ArrayList<>();
        for (String part : value.split(",")) {
            String s = part.trim();
            if (!s.isEmpty() && !have.contains(s.toLowerCase(Locale.ROOT))) add.add(s);
        }
        return add.isEmpty() ? current : current + ", " + String.join(", ", add);
    }

    public static String escapeHtml(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    public static String escapeAttr(String value) {
        return escapeHtml(value).replace("\r", "&#13;").replace("\n", "&#10;");
    }

    public static String commentSafe(String value) {
        return String.valueOf(value == null ? "" : value)
                .replace("--", "- -").replaceAll("-$", "- ")
                .replace("<", "\u2039").replace(">", "\u203a");
    }

    /** Collapse whitespace into a single safe line. */
    public static String condense(String value, int max) {
        String cleaned = safeText(value, Integer.MAX_VALUE);
        if (max <= 0) return "";
        return cleaned.length() > max ? cleaned.substring(0, max - 1).replaceAll("\\s+$", "") + "\u2026" : cleaned;
    }

    public static String clipText(String value, int max) {
        String text = value == null ? "" : value.replaceAll("\\r\\n?", "\n");
        if (text.length() <= max) return text;
        return text.substring(0, max - 1).replaceAll("\\s+$", "") + "\u2026";
    }

    /** JSON text safe for embedding inside HTML <script> tags. */
    public static String safeJson(String json) {
        return json.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
                .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
    }

    public static String safeText(String value, int max) {
        if (value == null) return "";
        String cleaned = value.replaceAll("[\\u0000-\\u001f\\u007f]+", " ").replaceAll("\\s+", " ").trim();
        return cleaned.length() > max ? cleaned.substring(0, max) : cleaned;
    }

    public static String headerSafe(String value, int max) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < value.length() && sb.length() < max; i++) {
            char c = value.charAt(i);
            if ((c >= 0x20 && c <= 0x7e) || (c >= 0xa0 && c <= 0xff)) sb.append(c);
            else sb.append(' ');
        }
        return sb.toString().replaceAll("\\s+", " ").trim();
    }

    public static boolean isHtmlContentType(String contentType) {
        if (contentType == null) return false;
        String ct = contentType.toLowerCase(Locale.ROOT).split(";")[0].trim();
        return ct.equals("text/html") || ct.equals("application/xhtml+xml");
    }

    /** Insert before the last case-insensitive closing tag; body falls back to append. */
    public static String insertBeforeClosingTag(String html, String tag, String insertion) {
        if (insertion == null || insertion.isEmpty()) return html;
        String source = html == null ? "" : html;
        java.util.regex.Matcher m = Pattern.compile("</" + Pattern.quote(tag) + "\\s*>", Pattern.CASE_INSENSITIVE)
                .matcher(source);
        int idx = -1;
        while (m.find()) idx = m.start();
        if (idx != -1) return source.substring(0, idx) + insertion + source.substring(idx);
        if ("head".equalsIgnoreCase(tag)) {
            java.util.regex.Matcher body = Pattern.compile("<body\\b[^>]*>", Pattern.CASE_INSENSITIVE).matcher(source);
            if (body.find()) {
                int at = body.end();
                return source.substring(0, at) + insertion + source.substring(at);
            }
        }
        return source + insertion;
    }

    public static String insertIntoHead(String html, String insertion) {
        return insertBeforeClosingTag(html, "head", insertion);
    }

    public static String insertBeforeBody(String html, String insertion) {
        return insertBeforeClosingTag(html, "body", insertion);
    }

    public static boolean safeHeaderName(String name) {
        return name != null && HEADER_NAME_RE.matcher(name).matches()
                && !name.equalsIgnoreCase("__proto__") && !name.equalsIgnoreCase("constructor");
    }

    /** Validate a Host header against exact or *.suffix allowlist patterns. */
    public static boolean hostAllowed(String host, List<String> patterns) {
        String hostname = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (hostname.isEmpty() || hostname.matches(".*[/\\\\@?#\\s].*")) return false;
        if (hostname.endsWith(".")) hostname = hostname.substring(0, hostname.length() - 1);
        for (String raw : patterns) {
            String pattern = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
            if (pattern.isEmpty()) continue;
            if (pattern.endsWith(".")) pattern = pattern.substring(0, pattern.length() - 1);
            if (pattern.startsWith("*.")) {
                String suffix = pattern.substring(2);
                if (!suffix.isEmpty() && hostname.endsWith("." + suffix) && !hostname.equals(suffix)) return true;
            } else if (hostname.equals(pattern)) {
                return true;
            }
        }
        return false;
    }

    public static String jsString(String value) {
        return "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029") + "\"";
    }

    /** Parse a query string with last-value-wins semantics. */
    public static Map<String, String> parseQuery(String queryString) {
        Map<String, String> out = new LinkedHashMap<>();
        if (queryString == null || queryString.isEmpty()) return out;
        for (String pair : queryString.split("&")) {
            if (pair.isEmpty()) continue;
            int idx = pair.indexOf('=');
            String key = idx < 0 ? pair : pair.substring(0, idx);
            String value = idx < 0 ? "" : pair.substring(idx + 1);
            out.put(safeDecode(key, true), safeDecode(value, true));
        }
        return out;
    }

    public static String firstOf(String... values) {
        for (String v : values) if (v != null && !v.isEmpty()) return v;
        return "";
    }

    public static List<String> list(String... values) {
        return Arrays.asList(values);
    }
}
