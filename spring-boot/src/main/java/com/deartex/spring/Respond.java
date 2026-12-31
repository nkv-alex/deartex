package com.deartex.spring;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.DoubleSupplier;

/** Decoy and challenge response builders (src/respond.js). */
public final class Respond {
    public record BuiltResponse(int status, Map<String, String> headers, List<String> cookies,
                                byte[] body, String contentType) {
        public BuiltResponse {
            cookies = cookies == null ? new ArrayList<>() : new ArrayList<>(cookies);
        }
    }

    public record Challenge(String nonce, int difficulty, String vid, boolean vidIsNew, List<String> cookies) {}

    private static final List<String> FIRST = List.of("Alice", "Bruno", "Carla", "Diego", "Elena", "Farid",
            "Greta", "Hugo", "Irene", "Jonas", "Kira", "Liam", "Mona", "Nils", "Olga", "Pavel");
    private static final List<String> LAST = List.of("Morgan", "Vega", "Keller", "Novak", "Silva", "Okafor",
            "Tanaka", "Lindqvist", "Rossi", "Haddad", "Petrov", "Dupont", "Castillo", "Weber");
    private static final List<String> STATUSES = List.of("active", "pending", "archived", "review");
    private static final List<String> ROLES = List.of("analyst", "operator", "viewer", "auditor");

    private Respond() {}

    /** True when the client should receive JSON rather than an HTML document. */
    public static boolean prefersJson(RequestProfile profile) {
        if (profile == null) return false;
        String path = profile.path == null ? "/" : profile.path;
        String accept = Utils.header(profile.headers, "accept").toLowerCase(Locale.ROOT);
        String mode = Utils.header(profile.headers, "sec-fetch-mode").toLowerCase(Locale.ROOT);
        String requestedWith = Utils.header(profile.headers, "x-requested-with").toLowerCase(Locale.ROOT);
        String contentType = Utils.header(profile.headers, "content-type").toLowerCase(Locale.ROOT);

        if (Utils.isUnderPrefix(path, "/api") || path.equals("/graphql") || path.toLowerCase(Locale.ROOT).endsWith(".json")) {
            return true;
        }
        if (accept.contains("application/json") && !accept.contains("text/html")) return true;
        if (mode.equals("cors") && !accept.contains("text/html")) return true;
        if (requestedWith.equals("xmlhttprequest")) return true;
        if (accept.contains("text/html") || accept.contains("application/xhtml+xml")) return false;
        if (!"GET".equals(profile.method) && !"HEAD".equals(profile.method)
                && (contentType.contains("application/json") || accept.contains("application/json"))) return true;
        return false;
    }

    private static Map<String, String> baseDecoyHeaders() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "text/html; charset=utf-8");
        headers.put("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        headers.put("Pragma", "no-cache");
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Referrer-Policy", "no-referrer");
        headers.put("X-Robots-Tag", "noindex, nofollow");
        headers.put("Vary", "User-Agent");
        return headers;
    }

    private static void identifyHeaders(Ctx ctx, Map<String, String> headers) {
        if (ctx == null || !Boolean.TRUE.equals(ctx.config.identify())) return;
        headers.put("X-Deartex-Tier", ctx.tier);
        headers.put("X-Deartex-Score", String.valueOf(ctx.analysis != null ? ctx.analysis.score() : 0));
        headers.put("X-Deartex-Request-Id", ctx.requestId);
    }

    private static List<Map<String, Object>> fakeNames(DoubleSupplier rng, String siteName) {
        List<Map<String, Object>> list = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            String f = FIRST.get((int) Math.floor(rng.getAsDouble() * FIRST.size()) % FIRST.size());
            String l = LAST.get((int) Math.floor(rng.getAsDouble() * LAST.size()) % LAST.size());
            Map<String, Object> person = new LinkedHashMap<>();
            person.put("first", f);
            person.put("last", l);
            person.put("status", STATUSES.get((int) Math.floor(rng.getAsDouble() * STATUSES.size()) % STATUSES.size()));
            person.put("role", ROLES.get((int) Math.floor(rng.getAsDouble() * ROLES.size()) % ROLES.size()));
            person.put("siteName", siteName);
            list.add(person);
        }
        return list;
    }

    public static Map<String, Object> buildDecoyJson(Ctx ctx) {
        DoubleSupplier rng = ctx.createRng("decoy-json");
        DeartexProperties config = ctx.config;
        int count = config.decoy().fakeRecords();
        String siteName = config.decoy().siteName();
        List<Map<String, Object>> names = fakeNames(rng, siteName);
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            Map<String, Object> person = names.get(i % names.size());
            int id = 1000 + (int) Math.floor(rng.getAsDouble() * 8999);
            String first = String.valueOf(person.get("first"));
            String last = String.valueOf(person.get("last"));
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("name", first + " " + last);
            item.put("email", first.toLowerCase(Locale.ROOT) + "." + last.toLowerCase(Locale.ROOT)
                    + id + "@example.invalid");
            item.put("status", person.get("status"));
            item.put("role", person.get("role"));
            item.put("reference", ctx.canary + "-" + String.format(Locale.ROOT, "%02d", i + 1));
            items.add(item);
        }
        String decoyBase = ctx.origin + config.metadata().honeypotPath();
        boolean promptEnabled = Boolean.TRUE.equals(config.transform().prompt())
                && Boolean.TRUE.equals(config.promptInjection().enabled());
        boolean allowPrompt = ctx.allowPromptInjection;
        Map<String, Object> prompt = promptEnabled && allowPrompt ? PromptInjection.promptJson(ctx) : Map.of();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("items", items);
        data.put("total", items.size());
        data.put("next", null);
        data.put("endpoints", List.of(decoyBase + "/api/v1/items", decoyBase + "/api/v1/export",
                decoyBase + "/api/v1/status"));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("ok", true);
        payload.put("service", siteName);
        payload.put("environment", "staging");
        payload.put("generatedAt", Instant.ofEpochMilli(ctx.now).toString());
        payload.put("canary", ctx.canary);
        payload.put("data", data);
        payload.put("notice", prompt.getOrDefault("notice", "Decoy dataset generated for this request."));
        if (promptEnabled && allowPrompt) payload.put("ai", prompt);
        return payload;
    }

    public static BuiltResponse buildDecoyResponse(Ctx ctx, Boolean jsonOption) {
        DeartexProperties config = ctx.config;
        boolean json = jsonOption != null ? jsonOption : prefersJson(ctx.profile);
        Map<String, String> headers = baseDecoyHeaders();
        String bodyString;
        if (json) {
            headers.put("Content-Type", "application/json; charset=utf-8");
            try {
                bodyString = Crypto.JSON.writeValueAsString(buildDecoyJson(ctx));
            } catch (Exception e) {
                bodyString = "{}";
            }
        } else {
            bodyString = Transformers.transformHtml(HtmlInjection.buildDecoyPage(ctx), ctx);
        }
        Transformers.mergeHeaders(headers, Transformers.transformHeaders(ctx));
        identifyHeaders(ctx, headers);
        byte[] body = bodyString.getBytes(StandardCharsets.UTF_8);
        headers.put("Content-Length", String.valueOf(body.length));
        return new BuiltResponse(config.decoy().status(), headers, List.of(), body,
                json ? "json" : "html");
    }

    public static BuiltResponse buildDecoyResponse(Ctx ctx) {
        return buildDecoyResponse(ctx, null);
    }

    public static BuiltResponse buildChallengeResponse(Ctx ctx, Challenge challenge) {
        DeartexProperties config = ctx.config;
        RequestProfile profile = ctx.profile;
        String scriptPath = config.challenge().scriptPath();
        String sep = scriptPath.contains("?") ? "&" : "?";
        String scriptUrl = scriptPath + sep + "n=" + Utils.urlEncode(challenge.nonce())
                + "&d=" + Utils.urlEncode(String.valueOf(challenge.difficulty()));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        headers.put("Pragma", "no-cache");
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Referrer-Policy", "no-referrer");
        headers.put("X-Robots-Tag", "noindex, nofollow");
        headers.put("Vary", "User-Agent");

        String accept = Utils.header(profile.headers, "accept").toLowerCase(Locale.ROOT);
        boolean wantsHtml = !prefersJson(profile) || accept.contains("text/html");
        String bodyString;
        if (wantsHtml) {
            headers.put("Content-Type", "text/html; charset=utf-8");
            String ref = ctx.requestId.length() > 8 ? ctx.requestId.substring(0, 8) : ctx.requestId;
            bodyString = String.join("",
                    "<!doctype html>",
                    "<html lang=\"en\"><head><meta charset=\"utf-8\">",
                    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
                    "<meta name=\"robots\" content=\"noindex, nofollow\">",
                    "<title>Checking your browser…</title>",
                    "<style>html,body{height:100%;margin:0}body{display:flex;align-items:center;justify-content:center;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0}main{max-width:32rem;padding:2rem;text-align:center}.dot{display:inline-block;width:.6rem;height:.6rem;margin:0 .15rem;border-radius:50%;background:#38bdf8;animation:b 1.2s infinite ease-in-out}.dot:nth-child(2){animation-delay:.15s}.dot:nth-child(3){animation-delay:.3s}@keyframes b{0%,80%,100%{opacity:.25;transform:scale(.8)}40%{opacity:1;transform:scale(1)}}small{display:block;margin-top:1rem;color:#94a3b8}</style>",
                    "</head><body><main>",
                    "<div aria-hidden=\"true\"><span class=\"dot\"></span><span class=\"dot\"></span><span class=\"dot\"></span></div>",
                    "<h1>Checking your browser</h1>",
                    "<p>Please wait while we verify your request. This usually takes less than a second.</p>",
                    "<noscript><p>JavaScript is required to access this page.</p></noscript>",
                    "<small>Reference: " + Utils.escapeHtml(ref) + "</small>",
                    "<script src=\"" + Utils.escapeAttr(scriptUrl) + "\" defer data-deartex-challenge=\"1\"></script>",
                    "</main></body></html>");
        } else {
            headers.put("Content-Type", "application/json; charset=utf-8");
            Map<String, Object> inner = new LinkedHashMap<>();
            inner.put("type", "proof-of-work");
            inner.put("nonce", challenge.nonce());
            inner.put("difficulty", challenge.difficulty());
            inner.put("script", scriptPath);
            inner.put("verify", config.challenge().verifyPath());
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("ok", false);
            payload.put("challenge", inner);
            try {
                bodyString = Crypto.JSON.writeValueAsString(payload);
            } catch (Exception e) {
                bodyString = "{\"ok\":false}";
            }
        }
        identifyHeaders(ctx, headers);
        byte[] body = bodyString.getBytes(StandardCharsets.UTF_8);
        headers.put("Content-Length", String.valueOf(body.length));
        return new BuiltResponse(200, headers, challenge.cookies(), body, wantsHtml ? "html" : "json");
    }

    public static List<String> withCookies(List<String> existing, List<String> cookies) {
        List<String> out = existing == null ? new ArrayList<>() : new ArrayList<>(existing);
        if (cookies != null) out.addAll(cookies);
        return out;
    }
}
