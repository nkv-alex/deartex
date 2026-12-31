package com.deartex.spring;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.SequenceInputStream;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import org.springframework.web.filter.OncePerRequestFilter;

/** Jakarta Servlet filter implementing the full Deartex request pipeline (src/middleware.js). */
public final class DeartexFilter extends OncePerRequestFilter {
    private static final int INTERNAL_BODY_LIMIT = 64 * 1024;

    private final DeartexCore core;

    public DeartexFilter(DeartexCore core) {
        this.core = core;
    }

    public DeartexCore getCore() {
        return core;
    }

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return true;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        if (request.getDispatcherType() != DispatcherType.REQUEST) {
            chain.doFilter(request, response);
            return;
        }
        DeartexProperties config = core.config;
        if (!Boolean.TRUE.equals(config.enabled())) {
            chain.doFilter(request, response);
            return;
        }

        int bodyLimit = Math.max(INTERNAL_BODY_LIMIT, config.detectors().aiInput().maxScanBytes());
        CachedBodyRequestWrapper req = new CachedBodyRequestWrapper(request, bodyLimit);
        String internalPath = Utils.normalizePath(req.getRequestURI());
        String method = req.getMethod() == null ? "GET" : req.getMethod().toUpperCase(Locale.ROOT);

        // ---- 1. Host scope guard ------------------------------------------------
        RequestProfile scopedProfile = null;
        if (!config.scope().allowedHosts().isEmpty()) {
            scopedProfile = RequestProfile.from(req, config, null);
            if (!DeartexCore.isHostAllowed(scopedProfile.host, config)) {
                if ("error".equals(config.scope().onOutOfScope())) {
                    throw new ServletException(
                            "deartex request host is outside scope.allowedHosts: "
                                    + (scopedProfile.host == null || scopedProfile.host.isEmpty()
                                            ? "(missing Host)" : scopedProfile.host));
                }
                chain.doFilter(req, response);
                return;
            }
        }

        // ---- 2. Internal endpoints ----------------------------------------------
        DeartexProperties.Browser browserCfg = config.detectors().browser();
        if (Utils.normalizePath(browserCfg.probePath()).equals(internalPath)) {
            if (!"GET".equals(method) && !"HEAD".equals(method)) {
                sendHeaders(response, 405, Map.of("Allow", "GET, HEAD", "Content-Length", "0"), List.of());
                return;
            }
            RequestProfile profile = RequestProfile.from(req, config, null);
            Ctx ctx = core.createCtx(profile, System.currentTimeMillis());
            sendScript(response, method, core.probeScript(ctx));
            return;
        }
        if (Utils.normalizePath(config.challenge().scriptPath()).equals(internalPath)) {
            if (!"GET".equals(method) && !"HEAD".equals(method)) {
                sendHeaders(response, 405, Map.of("Allow", "GET, HEAD", "Content-Length", "0"), List.of());
                return;
            }
            RequestProfile profile = RequestProfile.from(req, config, null);
            Ctx ctx = core.createCtx(profile, System.currentTimeMillis());
            sendScript(response, method, core.challengeScript(ctx));
            return;
        }
        if (Boolean.TRUE.equals(config.privacy().enabled())
                && Utils.normalizePath(config.privacy().consentPath()).equals(internalPath)) {
            if (!"POST".equals(method)) {
                sendJson(response, 405, Map.of("Allow", "POST"), Map.of("ok", false, "reason", "method-not-allowed"));
                return;
            }
            if (!Utils.header(req.headerMap(), "content-type").toLowerCase(Locale.ROOT)
                    .contains("application/json")) {
                sendJson(response, 415, Map.of(), Map.of("ok", false, "reason", "json-required"));
                return;
            }
            byte[] raw = req.cachedBody();
            Map<String, Object> parsed = parseJsonMap(raw);
            RequestProfile profile = RequestProfile.from(req, config, raw);
            if (!consentRequestAllowed(req, profile)) {
                sendJson(response, 403, Map.of(), Map.of("ok", false, "reason", "same-origin-required"));
                return;
            }
            DeartexCore.ConsentResult result = core.handleConsent(profile, parsed);
            if (!result.ok()) {
                sendJson(response, 400, Map.of(), Map.of("ok", false, "reason", nz(result.reason())));
                return;
            }
            sendHeaders(response, 204, Map.of("Cache-Control", "no-store"), List.of(result.cookie()));
            return;
        }
        if (Utils.normalizePath(browserCfg.beaconPath()).equals(internalPath)) {
            if (!"POST".equals(method)) {
                sendJson(response, 405, Map.of("Allow", "POST"), Map.of("ok", false, "reason", "method-not-allowed"));
                return;
            }
            byte[] raw = req.cachedBody();
            Map<String, Object> parsed = parseJsonMap(raw);
            RequestProfile profile = RequestProfile.from(req, config, raw);
            DeartexCore.BeaconResult result;
            try {
                result = core.handleBeacon(profile, parsed);
            } catch (Exception e) {
                result = new DeartexCore.BeaconResult(false, false, "error", null, List.of(), List.of());
            }
            if (result.flagged()) {
                recordDatabaseSuspicion(profile, "decoy", result.points(),
                        result.tags() == null || result.tags().isEmpty() ? List.of("browser:flagged") : result.tags());
            }
            sendHeaders(response, 204, Map.of("Cache-Control", "no-store"), List.of());
            return;
        }
        if (Utils.normalizePath(config.challenge().verifyPath()).equals(internalPath)) {
            if (!"POST".equals(method)) {
                sendJson(response, 405, Map.of("Allow", "POST"), Map.of("ok", false, "reason", "method-not-allowed"));
                return;
            }
            byte[] raw = req.cachedBody();
            Map<String, Object> parsed = parseJsonMap(raw);
            RequestProfile profile = RequestProfile.from(req, config, raw);
            DeartexCore.VerifyResult result;
            try {
                result = core.handleVerify(profile, parsed);
            } catch (Exception e) {
                result = new DeartexCore.VerifyResult(false, 500, false, "error", null, null, List.of(),
                        null, null, List.of(), List.of());
            }
            if (result.flagged()) {
                recordDatabaseSuspicion(profile, "decoy", result.points(),
                        result.tags() == null || result.tags().isEmpty() ? List.of("browser:flagged") : result.tags());
            }
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Vary", "User-Agent");
            if (Boolean.TRUE.equals(config.identify())) {
                headers.put("X-Deartex-Tier", "verify");
                headers.put("X-Deartex-Request-Id", profile.requestId);
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ok", result.ok());
            if (result.flagged()) body.put("flagged", true);
            if (result.reason() != null) body.put("reason", result.reason());
            if (result.points() != null) body.put("points", result.points());
            if (result.expiresAt() != null) body.put("expiresAt", result.expiresAt());
            sendJson(response, result.status(), headers, body, result.cookies());
            return;
        }

        // ---- 3. Honeypot paths ---------------------------------------------------
        List<String> honeypotBases = new ArrayList<>();
        for (String candidate : List.of(config.promptInjection().honeypotPath(),
                config.metadata().honeypotPath())) {
            if (candidate != null && !candidate.isEmpty()) {
                String normalized = Utils.normalizePath(candidate);
                if (!honeypotBases.contains(normalized)) honeypotBases.add(normalized);
            }
        }
        boolean isHoneypot = false;
        for (String base : honeypotBases) {
            if (Utils.isUnderPrefix(internalPath, base)) { isHoneypot = true; break; }
        }
        if (isHoneypot) {
            core.metrics.increment("requests");
            RequestProfile profile = scopedProfile != null ? scopedProfile
                    : RequestProfile.from(req, config, req.cachedBodyForDetection());
            Seo.Result verifiedCrawler = verifyCrawler(profile);
            if (verifiedCrawler != null && verifiedCrawler.verified()) {
                Ctx allowedCtx = core.analyzeProfile(profile, new DeartexCore.AnalyzeOptions(null, null,
                        List.of(), List.of(), verifiedCrawler, false, null, false, 0));
                core.metrics.increment("allowed");
                core.metrics.increment("serve");
                core.emit(baseEvent(allowedCtx));
                chain.doFilter(req, response);
                return;
            }
            Ctx ctx = core.analyzeProfile(profile, new DeartexCore.AnalyzeOptions(null, "decoy",
                    List.of("honeypot"), List.of("decoy honeypot path"), null, false, null, true, 0));
            recordDatabaseSuspicion(profile, ctx.tier, ctx.analysis.score(), ctx.analysis.tags());
            boolean json = internalPath.toLowerCase(Locale.ROOT).endsWith(".json")
                    || Utils.isUnderPrefix(internalPath, config.decoy().apiPrefix());
            Respond.BuiltResponse built = core.buildDecoyResponse(ctx, json);
            maybeAppendVidCookie(profile, ctx, built);
            Map<String, String> headers = new LinkedHashMap<>(built.headers());
            headers.put("Vary", Utils.appendVary(headers.get("Vary"), "User-Agent"));
            sendBuilt(response, method, new Respond.BuiltResponse(built.status(), headers, built.cookies(),
                    built.body(), built.contentType()));
            core.metrics.increment("decoy");
            core.emit(baseEvent(ctx));
            return;
        }

        // ---- 4. Exclusions -------------------------------------------------------
        if (config.exclusions().methods().contains(method)
                || Utils.pathMatches(req.getRequestURI(), config.exclusions().paths())) {
            chain.doFilter(req, response);
            return;
        }

        // ---- 5. Analyze ----------------------------------------------------------
        core.metrics.increment("requests");
        RequestProfile profile = scopedProfile != null ? scopedProfile
                : RequestProfile.from(req, config, req.cachedBodyForDetection());
        Seo.Result verifiedCrawler = verifyCrawler(profile);
        Map<String, Object> dbState = verifiedCrawler != null && verifiedCrawler.verified()
                ? Map.of() : readDatabaseState(profile);
        Ctx ctx = core.analyzeProfile(profile, new DeartexCore.AnalyzeOptions(null, null, List.of(), List.of(),
                verifiedCrawler, Boolean.TRUE.equals(dbState.get("allowlisted")),
                (Ctx.ReputationState) dbState.get("reputation"), false, 0));

        if (ctx.analysis.allowed()) {
            core.metrics.increment("allowed");
            core.metrics.increment("serve");
            core.emit(baseEvent(ctx));
            chain.doFilter(req, response);
            return;
        }
        recordDatabaseSuspicion(profile, ctx.tier, ctx.analysis.score(), ctx.analysis.tags());

        if ("challenge".equals(ctx.tier) && (!Boolean.TRUE.equals(config.challenge().enabled())
                || !ctx.privacy.probeAllowed())) {
            ctx.tier = "serve";
        }
        if ("decoy".equals(ctx.tier) && !Boolean.TRUE.equals(config.decoy().enabled())) {
            ctx.tier = "serve";
        }

        // ---- 6. Challenge tier ---------------------------------------------------
        if ("challenge".equals(ctx.tier) && Boolean.TRUE.equals(config.challenge().enabled())) {
            DeartexCore.IssuedChallenge issued = core.issueChallenge(ctx);
            Respond.BuiltResponse built = core.buildChallengeResponse(ctx, issued.descriptor());
            sendBuilt(response, method, built);
            core.metrics.increment("challenge");
            core.emit(baseEvent(ctx));
            return;
        }

        // ---- 7. Decoy tier -------------------------------------------------------
        if ("decoy".equals(ctx.tier) && Boolean.TRUE.equals(config.decoy().enabled())) {
            tarpitDelay(ctx);
            Respond.BuiltResponse built = core.buildDecoyResponse(ctx, null);
            maybeAppendVidCookie(profile, ctx, built);
            Map<String, String> headers = new LinkedHashMap<>(built.headers());
            headers.put("Vary", Utils.appendVary(headers.get("Vary"), "User-Agent"));
            sendBuilt(response, method, new Respond.BuiltResponse(built.status(), headers, built.cookies(),
                    built.body(), built.contentType()));
            core.metrics.increment("decoy");
            core.emit(baseEvent(ctx));
            return;
        }

        // ---- 8. Serve tier -------------------------------------------------------
        core.metrics.increment("serve");
        core.emit(baseEvent(ctx));
        if (shouldRewriteServe(ctx) && !"HEAD".equals(method)) {
            BufferResponseWrapper resp = new BufferResponseWrapper(response, config.transform().maxHtmlBytes(), ctx);
            chain.doFilter(req, resp);
            resp.finish();
        } else {
            chain.doFilter(req, response);
        }
    }

    private Seo.Result verifyCrawler(RequestProfile profile) {
        DeartexProperties.Seo cfg = core.config.seo();
        if (!Boolean.TRUE.equals(cfg.enabled())) return null;
        Seo.Result sync = Seo.verifyCrawlerSync(profile, cfg);
        if (!Boolean.TRUE.equals(cfg.verifyDns())) return sync;
        if (sync.verified() && "custom".equals(sync.crawler())) return sync;
        if (Seo.matchesCrawlerUserAgent(profile.userAgent) == null) return null;
        String key = profile.ip + "|" + sync.crawler();
        Seo.Result cached = core.crawlerCache.get(key);
        if (cached != null) return cached;
        Seo.Result dns = Seo.verifyCrawlerDns(profile, cfg);
        core.crawlerCache.set(key, dns);
        return dns;
    }

    private Map<String, Object> readDatabaseState(RequestProfile profile) {
        DeartexCore.Database database = core.getDatabase();
        if (database == null) return Map.of();
        Map<String, Object> client = new LinkedHashMap<>();
        client.put("clientKey", core.databaseClientKey(profile));
        client.put("host", profile.host);
        client.put("ip", profile.ip);
        Map<String, Object> out = new LinkedHashMap<>();
        if (database.isAllowlisted(client)) out.put("allowlisted", true);
        Map<String, Object> clientForRep = new LinkedHashMap<>(client);
        clientForRep.remove("ip");
        Ctx.ReputationState rep = database.getReputation(clientForRep);
        if (rep != null && rep.flagged()) out.put("reputation", rep);
        return out;
    }

    private void recordDatabaseSuspicion(RequestProfile profile, String tier, Double score, List<String> tags) {
        DeartexCore.Database database = core.getDatabase();
        if (database == null || (!"challenge".equals(tier) && !"decoy".equals(tier))) return;
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("clientKey", core.databaseClientKey(profile));
        record.put("host", profile.host);
        record.put("score", score == null ? 0 : score);
        record.put("tier", tier);
        record.put("tags", tags == null ? List.of() : tags.stream().limit(32).toList());
        record.put("expiresAt", System.currentTimeMillis() + core.config.reputation().ttlMs());
        try {
            database.recordSuspicion(record);
        } catch (Exception ignored) {
            // external database issues must never break the request path
        }
    }

    private Map<String, Object> baseEvent(Ctx ctx) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("type", "request");
        event.put("requestId", ctx.requestId);
        event.put("method", ctx.profile.method);
        event.put("path", ctx.profile.path);
        event.put("ip", ctx.profile.ip);
        event.put("tier", ctx.tier);
        event.put("score", ctx.analysis != null ? ctx.analysis.score() : 0);
        event.put("tags", ctx.analysis != null ? ctx.analysis.tags() : List.of());
        event.put("reasons", ctx.analysis != null ? ctx.analysis.reasons() : List.of());
        event.put("ua", ctx.profile.userAgent == null ? ""
                : ctx.profile.userAgent.substring(0, Math.min(200, ctx.profile.userAgent.length())));
        return event;
    }

    private boolean shouldRewriteServe(Ctx ctx) {
        DeartexProperties config = core.config;
        if (ctx.isVerifiedCrawler() || ctx.isOutOfScope()) return false;
        if (Boolean.TRUE.equals(config.seo().strictEquivalence()) && "serve".equals(ctx.tier)) return false;
        boolean probe = Boolean.TRUE.equals(config.transform().probe())
                && Boolean.TRUE.equals(config.detectors().browser().enabled())
                && ctx.privacy.probeAllowed()
                && !config.detectors().browser().probePath().isEmpty();
        boolean content = Boolean.TRUE.equals(config.transform().applyOnServe())
                && (Boolean.TRUE.equals(config.transform().html())
                || (Boolean.TRUE.equals(config.transform().prompt())
                        && Boolean.TRUE.equals(config.promptInjection().enabled()))
                || (Boolean.TRUE.equals(config.transform().metadata())
                        && Boolean.TRUE.equals(config.metadata().enabled())));
        return probe || content;
    }

    private void tarpitDelay(Ctx ctx) {
        DeartexProperties.Tarpit cfg = core.config.tarpit();
        if (!Boolean.TRUE.equals(cfg.enabled()) || cfg.maxDelayMs() <= 0) return;
        double rng = ctx.createRng("tarpit").getAsDouble();
        int min = cfg.minDelayMs();
        int max = Math.max(min, cfg.maxDelayMs());
        long ms = min + (long) Math.floor(rng * (max - min + 1));
        if (ms > 0) {
            try {
                Thread.sleep(ms);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void maybeAppendVidCookie(RequestProfile profile, Ctx ctx, Respond.BuiltResponse built) {
        String existingVid = profile.cookies.get(core.config.challenge().vidCookieName());
        if (DeartexCore.isSafeVid(existingVid)) return;
        if (!Boolean.TRUE.equals(core.config.privacy().enabled()) || ctx.privacy.respectGpc()
                || (Boolean.TRUE.equals(core.config.privacy().requireConsent()) && !ctx.privacy.consented())) return;
        String vid = Crypto.randomHex(16);
        built.cookies().add(Utils.serializeCookie(core.config.challenge().vidCookieName(), vid,
                365 * 24 * 3600, "/", true, "Lax", profile.isTls));
    }

    private static boolean consentRequestAllowed(HttpServletRequest req, RequestProfile profile) {
        String fetchSite = Utils.header(reqHeaderMap(req), "sec-fetch-site").toLowerCase(Locale.ROOT);
        if ("cross-site".equals(fetchSite)) return false;
        String origin = Utils.header(reqHeaderMap(req), "origin").trim();
        if (origin.isEmpty()) return true;
        try {
            URI url = URI.create(origin);
            String host = url.getHost() == null ? "" : url.getHost().toLowerCase(Locale.ROOT);
            String profileHost = profile.host == null ? "" : profile.host.toLowerCase(Locale.ROOT);
            int colon = profileHost.indexOf(':');
            if (colon >= 0) profileHost = profileHost.substring(0, colon);
            return host.equals(profileHost) && url.getScheme().equalsIgnoreCase(profile.proto);
        } catch (Exception e) {
            return false;
        }
    }

    private static Map<String, String> reqHeaderMap(HttpServletRequest req) {
        Map<String, String> out = new LinkedHashMap<>();
        java.util.Enumeration<String> names = req.getHeaderNames();
        if (names == null) return out;
        while (names.hasMoreElements()) {
            String name = names.nextElement();
            out.put(name.toLowerCase(Locale.ROOT), req.getHeader(name));
        }
        return out;
    }

    private static Map<String, Object> parseJsonMap(byte[] raw) {
        if (raw == null || raw.length == 0) return Map.of();
        String text = new String(raw, StandardCharsets.UTF_8).trim();
        if (text.isEmpty()) return Map.of();
        try {
            JsonNode node = Crypto.JSON.readTree(text);
            if (node != null && node.isObject()) {
                @SuppressWarnings("unchecked")
                Map<String, Object> map = Crypto.JSON.convertValue(node, Map.class);
                return Utils.stringKeyMap(map);
            }
        } catch (Exception ignored) {
            // fall through to urlencoded
        }
        String ct = "";
        if (text.matches("[A-Za-z0-9_%.[\\]-]+=.*")) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (String pair : text.split("&")) {
                int idx = pair.indexOf('=');
                if (idx < 0) continue;
                out.put(Utils.safeDecode(pair.substring(0, idx), true),
                        Utils.safeDecode(pair.substring(idx + 1), true));
            }
            if (!out.isEmpty()) return out;
        }
        return Map.of();
    }

    private static void sendHeaders(HttpServletResponse res, int status, Map<String, String> headers,
                                    List<String> cookies) throws IOException {
        res.setStatus(status);
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getValue() != null) res.setHeader(e.getKey(), e.getValue());
        }
        for (String cookie : cookies) {
            if (cookie != null) res.addHeader("Set-Cookie", cookie);
        }
        res.setContentLength(0);
        res.flushBuffer();
    }

    private static void sendJson(HttpServletResponse res, int status, Map<String, String> headers,
                                 Map<String, Object> payload) throws IOException {
        sendJson(res, status, headers, payload, List.of());
    }

    private static void sendJson(HttpServletResponse res, int status, Map<String, String> headers,
                                 Map<String, Object> payload, List<String> cookies) throws IOException {
        byte[] body;
        try {
            body = Crypto.JSON.writeValueAsString(payload == null ? Map.of() : payload)
                    .getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            body = "{}".getBytes(StandardCharsets.UTF_8);
        }
        Map<String, String> hdrs = new LinkedHashMap<>(headers);
        hdrs.putIfAbsent("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        hdrs.putIfAbsent("X-Content-Type-Options", "nosniff");
        hdrs.put("Content-Type", "application/json; charset=utf-8");
        hdrs.put("Content-Length", String.valueOf(body.length));
        writeBuilt(res, status, hdrs, cookies, body);
    }

    private static void sendScript(HttpServletResponse res, String method, String script) throws IOException {
        byte[] body = script.getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/javascript; charset=utf-8");
        headers.put("Content-Length", String.valueOf(body.length));
        headers.put("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        headers.put("X-Content-Type-Options", "nosniff");
        headers.put("Vary", "User-Agent");
        writeBuilt(res, 200, headers, List.of(), "HEAD".equals(method) ? new byte[0] : body);
    }

    private static void sendBuilt(HttpServletResponse res, String method, Respond.BuiltResponse built)
            throws IOException {
        writeBuilt(res, built.status(), built.headers(), built.cookies(),
                "HEAD".equals(method) ? new byte[0] : built.body());
    }

    private static void writeBuilt(HttpServletResponse res, int status, Map<String, String> headers,
                                   List<String> cookies, byte[] body) throws IOException {
        res.setStatus(status);
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getValue() != null) res.setHeader(e.getKey(), e.getValue());
        }
        for (String cookie : cookies) {
            if (cookie != null) res.addHeader("Set-Cookie", cookie);
        }
        res.setContentLength(body.length);
        ServletOutputStream out = res.getOutputStream();
        out.write(body);
        out.flush();
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }

    /** Replays the request body so detectors and handlers can both read it. */
    static final class CachedBodyRequestWrapper extends HttpServletRequestWrapper {
        private final int limit;
        private byte[] cached;
        private byte[] replayPrefix;
        private ServletInputStream originalStream;
        private ServletInputStream replayStream;
        private boolean oversized;

        CachedBodyRequestWrapper(HttpServletRequest request, int limit) {
            super(request);
            this.limit = limit;
        }

        byte[] cachedBody() throws IOException {
            if (cached == null) {
                originalStream = getRequest().getInputStream();
                long maxBytes = Math.max(0L, (long) limit);
                long maxRead = maxBytes + 1;
                ByteArrayOutputStream body = new ByteArrayOutputStream((int) Math.min(maxRead, 8192));
                byte[] buffer = new byte[8192];
                long total = 0;
                while (total < maxRead) {
                    int count = originalStream.read(buffer, 0, (int) Math.min(buffer.length, maxRead - total));
                    if (count < 0) break;
                    if (count == 0) {
                        int value = originalStream.read();
                        if (value < 0) break;
                        body.write(value);
                        total++;
                    } else {
                        body.write(buffer, 0, count);
                        total += count;
                    }
                }
                if (total > maxBytes) {
                    oversized = true;
                    replayPrefix = body.toByteArray();
                    cached = new byte[0];
                } else {
                    cached = body.toByteArray();
                }
            }
            return cached;
        }

        byte[] cachedBodyForDetection() throws IOException {
            String ct = Utils.header(reqHeaderMap(this), "content-type").toLowerCase(Locale.ROOT);
            if ("GET".equalsIgnoreCase(getMethod()) || "HEAD".equalsIgnoreCase(getMethod())
                    || ct.contains("application/x-www-form-urlencoded") || ct.contains("application/json")) {
                return cachedBody();
            }
            return new byte[0];
        }

        @Override
        public ServletInputStream getInputStream() throws IOException {
            byte[] data = cachedBody();
            if (oversized) {
                if (replayStream == null) {
                    InputStream in = new SequenceInputStream(new ByteArrayInputStream(replayPrefix), originalStream);
                    replayStream = new ServletInputStream() {
                        private boolean finished;

                        @Override public int read() throws IOException {
                            int value = in.read();
                            if (value < 0) finished = true;
                            return value;
                        }

                        @Override public int read(byte[] b, int off, int len) throws IOException {
                            int count = in.read(b, off, len);
                            if (count < 0) finished = true;
                            return count;
                        }

                        @Override public boolean isFinished() { return finished; }
                        @Override public boolean isReady() { return true; }
                        @Override public void setReadListener(ReadListener listener) {}
                    };
                }
                return replayStream;
            }
            ByteArrayInputStream in = new ByteArrayInputStream(data);
            return new ServletInputStream() {
                @Override public int read() { return in.read(); }
                @Override public int read(byte[] b, int off, int len) { return in.read(b, off, len); }
                @Override public boolean isFinished() { return in.available() == 0; }
                @Override public boolean isReady() { return true; }
                @Override public void setReadListener(ReadListener listener) {}
            };
        }

        @Override
        public BufferedReader getReader() throws IOException {
            Charset charset = getCharacterEncoding() == null ? StandardCharsets.UTF_8
                    : Charset.forName(getCharacterEncoding());
            return new BufferedReader(new InputStreamReader(getInputStream(), charset));
        }

        Map<String, String> headerMap() {
            return reqHeaderMap(this);
        }
    }

    /** Buffers HTML responses so transformers can rewrite them before commit. */
    private final class BufferResponseWrapper extends HttpServletResponseWrapper {
        private final long maxBytes;
        private final Ctx ctx;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private ServletOutputStream wrappedStream;
        private PrintWriter writer;
        private boolean passthrough;
        private boolean finished;

        BufferResponseWrapper(HttpServletResponse response, long maxBytes, Ctx ctx) {
            super(response);
            this.maxBytes = Math.max(1024, maxBytes);
            this.ctx = ctx;
        }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            if (writer != null) throw new IllegalStateException("getWriter already called");
            if (wrappedStream == null) {
                wrappedStream = new ServletOutputStream() {
                    @Override public boolean isReady() { return true; }
                    @Override public void setWriteListener(WriteListener listener) {}
                    @Override public void write(int b) throws IOException { writeBytes(new byte[]{(byte) b}, 0, 1); }
                    @Override public void write(byte[] b, int off, int len) throws IOException { writeBytes(b, off, len); }
                };
            }
            return wrappedStream;
        }

        @Override
        public PrintWriter getWriter() throws IOException {
            if (wrappedStream != null) throw new IllegalStateException("getOutputStream already called");
            if (writer == null) {
                ServletOutputStream stream = getOutputStream();
                Charset charset = getCharacterEncoding() == null ? StandardCharsets.UTF_8
                        : Charset.forName(getCharacterEncoding());
                writer = new PrintWriter(new java.io.OutputStreamWriter(stream, charset), true);
            }
            return writer;
        }

        private void writeBytes(byte[] b, int off, int len) throws IOException {
            if (passthrough) {
                super.getOutputStream().write(b, off, len);
                return;
            }
            if (buffer.size() + len > maxBytes) {
                enablePassthrough();
                super.getOutputStream().write(b, off, len);
                return;
            }
            buffer.write(b, off, len);
        }

        private void enablePassthrough() throws IOException {
            passthrough = true;
            ServletOutputStream out = super.getOutputStream();
            out.write(buffer.toByteArray());
            buffer.reset();
        }

        @Override
        public void setBufferSize(int size) { /* buffer internally */ }

        @Override
        public int getBufferSize() { return (int) maxBytes; }

        @Override
        public boolean isCommitted() { return passthrough || super.isCommitted(); }

        @Override
        public void flushBuffer() throws IOException {
            if (!passthrough && buffer.size() > maxBytes) enablePassthrough();
            if (passthrough) super.flushBuffer();
        }

        @Override
        public void resetBuffer() {
            if (passthrough) return;
            buffer.reset();
        }

        @Override
        public void reset() {
            if (passthrough) return;
            buffer.reset();
            super.reset();
        }

        void finish() throws IOException {
            if (finished) return;
            finished = true;
            if (writer != null) writer.flush();
            if (passthrough) {
                super.flushBuffer();
                return;
            }
            byte[] original = buffer.toByteArray();
            if (original.length == 0) return;
            String contentType = nz(getContentType());
            int status = getStatus();
            boolean html = Utils.isHtmlContentType(contentType) && status != 204 && status != 304;
            String encoding = getHeader("Content-Encoding");
            boolean canTransform = html && (encoding == null || "identity".equalsIgnoreCase(encoding.trim()));
            if (canTransform && ctx != null && original.length <= maxBytes) {
                String out = core.transformHtml(new String(original, StandardCharsets.UTF_8), ctx);
                byte[] transformed = out.getBytes(StandardCharsets.UTF_8);
                Map<String, String> additions = core.transformHeaders(ctx);
                for (Map.Entry<String, String> e : additions.entrySet()) {
                    String existing = getHeader(e.getKey());
                    if (existing == null) setHeader(e.getKey(), e.getValue());
                    else if ("link".equalsIgnoreCase(e.getKey()) && !existing.contains(e.getValue())) {
                        setHeader(e.getKey(), existing + ", " + e.getValue());
                    }
                }
                setHeader("Vary", Utils.appendVary(nz(getHeader("Vary")), "User-Agent"));
                setContentLength(transformed.length);
                maybeSetServeVidCookie(ctx);
                if (Boolean.TRUE.equals(core.config.identify())) {
                    setHeader("X-Deartex-Tier", ctx.tier);
                    setHeader("X-Deartex-Score", String.valueOf(ctx.analysis != null ? ctx.analysis.score() : 0));
                    setHeader("X-Deartex-Request-Id", ctx.requestId);
                }
                ServletOutputStream outStream = super.getOutputStream();
                outStream.write(transformed);
                outStream.flush();
                return;
            }
            setHeader("Vary", Utils.appendVary(nz(getHeader("Vary")), "User-Agent"));
            maybeSetServeVidCookie(ctx);
            ServletOutputStream outStream = super.getOutputStream();
            outStream.write(original);
            outStream.flush();
        }

        private void maybeSetServeVidCookie(Ctx ctx) {
            if (ctx == null) return;
            DeartexProperties config = core.config;
            String existingVid = ctx.profile.cookies.get(config.challenge().vidCookieName());
            if (DeartexCore.isSafeVid(existingVid)) return;
            if (!Boolean.TRUE.equals(config.privacy().enabled()) || ctx.privacy.respectGpc()
                    || (Boolean.TRUE.equals(config.privacy().requireConsent()) && !ctx.privacy.consented())) return;
            String vid = Crypto.randomHex(16);
            String cookie = Utils.serializeCookie(config.challenge().vidCookieName(), vid,
                    365 * 24 * 3600, "/", true, "Lax", ctx.profile.isTls);
            String existing = getHeader("Set-Cookie");
            if (existing == null) setHeader("Set-Cookie", cookie);
            else addHeader("Set-Cookie", cookie);
        }
    }
}
