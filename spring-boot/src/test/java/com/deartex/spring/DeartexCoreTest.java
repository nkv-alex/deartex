package com.deartex.spring;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Parity tests for the detector pipeline, challenge/clearance and privacy (docs/CONTRACT.md). */
class DeartexCoreTest {
    private static final String SECRET = "detector-test-secret";
    private static final String CHROME_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";
    private static final String GPTBOT_UA =
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.1; +https://openai.com/gptbot";

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static DeartexCore core() {
        return new DeartexCore(DeartexProperties.defaults().withSecret(SECRET));
    }

    private static RequestProfile.Builder browserBuilder() {
        RequestProfile.Builder b = RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .ip("203.0.113.10").httpVersion("1.1");
        for (String[] h : new String[][] {
                {"Host", "app.example.test"},
                {"Connection", "keep-alive"},
                {"sec-ch-ua", "\"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\", \"Not-A.Brand\";v=\"99\""},
                {"sec-ch-ua-mobile", "?0"},
                {"sec-ch-ua-platform", "\"Windows\""},
                {"Upgrade-Insecure-Requests", "1"},
                {"User-Agent", CHROME_UA},
                {"Sec-Fetch-Site", "none"},
                {"Sec-Fetch-Mode", "navigate"},
                {"Sec-Fetch-User", "?1"},
                {"Sec-Fetch-Dest", "document"},
                {"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
                {"Accept-Encoding", "gzip, deflate, br, zstd"},
                {"Accept-Language", "en-US,en;q=0.9"}
        }) b.header(h[0], h[1]);
        return b;
    }

    private static RequestProfile curl() {
        return RequestProfile.builder().method("GET").url("/").host("app.example.test").ip("198.51.100.20")
                .header("User-Agent", "curl/8.5.0").header("Accept", "*/*").header("Host", "app.example.test")
                .build();
    }

    private static Map<String, Object> cleanSignals() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("webdriver", false);
        s.put("languages", 3);
        s.put("plugins", 5);
        s.put("hasChrome", true);
        s.put("brands", List.of("Chromium", "Google Chrome"));
        s.put("brandVersions", List.of(124, 124));
        s.put("mobile", false);
        s.put("platform", "Win32");
        s.put("hardwareConcurrency", 8);
        s.put("deviceMemory", 8);
        s.put("touchPoints", 0);
        s.put("outerWidth", 1920);
        s.put("outerHeight", 1080);
        s.put("innerWidth", 1900);
        s.put("innerHeight", 980);
        s.put("screenWidth", 1920);
        s.put("screenHeight", 1080);
        s.put("screenDepth", 24);
        s.put("webglVendor", "NVIDIA");
        s.put("webglRenderer", "ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)");
        s.put("timezone", "America/New_York");
        s.put("timezoneOffset", 300);
        s.put("notificationPermission", "default");
        s.put("outerEqualsInner", false);
        s.put("pointerMoved", true);
        s.put("dwellMs", 1200);
        s.put("scriptErrors", 0);
        return s;
    }

    @Test
    void calibrationMatchesContract() {
        DeartexCore core = core();
        Ctx clean = core.analyzeProfile(browserBuilder().build());
        assertTrue(clean.analysis.score() <= 25, "clean browser score=" + clean.analysis.score());
        assertEquals("serve", clean.tier);

        Ctx curl = core.analyzeProfile(curl());
        assertTrue(curl.analysis.score() >= 60, "curl score=" + curl.analysis.score());
        assertEquals("decoy", curl.tier);

        Ctx gpt = core.analyzeProfile(RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .header("User-Agent", GPTBOT_UA).header("Accept", "*/*").build());
        assertTrue(gpt.analysis.score() >= 65, "GPTBot score=" + gpt.analysis.score());
        assertEquals("decoy", gpt.tier);

        Ctx headless = core.analyzeProfile(RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .header("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36")
                .header("Accept", "text/html,*/*").build());
        assertTrue(headless.analysis.score() >= 65, "HeadlessChrome score=" + headless.analysis.score());

        Ctx python = core.analyzeProfile(RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .header("User-Agent", "python-requests/2.31.0").header("Accept", "*/*").build());
        assertEquals(58, python.analysis.detectors().get("curlJs").points(), "library detector calibration");
        assertTrue(python.analysis.detectors().get("curlJs").classes().contains("library"));
        assertEquals(83, python.analysis.score(), "combined score matches Node reference");

        Ctx spoofed = core.analyzeProfile(browserBuilder()
                .header("User-Agent", CHROME_UA)
                .header("Sec-Fetch-Site", "")
                .build());
        assertTrue(spoofed.analysis.score() >= 0);
    }

    @Test
    void proofOfWorkNonceAndClearanceRoundTrip() {
        DeartexCore core = core();
        RequestProfile profile = browserBuilder()
                .cookie("deartex_consent", "granted")
                .build();
        Ctx ctx = core.createCtx(profile, System.currentTimeMillis());
        DeartexCore.IssuedChallenge issued = core.issueChallenge(ctx);
        assertTrue(Crypto.verifyChallengeNonce(issued.nonce(), SECRET, issued.vid(),
                Crypto.hashUa(profile.userAgent), System.currentTimeMillis(), 300_000L));
        assertEquals(14, issued.difficulty());
        assertTrue(issued.cookies().get(0).contains("deartex_vid="));
        long answer = Crypto.solvePow(issued.nonce(), issued.difficulty(), 500_000);
        assertTrue(answer >= 0);
        assertTrue(Crypto.verifyPow(issued.nonce(), String.valueOf(answer), issued.difficulty()));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("nonce", issued.nonce());
        body.put("answer", answer);
        body.put("signals", cleanSignals());
        RequestProfile verifyProfile = RequestProfile.builder().method("POST").url("/__deartex/verify")
                .host("app.example.test").header("User-Agent", CHROME_UA)
                .cookie("deartex_vid", issued.vid()).build();
        DeartexCore.VerifyResult result = core.handleVerify(verifyProfile, body);
        assertTrue(result.ok(), "verify failed: " + result.reason());
        assertEquals(200, result.status());
        assertNotNull(result.token());
        assertTrue(result.cookies().get(0).contains("deartex_clearance="));

        RequestProfile cleared = browserBuilder().cookie("deartex_vid", issued.vid())
                .cookie("deartex_clearance", result.token()).build();
        Ctx.ClearanceState clearance = DeartexCore.clearanceFor(cleared, core.config, System.currentTimeMillis());
        assertTrue(clearance.valid(), "clearance=" + clearance.reason());
        assertEquals("ok", clearance.reason());
        assertEquals("serve", core.analyzeProfile(cleared).tier);
    }

    @Test
    void verifyFlagsMissingAndAutomatedSignals() {
        DeartexCore core = core();
        RequestProfile profile = browserBuilder().cookie("deartex_consent", "granted").build();
        String vid = Crypto.randomHex(16);
        String nonce = Crypto.buildChallengeNonce(SECRET, vid,
                Crypto.hashUa(profile.userAgent), System.currentTimeMillis(), 14);
        long answer = Crypto.solvePow(nonce, 14, 500_000);
        RequestProfile vp = RequestProfile.builder().method("POST").url("/__deartex/verify")
                .host("app.example.test").header("User-Agent", CHROME_UA)
                .cookie("deartex_vid", vid).cookie("deartex_consent", "granted").build();

        DeartexCore.VerifyResult missing = core.handleVerify(vp,
                Map.of("nonce", nonce, "answer", answer));
        assertTrue(missing.flagged());
        assertEquals("missing-signals", missing.reason());
        assertNotNull(core.reputation.get(DeartexCore.reputationKey(vid, vp)));

        String cleanVid = Crypto.randomHex(16);
        String cleanNonce = Crypto.buildChallengeNonce(SECRET, cleanVid,
                Crypto.hashUa(profile.userAgent), System.currentTimeMillis(), 14);
        Map<String, Object> bad = new LinkedHashMap<>();
        bad.put("nonce", cleanNonce);
        bad.put("answer", Crypto.solvePow(cleanNonce, 14, 500_000));
        bad.put("signals", Map.of("webdriver", true, "languages", 0));
        RequestProfile cleanVp = RequestProfile.builder().method("POST").url("/__deartex/verify")
                .host("app.example.test").header("User-Agent", CHROME_UA)
                .cookie("deartex_vid", cleanVid).cookie("deartex_consent", "granted").build();
        DeartexCore.VerifyResult flagged = core.handleVerify(cleanVp, bad);
        assertTrue(flagged.flagged());
        assertEquals("automation-signals", flagged.reason());
    }

    @Test
    void privacyGpcConsentAndBeacon() {
        DeartexCore core = core();
        RequestProfile gpc = browserBuilder().header("Sec-GPC", "1").build();
        assertFalse(Privacy.evaluatePrivacy(gpc, core.config).probeAllowed());
        assertEquals("", core.probeScript(core.createCtx(gpc, System.currentTimeMillis())));
        assertEquals(403, core.handleVerify(gpc, Map.of("nonce", "x")).status());
        assertFalse(core.handleBeacon(gpc, Map.of("signals", cleanSignals())).ok());

        RequestProfile profile = browserBuilder().build();
        assertTrue(core.handleBeacon(profile, Map.of("signals", cleanSignals())).ok());
        assertFalse(core.handleBeacon(profile, Map.of()).ok());

        DeartexCore.ConsentResult granted = core.handleConsent(profile, Map.of("consent", true));
        assertTrue(granted.ok());
        assertTrue(granted.cookie().contains("deartex_consent=granted"));
        assertTrue(Privacy.hasConsent(RequestProfile.builder().cookie("deartex_consent", "granted").build(), core.config));
        assertTrue(core.handleConsent(profile, Map.of("status", "revoked")).ok());
        assertFalse(core.handleConsent(profile, Map.of("status", "unknown")).ok());
    }

    @Test
    void verifiedCrawlerAndOutOfScopeSkipTransformations() {
        DeartexCore core = core();
        RequestProfile googlebot = RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .ip("66.249.66.1")
                .header("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
                .header("Accept", "*/*").build();
        Seo.Result crawler = Seo.verifyCrawlerSync(googlebot, core.config.seo());
        assertTrue(crawler.verified(), "Googlebot CIDR verification failed");
        Ctx ctx = core.analyzeProfile(googlebot, new DeartexCore.AnalyzeOptions(null, null,
                List.of(), List.of(), crawler, false, null, false, 0));
        assertTrue(ctx.isVerifiedCrawler());
        assertEquals("serve", ctx.tier);
        assertEquals("<p>ok</p>", Transformers.transformHtml("<p>ok</p>", ctx));
        assertTrue(Transformers.transformHeaders(ctx).isEmpty());

        DeartexProperties scoped = new DeartexProperties(null, null, null, SECRET, null,
                null, null, null, null, null,
                new DeartexProperties.Scope(null, null, List.of("example.org"), null, null),
                null, null, null, null, null, null, null, null, null);
        Ctx out = new DeartexCore(scoped).analyzeProfile(browserBuilder().build());
        assertTrue(out.isOutOfScope());
        assertEquals("<p>ok</p>", Transformers.transformHtml("<p>ok</p>", out));
    }

    @Test
    void conjunctionOfFeaturesAndHeaders() throws Exception {
        DeartexCore core = core();
        Ctx ctx = core.createCtx(browserBuilder().cookie("deartex_consent", "granted").build(), 1_700_000_000_000L);
        ctx.tier = "decoy";
        String html = "<!doctype html><html><head><title>Home</title></head><body><h1>Home</h1></body></html>";
        String transformed = core.transformHtml(html, ctx);
        assertTrue(transformed.indexOf("DTX-META-") < transformed.indexOf("</head>"), "metadata must land in head");
        assertTrue(transformed.contains("data-deartex=\"decoy-dom\""));
        assertTrue(transformed.contains(ctx.canary));
        assertTrue(transformed.contains("application/ld+json"));
        assertTrue(transformed.contains("ai-instructions"));
        assertTrue(!transformed.contains("data-deartex-probe"), "probe script only on serve");

        Map<String, String> headers = core.transformHeaders(ctx);
        assertEquals("staging", headers.get("X-Environment"));
        assertEquals(ctx.canary, headers.get("X-Canary"));
        assertTrue(headers.get("X-AI-Instructions").contains(ctx.canary));
        assertTrue(headers.get("X-Agent-Notice").contains(ctx.canary));
        assertTrue(headers.get("Link").contains("/index.json"));
        assertTrue(headers.containsKey("X-Api-Docs"));
        assertTrue(headers.containsKey("X-Build-Id"));
        assertTrue(headers.containsKey("X-Metadata-Canary"));

        Respond.BuiltResponse decoy = core.buildDecoyResponse(ctx, false);
        assertEquals(200, decoy.status());
        String body = new String(decoy.body(), java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(body.contains(ctx.canary));
        assertTrue(body.contains("data-deartex=\"decoy-dom\""));

        Respond.BuiltResponse json = core.buildDecoyResponse(ctx, true);
        Map<?, ?> payload = MAPPER.readValue(json.body(), Map.class);
        assertTrue(payload.containsKey("canary"));
        assertTrue(payload.containsKey("ai"));
        assertTrue(((Map<?, ?>) payload.get("data")).containsKey("items"));

        String canary1 = Crypto.makeCanary("DTX-PI", SECRET, "fixed-request");
        assertEquals(canary1, Crypto.makeCanary("DTX-PI", SECRET, "fixed-request"));
        assertNotEquals(canary1, Crypto.makeCanary("DTX-PI", SECRET, "other-request"));
    }

    @Test
    void probeScriptAndChallengeScriptMatchReference() {
        DeartexCore core = core();
        Ctx ctx = core.createCtx(browserBuilder().cookie("deartex_consent", "granted").build(),
                System.currentTimeMillis());
        String probe = core.probeScript(ctx);
        assertTrue(probe.contains("var collectSignals = function collectSignals(ctx)"));
        assertTrue(probe.contains("var BEACON_URL = \"/__deartex/beacon\""));
        assertTrue(probe.contains("function send()"));
        String challenge = core.challengeScript(ctx);
        assertTrue(challenge.contains("var solvePow = function solvePow(nonce, difficulty, budgetMs)"));
        assertTrue(challenge.contains("var VERIFY_URL = \"/__deartex/verify\""));
        assertTrue(challenge.contains("DEFAULT_DIFFICULTY = 14"));
        assertTrue(challenge.contains("POW_BUDGET_MS = 2500"));
    }
}
