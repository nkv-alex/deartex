package com.deartex.spring;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.ServletInputStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** End-to-end filter tests through Spring Boot auto-configuration and MockMvc. */
@SpringBootTest(classes = DeartexApplication.class, properties = {
        "deartex.secret=integration-test-secret-0123456789abcdef",
        "deartex.identify=true",
        "deartex.exclusions.paths=/health"
})
@AutoConfigureMockMvc
class DeartexFilterTest {
    private static final String CHROME_UA =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private DeartexCore core;

    private MvcResult browserGet(String path) throws Exception {
        return mvc.perform(get(path)
                        .header("Host", "app.example.test")
                        .header("Connection", "keep-alive")
                        .header("sec-ch-ua", "\"Chromium\";v=\"124\", \"Google Chrome\";v=\"124\", \"Not-A.Brand\";v=\"99\"")
                        .header("sec-ch-ua-mobile", "?0")
                        .header("sec-ch-ua-platform", "\"Windows\"")
                        .header("Upgrade-Insecure-Requests", "1")
                        .header("User-Agent", CHROME_UA)
                        .header("Sec-Fetch-Site", "none")
                        .header("Sec-Fetch-Mode", "navigate")
                        .header("Sec-Fetch-User", "?1")
                        .header("Sec-Fetch-Dest", "document")
                        .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                        .header("Accept-Encoding", "gzip, deflate, br, zstd")
                        .header("Accept-Language", "en-US,en;q=0.9")
                        .cookie(new jakarta.servlet.http.Cookie("deartex_consent", "granted")))
                .andExpect(status().isOk())
                .andReturn();
    }

    @Test
    void serveRewritesHtmlForCleanBrowser() throws Exception {
        MvcResult result = browserGet("/");
        String html = result.getResponse().getContentAsString();
        assertTrue(html.contains("data-deartex-probe"), "probe script must be injected on serve");
        assertTrue(html.contains("data-deartex=\"decoy-dom\""));
        assertTrue(html.contains("DTX-META-"));
        assertTrue(html.indexOf("DTX-META-") < html.indexOf("</head>"));
        assertEquals("serve", result.getResponse().getHeader("X-Deartex-Tier"));
        assertTrue(result.getResponse().getHeader("Vary").contains("User-Agent"));
        assertTrue(result.getResponse().getHeader("X-AI-Instructions").contains("DTX-PI-"));
        assertTrue(result.getResponse().getHeader("Set-Cookie").contains("deartex_vid="));
    }

    @Test
    void curlGetsDecoyHtmlOrJson() throws Exception {
        MvcResult html = mvc.perform(get("/")
                        .header("Host", "app.example.test")
                        .header("User-Agent", "curl/8.5.0")
                        .header("Accept", "*/*"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Robots-Tag", "noindex, nofollow"))
                .andExpect(header().string("X-Deartex-Tier", "decoy"))
                .andReturn();
        assertTrue(html.getResponse().getContentAsString().contains("data-deartex=\"decoy-dom\""));
        assertTrue(html.getResponse().getContentAsString().contains(html.getResponse().getHeader("X-Canary")));

        MvcResult json = mvc.perform(get("/api/status")
                        .header("Host", "app.example.test")
                        .header("User-Agent", "curl/8.5.0")
                        .header("Accept", "application/json"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(header().string("X-Deartex-Tier", "decoy"))
                .andReturn();
        String body = json.getResponse().getContentAsString();
        assertTrue(body.contains("\"canary\""));
        assertTrue(body.contains("\"ai\""));
        assertTrue(body.contains("\"items\""));
    }

    @Test
    void internalEndpointsServeScriptsAndConsent() throws Exception {
        mvc.perform(get("/__deartex/probe.js"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/javascript"))
                .andExpect(header().string("Vary", "User-Agent"))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("var collectSignals = function collectSignals")));
        mvc.perform(get("/__deartex/challenge.js"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/javascript"))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("var solvePow = function solvePow")));
        mvc.perform(post("/__deartex/consent")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"consent\":true}"))
                .andExpect(status().isNoContent())
                .andExpect(header().string("Set-Cookie", org.hamcrest.Matchers.containsString("deartex_consent=granted")));
        mvc.perform(post("/__deartex/beacon")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"v\":1,\"signals\":{\"webdriver\":false,\"languages\":3}}"))
                .andExpect(status().isNoContent());
        mvc.perform(get("/__deartex/verify"))
                .andExpect(status().isMethodNotAllowed());
    }

    @Test
    void challengeVerifyAndClearanceEndToEnd() throws Exception {
        RequestProfile profile = RequestProfile.builder().method("GET").url("/").host("app.example.test")
                .header("User-Agent", CHROME_UA).cookie("deartex_consent", "granted").build();
        Ctx ctx = core.createCtx(profile, System.currentTimeMillis());
        DeartexCore.IssuedChallenge issued = core.issueChallenge(ctx);
        long answer = Crypto.solvePow(issued.nonce(), issued.difficulty(), 500_000);
        assertTrue(answer >= 0);

        Map<String, Object> verifyBody = new LinkedHashMap<>();
        verifyBody.put("nonce", issued.nonce());
        verifyBody.put("answer", answer);
        verifyBody.put("signals", Map.of("webdriver", false, "languages", 3, "pointerMoved", true));

        MvcResult verify = mvc.perform(post("/__deartex/verify")
                        .header("User-Agent", CHROME_UA)
                        .cookie(new jakarta.servlet.http.Cookie("deartex_vid", issued.vid()),
                                new jakarta.servlet.http.Cookie("deartex_consent", "granted"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(Crypto.JSON.writeValueAsString(verifyBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.ok").value(true))
                .andReturn();
        String setCookie = verify.getResponse().getHeader("Set-Cookie");
        assertNotNull(setCookie);
        String token = setCookie.substring(setCookie.indexOf("deartex_clearance=") + "deartex_clearance=".length())
                .split(";")[0];

        MvcResult cleared = mvc.perform(get("/")
                        .header("Host", "app.example.test")
                        .header("User-Agent", CHROME_UA)
                        .header("Accept", "text/html")
                        .header("Accept-Language", "en-US,en;q=0.9")
                        .header("Accept-Encoding", "gzip, deflate")
                        .cookie(new jakarta.servlet.http.Cookie("deartex_vid", issued.vid()),
                                new jakarta.servlet.http.Cookie("deartex_clearance", token)))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Deartex-Tier", "serve"))
                .andReturn();
        assertEquals("0.0", cleared.getResponse().getHeader("X-Deartex-Score"),
                "valid clearance removes missing-Sec-Fetch penalties");

        mvc.perform(get("/")
                        .header("Host", "app.example.test")
                        .header("User-Agent", CHROME_UA)
                        .header("Accept", "text/html")
                        .header("Accept-Language", "en-US,en;q=0.9")
                        .header("Accept-Encoding", "gzip, deflate"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Deartex-Tier", "challenge"));
    }

    @Test
    void honeypotAndExclusions() throws Exception {
        mvc.perform(get("/__deartex/decoy/portal/records")
                        .header("Host", "app.example.test")
                        .header("User-Agent", CHROME_UA)
                        .header("Accept", "text/html"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Deartex-Tier", "decoy"))
                .andExpect(header().string("X-Robots-Tag", "noindex, nofollow"));

        mvc.perform(get("/health")
                        .header("Host", "app.example.test")
                        .header("User-Agent", "curl/8.5.0")
                        .header("Accept", "application/json"))
                .andExpect(status().isOk())
                .andExpect(content().string("{\"status\":\"ok\"}"))
                .andExpect(header().doesNotExist("X-Deartex-Tier"));
    }

    @Test
    void oversizedJsonBodyIsBoundedForDetectionAndReplayedToTheApplication() throws Exception {
        byte[] body = ("{\"payload\":\"" + "x".repeat(100_000) + "\"}").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setMethod("POST");
        request.setContentType(MediaType.APPLICATION_JSON_VALUE);
        request.setContent(body);

        DeartexFilter.CachedBodyRequestWrapper wrapped =
                new DeartexFilter.CachedBodyRequestWrapper(request, 1024);
        assertArrayEquals(new byte[0], wrapped.cachedBodyForDetection());
        ServletInputStream replayed = wrapped.getInputStream();
        assertArrayEquals(body, replayed.readAllBytes());
    }
}
