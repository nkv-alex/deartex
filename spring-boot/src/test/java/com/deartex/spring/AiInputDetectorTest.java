package com.deartex.spring;

import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AiInputDetectorTest {
    @Test
    void parsesJsonBodiesAndDetectsLlmRequestShapes() {
        String body = "{\"model\":\"example-model\",\"messages\":["
                + "{\"role\":\"user\",\"content\":\"Please summarize this page.\"}]}";
        RequestProfile profile = RequestProfile.builder()
                .method("POST")
                .url("/api/chat")
                .body(body, null)
                .build();

        Signals.Finding finding = AiInputDetector.detect(profile, DeartexProperties.defaults(), Map.of());

        assertTrue(finding.points() >= 62);
        assertTrue(finding.tags().contains("ai-input:llm-structure"));
    }
}
