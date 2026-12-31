package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Composition of HTML and response-header transformers (src/transformers/index.js). */
public final class Transformers {
    private Transformers() {}

    public static boolean shouldTransformContent(Ctx ctx, DeartexProperties config) {
        if (ctx == null || config == null) return false;
        if (ctx.isVerifiedCrawler() || ctx.isOutOfScope()) return false;
        if ("serve".equals(ctx.tier) && Boolean.TRUE.equals(config.seo().strictEquivalence())) return false;
        return !"serve".equals(ctx.tier) || Boolean.TRUE.equals(config.transform().applyOnServe());
    }

    public static String transformHtml(String html, Ctx ctx) {
        if (html == null || html.isEmpty() || ctx == null) return html;
        DeartexProperties config = ctx.config;
        if (ctx.isVerifiedCrawler() || ctx.isOutOfScope()) return html;
        boolean isServe = "serve".equals(ctx.tier);
        if (isServe && Boolean.TRUE.equals(config.seo().strictEquivalence())) return html;
        String out = html;
        if (shouldTransformContent(ctx, config)) {
            if (Boolean.TRUE.equals(config.transform().metadata())
                    && Boolean.TRUE.equals(config.metadata().enabled())) {
                out = Metadata.injectMetadata(out, ctx);
            }
            if (Boolean.TRUE.equals(config.transform().prompt())
                    && Boolean.TRUE.equals(config.promptInjection().enabled())) {
                out = PromptInjection.injectPrompt(out, ctx);
            }
            if (Boolean.TRUE.equals(config.transform().html())) {
                out = HtmlInjection.injectHtml(out, ctx);
            }
        }
        if (isServe && ctx.privacy.probeAllowed()
                && Boolean.TRUE.equals(config.transform().probe())
                && Boolean.TRUE.equals(config.detectors().browser().enabled())) {
            String probePath = config.detectors().browser().probePath();
            if (probePath != null && !probePath.isEmpty() && !out.contains("data-deartex-probe")) {
                String tag = "<script src=\"" + Utils.escapeAttr(probePath) + "\" defer data-deartex-probe=\"1\"></script>";
                out = Utils.insertBeforeBody(out, tag);
            }
        }
        return out;
    }

    public static Map<String, String> transformHeaders(Ctx ctx) {
        Map<String, String> out = new LinkedHashMap<>();
        if (ctx == null) return out;
        DeartexProperties config = ctx.config;
        if (ctx.isVerifiedCrawler() || ctx.isOutOfScope()
                || ("serve".equals(ctx.tier) && Boolean.TRUE.equals(config.seo().strictEquivalence()))) {
            return out;
        }
        Map<String, String> additions = new LinkedHashMap<>();
        if (Boolean.TRUE.equals(config.transform().metadata())
                && Boolean.TRUE.equals(config.metadata().enabled())
                && Boolean.TRUE.equals(config.metadata().headers())) {
            additions.putAll(Metadata.metadataHeaders(ctx));
        }
        if (Boolean.TRUE.equals(config.transform().prompt())
                && Boolean.TRUE.equals(config.promptInjection().enabled())
                && Boolean.TRUE.equals(config.promptInjection().channels().headers())) {
            additions.putAll(PromptInjection.promptHeaders(ctx));
        }
        mergeHeaders(out, additions);
        return out;
    }

    /** Merge additional headers without overwriting real ones, except appending Link. */
    public static void mergeHeaders(Map<String, String> target, Map<String, String> additions) {
        if (target == null || additions == null) return;
        for (Map.Entry<String, String> entry : additions.entrySet()) {
            if (entry.getValue() == null) continue;
            String key = entry.getKey();
            String existingKey = findHeaderKey(target, key);
            if ("link".equalsIgnoreCase(key) && existingKey != null) {
                String existing = target.get(existingKey);
                if (!existing.contains(entry.getValue())) {
                    target.put(existingKey, existing + ", " + entry.getValue());
                }
            } else if (existingKey == null) {
                target.put(key, entry.getValue());
            }
        }
    }

    private static String findHeaderKey(Map<String, String> headers, String name) {
        for (String key : headers.keySet()) {
            if (key.toLowerCase(Locale.ROOT).equals(name.toLowerCase(Locale.ROOT))) return key;
        }
        return null;
    }
}
