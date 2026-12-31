package com.deartex.spring;

import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** GPC/DNT, consentimiento y dificultad adaptativa del challenge (src/privacy.js). */
public final class Privacy {
    private static final Pattern MOBILE_UA = Pattern.compile(
            "\\b(?:android|iphone|ipad|ipod|mobile)\\b", Pattern.CASE_INSENSITIVE);

    private Privacy() {}

    public record State(boolean probeAllowed, boolean fingerprintingAllowed, boolean respectGpc,
                        boolean consented, boolean minimalSignals, int difficulty, long powBudgetMs) {}

    public static boolean hasConsent(RequestProfile profile, DeartexProperties config) {
        String name = config != null && config.privacy() != null && config.privacy().consentCookie() != null
                ? config.privacy().consentCookie() : "deartex_consent";
        return profile != null && "granted".equals(profile.cookies.get(name));
    }

    public static boolean respectsGpc(RequestProfile profile, DeartexProperties config) {
        if (config == null || config.privacy() == null || Boolean.FALSE.equals(config.privacy().respectGpc())) return false;
        Map<String, String> headers = profile == null ? Map.of() : profile.headers;
        return "1".equals(Utils.header(headers, "sec-gpc").trim())
                || "1".equals(Utils.header(headers, "dnt").trim());
    }

    public static State evaluatePrivacy(RequestProfile profile, DeartexProperties config) {
        DeartexProperties.Privacy privacy = config.privacy();
        DeartexProperties.Challenge challenge = config.challenge();
        boolean consented = hasConsent(profile, config);
        boolean respectGpc = respectsGpc(profile, config);
        boolean enabled = Boolean.TRUE.equals(privacy.enabled());
        boolean fingerprintingAllowed = enabled && !respectGpc
                && (consented || Boolean.FALSE.equals(privacy.minimizeFingerprinting()));
        Map<String, String> headers = profile == null ? Map.of() : profile.headers;
        boolean saveData = "on".equals(Utils.header(headers, "save-data").trim().toLowerCase(Locale.ROOT));
        String ua = profile == null ? "" : profile.userAgent;
        boolean mobile = "?1".equals(Utils.header(headers, "sec-ch-ua-mobile").trim())
                || MOBILE_UA.matcher(ua).find();
        int difficulty = challenge.difficulty();
        if (respectGpc) difficulty = 0;
        else if (saveData) difficulty = challenge.saveDataDifficulty();
        else if (mobile) difficulty = Math.min(difficulty, challenge.mobileMaxDifficulty());
        boolean probeAllowed = enabled && !respectGpc
                && (!Boolean.TRUE.equals(privacy.requireConsent()) || consented);
        return new State(probeAllowed, fingerprintingAllowed, respectGpc, consented,
                !fingerprintingAllowed, difficulty, challenge.maxPowBudgetMs());
    }

    public static String serializeConsentCookie(DeartexProperties config, RequestProfile profile, String value) {
        boolean accepted = "granted".equals(value);
        int maxAge = accepted ? (int) (config.privacy().consentTtlMs() / 1000) : 0;
        return Utils.serializeCookie(config.privacy().consentCookie(), accepted ? "granted" : "",
                maxAge, "/", true, "Strict", profile != null && profile.isTls);
    }
}
