package com.deartex.spring;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.function.DoubleSupplier;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Proof-of-work, HMAC nonces/tokens, deterministic RNG and canaries.
 * Wire formats are identical to the Node package ({@code src/challenge.js}).
 */
public final class Crypto {
    public static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RNG = new SecureRandom();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private Crypto() {}

    public static String randomHex(int byteCount) {
        byte[] bytes = new byte[byteCount];
        RNG.nextBytes(bytes);
        StringBuilder out = new StringBuilder(byteCount * 2);
        for (byte b : bytes) out.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        return out.toString();
    }

    /** FNV-1a 32-bit over UTF-8 bytes, returned as an unsigned 32-bit long. */
    public static long fnv1a32(String input) {
        byte[] bytes = String.valueOf(input == null ? "" : input).getBytes(StandardCharsets.UTF_8);
        long hash = 0x811c9dc5L;
        for (byte b : bytes) {
            hash ^= (b & 0xffL);
            hash = (hash * 0x01000193L) & 0xFFFFFFFFL;
        }
        return hash;
    }

    /** 2 ** (32 - difficulty) as an unsigned long. */
    public static long powLimit(int difficulty) {
        int d = Math.max(0, Math.min(32, difficulty));
        return d == 0 ? 0x100000000L : (1L << (32 - d));
    }

    public static boolean verifyPow(String nonce, String answer, int difficulty) {
        if (nonce == null || answer == null || !answer.matches("\\d+")) return false;
        try {
            long a = Long.parseLong(answer);
            if (a < 0) return false;
        } catch (NumberFormatException e) {
            return false;
        }
        return fnv1a32(nonce + ":" + answer) < powLimit(difficulty);
    }

    /** Reference solver used by tooling and tests; returns -1 when not found. */
    public static long solvePow(String nonce, int difficulty, long maxIterations) {
        long limit = powLimit(difficulty);
        for (long answer = 0; answer < maxIterations; answer++) {
            if (fnv1a32(nonce + ":" + answer) < limit) return answer;
        }
        return -1;
    }

    public static byte[] keyBytes(String secret) {
        return sha256(String.valueOf(secret == null ? "" : secret));
    }

    public static byte[] sha256(String data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String sha256Hex(String data) {
        return hex(sha256(data));
    }

    public static String hmacHex(byte[] key, String data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            return hex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    public static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
        return out.toString();
    }

    public static boolean safeEqual(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    public static String hashUa(String ua) {
        return sha256Hex(ua == null ? "" : ua).substring(0, 16);
    }

    public static String hashIp(String ip) {
        return sha256Hex(ip == null ? "" : ip).substring(0, 16);
    }

    public static String sign(byte[] key, String data) {
        return hmacHex(key, data);
    }

    public static String buildChallengeNonce(String secret, String vid, String uaHash, long nowMs, Integer difficulty) {
        String ts = Long.toString(nowMs, 36);
        boolean hasDifficulty = difficulty != null && difficulty >= 0 && difficulty <= 24;
        String d = hasDifficulty ? String.valueOf(difficulty) : null;
        String message = "nonce:" + ts + ":" + (d == null ? "" : d + ":") + nz(vid) + ":" + nz(uaHash);
        String sig = sign(keyBytes(secret), message).substring(0, 24);
        return d == null ? ts + "." + sig : ts + "." + d + "." + sig;
    }

    public static boolean verifyChallengeNonce(String nonce, String secret, String vid, String uaHash,
                                               long nowMs, long nonceTtlMs) {
        if (nonce == null) return false;
        String[] parts = nonce.split("\\.", -1);
        if (parts.length != 2 && parts.length != 3) return false;
        String ts36 = parts[0];
        Integer difficulty = null;
        String rawDifficulty = null;
        String sig;
        if (parts.length == 3) {
            rawDifficulty = parts[1];
            if (!rawDifficulty.matches("(0|[1-9]\\d?)")) return false;
            difficulty = Integer.parseInt(rawDifficulty);
            if (difficulty > 24) return false;
            sig = parts[2];
        } else {
            sig = parts[1];
        }
        long ts;
        try {
            ts = Long.parseLong(ts36, 36);
        } catch (NumberFormatException e) {
            return false;
        }
        if (nowMs - ts > nonceTtlMs || ts - nowMs > 60_000L) return false;
        String message = "nonce:" + ts36 + ":" + (rawDifficulty == null ? "" : rawDifficulty + ":") + nz(vid) + ":" + nz(uaHash);
        String expected = sign(keyBytes(secret), message).substring(0, 24);
        return safeEqual(sig, expected);
    }

    public static Integer challengeNonceDifficulty(String nonce) {
        if (nonce == null) return null;
        String[] parts = nonce.split("\\.", -1);
        if (parts.length != 3 || !parts[1].matches("(0|[1-9]\\d?)")) return null;
        int d = Integer.parseInt(parts[1]);
        return d <= 24 ? d : null;
    }

    public static String base64UrlEncode(String value) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    public static String base64UrlDecode(String value) {
        return new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8);
    }

    public static String issueClearanceToken(String secret, Map<String, Object> payload) {
        try {
            String body = base64UrlEncode(JSON.writeValueAsString(payload));
            String sig = sign(keyBytes(secret), "clearance:" + body).substring(0, 32);
            return body + "." + sig;
        } catch (Exception e) {
            throw new IllegalStateException("Cannot serialize clearance payload", e);
        }
    }

    public record TokenResult(boolean valid, String reason, Map<String, Object> payload) {}

    public static TokenResult verifyClearanceToken(String token, String secret, long nowMs,
                                                    String vid, String uaHash, String ipHash) {
        if (token == null || !token.contains(".")) return new TokenResult(false, "malformed", null);
        int idx = token.lastIndexOf('.');
        String body = token.substring(0, idx);
        String sig = token.substring(idx + 1);
        String expected = sign(keyBytes(secret), "clearance:" + body).substring(0, 32);
        if (!safeEqual(sig, expected)) return new TokenResult(false, "bad-signature", null);
        Map<String, Object> payload;
        try {
            payload = JSON.readValue(base64UrlDecode(body), MAP_TYPE);
        } catch (Exception e) {
            return new TokenResult(false, "bad-payload", null);
        }
        if (payload == null) return new TokenResult(false, "bad-payload", null);
        Object e = payload.get("e");
        if (!(e instanceof Number exp) || exp.longValue() <= nowMs) {
            return new TokenResult(false, "expired", payload);
        }
        if (vid != null && !vid.equals(payload.get("v"))) return new TokenResult(false, "vid-mismatch", payload);
        if (uaHash != null && !uaHash.equals(payload.get("u"))) return new TokenResult(false, "ua-mismatch", payload);
        if (ipHash != null && !ipHash.equals(payload.get("i"))) return new TokenResult(false, "ip-mismatch", payload);
        return new TokenResult(true, "ok", payload);
    }

    /** HMAC-SHA256 hex with the raw secret bytes (matches src/utils/random.js). */
    public static String hmacRawHex(String secret, String data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(
                    nz(secret).getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return hex(mac.doFinal(nz(data).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** Deterministic key derivation (matches deriveSeed in src/utils/random.js). */
    public static String deriveSeed(String secret, String... parts) {
        return hmacRawHex(secret, String.join(":", parts));
    }

    /** Deterministic canary like 'DTX-PI-4F2A9C1B'. */
    public static String makeCanary(String prefix, String secret, String requestId) {
        String p = prefix == null || prefix.isBlank() ? "DTX-PI" : prefix.replaceAll("\\s+", "");
        String digest = hmacRawHex(secret, "canary:" + nz(requestId)).substring(0, 8).toUpperCase();
        return p + "-" + digest;
    }

    /** Deterministic mulberry32 PRNG seeded from a string. */
    public static DoubleSupplier makeRng(String seed) {
        long[] state = {fnv1a32(seed)};
        return () -> {
            state[0] = (state[0] + 0x6d2b79f5L) & 0xFFFFFFFFL;
            long t = state[0];
            t = ((t ^ (t >>> 15)) * (t | 1L)) & 0xFFFFFFFFL;
            t ^= (t + (((t ^ (t >>> 7)) * (t | 61L)) & 0xFFFFFFFFL)) & 0xFFFFFFFFL;
            return ((t ^ (t >>> 14)) & 0xFFFFFFFFL) / 4294967296.0;
        };
    }

    private static String nz(String value) {
        return value == null ? "" : value;
    }
}
