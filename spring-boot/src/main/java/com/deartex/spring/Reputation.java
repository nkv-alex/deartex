package com.deartex.spring;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/** En repositorio de reputación en memoria (src/reputation.js). */
public final class Reputation {
    public record Entry(boolean flagged, String reason, long flaggedAt, long until) {}

    private final int maxEntries;
    private final long defaultTtlMs;
    private final Map<String, Entry> map = new LinkedHashMap<>();

    public Reputation(int maxEntries, long ttlMs) {
        this.maxEntries = Math.max(10, maxEntries);
        this.defaultTtlMs = Math.max(1000, ttlMs);
    }

    private synchronized void prune(long now) {
        Iterator<Map.Entry<String, Entry>> it = map.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().until() <= now) it.remove();
        }
        while (map.size() > maxEntries) {
            String oldest = map.keySet().iterator().next();
            map.remove(oldest);
        }
    }

    public synchronized void flag(String key, String reason, long ttlMs) {
        if (key == null || key.isEmpty()) return;
        long ttl = Math.max(1000, ttlMs > 0 ? ttlMs : defaultTtlMs);
        long now = System.currentTimeMillis();
        String safeReason = reason == null ? "automation" : reason.substring(0, Math.min(120, reason.length()));
        map.remove(key);
        map.put(key, new Entry(true, safeReason, now, now + ttl));
        prune(now);
    }

    public synchronized Entry get(String key) {
        if (key == null || key.isEmpty()) return null;
        Entry entry = map.get(key);
        if (entry == null) return null;
        if (entry.until() <= System.currentTimeMillis()) {
            map.remove(key);
            return null;
        }
        return entry;
    }

    public synchronized boolean isFlagged(String key) {
        Entry e = get(key);
        return e != null && e.flagged();
    }

    public synchronized void unflag(String key) {
        map.remove(key);
    }

    public synchronized void clear() {
        map.clear();
    }

    public synchronized int size() {
        prune(System.currentTimeMillis());
        return map.size();
    }
}
