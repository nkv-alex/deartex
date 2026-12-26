'use strict';

/**
 * Small in-memory reputation table keyed by hashed visitor identifiers.
 * Entries expire; the table is bounded to maxEntries (oldest evicted first).
 */
class ReputationStore {
  constructor(options = {}) {
    this.maxEntries = Math.max(10, Number(options.maxEntries) || 5000);
    this.ttlMs = Math.max(1000, Number(options.ttlMs) || 30 * 60 * 1000);
    this.map = new Map();
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
  }

  _prune() {
    const now = this.now();
    for (const [key, entry] of this.map) {
      if (entry.until <= now) this.map.delete(key);
    }
    while (this.map.size > this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }

  flag(key, reason = 'automation', ttlMs) {
    if (!key) return;
    const ttl = Math.max(1000, Number(ttlMs) || this.ttlMs);
    this.map.delete(key);
    this.map.set(key, {
      flagged: true,
      reason: String(reason).slice(0, 120),
      flaggedAt: this.now(),
      until: this.now() + ttl,
    });
    this._prune();
  }

  get(key) {
    if (!key) return null;
    const entry = this.map.get(key);
    if (!entry) return null;
    if (entry.until <= this.now()) {
      this.map.delete(key);
      return null;
    }
    return { ...entry };
  }

  isFlagged(key) {
    const entry = this.get(key);
    return Boolean(entry && entry.flagged);
  }

  unflag(key) {
    this.map.delete(key);
  }

  clear() {
    this.map.clear();
  }

  get size() {
    this._prune();
    return this.map.size;
  }
}

module.exports = { ReputationStore };
