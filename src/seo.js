'use strict';

const dns = require('node:dns/promises');
const net = require('node:net');
const { normalizeIp } = require('./utils/headers');

const VERIFIED_CRAWLERS = [
  {
    name: 'googlebot',
    cidrs: [
      // Exact CIDR collapse of Google's published common-crawlers.json (2026-12-25).
      '34.22.85.0/27', '34.64.82.64/28', '34.65.242.112/28', '34.80.50.80/28',
      '34.88.194.0/28', '34.89.10.80/28', '34.89.198.80/28', '34.96.162.48/28',
      '34.100.182.96/28', '34.101.50.144/28', '34.118.66.0/28', '34.118.254.0/28',
      '34.126.178.96/28', '34.146.150.144/28', '34.147.110.144/28', '34.151.74.144/28',
      '34.152.50.64/28', '34.154.114.144/28', '34.155.98.32/28', '34.165.18.176/28',
      '34.175.160.64/28', '34.176.130.16/28', '35.247.243.240/28',
      '66.249.64.0/23', '66.249.66.0/24', '66.249.67.0/26', '66.249.67.64/27',
      '66.249.68.0/22', '66.249.72.0/22', '66.249.76.0/23', '66.249.78.0/24',
      '66.249.79.0/26', '66.249.79.64/27', '66.249.79.128/25',
      '192.178.4.0/24', '192.178.5.0/27', '192.178.6.0/23',
      '2001:4860:4801:2::/64', '2001:4860:4801:c::/64', '2001:4860:4801:f::/64',
      '2001:4860:4801:10::/60', '2001:4860:4801:20::/59', '2001:4860:4801:40::/61',
      '2001:4860:4801:48::/62', '2001:4860:4801:4c::/63', '2001:4860:4801:4e::/64',
      '2001:4860:4801:50::/61', '2001:4860:4801:58::/63', '2001:4860:4801:60::/59',
      '2001:4860:4801:80::/61', '2001:4860:4801:88::/64', '2001:4860:4801:90::/61',
      '2001:4860:4801:a0::/61', '2001:4860:4801:a8::/62', '2001:4860:4801:ac::/63',
      '2001:4860:4801:ae::/64', '2001:4860:4801:b0::/62', '2001:4860:4801:b4::/63',
      '2001:4860:4801:b6::/64',
    ],
    uaPatterns: [/\bGooglebot(?:-[A-Za-z]+)?\b/i, /\bGoogle-InspectionTool\b/i],
    dnsSuffixes: ['googlebot.com', 'google.com'],
  },
  {
    name: 'bingbot',
    cidrs: [
      '157.55.39.0/24', '207.46.13.0/24', '40.77.167.0/24', '13.66.139.0/24',
      '13.66.144.0/24', '52.167.144.0/24', '13.67.10.16/28', '13.69.66.240/28',
      '13.71.172.224/28', '139.217.52.0/28', '52.130.224.112/28', '191.233.204.224/28',
      '20.36.108.32/28', '20.43.120.16/28', '40.79.131.208/28', '40.79.186.176/28',
      '52.231.148.0/28', '20.79.107.240/28', '51.105.67.0/28', '20.125.163.80/28',
      '40.77.188.0/22', '65.55.210.0/24', '199.30.24.0/23', '40.77.202.0/24',
      '40.77.139.0/25', '20.74.197.0/28', '20.15.133.160/27', '40.77.177.0/24',
      '40.77.178.0/23',
    ],
    uaPatterns: [/\bbingbot\b/i],
    dnsSuffixes: ['search.msn.com'],
  },
];

function ipv4Number(ip) {
  if (net.isIP(ip) !== 4) return null;
  return ip.split('.').reduce((value, part) => ((value << 8n) | BigInt(Number(part))), 0n);
}

function ipv6Number(ip) {
  if (net.isIP(ip) !== 6) return null;
  let value = ip.toLowerCase().split('%')[0];
  if (value.includes('.')) {
    const lastColon = value.lastIndexOf(':');
    const v4 = ipv4Number(value.slice(lastColon + 1));
    if (v4 === null) return null;
    value = `${value.slice(0, lastColon)}:${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = value.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  if (halves.length > 2) return null;
  const fill = halves.length === 2 ? 8 - left.length - right.length : 0;
  const groups = halves.length === 2 ? [...left, ...Array(fill).fill('0'), ...right] : left;
  if (groups.length !== 8 || groups.some((part) => !/^[0-9a-f]{1,4}$/.test(part))) return null;
  return groups.reduce((number, part) => (number << 16n) | BigInt(parseInt(part, 16)), 0n);
}

function cidrContains(ip, cidr) {
  if (typeof cidr !== 'string') return false;
  const [rawBase, rawBits] = cidr.split('/');
  const candidate = normalizeIp(ip);
  const base = normalizeIp(rawBase);
  const version = net.isIP(candidate);
  if (!version || net.isIP(base) !== version) return false;
  const width = version === 4 ? 32 : 128;
  const bits = rawBits === undefined ? width : Number(rawBits);
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return false;
  const toNumber = version === 4 ? ipv4Number : ipv6Number;
  const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(width - bits);
  return (toNumber(candidate) & mask) === (toNumber(base) & mask);
}

function matchesCrawlerUserAgent(userAgent, seoConfig = {}) {
  const ua = String(userAgent || '');
  for (const crawler of VERIFIED_CRAWLERS) {
    if (crawler.uaPatterns.some((pattern) => pattern.test(ua))) return crawler;
  }
  return null;
}

function isInVerifiedRange(ip, seoConfig = {}) {
  const customCidrs = Array.isArray(seoConfig.extraCidrs) ? seoConfig.extraCidrs : [];
  for (const cidr of customCidrs) {
    if (cidrContains(ip, cidr)) return { verified: true, crawler: 'custom', range: cidr };
  }
  for (const crawler of VERIFIED_CRAWLERS) {
    for (const cidr of crawler.cidrs) {
      if (cidrContains(ip, cidr)) return { verified: true, crawler: crawler.name, range: cidr };
    }
  }
  return { verified: false, crawler: null, range: null };
}

function verifyCrawlerSync({ ip, userAgent }, seoConfig = {}) {
  for (const cidr of (Array.isArray(seoConfig.extraCidrs) ? seoConfig.extraCidrs : [])) {
    if (cidrContains(ip, cidr)) return { verified: true, crawler: 'custom', method: 'cidr', range: cidr };
  }
  const uaCrawler = matchesCrawlerUserAgent(userAgent, seoConfig);
  if (!uaCrawler) return { verified: false, crawler: null, method: null };
  for (const cidr of uaCrawler.cidrs) {
    if (cidrContains(ip, cidr)) {
      return { verified: true, crawler: uaCrawler.name, method: 'cidr', range: cidr };
    }
  }
  return { verified: false, crawler: null, method: null };
}

function matchesSuffix(host, suffix) {
  const name = String(host || '').toLowerCase().replace(/\.$/, '');
  const allowed = String(suffix || '').toLowerCase().replace(/^\./, '').replace(/\.$/, '');
  return Boolean(allowed && (name === allowed || name.endsWith(`.${allowed}`)));
}

function withTimeout(promise, timeoutMs) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('DNS verification timed out')), timeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
    }),
  ]).finally(() => clearTimeout(timer));
}

async function verifyCrawlerDns({ ip, userAgent }, seoConfig = {}, resolver = dns) {
  const crawler = matchesCrawlerUserAgent(userAgent, seoConfig);
  const candidate = normalizeIp(ip);
  if (!crawler || !net.isIP(candidate)) return { verified: false, crawler: null, method: null };
  const suffixes = crawler.dnsSuffixes.concat(
    (Array.isArray(seoConfig.extraDomains) ? seoConfig.extraDomains : []).map(String)
  );
  const timeoutMs = Number(seoConfig.dnsTimeoutMs) || 1500;
  try {
    const ptrs = await withTimeout(Promise.resolve(resolver.reverse(candidate)), timeoutMs);
    for (const ptr of Array.isArray(ptrs) ? ptrs : []) {
      if (!suffixes.some((suffix) => matchesSuffix(ptr, suffix))) continue;
      const host = String(ptr).replace(/\.$/, '');
      const forward = await withTimeout(Promise.allSettled([
        resolver.resolve4(host),
        resolver.resolve6(host),
      ]), timeoutMs);
      const addresses = forward
        .filter((result) => result.status === 'fulfilled' && Array.isArray(result.value))
        .flatMap((result) => result.value)
        .map(normalizeIp);
      if (addresses.includes(candidate)) {
        return { verified: true, crawler: crawler.name, method: 'rdns+forward', ptr: host };
      }
    }
  } catch {
    return { verified: false, crawler: null, method: null };
  }
  return { verified: false, crawler: null, method: null };
}

function createCrawlerCache(ttlMs, negativeTtlMs) {
  const entries = new Map();
  const maxEntries = 5000;
  const positiveTtl = Math.max(0, Number(ttlMs) || 0);
  const negativeTtl = Math.max(0, Number(negativeTtlMs) || 0);
  return {
    get(key) {
      const entry = entries.get(key);
      if (!entry) return null;
      if (entry.expiresAt <= Date.now()) {
        entries.delete(key);
        return null;
      }
      return { ...entry.value };
    },
    set(key, value) {
      const ttl = value && value.verified ? positiveTtl : negativeTtl;
      if (ttl === 0) {
        entries.delete(key);
        return;
      }
      if (!entries.has(key) && entries.size >= maxEntries) {
        entries.delete(entries.keys().next().value);
      }
      entries.set(key, { value: { ...value }, expiresAt: Date.now() + ttl });
    },
    clear() {
      entries.clear();
    },
  };
}

module.exports = {
  VERIFIED_CRAWLERS,
  isInVerifiedRange,
  matchesCrawlerUserAgent,
  verifyCrawlerSync,
  verifyCrawlerDns,
  createCrawlerCache,
  cidrContains,
};
