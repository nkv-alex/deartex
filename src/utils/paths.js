'use strict';

/** Path matching helpers. Strings are exact or boundary-prefix matches; RegExp are tested. */

function stripQuery(url) {
  const value = String(url || '/');
  const idx = value.indexOf('?');
  return idx === -1 ? value : value.slice(0, idx);
}

/** True when path equals prefix or is under prefix/ (boundary-aware). */
function isUnderPrefix(path, prefix) {
  if (!prefix) return false;
  const p = String(path || '/');
  let base = String(prefix);
  if (base.length > 1 && base.endsWith('/')) base = base.slice(0, -1);
  return p === base || p.startsWith(`${base}/`);
}

function pathMatches(path, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const p = String(path || '/');
  for (const pattern of patterns) {
    if (pattern instanceof RegExp) {
      pattern.lastIndex = 0;
      if (pattern.test(p)) return true;
    } else if (typeof pattern === 'string' && pattern) {
      if (isUnderPrefix(p, pattern)) return true;
    }
  }
  return false;
}

function appendVary(existing, value) {
  const wanted = String(value || '').trim();
  if (!wanted) return existing || '';
  const current = String(existing || '').trim();
  if (!current) return wanted;
  const have = current.toLowerCase().split(',').map((s) => s.trim());
  const add = wanted.split(',').map((s) => s.trim()).filter((s) => s && !have.includes(s.toLowerCase()));
  if (add.length === 0) return current;
  return `${current}, ${add.join(', ')}`;
}

module.exports = { stripQuery, isUnderPrefix, pathMatches, appendVary };
