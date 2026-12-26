'use strict';

const { header, serializeCookie } = require('./utils/headers');

function hasConsent(profile, config) {
  const name = config && config.privacy && config.privacy.consentCookie || 'deartex_consent';
  return Boolean(profile && profile.cookies && profile.cookies[name] === 'granted');
}

function respectsGpc(profile, config) {
  if (!config || !config.privacy || config.privacy.respectGpc === false) return false;
  const headers = profile && profile.headers || {};
  return header(headers, 'sec-gpc').trim() === '1' || header(headers, 'dnt').trim() === '1';
}

function evaluatePrivacy(profile, config) {
  const privacy = config.privacy || {};
  const consented = hasConsent(profile, config);
  const respectGpc = respectsGpc(profile, config);
  const enabled = privacy.enabled !== false;
  const fingerprintingAllowed = enabled && !respectGpc && (consented || privacy.minimizeFingerprinting === false);
  const challenge = config.challenge || {};
  const headers = profile && profile.headers || {};
  const saveData = header(headers, 'save-data').trim().toLowerCase() === 'on';
  const mobile = header(headers, 'sec-ch-ua-mobile').trim() === '?1' || /\b(?:android|iphone|ipad|ipod|mobile)\b/i.test(profile && profile.userAgent || '');
  let difficulty = Number(challenge.difficulty) || 0;
  if (respectGpc) difficulty = 0;
  else if (saveData) difficulty = Number(challenge.saveDataDifficulty) || 0;
  else if (mobile) difficulty = Math.min(difficulty, Number(challenge.mobileMaxDifficulty) || 0);
  return {
    probeAllowed: enabled && !respectGpc && (privacy.requireConsent !== true || consented),
    fingerprintingAllowed,
    respectGpc,
    consented,
    minimalSignals: !fingerprintingAllowed,
    difficulty,
    powBudgetMs: Math.max(0, Number(challenge.maxPowBudgetMs) || 0),
  };
}

function serializeConsentCookie(config, profile, value = 'granted') {
  const privacy = config.privacy || {};
  const accepted = value === 'granted';
  return serializeCookie(privacy.consentCookie || 'deartex_consent', accepted ? 'granted' : '', {
    maxAge: accepted ? Math.floor((Number(privacy.consentTtlMs) || 0) / 1000) : 0,
    path: '/',
    httpOnly: true,
    sameSite: 'Strict',
    secure: Boolean(profile && profile.isTls),
  });
}

module.exports = { hasConsent, respectsGpc, evaluatePrivacy, serializeConsentCookie };
