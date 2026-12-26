'use strict';

const DETECTOR_NAMES = ['webfetch', 'curlJs', 'browser', 'aiInput', 'handshake'];

function toStringList(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const item of value) {
    if (typeof item === 'string' && item && !out.includes(item)) out.push(item);
  }
  return out;
}

function normalizeFinding(raw, detectorName) {
  const source = raw && typeof raw === 'object' ? raw : {};
  const pointsRaw = Number(source.points);
  const points = Number.isFinite(pointsRaw) ? Math.max(0, Math.min(100, pointsRaw)) : 0;
  let evidence = {};
  if (source.evidence && typeof source.evidence === 'object' && !Array.isArray(source.evidence)) {
    try {
      evidence = JSON.parse(JSON.stringify(source.evidence));
    } catch {
      evidence = {};
    }
  }
  return {
    detector: source.detector || detectorName,
    points,
    tags: toStringList(source.tags),
    reasons: toStringList(source.reasons),
    classes: toStringList(source.classes),
    evidence,
  };
}

/**
 * Combine detector findings into a single score/tier decision.
 * @param {Array} findings raw findings from detectors
 * @param {object} config resolved config
 * @param {object} [options] { forceTier?, extraPoints?, extraTags?, extraReasons? }
 */
function combineFindings(findings, config, options = {}) {
  const tags = new Set();
  const reasons = [];
  const classes = new Set();
  const byDetector = {};
  let total = 0;

  const list = Array.isArray(findings) ? findings : [];
  for (let i = 0; i < list.length; i += 1) {
    const raw = list[i];
    const name = (raw && raw.detector) || (DETECTOR_NAMES[i] || `detector${i}`);
    const finding = normalizeFinding(raw, name);
    const detConfig = config && config.detectors && config.detectors[name];
    const weightRaw = detConfig && detConfig.weight !== undefined ? Number(detConfig.weight) : 1;
    const weight = Number.isFinite(weightRaw) ? Math.max(0, weightRaw) : 1;
    finding.weight = weight;
    finding.weightedPoints = finding.points * weight;
    total += finding.weightedPoints;
    for (const tag of finding.tags) tags.add(tag);
    for (const reason of finding.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason);
    }
    for (const cls of finding.classes) classes.add(cls);
    byDetector[name] = finding;
  }

  if (options.extraPoints) total += Number(options.extraPoints) || 0;
  for (const tag of toStringList(options.extraTags)) tags.add(tag);
  for (const reason of toStringList(options.extraReasons)) {
    if (!reasons.includes(reason)) reasons.push(reason);
  }

  const score = Math.max(0, Math.min(100, Math.round(total * 100) / 100));
  const thresholds = (config && config.thresholds) || { challenge: 35, decoy: 60 };
  let tier;
  if (options.forceTier === 'decoy' || options.forceTier === 'challenge' || options.forceTier === 'serve') {
    tier = options.forceTier;
  } else if (score >= thresholds.decoy) {
    tier = 'decoy';
  } else if (score >= thresholds.challenge) {
    tier = 'challenge';
  } else {
    tier = 'serve';
  }

  return {
    score,
    tier,
    tags: [...tags],
    reasons,
    classes: [...classes],
    detectors: byDetector,
  };
}

module.exports = { DETECTOR_NAMES, normalizeFinding, combineFindings };
