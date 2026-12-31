package com.deartex.spring;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Normalización y combinación de findings (src/signals.js). */
public final class Signals {
    public static final List<String> DETECTOR_NAMES = List.of(
            "webfetch", "curlJs", "browser", "aiInput", "handshake");

    public record Finding(String detector, double points, List<String> tags, List<String> reasons,
                          List<String> classes, Map<String, Object> evidence,
                          double weight, double weightedPoints) {
        public Finding withWeight(double w) {
            return new Finding(detector, points, tags, reasons, classes, evidence, w, points * w);
        }
    }

    public record Decision(double score, String tier, List<String> tags, List<String> reasons,
                           List<String> classes, Map<String, Finding> detectors) {}

    public record Options(String forceTier, double extraPoints, List<String> extraTags, List<String> extraReasons) {
        public static Options none() {
            return new Options(null, 0, List.of(), List.of());
        }
    }

    private Signals() {}

    private static List<String> toStringList(Object value) {
        List<String> out = new ArrayList<>();
        if (!(value instanceof List<?> list)) return out;
        for (Object item : list) {
            if (item instanceof String s && !s.isEmpty() && !out.contains(s)) out.add(s);
        }
        return out;
    }

    public static Finding normalizeFinding(Finding raw, String detectorName) {
        String detector = raw != null && raw.detector() != null && !raw.detector().isBlank()
                ? raw.detector() : detectorName;
        double points = raw == null ? 0 : Math.max(0, Math.min(100, raw.points()));
        return new Finding(detector, points,
                raw == null ? List.of() : toStringList(raw.tags()),
                raw == null ? List.of() : toStringList(raw.reasons()),
                raw == null ? List.of() : toStringList(raw.classes()),
                raw == null || raw.evidence() == null ? Map.of() : Map.copyOf(raw.evidence()),
                1, points);
    }

    public static Decision combineFindings(List<Finding> findings, DeartexProperties config, Options options) {
        Set<String> tags = new LinkedHashSet<>();
        List<String> reasons = new ArrayList<>();
        Set<String> classes = new LinkedHashSet<>();
        Map<String, Finding> byDetector = new LinkedHashMap<>();
        double total = 0;
        Options opts = options == null ? Options.none() : options;
        List<Finding> list = findings == null ? List.of() : findings;
        DeartexProperties.Detectors detCfg = config == null ? new DeartexProperties.Detectors(null, null, null, null, null)
                : config.detectors();

        for (int i = 0; i < list.size(); i++) {
            Finding raw = list.get(i);
            String name = raw != null && raw.detector() != null ? raw.detector()
                    : (i < DETECTOR_NAMES.size() ? DETECTOR_NAMES.get(i) : "detector" + i);
            Finding f = normalizeFinding(raw, name);
            double weight = 1;
            switch (name) {
                case "webfetch" -> weight = detCfg.webfetch().weight();
                case "curlJs" -> weight = detCfg.curlJs().weight();
                case "browser" -> weight = detCfg.browser().weight();
                case "aiInput" -> weight = detCfg.aiInput().weight();
                case "handshake" -> weight = detCfg.handshake().weight();
                default -> {}
            }
            f = f.withWeight(weight);
            total += f.weightedPoints();
            tags.addAll(f.tags());
            for (String r : f.reasons()) if (!reasons.contains(r)) reasons.add(r);
            classes.addAll(f.classes());
            byDetector.put(name, f);
        }

        total += opts.extraPoints();
        tags.addAll(toStringList(opts.extraTags()));
        for (String r : toStringList(opts.extraReasons())) if (!reasons.contains(r)) reasons.add(r);

        double score = Math.max(0, Math.min(100, Math.round(total * 100.0) / 100.0));
        int challengeThreshold = config == null ? 35 : config.thresholds().challenge();
        int decoyThreshold = config == null ? 60 : config.thresholds().decoy();
        String tier;
        if ("decoy".equals(opts.forceTier()) || "challenge".equals(opts.forceTier()) || "serve".equals(opts.forceTier())) {
            tier = opts.forceTier();
        } else if (score >= decoyThreshold) {
            tier = "decoy";
        } else if (score >= challengeThreshold) {
            tier = "challenge";
        } else {
            tier = "serve";
        }
        return new Decision(score, tier, new ArrayList<>(tags), reasons, new ArrayList<>(classes), byDetector);
    }
}
