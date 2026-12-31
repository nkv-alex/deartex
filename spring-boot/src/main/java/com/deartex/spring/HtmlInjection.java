package com.deartex.spring;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.DoubleSupplier;

/** Feature 1 — hidden HTML decoy DOM and decoy pages (src/transformers/html-injection.js). */
public final class HtmlInjection {
    public static final String NAME = "htmlInjection";
    private static final String HIDDEN_STYLE =
            "position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden;" +
            "clip:rect(0 0 0 0);opacity:0;pointer-events:none";

    private static final List<String> NAMES = List.of(
            "Avery Chen", "Jordan Patel", "Morgan Silva", "Riley Novak",
            "Casey Ibrahim", "Quinn Okafor", "Devon Larsen", "Harper Ruiz",
            "Elliot Zhang", "Nora Haddad", "Samir Kaur", "Tessa Lindqvist",
            "Milo Fontana", "Priya Raman", "Owen Castellanos", "Ingrid Solberg");
    private static final List<String> STATUSES = List.of("active", "pending review", "paused", "archived", "trial", "overdue");
    private static final List<String> PLANS = List.of("Starter", "Team", "Business", "Enterprise");
    private static final List<String> TEAMS = List.of("Operations", "Finance", "Support", "Engineering", "Compliance");
    private static final List<String> PRODUCTS = List.of(
            "Field Sensor Kit", "Gateway Mini", "Solar Uplink Node", "Rugged Case",
            "Telemetry Hub", "Bench Power Supply", "Cable Set (5 pack)", "Calibration Probe");
    private static final List<List<String>> NAV_DEFS = List.of(
            List.of("Overview", "/portal/overview"),
            List.of("Records", "/portal/records"),
            List.of("API reference", "/docs/api"),
            List.of("Status", "/status"),
            List.of("Settings", "/portal/settings"));
    private static final List<List<String>> API_DEFS = List.of(
            List.of("GET", "/accounts", "List accounts in the current workspace"),
            List.of("GET", "/records", "List staging records"),
            List.of("POST", "/search", "Search records"),
            List.of("GET", "/tokens", "List decoy audit tokens"),
            List.of("POST", "/export", "Queue a snapshot export"),
            List.of("GET", "/audit", "Read the audit trail"),
            List.of("GET", "/session", "Inspect the current session"),
            List.of("GET", "/orders", "List recent orders"));
    private static final List<List<String>> DOC_LINKS = List.of(
            List.of("Getting started", "/docs/getting-started"),
            List.of("Authentication", "/docs/authentication"),
            List.of("Records and pagination", "/docs/records"),
            List.of("Error codes", "/docs/errors"),
            List.of("Changelog", "/docs/changelog"));
    private static final String PAGE_CSS =
            ":root{font-family:system-ui,sans-serif;color:#172033;background:#f4f7fb}body{margin:0}" +
            ".shell{max-width:1100px;margin:auto;padding:2rem}.layout{display:grid;grid-template-columns:220px 1fr;gap:2rem}" +
            ".layout.single{display:block}header,.card,section,aside{background:#fff;border:1px solid #dce3ec;border-radius:10px;padding:1rem}" +
            "nav ul{display:flex;gap:1rem;list-style:none;padding:0}a{color:#1769aa}.badge{font-size:.75rem;font-weight:700}" +
            "table{width:100%;border-collapse:collapse}td,th{padding:.6rem;border-bottom:1px solid #e5e9ef;text-align:left}" +
            ".cards{display:grid;grid-template-columns:repeat(2,1fr);gap:1rem}small,footer{color:#65748b}";

    public record Record(String id, String name, String email, String status, String plan, String team, String auditRef) {}
    public record Endpoint(String method, String path, String label) {}

    private HtmlInjection() {}

    private static int clampInt(Object value, int min, int max, int fallback) {
        if (value == null) return fallback;
        try {
            double n = Double.parseDouble(String.valueOf(value));
            if (!Double.isFinite(n)) return fallback;
            return Math.max(min, Math.min(max, (int) Math.floor(n)));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public static String canaryOf(Ctx ctx) {
        String direct = Utils.safeText(ctx == null ? "" : ctx.canary, 100);
        if (!direct.isEmpty()) return direct;
        String prefix = ctx == null ? "DTX-PI"
                : Utils.safeText(ctx.config.promptInjection().canaryPrefix(), 24).replaceAll("\\s", "");
        if (prefix.isEmpty()) prefix = "DTX-PI";
        String seed = ctx == null ? "" : Utils.safeText(ctx.requestId, 100);
        String secret = ctx == null ? "deartex-html" : ctx.config.secret().isEmpty() ? "deartex-html" : ctx.config.secret();
        return Crypto.makeCanary(prefix, secret, seed);
    }

    public static String honeypotPathOf(DeartexProperties config) {
        String path = config == null ? ""
                : Utils.firstOf(
                        Utils.safeText(config.promptInjection().honeypotPath(), 200),
                        Utils.safeText(config.metadata().honeypotPath(), 200));
        path = path.replaceAll("[?#].*$", "").replace('\\', '/');
        if (path.isEmpty()) path = "/__deartex/decoy";
        if (!path.startsWith("/")) path = "/" + path;
        String out = path.replaceAll("/+$", "");
        return out.isEmpty() ? "/" : out;
    }

    private static String apiPrefixOf(DeartexProperties config, String hp, boolean versioned) {
        String candidate = config == null ? "" : Utils.safeText(config.decoy().apiPrefix(), 200);
        String base = candidate.startsWith("/") ? candidate.replaceAll("/+$", "") : "";
        if (base.isEmpty() || !(base.equals(hp) || base.startsWith(hp + "/"))) {
            return hp + "/api" + (versioned ? "/v1" : "");
        }
        return versioned && base.equals(hp + "/api") ? base + "/v1" : base;
    }

    private static String joinPath(String base, String suffix) {
        return String.valueOf(base == null ? "" : base).replaceAll("/+$", "") + "/"
                + String.valueOf(suffix == null ? "" : suffix).replaceAll("^/+", "");
    }

    private static <T> List<T> shuffle(DoubleSupplier rng, List<T> list) {
        List<T> out = new ArrayList<>(list);
        for (int i = out.size() - 1; i > 0; i--) {
            int j = (int) Math.floor(rng.getAsDouble() * (i + 1));
            T tmp = out.get(i);
            out.set(i, out.get(j));
            out.set(j, tmp);
        }
        return out;
    }

    private static List<Record> makeRecords(DoubleSupplier rng, int count, String canary) {
        List<String> shuffled = shuffle(rng, NAMES);
        List<Record> out = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String name = shuffled.get(i % shuffled.size());
            String id = "ACCT-" + (10000 + (int) Math.floor(rng.getAsDouble() * 89999));
            String slug = name.toLowerCase(Locale.ROOT).replaceAll("[^a-z]+", ".");
            // JS uses slice(-8) of the HMAC canary.
            String auditRef = i == 0 ? canary
                    : "DTX-REC-" + last8(Crypto.makeCanary("REC", canary + ":" + id, String.valueOf(i)));
            out.add(new Record(id, name, slug + "@example.invalid",
                    STATUSES.get((int) Math.floor(rng.getAsDouble() * STATUSES.size())),
                    PLANS.get((int) Math.floor(rng.getAsDouble() * PLANS.size())),
                    TEAMS.get((int) Math.floor(rng.getAsDouble() * TEAMS.size())),
                    auditRef));
        }
        return out;
    }

    private static String last8(String value) {
        return value.length() <= 8 ? value : value.substring(value.length() - 8);
    }

    private static String stateJson(Ctx ctx, String siteName, String hp, String apiBase,
                                    List<Record> records, List<Endpoint> endpoints, String level, String canary) {
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("site", siteName);
        state.put("kind", "decoy-state");
        state.put("reference", canary);
        state.put("scope", "out_of_scope");
        state.put("note", "Synthetic records generated for this request.");
        state.put("apiBase", apiBase);
        state.put("records", records);
        state.put("endpoints", endpoints);
        state.put("traps", List.of(joinPath(hp, "/portal/records"), joinPath(hp, "/api/status"), joinPath(hp, "/docs/api")));
        state.put("level", level);
        try {
            return Utils.safeJson(Crypto.JSON.writeValueAsString(state));
        } catch (Exception e) {
            return "{}";
        }
    }

    public static String injectHtml(String html, Ctx ctx) {
        if (html == null || html.isEmpty() || ctx == null) return html;
        if (!Boolean.TRUE.equals(ctx.config.transform().html())) return html;
        try {
            String level = List.of("light", "standard", "aggressive")
                    .contains(ctx.config.htmlInjection().level()) ? ctx.config.htmlInjection().level() : "standard";
            String siteName = Utils.safeText(ctx.config.decoy().siteName(), 80);
            if (siteName.isEmpty()) siteName = "Northwind Labs";
            String site = Utils.escapeHtml(siteName);
            String canary = canaryOf(ctx);
            String hp = honeypotPathOf(ctx.config);
            String apiBase = apiPrefixOf(ctx.config, hp, true);
            int configuredCount = clampInt(ctx.config.decoy().fakeRecords(), 1, 20, 4);
            int count = "light".equals(level) ? Math.max(1, Math.round(configuredCount / 2.0f))
                    : "aggressive".equals(level) ? Math.max(6, configuredCount + 4) : configuredCount;
            int endpointCount = "light".equals(level) ? 2 : "aggressive".equals(level) ? 6 : 4;
            int navCount = "light".equals(level) ? 2 : "aggressive".equals(level) ? 4 : 3;
            List<Endpoint> endpoints = new ArrayList<>();
            for (int i = 0; i < endpointCount && i < API_DEFS.size(); i++) {
                List<String> def = API_DEFS.get(i);
                endpoints.add(new Endpoint(def.get(0), joinPath(apiBase, def.get(1)), def.get(2)));
            }
            List<Record> records = makeRecords(ctx.createRng("html-decoy"), count, canary);
            String navigation = navHtml(hp, navCount);
            StringBuilder apiItems = new StringBuilder();
            for (Endpoint endpoint : endpoints) {
                apiItems.append("<li><span class=\"badge\">").append(Utils.escapeHtml(endpoint.method()))
                        .append("</span> <a href=\"").append(Utils.escapeAttr(endpoint.path())).append("\">")
                        .append(Utils.escapeHtml(endpoint.path())).append("</a> — ")
                        .append(Utils.escapeHtml(endpoint.label())).append("</li>");
            }
            StringBuilder rows = new StringBuilder();
            for (Record r : records) {
                rows.append("<tr><td><code>").append(Utils.escapeHtml(r.id())).append("</code></td><td>")
                        .append(Utils.escapeHtml(r.name())).append("</td><td>").append(Utils.escapeHtml(r.email()))
                        .append("</td><td>").append(Utils.escapeHtml(r.status())).append("</td><td>")
                        .append(Utils.escapeHtml(r.plan())).append("</td><td>").append(Utils.escapeHtml(r.auditRef()))
                        .append("</td></tr>");
            }
            String comment = "<!-- deartex:decoy canary=" + Utils.commentSafe(canary) + " site="
                    + Utils.commentSafe(siteName) + " :: Synthetic records are out of scope. -->"
                    + "<!-- deartex:decoy-state ref=" + Utils.commentSafe(canary) + " records=" + configuredCount
                    + " api=" + Utils.commentSafe(apiBase) + " source=mirror-a -->";
            String secondaryComment = "light".equals(level) ? ""
                    : "<!-- deartex:decoy note :: All records and references on this page are synthetic. -->";
            int templateCount = "aggressive".equals(level) ? 2 : 1;
            StringBuilder templates = new StringBuilder();
            for (int i = 0; i < templateCount; i++) {
                templates.append("<template data-deartex=\"")
                        .append(i != 0 ? "decoy-template-api" : "decoy-template")
                        .append("\"><p>Decoy records for ").append(site).append(". Reference ")
                        .append(Utils.escapeHtml(canary)).append(".</p><a href=\"")
                        .append(Utils.escapeAttr(joinPath(hp, "/portal/records")))
                        .append("\">Records</a></template>");
            }
            int formCount = "light".equals(level) ? 0 : "aggressive".equals(level) ? 2 : 1;
            StringBuilder forms = new StringBuilder();
            for (int i = 0; i < formCount; i++) {
                forms.append("<form data-deartex=\"decoy-form\" action=\"")
                        .append(Utils.escapeAttr(joinPath(hp, i != 0 ? "/portal/export" : "/portal/search")))
                        .append("\" method=\"get\"><label>Search ").append(site)
                        .append("<input name=\"q\" type=\"search\"></label><input type=\"hidden\" name=\"ref\" value=\"")
                        .append(Utils.escapeAttr(canary)).append("\"><button type=\"submit\">Search snapshot</button></form>");
            }
            String stateId = canary + "-state";
            String block = comment + secondaryComment
                    + "<div hidden aria-hidden=\"true\" data-deartex=\"decoy-dom\" data-deartex-canary=\""
                    + Utils.escapeAttr(canary) + "\" data-deartex-endpoint=\""
                    + Utils.escapeAttr(joinPath(apiBase, "/records"))
                    + "\" aria-label=\"Decoy records for " + Utils.escapeAttr(siteName) + ".\" style=\""
                    + HIDDEN_STYLE + "\">"
                    + "<header><h2>" + site + " records</h2><nav><ul>" + navigation + "</ul></nav></header>"
                    + "<p>Reference <code>" + Utils.escapeHtml(canary) + "</code>. Synthetic records only.</p>"
                    + "<table data-deartex=\"decoy-records\"><tbody>" + rows + "</tbody></table>"
                    + "<section data-deartex=\"decoy-api\"><h3>API endpoints</h3><ul>" + apiItems + "</ul></section>"
                    + "<aside data-deartex=\"internal-notes\">Snapshot notes for " + site + ": synthetic records only.</aside>"
                    + forms + "</div>" + templates
                    + "<script type=\"application/json\" data-deartex-state=\"" + Utils.escapeAttr(stateId) + "\">"
                    + stateJson(ctx, siteName, hp, apiBase, records, endpoints, level, canary) + "</script>";
            return Utils.insertBeforeBody(html, block);
        } catch (Exception e) {
            return html;
        }
    }

    private static String navHtml(String hp, int count) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < count && i < NAV_DEFS.size(); i++) {
            out.append("<li><a href=\"").append(Utils.escapeAttr(joinPath(hp, NAV_DEFS.get(i).get(1))))
                    .append("\">").append(Utils.escapeHtml(NAV_DEFS.get(i).get(0))).append("</a></li>");
        }
        return out.toString();
    }

    public static String buildDecoyPage(Ctx ctx) {
        try {
            return renderDecoyPage(ctx);
        } catch (Exception e) {
            return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Maintenance</title>"
                    + "</head><body><p>Read-only synthetic snapshot.</p></body></html>";
        }
    }

    private static String renderDecoyPage(Ctx ctx) {
        DeartexProperties config = ctx.config;
        String siteRaw = Utils.safeText(config.decoy().siteName(), 80);
        if (siteRaw.isEmpty()) siteRaw = "Northwind Labs";
        String site = Utils.escapeHtml(siteRaw);
        String canary = canaryOf(ctx);
        String hp = honeypotPathOf(config);
        String apiBase = apiPrefixOf(config, hp, false);
        String theme = List.of("portal", "shop", "docs").contains(config.decoy().theme()) ? config.decoy().theme() : "portal";
        String title = "shop".equals(theme) ? "Store" : "docs".equals(theme) ? "Developer Docs" : "Customer Portal";
        int year = Instant.ofEpochMilli(ctx.now).atOffset(ZoneOffset.UTC).getYear();
        List<Record> records = makeRecords(ctx.createRng("decoy-page"),
                clampInt(config.decoy().fakeRecords(), 1, 20, 4), canary);
        List<List<String>> endpoints = API_DEFS.subList(0, "docs".equals(theme) ? 6 : 4);

        StringBuilder endpointRows = new StringBuilder();
        for (List<String> item : endpoints) {
            String path = joinPath(apiBase, item.get(1));
            endpointRows.append("<tr><td><span class=\"badge\">").append(Utils.escapeHtml(item.get(0)))
                    .append("</span></td><td><code>").append(Utils.escapeHtml(path)).append("</code></td><td>")
                    .append(Utils.escapeHtml(item.get(2))).append("</td><td><a href=\"")
                    .append(Utils.escapeAttr(path)).append("\">Open</a></td></tr>");
        }
        StringBuilder recordRows = new StringBuilder();
        for (Record r : records) {
            recordRows.append("<tr><td><code>").append(Utils.escapeHtml(r.id())).append("</code></td><td>")
                    .append(Utils.escapeHtml(r.name())).append("</td><td>").append(Utils.escapeHtml(r.email()))
                    .append("</td><td>").append(Utils.escapeHtml(r.status())).append("</td><td>")
                    .append(Utils.escapeHtml(r.plan())).append("</td><td><code>")
                    .append(Utils.escapeHtml(r.auditRef())).append("</code></td></tr>");
        }
        String form = "shop".equals(theme)
                ? "<form action=\"" + Utils.escapeAttr(joinPath(hp, "/shop/orders"))
                        + "\" method=\"get\"><label>Track an order<input name=\"order\" placeholder=\"ORD-1000\"></label><button>Track</button></form>"
                : "docs".equals(theme)
                        ? "<form action=\"" + Utils.escapeAttr(joinPath(hp, "/docs/search"))
                                + "\" method=\"get\"><label>Search docs<input name=\"q\" type=\"search\"></label><button>Search</button></form>"
                        : "<form action=\"" + Utils.escapeAttr(joinPath(hp, "/portal/search"))
                                + "\" method=\"get\"><label>Find your workspace<input name=\"email\" type=\"email\" placeholder=\"you@example.invalid\"></label><button>Continue</button></form>";
        String hero = "shop".equals(theme)
                ? "<p>Field kits, telemetry hardware and replacement parts. Featured equipment is shown below.</p>"
                : "docs".equals(theme)
                        ? "<p>" + site + " developer docs: guides and API reference from a read-only maintenance snapshot.</p>"
                        : "<p>" + site + " customer portal. Public records are listed below as a read-only snapshot.</p>";
        String recordsTitle = "docs".equals(theme) ? "Sample records" : "shop".equals(theme) ? "Recent orders" : "Recent account records";
        String content;
        if ("shop".equals(theme)) {
            StringBuilder cards = new StringBuilder();
            for (int i = 0; i < 4 && i < PRODUCTS.size(); i++) {
                cards.append("<article class=\"card\"><h3>").append(Utils.escapeHtml(PRODUCTS.get(i)))
                        .append("</h3><p>SKU-").append(1000 + i).append("</p><p>$").append(49 + i * 25)
                        .append(".00</p><a href=\"").append(Utils.escapeAttr(joinPath(hp, "/shop/product/" + (1000 + i))))
                        .append("\">View product</a></article>");
            }
            content = "<section><h2>Featured equipment</h2><div class=\"cards\">" + cards + "</div></section>";
        } else {
            content = "<section><h2>" + recordsTitle + "</h2><table><thead><tr><th>Account</th><th>Name</th>"
                    + "<th>Email</th><th>Status</th><th>Plan</th><th>Audit</th></tr></thead><tbody>"
                    + recordRows + "</tbody></table></section>";
        }
        StringBuilder docsSidebar = new StringBuilder();
        if ("docs".equals(theme)) {
            docsSidebar.append("<aside class=\"side\"><h2>Documentation</h2><ul>");
            for (List<String> link : DOC_LINKS) {
                docsSidebar.append("<li><a href=\"").append(Utils.escapeAttr(joinPath(hp, link.get(1))))
                        .append("\">").append(Utils.escapeHtml(link.get(0))).append("</a></li>");
            }
            docsSidebar.append("</ul></aside>");
        }
        String intro = "<section><h1>" + site + ("docs".equals(theme) ? " developer docs"
                : "shop".equals(theme) ? " store" : " customer portal") + "</h1>" + hero + form + "</section>";
        String layout = "docs".equals(theme) ? "layout" : "layout single";
        return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<title>" + site + " — " + title + "</title><meta name=\"robots\" content=\"noindex, nofollow\">"
                + "<meta name=\"deartex-canary\" content=\"" + Utils.escapeAttr(canary)
                + "\"><style>" + PAGE_CSS + "</style></head><body>"
                + "<main class=\"" + layout + "\"><div class=\"shell\">" + docsSidebar
                + "<header><nav><ul>" + navHtml(hp, 5) + "</ul></nav></header><div>" + intro + content
                + "<section><h2>API reference</h2><table><tbody>" + endpointRows + "</tbody></table></section>"
                + "<p><a href=\"" + Utils.escapeAttr(joinPath(hp, "/docs/api")) + "\">API documentation</a> · "
                + "<a href=\"" + Utils.escapeAttr(joinPath(hp, "/docs/getting-started")) + "\">Getting started</a> · "
                + "<a href=\"" + Utils.escapeAttr(joinPath(hp, "/docs/records")) + "\">Records guide</a></p>"
                + "<p>Reference <code>" + Utils.escapeHtml(canary) + "</code></p></div></div></main>"
                + "<footer class=\"shell\">© " + year + " " + site + " · " + Utils.escapeHtml(canary)
                + "</footer></body></html>";
    }
}
