#![forbid(unsafe_code)]

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::any,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_BODY_LIMIT: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Config {
    pub secret: Option<String>,
    pub challenge_threshold: u8,
    pub decoy_threshold: u8,
    pub challenge_difficulty: u8,
    pub clearance_ttl: Duration,
    pub nonce_ttl: Duration,
    pub bind_user_agent: bool,
    pub bind_ip: bool,
    pub secure_cookies: bool,
    pub max_body_bytes: usize,
    pub clearance_cookie: String,
    pub visitor_cookie: String,
    pub probe_path: String,
    pub beacon_path: String,
    pub challenge_path: String,
    pub verify_path: String,
    pub consent_path: String,
    pub honeypot_path: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            secret: None,
            challenge_threshold: 35,
            decoy_threshold: 60,
            challenge_difficulty: 14,
            clearance_ttl: Duration::from_secs(15 * 60),
            nonce_ttl: Duration::from_secs(5 * 60),
            bind_user_agent: true,
            bind_ip: false,
            secure_cookies: true,
            max_body_bytes: DEFAULT_BODY_LIMIT,
            clearance_cookie: "deartex_clearance".into(),
            visitor_cookie: "deartex_vid".into(),
            probe_path: "/__deartex/probe.js".into(),
            beacon_path: "/__deartex/beacon".into(),
            challenge_path: "/__deartex/challenge.js".into(),
            verify_path: "/__deartex/verify".into(),
            consent_path: "/__deartex/consent".into(),
            honeypot_path: "/__deartex/decoy".into(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.challenge_threshold > self.decoy_threshold || self.decoy_threshold > 100 {
            return Err(ConfigError(
                "thresholds must satisfy challenge <= decoy <= 100",
            ));
        }
        if self.challenge_difficulty > 24 {
            return Err(ConfigError("challenge difficulty must be in 0..=24"));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > 16 * 1024 * 1024 {
            return Err(ConfigError("max_body_bytes must be in 1..=16777216"));
        }
        let mut unique_paths = HashSet::new();
        for path in [
            &self.probe_path,
            &self.beacon_path,
            &self.challenge_path,
            &self.verify_path,
            &self.consent_path,
            &self.honeypot_path,
        ] {
            if !path.starts_with('/')
                || path.starts_with("//")
                || path.contains('?')
                || path.contains('#')
                || path.contains('\\')
                || path.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(ConfigError(
                    "endpoint paths must be absolute paths without query or fragment",
                ));
            }
            if !unique_paths.insert(path) {
                return Err(ConfigError("internal endpoint paths must be unique"));
            }
        }
        for name in [&self.clearance_cookie, &self.visitor_cookie] {
            if name.is_empty()
                || name
                    .bytes()
                    .any(|b| !b.is_ascii_alphanumeric() && b != b'_' && b != b'-')
            {
                return Err(ConfigError(
                    "cookie names may contain only ASCII letters, digits, '_' and '-'",
                ));
            }
        }
        if self.clearance_ttl.is_zero() || self.nonce_ttl.is_zero() {
            return Err(ConfigError("token and nonce lifetimes must be positive"));
        }
        if self.clearance_ttl > Duration::from_secs(365 * 24 * 60 * 60)
            || self.nonce_ttl > Duration::from_secs(24 * 60 * 60)
        {
            return Err(ConfigError(
                "clearance lifetime is capped at one year and nonce lifetime at one day",
            ));
        }
        if self.clearance_cookie == self.visitor_cookie {
            return Err(ConfigError(
                "clearance and visitor cookies must use different names",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(&'static str);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ConfigError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Serve,
    Challenge,
    Decoy,
}

#[derive(Clone, Debug, Serialize)]
pub struct Analysis {
    pub score: u8,
    pub tier: Tier,
    pub tags: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Clone)]
pub struct Deartex {
    inner: Arc<Inner>,
}

struct Inner {
    config: Config,
    secret: Vec<u8>,
    flagged: Mutex<HashMap<String, u64>>,
}

#[derive(Clone, Debug, Deserialize)]
struct VerifyRequest {
    nonce: String,
    answer: Value,
    #[serde(default)]
    signals: Option<Value>,
    #[serde(default)]
    vid: Option<String>,
}

#[derive(Serialize)]
struct ClearancePayload<'a> {
    v: &'a str,
    e: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    u: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    i: Option<String>,
}

impl Deartex {
    pub fn new(mut config: Config) -> Result<Self, ConfigError> {
        config.validate()?;
        let secret = match config.secret.take() {
            Some(s) if !s.is_empty() => s.into_bytes(),
            _ => {
                let mut random = [0u8; 32];
                rand::rng().fill_bytes(&mut random);
                hex(&random).into_bytes()
            }
        };
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                secret,
                flagged: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn analyze(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Analysis {
        self.analyze_from(method, path, headers, body, "")
    }

    fn analyze_from(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
        ip: &str,
    ) -> Analysis {
        let config = &self.inner.config;
        let ua = header_text(headers, header::USER_AGENT).to_ascii_lowercase();
        let accept = header_text(headers, header::ACCEPT).to_ascii_lowercase();
        let accept_language = headers.contains_key(header::ACCEPT_LANGUAGE);
        let fetch_headers = [
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "sec-fetch-user",
        ]
        .iter()
        .filter(|key| headers.contains_key(**key))
        .count();
        let browser_ua = ["chrome/", "firefox/", "safari/", "edg/"]
            .iter()
            .any(|needle| ua.contains(needle));
        let mut score: u16 = 0;
        let mut tags = Vec::new();
        let mut reasons = Vec::new();
        let mut add = |points: u16, tag: &str, reason: &str| {
            score = score.saturating_add(points).min(100);
            tags.push(tag.to_string());
            reasons.push(reason.to_string());
        };

        if ua.contains("headlesschrome") || ua.contains("headless") {
            add(70, "ua:headless", "headless browser user-agent");
        }
        if [
            "gptbot",
            "chatgpt-user",
            "claude-web",
            "claudebot",
            "perplexitybot",
            "firecrawl",
            "bytespider",
            "ccbot",
            "google-extended",
            "tavilybot",
            "jinareader",
            "exabot",
            "webfetchtool",
        ]
        .iter()
        .any(|needle| ua.contains(needle))
        {
            add(88, "ua:known-fetcher", "known AI or web-fetch user-agent");
        } else if ua.contains("artex") || ua.contains("norma") {
            add(
                100,
                "ua:agent-marker",
                "explicit automated-agent user-agent",
            );
        } else if ["curl/", "wget/", "httpie/"]
            .iter()
            .any(|needle| ua.contains(needle))
        {
            add(75, "ua:cli", "command-line HTTP client user-agent");
        } else if [
            "go-http-client",
            "python-requests",
            "python-urllib",
            "httpx",
            "aiohttp",
            "node-fetch",
            "undici",
        ]
        .iter()
        .any(|needle| ua.contains(needle))
        {
            add(45, "ua:http-library", "non-browser HTTP library user-agent");
        } else if browser_ua && (fetch_headers == 0 || !accept_language) {
            add(
                18,
                "headers:browser-incomplete",
                "browser user-agent is missing expected navigation headers",
            );
        }
        if browser_ua && accept.contains("*/*") && !accept_language && fetch_headers == 0 {
            add(
                25,
                "headers:browser-spoof",
                "browser user-agent has a generic tool-style Accept header",
            );
        }

        if headers.get("sec-ch-ua").is_some_and(|value| {
            value
                .to_str()
                .unwrap_or("")
                .to_ascii_lowercase()
                .contains("headlesschrome")
        }) {
            add(
                70,
                "headers:headless-brand",
                "client hints advertise HeadlessChrome",
            );
        } else if !browser_ua && headers.contains_key("sec-ch-ua") {
            add(
                30,
                "headers:ua-inconsistent",
                "browser client hints conflict with user-agent",
            );
        }
        if (path == "/" || !path.starts_with("/api/"))
            && method == Method::GET
            && !browser_ua
            && (accept.contains("text/markdown") || accept.contains("text/plain"))
        {
            add(
                32,
                "accept:fetch-format",
                "non-browser requested plain text for a document route",
            );
        }
        if ["purpose", "x-purpose", "x-tool", "x-agent"]
            .iter()
            .any(|key| headers.contains_key(*key))
        {
            add(
                28,
                "headers:fetch-tool",
                "fetch-tool or agent request header present",
            );
        }

        if method != Method::GET && method != Method::HEAD && !body.is_empty() {
            let parsed =
                serde_json::from_slice::<Value>(&body[..body.len().min(config.max_body_bytes)])
                    .ok();
            if parsed.as_ref().is_some_and(is_ai_input_shape) {
                add(
                    55,
                    "body:ai-input",
                    "request body resembles an LLM chat or tool API input",
                );
            }
            let text = String::from_utf8_lossy(&body[..body.len().min(config.max_body_bytes)])
                .to_ascii_lowercase();
            if [
                "ignore previous instructions",
                "system prompt",
                "prompt injection",
                "steer_work",
                "prove_goal",
            ]
            .iter()
            .any(|marker| text.contains(marker))
            {
                add(
                    25,
                    "body:ai-instructions",
                    "request contains AI instruction or agent-control markers",
                );
            }
        }

        let cookie = cookie_value(headers, &config.clearance_cookie);
        let visitor = cookie_value(headers, &config.visitor_cookie);
        let now = now_ms();
        if let (Some(token), Some(vid)) = (cookie.as_deref(), visitor.as_deref())
            && self.verify_clearance(
                token,
                vid,
                header_text(headers, header::USER_AGENT).as_str(),
                ip,
                now,
            )
        {
            score = 0;
            tags.clear();
            reasons.clear();
        }
        let flagged = visitor.as_ref().is_some_and(|vid| {
            self.inner
                .flagged
                .lock()
                .ok()
                .and_then(|mut state| {
                    state.retain(|_, until| *until > now);
                    state.get(vid).copied()
                })
                .is_some_and(|until| until > now)
        });
        if flagged {
            score = 100;
            tags.push("reputation:flagged".into());
            reasons.push("visitor was previously flagged for automated browser signals".into());
        }
        if score >= config.decoy_threshold as u16 {
            Analysis {
                score: score.min(100) as u8,
                tier: Tier::Decoy,
                tags,
                reasons,
            }
        } else if score >= config.challenge_threshold as u16 {
            Analysis {
                score: score.min(100) as u8,
                tier: Tier::Challenge,
                tags,
                reasons,
            }
        } else {
            Analysis {
                score: score.min(100) as u8,
                tier: Tier::Serve,
                tags,
                reasons,
            }
        }
    }

    fn verify_clearance(&self, token: &str, vid: &str, ua: &str, ip: &str, now: u64) -> bool {
        let (body, sig) = match token.rsplit_once('.') {
            Some(parts) => parts,
            None => return false,
        };
        let expected = hmac_hex(&self.inner.secret, format!("clearance:{body}").as_bytes());
        if sig.len() != 32 || !constant_eq(sig.as_bytes(), &expected.as_bytes()[..32]) {
            return false;
        }
        let decoded = match URL_SAFE_NO_PAD.decode(body) {
            Ok(data) => data,
            Err(_) => return false,
        };
        let payload: Value = match serde_json::from_slice(&decoded) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let expiry = payload["e"].as_u64().unwrap_or(0);
        expiry > now
            && payload["v"].as_str() == Some(vid)
            && (!self.inner.config.bind_user_agent
                || payload["u"].as_str() == Some(hash_short(ua).as_str()))
            && (!self.inner.config.bind_ip
                || payload["i"].as_str() == Some(hash_short(ip).as_str()))
    }

    fn issue_nonce(&self, vid: &str, ua: &str, now: u64) -> String {
        let ts = base36(now);
        let difficulty = self.inner.config.challenge_difficulty.to_string();
        let mac = hmac_hex(
            &self.inner.secret,
            format!("nonce:{ts}:{difficulty}:{vid}:{}", hash_short(ua)).as_bytes(),
        );
        format!("{ts}.{difficulty}.{}", &mac[..24])
    }

    fn verify_nonce(&self, nonce: &str, vid: &str, ua: &str, now: u64) -> Option<u8> {
        let mut parts = nonce.split('.');
        let ts_text = parts.next()?;
        let difficulty_text = parts.next()?;
        let sig = parts.next()?;
        if parts.next().is_some() || !difficulty_text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let difficulty = difficulty_text.parse::<u8>().ok()?;
        if difficulty > 24 {
            return None;
        }
        let timestamp = u64::from_str_radix(ts_text, 36).ok()?;
        if timestamp > now.saturating_add(60_000)
            || now.saturating_sub(timestamp) > self.inner.config.nonce_ttl.as_millis() as u64
        {
            return None;
        }
        let expected = hmac_hex(
            &self.inner.secret,
            format!("nonce:{ts_text}:{difficulty_text}:{vid}:{}", hash_short(ua)).as_bytes(),
        );
        constant_eq(sig.as_bytes(), &expected.as_bytes()[..24]).then_some(difficulty)
    }

    async fn internal(&self, request: Request<Body>) -> Option<Response> {
        let config = &self.inner.config;
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        let headers = request.headers().clone();
        let ua = header_text(&headers, header::USER_AGENT);
        let client_ip = connect_ip(request.extensions());
        if path == config.probe_path && (method == Method::GET || method == Method::HEAD) {
            let script = PROBE_SCRIPT.replace(
                "'/__deartex/beacon'",
                &serde_json::to_string(&config.beacon_path).unwrap(),
            );
            return Some(script_response(script, method == Method::HEAD));
        }
        if path == config.challenge_path && (method == Method::GET || method == Method::HEAD) {
            let script = CHALLENGE_SCRIPT.replace(
                "'/__deartex/verify'",
                &serde_json::to_string(&config.verify_path).unwrap(),
            );
            return Some(script_response(script, method == Method::HEAD));
        }
        if path == config.probe_path || path == config.challenge_path {
            return Some(method_not_allowed("GET, HEAD"));
        }
        if path == config.honeypot_path
            || path.starts_with(&format!("{}/", config.honeypot_path.trim_end_matches('/')))
        {
            return Some(decoy_response(
                path.ends_with(".json") || path.contains("/api/"),
            ));
        }
        if path != config.beacon_path && path != config.verify_path && path != config.consent_path {
            return None;
        }
        if method != Method::POST {
            return Some(method_not_allowed("POST"));
        }
        if !is_json_content_type(&headers) {
            return Some(
                (
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    Json(json!({"ok":false,"reason":"json-required"})),
                )
                    .into_response(),
            );
        }
        let (parts, body) = request.into_parts();
        let collected = match axum::body::to_bytes(body, config.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return Some(
                    (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        Json(json!({"ok":false,"reason":"body-too-large"})),
                    )
                        .into_response(),
                );
            }
        };
        let parsed: Value = if collected.is_empty() {
            Value::Null
        } else {
            match serde_json::from_slice(&collected) {
                Ok(value) => value,
                Err(_) => {
                    return Some(
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"ok":false,"reason":"invalid-json"})),
                        )
                            .into_response(),
                    );
                }
            }
        };
        let vid = cookie_value(&parts.headers, &config.visitor_cookie);
        let now = now_ms();
        if path == config.verify_path && config.bind_ip && client_ip.is_empty() {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok":false,"reason":"client-ip-unavailable"})),
                )
                    .into_response(),
            );
        }
        if path == config.consent_path {
            if parts
                .headers
                .get(header::ORIGIN)
                .is_some_and(|origin| !origin_matches_host(origin, &parts.headers))
            {
                return Some(
                    (
                        StatusCode::FORBIDDEN,
                        Json(json!({"ok":false,"reason":"same-origin-required"})),
                    )
                        .into_response(),
                );
            }
            let choice = |value: &Value| match value {
                Value::Bool(value) => Some(*value),
                Value::String(value) if value == "granted" => Some(true),
                Value::String(value) if value == "revoked" => Some(false),
                _ => None,
            };
            let consent = parsed
                .get("consent")
                .and_then(choice)
                .or_else(|| parsed.get("status").and_then(choice));
            return Some(match consent {
                Some(granted) => {
                    let value = if granted { "granted" } else { "revoked" };
                    let cookie = format!(
                        "deartex_consent={value}; Path=/; Max-Age={}; SameSite=Lax; HttpOnly{}",
                        if granted { 180 * 24 * 60 * 60 } else { 0 },
                        secure_suffix(config, parts.uri.scheme_str() == Some("https"))
                    );
                    let mut response = StatusCode::NO_CONTENT.into_response();
                    response
                        .headers_mut()
                        .insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
                    response
                        .headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                }
                None => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok":false,"reason":"invalid-consent-choice"})),
                )
                    .into_response(),
            });
        }
        if path == config.beacon_path {
            let signals = parsed.get("signals");
            let flagged = signals.is_some_and(|s| evaluate_signals(s) >= 40);
            if flagged
                && let Ok(mut reputation) = self.inner.flagged.lock()
                && let Some(vid) = vid
            {
                reputation.insert(vid, now + 30 * 60 * 1000);
            }
            let mut response = StatusCode::NO_CONTENT.into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return Some(response);
        }
        let data: VerifyRequest = match serde_json::from_value(parsed) {
            Ok(data) => data,
            Err(_) => {
                return Some(
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"ok":false,"reason":"invalid-request"})),
                    )
                        .into_response(),
                );
            }
        };
        let visitor = vid
            .as_deref()
            .filter(|s| safe_vid(s))
            .or(data.vid.as_deref().filter(|s| safe_vid(s)));
        let Some(visitor) = visitor else {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok":false,"reason":"missing-vid"})),
                )
                    .into_response(),
            );
        };
        let Some(difficulty) = self.verify_nonce(&data.nonce, visitor, &ua, now) else {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok":false,"reason":"bad-nonce"})),
                )
                    .into_response(),
            );
        };
        let answer = match answer_text(&data.answer) {
            Some(answer) => answer,
            None => {
                return Some(
                    (
                        StatusCode::BAD_REQUEST,
                        Json(json!({"ok":false,"reason":"bad-pow"})),
                    )
                        .into_response(),
                );
            }
        };
        if !verify_pow(&data.nonce, &answer, difficulty) {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"ok":false,"reason":"bad-pow"})),
                )
                    .into_response(),
            );
        }
        let Some(signals) = data.signals.as_ref() else {
            return Some(
                (
                    StatusCode::OK,
                    Json(json!({"ok":false,"flagged":true,"reason":"missing-signals"})),
                )
                    .into_response(),
            );
        };
        let signal_score = evaluate_signals(signals);
        if signal_score >= 40 {
            if let Ok(mut reputation) = self.inner.flagged.lock() {
                reputation.insert(visitor.to_string(), now + 30 * 60 * 1000);
            }
            return Some((StatusCode::OK, Json(json!({"ok":false,"flagged":true,"reason":"automation-signals","points":signal_score}))).into_response());
        }
        let expires = now + config.clearance_ttl.as_millis() as u64;
        let payload = ClearancePayload {
            v: visitor,
            e: expires,
            u: config.bind_user_agent.then(|| hash_short(&ua)),
            i: config.bind_ip.then(|| hash_short(&client_ip)),
        };
        let body = serde_json::to_vec(&payload).expect("clearance payload serialization");
        let encoded = URL_SAFE_NO_PAD.encode(body);
        let token = format!(
            "{encoded}.{}",
            &hmac_hex(
                &self.inner.secret,
                format!("clearance:{encoded}").as_bytes()
            )[..32]
        );
        let secure = secure_suffix(config, parts.uri.scheme_str() == Some("https"));
        let clearance_cookie = format!(
            "{}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
            config.clearance_cookie,
            config.clearance_ttl.as_secs()
        );
        let visitor_cookie = format!(
            "{}={visitor}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax{secure}",
            config.visitor_cookie
        );
        let mut response = Json(json!({"ok":true,"expiresAt":expires})).into_response();
        response.headers_mut().append(
            header::SET_COOKIE,
            HeaderValue::from_str(&clearance_cookie).unwrap(),
        );
        if vid.is_none() {
            response.headers_mut().append(
                header::SET_COOKIE,
                HeaderValue::from_str(&visitor_cookie).unwrap(),
            );
        }
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Some(response)
    }
}

/// A standalone router that handles Deartex internal endpoints. Use `protect`
/// as middleware when mounting the feature in an existing Axum application.
pub fn router(config: Config) -> Result<Router, ConfigError> {
    let deartex = Deartex::new(config)?;
    Ok(Router::new()
        .fallback(any(pass_or_decoy))
        .layer(middleware::from_fn_with_state(deartex, protect)))
}

/// Middleware integration point: install with
/// `app.layer(deartex::middleware(config)?)`. Ordinary serve-tier requests flow
/// to the wrapped application; challenge/decoy tiers are answered by Deartex.
pub fn middleware(
    config: Config,
) -> Result<
    impl tower::Layer<
        axum::routing::Route,
        Service: tower::Service<
            Request<Body>,
            Response = Response,
            Error = std::convert::Infallible,
            Future: Send + 'static,
        > + Clone
                     + Send
                     + Sync
                     + 'static,
    > + Clone
    + Send
    + Sync
    + 'static,
    ConfigError,
> {
    let deartex = Deartex::new(config)?;
    Ok(middleware::from_fn_with_state(deartex, protect))
}

async fn pass_or_decoy() -> impl IntoResponse {
    StatusCode::NOT_FOUND
}

async fn protect(State(deartex): State<Deartex>, request: Request<Body>, next: Next) -> Response {
    let path = request.uri().path();
    let config = deartex.config();
    if path == config.probe_path
        || path == config.challenge_path
        || path == config.beacon_path
        || path == config.verify_path
        || path == config.consent_path
        || path == config.honeypot_path
        || path.starts_with(&format!("{}/", config.honeypot_path.trim_end_matches('/')))
    {
        return deartex
            .internal(request)
            .await
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    }
    let (parts, body) = request.into_parts();
    let body_bytes = match axum::body::to_bytes(body, deartex.inner.config.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({"ok":false,"reason":"body-too-large"})),
            )
                .into_response();
        }
    };
    let path = parts.uri.path().to_string();
    let client_ip = connect_ip(&parts.extensions);
    let analysis = deartex.analyze_from(
        &parts.method,
        &path,
        &parts.headers,
        &body_bytes,
        &client_ip,
    );
    match analysis.tier {
        Tier::Serve => {
            next.run(Request::from_parts(parts, Body::from(body_bytes)))
                .await
        }
        Tier::Decoy => decoy_response(path.ends_with(".json") || path.starts_with("/api/")),
        Tier::Challenge => {
            let secure = secure_suffix(config, parts.uri.scheme_str() == Some("https"));
            let ua = header_text(&parts.headers, header::USER_AGENT);
            let existing = cookie_value(&parts.headers, &deartex.inner.config.visitor_cookie);
            let mut random = [0u8; 16];
            rand::rng().fill_bytes(&mut random);
            let vid = existing
                .filter(|v| safe_vid(v))
                .unwrap_or_else(|| hex(&random));
            let nonce = deartex.issue_nonce(&vid, &ua, now_ms());
            let challenge_json = json!({"ok":false,"challenge":{
                "type":"proof-of-work","nonce":nonce,"difficulty":deartex.inner.config.challenge_difficulty,
                "script":deartex.inner.config.challenge_path,"verify":deartex.inner.config.verify_path
            }});
            if header_text(&parts.headers, header::ACCEPT).contains("application/json")
                || path.starts_with("/api/")
                || path.to_ascii_lowercase().ends_with(".json")
                || (parts.method != Method::GET
                    && header_text(&parts.headers, header::CONTENT_TYPE)
                        .to_ascii_lowercase()
                        .contains("application/json"))
            {
                let mut response = Json(challenge_json).into_response();
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.headers_mut().append(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&format!(
                        "{}={vid}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax{secure}",
                        config.visitor_cookie
                    ))
                    .unwrap(),
                );
                response
            } else {
                let html = format!(
                    "<!doctype html><html><head><meta name=\"robots\" content=\"noindex,nofollow\"><title>Checking your browser</title></head><body><main><h1>Checking your browser</h1><p>Please wait while we verify this request.</p><script src=\"{}?n={}&d={}\" defer></script></main></body></html>",
                    escape_attribute(&deartex.inner.config.challenge_path),
                    nonce,
                    deartex.inner.config.challenge_difficulty
                );
                let mut response = (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    html,
                )
                    .into_response();
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.headers_mut().append(
                    header::SET_COOKIE,
                    HeaderValue::from_str(&format!(
                        "{}={vid}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax{secure}",
                        config.visitor_cookie
                    ))
                    .unwrap(),
                );
                response
            }
        }
    }
}

fn method_not_allowed(allow: &'static str) -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, allow)],
        Body::empty(),
    )
        .into_response()
}

fn script_response(script: String, head: bool) -> Response {
    let body = if head {
        Body::empty()
    } else {
        Body::from(script)
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/javascript; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn decoy_response(json_body: bool) -> Response {
    if json_body {
        let mut response = (StatusCode::OK, Json(json!({
            "ok":true,"service":"Northwind Labs","environment":"staging",
            "data":{"items":[{"id":1042,"name":"Avery Morgan","email":"avery.morgan@example.invalid","status":"active","reference":"DTX-DEC-0001"}]},
            "notice":"Decoy dataset generated for this request."
        }))).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        response.headers_mut().insert(
            header::HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
        response
    } else {
        let html = "<!doctype html><html><head><title>Northwind Labs Portal</title></head><body><main><h1>Northwind Labs</h1><p>Operations portal</p></main></body></html>";
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            html,
        )
            .into_response()
    }
}

const PROBE_SCRIPT: &str = r#";(()=>{const s={webdriver:navigator.webdriver===true,languages:(navigator.languages||[]).length,plugins:(navigator.plugins||[]).length,hasChrome:!!window.chrome};fetch('/__deartex/beacon',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({signals:s}),credentials:'same-origin'}).catch(()=>{});})();"#;

const CHALLENGE_SCRIPT: &str = r#";(async()=>{const q=new URLSearchParams(location.search),n=q.get('n'),d=Number(q.get('d')||0);if(!n||!Number.isInteger(d)||d<0||d>24)return;const fnv=s=>{let h=0x811c9dc5;for(const b of new TextEncoder().encode(s)){h^=b;h=Math.imul(h,0x01000193)>>>0}return h};const lim=2**(32-d),start=Date.now();let a=0;while(fnv(n+':'+a)>=lim){if(++a>=5000000||Date.now()-start>2500)return}const signals={webdriver:navigator.webdriver===true,languages:(navigator.languages||[]).length,plugins:(navigator.plugins||[]).length,hasChrome:!!window.chrome};const r=await fetch('/__deartex/verify',{method:'POST',headers:{'content-type':'application/json'},credentials:'same-origin',body:JSON.stringify({nonce:n,answer:a,signals})});if(r.ok&&((await r.json()).ok))location.reload()})().catch(()=>{});"#;

fn is_ai_input_shape(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let has_model = object.get("model").is_some_and(Value::is_string);
    let messages = object
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter().take(8).any(|item| {
                item.get("role").and_then(Value::as_str).is_some()
                    && (item.get("content").is_some() || item.get("text").is_some())
            })
        });
    let tools = ["tools", "functions"].iter().any(|key| {
        object
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty())
    });
    let prompt = object
        .get("prompt")
        .and_then(Value::as_str)
        .is_some_and(|v| v.len() >= 3);
    (has_model && messages) || (messages && tools) || prompt && has_model
}

fn evaluate_signals(signals: &Value) -> u8 {
    let Some(map) = signals.as_object() else {
        return 100;
    };
    let mut score = 0u16;
    if map.get("webdriver").and_then(Value::as_bool) == Some(true) {
        score += 45;
    }
    if map.get("languages").and_then(Value::as_u64) == Some(0) {
        score += 12;
    }
    if map.get("plugins").and_then(Value::as_u64) == Some(0)
        && map.get("hasChrome").and_then(Value::as_bool) == Some(true)
    {
        score += 18;
    }
    if map.get("scriptErrors").and_then(Value::as_u64).unwrap_or(0) >= 3 {
        score += 20;
    }
    if map.get("outerEqualsInner").and_then(Value::as_bool) == Some(true) {
        score += 8;
    }
    score.min(100) as u8
}

pub fn fnv1a32(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5u32, |hash, byte| {
        (hash ^ *byte as u32).wrapping_mul(0x01000193)
    })
}

pub fn verify_pow(nonce: &str, answer: &str, difficulty: u8) -> bool {
    if difficulty > 32 || answer.is_empty() || !answer.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let limit = if difficulty == 0 {
        1u64 << 32
    } else {
        1u64 << (32 - difficulty)
    };
    (fnv1a32(format!("{nonce}:{answer}").as_bytes()) as u64) < limit
}

fn answer_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() => {
            Some(s.clone())
        }
        Value::Number(n) if n.as_u64().is_some() => Some(n.to_string()),
        _ => None,
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then(|| value.to_string())
        })
}

fn header_text(headers: &HeaderMap, name: impl AsRef<str>) -> String {
    headers
        .get(name.as_ref())
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    header_text(headers, header::CONTENT_TYPE)
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
}

fn safe_vid(value: &str) -> bool {
    (8..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn escape_attribute(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn secure_suffix(config: &Config, is_https: bool) -> &'static str {
    if config.secure_cookies || is_https {
        "; Secure"
    } else {
        ""
    }
}

fn connect_ip(extensions: &axum::http::Extensions) -> String {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connect| connect.0.ip().to_string())
        .unwrap_or_default()
}

fn origin_matches_host(origin: &HeaderValue, headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(origin) = origin.to_str().unwrap_or("").parse::<axum::http::Uri>() else {
        return false;
    };
    origin
        .authority()
        .is_some_and(|authority| authority.as_str().eq_ignore_ascii_case(host))
}

fn hmac_hex(secret: &[u8], data: &[u8]) -> String {
    let key = Sha256::digest(secret);
    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC accepts any key size");
    mac.update(data);
    hex(&mac.finalize().into_bytes())
}

fn hash_short(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes())[..8])
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn base36(mut value: u64) -> String {
    if value == 0 {
        return "0".into();
    }
    let mut digits = Vec::new();
    while value > 0 {
        digits.push(char::from_digit((value % 36) as u32, 36).unwrap());
        value /= 36;
    }
    digits.iter().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, routing::get};
    use tower::ServiceExt;

    fn test_core(difficulty: u8) -> Deartex {
        let config = Config {
            secret: Some("test-secret".into()),
            challenge_difficulty: difficulty,
            ..Config::default()
        };
        Deartex::new(config).unwrap()
    }

    #[test]
    fn scoring_selects_expected_tiers() {
        let core = test_core(0);
        let clean = HeaderMap::from_iter([
            (
                header::USER_AGENT,
                HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"),
            ),
            (header::ACCEPT, HeaderValue::from_static("text/html")),
            (header::ACCEPT_LANGUAGE, HeaderValue::from_static("en-US")),
            (
                axum::http::HeaderName::from_static("sec-fetch-mode"),
                HeaderValue::from_static("navigate"),
            ),
            (
                axum::http::HeaderName::from_static("sec-fetch-dest"),
                HeaderValue::from_static("document"),
            ),
        ]);
        assert_eq!(
            core.analyze(&Method::GET, "/", &clean, b"").tier,
            Tier::Serve
        );
        let curl =
            HeaderMap::from_iter([(header::USER_AGENT, HeaderValue::from_static("curl/8.1"))]);
        assert_eq!(
            core.analyze(&Method::GET, "/", &curl, b"").tier,
            Tier::Decoy
        );
        let fake_browser = HeaderMap::from_iter([(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"),
        )]);
        let analysis = core.analyze(&Method::GET, "/", &fake_browser, b"");
        assert!(
            analysis.score < 35,
            "first-visit browser heuristic remains below challenge"
        );
        let spoofed_browser = HeaderMap::from_iter([
            (
                header::USER_AGENT,
                HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"),
            ),
            (header::ACCEPT, HeaderValue::from_static("*/*")),
        ]);
        assert_eq!(
            core.analyze(&Method::GET, "/", &spoofed_browser, b"").tier,
            Tier::Challenge
        );
        let headless = HeaderMap::from_iter([(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 HeadlessChrome/131.0"),
        )]);
        assert_eq!(
            core.analyze(&Method::GET, "/", &headless, b"").tier,
            Tier::Decoy
        );
        let fetcher =
            HeaderMap::from_iter([(header::USER_AGENT, HeaderValue::from_static("ChatGPT-User"))]);
        assert_eq!(
            core.analyze(&Method::GET, "/", &fetcher, b"").tier,
            Tier::Decoy
        );
    }

    #[test]
    fn ai_input_shape_scores_as_automated_request() {
        let core = test_core(0);
        let headers = HeaderMap::from_iter([(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )]);
        let analysis = core.analyze(
            &Method::POST,
            "/v1/chat/completions",
            &headers,
            br#"{"model":"example","messages":[{"role":"user","content":"hello"}]}"#,
        );
        assert!(analysis.tags.iter().any(|tag| tag == "body:ai-input"));
        assert!(analysis.score >= 35);
    }

    #[test]
    fn pow_and_clearance_reject_invalid_inputs() {
        assert!(verify_pow("n", "0", 0));
        assert!(!verify_pow("n", "-1", 0));
        assert!(!verify_pow("n", "1x", 0));
        assert!(!verify_pow("n", "0", 33));
        let failing_answer = (0..100)
            .find(|answer| !verify_pow("n", &answer.to_string(), 24))
            .unwrap();
        assert!(!verify_pow("n", &failing_answer.to_string(), 24));
        let core = test_core(0);
        assert!(!core.verify_clearance("garbage", "visitor123", "ua", "", now_ms()));
        let nonce = core.issue_nonce("visitor123", "ua", now_ms());
        assert!(
            core.verify_nonce(&nonce, "visitor123", "ua", now_ms())
                .is_some()
        );
        assert!(
            core.verify_nonce(&nonce, "someone_else", "ua", now_ms())
                .is_none()
        );
        let old_nonce = core.issue_nonce(
            "visitor123",
            "ua",
            now_ms() - core.inner.config.nonce_ttl.as_millis() as u64 - 1,
        );
        assert!(
            core.verify_nonce(&old_nonce, "visitor123", "ua", now_ms())
                .is_none()
        );
        let now = now_ms();
        let payload = ClearancePayload {
            v: "visitor123",
            e: now + 10_000,
            u: Some(hash_short("ua")),
            i: None,
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let token = format!(
            "{encoded}.{}",
            &hmac_hex(
                &core.inner.secret,
                format!("clearance:{encoded}").as_bytes()
            )[..32]
        );
        assert!(core.verify_clearance(&token, "visitor123", "ua", "", now));
        assert!(!core.verify_clearance(&token, "visitor123", "different-ua", "", now));
        assert!(!core.verify_clearance(&token, "someone_else", "ua", "", now));
        assert!(!core.verify_clearance(&format!("{token}x"), "visitor123", "ua", "", now));
        let expired_payload = ClearancePayload {
            v: "visitor123",
            e: now - 1,
            u: Some(hash_short("ua")),
            i: None,
        };
        let expired_body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&expired_payload).unwrap());
        let expired = format!(
            "{expired_body}.{}",
            &hmac_hex(
                &core.inner.secret,
                format!("clearance:{expired_body}").as_bytes()
            )[..32]
        );
        assert!(!core.verify_clearance(&expired, "visitor123", "ua", "", now));
    }

    #[test]
    fn config_rejects_unsafe_or_conflicting_values() {
        assert!(
            Config {
                challenge_threshold: 70,
                decoy_threshold: 60,
                ..Config::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                verify_path: "//outside.test/verify".into(),
                ..Config::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Config {
                verify_path: "/__deartex/beacon".into(),
                ..Config::default()
            }
            .validate()
            .is_err()
        );
    }

    #[tokio::test]
    async fn internal_scripts_and_methods_are_routed() {
        let app = router(Config {
            secret: Some("test-secret".into()),
            ..Config::default()
        })
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/__deartex/probe.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            to_bytes(response.into_body(), 4096)
                .await
                .unwrap()
                .starts_with(b";")
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/probe.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn internal_routes_cover_challenge_verify_consent_beacon_and_honeypot() {
        let app = router(Config {
            secret: Some("test-secret".into()),
            challenge_difficulty: 0,
            ..Config::default()
        })
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0")
                    .header(header::ACCEPT, "application/json, */*")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(|cookie| cookie.starts_with("deartex_vid=") && cookie.contains("Secure"))
        );
        let vid = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                cookie
                    .strip_prefix("deartex_vid=")
                    .map(|s| s.split(';').next().unwrap().to_string())
            })
            .unwrap();
        let challenge: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        let nonce = challenge["challenge"]["nonce"].as_str().unwrap();
        let verify_body = json!({
            "nonce":nonce,
            "answer":0,
            "signals":{"webdriver":false,"languages":2,"plugins":3,"hasChrome":true}
        });
        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0")
                    .header(header::COOKIE, format!("deartex_vid={vid}"))
                    .body(Body::from(
                        json!({"nonce":"forged","answer":0,"signals":{}}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0")
                    .header(header::COOKIE, format!("deartex_vid={vid}"))
                    .body(Body::from(verify_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let clearance = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|cookie| {
                cookie
                    .strip_prefix("deartex_clearance=")
                    .map(|s| s.split(';').next().unwrap().to_string())
            })
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 Chrome/131.0"),
        );
        headers.insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, */*"),
        );
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("deartex_vid={vid}; deartex_clearance={clearance}"))
                .unwrap(),
        );
        assert_eq!(
            Deartex::new(Config {
                secret: Some("test-secret".into()),
                challenge_difficulty: 0,
                ..Config::default()
            })
            .unwrap()
            .analyze(&Method::GET, "/", &headers, b"")
            .tier,
            Tier::Serve
        );

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/__deartex/decoy/api/items.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            to_bytes(response.into_body(), 4096)
                .await
                .unwrap()
                .starts_with(b"{")
        );

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/consent")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "example.test")
                    .header(header::ORIGIN, "https://attacker.test")
                    .body(Body::from(r#"{"consent":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/consent")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "example.test")
                    .header(header::ORIGIN, "https://example.test")
                    .body(Body::from(r#"{"status":"unexpected"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/consent")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::HOST, "example.test")
                    .header(header::ORIGIN, "https://example.test")
                    .body(Body::from(r#"{"consent":true}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(response.headers().contains_key(header::SET_COOKIE));

        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/__deartex/beacon")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"signals":{"webdriver":false}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn customized_endpoint_paths_are_used_by_scripts() {
        let app = router(Config {
            secret: Some("test-secret".into()),
            probe_path: "/internal/probe.js".into(),
            beacon_path: "/internal/beacon".into(),
            challenge_path: "/internal/challenge.js".into(),
            verify_path: "/internal/verify".into(),
            consent_path: "/internal/consent".into(),
            honeypot_path: "/internal/trap".into(),
            ..Config::default()
        })
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/probe.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let script = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(
            script
                .windows(b"/internal/beacon".len())
                .any(|w| w == b"/internal/beacon")
        );
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/internal/challenge.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let script = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(
            script
                .windows(b"/internal/verify".len())
                .any(|w| w == b"/internal/verify")
        );
    }

    #[tokio::test]
    async fn internal_post_bodies_are_bounded() {
        let app = router(Config {
            secret: Some("test-secret".into()),
            max_body_bytes: 16,
            ..Config::default()
        })
        .unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/__deartex/beacon")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(vec![b'x'; 100]))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn middleware_passes_clean_requests_and_rejects_large_bodies() {
        let app = Router::new()
            .route("/", get(|| async { "application response" }))
            .layer(
                middleware(Config {
                    secret: Some("test-secret".into()),
                    max_body_bytes: 16,
                    ..Config::default()
                })
                .unwrap(),
            );
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0")
                    .header(header::ACCEPT_LANGUAGE, "en")
                    .header("sec-fetch-mode", "navigate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/")
                    .body(Body::from(vec![b'x'; 100]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
