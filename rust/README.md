# deartex for Axum

This directory is a standalone Rust/Axum implementation of a defensive request-analysis layer. It does not modify or depend on the Node, WordPress, or Spring Boot integrations. The crate provides a validated configuration, request scoring, serve/challenge/decoy decisions, proof-of-work verification, signed clearance cookies, and internal probe, challenge, beacon, verify, consent, and honeypot endpoints.

## Usage

```toml
[dependencies]
deartex = { path = "../rust" }
```

Mount the layer around an existing application:

```rust
let config = deartex::Config {
    secret: Some(std::env::var("DEARTEX_SECRET")?),
    ..Default::default()
};
let app = axum::Router::new()
    .route("/", axum::routing::get(index))
    .layer(deartex::middleware(config)?);
```

Alternatively, `deartex::router(config)` returns a router that serves the internal endpoints and returns 404 for other requests. Configure a stable secret in production so multiple instances can validate each other's tokens; an omitted secret is replaced with a random process-local secret.

`Config` exposes challenge/decoy score thresholds, PoW difficulty (0–24), clearance and nonce lifetimes, user-agent/IP token binding, a request-body limit, cookie names, and internal route paths. Cookies default to `Secure`; set `secure_cookies: false` only for local plain-HTTP development. Configuration is validated by `Deartex::new`, `router`, and `middleware`; invalid thresholds, paths, cookie names, lifetimes, or limits return `ConfigError`.

## Security constraints

- PoW uses the contract-compatible 32-bit FNV-1a check and only raises the cost of scripted access; it is not an authentication mechanism.
- Nonces and clearance tokens use HMAC-SHA256 signatures with constant-time signature comparison. Clearance expires and binds to the visitor id, and optionally the user agent/IP.
- Request bodies are fully buffered only up to `max_body_bytes` (default 64 KiB, hard maximum 16 MiB). Oversized requests receive `413 Payload Too Large`.
- Use TLS, set an unpredictable stable secret, and set `bind_ip` only when Axum `ConnectInfo<SocketAddr>` provides a trustworthy client address; verification fails closed when IP binding is enabled but no peer address is available. Do not treat a clearance token as authorization to protected business data.
- Decoy content contains synthetic `example.invalid` data only. The implementation does not evaluate request strings or execute request-derived code.
- No unsafe Rust is used.

## Parity limitations

This port intentionally focuses on the HTTP request pipeline and representative automated-client signals. It does not port the Node transformer suite, SEO/DNS crawler verification, TLS/JA3/JA4 fingerprints, proxy trust configuration, event/database adapters, or the complete browser fingerprint evaluator. Browser signal scoring is deliberately small and should not be considered proof of a human. Challenge and beacon scripts use fixed same-origin paths; applications that override route paths should serve/configure compatible scripts themselves. The Axum middleware returns `413` rather than buffering unbounded bodies or streaming them onward after inspection.

## Tests

Run `cargo fmt --check` and `cargo test` from this directory.
