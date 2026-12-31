use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    routing::get,
};
use deartex::{Config, middleware, router};
use tower::ServiceExt;

#[tokio::test]
async fn router_serves_probe_and_bounds_internal_posts() {
    let app = router(Config {
        secret: Some("integration-test-secret".into()),
        max_body_bytes: 32,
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
                .uri("/__deartex/beacon")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(vec![b'x'; 128]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn middleware_preserves_clean_application_responses() {
    let app = Router::new()
        .route("/", get(|| async { "application response" }))
        .layer(
            middleware(Config {
                secret: Some("integration-test-secret".into()),
                ..Config::default()
            })
            .unwrap(),
        );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::USER_AGENT, "Mozilla/5.0 Chrome/131.0")
                .header(header::ACCEPT, "text/html")
                .header(header::ACCEPT_LANGUAGE, "en")
                .header("sec-fetch-mode", "navigate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 256).await.unwrap(),
        "application response"
    );
}
