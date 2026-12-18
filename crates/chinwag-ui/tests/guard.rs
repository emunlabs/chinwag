// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "server", not(target_arch = "wasm32")))]
use axum::{Router, middleware::from_fn_with_state, routing::get};
use chinwag_ui::guard::{CSRF_HEADER_NAME, LoopbackSession, Policy, SESSION_COOKIE_NAME, guard};
use reqwest::Method;
use std::sync::Arc;

const MUTATING: [Method; 4] = [Method::POST, Method::PUT, Method::PATCH, Method::DELETE];

async fn serve(policy: impl FnOnce(u16) -> Policy) -> (reqwest::Client, String, u16) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let changed = || async { "changed" };
    let app = Router::new()
        .route(
            "/",
            get(|| async { "ok" })
                .post(changed)
                .put(changed)
                .patch(changed)
                .delete(changed),
        )
        .layer(from_fn_with_state(policy(port), guard));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        reqwest::Client::new(),
        format!("http://127.0.0.1:{port}/"),
        port,
    )
}

#[tokio::test]
async fn guard_enforces_host_origin_and_adds_security_headers() {
    let (http, url, port) = serve(Policy::origin_only).await;

    let ok = http.get(&url).send().await.unwrap();
    assert_eq!(ok.status(), 200);
    let headers = ok.headers();
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    let csp = headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("base-uri 'none'"));
    assert!(headers.get("set-cookie").is_none(), "no session, no cookie");

    // DNS rebinding: right socket, attacker-controlled Host.
    for host in [
        "evil.example".to_owned(),
        format!("127.0.0.1:{}", port.wrapping_add(1)),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ] {
        let rebound = http.get(&url).header("host", &host).send().await.unwrap();
        assert_eq!(rebound.status(), 403, "{host}");
    }

    let cross_site = http
        .get(&url)
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), 403);
}

#[tokio::test]
async fn state_changing_requests_need_the_exact_origin() {
    let (http, url, port) = serve(Policy::origin_only).await;
    let exact = format!("http://127.0.0.1:{port}");

    for method in MUTATING {
        let missing = http.request(method.clone(), &url).send().await.unwrap();
        assert_eq!(missing.status(), 403, "{method} without Origin");
        assert_eq!(missing.text().await.unwrap(), "forbidden origin");

        for origin in [
            "null".to_owned(),
            String::new(),
            "http://evil.example".to_owned(),
            format!("http://evil.example:{port}"),
            format!("http://localhost:{port}"),
            format!("http://[::1]:{port}"),
            format!("https://127.0.0.1:{port}"),
            format!("http://127.0.0.1:{}", port.wrapping_add(1)),
            format!("http://127.0.0.1:{port}0"),
            format!("http://127.0.0.1:{port}/"),
            format!("HTTP://127.0.0.1:{port}"),
            format!("http://127.0.0.1:{port}.evil.example"),
            "http://127.0.0.1".to_owned(),
        ] {
            let forged = http
                .request(method.clone(), &url)
                .header("origin", &origin)
                .send()
                .await
                .unwrap();
            assert_eq!(forged.status(), 403, "{method} with Origin {origin:?}");
        }

        // A second Origin header must not let a forged one ride along with the real one.
        let doubled = http
            .request(method.clone(), &url)
            .header("origin", &exact)
            .header("origin", "http://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(doubled.status(), 403, "{method} with two Origin headers");

        let same_origin = http
            .request(method.clone(), &url)
            .header("origin", &exact)
            .send()
            .await
            .unwrap();
        assert_eq!(same_origin.status(), 200, "{method} with the exact Origin");
    }
}

#[tokio::test]
async fn session_policy_issues_a_ram_only_cookie_and_requires_it_with_the_csrf_header() {
    let session = Arc::new(LoopbackSession::generate().unwrap());
    let issued = Arc::clone(&session);
    let (http, url, port) = serve(move |port| Policy::with_session(port, issued)).await;
    let origin = format!("http://127.0.0.1:{port}");

    let first = http.get(&url).send().await.unwrap();
    assert_eq!(first.status(), 200);
    let set_cookie = first.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert_eq!(set_cookie, session.set_cookie_header());
    let (pair, attributes) = set_cookie.split_once("; ").unwrap();
    assert_eq!(attributes, "HttpOnly; SameSite=Strict; Path=/");
    let value = pair
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap();
    assert_eq!(value.len(), 64, "256 bits, hex");
    assert_ne!(value, session.csrf_token());

    let again = http.get(&url).header("cookie", pair).send().await.unwrap();
    assert!(
        again.headers().get("set-cookie").is_none(),
        "not reissued to a browser that has it"
    );

    for method in MUTATING {
        let send = |headers: Vec<(&'static str, String)>| {
            let mut request = http.request(method.clone(), &url);
            for (name, value) in headers {
                request = request.header(name, value);
            }
            async move { request.send().await.unwrap().status().as_u16() }
        };
        let cookie = || ("cookie", pair.to_owned());
        let csrf = || (CSRF_HEADER_NAME, session.csrf_token().to_owned());
        let exact_origin = || ("origin", origin.clone());

        assert_eq!(send(vec![exact_origin(), cookie(), csrf()]).await, 200);

        assert_eq!(
            send(vec![exact_origin()]).await,
            403,
            "{method}: origin only"
        );
        assert_eq!(
            send(vec![exact_origin(), cookie()]).await,
            403,
            "{method}: no CSRF header"
        );
        assert_eq!(
            send(vec![exact_origin(), csrf()]).await,
            403,
            "{method}: no cookie"
        );
        assert_eq!(
            send(vec![cookie(), csrf()]).await,
            403,
            "{method}: valid session, no Origin"
        );
        assert_eq!(
            send(vec![("origin", "null".to_owned()), cookie(), csrf()]).await,
            403,
            "{method}: valid session, null Origin"
        );
        assert_eq!(
            send(vec![
                exact_origin(),
                cookie(),
                (CSRF_HEADER_NAME, value.to_owned())
            ])
            .await,
            403,
            "{method}: cookie value replayed as the CSRF token"
        );
        assert_eq!(
            send(vec![
                exact_origin(),
                (
                    "cookie",
                    format!("{SESSION_COOKIE_NAME}={}", session.csrf_token())
                ),
                csrf()
            ])
            .await,
            403,
            "{method}: CSRF token replayed as the cookie"
        );
    }

    // A restart is a new session: the old cookie and token stop working.
    let restarted = Arc::new(LoopbackSession::generate().unwrap());
    let (http, url, port) = serve(move |port| Policy::with_session(port, restarted)).await;
    let stale = http
        .post(&url)
        .header("origin", format!("http://127.0.0.1:{port}"))
        .header("cookie", pair)
        .header(CSRF_HEADER_NAME, session.csrf_token())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 403);
}
