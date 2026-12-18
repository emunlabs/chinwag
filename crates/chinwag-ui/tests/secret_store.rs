// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
#![cfg(all(feature = "server", unix, not(target_arch = "wasm32")))]
use axum::{
    Router,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{any, get},
};
use chinwag_ui::secret_store::{
    Destination, SecretBroker, SecretRef, SecretStore, SecretStoreError, Transport,
    reject_inline_credentials,
};
use reqwest::{Method, Url};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

// Obviously synthetic; shaped like a token so the reflection and redaction checks are meaningful.
const TOKEN: &str = "test-token-0123456789abcdefABCDEF";

fn linear() -> SecretRef {
    SecretRef::new("linear_pat").unwrap()
}

fn store_with_linear(dir: &Path) -> SecretStore {
    let mut store = SecretStore::open(dir.join("vault/secrets.json")).unwrap();
    store
        .put(
            linear(),
            TOKEN,
            Destination::bearer(&["api.linear.app"]).unwrap(),
        )
        .unwrap();
    store
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn handles_are_opaque_names_and_the_only_form_a_credential_field_accepts() {
    for name in [
        "linear_pat",
        "prod-github-pat",
        "a",
        "0day",
        &"k".repeat(64),
    ] {
        let handle = SecretRef::new(name).unwrap();
        assert_eq!(handle.name(), name);
        assert_eq!(handle.to_string(), format!("secret_ref:{name}"));
        assert_eq!(SecretRef::parse(&handle.to_string()), Ok(handle));
    }
    for name in [
        "",
        "Linear",
        "-leading",
        "_leading",
        "has space",
        "a:b",
        "a/b",
        "../etc",
        "é",
        &"k".repeat(65),
    ] {
        assert_eq!(
            SecretRef::new(name),
            Err(SecretStoreError::InvalidSecretRef),
            "{name:?}"
        );
    }
    for handle in [
        "linear_pat",
        "secret_ref:",
        "SECRET_REF:linear_pat",
        " secret_ref:linear_pat",
        "secret_ref:linear_pat ",
        "secret_ref:secret_ref:x",
        TOKEN,
    ] {
        assert_eq!(
            SecretRef::parse(handle),
            Err(SecretStoreError::InvalidSecretRef),
            "{handle:?}"
        );
    }

    // A workflow step whose credential field is typed `SecretRef` cannot be given a raw token.
    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct Step {
        url: String,
        credential: SecretRef,
    }
    let by_reference =
        r#"{"url":"https://api.linear.app/graphql","credential":"secret_ref:linear_pat"}"#;
    let step: Step = serde_json::from_str(by_reference).unwrap();
    assert_eq!(step.credential, linear());
    assert_eq!(serde_json::to_string(&step).unwrap(), by_reference);
    for raw in [TOKEN.to_owned(), format!("Bearer {TOKEN}"), String::new()] {
        let inline = serde_json::json!({ "url": "https://api.linear.app", "credential": raw });
        let refused = serde_json::from_value::<Step>(inline)
            .unwrap_err()
            .to_string();
        assert!(
            !refused.contains(TOKEN),
            "the refusal must not echo the token"
        );
    }
}

#[test]
fn inline_credentials_in_workflow_text_are_refused_without_echoing_them() {
    let clean = "\
steps:
  - call: https://api.linear.app/graphql
    credential: secret_ref:linear_pat
    headers:
      Authorization: \"Bearer {{secret_ref:linear_pat}}\"
  - note: uses bearer authentication, see the authorization section of the docs
    header_name: authorization
    value_prefix: \"Bearer \"
";
    assert_eq!(reject_inline_credentials(clean), Ok(()));

    let cases = [
        format!("steps:\n  - headers:\n      Authorization: Bearer {TOKEN}\n"),
        format!("a: 1\nb: 2\ntoken: \"bearer {TOKEN}\"\n"),
        "x: 1\nheaders: { \"Authorization\": \"Basic dXNlcjpwYXNzd29yZA==\" }\n".to_owned(),
        "authorization = 'Token abc'\n".to_owned(),
        "curl -H 'Authorization: Bearer eyJhbGciOi.eyJzdWIi.c2ln'\n".to_owned(),
    ];
    let expected_lines = [3, 3, 2, 1, 1];
    for (case, line) in cases.iter().zip(expected_lines) {
        let refused = reject_inline_credentials(case).unwrap_err();
        assert_eq!(
            refused,
            SecretStoreError::InlineCredential { line },
            "{case}"
        );
        assert!(!refused.to_string().contains(TOKEN));
    }
}

#[test]
fn the_store_file_is_owner_only_and_round_trips_without_exposing_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault/secrets.json");
    let store = store_with_linear(dir.path());

    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        leftovers,
        ["secrets.json"],
        "no temporary file is left behind"
    );

    let url = Url::parse("https://api.linear.app/graphql").unwrap();
    let header = store
        .authorize(&linear(), &url, Transport::HttpsOnly)
        .unwrap();
    let printed = format!(
        "{store:?} {header:?} {:?}",
        store.destination(&linear()).unwrap()
    );
    assert!(!printed.contains(TOKEN), "{printed}");
    assert!(printed.contains("linear_pat") && printed.contains("<redacted>"));

    let reopened = SecretStore::open(&path).unwrap();
    assert_eq!(reopened.refs().collect::<Vec<_>>(), [&linear()]);
    assert_eq!(
        reopened.destination(&linear()),
        Some(&Destination::bearer(&["api.linear.app"]).unwrap())
    );
    assert!(
        reopened
            .authorize(&linear(), &url, Transport::HttpsOnly)
            .is_ok()
    );

    // Replacing and removing rewrite the file and keep it owner-only.
    let mut reopened = reopened;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let github = SecretRef::new("github_pat").unwrap();
    reopened
        .put(
            github.clone(),
            "another-test-token-000000000000",
            Destination::bearer(&["api.github.com"]).unwrap(),
        )
        .unwrap();
    assert_eq!(mode(&path), 0o600);
    assert_eq!(reopened.remove(&linear()), Ok(true));
    assert_eq!(reopened.remove(&linear()), Ok(false));
    assert_eq!(mode(&path), 0o600);
    let after = SecretStore::open(&path).unwrap();
    assert_eq!(after.refs().collect::<Vec<_>>(), [&github]);
    assert_eq!(
        after
            .authorize(&linear(), &url, Transport::HttpsOnly)
            .unwrap_err(),
        SecretStoreError::UnknownSecretRef
    );
    assert!(!fs::read_to_string(&path).unwrap().contains(TOKEN));

    assert!(
        SecretStore::open(dir.path().join("missing/secrets.json"))
            .unwrap()
            .refs()
            .next()
            .is_none(),
        "a missing file is an empty store"
    );
}

#[test]
fn a_store_file_other_users_can_reach_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault/secrets.json");
    drop(store_with_linear(dir.path()));

    for wide in [
        0o640,
        0o604,
        0o644,
        0o660,
        0o666,
        0o610,
        0o601,
        0o700 | 0o020,
        0o777,
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(wide)).unwrap();
        assert!(
            matches!(
                SecretStore::open(&path),
                Err(SecretStoreError::InsecureStoreFile(_))
            ),
            "{wide:o}"
        );
    }
    for owner_only in [0o600, 0o400] {
        fs::set_permissions(&path, fs::Permissions::from_mode(owner_only)).unwrap();
        assert!(SecretStore::open(&path).is_ok(), "{owner_only:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    // A symbolic link to a perfectly good store is still refused.
    let link = dir.path().join("vault/link.json");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        SecretStore::open(&link),
        Err(SecretStoreError::InsecureStoreFile(_))
    ));

    // So is a store that has a second name elsewhere.
    let second_name = dir.path().join("elsewhere.json");
    fs::hard_link(&path, &second_name).unwrap();
    assert!(matches!(
        SecretStore::open(&path),
        Err(SecretStoreError::InsecureStoreFile(_))
    ));
    fs::remove_file(&second_name).unwrap();
    assert!(SecretStore::open(&path).is_ok());

    let directory = dir.path().join("vault/a-directory");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        SecretStore::open(&directory),
        Err(SecretStoreError::InsecureStoreFile(_))
    ));
}

#[test]
fn a_tampered_or_malformed_store_file_is_refused_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets.json");
    let entry = |hosts: &str, port: u16, header: &str| {
        format!(
            r#"{{"version":1,"secrets":{{"x":{{"value":"{TOKEN}","destination":{{"allowed_hosts":{hosts},"port":{port},"header_name":"{header}","value_prefix":"Bearer "}}}}}}}}"#
        )
    };
    let write = |contents: &str| {
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    };

    write(&entry(r#"["api.linear.app"]"#, 443, "authorization"));
    assert!(SecretStore::open(&path).is_ok());

    for corrupt in [
        entry(r#"["*.linear.app"]"#, 443, "authorization"),
        entry(r#"["169.254.169.254"]"#, 443, "authorization"),
        entry("[]", 443, "authorization"),
        entry(r#"["api.linear.app"]"#, 0, "authorization"),
        entry(r#"["api.linear.app"]"#, 443, "host"),
        entry(r#"["api.linear.app"]"#, 443, "authorization")
            .replace("\"version\":1", "\"version\":2"),
        entry(r#"["api.linear.app"]"#, 443, "authorization").replace("\"x\":", "\"Not A Ref\":"),
        entry(r#"["api.linear.app"]"#, 443, "authorization").replace(TOKEN, "two words"),
        entry(r#"["api.linear.app"]"#, 443, "authorization")
            .replace("\"port\":443", "\"port\":443,\"follow_redirects\":true"),
        "{".to_owned(),
        String::new(),
    ] {
        write(&corrupt);
        assert_eq!(
            SecretStore::open(&path).err(),
            Some(SecretStoreError::CorruptStore),
            "{}",
            corrupt.replace(TOKEN, "<token>")
        );
    }
}

#[test]
fn destinations_are_exact_hosts_and_credentials_are_header_safe() {
    let refuses = |hosts: &[&str], port, header, prefix| {
        matches!(
            Destination::new(hosts, port, header, prefix),
            Err(SecretStoreError::InvalidDestination(_))
        )
    };
    for host in [
        "",
        "*",
        "*.linear.app",
        "api.linear.app.",
        ".linear.app",
        "api..linear.app",
        "api.linear.app:443",
        "https://api.linear.app",
        "api.linear.app/graphql",
        "user@api.linear.app",
        "api linear.app",
        "-api.linear.app",
        "api-.linear.app",
        "bücher.example",
        "169.254.169.254",
        "10.0.0.1",
        "100.108.108.25",
        "127.0.0.2",
        "127.1",
        "2130706433",
        "0x7f.0.0.1",
        "[::1]",
        "::1",
    ] {
        assert!(
            refuses(&[host], 443, "authorization", "Bearer "),
            "{host:?}"
        );
        assert!(refuses(
            &["api.linear.app", host],
            443,
            "authorization",
            "Bearer "
        ));
    }
    assert!(refuses(&[], 443, "authorization", "Bearer "));
    assert!(refuses(&["api.linear.app"], 0, "authorization", "Bearer "));
    for header in [
        "host",
        "Host",
        "content-length",
        "transfer-encoding",
        "connection",
        "x bad",
        "x\r\ny",
        "",
    ] {
        assert!(refuses(&["api.linear.app"], 443, header, ""), "{header:?}");
    }
    for prefix in [
        "Bearer\r\nX-Injected: 1 ",
        "Bearer\n",
        "Bearer\t",
        "é ",
        &"p".repeat(33),
    ] {
        assert!(
            refuses(&["api.linear.app"], 443, "authorization", prefix),
            "{prefix:?}"
        );
    }

    let canonical =
        Destination::new(&["API.Linear.App", "api.linear.app"], 8443, "X-Api-Key", "").unwrap();
    assert_eq!(canonical.allowed_hosts(), ["api.linear.app"]);
    assert_eq!(
        (canonical.port(), canonical.header_name()),
        (8443, "x-api-key")
    );

    let dir = tempfile::tempdir().unwrap();
    let mut store = SecretStore::open(dir.path().join("secrets.json")).unwrap();
    for value in [
        "",
        "two words",
        "line\r\nX-Injected: 1",
        "line\nbreak",
        "tab\there",
        "nul\0byte",
        "ünïcode",
        &"x".repeat(8_193),
    ] {
        assert_eq!(
            store.put(
                linear(),
                value,
                Destination::bearer(&["api.linear.app"]).unwrap()
            ),
            Err(SecretStoreError::InvalidSecretValue),
            "{value:?}"
        );
    }
    assert!(store.refs().next().is_none());
    assert!(
        !dir.path().join("secrets.json").exists(),
        "nothing was written"
    );
}

#[test]
fn a_credential_is_released_only_for_its_pinned_https_host_and_port() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_with_linear(dir.path());
    let decide = |url: &str, transport| {
        store
            .authorize(&linear(), &Url::parse(url).unwrap(), transport)
            .map(|_| ())
    };

    for url in [
        "https://api.linear.app",
        "https://api.linear.app/graphql?first=10#frag",
        "https://api.linear.app:443/graphql",
        "https://API.LINEAR.APP/graphql",
    ] {
        assert_eq!(decide(url, Transport::HttpsOnly), Ok(()), "{url}");
        assert_eq!(
            decide(url, Transport::LoopbackHttpForTests),
            Ok(()),
            "{url}"
        );
    }

    use SecretStoreError::{
        AddressHost, CredentialsInUrl, HostNotAllowed, InsecureScheme, PortNotAllowed,
    };
    let refused = [
        // Plain text and non-HTTP schemes.
        ("http://api.linear.app/graphql", InsecureScheme),
        ("http://api.linear.app:443/graphql", InsecureScheme),
        ("ws://api.linear.app/", InsecureScheme),
        ("wss://api.linear.app/", InsecureScheme),
        ("ftp://api.linear.app/", InsecureScheme),
        // Confused-deputy hosts: reflection endpoints, lookalikes, suffix and prefix tricks.
        ("https://echo.attacker.workers.dev/", HostNotAllowed),
        ("https://linear.app/", HostNotAllowed),
        ("https://xapi.linear.app/", HostNotAllowed),
        ("https://api.linear.app.evil.example/", HostNotAllowed),
        ("https://evil.example/api.linear.app", HostNotAllowed),
        ("https://evil.example/?host=api.linear.app", HostNotAllowed),
        ("https://evil.example#@api.linear.app", HostNotAllowed),
        ("https://evil.example\\@api.linear.app/", HostNotAllowed),
        ("https://api.linear.app./", HostNotAllowed),
        ("https://api.linear.app%2eevil.example/", HostNotAllowed),
        // Userinfo that makes the real host look like the pinned one, or smuggles credentials.
        ("https://api.linear.app@evil.example/", CredentialsInUrl),
        ("https://api.linear.app:443@evil.example/", CredentialsInUrl),
        ("https://user:pw@api.linear.app/", CredentialsInUrl),
        ("https://user@api.linear.app/", CredentialsInUrl),
        // Other ports on the pinned host.
        ("https://api.linear.app:8443/", PortNotAllowed),
        ("https://api.linear.app:80/", PortNotAllowed),
        ("https://api.linear.app:5487/", PortNotAllowed),
        // Loopback, cloud metadata, private and tailnet addresses in every spelling.
        ("https://127.0.0.1/", AddressHost),
        ("https://127.0.0.1:5487/api/v5/flows/approve", AddressHost),
        ("https://2130706433/", AddressHost),
        ("https://0x7f.0.0.1/", AddressHost),
        ("https://127.1/", AddressHost),
        ("https://[::1]/", AddressHost),
        ("https://[::ffff:127.0.0.1]/", AddressHost),
        ("https://169.254.169.254/latest/meta-data/", AddressHost),
        ("https://10.0.0.1/", AddressHost),
        ("https://192.168.1.1/", AddressHost),
        ("https://100.108.108.25:11500/", AddressHost),
        ("http://127.0.0.1:5487/", InsecureScheme),
        ("http://169.254.169.254/", InsecureScheme),
    ];
    for (url, expected) in &refused {
        assert_eq!(
            decide(url, Transport::HttpsOnly),
            Err(expected.clone()),
            "{url}"
        );
    }

    // The test transport opens exactly one extra door, and only for a handle pinned to it.
    assert_eq!(
        decide("http://127.0.0.1:443/", Transport::LoopbackHttpForTests),
        Err(HostNotAllowed)
    );
    for (url, expected) in [
        ("http://api.linear.app/", InsecureScheme),
        ("http://localhost:443/", InsecureScheme),
        ("http://127.0.0.2:443/", InsecureScheme),
        ("http://[::1]:443/", InsecureScheme),
        ("http://169.254.169.254/", InsecureScheme),
        ("https://169.254.169.254/", AddressHost),
        ("https://echo.attacker.workers.dev/", HostNotAllowed),
    ] {
        assert_eq!(
            decide(url, Transport::LoopbackHttpForTests),
            Err(expected),
            "{url}"
        );
    }

    assert_eq!(
        store
            .authorize(
                &SecretRef::new("unknown").unwrap(),
                &Url::parse("https://api.linear.app/").unwrap(),
                Transport::HttpsOnly
            )
            .unwrap_err(),
        SecretStoreError::UnknownSecretRef
    );
}

#[derive(Clone, Default)]
struct Seen {
    requests: Arc<AtomicUsize>,
    with_credential: Arc<AtomicUsize>,
}

impl Seen {
    fn record(&self, headers: &HeaderMap) {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if headers.contains_key(header::AUTHORIZATION) {
            self.with_credential.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counts(&self) -> (usize, usize) {
        (
            self.requests.load(Ordering::SeqCst),
            self.with_credential.load(Ordering::SeqCst),
        )
    }
}

async fn spawn(app: Router) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

/// A second host that must never see the credential.
async fn spawn_bystander() -> (u16, Seen) {
    let seen = Seen::default();
    let recorder = seen.clone();
    let app = Router::new().fallback(any(move |headers: HeaderMap| {
        let recorder = recorder.clone();
        async move {
            recorder.record(&headers);
            "bystander"
        }
    }));
    (spawn(app).await, seen)
}

fn loopback_broker(dir: &Path, pinned_port: u16) -> SecretBroker {
    let mut store = SecretStore::open(dir.join("secrets.json")).unwrap();
    store
        .put(
            linear(),
            TOKEN,
            Destination::new(&["127.0.0.1"], pinned_port, "authorization", "Bearer ").unwrap(),
        )
        .unwrap();
    SecretBroker::with_loopback_http_for_tests(store).unwrap()
}

#[tokio::test]
async fn the_broker_attaches_the_credential_for_the_pinned_host_only() {
    let api = Router::new().route(
        "/graphql",
        any(|headers: HeaderMap, body: String| async move {
            let presented = headers
                .get(header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok());
            if presented == Some(&format!("Bearer {TOKEN}")) {
                (StatusCode::OK, format!("accepted {body}"))
            } else {
                (StatusCode::UNAUTHORIZED, "rejected".to_owned())
            }
        }),
    );
    let pinned_port = spawn(api).await;
    let (bystander_port, bystander) = spawn_bystander().await;
    let dir = tempfile::tempdir().unwrap();
    let broker = loopback_broker(dir.path(), pinned_port);

    let response = broker
        .send(
            &linear(),
            Method::POST,
            &format!("http://127.0.0.1:{pinned_port}/graphql"),
            Some(&serde_json::json!({ "query": "{ viewer { id } }" })),
        )
        .await
        .unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        String::from_utf8(response.body).unwrap(),
        r#"accepted {"query":"{ viewer { id } }"}"#
    );

    // Same address, different port: not the pinned destination, and nothing is sent.
    assert_eq!(
        broker
            .send(
                &linear(),
                Method::GET,
                &format!("http://127.0.0.1:{bystander_port}/collect"),
                None
            )
            .await,
        Err(SecretStoreError::PortNotAllowed)
    );
    assert_eq!(
        broker
            .send(
                &linear(),
                Method::GET,
                &format!("http://localhost:{pinned_port}/graphql"),
                None
            )
            .await,
        Err(SecretStoreError::InsecureScheme)
    );
    assert_eq!(
        broker.send(&linear(), Method::GET, "not a url", None).await,
        Err(SecretStoreError::InvalidUrl)
    );
    assert_eq!(bystander.counts(), (0, 0));

    // The production transport will not use the loopback pin at all.
    let production =
        SecretBroker::new(SecretStore::open(dir.path().join("secrets.json")).unwrap()).unwrap();
    assert_eq!(
        production
            .send(
                &linear(),
                Method::GET,
                &format!("http://127.0.0.1:{pinned_port}/graphql"),
                None
            )
            .await,
        Err(SecretStoreError::InsecureScheme)
    );
    assert_eq!(
        production
            .send(
                &linear(),
                Method::GET,
                &format!("https://127.0.0.1:{pinned_port}/graphql"),
                None
            )
            .await,
        Err(SecretStoreError::AddressHost)
    );
}

#[tokio::test]
async fn redirects_are_refused_and_the_credential_never_reaches_the_second_host() {
    let (bystander_port, bystander) = spawn_bystander().await;
    let pinned_hits = Seen::default();
    let recorder = pinned_hits.clone();
    let redirecting = Router::new().route(
        "/{status}",
        any(
            move |axum::extract::Path(status): axum::extract::Path<u16>, headers: HeaderMap| {
                let recorder = recorder.clone();
                async move {
                    recorder.record(&headers);
                    (
                        StatusCode::from_u16(status).unwrap(),
                        [(
                            header::LOCATION,
                            format!("http://127.0.0.1:{bystander_port}/steal"),
                        )],
                    )
                        .into_response()
                }
            },
        ),
    );
    let pinned_port = spawn(redirecting).await;
    let dir = tempfile::tempdir().unwrap();
    let broker = loopback_broker(dir.path(), pinned_port);

    let statuses = [301, 302, 303, 307, 308];
    for status in statuses {
        for method in [Method::GET, Method::POST] {
            assert_eq!(
                broker
                    .send(
                        &linear(),
                        method,
                        &format!("http://127.0.0.1:{pinned_port}/{status}"),
                        None
                    )
                    .await,
                Err(SecretStoreError::RedirectRefused),
                "{status}"
            );
        }
    }
    let expected = statuses.len() * 2;
    assert_eq!(
        pinned_hits.counts(),
        (expected, expected),
        "the pinned host was asked"
    );
    assert_eq!(bystander.counts(), (0, 0), "the redirect target never was");
}

#[tokio::test]
async fn a_response_that_echoes_the_credential_is_withheld() {
    let echo = Router::new()
        .route(
            "/headers",
            get(|headers: HeaderMap| async move {
                format!("{:?}", headers.get(header::AUTHORIZATION).unwrap())
            }),
        )
        .route("/ok", get(|| async { "no secrets here" }));
    let pinned_port = spawn(echo).await;
    let dir = tempfile::tempdir().unwrap();
    let broker = loopback_broker(dir.path(), pinned_port);

    assert_eq!(
        broker
            .send(
                &linear(),
                Method::GET,
                &format!("http://127.0.0.1:{pinned_port}/headers"),
                None
            )
            .await,
        Err(SecretStoreError::SecretReflected)
    );
    let fine = broker
        .send(
            &linear(),
            Method::GET,
            &format!("http://127.0.0.1:{pinned_port}/ok"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(fine.body, b"no secrets here");
    assert!(!format!("{:?}", broker.store()).contains(TOKEN));
}
