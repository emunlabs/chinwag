// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
//! Server guard: "loopback only" is enforced in code, not just in the README.
//!
//! - the server listens on `127.0.0.1` and nothing else;
//! - `Host` must be exactly `127.0.0.1:<port>`, which defeats DNS rebinding and keeps
//!   `localhost` (a different origin with its own cookie jar) out;
//! - state-changing requests must carry `Origin: http://127.0.0.1:<port>` exactly. A missing
//!   `Origin`, `null`, or any other scheme, host or port is refused with `403`;
//! - a policy built with [`Policy::with_session`] also requires the session cookie and the
//!   `X-Chinwag-CSRF` header on state-changing requests;
//! - any request a browser marks `Sec-Fetch-Site: cross-site` is refused;
//! - every response carries clickjacking, sniffing and referrer protections.
use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const SESSION_COOKIE_NAME: &str = "__chinwag_ui_session";
pub const CSRF_HEADER_NAME: &str = "x-chinwag-csrf";
const SESSION_SECRET_BYTES: usize = 32;

/// Dioxus' own default when `IP`/`PORT` are unset.
const DEFAULT_PORT: u16 = 8080;

/// Scripts keep `'unsafe-inline'` because Dioxus SSR emits an inline hydration
/// bootstrap and the theme is applied with `document::eval`. Tightening this to
/// nonces needs a browser check that has not been done yet.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' \
'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; \
form-action 'self'";

/// One browser session for one listener: a cookie secret and a CSRF token, each 256 bits from
/// the operating system's CSPRNG. Both exist only in this process's memory. Nothing here is
/// read from or written to disk, so a restart invalidates every cookie already handed out.
pub struct LoopbackSession {
    cookie: Zeroizing<String>,
    csrf: Zeroizing<String>,
}

impl LoopbackSession {
    pub fn generate() -> Result<Self, String> {
        Ok(Self {
            cookie: random_hex()?,
            csrf: random_hex()?,
        })
    }

    /// `Set-Cookie` value. No `Max-Age`: the browser drops it when the session ends.
    pub fn set_cookie_header(&self) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/",
            self.cookie.as_str()
        )
    }

    /// The value same-origin pages must echo in `X-Chinwag-CSRF`. Embed it in served HTML only.
    pub fn csrf_token(&self) -> &str {
        &self.csrf
    }

    fn cookie_matches(&self, headers: &HeaderMap) -> bool {
        let prefix = SESSION_COOKIE_NAME.as_bytes();
        headers
            .get_all(header::COOKIE)
            .iter()
            .flat_map(|value| value.as_bytes().split(|b| *b == b';'))
            .filter_map(|pair| {
                pair.trim_ascii()
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix(b"="))
            })
            // Another port on 127.0.0.1 can plant a same-named cookie; ours still has to match.
            .fold(false, |matched, candidate| {
                matched | bool::from(candidate.ct_eq(self.cookie.as_bytes()))
            })
    }

    fn csrf_matches(&self, headers: &HeaderMap) -> bool {
        let mut presented = headers.get_all(CSRF_HEADER_NAME).iter();
        match (presented.next(), presented.next()) {
            (Some(only), None) => only.as_bytes().ct_eq(self.csrf.as_bytes()).into(),
            _ => false,
        }
    }

    fn authenticates(&self, headers: &HeaderMap) -> bool {
        self.cookie_matches(headers) & self.csrf_matches(headers)
    }
}

impl fmt::Debug for LoopbackSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoopbackSession(<redacted>)")
    }
}

fn random_hex() -> Result<Zeroizing<String>, String> {
    let mut bytes = Zeroizing::new([0u8; SESSION_SECRET_BYTES]);
    getrandom::fill(bytes.as_mut_slice())
        .map_err(|_| "The system random source is unavailable.".to_owned())?;
    let mut hex = Zeroizing::new(String::with_capacity(SESSION_SECRET_BYTES * 2));
    for byte in bytes.iter() {
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    Ok(hex)
}

#[derive(Clone, Debug)]
pub struct Policy {
    port: u16,
    session: Option<Arc<LoopbackSession>>,
}

impl Policy {
    /// Host and exact-`Origin` checks only, for a server that has no way to hand its pages the
    /// CSRF token.
    pub fn origin_only(port: u16) -> Self {
        Self {
            port,
            session: None,
        }
    }

    /// Host and exact-`Origin` checks, plus the session cookie and `X-Chinwag-CSRF` on every
    /// state-changing request. The cookie is issued on safe responses.
    pub fn with_session(port: u16, session: Arc<LoopbackSession>) -> Self {
        Self {
            port,
            session: Some(session),
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Resolve the listen address from the `IP` and `PORT` values. Only `127.0.0.1` is accepted,
/// because that is the one origin the guard admits.
pub fn loopback_address(ip: Option<&str>, port: Option<&str>) -> Result<SocketAddr, String> {
    let ip = match ip.map(str::trim).filter(|v| !v.is_empty()) {
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(value) => value
            .parse::<IpAddr>()
            .map_err(|_| "IP must be 127.0.0.1.".to_owned())?,
    };
    if ip != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err("Refusing to listen on anything other than 127.0.0.1.".to_owned());
    }
    let port = match port.map(str::trim).filter(|v| !v.is_empty()) {
        None => DEFAULT_PORT,
        Some(value) => value
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| "PORT must be a number from 1 to 65535.".to_owned())?,
    };
    Ok(SocketAddr::new(ip, port))
}

pub fn host_allowed(host: &str, port: u16) -> bool {
    host == format!("127.0.0.1:{port}")
}

/// Byte-for-byte match against the one origin a browser serialises for this listener.
pub fn origin_allowed(origin: &str, port: u16) -> bool {
    origin == format!("http://127.0.0.1:{port}")
}

fn refuse(reason: &'static str) -> Response {
    (StatusCode::FORBIDDEN, reason).into_response()
}

fn header_text<'a>(request: &'a Request, name: &HeaderName) -> Option<&'a str> {
    request.headers().get(name).and_then(|v| v.to_str().ok())
}

/// Axum middleware: `from_fn_with_state(Policy { port }, guard)`.
pub async fn guard(State(policy): State<Policy>, request: Request, next: Next) -> Response {
    let host = header_text(&request, &header::HOST)
        .map(str::to_owned)
        .or_else(|| request.uri().authority().map(|a| a.as_str().to_owned()));
    if !host.is_some_and(|h| host_allowed(&h, policy.port)) {
        return refuse("forbidden host");
    }
    if request.headers().get_all(header::ORIGIN).iter().count() > 1 {
        return refuse("forbidden origin");
    }
    if header_text(&request, &HeaderName::from_static("sec-fetch-site"))
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
    {
        return refuse("forbidden cross-site request");
    }
    let safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if !safe
        && !header_text(&request, &header::ORIGIN).is_some_and(|o| origin_allowed(o, policy.port))
    {
        return refuse("forbidden origin");
    }
    let session_cookie = match &policy.session {
        Some(session) if !safe => {
            if !session.authenticates(request.headers()) {
                return refuse("forbidden session");
            }
            None
        }
        Some(session) if !session.cookie_matches(request.headers()) => {
            Some(session.set_cookie_header())
        }
        _ => None,
    };
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if let Some(cookie) = session_cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        headers.append(header::SET_COOKIE, cookie);
    }
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_address_defaults_to_loopback_and_refuses_everything_else() {
        assert_eq!(
            loopback_address(None, None).unwrap(),
            "127.0.0.1:8080".parse().unwrap()
        );
        assert_eq!(
            loopback_address(Some("127.0.0.1"), Some("5599")).unwrap(),
            "127.0.0.1:5599".parse().unwrap()
        );
        for ip in [
            "0.0.0.0",
            "192.168.1.5",
            "::",
            "::1",
            "[::1]",
            "127.0.0.2",
            "100.64.0.1",
            "localhost",
            "example.com",
        ] {
            assert!(loopback_address(Some(ip), Some("5599")).is_err(), "{ip}");
        }
        for port in ["0", "70000", "x"] {
            assert!(loopback_address(None, Some(port)).is_err(), "{port}");
        }
    }

    #[test]
    fn host_and_origin_must_match_the_loopback_listener() {
        assert!(host_allowed("127.0.0.1:5599", 5599));
        for host in [
            "localhost:5599",
            "LocalHost:5599",
            "[::1]:5599",
            "evil.example:5599",
            "127.0.0.1:1",
            "127.0.0.1",
            "127.0.0.1:55990",
            "localhost.evil:5599",
        ] {
            assert!(!host_allowed(host, 5599), "{host}");
        }
        assert!(origin_allowed("http://127.0.0.1:5599", 5599));
        for origin in [
            "http://localhost:5599",
            "http://[::1]:5599",
            "https://127.0.0.1:5599",
            "http://127.0.0.1",
            "http://127.0.0.1:5598",
            "http://127.0.0.1:55990",
            "http://127.0.0.1:5599/",
            "HTTP://127.0.0.1:5599",
            "http://127.0.0.1:5599.evil.example",
            "http://evil.example:5599",
            "null",
            "",
        ] {
            assert!(!origin_allowed(origin, 5599), "{origin}");
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn session_secrets_are_256_bit_distinct_and_never_printed() {
        let first = LoopbackSession::generate().unwrap();
        let second = LoopbackSession::generate().unwrap();
        for secret in [first.cookie.as_str(), first.csrf_token()] {
            assert_eq!(secret.len(), 64);
            assert!(
                secret
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
        }
        assert_ne!(first.cookie.as_str(), first.csrf_token());
        assert_ne!(first.cookie.as_str(), second.cookie.as_str());
        assert_ne!(first.csrf_token(), second.csrf_token());
        assert_eq!(
            first.set_cookie_header(),
            format!(
                "__chinwag_ui_session={}; HttpOnly; SameSite=Strict; Path=/",
                first.cookie.as_str()
            )
        );
        let printed = format!("{first:?} {:?}", Policy::with_session(1, Arc::new(second)));
        assert!(!printed.contains(first.cookie.as_str()) && !printed.contains(first.csrf_token()));
        assert!(printed.contains("<redacted>"));
    }

    #[test]
    fn session_needs_both_the_cookie_and_the_csrf_header() {
        let session = LoopbackSession::generate().unwrap();
        let other = LoopbackSession::generate().unwrap();
        let cookie = format!("{SESSION_COOKIE_NAME}={}", session.cookie.as_str());
        let csrf = session.csrf_token().to_owned();

        assert!(session.authenticates(&headers(&[("cookie", &cookie), (CSRF_HEADER_NAME, &csrf)])));
        let among_others = format!("theme=dark; {cookie}; other=1");
        assert!(session.authenticates(&headers(&[
            ("cookie", &among_others),
            (CSRF_HEADER_NAME, &csrf)
        ])));
        let planted = format!("{SESSION_COOKIE_NAME}=planted; {cookie}");
        assert!(
            session.authenticates(&headers(&[("cookie", &planted), (CSRF_HEADER_NAME, &csrf)]))
        );

        let other_cookie = format!("{SESSION_COOKIE_NAME}={}", other.cookie.as_str());
        let csrf_as_cookie = format!("{SESSION_COOKIE_NAME}={csrf}");
        let lookalike = format!("x{cookie}");
        let truncated = &cookie[..cookie.len() - 1];
        let rejected: [&[(&'static str, &str)]; 9] = [
            &[],
            &[("cookie", &cookie)],
            &[(CSRF_HEADER_NAME, &csrf)],
            &[("cookie", &other_cookie), (CSRF_HEADER_NAME, &csrf)],
            &[("cookie", &cookie), (CSRF_HEADER_NAME, other.csrf_token())],
            &[("cookie", &csrf_as_cookie), (CSRF_HEADER_NAME, &csrf)],
            &[("cookie", &lookalike), (CSRF_HEADER_NAME, &csrf)],
            &[("cookie", truncated), (CSRF_HEADER_NAME, &csrf)],
            &[
                ("cookie", &cookie),
                (CSRF_HEADER_NAME, &csrf),
                (CSRF_HEADER_NAME, &csrf),
            ],
        ];
        for (index, case) in rejected.iter().enumerate() {
            assert!(!session.authenticates(&headers(case)), "case {index}");
        }
    }
}
