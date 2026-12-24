// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0
//! Origin-pinned secret store.
//!
//! Workflow and spec files name a credential by an opaque handle, `secret_ref:<name>`, and never
//! carry the credential itself. The credential lives in one owner-only (`0600`) file next to the
//! exact destination it may be sent to. The host attaches it to an outbound request only when
//! every one of these holds:
//!
//! - the URL scheme is `https` (plain `http` to `127.0.0.1` only under [`Transport::LoopbackHttpForTests`]);
//! - the URL host is, byte for byte, one of the handle's `allowed_hosts` and the port matches;
//! - the URL carries no user or password, and its host is a name rather than an address;
//! - the response is not a redirect. Redirects are never followed, so the credential cannot be
//!   forwarded to a second host.
//!
//! The credential is placed in one request header chosen by the owner. There is no way to
//! interpolate it into a URL, a query string or a body, and no accessor returns it.
use reqwest::{
    Method, Url,
    header::{HeaderName, HeaderValue},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, io, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

pub const SECRET_REF_PREFIX: &str = "secret_ref:";
const STORE_VERSION: u32 = 1;
const MAX_STORE_BYTES: u64 = 1_048_576;
const MAX_SECRET_BYTES: usize = 8_192;
const MAX_RESPONSE_BYTES: usize = 5_000_000;
const LOOPBACK_LITERAL: &str = "127.0.0.1";
/// Headers that frame or route the request; a credential must never be written into them.
const FORBIDDEN_HEADER_NAMES: [&str; 6] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretStoreError {
    InvalidSecretRef,
    InvalidSecretValue,
    InvalidDestination(&'static str),
    UnknownSecretRef,
    InvalidUrl,
    InsecureScheme,
    CredentialsInUrl,
    AddressHost,
    HostNotAllowed,
    PortNotAllowed,
    RedirectRefused,
    SecretReflected,
    ResponseTooLarge,
    RequestFailed,
    InlineCredential { line: usize },
    InsecureStoreFile(&'static str),
    CorruptStore,
    Io(io::ErrorKind),
    UnsupportedPlatform,
}

impl fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretRef => f.write_str(
                "A saved connection is referenced as secret_ref:<name>, using lowercase letters, digits, '-' or '_'.",
            ),
            Self::InvalidSecretValue => {
                f.write_str("That credential contains characters that cannot be sent safely.")
            }
            Self::InvalidDestination(reason) => write!(f, "Invalid destination: {reason}."),
            Self::UnknownSecretRef => f.write_str("No saved connection has that name."),
            Self::InvalidUrl => f.write_str("That address is not a valid URL."),
            Self::InsecureScheme => {
                f.write_str("Saved connections are only used over an encrypted https connection.")
            }
            Self::CredentialsInUrl => {
                f.write_str("The address must not contain a user name or password.")
            }
            Self::AddressHost => {
                f.write_str("Saved connections are only sent to a named host, not a raw address.")
            }
            Self::HostNotAllowed => {
                f.write_str("This saved connection is not approved for that host.")
            }
            Self::PortNotAllowed => {
                f.write_str("This saved connection is not approved for that port.")
            }
            Self::RedirectRefused => f.write_str(
                "The destination tried to redirect the request, so it was stopped before the credential could be forwarded.",
            ),
            Self::SecretReflected => {
                f.write_str("The destination echoed the credential back, so the response was withheld.")
            }
            Self::ResponseTooLarge => f.write_str("The response exceeds 5 MB."),
            Self::RequestFailed => f.write_str("The request could not be completed."),
            Self::InlineCredential { line } => write!(
                f,
                "Line {line} contains a credential. Save it as a connection and reference it as secret_ref:<name>."
            ),
            Self::InsecureStoreFile(reason) => {
                write!(f, "The saved-connection file is not safe to use: {reason}.")
            }
            Self::CorruptStore => f.write_str("The saved-connection file could not be read."),
            Self::Io(kind) => write!(f, "The saved-connection file could not be accessed ({kind})."),
            Self::UnsupportedPlatform => {
                f.write_str("Saved connections are not available on this platform yet.")
            }
        }
    }
}

impl std::error::Error for SecretStoreError {}

impl From<io::Error> for SecretStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Opaque handle for a stored credential. It is the only form a credential takes in a workflow
/// or spec file: this type deserializes from `secret_ref:<name>` and from nothing else.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef(String);

impl SecretRef {
    /// `name` is 1 to 64 characters of `a-z`, `0-9`, `-` or `_`, starting with a letter or digit.
    pub fn new(name: &str) -> Result<Self, SecretStoreError> {
        let bytes = name.as_bytes();
        let valid = (1..=64).contains(&bytes.len())
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(SecretStoreError::InvalidSecretRef)
        }
    }

    /// Parse the `secret_ref:<name>` form used in workflow and spec files.
    pub fn parse(handle: &str) -> Result<Self, SecretStoreError> {
        handle
            .strip_prefix(SECRET_REF_PREFIX)
            .ok_or(SecretStoreError::InvalidSecretRef)
            .and_then(Self::new)
    }

    pub fn name(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SECRET_REF_PREFIX}{}", self.0)
    }
}

impl Serialize for SecretRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let handle = String::deserialize(deserializer)?;
        Self::parse(&handle).map_err(serde::de::Error::custom)
    }
}

/// Where one credential may be sent, and in which header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DestinationOnDisk", into = "DestinationOnDisk")]
pub struct Destination {
    allowed_hosts: Vec<String>,
    port: u16,
    header_name: String,
    value_prefix: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationOnDisk {
    allowed_hosts: Vec<String>,
    port: u16,
    header_name: String,
    value_prefix: String,
}

impl Destination {
    /// `Authorization: Bearer <credential>` to these exact hosts on port 443.
    pub fn bearer(allowed_hosts: &[&str]) -> Result<Self, SecretStoreError> {
        Self::new(allowed_hosts, 443, "authorization", "Bearer ")
    }

    /// Hosts are exact names: no wildcards, no ports, no addresses (other than `127.0.0.1`, which
    /// is usable only under [`Transport::LoopbackHttpForTests`]).
    pub fn new(
        allowed_hosts: &[&str],
        port: u16,
        header_name: &str,
        value_prefix: &str,
    ) -> Result<Self, SecretStoreError> {
        if allowed_hosts.is_empty() {
            return Err(SecretStoreError::InvalidDestination(
                "at least one host is required",
            ));
        }
        let mut hosts = Vec::with_capacity(allowed_hosts.len());
        for host in allowed_hosts {
            let host = canonical_host(host)?;
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        if port == 0 {
            return Err(SecretStoreError::InvalidDestination("port must not be 0"));
        }
        let header_name = header_name.to_ascii_lowercase();
        if HeaderName::from_bytes(header_name.as_bytes()).is_err()
            || FORBIDDEN_HEADER_NAMES.contains(&header_name.as_str())
        {
            return Err(SecretStoreError::InvalidDestination(
                "that header cannot carry a credential",
            ));
        }
        if value_prefix.len() > 32 || !value_prefix.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(SecretStoreError::InvalidDestination(
                "the header prefix must be short printable text",
            ));
        }
        Ok(Self {
            allowed_hosts: hosts,
            port,
            header_name,
            value_prefix: value_prefix.to_owned(),
        })
    }

    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn header_name(&self) -> &str {
        &self.header_name
    }
}

impl TryFrom<DestinationOnDisk> for Destination {
    type Error = SecretStoreError;

    fn try_from(raw: DestinationOnDisk) -> Result<Self, Self::Error> {
        let hosts: Vec<&str> = raw.allowed_hosts.iter().map(String::as_str).collect();
        Self::new(&hosts, raw.port, &raw.header_name, &raw.value_prefix)
    }
}

impl From<Destination> for DestinationOnDisk {
    fn from(destination: Destination) -> Self {
        Self {
            allowed_hosts: destination.allowed_hosts,
            port: destination.port,
            header_name: destination.header_name,
            value_prefix: destination.value_prefix,
        }
    }
}

/// Lowercase DNS name, or the loopback literal. Everything else is refused, including wildcards,
/// trailing dots, ports, non-ASCII names and names whose last label is numeric (which URL parsers
/// read as an address).
fn canonical_host(host: &str) -> Result<String, SecretStoreError> {
    let refuse = |reason| Err(SecretStoreError::InvalidDestination(reason));
    if host == LOOPBACK_LITERAL {
        return Ok(host.to_owned());
    }
    let host = host.to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return refuse("a host must be 1 to 253 characters");
    }
    let labels_valid = host.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !labels_valid {
        return refuse("a host must be an exact name such as api.example.com");
    }
    let last_label = host.rsplit('.').next().unwrap_or_default();
    if last_label.bytes().all(|b| b.is_ascii_digit()) || last_label.starts_with("0x") {
        return refuse("a host must be a name, not an address");
    }
    Ok(host)
}

/// Which transports may carry a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// `https` to a named host. The only production setting.
    HttpsOnly,
    /// Additionally allows plain `http` to `127.0.0.1`, so tests can run against a local stub.
    LoopbackHttpForTests,
}

struct SecretValue(Zeroizing<String>);

impl SecretValue {
    fn new(value: &str) -> Result<Self, SecretStoreError> {
        let sendable = (1..=MAX_SECRET_BYTES).contains(&value.len())
            && value.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if sendable {
            Ok(Self(Zeroizing::new(value.to_owned())))
        } else {
            Err(SecretStoreError::InvalidSecretValue)
        }
    }
}

struct Entry {
    value: SecretValue,
    destination: Destination,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreOnDisk {
    version: u32,
    secrets: BTreeMap<String, EntryOnDisk>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryOnDisk {
    value: String,
    destination: DestinationOnDisk,
}

/// A header the store has approved for one specific URL. Its contents are not readable.
pub struct AuthorizedHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl fmt::Debug for AuthorizedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthorizedHeader({}: <redacted>)", self.name)
    }
}

/// The `0600` credential file and the destinations each credential is pinned to.
pub struct SecretStore {
    path: PathBuf,
    entries: BTreeMap<SecretRef, Entry>,
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStore")
            .field("refs", &self.entries.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl SecretStore {
    /// Open the store at `path`. A missing file is an empty store. An existing file is refused
    /// unless it is a regular, singly-linked file with no group or other access, reached without
    /// following a symbolic link.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, SecretStoreError> {
        let path = path.into();
        let mut entries = BTreeMap::new();
        if let Some(bytes) = file::read_owner_only(&path)? {
            let on_disk: StoreOnDisk =
                serde_json::from_slice(&bytes).map_err(|_| SecretStoreError::CorruptStore)?;
            if on_disk.version != STORE_VERSION {
                return Err(SecretStoreError::CorruptStore);
            }
            for (name, entry) in on_disk.secrets {
                let value = Zeroizing::new(entry.value);
                let corrupt = |_| SecretStoreError::CorruptStore;
                entries.insert(
                    SecretRef::new(&name).map_err(corrupt)?,
                    Entry {
                        value: SecretValue::new(&value).map_err(corrupt)?,
                        destination: Destination::try_from(entry.destination).map_err(corrupt)?,
                    },
                );
            }
        }
        Ok(Self { path, entries })
    }

    /// Save a credential under `secret_ref`, pinned to `destination`, and write the file.
    pub fn put(
        &mut self,
        secret_ref: SecretRef,
        value: &str,
        destination: Destination,
    ) -> Result<(), SecretStoreError> {
        let entry = Entry {
            value: SecretValue::new(value)?,
            destination,
        };
        let previous = self.entries.insert(secret_ref.clone(), entry);
        self.persist().inspect_err(|_| match previous {
            Some(previous) => {
                self.entries.insert(secret_ref, previous);
            }
            None => {
                self.entries.remove(&secret_ref);
            }
        })
    }

    /// Delete a credential and write the file. Returns whether it existed.
    pub fn remove(&mut self, secret_ref: &SecretRef) -> Result<bool, SecretStoreError> {
        let Some(previous) = self.entries.remove(secret_ref) else {
            return Ok(false);
        };
        self.persist()
            .inspect_err(|_| {
                self.entries.insert(secret_ref.clone(), previous);
            })
            .map(|()| true)
    }

    pub fn refs(&self) -> impl Iterator<Item = &SecretRef> {
        self.entries.keys()
    }

    pub fn destination(&self, secret_ref: &SecretRef) -> Option<&Destination> {
        self.entries.get(secret_ref).map(|entry| &entry.destination)
    }

    /// Decide whether `secret_ref` may be attached to a request for `url`.
    pub fn authorize(
        &self,
        secret_ref: &SecretRef,
        url: &Url,
        transport: Transport,
    ) -> Result<AuthorizedHeader, SecretStoreError> {
        let entry = self
            .entries
            .get(secret_ref)
            .ok_or(SecretStoreError::UnknownSecretRef)?;
        let destination = &entry.destination;

        // `domain()` is `None` for every address form, including decimal and hex IPv4 spellings,
        // which the parser has already normalised by the time `host_str()` is read.
        let loopback_allowed = transport == Transport::LoopbackHttpForTests
            && url.domain().is_none()
            && url.host_str() == Some(LOOPBACK_LITERAL);
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback_allowed) {
            return Err(SecretStoreError::InsecureScheme);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(SecretStoreError::CredentialsInUrl);
        }
        let host = match (url.domain(), url.host_str()) {
            (Some(name), _) => name,
            (None, Some(_)) if loopback_allowed => LOOPBACK_LITERAL,
            (None, Some(_)) => return Err(SecretStoreError::AddressHost),
            (None, None) => return Err(SecretStoreError::InvalidUrl),
        };
        if !destination
            .allowed_hosts
            .iter()
            .any(|allowed| allowed == host)
        {
            return Err(SecretStoreError::HostNotAllowed);
        }
        if url.port_or_known_default() != Some(destination.port) {
            return Err(SecretStoreError::PortNotAllowed);
        }

        let name = HeaderName::from_bytes(destination.header_name.as_bytes())
            .map_err(|_| SecretStoreError::InvalidDestination("unusable header name"))?;
        let rendered = Zeroizing::new(format!(
            "{}{}",
            destination.value_prefix,
            entry.value.0.as_str()
        ));
        let mut value =
            HeaderValue::from_str(&rendered).map_err(|_| SecretStoreError::InvalidSecretValue)?;
        value.set_sensitive(true);
        Ok(AuthorizedHeader { name, value })
    }

    fn persist(&self) -> Result<(), SecretStoreError> {
        let on_disk = StoreOnDisk {
            version: STORE_VERSION,
            secrets: self
                .entries
                .iter()
                .map(|(secret_ref, entry)| {
                    (
                        secret_ref.name().to_owned(),
                        EntryOnDisk {
                            value: entry.value.0.as_str().to_owned(),
                            destination: entry.destination.clone().into(),
                        },
                    )
                })
                .collect(),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec_pretty(&on_disk).map_err(|_| SecretStoreError::CorruptStore)?,
        );
        drop(on_disk.zeroized());
        file::write_owner_only(&self.path, &bytes)
    }
}

impl StoreOnDisk {
    /// The serialized view holds plain copies of every credential; wipe them before freeing.
    fn zeroized(mut self) -> Self {
        use zeroize::Zeroize;
        for entry in self.secrets.values_mut() {
            entry.value.zeroize();
        }
        self
    }
}

/// Response to a brokered request. Response headers are deliberately not exposed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokeredResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Sends requests on behalf of code that must never hold the credential itself.
pub struct SecretBroker {
    store: SecretStore,
    http: reqwest::Client,
    transport: Transport,
}

impl SecretBroker {
    pub fn new(store: SecretStore) -> Result<Self, SecretStoreError> {
        Self::build(store, Transport::HttpsOnly)
    }

    /// Test-only transport: also permits plain `http` to `127.0.0.1`.
    pub fn with_loopback_http_for_tests(store: SecretStore) -> Result<Self, SecretStoreError> {
        Self::build(store, Transport::LoopbackHttpForTests)
    }

    fn build(store: SecretStore, transport: Transport) -> Result<Self, SecretStoreError> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| SecretStoreError::RequestFailed)?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(transport == Transport::HttpsOnly)
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| SecretStoreError::RequestFailed)?;
        Ok(Self {
            store,
            http,
            transport,
        })
    }

    pub fn store(&self) -> &SecretStore {
        &self.store
    }

    /// Send one request with the credential attached, if and only if the store approves `url`.
    /// A redirect response is an error and is never followed.
    pub async fn send(
        &self,
        secret_ref: &SecretRef,
        method: Method,
        url: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<BrokeredResponse, SecretStoreError> {
        let url = Url::parse(url).map_err(|_| SecretStoreError::InvalidUrl)?;
        let header = self.store.authorize(secret_ref, &url, self.transport)?;
        let mut request = self
            .http
            .request(method, url)
            .header(header.name, header.value);
        if let Some(body) = json_body {
            request = request.json(body);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| SecretStoreError::RequestFailed)?;
        if response.status().is_redirection() {
            return Err(SecretStoreError::RedirectRefused);
        }
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| SecretStoreError::RequestFailed)?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(SecretStoreError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        // Catches a verbatim echo only; an encoded echo is stopped by host pinning, not by this.
        let secret = self
            .store
            .entries
            .get(secret_ref)
            .map(|entry| entry.value.0.as_bytes())
            .unwrap_or_default();
        if !secret.is_empty() && body.windows(secret.len()).any(|window| window == secret) {
            return Err(SecretStoreError::SecretReflected);
        }
        Ok(BrokeredResponse { status, body })
    }
}

/// Refuse workflow or spec text that carries a credential inline instead of a `secret_ref:`
/// handle. This is a tripwire for the common shapes (`Bearer <token>`, an `Authorization` value);
/// the guarantee comes from typing credential fields as [`SecretRef`].
pub fn reject_inline_credentials(text: &str) -> Result<(), SecretStoreError> {
    for (index, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        let by_reference = lower.contains(SECRET_REF_PREFIX);
        // A long run, or a shorter one with a digit: tokens look like that, prose does not.
        let bearer_token = lower.match_indices("bearer ").any(|(at, scheme)| {
            let run: Vec<u8> = lower[at + scheme.len()..]
                .trim_start()
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(b))
                .collect();
            run.len() >= 16 || (run.len() >= 8 && run.iter().any(u8::is_ascii_digit))
        });
        let authorization_value = lower.find("authorization").is_some_and(|at| {
            let rest = lower[at + "authorization".len()..].trim_start_matches(['"', '\'', ' ']);
            rest.strip_prefix([':', '='])
                .is_some_and(|value| !value.trim_matches(['"', '\'', ' ', ',']).is_empty())
        });
        if (bearer_token || authorization_value) && !by_reference {
            return Err(SecretStoreError::InlineCredential { line: index + 1 });
        }
    }
    Ok(())
}

#[cfg(unix)]
mod file {
    use super::{MAX_STORE_BYTES, SecretStoreError};
    use std::{
        fs::{self, DirBuilder, File, OpenOptions, Permissions},
        io::{self, Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        path::Path,
    };
    use zeroize::Zeroizing;

    pub(super) fn read_owner_only(
        path: &Path,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        let file = match opened {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                return Err(SecretStoreError::InsecureStoreFile("it is a symbolic link"));
            }
            Err(error) => return Err(error.into()),
        };
        // Read from the open descriptor, so the file cannot be swapped after these checks.
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(SecretStoreError::InsecureStoreFile(
                "it is not a regular file",
            ));
        }
        if metadata.nlink() != 1 {
            return Err(SecretStoreError::InsecureStoreFile(
                "it has more than one link",
            ));
        }
        // With no group or other access, having opened it means this user owns it (or is root).
        if metadata.mode() & 0o077 != 0 {
            return Err(SecretStoreError::InsecureStoreFile(
                "other users can access it; restrict it to its owner (chmod 600)",
            ));
        }
        if metadata.len() > MAX_STORE_BYTES {
            return Err(SecretStoreError::CorruptStore);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_STORE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_STORE_BYTES {
            return Err(SecretStoreError::CorruptStore);
        }
        Ok(Some(bytes))
    }

    /// Write to a fresh `0600` file and rename it into place, so a crash leaves either the old
    /// store or the new one and the credential is never visible with wider permissions.
    pub(super) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), SecretStoreError> {
        let leaf = path.file_name().ok_or(SecretStoreError::InsecureStoreFile(
            "the path has no file name",
        ))?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;

        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|_| SecretStoreError::Io(io::ErrorKind::Other))?;
        let suffix: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
        let temporary = parent.join(format!(".{}.{suffix}.tmp", leaf.to_string_lossy()));

        let written = (|| -> io::Result<()> {
            // `create_new` refuses an existing name, including a symbolic link planted there.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            File::open(parent)?.sync_all()
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        Ok(written?)
    }
}

#[cfg(not(unix))]
mod file {
    use super::SecretStoreError;
    use std::path::Path;
    use zeroize::Zeroizing;

    pub(super) fn read_owner_only(
        _: &Path,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        Err(SecretStoreError::UnsupportedPlatform)
    }

    pub(super) fn write_owner_only(_: &Path, _: &[u8]) -> Result<(), SecretStoreError> {
        Err(SecretStoreError::UnsupportedPlatform)
    }
}
