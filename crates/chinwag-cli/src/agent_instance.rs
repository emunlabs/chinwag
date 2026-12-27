// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Seat identity and exact, opaque conversation addresses.
//!
//! The seat key authenticates the seat. An instance suffix is signed routing
//! context, not a separate key or an independent authorization grant.

use std::fmt;

pub const MAX_INSTANCE_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActorAddress {
    seat: String,
    instance: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchIdentity {
    child: ActorAddress,
    parent: ActorAddress,
}

impl DispatchIdentity {
    pub fn new(child: ActorAddress, parent: ActorAddress) -> Result<Self, InstanceError> {
        if child.is_human() || child.seat() == "ALL" {
            return Err(InstanceError::InvalidAddress);
        }
        Ok(Self {
            child: child.require_instance()?,
            parent: parent.require_instance()?,
        })
    }

    pub fn child(&self) -> &ActorAddress {
        &self.child
    }

    pub fn parent(&self) -> &ActorAddress {
        &self.parent
    }

    pub fn environment(&self) -> [(String, String); 4] {
        [
            ("CHINWAG_ACTOR".to_owned(), self.child.to_string()),
            (
                "CHINWAG_INSTANCE_ID".to_owned(),
                self.child.instance().unwrap_or_default().to_owned(),
            ),
            ("CHINWAG_CALLER".to_owned(), self.parent.to_string()),
            (
                "CHINWAG_PARENT_INSTANCE".to_owned(),
                self.parent.to_string(),
            ),
        ]
    }

    /// Addresses have already rejected shell syntax. Quotes still keep '#'
    /// inside a value when this context crosses the SSH command boundary.
    pub fn remote_environment(&self) -> String {
        self.environment()
            .iter()
            .map(|(key, value)| format!("{key}='{value}'"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceError {
    InvalidAddress,
    MissingInstance,
    MissingCaller,
    ConflictingInstance,
    EntropyUnavailable,
    SigningIdentityUnavailable,
    PublicationRejected,
}

impl fmt::Display for InstanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAddress => "invalid_actor_instance",
            Self::MissingInstance => "agent_instance_required",
            Self::MissingCaller => "agent_caller_required",
            Self::ConflictingInstance => "conflicting_actor_instance",
            Self::EntropyUnavailable => "instance_entropy_unavailable",
            Self::SigningIdentityUnavailable => "signing_identity_unavailable",
            Self::PublicationRejected => "bus_publication_rejected",
        })
    }
}

impl ActorAddress {
    pub fn parse(raw: &str) -> Result<Self, InstanceError> {
        let raw = raw.trim().trim_start_matches('@').trim();
        let raw = raw.trim_start_matches(['■', '◆', '●']).trim();
        let (seat, instance) = match raw.split_once('#') {
            Some((seat, instance)) => (seat, Some(validate_instance(instance)?)),
            None => (raw, None),
        };
        if seat.is_empty()
            || seat.len() > 64
            || !seat.as_bytes()[0].is_ascii_alphanumeric()
            || !seat
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(InstanceError::InvalidAddress);
        }
        let seat = seat.to_ascii_uppercase();
        if seat == "ALL" && instance.is_some() {
            return Err(InstanceError::InvalidAddress);
        }
        Ok(Self { seat, instance })
    }

    pub fn seat(&self) -> &str {
        &self.seat
    }

    pub fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }

    /// See [`is_human_role`].
    pub fn is_human(&self) -> bool {
        is_human_role(&self.seat)
    }

    pub fn record_author(&self) -> String {
        match self.instance() {
            Some(instance) => format!("{}#{instance}@chinwag.sh", self.seat.to_ascii_lowercase()),
            None => format!("{}@chinwag.sh", self.seat.to_ascii_lowercase()),
        }
    }

    pub fn with_instance(mut self, instance: &str) -> Result<Self, InstanceError> {
        if self.seat == "ALL" {
            return Err(InstanceError::InvalidAddress);
        }
        let instance = validate_instance(instance)?;
        if self.instance.as_ref().is_some_and(|old| old != &instance) {
            return Err(InstanceError::ConflictingInstance);
        }
        self.instance = Some(instance);
        Ok(self)
    }

    pub fn require_instance(self) -> Result<Self, InstanceError> {
        if !self.is_human() && self.instance.is_none() {
            return Err(InstanceError::MissingInstance);
        }
        Ok(self)
    }
}

impl fmt::Display for ActorAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.seat)?;
        if let Some(instance) = &self.instance {
            write!(f, "#{instance}")?;
        }
        Ok(())
    }
}

/// Role that marks a seat as a person rather than an agent.
pub const ROLE_HUMAN: &str = "human";
/// Role that lets a seat release claims held by other seats after a merge.
pub const ROLE_AUTHORIZED_MERGER: &str = "authorized_merger";

/// True only when a cryptographically verified signed roster grants `human`
/// to this seat. Names and unsigned local files prove nothing (`ADR-014` Invariant 4).
pub fn is_human_role(seat: &str) -> bool {
    has_role(seat, ROLE_HUMAN)
}

/// True only when a cryptographically verified signed roster grants `authorized_merger`
/// to this seat. `human` does not imply it, and unsigned local files prove nothing.
pub fn is_authorized_merger_role(seat: &str) -> bool {
    has_role(seat, ROLE_AUTHORIZED_MERGER)
}

#[cfg(target_os = "macos")]
fn has_role(seat: &str, role: &str) -> bool {
    roles::current().grants(seat, role, roles::now_unix())
}

/// Role sources are only available on macOS, so other hosts grant nothing.
#[cfg(not(target_os = "macos"))]
fn has_role(_seat: &str, _role: &str) -> bool {
    false
}

/// The seat named by the operator's `identity.toml`, if it is a proven human.
#[cfg(target_os = "macos")]
pub fn operator_human_seat() -> Option<String> {
    let authority = roles::current();
    let seat = authority.operator_seat()?;
    authority
        .grants(seat, ROLE_HUMAN, roles::now_unix())
        .then(|| seat.to_owned())
}

#[cfg(target_os = "macos")]
pub(crate) use roles::read_config_file;

#[cfg(target_os = "macos")]
pub(crate) mod roles {
    use super::ActorAddress;
    use crate::bus_v4::PqcTrust;
    use chinwag_pqc::trust::VerifiedOfflineRoster;
    use rustix::fs::{Mode, OFlags, open};
    use std::ffi::OsString;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    const MAX_CONFIG_BYTES: u64 = 64 * 1024;
    /// Roster verification is slow, so reuse it briefly. This also bounds how
    /// long a running process can miss a replaced roster or identity file.
    const REFRESH: Duration = Duration::from_secs(30);

    #[derive(Clone, Debug)]
    struct Grant {
        seat: String,
        role: String,
        not_before_unix: u64,
        not_after_unix: u64,
    }

    /// Proven role grants. The default value grants nothing.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct RoleAuthority {
        grants: Vec<Grant>,
        operator_seat: Option<String>,
    }

    impl RoleAuthority {
        /// Takes a verified roster, so an unsigned one cannot become a grant.
        pub(crate) fn from_roster(roster: &VerifiedOfflineRoster) -> Self {
            Self {
                grants: roster
                    .active_keys
                    .values()
                    .map(|key| Grant {
                        seat: key.seat.clone(),
                        role: key.role.clone(),
                        not_before_unix: key.not_before_unix,
                        not_after_unix: key.not_after_unix.min(roster.expires_at_unix),
                    })
                    .collect(),
                operator_seat: None,
            }
        }

        /// Reads only the local operator's `seat` identifier from `identity.toml`.
        /// Unsigned local identity files NEVER grant `human`, `authorized_merger`, or
        /// any other authority role (`ADR-014` Invariant 4).
        pub(crate) fn from_identity(raw: &str) -> Self {
            let Ok(doc) = toml::from_str::<toml::Table>(raw) else {
                return Self::default();
            };
            let nested = doc.get("identity").and_then(toml::Value::as_table);
            let get = |key: &str| doc.get(key).or_else(|| nested?.get(key));
            let text = |key: &str| {
                get(key)
                    .and_then(toml::Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            };
            let named = ["actor", "operator", "seat", "human_actor"]
                .into_iter()
                .find_map(text)
                .or_else(|| text("actor_id").map(|id| id.strip_prefix("actor-").unwrap_or(id)));
            let Some(address) = named
                .and_then(|raw| ActorAddress::parse(raw).ok())
                .filter(|address| address.instance().is_none() && address.seat() != "ALL")
            else {
                return Self::default();
            };
            Self {
                grants: Vec::new(),
                operator_seat: Some(address.seat().to_owned()),
            }
        }

        /// Role grants come exclusively from a cryptographically verified offline roster.
        /// `identity.toml` only identifies the local operator seat; absent or broken
        /// rosters (`None` or `Some(None)`) grant zero privileges.
        pub(crate) fn combine(
            identity: Self,
            roster: Option<Option<&VerifiedOfflineRoster>>,
        ) -> Self {
            Self {
                operator_seat: identity.operator_seat,
                ..roster.flatten().map(Self::from_roster).unwrap_or_default()
            }
        }

        fn load() -> Self {
            let identity = std::env::var_os("HOME")
                .filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join(".chinwag/identity.toml"))
                .and_then(|path| read_config_file(&path, true).ok().flatten())
                .map(|raw| Self::from_identity(&raw))
                .unwrap_or_default();
            if !PqcTrust::configured() {
                return Self::combine(identity, None);
            }
            let trust = PqcTrust::load(now_unix()).ok();
            Self::combine(identity, Some(trust.as_ref().map(|trust| &trust.roster)))
        }

        pub(crate) fn grants(&self, seat: &str, role: &str, now_unix: u64) -> bool {
            self.grants.iter().any(|grant| {
                grant.role == role
                    && grant.seat.eq_ignore_ascii_case(seat)
                    && (grant.not_before_unix..=grant.not_after_unix).contains(&now_unix)
            })
        }

        pub(crate) fn operator_seat(&self) -> Option<&str> {
            self.operator_seat.as_deref()
        }
    }

    /// An unreadable clock yields 0, which precedes every signed grant.
    pub(crate) fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    /// Reads a small regular file without following a final symlink. `Ok(None)`
    /// means it is absent. When `operator_owned` is true, enforces strict owner-only
    /// permissions (`0600`/`0400`, zero group/world access), rejects symlinks in the
    /// path, and refuses files inside any Git checkout.
    pub(crate) fn read_config_file(
        path: &Path,
        operator_owned: bool,
    ) -> Result<Option<String>, &'static str> {
        if operator_owned {
            match std::fs::symlink_metadata(path) {
                Ok(m) if !m.file_type().is_file() => return Err("config_open_refused"),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err("config_open_refused"),
            }
            if !path.is_absolute() {
                return Err("config_open_refused");
            }
            let parent = path.parent().ok_or("config_open_refused")?;
            let canonical_parent = parent.canonicalize().map_err(|_| "config_open_refused")?;
            if canonical_parent
                .ancestors()
                .any(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok())
            {
                return Err("config_inside_git_checkout");
            }
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let file = match open(path, flags, Mode::empty()) {
            Ok(fd) => std::fs::File::from(fd),
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => return Ok(None),
            Err(_) => return Err("config_open_refused"),
        };
        let meta = file.metadata().map_err(|_| "config_stat_failed")?;
        if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
            return Err("config_not_a_small_regular_file");
        }
        if operator_owned
            && (meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7077 != 0)
        {
            return Err("config_writable_by_others");
        }
        let mut raw = String::new();
        file.take(MAX_CONFIG_BYTES)
            .read_to_string(&mut raw)
            .map_err(|_| "config_read_failed")?;
        Ok(Some(raw))
    }

    type SourceKey = [Option<OsString>; 3];

    struct Cached {
        key: SourceKey,
        loaded: Instant,
        authority: Arc<RoleAuthority>,
    }

    static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

    pub(crate) fn current() -> Arc<RoleAuthority> {
        #[cfg(test)]
        if let Some(authority) = TEST_AUTHORITY.with(|slot| slot.borrow().clone()) {
            return authority;
        }
        let key = ["HOME", "CHINWAG_PQC_ROOT_PIN", "CHINWAG_PQC_ROSTER"].map(std::env::var_os);
        let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = cache.as_ref()
            && cached.key == key
            && cached.loaded.elapsed() < REFRESH
        {
            return Arc::clone(&cached.authority);
        }
        let authority = Arc::new(RoleAuthority::load());
        *cache = Some(Cached {
            key,
            loaded: Instant::now(),
            authority: Arc::clone(&authority),
        });
        authority
    }

    #[cfg(test)]
    thread_local! {
        static TEST_AUTHORITY: std::cell::RefCell<Option<Arc<RoleAuthority>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Runs `body` with a fixed authority on this thread.
    #[cfg(test)]
    pub(crate) fn with_authority<T>(authority: RoleAuthority, body: impl FnOnce() -> T) -> T {
        struct Restore(Option<Arc<RoleAuthority>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                TEST_AUTHORITY.with(|slot| *slot.borrow_mut() = self.0.take());
            }
        }
        let _restore =
            Restore(TEST_AUTHORITY.with(|slot| slot.borrow_mut().replace(Arc::new(authority))));
        body()
    }
}

pub fn validate_instance(raw: &str) -> Result<String, InstanceError> {
    if raw.is_empty()
        || raw.len() > MAX_INSTANCE_BYTES
        || raw.starts_with('.')
        || raw.ends_with('.')
        || !raw
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        return Err(InstanceError::InvalidAddress);
    }
    Ok(raw.to_owned())
}

pub fn resolve_actor(
    raw: &str,
    explicit: Option<&str>,
    inherited: Option<&str>,
) -> Result<ActorAddress, InstanceError> {
    let mut address = ActorAddress::parse(raw)?;
    if let Some(instance) = explicit {
        address = address.with_instance(instance)?;
    } else if address.instance.is_none()
        && !address.is_human()
        && let Some(instance) = inherited
    {
        address = address.with_instance(instance)?;
    }
    address.require_instance()
}

/// Only explicit conversation context is inherited. A terminal or parent PID
/// cannot distinguish parallel conversations hosted by the same process.
pub fn inherited_instance() -> Result<Option<String>, InstanceError> {
    for key in [
        "CHINWAG_INSTANCE_ID",
        "CHINWAG_THREAD_ID",
        "CODEX_THREAD_ID",
        "ANTIGRAVITY_CONVERSATION_ID",
        "CONVERSATION_ID",
    ] {
        match std::env::var(key) {
            Ok(value) => return validate_instance(&value).map(Some),
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => return Err(InstanceError::InvalidAddress),
        }
    }
    Ok(None)
}

pub fn resolve_from_environment(
    raw: &str,
    explicit: Option<&str>,
) -> Result<ActorAddress, InstanceError> {
    let address = ActorAddress::parse(raw)?;
    let inherited = if address.instance().is_none() && !address.is_human() && explicit.is_none() {
        inherited_instance()?
    } else {
        None
    };
    resolve_actor(raw, explicit, inherited.as_deref())
}

#[cfg(unix)]
pub fn new_instance_id() -> Result<String, InstanceError> {
    use std::io::Read;
    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| InstanceError::EntropyUnavailable)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A base-seat query aggregates its instances; a qualified query sees only that
/// instance and explicit seat/all broadcasts. Instance spelling is exact.
pub fn recipient_matches(query: &ActorAddress, recipient: &ActorAddress) -> bool {
    recipient.seat == "ALL"
        || (query.seat == recipient.seat
            && (query.instance.is_none()
                || recipient.instance.is_none()
                || query.instance == recipient.instance))
}

pub fn parse_recipients(raw: &str) -> Result<Vec<ActorAddress>, InstanceError> {
    let mut recipients = Vec::new();
    for value in raw.split(',') {
        if recipients.len() == 32 {
            return Err(InstanceError::InvalidAddress);
        }
        recipients.push(ActorAddress::parse(value)?);
    }
    Ok(recipients)
}

pub fn inbox_matches(query: &ActorAddress, to: Option<&str>, body: &str) -> bool {
    if let Some(to) = to {
        return parse_recipients(to).is_ok_and(|targets| {
            targets
                .iter()
                .any(|target| recipient_matches(query, target))
        });
    }
    body_mentions(query, body)
}

pub fn body_mentions(query: &ActorAddress, body: &str) -> bool {
    body.match_indices('@').any(|(offset, _)| {
        if offset > 0
            && body[..offset]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '#'))
        {
            return false;
        }
        let token: String = body[offset + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '#'))
            .collect();
        let token = token.trim_end_matches('.');
        ActorAddress::parse(token).is_ok_and(|recipient| recipient_matches(query, &recipient))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_conversation_ids_remain_distinct() {
        let a = ActorAddress::parse("WORKHORSE#01a146d0-d769-7a02-a1a5-75c407ffaa3c").unwrap();
        let b = ActorAddress::parse("WORKHORSE#01a146d0-d769-7a02-a1a5-75c407ffaa3d").unwrap();
        assert_ne!(a, b);
        assert!(a.to_string().ends_with("75c407ffaa3c"));
    }

    #[test]
    fn invalid_or_oversized_tags_are_rejected_without_aliasing() {
        for tag in ["", "review!one", "a#b", ".hidden", "trailing.", "a b"] {
            assert!(ActorAddress::parse(&format!("WORKHORSE#{tag}")).is_err());
        }
        assert!(ActorAddress::parse(&format!("WORKHORSE#{}", "a".repeat(129))).is_err());
        assert!(ActorAddress::parse(&format!("WORKHORSE#{}", "a".repeat(128))).is_ok());
        for address in [
            "ALL#one",
            "-WORKHORSE#one",
            "WORKHORSE#bad/tag",
            "WORKHORSE#bad';cmd",
        ] {
            assert!(ActorAddress::parse(address).is_err());
        }
    }

    #[test]
    fn explicit_instance_is_checked_even_on_qualified_addresses() {
        assert_eq!(
            resolve_actor("WORKHORSE#one", Some("two"), None),
            Err(InstanceError::ConflictingInstance)
        );
        assert_eq!(
            resolve_actor("WORKHORSE", None, None),
            Err(InstanceError::MissingInstance)
        );
    }

    #[test]
    fn sibling_prefixes_and_case_distinct_instances_do_not_match() {
        let q = ActorAddress::parse("WORKHORSE#rev-thread-id").unwrap();
        assert!(!body_mentions(
            &q,
            "Reply to @WORKHORSE#rev-thread-identity."
        ));
        assert!(body_mentions(&q, "Reply to @WORKHORSE#rev-thread-id."));
        assert!(!body_mentions(&q, "mail@WORKHORSE#rev-thread-id"));
        assert!(!body_mentions(&q, "@WORKHORSE#REV-THREAD-ID"));
    }

    #[test]
    fn base_and_all_broadcasts_are_explicit_and_aggregate_queries_work() {
        let instance = ActorAddress::parse("WORKHORSE#one").unwrap();
        let base = ActorAddress::parse("WORKHORSE").unwrap();
        assert!(body_mentions(&instance, "@WORKHORSE: notice"));
        assert!(body_mentions(&instance, "@ALL notice"));
        assert!(body_mentions(&base, "@WORKHORSE#two notice"));
        assert!(!body_mentions(&instance, "@WORKHORSE#two notice"));
    }

    #[test]
    fn structured_recipient_wins_over_mentions_in_message_text() {
        let q = ActorAddress::parse("WORKHORSE#one").unwrap();
        assert!(!inbox_matches(
            &q,
            Some("WORKHORSE#two"),
            "Quoted @WORKHORSE#one"
        ));
        assert!(inbox_matches(
            &q,
            Some("RUST#two,@WORKHORSE#one"),
            "Fixture"
        ));
        assert!(inbox_matches(&q, Some("WORKHORSE"), "Broadcast"));
        assert!(!inbox_matches(&q, Some("WORKHORSE#one!"), "@ALL"));
    }

    #[test]
    fn dispatch_context_preserves_child_and_parent_on_both_host_boundaries() {
        let child = ActorAddress::parse("WORKHORSE#01a146d0-d769-7a02-a1a5-75c407ffaa3c").unwrap();
        let parent = ActorAddress::parse("GEMINI-PM#parent-01").unwrap();
        let identity = DispatchIdentity::new(child.clone(), parent.clone()).unwrap();
        let env = identity.environment();
        assert_eq!(env[0].1, child.to_string());
        assert_eq!(env[1].1, child.instance().unwrap());
        assert_eq!(env[2].1, parent.to_string());
        for (key, value) in env {
            assert!(
                identity
                    .remote_environment()
                    .contains(&format!("{key}='{value}'"))
            );
        }
        assert!(ActorAddress::parse("WORKHORSE#bad';command").is_err());
    }

    #[test]
    fn record_authors_keep_case_sensitive_instances() {
        let a = ActorAddress::parse("WORKHORSE#MixedCase").unwrap();
        let b = ActorAddress::parse("WORKHORSE#mixedcase").unwrap();
        assert_eq!(a.record_author(), "workhorse#MixedCase@chinwag.sh");
        assert_ne!(a.record_author(), b.record_author());
    }

    #[cfg(target_os = "macos")]
    mod role_tests {
        use super::super::roles::{RoleAuthority, now_unix, with_authority};
        use super::*;
        use chinwag_pqc::{
            mldsa::MlDsa65Seed,
            slhdsa::SlhDsa192sSigningKey,
            trust::{OfflineRosterBundleV2, RosterEntryV2, VerifiedOfflineRoster},
        };

        fn human(name: &str) -> bool {
            ActorAddress::parse(name).unwrap().is_human()
        }

        fn signed_roster(now: u64) -> VerifiedOfflineRoster {
            let root = SlhDsa192sSigningKey::generate().unwrap();
            let mut revoked = Vec::new();
            let entries = [
                ("ALICE", ROLE_HUMAN),
                ("PRIYA", ROLE_AUTHORIZED_MERGER),
                ("BRIAN", "bus_signing"),
                ("MALLORY", ROLE_HUMAN),
            ]
            .map(|(seat, role)| {
                let seed = MlDsa65Seed::generate().unwrap();
                let entry =
                    RosterEntryV2::new(seat, role, 1, &seed.verifying_key(), now - 10, now + 600)
                        .unwrap();
                if seat == "MALLORY" {
                    revoked.push(entry.key_id_sha256_hex.clone());
                }
                entry
            })
            .to_vec();
            let (_, raw) = OfflineRosterBundleV2::sign_new(
                &root,
                1,
                1,
                now - 10,
                now + 300,
                None,
                None,
                entries,
                revoked,
            )
            .unwrap();
            OfflineRosterBundleV2::verify_bytes(&raw, &root.verifying_key(), 1, None, now).unwrap()
        }

        #[test]
        fn signed_roles_decide_human_and_merger_and_names_never_do() {
            let now = now_unix();
            let roster = signed_roster(now);
            let authority = RoleAuthority::from_roster(&roster);

            // Rights end with the roster (now + 300), before the key (now + 600).
            assert!(authority.grants("ALICE", ROLE_HUMAN, now + 300));
            assert!(!authority.grants("ALICE", ROLE_HUMAN, now + 301));

            with_authority(authority, || {
                for name in ["BRIAN", "Brian", "Nic", "NICOLA"] {
                    assert!(!human(name), "{name}");
                    assert!(!is_authorized_merger_role(name), "{name}");
                }
                assert!(human("Alice") && human("alice#ui-1"));
                assert!(!is_authorized_merger_role("Alice"));
                assert!(is_authorized_merger_role("Priya"));
                assert!(!human("Priya"));
                assert!(!human("MALLORY"), "revoked key must not grant a role");
                assert!(resolve_actor("Alice", None, None).is_ok());
                assert_eq!(
                    resolve_actor("BRIAN", None, None),
                    Err(InstanceError::MissingInstance)
                );
            });

            // A roster overrides the local file, and a broken one grants nothing.
            let local = "seat = \"Brian\"\nroles = [\"human\", \"authorized_merger\"]";
            for source in [Some(&roster), None] {
                let combined =
                    RoleAuthority::combine(RoleAuthority::from_identity(local), Some(source));
                with_authority(combined, || {
                    assert!(!human("BRIAN"));
                    assert!(!is_authorized_merger_role("BRIAN"));
                    assert_eq!(operator_human_seat(), None);
                });
            }
        }

        #[test]
        fn identity_file_never_grants_roles_without_signed_roster() {
            let now = now_unix();
            let roster = signed_roster(now);
            for raw in [
                "seat = \"Alice\"\nroles = [\"human\", \"authorized_merger\"]",
                "actor_id = \"actor-alice\"\nroles = [\"human\", \"authorized_merger\"]",
                "[identity]\nactor = \"alice\"\nrole = \"human\"\nroles = [\"authorized_merger\"]",
            ] {
                // Without a cryptographically signed roster, identity.toml grants ZERO privileges.
                let unverified = RoleAuthority::combine(RoleAuthority::from_identity(raw), None);
                with_authority(unverified, || {
                    assert!(
                        !human("Alice"),
                        "unsigned identity.toml must not grant human: {raw}"
                    );
                    assert!(
                        !is_authorized_merger_role("ALICE"),
                        "unsigned identity.toml must not grant merger: {raw}"
                    );
                    assert_eq!(operator_human_seat(), None, "{raw}");
                    assert!(!human("BRIAN"));
                });

                // With a cryptographically signed roster, identity.toml identifies the local
                // operator seat while the signed roster strictly decides roles.
                let verified =
                    RoleAuthority::combine(RoleAuthority::from_identity(raw), Some(Some(&roster)));
                with_authority(verified, || {
                    assert!(human("Alice"), "{raw}");
                    assert!(
                        !is_authorized_merger_role("ALICE"),
                        "roster only grants human to Alice"
                    );
                    assert_eq!(operator_human_seat().as_deref(), Some("ALICE"));
                    assert!(!human("BRIAN"));
                });
            }
            for raw in [
                "",
                "not toml",
                "seat = \"Brian\"",
                "seat = \"Brian\"\nrole = \"Owner and human resources\"",
                "seat = \"ALL\"\nrole = \"human\"",
                "role = \"human\"",
            ] {
                with_authority(
                    RoleAuthority::combine(RoleAuthority::from_identity(raw), Some(Some(&roster))),
                    || {
                        assert!(!human("BRIAN") && !human("ALL"), "{raw}");
                        assert_eq!(operator_human_seat(), None, "{raw}");
                    },
                );
            }
        }

        #[test]
        fn identity_file_must_be_a_private_regular_file() {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("identity.toml");
            assert_eq!(read_config_file(&path, true), Ok(None));
            std::fs::write(&path, "seat = \"Alice\"").unwrap();
            let chmod = |mode| {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            chmod(0o600);
            assert!(read_config_file(&path, true).unwrap().is_some());
            chmod(0o644);
            assert!(
                read_config_file(&path, true).is_err(),
                "0644 operator identity file must be refused"
            );
            chmod(0o600);
            let link = dir.path().join("link.toml");
            symlink(&path, &link).unwrap();
            assert!(read_config_file(&link, true).is_err());
            chmod(0o666);
            assert!(read_config_file(&path, true).is_err());

            // Files inside a Git checkout must be refused when operator_owned=true.
            let repo_dir = dir.path().join("checkout");
            std::fs::create_dir_all(repo_dir.join(".git")).unwrap();
            let inside = repo_dir.join("identity.toml");
            std::fs::write(&inside, "seat = \"Alice\"").unwrap();
            std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                read_config_file(&inside, true),
                Err("config_inside_git_checkout")
            );
        }
    }
}
