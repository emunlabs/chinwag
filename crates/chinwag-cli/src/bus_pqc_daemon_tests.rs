// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! `BLIND_PQC_V3_ALPN` against the real daemon accept loop over loopback `iroh` QUIC.
//!
//! These use fixture keys and temporary repositories. They do not cover a relay path, a live
//! room coordinator, or any installed daemon.

#[path = "bus_pqc_room_tests.rs"]
pub(super) mod room_tests;

use super::network_tests::wait_for_owned_daemon;
use super::*;
use chinwag_cli::bus_v4::{BUS_SIGNING_ROLE, sign_bus_message_v4};
use chinwag_pqc::kem::HpkeKemSuite;
use chinwag_pqc::slhdsa::SlhDsa192sSigningKey;
use chinwag_pqc::trust::{OfflineRosterBundleV2, RootTrustPinFile, RosterEntryV2};
use iroh::endpoint::ConnectionError;

const ROOM_SECRET: [u8; 32] = [0x46; 32];
const LIMIT: Duration = Duration::from_secs(5);

struct Fixture {
    _temp: Option<tempfile::TempDir>,
    root: PathBuf,
    template: BusMessage,
    ed25519: SecretKey,
    rust: MlDsa65Seed,
    qa: MlDsa65Seed,
    infrajr: MlDsa65Seed,
    infrajr_release: MlDsa65Seed,
    owner: MlDsa65Seed,
    recipient: KemPublicKey,
    expires: u64,
}

/// The release digest the ceremony tool writes into every roster. No test binary matches it.
const ROSTER_RELEASE: [u8; 32] = [0xab; 32];

fn root_signer() -> SlhDsa192sSigningKey {
    SlhDsa192sSigningKey::kat_keygen_internal(&[0x11; 24], &[0x22; 24], &[0x33; 24]).unwrap()
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        Self {
            _temp: Some(temp),
            ..Self::at(root)
        }
    }

    fn at(root: PathBuf) -> Self {
        let template = super::tests::native_publication_fixture(&root);
        let ed25519 = actor_signing_secret_at("RUST", &root.join("fixture-signing")).unwrap();
        let rust = MlDsa65Seed::from_bytes([0x41; 32]).unwrap();
        let qa = MlDsa65Seed::from_bytes([0x42; 32]).unwrap();

        let now = unix_now();
        let (issued, expires) = (now - 100, now + 3_600);
        let infrajr = MlDsa65Seed::from_bytes([0x43; 32]).unwrap();
        let infrajr_release = MlDsa65Seed::from_bytes([0x47; 32]).unwrap();
        let owner = MlDsa65Seed::from_bytes([0x45; 32]).unwrap();
        let signer = root_signer();
        let entry = |seat: &str, role: &str, seed: &MlDsa65Seed| {
            RosterEntryV2::new(seat, role, 1, &seed.verifying_key(), issued, expires).unwrap()
        };
        let (_, roster) = OfflineRosterBundleV2::sign_new(
            &signer,
            1,
            1,
            issued,
            expires,
            Some(hex::encode(ROSTER_RELEASE)),
            None,
            vec![
                entry("RUST", BUS_SIGNING_ROLE, &rust),
                entry("QA", BUS_SIGNING_ROLE, &qa),
                entry("INFRAJR", BUS_SIGNING_ROLE, &infrajr),
                entry("INFRAJR", "release_signing", &infrajr_release),
                entry("OWNER", "enrollment_authority", &owner),
            ],
            vec![],
        )
        .unwrap();
        let pin = RootTrustPinFile::new(&signer.verifying_key(), None, 1, 1).unwrap();
        fs::write(root.join("pin.json"), serde_json::to_vec(&pin).unwrap()).unwrap();
        fs::write(root.join("roster.json"), roster).unwrap();
        MlDsa65Seed::from_bytes([0x44; 32])
            .unwrap()
            .write_new_0600_file_nofollow(&root.join("kem.seed"))
            .unwrap();
        let recipient = KemSeed::from_bytes(HpkeKemSuite::XWing, [0x44; 32])
            .unwrap()
            .public_key();
        Self {
            _temp: None,
            root,
            template,
            ed25519,
            rust,
            qa,
            infrajr,
            infrajr_release,
            owner,
            recipient,
            expires,
        }
    }

    fn flags(&self, policy: &str) -> std::collections::BTreeMap<String, String> {
        let path = |name: &str| self.root.join(name).to_str().unwrap().to_owned();
        [
            ("--bus-security-policy", policy.to_owned()),
            ("--pqc-root-pin", path("pin.json")),
            ("--pqc-roster", path("roster.json")),
            ("--pqc-kem-seed", path("kem.seed")),
        ]
        .map(|(flag, value)| (flag.to_owned(), value))
        .into()
    }

    fn unsigned(&self, seat: &str, room: &str, to: Option<&str>, body: &str) -> BusMessage {
        let mut message = self.template.clone();
        message.sender = format!("{seat}#5b7a79c5635207d8287ece79686f4ec2");
        message.room = room.into();
        message.to = to.map(str::to_owned);
        message.ts_unix = unix_now();
        message.body = body.into();
        message.pubkey_ed25519 = None;
        message.signature_ed25519 = None;
        message.digest_sha256 = compute_message_digest(
            message.ts_unix,
            &message.room,
            &message.sender,
            &message.sender_endpoint_id,
            message.to.as_deref(),
            message.task_id.as_deref(),
            &message.body,
        );
        message.id = format!("bus-{}-{}", message.ts_unix, &message.digest_sha256[..8]);
        message
    }

    /// A release notice for a platform this host is not, so a verified one is skipped without
    /// any download.
    fn release_notice(&self, seat: &str, seed: &MlDsa65Seed) -> BusMessage {
        use chinwag_cli::release_sync::{
            RELEASE_BUILT_PREFIX, RELEASE_MANIFEST_SCHEMA, expected_artifact_key,
        };
        let digest = "cd".repeat(32);
        let manifest = json!({
            "schema": RELEASE_MANIFEST_SCHEMA, "binary": "chinwag",
            "target_triple": FOREIGN_TARGET, "git_commit": "e3066b482cece10f1f60e539b80c1daef743b9fc",
            "commit_epoch": 1_700_000_100, "built_at_ms": 1_798_000_000_000_u64,
            "sha256": digest, "blake3": digest, "size_bytes": 4096,
            "artifact_key": expected_artifact_key("chinwag", FOREIGN_TARGET, &digest),
            "rollback": false,
        });
        let body = format!("{RELEASE_BUILT_PREFIX}{manifest}");
        let mut message = self.unsigned(seat, "#all", None, &body);
        sign_bus_message_v4(&mut message, seed).unwrap();
        message
    }

    fn message(&self, body: &str, ed25519: bool, v4: bool) -> BusMessage {
        let mut message = self.unsigned("RUST", "#eng", None, body);
        if ed25519 {
            sign_bus_message(&mut message, &self.ed25519);
        }
        if v4 {
            sign_bus_message_v4(&mut message, &self.rust).unwrap();
        }
        message
    }

    fn params<'a>(
        &'a self,
        operation: ActiveOperationKind,
        origin_k1: &'a MlDsa65Seed,
        sequence: u64,
    ) -> PqcForwardParams<'a> {
        PqcForwardParams {
            operation,
            room_secret: &ROOM_SECRET,
            origin_k1,
            relay_k2: None,
            recipient_kem_pk: &self.recipient,
            sequence,
            timestamp_unix_micros: unix_now() * 1_000_000,
        }
    }

    fn sealed(&self, message: &BusMessage, origin: &MlDsa65Seed, sequence: u64) -> Vec<u8> {
        let payload = serde_json::to_vec(&BusFrame::Federate {
            message: message.clone(),
        })
        .unwrap();
        let operation = ActiveOperationKind::BusForward;
        let envelope = FramedOperationEnvelopeV3::new(
            operation,
            message.room.clone(),
            message.id.clone(),
            payload,
        )
        .unwrap();
        seal_pqc_v3_wire(&envelope, &self.params(operation, origin, sequence)).unwrap()
    }

    fn journal_rows(&self) -> usize {
        count_parseable_journal_messages(&self.root)
    }

    /// Runs the production daemon loop with PQC trust loaded the way the CLI loads it.
    async fn with_daemon(
        &self,
        policy: &str,
        exercise: impl AsyncFnOnce(DaemonState, Arc<PqcIngress>),
    ) {
        self.with_daemon_output(policy, false, async |state, pqc, _| {
            exercise(state, pqc).await;
        })
        .await;
    }

    async fn with_daemon_output(
        &self,
        policy: &str,
        release_sync: bool,
        exercise: impl AsyncFnOnce(DaemonState, Arc<PqcIngress>, SharedOutput),
    ) {
        // The previous run's state would otherwise be read as this one's.
        let _ = fs::remove_file(daemon_json_path(&self.root));
        let pqc = load_pqc_ingress(&self.flags(policy), &self.root);
        let pqc = Arc::new(pqc.unwrap().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let shared = SharedOutput::default();
        let mut output = shared.clone();
        let daemon = run_daemon_loop_reexecable(
            self.root.clone(),
            0,
            None,
            true,
            release_sync,
            &mut output,
            async {
                let _ = stopped.await;
            },
            None,
            Some(pqc.clone()),
            None,
        );
        let client = async {
            let state = wait_for_owned_daemon(&self.root).await.unwrap();
            exercise(state, pqc, shared.clone()).await;
            let _ = stop.send(());
        };
        let (outcome, ()) = tokio::join!(daemon, client);
        assert!(matches!(outcome, DaemonOutcome::Exit(0)));
        assert!(shared.text().contains(policy));
    }

    /// Sends all six operations through the real sender functions.
    async fn exercise_all_operations(
        &self,
        client: &Endpoint,
        state: &DaemonState,
        messages: [BusMessage; 2],
    ) {
        let peer: EndpointId = state.endpoint_id.parse().unwrap();
        let mut sequence = 0;
        for (operation, message) in [
            ActiveOperationKind::BusForward,
            ActiveOperationKind::ReleaseSync,
        ]
        .into_iter()
        .zip(&messages)
        {
            sequence += 1;
            let (journal_seq, wire) = forward_original_pqc_v3(
                client,
                address(state),
                peer,
                message,
                &self.params(operation, &self.rust, sequence),
            )
            .await
            .unwrap();
            assert_eq!(journal_seq as usize, self.journal_rows());
            assert!(
                !wire
                    .windows(message.body.len())
                    .any(|w| w == message.body.as_bytes())
            );
        }
        let rows = self.journal_rows();
        for operation in [
            ActiveOperationKind::RoomAdvertisement,
            ActiveOperationKind::ClaimDispatch,
            ActiveOperationKind::AcuShareRpc,
            ActiveOperationKind::ReviewHandoff,
        ] {
            sequence += 1;
            let (ack, _) = dispatch_pqc_v3_operation(
                client,
                address(state),
                peer,
                "#eng",
                operation.label(),
                b"operation payload".to_vec(),
                &self.params(operation, &self.rust, sequence),
            )
            .await
            .unwrap();
            assert_eq!(ack.scope, PQC_RECEIPT_ONLY_SCOPE);
        }
        assert_eq!(self.journal_rows(), rows);
    }
}

const FOREIGN_TARGET: &str = "x86_64-unknown-linux-musl";

#[derive(Clone, Default)]
struct SharedOutput(Arc<Mutex<Vec<u8>>>);

impl Write for SharedOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl SharedOutput {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    async fn wait_for(&self, needle: &str) {
        let found = tokio::time::timeout(LIMIT, async {
            while !self.text().contains(needle) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        assert!(found.await.is_ok(), "missing {needle}: {}", self.text());
    }
}

/// Reruns the calling test in a child with its own `HOME` and PQC environment. The release worker
/// writes under `HOME`, and process-wide variables must not leak between test threads. Returns
/// the child's repository root, or `None` in the parent once the child has passed.
fn isolated_root() -> Option<PathBuf> {
    const MARKER: &str = "CHINWAG_TEST_PQC_DAEMON_ROOT";
    if let Some(root) = std::env::var_os(MARKER) {
        return Some(root.into());
    }
    let temp = tempfile::tempdir().unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let (home, root) = (base.join("home"), base.join("repo"));
    fs::create_dir(&home).unwrap();
    fs::create_dir(&root).unwrap();
    // The CLI only selects a real Git repository.
    let init = Command::new("/usr/bin/git")
        .args(["init", "-q"])
        .arg(&root)
        .output()
        .unwrap();
    assert!(init.status.success());
    let mut child = Command::new(std::env::current_exe().unwrap());
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("CHINWAG_") {
            child.env_remove(name);
        }
    }
    let output = child
        .args(["--exact", std::thread::current().name().unwrap()])
        .env("HOME", &home)
        .env(MARKER, &root)
        .env("CHINWAG_PQC_ROOT_PIN", root.join("pin.json"))
        .env("CHINWAG_PQC_ROSTER", root.join("roster.json"))
        .env("CHINWAG_PQC_SECURITY_POLICY", "strict-pqc-only")
        .env("CHINWAG_PQC_SIGN_SEED", root.join("client.seed"))
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && log.contains("1 passed"),
        "{log} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    None
}

fn write_private(path: &Path, value: &impl Serialize) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn address(state: &DaemonState) -> EndpointAddr {
    EndpointAddr::from_parts(
        state.endpoint_id.parse().unwrap(),
        [TransportAddr::Ip(state.bound_sockets[0].parse().unwrap())],
    )
}

async fn client(provider: Option<rustls::crypto::CryptoProvider>) -> Endpoint {
    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup();
    if let Some(provider) = provider {
        builder = builder.crypto_provider(Arc::new(provider));
    }
    builder.bind().await.unwrap()
}

async fn connect(
    client: &Endpoint,
    state: &DaemonState,
    alpn: &[u8],
) -> iroh::endpoint::Connection {
    tokio::time::timeout(LIMIT, client.connect(address(state), alpn))
        .await
        .unwrap()
        .unwrap()
}

/// The daemon's reason for closing. Called without opening a stream, it shows that the refusal
/// did not depend on any payload: the daemon would otherwise still be waiting for one.
async fn close_reason(connection: &iroh::endpoint::Connection) -> String {
    match tokio::time::timeout(LIMIT, connection.closed())
        .await
        .unwrap()
    {
        ConnectionError::ApplicationClosed(close) => {
            String::from_utf8_lossy(&close.reason).into_owned()
        }
        other => panic!("unexpected close: {other}"),
    }
}

async fn refused_frame(client: &Endpoint, state: &DaemonState, wire: &[u8]) -> String {
    let connection = connect(client, state, BLIND_PQC_V3_ALPN).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(wire).await.unwrap();
    send.finish().unwrap();
    assert!(
        !recv
            .read_to_end(MAX_FRAME_BYTES)
            .await
            .is_ok_and(|reply| !reply.is_empty()),
        "a refused frame must not be acknowledged"
    );
    close_reason(&connection).await
}

async fn assert_classical_key_exchange_refused(state: &DaemonState) {
    let mut classical = rustls::crypto::aws_lc_rs::default_provider();
    classical
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    assert_eq!(classical.kx_groups.len(), 1);
    let downgraded = client(Some(classical)).await;
    let connection = connect(&downgraded, state, BLIND_PQC_V3_ALPN).await;
    assert!(verify_iroh_connection_pq_kx(&connection).is_err());
    assert_eq!(close_reason(&connection).await, PQC_KX_REQUIRED);
    downgraded.close().await;
}

#[tokio::test]
async fn dual_transition_serves_both_carriers_without_signature_downgrade() {
    let fx = Fixture::new();
    fx.with_daemon("dual-transition", async |state, pqc| {
        let client = client(None).await;
        assert_eq!(state.alpns[..2], ["chinwag/bus/1", "chinwag-pqc-blind/v3"]);

        let legacy = fx.message("legacy ed25519 publication", true, false);
        let ack = publish_over_iroh_quic(&state, SecretKey::generate(), &legacy)
            .await
            .unwrap();
        assert!(valid_publication_ack(&state, &legacy, &ack));

        // A valid Ed25519 signature must not rescue a message whose v4 signature is wrong.
        let mut damaged = fx.message("damaged v4", true, true);
        damaged.signature_mldsa65_b64url = fx
            .message("another message", true, true)
            .signature_mldsa65_b64url;
        assert!(verify_detached_bus_signature(
            &fx.root,
            &mut damaged.clone()
        ));
        let rows = fx.journal_rows();
        let refused = publish_over_iroh_quic(&state, SecretKey::generate(), &damaged).await;
        assert!(!refused.is_ok_and(|ack| ack.ok));
        assert_eq!(
            refused_frame(&client, &state, &fx.sealed(&damaged, &fx.rust, 500)).await,
            "pqc_frame_refused"
        );
        assert_eq!(fx.journal_rows(), rows);
        let before = pqc.decap_count();

        // The first origin's window is now at 500. A second origin starting at 1 must still be
        // served, because each origin has its own window.
        let (ack, _) = dispatch_pqc_v3_operation(
            &client,
            address(&state),
            state.endpoint_id.parse().unwrap(),
            "#eng",
            "second-origin",
            b"low sequence from another sender".to_vec(),
            &fx.params(ActiveOperationKind::ClaimDispatch, &fx.qa, 1),
        )
        .await
        .unwrap();
        assert!(ack.ok);
        assert_eq!(pqc.decap_count(), before + 1);

        assert_classical_key_exchange_refused(&state).await;
        client.close().await;
    })
    .await;

    // A new daemon, so the first origin's window is empty again.
    let fx = Fixture::new();
    fx.with_daemon("dual-transition", async |state, pqc| {
        let client = client(None).await;
        let messages = [
            fx.message("dual-signed forward", true, true),
            fx.message("ed25519-only release sync", true, false),
        ];
        fx.exercise_all_operations(&client, &state, messages).await;
        assert_eq!(pqc.decap_count(), 6);
        client.close().await;
    })
    .await;
}

#[tokio::test]
async fn strict_pqc_only_refuses_legacy_and_forged_frames_before_decapsulation() {
    let fx = Fixture::new();
    fx.with_daemon("strict-pqc-only", async |state, pqc| {
        let client = client(None).await;
        assert_eq!(state.alpns, ["chinwag-pqc-blind/v3"]);

        let legacy = connect(&client, &state, BUS_ALPN).await;
        assert_eq!(close_reason(&legacy).await, "legacy_bus_refused_strict_pqc");
        assert_classical_key_exchange_refused(&state).await;
        assert_eq!(fx.journal_rows(), 0);

        let messages = [
            fx.message("strict forward", false, true),
            fx.message("strict release sync", false, true),
        ];
        let replay = fx.sealed(&messages[0], &fx.rust, 1);
        fx.exercise_all_operations(&client, &state, messages).await;
        assert_eq!((fx.journal_rows(), pqc.decap_count()), (2, 6));

        let fresh = fx.message("never accepted", false, true);
        let good = fx.sealed(&fresh, &fx.rust, 50);
        let mut tampered = good.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let mut version_two = good.clone();
        version_two[8] = 2;
        let stranger = MlDsa65Seed::from_bytes([0x99; 32]).unwrap();
        let other_recipient = KemSeed::from_bytes(HpkeKemSuite::XWing, [0x55; 32])
            .unwrap()
            .public_key();
        let misaddressed = {
            let operation = ActiveOperationKind::ReviewHandoff;
            let envelope =
                FramedOperationEnvelopeV3::new(operation, "#eng", "misaddressed", vec![1]).unwrap();
            let mut params = fx.params(operation, &fx.rust, 51);
            params.recipient_kem_pk = &other_recipient;
            seal_pqc_v3_wire(&envelope, &params).unwrap()
        };
        for (case, wire) in [
            ("tampered ciphertext", tampered),
            ("v2 header", version_two),
            ("unenrolled origin", fx.sealed(&fresh, &stranger, 52)),
            ("another recipient", misaddressed),
            ("replayed sequence", replay),
            ("unsealed json", br#"{"op":"ping"}"#.to_vec()),
        ] {
            assert_eq!(
                refused_frame(&client, &state, &wire).await,
                "pqc_frame_refused",
                "{case}"
            );
            assert_eq!(pqc.decap_count(), 6, "{case} reached decapsulation");
        }

        // The carrier is genuine here, so these decrypt and then fail on the inner signature.
        let mut forged = fresh.clone();
        forged.signature_mldsa65_b64url = fx
            .message("another message", false, true)
            .signature_mldsa65_b64url;
        for (sequence, message) in [
            (60, forged),
            (61, fx.message("ed25519 only", true, false)),
            (62, fx.message("ed25519 beside v4", true, true)),
        ] {
            assert_eq!(
                refused_frame(&client, &state, &fx.sealed(&message, &fx.rust, sequence)).await,
                "pqc_frame_refused"
            );
        }
        assert_eq!((fx.journal_rows(), pqc.decap_count()), (2, 9));

        // The roster expires while the daemon is running.
        let after_expiry = (fx.expires + 1) * 1_000_000;
        assert_eq!(
            pqc.open(&good, false, after_expiry).unwrap_err(),
            "pqc_roster_expired"
        );
        client.close().await;
    })
    .await;
}

#[test]
fn incomplete_or_untrusted_pqc_configuration_is_held() {
    let fx = Fixture::new();
    let load = |edit: &dyn Fn(&mut std::collections::BTreeMap<String, String>)| {
        let mut flags = fx.flags("strict-pqc-only");
        edit(&mut flags);
        load_pqc_ingress(&flags, &fx.root).map(|pqc| pqc.is_some())
    };
    assert_eq!(load(&|_| {}), Ok(true));
    assert_eq!(load(&|flags| flags.clear()), Ok(false));
    for flag in fx.flags("strict-pqc-only").keys() {
        assert_eq!(
            load(&|flags| {
                flags.remove(flag);
            }),
            Err("incomplete_pqc_configuration")
        );
    }
    let set = |flag: &str, value: &str| {
        load(&|flags| {
            flags.insert(flag.to_owned(), value.to_owned());
        })
    };
    assert_eq!(
        set("--bus-security-policy", "legacy"),
        Err("unknown_bus_security_policy")
    );
    assert_eq!(
        set("--pqc-roster", "roster.json"),
        Err("pqc_paths_must_be_absolute")
    );

    let pin_path = fx.root.join("pin.json");
    let mut pin: RootTrustPinFile = serde_json::from_slice(&fs::read(&pin_path).unwrap()).unwrap();
    pin.bound_release_artifact_sha256 = Some("ab".repeat(32));
    fs::write(&pin_path, serde_json::to_vec(&pin).unwrap()).unwrap();
    assert_eq!(load(&|_| {}), Err("pqc_root_pin_refused"));

    fs::set_permissions(fx.root.join("kem.seed"), fs::Permissions::from_mode(0o644)).unwrap();
    pin.bound_release_artifact_sha256 = None;
    fs::write(&pin_path, serde_json::to_vec(&pin).unwrap()).unwrap();
    assert_eq!(load(&|_| {}), Err("pqc_kem_seed_custody_refused"));
}

fn prepare_wait_grant(fx: &Fixture) -> PathBuf {
    use chinwag_pqc::trust::{CustodyMode, HostAuthorityV2, HostEnrollmentV4};
    const ACTOR: &str = "QA#fixture";
    let enrollments = fx.root.join(".chinwag/bus/enrollments");
    chinwag_cli::bus_wait_store::PrivateStore::open(&fx.root, "enrollments", ACTOR).unwrap();
    let authority = HostAuthorityV2::sign_new(&root_signer(), 1, vec![], vec![]).unwrap();
    write_private(&enrollments.join("authority-state.json"), &authority);
    let mut grant = HostEnrollmentV4 {
        schema: String::new(),
        grant_id: "grant-strict".into(),
        authority_epoch: 1,
        actor: ACTOR.into(),
        host_kind: "codex_app_server".into(),
        host_version: "fixture".into(),
        host_node: None,
        conversation_id: "fixture".into(),
        device_pubkey_mldsa65_b64url: MlDsa65Seed::from_bytes([0x46; 32])
            .unwrap()
            .verifying_key()
            .to_b64url(),
        custody_mode: CustodyMode::SecureEnclave {
            key_reference_id: "device".into(),
        },
        supports_idempotent_admission_lookup: false,
        owner: "fixture".into(),
        granted_capabilities: vec!["bus_wait".into(), "same_chat_wake".into()],
        allowed_rooms: vec!["#eng".into()],
        allowed_tasks: vec!["NATIVE-CONTROLLED".into()],
        max_turns_quota: 3,
        enrolled_at_unix: unix_now() - 1,
        expires_at_unix: fx.expires,
        issuer_key_id_sha256_hex: String::new(),
        issuer_signature_mldsa65_b64url: String::new(),
    };
    grant.sign_in_place(&fx.owner).unwrap();
    let grant_path = fx.root.join("grant.json");
    write_private(&grant_path, &grant);
    grant_path
}

#[tokio::test]
async fn strict_message_survives_reopen_and_reaches_inbox_and_wait() {
    const ACTOR: &str = "QA#fixture";
    let Some(root) = isolated_root() else {
        return;
    };
    let fx = Fixture::at(root);
    let repo = fx.root.to_str().unwrap();

    let wait = |command: &str, flags: &[&str]| -> Value {
        let args: Vec<String> = [command, "--repo", repo, "--for", ACTOR, "--json"]
            .iter()
            .chain(flags)
            .map(|arg| (*arg).to_owned())
            .collect();
        let (mut out, mut err) = (vec![], vec![]);
        // `chinwag bus wait` subscribes over the legacy ALPN, which a strict daemon refuses, so
        // this drives the same cursor code without the wake subscription.
        let code = chinwag_cli::bus_wait_cli::run(
            &args,
            &mut out,
            &mut err,
            |_, _| Ok(()),
            |_, _, _, _| Ok(false),
        );
        assert_eq!(code, 0, "{command}: {}", String::from_utf8_lossy(&err));
        serde_json::from_slice(&out).unwrap()
    };
    let inbox = || -> Vec<BusMessage> {
        let args = ["inbox", "--repo", repo, "--for", ACTOR, "--json"].map(str::to_owned);
        let (mut out, mut err) = (vec![], vec![]);
        let code = run_bus_cli(&args, &mut out, &mut err);
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        serde_json::from_slice(&out).unwrap()
    };

    let grant_path = prepare_wait_grant(&fx);
    wait(
        "enroll-host",
        &[
            "--grant-file",
            grant_path.to_str().unwrap(),
            "--current-tail",
        ],
    );

    let body = r#"{"event_kind":"chat_message","reply_policy":"ReplyRequired","schema":"chinwag.bus.body.v1","text":"strict wake"}"#;
    let mut message = fx.unsigned("RUST", "#eng", Some(ACTOR), body);
    sign_bus_message_v4(&mut message, &fx.rust).unwrap();
    fx.with_daemon("strict-pqc-only", async |state, _| {
        let client = client(None).await;
        forward_original_pqc_v3(
            &client,
            address(&state),
            state.endpoint_id.parse().unwrap(),
            &message,
            &fx.params(ActiveOperationKind::BusForward, &fx.rust, 1),
        )
        .await
        .unwrap();
        client.close().await;
    })
    .await;

    // The daemon has exited, so everything below comes from the journal on disk.
    let legacy = read_all_messages(&fx.root, &JournalTrust::Legacy);
    assert_eq!((legacy.len(), legacy[0].sig_verified), (1, false));
    let seen = inbox();
    assert_eq!((seen.len(), seen[0].sig_verified), (1, true));
    assert_eq!(seen[0].id, message.id);
    assert_eq!(seen[0].pubkey_ed25519, None);

    let delivery = wait("wait", &["--timeout-secs", "1"]);
    assert_eq!(delivery["messages"].as_array().unwrap().len(), 1);
    assert_eq!(delivery["messages"][0]["id"], message.id.as_str());

    // A stored row's own claim to be verified counts for nothing.
    let mut forged = fx.unsigned("RUST", "#eng", Some(ACTOR), "forged");
    sign_bus_message_v4(&mut forged, &fx.rust).unwrap();
    forged.signature_mldsa65_b64url = message.signature_mldsa65_b64url.clone();
    forged.sig_verified = true;
    forged.seq = 2;
    let mut journal = fs::OpenOptions::new()
        .append(true)
        .open(messages_jsonl_path(&fx.root))
        .unwrap();
    writeln!(journal, "{}", serde_json::to_string(&forged).unwrap()).unwrap();
    assert_eq!(count_parseable_journal_messages(&fx.root), 2);
    assert_eq!(inbox().len(), 1);
}

#[tokio::test]
async fn enabled_release_worker_verifies_strict_release_sync() {
    let Some(root) = isolated_root() else {
        return;
    };
    let fx = Fixture::at(root);
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    let cfg_dir = home.join(".chinwag");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let pin_copy = cfg_dir.join("root-trust-pin.json");
    let roster_copy = cfg_dir.join("offline-roster.json");
    fs::copy(fx.root.join("pin.json"), &pin_copy).unwrap();
    fs::copy(fx.root.join("roster.json"), &roster_copy).unwrap();
    fs::set_permissions(&pin_copy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&roster_copy, fs::Permissions::from_mode(0o600)).unwrap();
    let rel_toml = cfg_dir.join("release.toml");
    fs::write(
        &rel_toml,
        format!(
            "bucket = \"acme-releases\"\naccount_id = \"0123456789abcdef0123456789abcdef\"\nprefix = \"releases\"\ntrust_pin_path = \"{}\"\nroster_path = \"{}\"\n",
            pin_copy.display(),
            roster_copy.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&rel_toml, fs::Permissions::from_mode(0o600)).unwrap();
    fx.with_daemon_output("strict-pqc-only", true, async |state, _, output| {
        let client = client(None).await;
        let peer: EndpointId = state.endpoint_id.parse().unwrap();
        let release = fx.release_notice("INFRAJR", &fx.infrajr_release);
        assert_eq!(release.pubkey_ed25519, None);

        // Neither of these is journaled, so the worker never sees them.
        let mut tampered = release.clone();
        tampered.signature_mldsa65_b64url =
            fx.message("other", false, true).signature_mldsa65_b64url;
        let stranger = MlDsa65Seed::from_bytes([0x99; 32]).unwrap();
        let unpinned = fx.release_notice("INFRAJR", &stranger);
        for (sequence, message) in [(1, &tampered), (2, &unpinned)] {
            let wire = fx.sealed(message, &fx.infrajr, sequence);
            assert_eq!(
                refused_frame(&client, &state, &wire).await,
                "pqc_frame_refused"
            );
        }
        assert_eq!(fx.journal_rows(), 0);

        // An enrolled seat may publish this, but it is not a release authority.
        let wrong_seat = fx.release_notice("RUST", &fx.rust);
        for (message, origin, expected) in [
            (&wrong_seat, &fx.rust, "native_release_sync_rejected"),
            (&release, &fx.infrajr, "skipped_target_mismatch"),
        ] {
            assert!(!output.text().contains(expected));
            forward_original_pqc_v3(
                &client,
                address(&state),
                peer,
                message,
                &fx.params(ActiveOperationKind::ReleaseSync, origin, 3),
            )
            .await
            .unwrap();
            output.wait_for(expected).await;
        }
        assert!(output.text().contains(FOREIGN_TARGET));
        assert_eq!(
            output
                .text()
                .matches("native_release_sync_rejected")
                .count(),
            1
        );
        client.close().await;
    })
    .await;
}

#[tokio::test]
async fn replay_is_refused_after_restart_and_duplicates_keep_the_message_total() {
    let fx = Fixture::new();
    let total = || {
        let state: DaemonState =
            serde_json::from_slice(&fs::read(daemon_json_path(&fx.root)).unwrap()).unwrap();
        state.total_messages
    };
    let first = fx.message("first", false, true);
    let replay = fx.sealed(&first, &fx.rust, 1);
    fx.with_daemon("strict-pqc-only", async |state, _| {
        let client = client(None).await;
        let peer: EndpointId = state.endpoint_id.parse().unwrap();
        let second = fx.message("second", false, true);
        // The last send repeats the first original under a new frame sequence.
        for (sequence, message, journal_seq) in [(1, &first, 1), (2, &second, 2), (3, &first, 1)] {
            let (seq, _) = forward_original_pqc_v3(
                &client,
                address(&state),
                peer,
                message,
                &fx.params(ActiveOperationKind::BusForward, &fx.rust, sequence),
            )
            .await
            .unwrap();
            assert_eq!(seq, journal_seq);
        }
        assert_eq!((fx.journal_rows(), total()), (2, 2));
        client.close().await;
    })
    .await;

    fx.with_daemon("strict-pqc-only", async |state, pqc| {
        let client = client(None).await;
        assert_eq!(
            refused_frame(&client, &state, &replay).await,
            "pqc_frame_refused"
        );
        assert_eq!(pqc.decap_count(), 0);
        let next = fx.sealed(&fx.message("after restart", false, true), &fx.rust, 4);
        assert!(pqc.open(&next, false, unix_now() * 1_000_000).is_ok());
        client.close().await;
    })
    .await;
}

#[test]
fn relay_frames_need_the_provisioned_k2_signature() {
    let fx = Fixture::new();
    let relay = MlDsa65Seed::from_bytes([0x61; 32]).unwrap();
    let rogue = MlDsa65Seed::from_bytes([0x62; 32]).unwrap();
    let key_path = fx.root.join("relay.pub");
    let load = |key: &MlDsa65Seed| {
        fs::write(&key_path, key.verifying_key().to_b64url() + "\n").unwrap();
        let mut flags = fx.flags("strict-pqc-only");
        flags.insert(PQC_RELAY_K2_FLAG.into(), key_path.to_str().unwrap().into());
        load_pqc_ingress(&flags, &fx.root).map(Option::unwrap)
    };
    let mut origins = OriginKeyRingV3::new();
    origins.enroll(fx.rust.verifying_key());
    let relayed = |k2: &MlDsa65Seed, sequence| {
        let operation = ActiveOperationKind::ReviewHandoff;
        let envelope =
            FramedOperationEnvelopeV3::new(operation, "#eng", "relayed", vec![1]).unwrap();
        let mut params = fx.params(operation, &fx.rust, sequence);
        params.relay_k2 = Some((&origins, k2));
        seal_pqc_v3_wire(&envelope, &params).unwrap()
    };
    let now = unix_now() * 1_000_000;
    let good = relayed(&relay, 1);
    let direct = fx.sealed(&fx.message("no relay", false, true), &fx.rust, 1);

    let unprovisioned = load_pqc_ingress(&fx.flags("strict-pqc-only"), &fx.root);
    let unprovisioned = unprovisioned.unwrap().unwrap();
    assert!(unprovisioned.open(&good, true, now).is_err());
    assert_eq!(unprovisioned.decap_count(), 0);
    drop(unprovisioned);

    let pqc = load(&relay).unwrap();
    for wire in [&relayed(&rogue, 1), &direct] {
        assert!(pqc.open(wire, true, now).is_err());
        assert_eq!(pqc.decap_count(), 0);
    }
    let opened = pqc.open(&good, true, now).unwrap();
    assert_eq!(opened.envelope.correlation_id, "relayed");
    assert_eq!(pqc.decap_count(), 1);
    drop(pqc);

    // An origin's own key would let that origin forge the relay's signature.
    assert_eq!(load(&fx.rust).err(), Some("pqc_relay_k2_refused"));
}

#[test]
fn unbound_pin_survives_an_upgrade_and_a_bound_pin_does_not() {
    let fx = Fixture::new();
    let upgraded = [0xcd; 32];
    let path = |name: &str| fx.root.join(name);
    let load = |bound: Option<[u8; 32]>, min_epoch, running| {
        let pin = RootTrustPinFile::new(
            &root_signer().verifying_key(),
            bound.map(hex::encode),
            min_epoch,
            1,
        )
        .unwrap();
        fs::write(path("pin.json"), serde_json::to_vec(&pin).unwrap()).unwrap();
        let files = PqcIngressFiles {
            root_pin: &path("pin.json"),
            roster: &path("roster.json"),
            kem_seed: &path("kem.seed"),
            relay_k2_pub: None,
            repo_root: &fx.root,
        };
        PqcIngress::load(
            BusSecurityPolicy::StrictPqcOnly,
            &files,
            Some(running),
            unix_now(),
        )
        .err()
    };
    let exact = Some(ROSTER_RELEASE);
    assert_eq!(load(exact, 1, ROSTER_RELEASE), None);
    assert_eq!(load(exact, 1, upgraded), Some("pqc_root_pin_refused"));
    // The roster still names the old release, so a new pin alone is not enough.
    assert_eq!(
        load(Some(upgraded), 1, upgraded),
        Some("pqc_roster_refused")
    );

    assert_eq!(load(None, 1, ROSTER_RELEASE), None);
    assert_eq!(load(None, 1, upgraded), None);
    assert_eq!(load(None, 2, upgraded), Some("pqc_roster_refused"));
}

#[test]
fn signed_descriptor_binds_endpoint_roster_and_private_file() {
    use chinwag_cli::bus_pqc_descriptor::*;
    let fx = Fixture::new();
    let pqc = load_pqc_ingress(&fx.flags("strict-pqc-only"), &fx.root)
        .unwrap()
        .unwrap();
    let now = unix_now();
    let roster = pqc.current_roster(now).unwrap();
    let ep = SecretKey::generate().public();
    let path = fx.root.join(LOCAL_DESCRIPTOR);
    let load = |id, time| load_and_verify_peer_kem_descriptor(&path, roster, id, time);
    for suite in [HpkeKemSuite::XWing, HpkeKemSuite::MlKem768] {
        let key = KemSeed::generate(suite).unwrap().public_key();
        publish_peer_kem_descriptor(&fx.root, roster, ep, &fx.rust, &key, now).unwrap();
        assert_eq!(load(ep, now).unwrap().as_bytes(), key.as_bytes());
        assert!(load(SecretKey::generate().public(), now).is_err());
        assert!(load(ep, now - 1).is_err());
        assert!(load(ep, fx.expires).is_err());
        let mut revoked = roster.clone();
        revoked.revoked_ids.insert(fx.rust.verifying_key().key_id());
        assert!(load_and_verify_peer_kem_descriptor(&path, &revoked, ep, now).is_err());
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (field, bad) in [
            ("roster_epoch", json!(2)),
            ("seat", json!("QA")),
            ("kem_pubkey_b64u", json!("AA")),
            ("schema", json!("wrong")),
        ] {
            let mut modified = original.clone();
            modified[field] = bad;
            // Even a genuine signer cannot make a malformed KEM key or wrong epoch acceptable.
            let bytes = chinwag_pqc::trust::canonical_signing_payload(
                b"chinwag-pqc-peer-kem/v1\n",
                &modified,
                "signature_mldsa65_b64u",
            )
            .unwrap();
            modified["signature_mldsa65_b64u"] =
                json!(fx.rust.sign_raw(&bytes).unwrap().to_b64url());
            write_private(&path, &modified);
            assert!(load(ep, now).is_err());
        }
        write_private(&path, &original);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(ep, now).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(fx.root.join("absent"), &path).unwrap();
        assert!(load(ep, now).is_err());
        fs::remove_file(&path).unwrap();
    }
    assert!(
        publish_peer_kem_descriptor(&fx.root, roster, ep, &fx.owner, &fx.recipient, now).is_err()
    );
}

thread_local! {
    static ALPNS: std::cell::Cell<(usize,usize)> = const {std::cell::Cell::new((0,0))};
}

pub(super) fn observe_alpn(alpn: &[u8]) {
    let (pqc, other) = ALPNS.get();
    ALPNS.set(if alpn == BLIND_PQC_V3_ALPN {
        (pqc + 1, other)
    } else {
        (pqc, other + 1)
    });
}

fn invoke_cli(root: &Path, argv: &[&str]) -> Value {
    let args = argv
        .iter()
        .copied()
        .chain(["--repo", root.to_str().unwrap(), "--json"])
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_bus_cli(&args, &mut out, &mut err);
    assert_eq!(code, 0, "{}: {}", argv[0], String::from_utf8_lossy(&err));
    serde_json::from_slice(&out).unwrap()
}

async fn cli(root: &Path, argv: &[&str]) -> Value {
    let root = root.to_owned();
    let args = argv.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    tokio::task::spawn_blocking(move || {
        invoke_cli(&root, &args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await
    .unwrap()
}

fn exchange_descriptor(source: &Path, dest: &Path, state: &DaemonState) -> PathBuf {
    let path = dest
        .join("peers")
        .join(format!("{}.json", state.endpoint_id));
    fs::copy(
        source.join(chinwag_cli::bus_pqc_descriptor::LOCAL_DESCRIPTOR),
        &path,
    )
    .unwrap();
    path
}

#[tokio::test(flavor = "current_thread")]
async fn strict_two_daemons_forward_both_ways_and_wake_native_cursor() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let Some(root) = isolated_root() else {
        return;
    };
    let fx = Fixture::at(root);
    let b = &fx.root;
    let a = b.with_file_name("repo-a");
    assert!(
        Command::new("/usr/bin/git")
            .args(["init", "-q"])
            .arg(&a)
            .status()
            .unwrap()
            .success()
    );
    fx.qa
        .write_new_0600_file_nofollow(&b.join("client.seed"))
        .unwrap();
    let grant = prepare_wait_grant(&fx);
    let actor = "QA#fixture";
    cli(
        b,
        &[
            "enroll-host",
            "--for",
            actor,
            "--grant-file",
            grant.to_str().unwrap(),
            "--current-tail",
        ],
    )
    .await;
    let make = |root: &Path, signer: &MlDsa65Seed, suite: &str| {
        let peers = root.join("peers");
        fs::create_dir(&peers).unwrap();
        let seed = root.join("daemon.seed");
        signer.write_new_0600_file_nofollow(&seed).unwrap();
        let kem = root.join("recipient.seed");
        MlDsa65Seed::generate()
            .unwrap()
            .write_new_0600_file_nofollow(&kem)
            .unwrap();
        let mut flags = fx.flags("strict-pqc-only");
        for (flag, path) in [
            ("--pqc-sign-seed", seed),
            ("--pqc-kem-seed", kem),
            ("--pqc-peer-kem-dir", peers),
        ] {
            flags.insert(flag.into(), path.to_str().unwrap().into());
        }
        flags.insert("--pqc-kem-suite".into(), suite.into());
        Arc::new(load_pqc_ingress(&flags, root).unwrap().unwrap())
    };
    let pa = make(&a, &fx.rust, "xwing-0x647a");
    let pb = make(b, &fx.qa, "ml-kem-768");
    let (stop_a, rx_a) = tokio::sync::oneshot::channel::<()>();
    let (stop_b, rx_b) = tokio::sync::oneshot::channel::<()>();
    let (mut out_a, mut out_b) = (SharedOutput::default(), SharedOutput::default());
    let (log_a, log_b) = (out_a.clone(), out_b.clone());
    let daemon_a = run_daemon_loop_reexecable(
        a.clone(),
        0,
        None,
        true,
        false,
        &mut out_a,
        async {
            let _ = rx_a.await;
        },
        None,
        Some(pa.clone()),
        Some(b.clone()),
    );
    let daemon_b = run_daemon_loop_reexecable(
        b.clone(),
        0,
        None,
        true,
        false,
        &mut out_b,
        async {
            let _ = rx_b.await;
        },
        None,
        Some(pb.clone()),
        Some(a.clone()),
    );
    ALPNS.set((0, 0));
    let exercise = async {
        let sa = wait_for_owned_daemon(&a).await.unwrap();
        let sb = wait_for_owned_daemon(b).await.unwrap();
        let key_b = exchange_descriptor(b, &a, &sb);
        exchange_descriptor(&a, b, &sa);
        let peer = sb.endpoint_id.parse().unwrap();
        assert_eq!(
            pa.outbound_key(&a, peer, unix_now())
                .unwrap()
                .unwrap()
                .1
                .suite(),
            HpkeKemSuite::MlKem768
        );
        let waiter_root = b.clone();
        let waiter = tokio::task::spawn_blocking(move || {
            invoke_cli(
                &waiter_root,
                &["wait", "--for", actor, "--timeout-secs", "30"],
            )
        });
        // Subscribe and consume JournalChanged before the original arrives.
        tokio::time::timeout(Duration::from_secs(15), async {
            while pb.decap_count() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let body = r#"{"event_kind":"chat_message","reply_policy":"ReplyRequired","schema":"chinwag.bus.body.v1","text":"strict wake"}"#;
        let sent = cli(
            &a,
            &[
                "send",
                "--pqc-sign-seed",
                a.join("daemon.seed").to_str().unwrap(),
                "--from",
                "RUST#fixture",
                "--room",
                "#eng",
                "--task",
                "NATIVE-CONTROLLED",
                "--to",
                actor,
                "--message",
                body,
            ],
        )
        .await;
        assert_eq!(sent["ack"]["transport"], PQC_V3_TRANSPORT_LABEL);
        let msg = &sent["message"];
        assert!(msg.get("pubkey_ed25519").is_none() && msg.get("signature_ed25519").is_none());
        assert_eq!(msg["sig_version"], "chinwag-bus-sig-v4");
        log_a.wait_for("native_federation_ack").await;
        let receipt = cli(
            &a,
            &[
                "receipt",
                "--pqc-sign-seed",
                a.join("daemon.seed").to_str().unwrap(),
                "--id",
                msg["id"].as_str().unwrap(),
                "--digest",
                msg["digest_sha256"].as_str().unwrap(),
            ],
        )
        .await;
        assert_eq!(
            receipt["federation"]["receipt"]["peer_endpoint_id"],
            sb.endpoint_id
        );
        let delivery = waiter.await.unwrap();
        assert_eq!(delivery["messages"][0]["id"], msg["id"]);
        let reverse = cli(
            b,
            &[
                "send",
                "--from",
                actor,
                "--to",
                "RUST#fixture",
                "--room",
                "#all",
                "--message",
                "RELEASE_INSTALLED fixture",
            ],
        )
        .await;
        log_b.wait_for("native_federation_ack").await;
        assert_eq!(
            cli(&a, &["inbox", "--for", "RUST#fixture"]).await[0]["id"],
            reverse["message"]["id"]
        );
        assert_eq!(count_parseable_journal_messages(&a), 2);
        assert_eq!(fx.journal_rows(), 2);
        let mut modified: Value = serde_json::from_slice(&fs::read(&key_b).unwrap()).unwrap();
        let mut sig = URL_SAFE_NO_PAD
            .decode(modified["signature_mldsa65_b64u"].as_str().unwrap())
            .unwrap();
        sig[0] ^= 1;
        modified["signature_mldsa65_b64u"] = json!(URL_SAFE_NO_PAD.encode(sig));
        write_private(&key_b, &modified);
        let sequence = a.join(".chinwag/bus").join(format!(
            "pqc-seq-{}-{peer}",
            hex::encode(fx.rust.verifying_key().key_id())
        ));
        let before = fs::read(&sequence).unwrap();
        let decaps = pb.decap_count();
        cli(
            &a,
            &[
                "send",
                "--pqc-sign-seed",
                a.join("daemon.seed").to_str().unwrap(),
                "--from",
                "RUST#fixture",
                "--message",
                "must stay local",
            ],
        )
        .await;
        log_a.wait_for("pqc_forward_refused").await;
        assert_eq!(fs::read(sequence).unwrap(), before);
        assert_eq!(pb.decap_count(), decaps);
        assert_eq!(fx.journal_rows(), 2);
        let (pqc, other) = ALPNS.get();
        assert!(pqc >= 9);
        assert_eq!(other, 0);
        stop_a.send(()).unwrap();
        stop_b.send(()).unwrap();
        msg["id"].clone()
    };
    let (exit_a, exit_b, id) = tokio::join!(daemon_a, daemon_b, exercise);
    assert!(matches!(exit_a, DaemonOutcome::Exit(0)) && matches!(exit_b, DaemonOutcome::Exit(0)));
    drop(NativePublication::open(b).unwrap());
    let inbox = cli(b, &["inbox", "--for", actor]).await;
    assert_eq!(inbox[0]["id"], id);
    assert_eq!(inbox[0]["sig_verified"], true);
    assert_eq!(cli(b, &["tail", "--room", "#eng"]).await[0]["id"], id);
}

#[test]
fn dual_outbound_allows_only_absence_and_strict_never_downgrades() {
    let fx = Fixture::new();
    let dir = fx.root.join(".chinwag/pqc-peer-kems");
    fs::create_dir(&dir).unwrap();
    let peer = SecretKey::generate().public();
    let path = dir.join(format!("{peer}.json"));
    let seed = fx.root.join("sign.seed");
    fx.rust.write_new_0600_file_nofollow(&seed).unwrap();
    for policy in ["dual-transition", "strict-pqc-only"] {
        let mut flags = fx.flags(policy);
        flags.insert("--pqc-sign-seed".into(), seed.to_str().unwrap().into());
        let ingress = load_pqc_ingress(&flags, &fx.root).unwrap().unwrap();
        let mut receipt = fx.message("RELEASE_INSTALLED fixture", true, false);
        assert!(verify_detached_bus_signature(&fx.root, &mut receipt));
        ingress
            .sign_local_install_receipt(&mut receipt, unix_now())
            .unwrap();
        assert_eq!(
            receipt.signature_ed25519.is_some(),
            policy == "dual-transition"
        );
        assert!(receipt.signature_mldsa65_b64url.is_some());
        let key = || ingress.outbound_key(&fx.root, peer, unix_now());
        if policy == "dual-transition" {
            assert!(key().unwrap().is_none());
        } else {
            assert!(key().is_err());
        }
        std::os::unix::fs::symlink(dir.join("missing"), &path).unwrap();
        assert!(key().is_err());
        fs::remove_file(&path).unwrap();
        ingress
            .publish_descriptor(&fx.root, peer, unix_now())
            .unwrap();
        fs::copy(
            fx.root
                .join(chinwag_cli::bus_pqc_descriptor::LOCAL_DESCRIPTOR),
            &path,
        )
        .unwrap();
        assert!(key().unwrap().is_some());
        fs::write(&path, b"{}").unwrap();
        assert!(key().is_err());
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn strict_production_client_seals_publishes_releases_and_queries_without_legacy() {
    let fx = Fixture::new();
    let mut flags = fx.flags("strict-pqc-only");
    let seed = fx.root.join("sign.seed");
    fx.rust.write_new_0600_file_nofollow(&seed).unwrap();
    flags.insert("--pqc-sign-seed".into(), seed.to_str().unwrap().into());
    let ingress = load_pqc_ingress(&flags, &fx.root).unwrap().unwrap();
    flags.remove("--pqc-kem-seed");
    let client = LocalPqc::load(&fx.root, &flags).unwrap().unwrap();
    let ep = SecretKey::generate().public();
    assert!(client.seal(ep, &BusFrame::NetworkPosture).is_err());
    ingress
        .publish_descriptor(&fx.root, ep, unix_now())
        .unwrap();
    assert!(
        client
            .seal(SecretKey::generate().public(), &BusFrame::NetworkPosture)
            .is_err()
    );
    assert_eq!(ingress.decap_count(), 0);
    let mut message = fx.unsigned("RUST", "#eng", None, "strict");
    client.sign(&mut message).unwrap();
    client.prepare_original(&mut message).unwrap();
    let mut release = fx.release_notice("RUST", &fx.rust);
    sign_bus_message(&mut release, &fx.ed25519);
    client.prepare_original(&mut release).unwrap();
    assert!(release.signature_ed25519.is_none() && release.pubkey_ed25519.is_none());
    for (frame, kind) in [
        (
            BusFrame::Publish { message },
            ActiveOperationKind::BusForward,
        ),
        (
            BusFrame::Publish { message: release },
            ActiveOperationKind::ReleaseSync,
        ),
        (BusFrame::NetworkPosture, ActiveOperationKind::BusForward),
    ] {
        let query = matches!(frame, BusFrame::NetworkPosture);
        let wire = client.seal(ep, &frame).unwrap();
        let now = unix_now();
        let opened = ingress.open(&wire, false, now * 1_000_000).unwrap();
        assert_eq!(opened.envelope.operation, kind);
        let verified = verify_opened_pqc_operation(
            opened.envelope,
            ingress.current_roster(now).unwrap(),
            ingress.policy(),
            now,
            &ep.to_string(),
            |_| panic!("legacy verification attempted"),
        )
        .unwrap();
        if query {
            assert!(matches!(
                verified,
                VerifiedPqcOperation::LocalQuery(BusFrame::NetworkPosture)
            ));
        } else {
            assert!(matches!(
                verified,
                VerifiedPqcOperation::Publish { local: true, .. }
            ));
        }
    }
    assert_eq!(ingress.decap_count(), 3);
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(LocalPqc::load(&fx.root, &flags).is_err());
    fs::remove_file(&seed).unwrap();
    std::os::unix::fs::symlink(fx.root.join("kem.seed"), &seed).unwrap();
    assert!(LocalPqc::load(&fx.root, &flags).is_err());
}
