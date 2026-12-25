// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! `BLIND_PQC_V3_ALPN` against the real daemon accept loop over loopback `iroh` QUIC.
//!
//! These use fixture keys and temporary repositories. They do not cover a relay path, a networked
//! peer, or any installed daemon.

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
    _temp: tempfile::TempDir,
    root: PathBuf,
    template: BusMessage,
    ed25519: SecretKey,
    rust: MlDsa65Seed,
    qa: MlDsa65Seed,
    recipient: KemPublicKey,
    expires: u64,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let template = super::tests::native_publication_fixture(&root);
        let ed25519 = actor_signing_secret_at("RUST", &root.join("fixture-signing")).unwrap();
        let rust = MlDsa65Seed::from_bytes([0x41; 32]).unwrap();
        let qa = MlDsa65Seed::from_bytes([0x42; 32]).unwrap();

        let now = unix_now();
        let (issued, expires) = (now - 100, now + 3_600);
        let signer =
            SlhDsa192sSigningKey::kat_keygen_internal(&[0x11; 24], &[0x22; 24], &[0x33; 24])
                .unwrap();
        let entry = |seat: &str, seed: &MlDsa65Seed| {
            RosterEntryV2::new(
                seat,
                BUS_SIGNING_ROLE,
                1,
                &seed.verifying_key(),
                issued,
                expires,
            )
            .unwrap()
        };
        let (_, roster) = OfflineRosterBundleV2::sign_new(
            &signer,
            1,
            1,
            issued,
            expires,
            None,
            None,
            vec![entry("RUST", &rust), entry("QA", &qa)],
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
            _temp: temp,
            root,
            template,
            ed25519,
            rust,
            qa,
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

    fn message(&self, body: &str, ed25519: bool, v4: bool) -> BusMessage {
        let mut message = self.template.clone();
        message.sender = "RUST#5b7a79c5635207d8287ece79686f4ec2".into();
        message.to = None;
        message.ts_unix = unix_now();
        message.body = body.into();
        message.pubkey_ed25519 = None;
        message.signature_ed25519 = None;
        message.digest_sha256 = compute_message_digest(
            message.ts_unix,
            &message.room,
            &message.sender,
            &message.sender_endpoint_id,
            None,
            message.task_id.as_deref(),
            &message.body,
        );
        message.id = format!("bus-{}-{}", message.ts_unix, &message.digest_sha256[..8]);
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
        let pqc = Arc::new(load_pqc_ingress(&self.flags(policy)).unwrap().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let mut output = Vec::new();
        let daemon = run_daemon_loop_reexecable(
            self.root.clone(),
            0,
            None,
            true,
            false,
            &mut output,
            async {
                let _ = stopped.await;
            },
            None,
            Some(pqc.clone()),
        );
        let client = async {
            let state = wait_for_owned_daemon(&self.root).await.unwrap();
            exercise(state, pqc).await;
            let _ = stop.send(());
        };
        let (outcome, ()) = tokio::join!(daemon, client);
        assert!(matches!(outcome, DaemonOutcome::Exit(0)));
        assert!(String::from_utf8(output).unwrap().contains(policy));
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
        load_pqc_ingress(&flags).map(|pqc| pqc.is_some())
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
