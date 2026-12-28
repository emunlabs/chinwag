// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Room discovery v2 against a loopback mock coordinator. No test here uses a real relay: the
//! relay-only test covers discovery, sealing and receiver policy, not relay transit.

#[path = "../../chinwag-swarm/src/room/v2_mock_coordinator.rs"]
mod mock;
use super::*;
use chinwag_cli::bus_pqc_descriptor::build_signed_peer_kem_descriptor_json;
use chinwag_swarm::room::v2::RoomClientV2;
use mock::{MockCoordinator, client_tls};

const RELAY: &str = "https://owned-relay.invalid";

/// The production client, trusting only the synthetic loopback certificate.
pub(in super::super) fn client(selection: &NetworkSelection) -> RoomClientV2 {
    let coordinator = selection.room_pqc().unwrap().coordinator.clone();
    let policy = selection.policy().clone();
    RoomClientV2::with_tls(selection.origin(), coordinator, client_tls(), policy).unwrap()
}

fn coordinator() -> MlDsa65Seed {
    MlDsa65Seed::from_bytes([0x71; 32]).unwrap()
}

fn mock_room(fx: &Fixture, tamper: Option<fn(&mut Value)>) -> MockCoordinator {
    let actors = [fx.rust.verifying_key(), fx.qa.verifying_key()];
    MockCoordinator::start(coordinator(), actors, tamper)
}

fn kid(seed: &MlDsa65Seed) -> [u8; 32] {
    seed.verifying_key().key_id()
}

/// An ingress with its own state, signer and KEM key, and no peer descriptor directory.
fn ingress(fx: &Fixture, root: &Path, signer: &MlDsa65Seed) -> Arc<PqcIngress> {
    let (seed, kem) = (root.join("daemon.seed"), root.join("recipient.seed"));
    signer.write_new_0600_file_nofollow(&seed).unwrap();
    let recipient = MlDsa65Seed::generate().unwrap();
    recipient.write_new_0600_file_nofollow(&kem).unwrap();
    let mut flags = fx.flags("strict-pqc-only");
    flags.insert("--pqc-sign-seed".into(), seed.to_str().unwrap().into());
    flags.insert("--pqc-kem-seed".into(), kem.to_str().unwrap().into());
    Arc::new(load_pqc_ingress(&flags, root).unwrap().unwrap())
}

fn network_flags(fx: &Fixture, origin: &str, peer: EndpointId, peer_key: &str) -> PqcOptions {
    let pin = fx.root.join("coordinator.pub");
    fs::write(&pin, coordinator().verifying_key().to_b64url()).unwrap();
    [
        ("--network-room-origin", origin),
        (ROOM_V2_COORDINATOR_FLAG, pin.to_str().unwrap()),
        (ROOM_V2_PEER_FLAG, peer_key),
        ("--network-peer", &peer.to_string()),
        ("--relay-origin", RELAY),
        ("--expected-relay-origin", RELAY),
        ("--network-configuration", "room-v2-test"),
        ("--network-generation", "1"),
    ]
    .map(|(flag, value)| (flag.to_owned(), value.to_owned()))
    .into()
}

struct Node {
    root: PathBuf,
    secret: SecretKey,
    pqc: Arc<PqcIngress>,
}

fn nodes(fx: &Fixture, other: &Path) -> [Node; 2] {
    [(other, &fx.rust), (fx.root.as_path(), &fx.qa)].map(|(root, signer)| Node {
        root: root.to_owned(),
        secret: load_or_create_daemon_secret(root).unwrap(),
        pqc: ingress(fx, root, signer),
    })
}

fn select(
    fx: &Fixture,
    room: &MockCoordinator,
    me: &Node,
    peer: &Node,
    key: &MlDsa65Seed,
    relay_only: bool,
) -> NetworkSelection {
    let flags = network_flags(
        fx,
        &room.origin,
        peer.secret.public(),
        &hex::encode(kid(key)),
    );
    check_network_flags(&flags, true).unwrap();
    select_network(&flags, relay_only, Some(&me.pqc))
        .unwrap()
        .unwrap()
}

async fn relay_only_room(
    selection: &NetworkSelection,
    node: &Node,
) -> (DaemonRoom, DaemonPeerGate) {
    let gate = selection.pending_gate(node.secret.public()).unwrap();
    let lookup = MemoryLookup::new();
    let endpoint = bind_bus_endpoint(node.secret.clone(), 0, lookup.clone())
        .await
        .unwrap();
    let room = DaemonRoom::new(
        selection,
        node.secret.clone(),
        endpoint,
        gate.clone(),
        vec![],
        lookup,
        Some(&node.pqc),
    );
    (room.unwrap(), gate)
}

fn second_root(fx: &Fixture) -> PathBuf {
    let root = fx.root.join("second");
    fs::create_dir_all(root.join(".chinwag")).unwrap();
    root
}

#[tokio::test]
async fn relay_only_room_caches_kem_and_opens_sealed_frames_without_descriptor_files() {
    let fx = Fixture::new();
    let [a, b] = nodes(&fx, &second_root(&fx));
    let room = mock_room(&fx, None);
    let select_a = select(&fx, &room, &a, &b, &fx.qa, true);
    let select_b = select(&fx, &room, &b, &a, &fx.rust, true);
    let (room_a, gate_a) = relay_only_room(&select_a, &a).await;
    let (room_b, _gate_b) = relay_only_room(&select_b, &b).await;
    let peer = b.secret.public();
    assert_eq!(
        a.pqc.outbound_key(&a.root, peer, unix_now()).err(),
        Some("pqc_peer_kem_missing")
    );
    let mut session_a = room_a.open().await.unwrap();
    let _session_b = room_b.open().await.unwrap();
    room_a.receive(&mut session_a).await.unwrap();

    let address = select_a.current_address(&gate_a).unwrap();
    assert_eq!(
        (address.ip_addrs().count(), address.relay_urls().count()),
        (0, 1)
    );
    let (seed, key) = a
        .pqc
        .outbound_key(&a.root, peer, unix_now())
        .unwrap()
        .unwrap();
    assert!(key == b.pqc.recipient_public_key());
    assert!(!a.root.join(".chinwag/pqc-peer-kems").exists());
    assert!(a.pqc.outbound_key(&a.root, peer, fx.expires).is_err());
    let posture = select_a.posture(&gate_a);
    assert_eq!(posture["room_auth_version"], "v2-mldsa65");
    assert_eq!(
        posture["coordinator_key_id"],
        mock::sha(coordinator().verifying_key().as_bytes())
    );
    assert!(posture["coordinator_pin"].is_null());

    let message = fx.message("in-band key", false, true);
    let frame = BusFrame::Federate { message };
    let wire = pqc_client::seal_frame(&a.root, peer, seed, &key, &frame).unwrap();
    let now = unix_now() * 1_000_000;
    // Relay transit without K2 is accepted only from the selected room peer.
    assert!(b.pqc.open(&wire, true, now).is_err());
    assert!(
        b.pqc
            .open_relayed_from_room_peer(&wire, &kid(&fx.infrajr), now)
            .is_err()
    );
    assert_eq!(b.pqc.decap_count(), 0);
    b.pqc
        .open_relayed_from_room_peer(&wire, &kid(&fx.rust), now)
        .unwrap();
    assert_eq!(b.pqc.decap_count(), 1);
    assert!(
        room.seen()
            .iter()
            .all(|path| path.starts_with("/room/genesis/v2/"))
    );
}

#[tokio::test]
async fn tampered_descriptor_from_coordinator_populates_nothing() {
    let fx = Fixture::new();
    let [a, b] = nodes(&fx, &second_root(&fx));
    let room = mock_room(
        &fx,
        Some(|ad| {
            let kem = ad["pqc_peer_kem_json"]
                .as_str()
                .unwrap()
                .replacen("QA", "QB", 1);
            ad["pqc_peer_kem_json"] = kem.into();
        }),
    );
    let select_a = select(&fx, &room, &a, &b, &fx.qa, true);
    let select_b = select(&fx, &room, &b, &a, &fx.rust, true);
    let (room_a, gate) = relay_only_room(&select_a, &a).await;
    let (room_b, _) = relay_only_room(&select_b, &b).await;
    let mut session = room_a.open().await.unwrap();
    let _session_b = room_b.open().await.unwrap();
    assert!(room_a.receive(&mut session).await.is_err());
    let peer = b.secret.public();
    assert!(gate.check_peer(peer).is_err());
    assert_eq!(
        a.pqc.outbound_key(&a.root, peer, unix_now()).err(),
        Some("pqc_peer_kem_missing")
    );
    assert_eq!(a.pqc.decap_count() + b.pqc.decap_count(), 0);
}

#[test]
fn descriptor_for_wrong_endpoint_epoch_signer_or_revoked_key_is_never_cached() {
    let fx = Fixture::new();
    let now = unix_now();
    let peer = SecretKey::generate().public();
    let pqc = ingress(&fx, &fx.root, &fx.rust);
    let roster = pqc.current_roster(now).unwrap().clone();
    let build = |roster: &VerifiedOfflineRoster, endpoint, seed: &MlDsa65Seed| {
        build_signed_peer_kem_descriptor_json(roster, endpoint, seed, &fx.recipient, now).unwrap()
    };
    let good = build(&roster, peer, &fx.qa);
    let mut next_epoch = roster.clone();
    next_epoch.roster_epoch += 1;
    for bad in [
        build(&roster, SecretKey::generate().public(), &fx.qa),
        build(&next_epoch, peer, &fx.qa),
        build(&roster, peer, &fx.infrajr),
        good.replacen("QA", "RUST", 1),
    ] {
        assert!(
            pqc.verify_and_cache_room_peer_kem(peer, kid(&fx.qa), &bad, now)
                .is_err()
        );
        assert!(pqc.outbound_key(&fx.root, peer, now).is_err());
    }
    // A release-signing key is not a bus peer.
    let release = kid(&fx.infrajr_release);
    assert!(
        pqc.verify_and_cache_room_peer_kem(peer, release, &good, now)
            .is_err()
    );
    pqc.verify_and_cache_room_peer_kem(peer, kid(&fx.qa), &good, now)
        .unwrap();
    assert!(pqc.outbound_key(&fx.root, peer, now).unwrap().is_some());

    // Epoch 2 revokes the peer. Startup and any later update both refuse it.
    let entry = |seat: &str, seed: &MlDsa65Seed| {
        RosterEntryV2::new(
            seat,
            BUS_SIGNING_ROLE,
            1,
            &seed.verifying_key(),
            now - 100,
            fx.expires,
        )
        .unwrap()
    };
    let (_, bytes) = OfflineRosterBundleV2::sign_new(
        &root_signer(),
        2,
        1,
        now - 100,
        fx.expires,
        None,
        None,
        vec![entry("RUST", &fx.rust), entry("QA", &fx.qa)],
        vec![hex::encode(kid(&fx.qa))],
    )
    .unwrap();
    fs::write(fx.root.join("roster.json"), bytes).unwrap();
    let revoked = ingress(&fx, &second_root(&fx), &fx.rust);
    let flags = network_flags(&fx, "https://room.invalid", peer, &hex::encode(kid(&fx.qa)));
    assert_eq!(
        select_network(&flags, true, Some(&revoked)).err(),
        Some("pqc_peer_key_not_enrolled")
    );
    assert_eq!(
        revoked
            .verify_and_cache_room_peer_kem(peer, kid(&fx.qa), &good, now)
            .err(),
        Some("pqc_peer_key_not_enrolled")
    );
}

#[test]
fn strict_policy_refuses_v1_room_flags_before_any_request() {
    let fx = Fixture::new();
    let room = mock_room(&fx, None);
    let peer = SecretKey::generate().public();
    let v2 = network_flags(&fx, &room.origin, peer, &hex::encode(kid(&fx.qa)));
    let mut v1 = v2.clone();
    v1.remove(ROOM_V2_COORDINATOR_FLAG);
    v1.remove(ROOM_V2_PEER_FLAG);
    let mut no_peer_key = v2.clone();
    no_peer_key.remove(ROOM_V2_PEER_FLAG);
    let old_pin = SecretKey::generate().public().to_string();
    v1.insert(ROOM_V1_COORDINATOR_FLAG.into(), old_pin.clone());
    let mut mixed = v2.clone();
    mixed.insert(ROOM_V1_COORDINATOR_FLAG.into(), old_pin);
    for (policy, network, reason) in [
        ("strict-pqc-only", &v1, STRICT_NEEDS_ROOM_V2),
        ("strict-pqc-only", &no_peer_key, STRICT_NEEDS_ROOM_V2),
        (
            "strict-pqc-only",
            &mixed,
            "conflicting_room_coordinator_config",
        ),
        (
            "dual-transition",
            &mixed,
            "conflicting_room_coordinator_config",
        ),
        (
            "dual-transition",
            &no_peer_key,
            "incomplete_network_selection",
        ),
    ] {
        let mut args = vec!["daemon".to_owned()];
        for (flag, value) in fx.flags(policy).iter().chain(network) {
            args.extend([flag.clone(), value.clone()]);
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(run_bus_cli(&args, &mut out, &mut err), 2);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!("chinwag bus: {reason}\n")
        );
    }
    assert!(room.seen().is_empty());
    check_network_flags(&v1, false).unwrap();
    check_network_flags(&v2, false).unwrap();
    assert_eq!(
        select_network(&v2, true, None).err(),
        Some("room_v2_requires_pqc_configuration")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn strict_daemons_pair_through_room_v2_and_deliver_without_descriptor_files() {
    let Some(root) = isolated_root() else {
        return;
    };
    let fx = Fixture::at(root);
    let other = fx.root.with_file_name("repo-a");
    let init = Command::new("/usr/bin/git")
        .args(["init", "-q"])
        .arg(&other)
        .status();
    assert!(init.unwrap().success());
    let [a, b] = nodes(&fx, &other);
    let room = mock_room(&fx, None);
    let select_a = select(&fx, &room, &a, &b, &fx.qa, false);
    let select_b = select(&fx, &room, &b, &a, &fx.rust, false);
    let (stop_a, rx_a) = tokio::sync::oneshot::channel::<()>();
    let (stop_b, rx_b) = tokio::sync::oneshot::channel::<()>();
    let (log_a, log_b) = (SharedOutput::default(), SharedOutput::default());
    // Like real daemons, each gets its own thread. Sharing one would let either side's
    // unoptimized ML-DSA work use up the other's HTTP deadline.
    let spawn =
        |node: &Node, selection, stop: tokio::sync::oneshot::Receiver<()>, log: &SharedOutput| {
            let (root, pqc, mut out) = (node.root.clone(), node.pqc.clone(), log.clone());
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let outcome = runtime.block_on(run_daemon_loop_reexecable(
                    root,
                    0,
                    Some(selection),
                    true,
                    false,
                    &mut out,
                    async {
                        let _ = stop.await;
                    },
                    None,
                    Some(pqc),
                    None,
                ));
                matches!(outcome, DaemonOutcome::Exit(0))
            })
        };
    let daemon_a = spawn(&a, select_a, rx_a, &log_a);
    let daemon_b = spawn(&b, select_b, rx_b, &log_b);
    {
        // Unoptimized ML-DSA makes the two attach sequences slower than the usual limit.
        let ready = tokio::time::timeout(Duration::from_secs(40), async {
            while !(log_a.text().contains("ONLINE") && log_b.text().contains("ONLINE")) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(ready.await.is_ok(), "{} {}", log_a.text(), log_b.text());
        let seed_a = a.root.join("daemon.seed");
        let seed_a = seed_a.to_str().unwrap();
        let seed_b = b.root.join("daemon.seed");
        let seed_b = seed_b.to_str().unwrap();
        struct Dump(&'static str, SharedOutput);
        impl Drop for Dump {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    println!("{} {}", self.0, self.1.text());
                }
            }
        }
        let _dump_a = Dump("DAEMON_A", log_a.clone());
        let _dump_b = Dump("DAEMON_B", log_b.clone());
        let paired = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let sa = cli(&a.root, &["network-status", "--pqc-sign-seed", seed_a]).await;
                let sb = cli(&b.root, &["network-status", "--pqc-sign-seed", seed_b]).await;
                if sa["network"]["binding"]["phase"] == "LIVE_AT_OBSERVATION"
                    && sb["network"]["binding"]["phase"] == "LIVE_AT_OBSERVATION"
                {
                    break sa;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        let status = paired.expect("both daemons must reach LIVE_AT_OBSERVATION via room v2");
        assert_eq!(status["network"]["room_auth_version"], "v2-mldsa65");
        let before = b.pqc.decap_count();
        cli(
            &a.root,
            &[
                "send",
                "--pqc-sign-seed",
                seed_a,
                "--from",
                "RUST#fixture",
                "--message",
                "paired",
            ],
        )
        .await;
        let acked = tokio::time::timeout(Duration::from_secs(25), async {
            while !log_a.text().contains("native_federation_ack") {
                if log_a.text().contains("native_federation_unknown") {
                    panic!("federation failed: {}", log_a.text());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        assert!(
            acked.is_ok(),
            "missing native_federation_ack: {}",
            log_a.text()
        );
        assert_eq!(b.pqc.decap_count(), before + 1);
        assert_eq!(fx.journal_rows(), 1);
        for node in [&a, &b] {
            assert!(!node.root.join(".chinwag/pqc-peer-kems").exists());
        }
        stop_a.send(()).unwrap();
        stop_b.send(()).unwrap();
    }
    assert!(daemon_a.join().unwrap() && daemon_b.join().unwrap());
    assert!(
        room.seen()
            .iter()
            .all(|path| path.starts_with("/room/genesis/v2/"))
    );
}

#[test]
fn pqc_dial_address_filter_retains_pinned_relay_fallback_for_room_v2_only() {
    let peer = SecretKey::generate().public();
    let ip: SocketAddr = ([198, 51, 100, 25], 44391).into();
    let relay: iroh::RelayUrl = RELAY.parse().unwrap();

    // Default-mode room v2: keep both signed direct IPs and pinned blind relay URL
    // so iroh can prefer direct P2P and fall back to relay across NATs/firewalls.
    let mut room_v2_default = EndpointAddr::from_parts(
        peer,
        [TransportAddr::Ip(ip), TransportAddr::Relay(relay.clone())],
    );
    filter_pqc_dial_addrs(&mut room_v2_default, true);
    assert_eq!(room_v2_default.ip_addrs().count(), 1);
    assert_eq!(room_v2_default.relay_urls().count(), 1);

    // Relay-only room v2: keep the pinned relay URL.
    let mut room_v2_relay_only =
        EndpointAddr::from_parts(peer, [TransportAddr::Relay(relay.clone())]);
    filter_pqc_dial_addrs(&mut room_v2_relay_only, true);
    assert_eq!(room_v2_relay_only.ip_addrs().count(), 0);
    assert_eq!(room_v2_relay_only.relay_urls().count(), 1);

    // Outside room v2: strip relay unconditionally (fail closed if relay-only).
    let mut non_room_v2 = EndpointAddr::from_parts(
        peer,
        [TransportAddr::Ip(ip), TransportAddr::Relay(relay.clone())],
    );
    filter_pqc_dial_addrs(&mut non_room_v2, false);
    assert_eq!(non_room_v2.ip_addrs().count(), 1);
    assert_eq!(non_room_v2.relay_urls().count(), 0);

    let mut non_room_v2_relay_only = EndpointAddr::from_parts(peer, [TransportAddr::Relay(relay)]);
    filter_pqc_dial_addrs(&mut non_room_v2_relay_only, false);
    assert!(non_room_v2_relay_only.addrs.is_empty());
}

#[test]
fn pqc_path_transition_policy_allows_room_v2_migration_and_blocks_non_v2_downgrade() {
    // Unchanged transport is always allowed.
    assert!(pqc_path_transition_allowed(false, false, false));
    assert!(pqc_path_transition_allowed(true, true, false));
    assert!(pqc_path_transition_allowed(false, false, true));
    assert!(pqc_path_transition_allowed(true, true, true));

    // Upgrading relay -> direct after relay admission is strictly stronger (both v2 and K2/v1).
    assert!(pqc_path_transition_allowed(true, false, true));
    assert!(pqc_path_transition_allowed(true, false, false));

    // Migrating direct -> pinned-relay is permitted ONLY for an admitted Room v2 peer
    // when K2 is not pinned; outside Room v2 or when K2 is pinned it fails closed.
    assert!(pqc_path_transition_allowed(false, true, true));
    assert!(!pqc_path_transition_allowed(false, true, false));
}

#[test]
fn room_v2_in_band_kem_overrides_stale_default_dir_unless_explicit_override_flag_set() {
    let fx = Fixture::new();
    let now = unix_now();
    let peer = SecretKey::generate().public();
    let pqc = ingress(&fx, &fx.root, &fx.rust);
    let roster = pqc.current_roster(now).unwrap().clone();

    // Plant a stale / corrupted descriptor in the legacy default `.chinwag/pqc-peer-kems` dir
    // (simulating an installation upgraded from manual pairing).
    let default_dir = fx.root.join(".chinwag/pqc-peer-kems");
    fs::create_dir_all(&default_dir).unwrap();
    fs::write(
        default_dir.join(format!("{peer}.json")),
        b"{not-valid-stale-descriptor",
    )
    .unwrap();

    // Without Room v2 cache, the corrupt default-dir file fails closed.
    assert!(pqc.outbound_key(&fx.root, peer, now).is_err());

    // Once Room v2 verifies and caches the peer's fresh in-band KEM descriptor,
    // automatic discovery wins over the stale default directory (no `--pqc-peer-kem-dir`).
    let fresh_desc =
        build_signed_peer_kem_descriptor_json(&roster, peer, &fx.qa, &fx.recipient, now).unwrap();
    pqc.verify_and_cache_room_peer_kem(peer, kid(&fx.qa), &fresh_desc, now)
        .unwrap();
    let (_, key) = pqc.outbound_key(&fx.root, peer, now).unwrap().unwrap();
    assert!(key == fx.recipient);
    drop(pqc);

    // When an operator explicitly supplies `--pqc-peer-kem-dir`, the explicit directory
    // takes precedence over the Room v2 in-band cache (and invalid files fail closed).
    let override_dir = fx.root.join("explicit-kem-override");
    fs::create_dir_all(&override_dir).unwrap();
    fs::set_permissions(
        &override_dir,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let override_kem = ingress(&fx, &second_root(&fx), &fx.qa).recipient_public_key();
    let override_desc =
        build_signed_peer_kem_descriptor_json(&roster, peer, &fx.qa, &override_kem, now).unwrap();
    let override_file = override_dir.join(format!("{peer}.json"));
    fs::write(&override_file, override_desc).unwrap();
    fs::set_permissions(
        &override_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let (seed, kem) = (
        fx.root.join("override-daemon.seed"),
        fx.root.join("override-recipient.seed"),
    );
    fx.rust.write_new_0600_file_nofollow(&seed).unwrap();
    MlDsa65Seed::generate()
        .unwrap()
        .write_new_0600_file_nofollow(&kem)
        .unwrap();
    let mut flags = fx.flags("strict-pqc-only");
    flags.insert("--pqc-sign-seed".into(), seed.to_str().unwrap().into());
    flags.insert("--pqc-kem-seed".into(), kem.to_str().unwrap().into());
    flags.insert(
        "--pqc-peer-kem-dir".into(),
        override_dir.to_str().unwrap().into(),
    );
    let pqc_override = load_pqc_ingress(&flags, &fx.root).unwrap().unwrap();
    pqc_override
        .verify_and_cache_room_peer_kem(peer, kid(&fx.qa), &fresh_desc, now)
        .unwrap();
    let (_, selected) = pqc_override
        .outbound_key(&fx.root, peer, now)
        .unwrap()
        .unwrap();
    assert!(selected == override_kem);
}

#[test]
fn open_relayed_from_room_peer_still_requires_k2_when_pinned() {
    let fx = Fixture::new();
    let relay_k2 = MlDsa65Seed::from_bytes([0x63; 32]).unwrap();
    let k2_path = fx.root.join("room-v2-relay-k2.pub");
    fs::write(&k2_path, relay_k2.verifying_key().to_b64url() + "\n").unwrap();

    let (seed, kem) = (
        fx.root.join("k2-daemon.seed"),
        fx.root.join("k2-recipient.seed"),
    );
    fx.qa.write_new_0600_file_nofollow(&seed).unwrap();
    let recip_seed = MlDsa65Seed::generate().unwrap();
    recip_seed.write_new_0600_file_nofollow(&kem).unwrap();

    let mut flags = fx.flags("strict-pqc-only");
    flags.insert("--pqc-sign-seed".into(), seed.to_str().unwrap().into());
    flags.insert("--pqc-kem-seed".into(), kem.to_str().unwrap().into());
    flags.insert(PQC_RELAY_K2_FLAG.into(), k2_path.to_str().unwrap().into());
    let receiver = load_pqc_ingress(&flags, &fx.root).unwrap().unwrap();
    assert!(receiver.relay_k2_pinned());

    let now = unix_now() * 1_000_000;
    let frame = BusFrame::Federate {
        message: fx.message("k2-pinned room relay", false, true),
    };
    let k1_only_wire = pqc_client::seal_frame(
        &fx.root,
        SecretKey::generate().public(),
        &fx.rust,
        &receiver.recipient_public_key(),
        &frame,
    )
    .unwrap();

    // K1-only frame from the admitted Room v2 peer MUST fail closed with 0 decapsulations
    // when `--pqc-relay-k2-pub` is pinned.
    assert!(
        receiver
            .open_relayed_from_room_peer(&k1_only_wire, &kid(&fx.rust), now)
            .is_err()
    );
    assert_eq!(receiver.decap_count(), 0);

    // Frame countersigned with the pinned K2 relay key opens cleanly.
    let mut origins = OriginKeyRingV3::new();
    origins.enroll(fx.rust.verifying_key());
    let operation = ActiveOperationKind::ReviewHandoff;
    let envelope =
        FramedOperationEnvelopeV3::new(operation, "#eng", "k2-relayed", vec![7]).unwrap();
    let recip_pk = receiver.recipient_public_key();
    let mut params = fx.params(operation, &fx.rust, 11);
    params.recipient_kem_pk = &recip_pk;
    params.relay_k2 = Some((&origins, &relay_k2));
    let k2_wire = seal_pqc_v3_wire(&envelope, &params).unwrap();
    receiver
        .open_relayed_from_room_peer(&k2_wire, &kid(&fx.rust), now)
        .unwrap();
    assert_eq!(receiver.decap_count(), 1);
}
