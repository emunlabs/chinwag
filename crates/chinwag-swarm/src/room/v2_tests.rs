#[path = "v2_mock_coordinator.rs"]
mod mock;
use super::*;
use crate::room_binding::{DaemonPairConfig, RoomPqcConfig};
use chinwag_pqc::mldsa::MlDsa65Seed;
use mock::{MockCoordinator, client_tls};
use std::sync::atomic::{AtomicUsize, Ordering};

const KEM: &str = r#"{"schema":"chinwag.pqc-peer-kem.v1","fixture":true}"#;

fn seed(byte: u8) -> MlDsa65Seed {
    MlDsa65Seed::from_bytes([byte; 32]).unwrap()
}

fn policy() -> Arc<RelayPolicy> {
    let relay = Some("https://owned-relay.invalid");
    Arc::new(RelayPolicy::from_local_manifest(relay, relay).unwrap())
}

struct Side {
    seed: MlDsa65Seed,
    endpoint: EndpointId,
    gate: DaemonPeerGate,
    book: MemoryLookup,
    client: RoomClientV2,
}
impl Side {
    fn identity(&self) -> DaemonRoomIdentityV2<'_> {
        DaemonRoomIdentityV2::new(&self.seed, self.endpoint)
    }
    async fn open(&self) -> Result<RoomSessionV2, Error> {
        self.client
            .open_daemon(
                &self.identity(),
                self.gate.clone(),
                &[],
                KEM,
                self.book.clone(),
            )
            .await
    }
}

fn pair(room: &MockCoordinator, coordinator: u8) -> [Side; 2] {
    let ids = [1, 2].map(|byte| iroh::SecretKey::from_bytes(&[byte; 32]).public());
    [(0, 1), (1, 0)].map(|(me, other)| {
        let keys = RoomPqcConfig {
            coordinator: seed(coordinator).verifying_key(),
            local: seed(11 + me as u8).verifying_key(),
            peer: seed(11 + other as u8).verifying_key(),
        };
        let config = DaemonPairConfig::try_new_v2(
            "v2-test".into(),
            1,
            ids[me],
            ids[other],
            keys.clone(),
            policy(),
        )
        .unwrap();
        Side {
            seed: seed(11 + me as u8),
            endpoint: ids[me],
            gate: DaemonPeerGate::pending(config),
            book: MemoryLookup::new(),
            client: RoomClientV2::with_tls(&room.origin, keys.coordinator, client_tls(), policy())
                .unwrap(),
        }
    })
}

fn room(tamper: Option<fn(&mut serde_json::Value)>) -> MockCoordinator {
    MockCoordinator::start(seed(9), [11, 12].map(|b| seed(b).verifying_key()), tamper)
}

#[tokio::test]
async fn relay_only_pair_validates_kem_before_admission_then_renews_and_reconnects() {
    let room = room(None);
    let [a, b] = pair(&room, 9);
    let mut sa = a.open().await.unwrap();
    let mut sb = b.open().await.unwrap();
    assert!(a.gate.current_peer().is_err());
    let calls = AtomicUsize::new(0);
    let accept = |peer: EndpointId, kem: &str, _: u64| {
        // Nothing has reached the address book when the validator runs for the first time.
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            assert!(a.book.get_endpoint_info(peer).is_none());
        }
        assert_eq!((peer, kem), (b.endpoint, KEM));
        Ok(())
    };
    let peer = sa.receive_daemon_peer_v2(&accept).await.unwrap();
    assert_eq!(peer.pqc_peer_kem_json(), Some(KEM));
    let address = peer.revalidate_for(b.endpoint).unwrap();
    assert_eq!(address.ip_addrs().count(), 0);
    assert_eq!(address.relay_urls().count(), 1);
    assert!(a.book.get_endpoint_info(b.endpoint).is_some());

    b.client
        .renew_daemon_presence(&b.identity(), &mut sb, KEM)
        .await
        .unwrap();
    let peer = sa.receive_daemon_peer_v2(&accept).await.unwrap();
    assert!(peer.advances_peer_revision());
    assert_eq!(peer.peer_advertisement().revision, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    sa.close_for_reconnect().await;
    assert!(a.gate.check_peer(b.endpoint).is_err());
    let mut sa = a
        .client
        .reconnect_daemon(&a.identity(), a.gate.clone(), &[], KEM, a.book.clone())
        .await
        .unwrap();
    // The same unexpired record may return after a reconnect, and is validated again.
    sa.receive_daemon_peer_v2(&accept).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(
        room.seen()
            .iter()
            .all(|path| path.starts_with("/room/genesis/v2/"))
    );
}

#[tokio::test]
async fn coordinator_tampering_never_reaches_the_validator_or_gate() {
    let tampers: [fn(&mut serde_json::Value); 3] = [
        |ad| ad["pqc_peer_kem_json"] = KEM.replace("true", "null").into(),
        |ad| ad["node_id"] = "ab".repeat(32).into(),
        |ad| ad["direct_addresses"] = serde_json::json!(["192.0.2.1:9"]),
    ];
    for tamper in tampers {
        let room = room(Some(tamper));
        let [a, b] = pair(&room, 9);
        let mut sa = a.open().await.unwrap();
        let _sb = b.open().await.unwrap();
        let refused = sa
            .receive_daemon_peer_v2(&|_, _, _| panic!("validator must not run"))
            .await;
        assert!(matches!(
            refused.err(),
            Some(Error::DaemonBinding(BindingError::Receipt))
        ));
        assert!(a.gate.check_peer(b.endpoint).is_err());
        assert!(a.book.get_endpoint_info(b.endpoint).is_none());
    }
}

#[tokio::test]
async fn refused_descriptor_and_wrong_coordinator_admit_nothing() {
    let honest = room(None);
    let [a, b] = pair(&honest, 9);
    let mut sa = a.open().await.unwrap();
    let _sb = b.open().await.unwrap();
    let refused = sa
        .receive_daemon_peer_v2(&|_, _, _| Err("pqc_peer_kem_refused"))
        .await;
    assert!(matches!(
        refused.err(),
        Some(Error::DaemonBinding(BindingError::PeerKem(
            "pqc_peer_kem_refused"
        )))
    ));
    assert!(a.gate.check_peer(b.endpoint).is_err());
    assert!(a.book.get_endpoint_info(b.endpoint).is_none());

    // The receipt comes from a coordinator other than the pinned one.
    let [a, _] = pair(&honest, 10);
    assert!(matches!(
        a.open().await.err(),
        Some(Error::Wire(room_wire::Error::Pin))
    ));
    assert!(a.gate.current_peer().is_err());
}
