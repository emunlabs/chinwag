use super::*;
use chinwag_pqc::mldsa::{ML_DSA_65_SIG_B64URL_LEN, MlDsa65Seed};

const NOW: u64 = 1_798_430_500;
const KEM: &str = r#"{"schema":"chinwag.pqc-peer-kem.v1"}"#;

fn seed(byte: u8) -> MlDsa65Seed {
    MlDsa65Seed::from_bytes([byte; 32]).unwrap()
}
fn relay() -> RelayPolicy {
    let origin = Some("https://owned-relay.invalid");
    RelayPolicy::from_local_manifest(origin, origin).unwrap()
}
fn endpoint() -> EndpointId {
    iroh::SecretKey::from_bytes(&[3; 32]).public()
}
fn challenge(actor: &MlDsa65Seed, operation: &str) -> ChallengeV2 {
    ChallengeV2 {
        v: 2,
        room: "genesis".into(),
        actor_id: room_key_id(&actor.verifying_key()),
        operation: operation.into(),
        session_id: "11".repeat(32),
        nonce: "22".repeat(32),
        expiry_unix: NOW + 60,
    }
}
fn signed(actor: &MlDsa65Seed, addresses: &[&str]) -> Result<AdvertisementV2, Error> {
    let addresses: Vec<_> = addresses.iter().map(|a| a.parse().unwrap()).collect();
    let identity = DaemonRoomIdentityV2::new(actor, endpoint());
    let ch = challenge(actor, "advertise");
    sign_advertisement(&identity, &ch, 1, &addresses, KEM, NOW, &relay())
}

#[test]
fn preimages_match_the_specification_byte_for_byte() {
    let (actor, coordinator) = (seed(1), seed(2));
    let id = hex::encode(Sha256::digest(actor.verifying_key().as_bytes()));
    let (session, nonce) = ("11".repeat(32), "22".repeat(32));
    // The wire ID is the plain hash, not the domain-separated roster key ID.
    assert_ne!(id, hex::encode(actor.verifying_key().key_id()));
    let ch = challenge(&actor, "attach");
    let headers = auth_headers(&DaemonRoomIdentityV2::new(&actor, endpoint()), &ch).unwrap();
    let auth = format!(
        "chinwag-do-auth/v2\nroom=genesis\nactor={id}\noperation=attach\nsession={session}\nnonce={nonce}\nexpiry=1798430560\n"
    );
    assert_eq!(headers.len(), 7);
    assert_eq!(headers[6].1.len(), ML_DSA_65_SIG_B64URL_LEN);
    verify(&actor.verifying_key(), &auth, &headers[6].1).unwrap();
    let v1 = auth.replace("auth/v2", "auth/v1");
    assert!(verify(&actor.verifying_key(), &v1, &headers[6].1).is_err());

    let kem = hex::encode(Sha256::digest(KEM.as_bytes()));
    let node = endpoint().to_string();
    let common = format!(
        "v=2\nroom=genesis\nactor={id}\nsession={session}\nnonce={nonce}\nrevision=1\nexpiry=1798430560\n"
    );
    for (addresses, lines) in [
        (vec![], "addresses_count=0\n"),
        (
            vec!["192.0.2.1:9", "[2001:db8::1]:443"],
            "addresses_count=2\naddr=192.0.2.1:9\naddr=[2001:db8::1]:443\n",
        ),
    ] {
        let wire = signed(&actor, &addresses).unwrap();
        let expected = format!(
            "chinwag-room-peer/v2\n{common}node_id={node}\n{lines}pqc_peer_kem_sha256={kem}\n"
        );
        assert_eq!(advertisement_preimage(&wire, &relay()).unwrap().0, expected);
        let receipt = receipt_for_test(&coordinator, &wire, &relay());
        let hash = hex::encode(Sha256::digest(expected.as_bytes()));
        let coordinator_id = room_key_id(&coordinator.verifying_key());
        assert_eq!(
            receipt_preimage(&receipt),
            format!(
                "chinwag-peer-stored/v2\n{common}advertisement_sha256={hash}\ncoordinator_key_id={coordinator_id}\n"
            )
        );
        verify_receipt(&receipt, &coordinator.verifying_key(), &wire, &relay()).unwrap();
    }
}

#[test]
fn tampered_stale_misbound_and_oversized_records_are_refused() {
    let (actor, coordinator) = (seed(1), seed(2));
    let key = actor.verifying_key();
    let good = signed(&actor, &[]).unwrap();
    let check =
        |wire: &AdvertisementV2| verify_advertisement(wire, &key, endpoint(), NOW, &relay());
    assert!(check(&good).unwrap().is_empty());
    let edits: [fn(&mut AdvertisementV2); 9] = [
        |w| w.v = 1,
        |w| w.revision = 2,
        |w| w.expiry_unix += 1,
        |w| w.session_id = "33".repeat(32),
        |w| w.node_id = "ab".repeat(32),
        |w| w.pqc_peer_kem_json.push(' '),
        |w| {
            w.pqc_peer_kem_json = format!("{{\"k\":\"{}\"}}", "a".repeat(MAX_V2_PQC_PEER_KEM_BYTES))
        },
        |w| w.direct_addresses = vec!["192.0.2.1:9".into(); 2],
        |w| {
            let first = if w.signature_mldsa65_b64u.starts_with('A') {
                "B"
            } else {
                "A"
            };
            w.signature_mldsa65_b64u.replace_range(..1, first);
        },
    ];
    for (index, edit) in edits.into_iter().enumerate() {
        let mut wire = good.clone();
        edit(&mut wire);
        assert!(check(&wire).is_err(), "edit {index}");
    }
    for now in [NOW + 60, NOW - 61] {
        let stale = verify_advertisement(&good, &key, endpoint(), now, &relay());
        assert!(matches!(stale, Err(Error::Expired)));
    }
    let other = seed(4).verifying_key();
    assert!(verify_advertisement(&good, &other, endpoint(), NOW, &relay()).is_err());
    // Empty addresses need a configured relay, and nine is over the limit.
    assert!(verify_advertisement(&good, &key, endpoint(), NOW, &RelayPolicy::Disabled).is_err());
    assert!(signed(&actor, &["192.0.2.1:9"; 9]).is_err());

    let receipt = receipt_for_test(&coordinator, &good, &relay());
    let pin = coordinator.verifying_key();
    assert!(verify_receipt(&receipt, &other, &good, &relay()).is_err());
    let second = signed(&actor, &["192.0.2.1:9"]).unwrap();
    assert!(verify_receipt(&receipt, &pin, &second, &relay()).is_err());
    let mut unknown = serde_json::to_value(&good).unwrap();
    unknown["extra"] = 1.into();
    assert!(serde_json::from_value::<AdvertisementV2>(unknown).is_err());

    let ch = challenge(&actor, "advertise");
    let session = Some(ch.session_id.as_str());
    validate_challenge(&ch, &key, "advertise", session, NOW).unwrap();
    assert!(validate_challenge(&ch, &key, "advertise", None, NOW).is_err());
    assert!(validate_challenge(&ch, &key, "attach", None, NOW).is_err());
    assert!(validate_challenge(&ch, &other, "advertise", session, NOW).is_err());
}
