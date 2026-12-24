//! Synthetic keys exist only in this integration test. Never trust these pins.
use chinwag_audit::{
    Finding,
    authority::{Bundle, Challenge, Policy, Receipt, audit},
    protocol::{Authorization, Package, Request, Signed, hash, wire},
};
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, pkcs8::EncodePublicKey};
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

type Key = SigningKey<MlDsa65>;
fn public(key: &Key) -> Vec<u8> {
    key.verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn sign<T: Serialize>(key: &Key, data: T) -> Signed<T> {
    let signature: Signature<MlDsa65> = key.sign(&wire(&data).unwrap());
    Signed {
        data,
        signature: hex::encode(signature.encode()),
    }
}

fn digest(x: &impl Serialize) -> String {
    hash(&wire(x).unwrap())
}

struct Fixture {
    dir: PathBuf,
    device: Key,
    builder: Key,
    old: Key,
    new: Key,
    root: Key,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

impl Fixture {
    fn setup() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "authority-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let key = |tag: u8| Key::from_seed(&[tag; 32].into());
        let f = Self {
            dir,
            device: key(1),
            builder: key(2),
            old: key(3),
            new: key(4),
            root: key(5),
        };
        fs::write(f.dir.join("target"), "unit-a").unwrap();
        for (role, key) in [
            ("device", &f.device),
            ("builder", &f.builder),
            ("approver", &f.old),
            ("successor", &f.new),
            ("authority", &f.root),
        ] {
            fs::write(f.dir.join(format!("{role}.pub")), public(key)).unwrap();
        }
        f
    }

    fn bundle(&self, issuer: &Key, epoch: u64, decision: &str) -> Bundle {
        let target = "unit-a".to_owned();
        let device_sha256 = hash(&public(&self.device));
        let challenge = sign(
            &self.device,
            Challenge {
                domain: "chinwag.challenge.v1".into(),
                target: target.clone(),
                device_sha256: device_sha256.clone(),
                nonce: format!("{epoch:032x}"),
                floor: 1,
                issued: 100,
            },
        );
        let policy = sign(
            &self.root,
            Policy {
                domain: "chinwag.policy.v1".into(),
                challenge_sha256: digest(&challenge),
                target: target.clone(),
                device_sha256,
                epoch,
                issuer_sha256: hash(&public(if epoch == 1 { &self.old } else { &self.new })),
                issued: 110,
                expires: 400,
            },
        );
        let package = sign(
            &self.builder,
            Package {
                action: "LIGHT 1".into(),
            },
        );
        let successor = issuer.verifying_key() == self.new.verifying_key();
        let authorization = sign(
            issuer,
            Authorization {
                output: if successor {
                    format!("approve-v2-{}", digest(&policy))
                } else {
                    format!("approve-offline-v2-{}", hash(&public(&self.device)))
                },
                target,
                id: "bb".repeat(16),
                issued: if successor { policy.data.issued } else { 99 },
                expires: 500,
                package_sha256: digest(&package),
            },
        );
        let request = Request {
            package,
            authorization,
        };
        let receipt = sign(
            &self.device,
            Receipt {
                domain: "chinwag.receipt.v1".into(),
                policy_sha256: digest(&policy),
                request_sha256: digest(&request),
                recorded: 110,
                decision: decision.into(),
            },
        );
        Bundle {
            challenge,
            policy,
            request,
            receipt,
        }
    }

    fn file(&self, name: &str, bundle: &Bundle) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, wire(bundle).unwrap()).unwrap();
        path
    }

    fn check(&self, files: &[&Path], expected: Finding) {
        let result = audit(&self.dir, files);
        assert_eq!(result.finding(), expected);
        assert_eq!(result.json()["physical_outcome"], "UNKNOWN");
        for key in [
            "retry_allowed",
            "freshness_asserted",
            "current_permission_asserted",
        ] {
            assert_eq!(result.json()[key], false);
        }
        let valid = expected != Finding::Invalid;
        assert_eq!(result.provenance_verified(), valid);
        assert_eq!(result.json().get("reports").is_some(), valid);
        let success = matches!(
            expected,
            Finding::Refused | Finding::Consumed | Finding::Simulated
        );
        assert_eq!(result.inventory_sha256().is_some(), success);
        assert_eq!(result.exit_code(), if success { 0 } else { 4 });
    }
}

#[test]
fn cli_verifies_a_refusal_and_preserves_prior_consumption() {
    let f = Fixture::setup();
    let refused = f.file("no", &f.bundle(&f.old, 2, "REFUSED REVOKED"));
    let replay = f.file("used", &f.bundle(&f.old, 1, "REPLAY"));
    f.check(&[&refused], Finding::Refused);
    f.check(&[&refused, &replay], Finding::Consumed);
    let result = audit(&f.dir, &[&refused, &replay]);
    let copies = audit(&f.dir, &[&replay, &refused, &replay]);
    assert_eq!(result.inventory_sha256(), copies.inventory_sha256());
    assert_ne!(
        result.inventory_sha256(),
        audit(&f.dir, &[&refused]).inventory_sha256()
    );
    assert_eq!(copies.json()["reports"]["duplicates"], 1);
    assert_eq!(copies.json()["reports"]["refused_revoked"], 1);
    assert_eq!(
        copies.json()["evidence_inventory"]["issuer_sha256"],
        hash(&public(&f.old))
    );
    let output = Command::new(env!("CARGO_BIN_EXE_chinwag-audit"))
        .arg("--authority")
        .arg(&f.dir)
        .arg(&refused)
        .arg(&replay)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, format!("{}\n", result.json()).as_bytes());
}

#[test]
fn outcome_requires_consistent_authority_and_action() {
    let f = Fixture::setup();
    for (issuer, epoch, decision, expected) in [
        (&f.old, 1, "SIMULATED LIGHT 1", Finding::Simulated),
        (&f.old, 1, "REFUSED REVOKED", Finding::Invalid),
        (&f.old, 2, "SIMULATED LIGHT 1", Finding::Invalid),
        (&f.old, 2, "REPLAY", Finding::Invalid),
        (&f.new, 1, "SIMULATED LIGHT 1", Finding::Invalid),
        (&f.new, 2, "SIMULATED LIGHT 2", Finding::Invalid),
        (&f.new, 2, "REFUSED REVOKED", Finding::Invalid),
        (&f.new, 2, "REPLAY", Finding::Consumed),
        (&f.new, 2, "HELD UNKNOWN", Finding::Held),
        (&f.new, 2, "UNKNOWN", Finding::Invalid),
        (&f.new, 3, "SIMULATED LIGHT 1", Finding::Invalid),
        (&f.root, 2, "REFUSED REVOKED", Finding::Invalid),
    ] {
        let b = f.bundle(issuer, epoch, decision);
        f.check(&[&f.file("evidence", &b)], expected);
    }
}

#[test]
fn duplicates_conflicts_and_holds_are_distinct() {
    let f = Fixture::setup();
    let mut b = f.bundle(&f.new, 2, "SIMULATED LIGHT 1");
    let first = f.file("first", &b);
    let replay = f.file("replay", &f.bundle(&f.new, 2, "REPLAY"));
    f.check(&[&first, &first, &replay], Finding::Simulated);
    let held = f.file("held", &f.bundle(&f.new, 2, "HELD UNKNOWN"));
    f.check(&[&first, &held], Finding::Held);
    b.receipt.data.recorded += 1;
    b.receipt = sign(&f.device, b.receipt.data);
    let second = f.file("second", &b);
    f.check(&[&second, &first, &held], Finding::Conflict);
    let old = f.file("old", &f.bundle(&f.old, 2, "REFUSED REVOKED"));
    f.check(&[&first, &old], Finding::Invalid);
}

// Re-sign a deliberately inconsistent statement and all outer links, so
// semantic checks must reject it even when every signature is valid.
#[test]
fn signed_semantic_contradictions_are_invalid() {
    let f = Fixture::setup();
    let controls: &[fn(&mut Bundle)] = &[
        |b| b.challenge.data.floor = 3,
        |b| b.challenge.data.domain.push('x'),
        |b| b.challenge.data.nonce = "FF".repeat(16),
        |b| b.challenge.data.target = "unit-b".into(),
        |b| b.challenge.data.device_sha256 = "00".repeat(32),
        |b| b.policy.data.issued = 99,
        |b| b.policy.data.expires = 401,
        |b| b.policy.data.issuer_sha256 = "00".repeat(32),
        |b| b.policy.data.domain.push('x'),
        |b| b.policy.data.target = "unit-b".into(),
        |b| b.policy.data.device_sha256 = "00".repeat(32),
        |b| b.receipt.data.recorded = 109,
        |b| b.receipt.data.recorded = 400,
        |b| b.receipt.data.domain.push('x'),
        |b| b.request.authorization.data.output = "approve-pico".into(),
        |b| b.request.authorization.data.output = format!("approve-v2-{}", digest(&b.policy)),
        |b| b.request.authorization.data.id = "AA".repeat(16),
        |b| b.request.authorization.data.target = "unit-b".into(),
        |b| b.request.authorization.data.package_sha256 = "00".repeat(32),
        |b| b.request.authorization.data.expires = 110,
        |b| b.request.authorization.data.issued = 111,
        |b| b.request.authorization.data.expires = 700,
    ];
    for change in controls {
        let mut b = f.bundle(&f.old, 2, "REFUSED REVOKED");
        change(&mut b);
        b.challenge = sign(&f.device, b.challenge.data);
        b.policy.data.challenge_sha256 = digest(&b.challenge);
        b.policy = sign(&f.root, b.policy.data);
        b.request.authorization = sign(&f.old, b.request.authorization.data);
        b.receipt.data.request_sha256 = digest(&b.request);
        b.receipt.data.policy_sha256 = digest(&b.policy);
        b.receipt = sign(&f.device, b.receipt.data);
        f.check(&[&f.file("inconsistent", &b)], Finding::Invalid);
    }
}

#[test]
fn signed_documents_cannot_be_substituted_or_reformatted() {
    let f = Fixture::setup();
    let mut b = f.bundle(&f.old, 2, "REFUSED REVOKED");
    let valid = f.file("valid", &b);
    let invalid = |b: &Bundle| f.check(&[&valid, &f.file("other", b)], Finding::Invalid);
    let raw = wire(&b).unwrap();
    b.challenge.data.nonce = "cc".repeat(16);
    b.challenge = sign(&f.device, b.challenge.data);
    invalid(&b);
    b = serde_json::from_slice(&raw).unwrap();
    b.policy.data.expires -= 1;
    b.policy = sign(&f.root, b.policy.data);
    invalid(&b);
    b = serde_json::from_slice(&raw).unwrap();
    b.receipt.data.request_sha256 = "00".repeat(32);
    b.receipt = sign(&f.device, b.receipt.data);
    invalid(&b);
    b = serde_json::from_slice(&raw).unwrap();
    b.policy = sign(&f.old, b.policy.data);
    b.receipt.data.policy_sha256 = digest(&b.policy);
    b.receipt = sign(&f.device, b.receipt.data);
    invalid(&b);
    let extra = f.dir.join("extra");
    fs::write(&extra, [raw.as_slice(), b"\n"].concat()).unwrap();
    f.check(&[&extra], Finding::Invalid);
    let output = Command::new(env!("CARGO_BIN_EXE_chinwag-audit"))
        .arg("--authority")
        .arg(&f.dir)
        .arg(&valid)
        .arg(&extra)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        output.stdout,
        format!("{}\n", chinwag_audit::audit_args(&[]).json()).as_bytes()
    );
}

#[test]
fn trust_and_size_limits_are_mandatory() {
    let f = Fixture::setup();
    let p = f.file("verified", &f.bundle(&f.old, 1, "REPLAY"));
    f.check(&[], Finding::Invalid);
    f.check(&[p.as_path(); 64], Finding::Consumed);
    f.check(&[p.as_path(); 65], Finding::Invalid);
    let link = f.dir.join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    f.check(&[&link], Finding::Invalid);
    let big = f.dir.join("large");
    fs::write(&big, vec![0; 65537]).unwrap();
    f.check(&[&big], Finding::Invalid);
    // In this case the signature of successor B is not used. Its pin must
    // still be distinct, present, and parse as a valid ML-DSA public key.
    fs::write(f.dir.join("successor.pub"), public(&f.root)).unwrap();
    f.check(&[&p], Finding::Invalid);
    fs::remove_file(f.dir.join("successor.pub")).unwrap();
    f.check(&[&p], Finding::Invalid);
}

#[test]
fn historical_decisions_cannot_reverse_the_epoch_transition() {
    let f = Fixture::setup();
    let mut prior = f.bundle(&f.old, 1, "SIMULATED LIGHT 1");
    let refused = f.file("revoked", &f.bundle(&f.old, 2, "REFUSED REVOKED"));
    let tied = f.file("tie", &prior);
    f.check(&[&refused, &tied], Finding::Simulated);
    prior.receipt.data.recorded += 1;
    prior.receipt = sign(&f.device, prior.receipt.data);
    let later = f.file("later", &prior);
    f.check(&[&later], Finding::Simulated);
    f.check(&[&later, &refused], Finding::Conflict);
    f.check(&[&refused, &later], Finding::Conflict);
}

#[test]
fn each_signature_is_checked_even_if_outer_documents_are_authentic() {
    let f = Fixture::setup();
    let mut b = f.bundle(&f.old, 2, "REFUSED REVOKED");
    let raw = wire(&b).unwrap();
    let invalid = |b: &Bundle| f.check(&[&f.file("other", b)], Finding::Invalid);
    b.challenge = sign(&f.builder, b.challenge.data);
    b.policy.data.challenge_sha256 = digest(&b.challenge);
    b.policy = sign(&f.root, b.policy.data);
    b.receipt.data.policy_sha256 = digest(&b.policy);
    b.receipt = sign(&f.device, b.receipt.data);
    invalid(&b);
    b = serde_json::from_slice(&raw).unwrap();
    b.request.package = sign(&f.root, b.request.package.data);
    b.request.authorization.data.package_sha256 = digest(&b.request.package);
    b.request.authorization = sign(&f.old, b.request.authorization.data);
    b.receipt.data.request_sha256 = digest(&b.request);
    b.receipt = sign(&f.device, b.receipt.data);
    invalid(&b);
    b = serde_json::from_slice(&raw).unwrap();
    b.receipt = sign(&f.builder, b.receipt.data);
    invalid(&b);
}

#[test]
fn legacy_successor_grant_cannot_become_active_on_rotation() {
    let f = Fixture::setup();
    let mut b = f.bundle(&f.new, 2, "SIMULATED LIGHT 1");
    b.request.authorization.data.output = "approve".into();
    b.request.authorization.data.issued = b.policy.data.issued - 1;
    b.request.authorization = sign(&f.new, b.request.authorization.data);
    b.receipt.data.request_sha256 = digest(&b.request);
    b.receipt = sign(&f.device, b.receipt.data);
    f.check(&[&f.file("unbound", &b)], Finding::Invalid);
}

#[test]
fn successor_must_match_complete_signed_policy_and_time() {
    let f = Fixture::setup();
    let b = f.bundle(&f.new, 2, "SIMULATED LIGHT 1");
    let correct = digest(&b.policy);
    let t = b.policy.data.issued;
    for (binding, issued) in [
        (correct.clone(), t - 1),
        (correct.to_uppercase(), t),
        (digest(&b.policy.data), t),
        ("00".repeat(32), t),
        (format!("{correct}0"), t),
    ] {
        let mut changed: Bundle = serde_json::from_slice(&wire(&b).unwrap()).unwrap();
        changed.request.authorization.data.output = format!("approve-v2-{binding}");
        changed.request.authorization.data.issued = issued;
        changed.request.authorization = sign(&f.new, changed.request.authorization.data);
        changed.receipt.data.request_sha256 = digest(&changed.request);
        changed.receipt = sign(&f.device, changed.receipt.data);
        f.check(&[&f.file("wrong", &changed)], Finding::Invalid);
    }
}

#[test]
fn cli_rejects_pairing_successor_grant_with_a_different_epoch_two_policy() {
    let f = Fixture::setup();
    let mut b = f.bundle(&f.new, 2, "SIMULATED LIGHT 1");
    let valid = f.file("exact", &b);
    let cli = |files: &[&Path], code: i32, expected: Finding| {
        f.check(files, expected);
        let out = Command::new(env!("CARGO_BIN_EXE_chinwag-audit"))
            .arg("--authority")
            .arg(&f.dir)
            .args(files)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
        assert_eq!(
            out.stdout,
            format!("{}\n", audit(&f.dir, files).json()).as_bytes()
        );
    };
    cli(&[&valid], 0, Finding::Simulated);
    // Every outer link is freshly signed. Only the successor's grant
    // continues to refer to the prior policy.
    b.challenge.data.nonce = "ac".repeat(16);
    b.challenge = sign(&f.device, b.challenge.data);
    b.policy.data.challenge_sha256 = digest(&b.challenge);
    b.policy = sign(&f.root, b.policy.data);
    b.receipt.data.policy_sha256 = digest(&b.policy);
    b.receipt.data.decision = "REPLAY".into();
    b.receipt = sign(&f.device, b.receipt.data);
    let stale = f.file("renewed", &b);
    cli(&[&valid, &stale], 4, Finding::Invalid);
    cli(&[&stale, &valid], 4, Finding::Invalid);
}

#[test]
fn offline_approval_must_name_the_enrolled_device_in_the_new_profile() {
    let f = Fixture::setup();
    let pin = hash(&public(&f.device));
    for output in [
        "approve".into(),
        format!("approve-offline-v2-{}", hash(&public(&f.builder))),
        format!("approve-offline-v2-{}", pin.to_uppercase()),
        format!("approve-offline-v2-{pin}0"),
        format!("approve-v2-{pin}"),
    ] {
        // Authentic issuer and device signatures, but the wrong approval scope.
        let mut b = f.bundle(&f.old, 2, "REFUSED REVOKED");
        b.request.authorization.data.output = output;
        b.request.authorization = sign(&f.old, b.request.authorization.data);
        b.receipt.data.request_sha256 = digest(&b.request);
        b.receipt = sign(&f.device, b.receipt.data);
        f.check(&[&f.file("wrong-device", &b)], Finding::Invalid);
    }
}

#[test]
fn legacy_audit_rejects_device_bound_approval_even_for_the_same_pins() {
    let f = Fixture::setup();
    let b = f.bundle(&f.old, 1, "SIMULATED LIGHT 1");
    f.check(&[&f.file("bound", &b)], Finding::Simulated);
    let request = f.dir.join("request");
    let report = f.dir.join("report");
    fs::write(&request, wire(&b.request).unwrap()).unwrap();
    let signed = sign(
        &f.device,
        chinwag_audit::protocol::Report {
            device: "unit-a".into(),
            request_sha256: digest(&b.request),
            recorded: b.receipt.data.recorded,
            decision: b.receipt.data.decision,
        },
    );
    fs::write(&report, wire(&signed).unwrap()).unwrap();
    let legacy = chinwag_audit::audit(&f.dir, &request, &[&report]);
    assert_eq!(legacy.finding(), Finding::Invalid);
}
