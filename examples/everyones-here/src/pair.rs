// Copyright 2026 Emun Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::{Result, prompt};
use base64::{Engine, engine::general_purpose::STANDARD};
use ml_dsa::{
    Generate, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey,
    pkcs8::{DecodePublicKey, EncodePublicKey},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    env,
    net::SocketAddr,
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant},
};

const ROOM: &str = "#welcome";
const VERSION: &str = "chinwag.here.v1";

fn fingerprint(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn pin(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn seat(value: &str) -> bool {
    let Some((name, instance)) = value.split_once('#') else {
        return false;
    };
    let valid = |s: &str| {
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name == name.to_ascii_uppercase()
        && valid(name)
        && name != "ALL"
        && !instance.is_empty()
        && instance.len() <= 128
        && valid(instance)
}

// Both session fingerprints are in the signed bytes. A fresh process creates
// a fresh recipient key, so yesterday's inventory cannot complete today's run.
fn payload(from: &str, to: &str, sender: &str, recipient: &str, bits: u8) -> String {
    format!("{VERSION}|{ROOM}|{from}|{to}|{sender}|{recipient}|{bits}")
}

struct Session {
    key: SigningKey<MlDsa65>,
    public: Vec<u8>,
    id: String,
}

impl Session {
    fn new() -> Result<Self> {
        let key = SigningKey::<MlDsa65>::generate();
        let public = key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| "Unable to export session public key")?
            .as_bytes()
            .to_vec();
        Ok(Self {
            key,
            id: fingerprint(&public),
            public,
        })
    }
    fn sign(&self, from: &str, to: &str, peer: &str, bits: u8) -> Result<String> {
        let body = payload(from, to, &self.id, peer, bits);
        let signature: Signature<MlDsa65> = self
            .key
            .try_sign(body.as_bytes())
            .map_err(|_| "Unable to sign inventory")?;
        Ok(format!(
            "{VERSION} {bits} {} {}",
            STANDARD.encode(&self.public),
            STANDARD.encode(signature.encode())
        ))
    }
    fn verify(&self, msg: &Value, from: &str, to: &str, peer: &str) -> Option<u8> {
        if !addressed(msg, from, to) {
            return None;
        }
        let raw = msg["body"].as_str()?;
        if raw.len() > 8192 {
            return None;
        }
        let mut parts = raw.split(' ');
        if parts.next()? != VERSION {
            return None;
        }
        let field = parts.next()?;
        let bits = field.parse::<u8>().ok()?;
        if field != bits.to_string() {
            return None;
        }
        let public = STANDARD.decode(parts.next()?).ok()?;
        if fingerprint(&public) != peer {
            return None;
        }
        let key = VerifyingKey::<MlDsa65>::from_public_key_der(&public).ok()?;
        let raw_sig = STANDARD.decode(parts.next()?).ok()?;
        let sig = Signature::try_from(raw_sig.as_slice()).ok()?;
        if parts.next().is_some() {
            return None;
        }
        key.verify(payload(from, to, peer, &self.id, bits).as_bytes(), &sig)
            .ok()?;
        Some(bits)
    }
}

fn addressed(msg: &Value, from: &str, to: &str) -> bool {
    msg["sender"] == from
        && msg["to"] == to
        && msg["room"] == ROOM
        && msg["sig_verified"] == true
        && msg["task_id"].is_null()
}

fn validate_route(local: &str, peer: &str, network: &Value) -> bool {
    pin(local)
        && pin(peer)
        && local != peer
        && network["mode"] == "SELECTED_RELAY_ONLY"
        && network["local_endpoint_id"] == local
        && network["peer_endpoint_id"] == peer
}

struct Bus {
    cli: PathBuf,
    repo: PathBuf,
    me: String,
    other: String,
}

impl Bus {
    fn config() -> Result<Self> {
        let cli = PathBuf::from(env::var("HERE_CLI")?);
        let repo = PathBuf::from(env::var("HERE_REPO")?);
        let me = env::var("HERE_FROM")?;
        let other = env::var("HERE_TO")?;
        let socket: SocketAddr = env::var("CHINWAG_BUS_ADDR")?.parse()?;
        if !cli.is_absolute()
            || !repo.is_absolute()
            || !seat(&me)
            || !seat(&other)
            || me == other
            || !socket.ip().is_loopback()
            || socket.port() == 0
            || !pin(&env::var("HERE_PEER_ENDPOINT_ID")?)
            || !pin(&env::var("CHINWAG_BUS_ENDPOINT_ID")?)
        {
            return Err(
                "Check the enrolled daemon, absolute paths and exact seat addresses".into(),
            );
        }
        Ok(Self {
            cli,
            repo,
            me,
            other,
        })
    }

    fn call(&self, args: &[&str]) -> Result<Value> {
        let output = Command::new(&self.cli)
            .current_dir(&self.repo)
            .arg("bus")
            .args(args)
            .arg("--repo")
            .arg(&self.repo)
            .arg("--json")
            .env_remove("CHINWAG_BOARD_AUTO_PUSH")
            .output()?;
        if !output.status.success() {
            return Err("Chinwag command failed. Check the local daemon.".into());
        }
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn check_route(&self) -> Result<()> {
        let posture = self.call(&["network-status"])?;
        if !validate_route(
            &env::var("CHINWAG_BUS_ENDPOINT_ID")?,
            &env::var("HERE_PEER_ENDPOINT_ID")?,
            &posture["network"],
        ) {
            return Err("Selected relay configuration unavailable".into());
        }
        Ok(())
    }

    fn send(&self, body: &str) -> Result<()> {
        self.check_route()?;
        let result = self.call(&[
            "send",
            "--from",
            &self.me,
            "--to",
            &self.other,
            "--room",
            ROOM,
            "--message",
            body,
        ])?;
        let msg = &result["message"];
        if result["ok"] != true || !addressed(msg, &self.me, &self.other) || msg["body"] != body {
            return Err("Publication unconfirmed. Check the journal before trying again.".into());
        }
        Ok(())
    }
}

pub fn run(local: u8) -> Result<Option<u8>> {
    let bus = Bus::config()?;
    let session = Session::new()?;
    println!("\nThis session’s fingerprint\n{}\n", session.id);
    let peer = prompt("Enter the other screen’s full fingerprint, or press Return to skip:")?;
    if peer.is_empty() {
        return Ok(None);
    }
    if !pin(&peer) || peer == session.id {
        return Err("Expected the other session’s fingerprint".into());
    }
    println!("\n{} → {} via {ROOM}", bus.me, bus.other);
    println!("The room journal will contain your signed tool list, visible to its readers.");
    if prompt("Send once and check for the other host’s list? [y/N]")? != "y" {
        return Ok(None);
    }
    let body = session.sign(&bus.me, &bus.other, &peer, local)?;
    bus.send(&body)?;
    println!("Published locally. Waiting for the other host’s signed list…");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        let inbox = bus.call(&["inbox", "--for", &bus.me, "--limit", "32"])?;
        if let Some(bits) = inbox
            .as_array()
            .ok_or("Unrecognized inbox")?
            .iter()
            .find_map(|m| session.verify(m, &bus.other, &bus.me, &peer))
        {
            return Ok(Some(bits));
        }
        thread::sleep(Duration::from_secs(2));
    }
    Err("No verified peer inventory seen. Check both terminals and the route.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "HOST-A#one";
    const B: &str = "HOST-B#two";

    // Synthetic outer envelopes exercise the client's checks. The application
    // signatures are generated and verified by the actual session code.
    fn envelope(a: &Session, b: &Session, bits: u8) -> Value {
        json!({
            "sender": A, "to": B, "room": ROOM, "sig_verified": true,
            "body": a.sign(A, B, &b.id, bits).unwrap(),
        })
    }

    #[test]
    fn paired_sessions_accept_exact_inventory_in_each_direction() {
        let a = Session::new().unwrap();
        let b = Session::new().unwrap();
        assert_eq!(b.verify(&envelope(&a, &b, 255), A, B, &a.id), Some(255));
        let reverse = json!({
            "sender": B, "to": A, "room": ROOM, "sig_verified": true,
            "body": b.sign(B, A, &a.id, 0).unwrap(),
        });
        assert_eq!(a.verify(&reverse, B, A, &b.id), Some(0));
    }

    #[test]
    fn wrong_peer_and_replayed_inventory_fail() {
        let a = Session::new().unwrap();
        let b = Session::new().unwrap();
        let c = Session::new().unwrap();
        let msg = envelope(&a, &b, 42);
        assert_eq!(b.verify(&msg, A, B, &c.id), None);
        assert_eq!(c.verify(&msg, A, B, &a.id), None);
    }

    #[test]
    fn changed_list_and_malformed_messages_fail() {
        let a = Session::new().unwrap();
        let b = Session::new().unwrap();
        let mut msg = envelope(&a, &b, 1);
        let body = msg["body"].as_str().unwrap().to_owned();
        for changed in [
            body.replace(" 1 ", " 2 "),
            body.replace(" 1 ", " 01 "),
            body[..body.len() - 1].to_string(),
            format!("{body} extra"),
            "x".repeat(8193),
            String::new(),
        ] {
            msg["body"] = json!(changed);
            assert_eq!(b.verify(&msg, A, B, &a.id), None);
        }
    }

    #[test]
    fn check_envelope_and_bind_addresses_inside_signature() {
        let a = Session::new().unwrap();
        let b = Session::new().unwrap();
        let original = envelope(&a, &b, 3);
        for (key, bad) in [
            ("sender", json!("HOST-A#three")),
            ("to", json!(A)),
            ("room", json!("#other")),
            ("task_id", json!("other")),
            ("sig_verified", json!(false)),
        ] {
            let mut msg = original.clone();
            msg[key] = bad;
            assert_eq!(b.verify(&msg, A, B, &a.id), None);
        }
        let mut redirected = original;
        redirected["to"] = json!("HOST-B#other");
        assert_eq!(b.verify(&redirected, A, "HOST-B#other", &a.id), None);
    }

    #[test]
    fn refuse_wrong_or_missing_daemon_identity() {
        let local = "a".repeat(64);
        let peer = "b".repeat(64);
        let route = json!({"mode":"SELECTED_RELAY_ONLY", "local_endpoint_id":local, "peer_endpoint_id":peer});
        assert!(validate_route(&local, &peer, &route));
        assert!(!validate_route(&peer, &local, &route));
        assert!(!validate_route(&local, &local, &route));
        assert!(!validate_route(&local, &"c".repeat(64), &route));
        assert!(!validate_route(&local, &peer, &Value::Null));
    }

    #[test]
    fn require_exact_addresses_and_full_pins() {
        assert!(seat(A));
        for bad in [
            "",
            "HOST",
            "A#",
            "A#one,B#two",
            "--flag#id",
            "A#a|b",
            "ALL#id",
            "A#x\n",
        ] {
            assert!(!seat(bad));
        }
        assert!(pin(&"a".repeat(64)));
        assert!(!pin(&"a".repeat(63)));
        assert!(!pin(&"z".repeat(64)));
    }
}
