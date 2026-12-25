//! Verified, bounded wake classification. No scheduling or task authority.
#![forbid(unsafe_code)]

use crate::{
    agent_instance::ActorAddress, bus_federation::BusMessage,
    seat_pubkey_registry::KeyBijectionValidator,
};
use iroh::{EndpointId, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}
pub fn decode<const N: usize>(text: &str) -> Result<[u8; N], &'static str> {
    if text.len() != N * 2 || !text.is_ascii() {
        return Err("INVALID_HEX");
    }
    let mut result = [0; N];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| "INVALID_HEX")?;
    }
    Ok(result)
}

pub fn signing_payload(message: &BusMessage) -> String {
    let timestamp = message.ts_unix.to_string();
    let fields = [
        message.id.as_str(),
        timestamp.as_str(),
        message.sender.as_str(),
        message.to.as_deref().unwrap_or(""),
        message.room.as_str(),
        message.task_id.as_deref().unwrap_or(""),
        message.body.as_str(),
    ];
    format!(
        "chinwag-bus-sig-v2|{}",
        fields
            .iter()
            .map(|field| format!("{}:{field}", field.len()))
            .collect::<Vec<_>>()
            .join("|")
    )
}

pub fn message_digest(message: &BusMessage) -> String {
    hash(
        [
            "chinwag-bus-v1",
            &message.ts_unix.to_string(),
            &message.room,
            &message.sender,
            &message.sender_endpoint_id,
            message.to.as_deref().unwrap_or(""),
            message.task_id.as_deref().unwrap_or(""),
            &message.body,
        ]
        .join("|")
        .as_bytes(),
    )
}

/// Original detached signature, digest, actor and immutable endpoint witness.
/// `sig_verified` is deliberately ignored; it is an untrusted cache field. Keys come only from
/// the operator's external signers file. Without a usable file, nothing verifies.
pub fn verify_original(message: &BusMessage) -> Result<(), &'static str> {
    let registry = KeyBijectionValidator::load_configured().map_err(|error| error.code())?;
    verify_with_registry(message, &registry)
}

fn verify_with_registry(
    message: &BusMessage,
    registry: &KeyBijectionValidator,
) -> Result<(), &'static str> {
    ActorAddress::parse(&message.sender)
        .and_then(ActorAddress::require_instance)
        .map_err(|_| "INVALID_SENDER")?;
    if message.id.len() > 160
        || message.sender.len() > 256
        || message.room.len() > 128
        || message
            .task_id
            .as_ref()
            .is_some_and(|task| task.len() > 256)
        || message.to.as_ref().is_some_and(|actor| actor.len() > 256)
        || message.body.len() > 65_536
    {
        return Err("MESSAGE_BOUND_EXCEEDED");
    }
    let seat = message.sender.split('#').next().unwrap_or("");
    let expected = hex(&registry.pubkey(seat).ok_or("UNPINNED_SENDER")?);
    if message.pubkey_ed25519.as_deref() != Some(expected.as_str())
        || message.sender_endpoint_id != expected
        || !bool::from(
            message_digest(message)
                .as_bytes()
                .ct_eq(message.digest_sha256.as_bytes()),
        )
    {
        return Err("ORIGINAL_WITNESS_MISMATCH");
    }
    let public: EndpointId = expected.parse().map_err(|_| "INVALID_PIN")?;
    let signature = Signature::from_bytes(&decode::<64>(
        message
            .signature_ed25519
            .as_deref()
            .ok_or("MISSING_SIGNATURE")?,
    )?);
    public
        .verify(signing_payload(message).as_bytes(), &signature)
        .map_err(|_| "INVALID_SIGNATURE")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ChatMessage,
    TaskDispatch,
    CiWakeCard,
    Receipt,
    TaskStatus,
    SelfEcho,
    PresenceHeartbeat,
}
impl EventKind {
    pub fn wakes(self) -> bool {
        matches!(
            self,
            Self::ChatMessage | Self::TaskDispatch | Self::CiWakeCard
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplyPolicy {
    ReplyRequired,
    TaskLifecycle,
    NoReply,
}

/// All keys and values are strings in this closed schema. Sorting these ASCII
/// keys and serde's JSON string encoding yields the JCS representation without
/// admitting floating-point or arbitrary nested JSON canonicalization.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    pub event_kind: EventKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    pub reply_policy: ReplyPolicy,
    pub schema: String,
    pub text: String,
}

pub fn classify_body(body: &str, allow_legacy: bool) -> Result<SignedBody, &'static str> {
    if body.len() > 65_536 {
        return Err("MESSAGE_BOUND_EXCEEDED");
    }
    if body
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with('{')
    {
        // Derived struct deserialization rejects repeated fields, nested values,
        // unknown keys and trailing input rather than silently normalizing them.
        let parsed: SignedBody =
            serde_json::from_str(body).map_err(|_| "MALFORMED_OR_UNSUPPORTED_STRUCTURED_BODY")?;
        if parsed.schema != "chinwag.bus.body.v1"
            || serde_json::to_string(&parsed).map_err(|_| "BODY_ENCODING")? != body
        {
            return Err("MALFORMED_OR_UNSUPPORTED_STRUCTURED_BODY");
        }
        Ok(parsed)
    } else if allow_legacy {
        Ok(SignedBody {
            correlation_id: None,
            event_kind: EventKind::ChatMessage,
            in_reply_to: None,
            reply_policy: ReplyPolicy::ReplyRequired,
            schema: "chinwag.bus.body.v1".into(),
            text: body.into(),
        })
    } else {
        Err("LEGACY_PLAINTEXT_DISABLED")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn canonical_receipt_is_non_waking_and_malformed_json_never_downgrades() {
        let receipt = r#"{"correlation_id":"x","event_kind":"receipt","in_reply_to":"x","reply_policy":"NoReply","schema":"chinwag.bus.body.v1","text":"..."}"#;
        assert!(!classify_body(receipt, true).unwrap().event_kind.wakes());
        for rejected in [
            "{broken",
            r#"{"schema":"unknown"}"#,
            r#"{"event_kind":"receipt","event_kind":"chat_message","reply_policy":"NoReply","schema":"chinwag.bus.body.v1","text":"x"}"#,
            r#"{"event_kind":"receipt","reply_policy":"NoReply","schema":"chinwag.bus.body.v1","text":{"deep":{}}}"#,
        ] {
            assert!(classify_body(rejected, true).is_err(), "{rejected}");
        }
        assert!(classify_body("legacy", false).is_err());
    }

    fn signed_fixture() -> (BusMessage, KeyBijectionValidator) {
        let secret = SecretKey::generate();
        let key = *secret.public().as_bytes();
        let public = hex(&key);
        let mut message = BusMessage {
            id: "fixture-é".into(),
            seq: 1,
            ts_unix: 1,
            ts_iso: "fixture".into(),
            room: "#eng".into(),
            sender: "ALICE#fixture".into(),
            sender_cast: "■".into(),
            sender_endpoint_id: public.clone(),
            to: Some("BOB#fixture".into()),
            task_id: Some("TEST".into()),
            body: "évidence".into(),
            digest_sha256: String::new(),
            pubkey_ed25519: Some(public),
            signature_ed25519: None,
            sig_version: None,
            sender_key_id_mldsa65: None,
            signature_mldsa65_b64url: None,
            sig_verified: true,
        };
        message.digest_sha256 = message_digest(&message);
        message.signature_ed25519 = Some(hex(&secret
            .sign(signing_payload(&message).as_bytes())
            .to_bytes()));
        (
            message,
            KeyBijectionValidator::from_entries([("ALICE", key)]).unwrap(),
        )
    }

    #[test]
    fn verifies_exact_native_bytes_and_rejects_digest_endpoint_and_signature_forgery() {
        let (message, pins) = signed_fixture();
        assert!(signing_payload(&message).contains("10:fixture-é"));
        assert!(verify_with_registry(&message, &pins).is_ok());
        for field in ["body", "digest", "endpoint", "signature"] {
            let mut changed = message.clone();
            match field {
                "body" => changed.body.push('x'),
                "digest" => changed.digest_sha256 = "0".repeat(64),
                "endpoint" => changed.sender_endpoint_id = "0".repeat(64),
                _ => changed.signature_ed25519 = Some("0".repeat(128)),
            }
            assert!(verify_with_registry(&changed, &pins).is_err(), "{field}");
        }
    }

    #[test]
    fn only_a_key_in_the_external_private_signers_file_verifies() {
        use crate::seat_pubkey_registry::{TrustAnchorError, tests::signer_line};
        use std::{fs, os::unix::fs::PermissionsExt};
        let (message, _) = signed_fixture();
        let alice: [u8; 32] = decode(message.pubkey_ed25519.as_deref().unwrap()).unwrap();
        let stranger = *SecretKey::generate().public().as_bytes();
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().canonicalize().unwrap().join("allowed_signers");
        let install = |text: String, mode| {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            KeyBijectionValidator::load(&path)
        };

        let pinned = install(signer_line("ALICE", &alice), 0o600).unwrap();
        assert_eq!(verify_with_registry(&message, &pinned), Ok(()));
        let other_seat = install(signer_line("BOB", &alice), 0o600).unwrap();
        assert_eq!(
            verify_with_registry(&message, &other_seat),
            Err("UNPINNED_SENDER")
        );
        let other_key = install(signer_line("ALICE", &stranger), 0o600).unwrap();
        assert_eq!(
            verify_with_registry(&message, &other_key),
            Err("ORIGINAL_WITNESS_MISMATCH")
        );
        assert_eq!(
            install(signer_line("ALICE", &alice), 0o644),
            Err(TrustAnchorError::UnsafePermissions)
        );
    }

    /// The production entry point, in a child so that `HOME` never changes under other tests.
    #[test]
    fn verify_original_reads_only_operator_configured_trust() {
        use crate::seat_pubkey_registry::{ALLOWED_SIGNERS_ENV, tests::signer_line};
        use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};
        const CHILD: &str = "CHINWAG_TEST_VERIFY_ORIGINAL_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let dir = PathBuf::from(std::env::var_os("HOME").unwrap()).join(".chinwag");
            let (message, _) = signed_fixture();
            assert_eq!(verify_original(&message), Err("TRUST_ANCHOR_MISSING"));
            let alice = decode(message.pubkey_ed25519.as_deref().unwrap()).unwrap();
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let path = dir.join("allowed_signers");
            fs::write(&path, signer_line("ALICE", &alice)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(verify_original(&message), Ok(()));
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", std::thread::current().name().unwrap()])
            .env("HOME", home.path().canonicalize().unwrap())
            .env(CHILD, "1")
            .env_remove(ALLOWED_SIGNERS_ENV)
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success() && log.contains("1 passed"), "{log}");
    }

    #[test]
    #[ignore = "owner supplies preserved signed original through CHINWAG_INTEROP_FIXTURE"]
    fn preserved_original_verifies_without_resigning() {
        let path = std::env::var("CHINWAG_INTEROP_FIXTURE").expect("fixture path");
        let bytes = std::fs::read_to_string(path).unwrap();
        let message = bytes
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter_map(|value| {
                serde_json::from_value::<BusMessage>(value.get("message").unwrap_or(&value).clone())
                    .ok()
            })
            .find(|message| message.id == "bus-1794264873-2b8773b6")
            .expect("preserved original");
        assert_eq!(
            message.digest_sha256,
            "2b8773b67437fe6174d54b112915bab0cac059846b1c41d034cc5c5904e469c7"
        );
        verify_original(&message).unwrap();
    }
}
