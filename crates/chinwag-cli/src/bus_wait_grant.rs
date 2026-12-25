//! Owner-signed enrollment and revocation. Wire messages cannot issue grants.
#![forbid(unsafe_code)]

use crate::bus_v4::{BusV4Policy, PqcTrust};
use crate::{agent_instance::ActorAddress, bus_wait_message::decode};
use chinwag_pqc::trust::{HostAuthorityV2, HostEnrollmentV4};
use iroh::{EndpointId, Signature};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostGrant {
    pub schema: String,
    pub grant_id: String,
    pub authority_epoch: u64,
    pub actor: String,
    pub host_kind: String,
    pub host_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_node: Option<String>,
    pub conversation_id: String,
    pub supports_idempotent_admission_lookup: bool,
    #[serde(default)]
    pub allow_legacy_plaintext: bool,
    pub owner: String,
    pub granted_capabilities: Vec<String>,
    pub allowed_rooms: Vec<String>,
    pub allowed_tasks: Vec<String>,
    pub max_turns_quota: u64,
    pub enrolled_at_unix: u64,
    pub expires_at_unix: u64,
    pub issuer_pubkey_ed25519: String,
    pub issuer_signature_ed25519: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    pub schema: String,
    pub min_authority_epoch: u64,
    pub revoked_grant_ids: Vec<String>,
    pub issuer_pubkey_ed25519: String,
    pub issuer_signature_ed25519: String,
}

/// Both variants are closed wire schemas. Persist and hash the entire signed
/// object, including v4 device identity and custody, never the cursor view.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Enrollment {
    V4(HostEnrollmentV4),
    V3(HostGrant),
}

#[derive(Clone, Copy)]
pub(crate) enum WaitTrust<'a> {
    Legacy(EndpointId),
    Pqc(&'a PqcTrust, BusV4Policy),
}

impl Enrollment {
    pub fn verify(
        &self,
        authority: &[u8],
        trust: WaitTrust<'_>,
        actor: &str,
        now: u64,
        legacy_pin: impl FnOnce() -> Result<EndpointId, String>,
    ) -> Result<HostGrant, String> {
        match (self, trust) {
            (Self::V3(_), WaitTrust::Pqc(_, BusV4Policy::StrictPqcOnly)) => {
                Err("LEGACY_ENROLLMENT_REJECTED".into())
            }
            (Self::V3(grant), _) => {
                let pin = match trust {
                    WaitTrust::Legacy(pin) => pin,
                    WaitTrust::Pqc(..) => legacy_pin()?,
                };
                let authority: Authority =
                    serde_json::from_slice(authority).map_err(|_| "INVALID_OWNER_AUTHORITY")?;
                grant.verify(&authority, pin, actor, now)?;
                Ok(grant.clone())
            }
            (Self::V4(_), WaitTrust::Legacy(_)) => Err("PQC_ROSTER_REQUIRED".into()),
            (Self::V4(g), WaitTrust::Pqc(trust, _)) => {
                let authority: HostAuthorityV2 =
                    serde_json::from_slice(authority).map_err(|_| "INVALID_PQC_AUTHORITY")?;
                g.verify(
                    &authority,
                    &trust.root,
                    &trust.roster,
                    trust.min_authority_epoch,
                    actor,
                    now,
                )
                .map_err(|_| "INVALID_PQC_ENROLLMENT_OR_AUTHORITY")?;
                // A subscription can outlive the initially verified roster or issuer.
                let issuer = trust
                    .roster
                    .get_by_key_id(&decode(&g.issuer_key_id_sha256_hex)?)
                    .ok_or("INVALID_PQC_ISSUER")?;
                if now > trust.roster.expires_at_unix
                    || !(issuer.not_before_unix..=issuer.not_after_unix).contains(&now)
                {
                    return Err("EXPIRED_PQC_TRUST".into());
                }
                // The existing cursor consumes HostGrant fields only. No
                // plaintext exception or legacy credential is inferred for v4.
                let scope = HostGrant {
                    schema: g.schema.clone(),
                    grant_id: g.grant_id.clone(),
                    authority_epoch: g.authority_epoch,
                    actor: g.actor.clone(),
                    host_kind: g.host_kind.clone(),
                    host_version: g.host_version.clone(),
                    host_node: g.host_node.clone(),
                    conversation_id: g.conversation_id.clone(),
                    supports_idempotent_admission_lookup: g.supports_idempotent_admission_lookup,
                    allow_legacy_plaintext: false,
                    owner: g.owner.clone(),
                    granted_capabilities: g.granted_capabilities.clone(),
                    allowed_rooms: g.allowed_rooms.clone(),
                    allowed_tasks: g.allowed_tasks.clone(),
                    max_turns_quota: g.max_turns_quota,
                    enrolled_at_unix: g.enrolled_at_unix,
                    expires_at_unix: g.expires_at_unix,
                    issuer_pubkey_ed25519: String::new(),
                    issuer_signature_ed25519: String::new(),
                };
                scope.validate_scope(
                    actor,
                    now,
                    authority.min_authority_epoch,
                    &authority.revoked_grant_ids,
                )?;
                Ok(scope)
            }
        }
    }
}

/// Closed owner schemas contain only safe integers, strings, booleans and
/// arrays. Root keys are sorted explicitly rather than relying on a global
/// serde_json feature selection. The signature field is the sole omission.
pub fn owner_payload<T: Serialize>(domain: &str, value: &T) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(value).map_err(|_| "OWNER_ENCODING")?;
    let object = value.as_object().ok_or("OWNER_ENCODING")?;
    let fields: BTreeMap<_, _> = object
        .iter()
        .filter(|(key, _)| key.as_str() != "issuer_signature_ed25519")
        .map(|(key, value)| (key.as_str(), value))
        .collect();
    let mut bytes = domain.as_bytes().to_vec();
    bytes.extend(serde_json::to_vec(&fields).map_err(|_| "OWNER_ENCODING")?);
    Ok(bytes)
}
fn verify_owner<T: Serialize>(
    domain: &str,
    value: &T,
    issuer: &str,
    signature: &str,
    pinned: EndpointId,
) -> Result<(), String> {
    if issuer != pinned.to_string() {
        return Err("UNTRUSTED_ENROLLMENT_ISSUER".into());
    }
    let signature = Signature::from_bytes(&decode::<64>(signature)?);
    pinned
        .verify(&owner_payload(domain, value)?, &signature)
        .map_err(|_| "INVALID_OWNER_SIGNATURE".into())
}

impl HostGrant {
    pub fn verify(
        &self,
        authority: &Authority,
        pinned: EndpointId,
        actor: &str,
        now: u64,
    ) -> Result<(), String> {
        authority.verify(pinned)?;
        verify_owner(
            "chinwag-host-enrollment-v3|",
            self,
            &self.issuer_pubkey_ed25519,
            &self.issuer_signature_ed25519,
            pinned,
        )?;
        if self.schema != "chinwag.host.enrollment.v3" {
            return Err("WAKE_HELD_ENROLLMENT_INACTIVE".into());
        }
        self.validate_scope(
            actor,
            now,
            authority.min_authority_epoch,
            &authority.revoked_grant_ids,
        )
    }

    fn validate_scope(
        &self,
        actor: &str,
        now: u64,
        min_epoch: u64,
        revoked: &[String],
    ) -> Result<(), String> {
        ActorAddress::parse(actor)
            .and_then(ActorAddress::require_instance)
            .map_err(|_| "INVALID_ENROLLED_ACTOR")?;
        if self.actor != actor
            || self.conversation_id.is_empty()
            || self.conversation_id.len() > 256
            || self.conversation_id.chars().any(char::is_control)
            || self.grant_id.is_empty()
            || self.grant_id.len() > 160
            || self.host_version.len() > 128
            || !matches!(
                self.host_kind.as_str(),
                "antigravity_bg_task" | "codex_app_server"
            )
            || !self.granted_capabilities.iter().any(|c| c == "bus_wait")
            || !self
                .granted_capabilities
                .iter()
                .any(|c| c == "same_chat_wake")
            || self.allowed_rooms.is_empty()
            || self.allowed_rooms.len() > 32
            || self.allowed_tasks.is_empty()
            || self.allowed_tasks.len() > 64
            || self
                .allowed_rooms
                .iter()
                .any(|s| !s.starts_with('#') || s.len() > 128)
            || self
                .allowed_tasks
                .iter()
                .any(|s| s.is_empty() || s.len() > 256)
            || !(1..=32).contains(&self.max_turns_quota)
            || self.authority_epoch > 9_007_199_254_740_991
            || self.enrolled_at_unix > now
            || self.expires_at_unix < now
            || self.expires_at_unix <= self.enrolled_at_unix
            || self.expires_at_unix > 9_007_199_254_740_991
            || self.authority_epoch < min_epoch
            || revoked.contains(&self.grant_id)
        {
            return Err("WAKE_HELD_ENROLLMENT_INACTIVE".into());
        }
        Ok(())
    }
}
impl Authority {
    pub fn verify(&self, pinned: EndpointId) -> Result<(), String> {
        if self.schema != "chinwag.host.authority.v1"
            || self.min_authority_epoch > 9_007_199_254_740_991
            || self.revoked_grant_ids.len() > 1024
            || self.revoked_grant_ids.iter().any(|id| id.len() > 160)
        {
            return Err("INVALID_OWNER_AUTHORITY".into());
        }
        verify_owner(
            "chinwag-host-authority-v1|",
            self,
            &self.issuer_pubkey_ed25519,
            &self.issuer_signature_ed25519,
            pinned,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus_wait_message::hex;
    use iroh::SecretKey;

    #[test]
    fn grant_rejects_forgery_revocation_expiry_and_wrong_conversation() {
        let owner = SecretKey::generate();
        let mut authority = Authority {
            schema: "chinwag.host.authority.v1".into(),
            min_authority_epoch: 1,
            revoked_grant_ids: vec![],
            issuer_pubkey_ed25519: owner.public().to_string(),
            issuer_signature_ed25519: String::new(),
        };
        authority.issuer_signature_ed25519 = hex(&owner
            .sign(&owner_payload("chinwag-host-authority-v1|", &authority).unwrap())
            .to_bytes());
        let mut grant = HostGrant {
            schema: "chinwag.host.enrollment.v3".into(),
            grant_id: "test".into(),
            authority_epoch: 1,
            actor: "WORKHORSE#fixture".into(),
            host_kind: "antigravity_bg_task".into(),
            host_version: "test".into(),
            host_node: None,
            conversation_id: "fixture".into(),
            supports_idempotent_admission_lookup: false,
            allow_legacy_plaintext: false,
            owner: "test owner".into(),
            granted_capabilities: vec!["bus_wait".into(), "same_chat_wake".into()],
            allowed_rooms: vec!["#eng".into()],
            allowed_tasks: vec!["TEST".into()],
            max_turns_quota: 32,
            enrolled_at_unix: 1,
            expires_at_unix: 100,
            issuer_pubkey_ed25519: owner.public().to_string(),
            issuer_signature_ed25519: String::new(),
        };
        grant.issuer_signature_ed25519 = hex(&owner
            .sign(&owner_payload("chinwag-host-enrollment-v3|", &grant).unwrap())
            .to_bytes());
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_ok()
        );
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#other", 2)
                .is_err()
        );
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 101)
                .is_err()
        );
        let mut forged = grant.clone();
        forged.max_turns_quota = 100;
        assert!(
            forged
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_err()
        );
        // Only an owner signature can bind the qualified native actor to this
        // exact different host conversation. It is no live access proof.
        grant.conversation_id = "different-exact-host-chat".into();
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_err()
        );
        grant.issuer_signature_ed25519 = hex(&owner
            .sign(&owner_payload("chinwag-host-enrollment-v3|", &grant).unwrap())
            .to_bytes());
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_ok()
        );
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE", 2)
                .is_err()
        );
        let mut changed_chat = grant.clone();
        changed_chat.conversation_id = "wrong-chat".into();
        assert!(
            changed_chat
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_err()
        );
        authority.revoked_grant_ids.push("test".into());
        authority.issuer_signature_ed25519 = hex(&owner
            .sign(&owner_payload("chinwag-host-authority-v1|", &authority).unwrap())
            .to_bytes());
        assert!(
            grant
                .verify(&authority, owner.public(), "WORKHORSE#fixture", 2)
                .is_err()
        );
    }
}
