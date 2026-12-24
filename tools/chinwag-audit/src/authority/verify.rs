//! Historical consistency only. No clock, durable state or receiver operations.
use super::Bundle;
use crate::{AuditResult, Finding, Result, device::LIMIT, protocol::*};
use ml_dsa::{MlDsa65, VerifyingKey, pkcs8::DecodePublicKey};
use serde::Serialize;
use serde_json::json;
use std::{collections::BTreeSet, path::Path};

struct Trust {
    target: String,
    device: Vec<u8>,
    builder: Vec<u8>,
    approver: Vec<u8>,
    successor: Vec<u8>,
    authority: Vec<u8>,
}

impl Trust {
    fn load(dir: &Path) -> Result<Self> {
        let target = String::from_utf8(read(&dir.join("target"))?)?;
        name(&target)?;
        let mut seen = Vec::new();
        let mut role = |file| -> Result<Vec<u8>> {
            let bytes = read(&dir.join(file))?;
            let key = VerifyingKey::<MlDsa65>::from_public_key_der(&bytes)
                .map_err(|_| "invalid role pin")?;
            if seen.contains(&key) {
                return Err("duplicate role".into());
            }
            seen.push(key);
            Ok(bytes)
        };
        Ok(Self {
            target,
            device: role("device.pub")?,
            builder: role("builder.pub")?,
            approver: role("approver.pub")?,
            successor: role("successor.pub")?,
            authority: role("authority.pub")?,
        })
    }

    fn issuer(&self, r: &Request) -> Result<&[u8]> {
        let a = &r.authorization.data;
        if !check_bytes(&r.package, &self.builder)?
            || a.target != self.target
            || !canonical_id(&a.id)
            || !matches!(r.package.data.action.as_str(), "LIGHT 1" | "LIGHT 2")
            || a.package_sha256 != hash(&wire(&r.package)?)
        {
            return Err("invalid request".into());
        }
        match (
            check_bytes(&r.authorization, &self.approver)?,
            check_bytes(&r.authorization, &self.successor)?,
        ) {
            // The original approver can queue while disconnected. Bind it to
            // this enrolled device even when no fresh policy is available.
            (true, false) if a.output == format!("approve-offline-v2-{}", hash(&self.device)) => {
                Ok(&self.approver)
            }
            (false, true) => Ok(&self.successor),
            _ => Err("ambiguous or untrusted approver".into()),
        }
    }

    fn verify(
        &self,
        b: &Bundle,
        request_hash: &str,
        issuer: &[u8],
        counts: &mut Counts,
    ) -> Result<()> {
        let c = &b.challenge.data;
        let p = &b.policy.data;
        let r = &b.receipt.data;
        let active = match p.epoch {
            1 if issuer == self.approver => &self.approver,
            2 => &self.successor,
            _ => return Err("invalid policy epoch or premature successor".into()),
        };
        if c.domain != "chinwag.challenge.v1"
            || c.target != self.target
            || c.device_sha256 != hash(&self.device)
            || !canonical_id(&c.nonce)
            || c.floor > p.epoch
            || !check_bytes(&b.challenge, &self.device)?
        {
            return Err("invalid challenge".into());
        }
        if p.domain != "chinwag.policy.v1"
            || p.target != self.target
            || p.device_sha256 != c.device_sha256
            || p.challenge_sha256 != hash(&wire(&b.challenge)?)
            || p.issuer_sha256 != hash(active)
            || p.issued < c.issued
            || p.issued >= p.expires
            || p.expires - c.issued > 300
            || !check_bytes(&b.policy, &self.authority)?
        {
            return Err("invalid policy".into());
        }
        if r.domain != "chinwag.receipt.v1"
            || r.policy_sha256 != hash(&wire(&b.policy)?)
            || r.request_sha256 != request_hash
            || !(p.issued..p.expires).contains(&r.recorded)
            || !valid_window(&b.request.authorization.data, r.recorded)
            || !check_bytes(&b.receipt, &self.device)?
        {
            return Err("invalid receipt".into());
        }
        // Successor grants are valid only for this exact signed policy.
        // Check on every bundle, even when the request hash is unchanged:
        // a renewal may retain the epoch and issuer but change the challenge.
        let grant = &b.request.authorization.data;
        if issuer == self.successor
            && (grant.issued < p.issued
                || grant.output.strip_prefix("approve-v2-") != Some(r.policy_sha256.as_str()))
        {
            return Err("successor grant predates or names a different policy".into());
        }
        let permitted = issuer == active;
        match r.decision.as_str() {
            "REFUSED REVOKED" if !permitted => counts.refused_revoked += 1,
            "REPLAY" if permitted => counts.replay += 1,
            "HELD UNKNOWN" => counts.held += 1,
            d if permitted
                && d.strip_prefix("SIMULATED ") == Some(&b.request.package.data.action) =>
            {
                counts.simulated += 1;
            }
            _ => return Err("inconsistent decision".into()),
        }
        counts.verified += 1;
        Ok(())
    }
}

#[derive(Default, Serialize)]
struct Counts {
    verified: usize,
    duplicates: usize,
    refused_revoked: usize,
    replay: usize,
    simulated: usize,
    held: usize,
}

fn verify(trust: &Path, bundles: &[&Path]) -> Result<AuditResult> {
    if trust.as_os_str().is_empty() || !(1..=LIMIT).contains(&bundles.len()) {
        return Err("expected explicit trust and a bounded bundle set".into());
    }
    let trust = Trust::load(trust)?;
    let mut counts = Counts::default();
    let mut hashes = BTreeSet::new();
    let mut policies = BTreeSet::new();
    // Receiver samples decision time under its serialized gate. Equal
    // seconds cannot establish order. A later decision under the older
    // epoch conflicts with this profile's irreversible issuer transition.
    let mut last_initial = 0;
    let mut first_successor = u64::MAX;
    let mut epochs = BTreeSet::new();
    let mut request = None;
    for path in bundles {
        let bytes = read(path)?;
        if !hashes.insert(hash(&bytes)) {
            counts.duplicates += 1;
            continue;
        }
        let b: Bundle = serde_json::from_slice(&bytes)?;
        if wire(&b)? != bytes {
            return Err("noncanonical bundle".into());
        }
        let request_hash = hash(&wire(&b.request)?);
        // Every decision must concern the very same signed request.
        if let Some((expected, _)) = &request {
            if expected != &request_hash {
                return Err("different request".into());
            }
        } else {
            request = Some((request_hash, trust.issuer(&b.request)?));
        }
        let (digest, issuer) = request.as_ref().ok_or("missing request")?;
        trust.verify(&b, digest, issuer, &mut counts)?;
        epochs.insert(b.policy.data.epoch);
        if b.policy.data.epoch == 1 {
            last_initial = last_initial.max(b.receipt.data.recorded);
        } else {
            first_successor = first_successor.min(b.receipt.data.recorded);
        }
        policies.insert(b.receipt.data.policy_sha256);
    }
    let (digest, issuer) = request.ok_or("missing request")?;
    let finding = if counts.simulated > 1 || last_initial > first_successor {
        Finding::Conflict
    } else if counts.held > 0 {
        Finding::Held
    } else if counts.simulated > 0 {
        Finding::Simulated
    } else if counts.replay > 0 {
        Finding::Consumed
    } else {
        Finding::Refused
    };
    let mut value = json!({
        "provenance_verified":true, "device_finding":finding.as_str(),
        "freshness_asserted":false, "current_permission_asserted":false,
        "physical_outcome":"UNKNOWN", "retry_allowed":false, "reports":counts,
        "observed_policy_epochs":epochs,
    });
    if finding.exit_code() == 0 {
        value["evidence_inventory"] = json!({
            "schema":"chinwag.authority-evidence.v1", "target":trust.target,
            "device_sha256":hash(&trust.device), "builder_sha256":hash(&trust.builder),
            "approver_sha256":hash(&trust.approver), "successor_sha256":hash(&trust.successor),
            "authority_sha256":hash(&trust.authority), "issuer_sha256":hash(issuer),
            "request_sha256":digest, "policy_sha256":policies, "bundle_sha256":hashes,
            "global_completeness_proved":false,
        });
    }
    value.sort_all_objects();
    Ok(AuditResult { finding, value })
}

/// Verify 1–64 canonical authority bundles for one request against independent
/// public pins. A verified result speaks only for the supplied historical set.
/// All failures are redacted. No finding authorizes another delivery.
pub fn audit(trust: &Path, bundles: &[&Path]) -> AuditResult {
    verify(trust, bundles).unwrap_or_else(|_| crate::audit_args(&[]))
}
