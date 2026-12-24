//! Two-person gate for a synthetic fixture. No signing keys, I/O or publication.
//! Provision the digest and both reviewer pins independently of the submission.
use ml_dsa::{MlDsa65, Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

pub const SYNTHETIC_SOURCE: &str = "room-light/synthetic-fixture/v1";

pub struct Reviewer<'a> {
    pub id: &'a str,
    pub key: &'a VerifyingKey<MlDsa65>,
}

pub struct ReleasePolicy<'a> {
    pub fixture_sha256: [u8; 32],
    pub reviewers: [Reviewer<'a>; 2],
}

#[derive(Clone, Copy)]
pub struct Approval<'a> {
    pub reviewer: &'a str,
    pub signature: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Denial {
    UnknownProvenance,
    ArtifactMismatch,
    InvalidPins,
    MissingOrUnexpectedReviewer,
    InvalidSignature,
}

/// Reviewers independently hash the exact fixture they inspected.
/// The signed record includes purpose, source, canonical reviewer ID and digest.
pub fn review_message(id: &str, sha256: &[u8; 32]) -> Result<String, Denial> {
    if !(1..=64).contains(&id.len())
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Denial::InvalidPins);
    }
    Ok(format!(
        "room-light/release-approval/v1\n{SYNTHETIC_SOURCE}\n{id}\n{}",
        hex::encode(sha256)
    ))
}

impl ReleasePolicy<'_> {
    /// On success use this borrowed slice directly. Reopening a path would
    /// discard the binding to the checked bytes.
    pub fn verify<'b>(
        &self,
        source: &str,
        bytes: &'b [u8],
        approvals: &[Approval<'_>],
    ) -> Result<&'b [u8], Denial> {
        if source != SYNTHETIC_SOURCE {
            return Err(Denial::UnknownProvenance);
        }
        if bytes.is_empty() || Sha256::digest(bytes).as_slice() != self.fixture_sha256 {
            return Err(Denial::ArtifactMismatch);
        }
        let [a, b] = &self.reviewers;
        if a.id == b.id || a.key == b.key {
            return Err(Denial::InvalidPins);
        }
        if approvals.len() != self.reviewers.len() {
            return Err(Denial::MissingOrUnexpectedReviewer);
        }
        for pin in &self.reviewers {
            let message = review_message(pin.id, &self.fixture_sha256)?;
            let approval = approvals
                .iter()
                .find(|v| v.reviewer == pin.id)
                .ok_or(Denial::MissingOrUnexpectedReviewer)?;
            let sig = Signature::<MlDsa65>::try_from(approval.signature)
                .map_err(|_| Denial::InvalidSignature)?;
            pin.key
                .verify(message.as_bytes(), &sig)
                .map_err(|_| Denial::InvalidSignature)?;
        }
        Ok(bytes)
    }
}
