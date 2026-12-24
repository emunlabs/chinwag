//! Signed evidence for the two-epoch simulated receiver. Deserialization
//! alone establishes neither authenticity nor permission to act.
use crate::protocol::{Request, Signed};
use serde::{Deserialize, Serialize};

/// A device requests fresh policy before processing queued work.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub domain: String,
    pub target: String,
    pub device_sha256: String,
    pub nonce: String,
    pub floor: u64,
    pub issued: u64,
}

/// The independent authority names the active approver for this challenge.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub domain: String,
    pub challenge_sha256: String,
    pub target: String,
    pub device_sha256: String,
    pub epoch: u64,
    pub issuer_sha256: String,
    pub issued: u64,
    pub expires: u64,
}

/// The device binds its decision to the exact signed policy and request.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub domain: String,
    pub policy_sha256: String,
    pub request_sha256: String,
    pub recorded: u64,
    pub decision: String,
}

/// Public evidence only. Supply the expected identity and pins separately.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub challenge: Signed<Challenge>,
    pub policy: Signed<Policy>,
    pub request: Request,
    pub receipt: Signed<Receipt>,
}

mod verify;
pub use verify::audit;
