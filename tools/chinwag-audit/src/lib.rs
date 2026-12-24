//! Verify historical field evidence offline. A successful audit does not
//! authorize delivery, establish freshness or prove a physical effect.
#![forbid(unsafe_code)]
pub mod authority;
pub mod device;
pub mod protocol;

use serde_json::Value;
use std::path::Path;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// The evidence available for one request. No variant grants permission to act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding {
    /// A required input was missing, malformed, or unauthenticated.
    Invalid,
    /// No reports in a device-only inspection. A full audit requires at least one.
    Missing,
    /// The receiver reported a problem requiring investigation.
    Held,
    /// More than one distinct report claims the single admission.
    Conflict,
    /// The delivery was refused. Earlier deliveries may have consumed the grant.
    Refused,
    /// The grant ID was recorded. The physical effect remains unknown.
    Consumed,
    /// A receiver reported a simulated effect.
    Simulated,
    /// Software reported a write or acknowledgement, without physical proof.
    HostObservation,
}

impl Finding {
    /// Stable wire label for field evidence v1.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID",
            Self::Missing => "MISSING",
            Self::Held => "HELD",
            Self::Conflict => "CONFLICT",
            Self::Refused => "REFUSED",
            Self::Consumed => "CONSUMED",
            Self::Simulated => "SIMULATED",
            Self::HostObservation => "HOST_OBSERVATION",
        }
    }
    fn exit_code(self) -> u8 {
        match self {
            Self::Refused | Self::Consumed | Self::Simulated | Self::HostObservation => 0,
            Self::Invalid | Self::Missing | Self::Held | Self::Conflict => 4,
        }
    }
}

/// Result of a historical verification. Treat nonzero status as a hold.
#[must_use]
#[derive(Debug)]
pub struct AuditResult {
    finding: Finding,
    value: Value,
}

impl AuditResult {
    /// Zero means the supplied chain verified. A signed refusal can qualify.
    pub fn exit_code(&self) -> u8 {
        self.finding.exit_code()
    }

    /// A typed device finding, independent of any assumption about physical effects.
    pub fn finding(&self) -> Finding {
        self.finding
    }

    /// Whether the chain verified, even when the reports call for manual review.
    pub fn provenance_verified(&self) -> bool {
        !matches!(self.finding, Finding::Invalid | Finding::Missing)
    }

    /// SHA-256 of the v1 inventory as compact, key-sorted JSON with one LF.
    /// Matches `jq -cS .evidence_inventory` for this schema. Returns `None`
    /// when the evidence is invalid, missing, held or conflicting.
    /// A match identifies the same supplied set. It cannot prove completeness.
    pub fn inventory_sha256(&self) -> Option<String> {
        let inventory = self.value.get("evidence_inventory")?;
        let mut bytes = serde_json::to_vec(inventory).ok()?;
        bytes.push(b'\n');
        Some(protocol::hash(&bytes))
    }

    /// Structured evidence, including a deterministic inventory only on success.
    pub fn json(&self) -> &Value {
        &self.value
    }
}

/// Read the enrollment, exact request and up to 64 signed reports.
/// Use independently trusted keys and a stable directory. Non-UTF-8 paths
/// produce the same redacted error as invalid evidence.
///
/// ```
/// use chinwag_audit::{audit, Finding};
/// use std::path::Path;
/// let case = Path::new("tests/case");
/// let review = audit(&case.join("trust"), &case.join("request.json"),
///                    &[&case.join("replay.json")]);
/// assert_eq!(review.finding(), Finding::Consumed);
/// assert!(review.provenance_verified());
/// assert!(review.inventory_sha256().is_some());
/// assert_eq!(review.json()["retry_allowed"], false);
/// ```
pub fn audit(trust: &Path, request: &Path, reports: &[&Path]) -> AuditResult {
    if reports.len() > device::LIMIT {
        return audit_args(&[]);
    }
    let args: Option<Vec<_>> = [trust, request]
        .into_iter()
        .chain(reports.iter().copied())
        .map(Path::to_str)
        .collect();
    audit_args(args.as_deref().unwrap_or_default())
}

/// CLI equivalent with positional paths in trust, request, reports order.
pub fn audit_args(args: &[&str]) -> AuditResult {
    let (finding, mut value) = device::audit::evaluate(args);
    // Keep the wire output and handoff digest stable even if a downstream
    // application enables serde_json's preserve_order feature.
    value.sort_all_objects();
    AuditResult { finding, value }
}
