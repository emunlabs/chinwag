//! Verify historical field evidence offline. A successful audit does not
//! authorize delivery, establish freshness or prove a physical effect.
#![forbid(unsafe_code)]
pub mod device;
pub mod protocol;

use serde_json::Value;
use std::path::Path;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Result of a historical verification. Treat nonzero status as a hold.
#[must_use]
#[derive(Debug)]
pub struct AuditResult {
    status: u8,
    value: Value,
}

impl AuditResult {
    /// Zero means the supplied chain verified. A signed refusal can qualify.
    pub fn exit_code(&self) -> u8 {
        self.status
    }

    /// Structured evidence, including a deterministic inventory only on success.
    pub fn json(&self) -> &Value {
        &self.value
    }
}

/// Read the enrollment, exact request and up to 64 signed reports.
/// Use independently trusted keys and a stable directory. Non-UTF-8 paths
/// produce the same redacted error as invalid evidence.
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
    let (status, value) = device::audit::evaluate(args);
    AuditResult { status, value }
}
