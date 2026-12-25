// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Semantic code-risk vector extractor (CHWG-PAT-10 §6.2.1).
//!
//! `f_AST` here is a deterministic lexical counter over the changed lines of a unified diff. It
//! stands in for the Tree-sitter counters the specification describes, which this crate cannot
//! host without a parser dependency. Callers with a real AST pass their own counters to
//! [`fuse_risk_vector`].

#![forbid(unsafe_code)]

use crate::dictionary::BASELINE_AXIS_COUNT;
use crate::error::OmpError;
use crate::linalg::{all_finite, l2_norm};

pub const ALPHA_AST_MIN: f64 = 0.35;
pub const ALPHA_AST_MAX: f64 = 0.65;
pub const RISK_VECTOR_EPSILON: f64 = 1e-12;

pub const EPS_POLICY_TIER1: f64 = 0.30;
pub const EPS_POLICY_TIER2: f64 = 0.22;
pub const EPS_POLICY_TIER3: f64 = 0.15;

const AXIS_CRYPTO_AUTH_BOUNDARY: usize = 2;
const AXIS_FFI_KERNEL_SANDBOX: usize = 4;
const AXIS_ASYNC_CONCURRENCY_LOCK: usize = 1;
const AXIS_SCHEMA_CRDT_MIGRATION: usize = 3;

/// A lowercase token whose occurrences on changed lines add `weight` to one risk axis.
#[derive(Clone, Debug, PartialEq)]
pub struct AxisPattern {
    pub axis_index: usize,
    pub token: String,
    pub weight: f64,
}

/// Baseline token table for the eight canonical axes, as `(axis, token)` pairs of weight 1.
pub const DEFAULT_AXIS_TOKENS: &[(usize, &str)] = &[
    (0, "&mut "),
    (0, "'static"),
    (0, "box<"),
    (0, "rc<"),
    (0, "refcell"),
    (0, "as_ptr"),
    (0, "from_raw"),
    (0, "transmute"),
    (0, "memcpy"),
    (0, "malloc"),
    (1, "async "),
    (1, ".await"),
    (1, "mutex"),
    (1, "rwlock"),
    (1, "tokio::"),
    (1, "spawn"),
    (1, "mpsc"),
    (1, "select!"),
    (1, "atomic"),
    (1, "condvar"),
    (2, "ed25519"),
    (2, "signature"),
    (2, "verify"),
    (2, "hpke"),
    (2, "blake3"),
    (2, "sha256"),
    (2, "nonce"),
    (2, "hmac"),
    (2, "secret"),
    (2, "encrypt"),
    (2, "decrypt"),
    (2, "constanttimeeq"),
    (2, "zeroize"),
    (2, "pubkey"),
    (3, "create table"),
    (3, "alter table"),
    (3, "migration"),
    (3, "crdt"),
    (3, "crsql"),
    (3, "serialize"),
    (3, "deny_unknown_fields"),
    (3, "schema"),
    (3, "insert into"),
    (3, "transaction"),
    (4, "unsafe"),
    (4, "extern \"c\""),
    (4, "libc::"),
    (4, "seatbelt"),
    (4, "sandbox"),
    (4, "landlock"),
    (4, "seccomp"),
    (4, "syscall"),
    (4, "rawfd"),
    (4, "no_mangle"),
    (5, ".unwrap()"),
    (5, ".expect("),
    (5, "panic!"),
    (5, "unreachable!"),
    (5, "todo!"),
    (5, "unimplemented!"),
    (5, "catch_unwind"),
    (5, "result<"),
    (6, "layout"),
    (6, "render"),
    (6, "viewport"),
    (6, "scroll"),
    (6, "classname"),
    (6, "usestate"),
    (6, "use_signal"),
    (6, "<div"),
    (7, "for "),
    (7, "while "),
    (7, ".sort"),
    (7, ".len()"),
    (7, "is_empty()"),
    (7, "checked_"),
    (7, "saturating_"),
    (7, "wrapping_"),
    (7, "overflow"),
    (7, "f64"),
];

/// Deterministic structural risk counter `f_AST(Delta U)`.
#[derive(Clone, Debug, PartialEq)]
pub struct AstRiskExtractor {
    patterns: Vec<AxisPattern>,
}

impl Default for AstRiskExtractor {
    fn default() -> Self {
        Self {
            patterns: DEFAULT_AXIS_TOKENS
                .iter()
                .map(|(axis_index, token)| AxisPattern {
                    axis_index: *axis_index,
                    token: (*token).to_owned(),
                    weight: 1.0,
                })
                .collect(),
        }
    }
}

impl AstRiskExtractor {
    /// Baseline table plus repository-specific patterns, for example for expanded axes.
    pub fn with_extra_patterns(extra: Vec<AxisPattern>) -> Result<Self, OmpError> {
        let mut extractor = Self::default();
        for pattern in extra {
            if pattern.token.is_empty()
                || pattern.token != pattern.token.to_ascii_lowercase()
                || !pattern.weight.is_finite()
                || pattern.weight <= 0.0
            {
                return Err(OmpError::InvalidInput(
                    "axis pattern needs a lowercase token and a positive weight",
                ));
            }
            extractor.patterns.push(pattern);
        }
        Ok(extractor)
    }

    /// Counts weighted token occurrences on added and removed lines, per axis.
    pub fn count(&self, unified_diff: &str, axis_count: usize) -> Result<Vec<f64>, OmpError> {
        if axis_count < BASELINE_AXIS_COUNT {
            return Err(OmpError::InvalidInput("axis count below the baseline"));
        }
        if self.patterns.iter().any(|p| p.axis_index >= axis_count) {
            return Err(OmpError::InvalidInput(
                "axis pattern outside the dictionary",
            ));
        }
        let mut counters = vec![0.0; axis_count];
        for line in unified_diff.lines() {
            let is_changed = (line.starts_with('+') && !line.starts_with("+++"))
                || (line.starts_with('-') && !line.starts_with("---"));
            if !is_changed {
                continue;
            }
            let lowered = line[1..].to_ascii_lowercase();
            for pattern in &self.patterns {
                let occurrences = lowered.matches(pattern.token.as_str()).count();
                counters[pattern.axis_index] += pattern.weight * occurrences as f64;
            }
        }
        Ok(counters)
    }
}

/// `f = f~ / (||f~||_2 + eps_0)` with `f~ = alpha * f_AST + (1 - alpha) * f_LLM`.
pub fn fuse_risk_vector(
    f_ast: &[f64],
    f_llm: &[f64],
    alpha_ast: f64,
) -> Result<Vec<f64>, OmpError> {
    if f_ast.len() != f_llm.len() || f_ast.len() < BASELINE_AXIS_COUNT {
        return Err(OmpError::InvalidInput("risk counters disagree in shape"));
    }
    if !(ALPHA_AST_MIN..=ALPHA_AST_MAX).contains(&alpha_ast) {
        return Err(OmpError::InvalidInput("alpha_ast outside [0.35, 0.65]"));
    }
    let non_negative = |values: &[f64]| all_finite(values) && values.iter().all(|v| *v >= 0.0);
    if !non_negative(f_ast) || !non_negative(f_llm) {
        return Err(OmpError::InvalidInput(
            "risk counters must be finite and non-negative",
        ));
    }
    let fused: Vec<f64> = f_ast
        .iter()
        .zip(f_llm)
        .map(|(ast, llm)| alpha_ast * ast + (1.0 - alpha_ast) * llm)
        .collect();
    let norm = l2_norm(&fused);
    if !norm.is_finite() || norm <= RISK_VECTOR_EPSILON {
        return Err(OmpError::InvalidInput("risk vector has no direction"));
    }
    Ok(fused
        .iter()
        .map(|value| value / (norm + RISK_VECTOR_EPSILON))
        .collect())
}

/// Risk tier of a diff, which fixes the residual threshold `eps_policy` (CHWG-PAT-10 [0042]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskTier {
    /// Application, UI, and documentation diffs.
    Tier1Standard,
    /// Concurrency, schema, and cross-crate API diffs.
    Tier2Elevated,
    /// Key material, kernel sandbox, and unsafe FFI diffs.
    Tier3Critical,
}

impl RiskTier {
    #[must_use]
    pub const fn eps_policy(self) -> f64 {
        match self {
            Self::Tier1Standard => EPS_POLICY_TIER1,
            Self::Tier2Elevated => EPS_POLICY_TIER2,
            Self::Tier3Critical => EPS_POLICY_TIER3,
        }
    }
}

/// Which axes escalate a diff, and how much of its risk energy `sum f[j]^2` they must carry.
#[derive(Clone, Debug, PartialEq)]
pub struct RiskTierPolicy {
    pub tier3_axes: Vec<usize>,
    pub tier3_energy_threshold: f64,
    pub tier2_axes: Vec<usize>,
    pub tier2_energy_threshold: f64,
}

impl Default for RiskTierPolicy {
    fn default() -> Self {
        Self {
            tier3_axes: vec![AXIS_CRYPTO_AUTH_BOUNDARY, AXIS_FFI_KERNEL_SANDBOX],
            tier3_energy_threshold: 0.25,
            tier2_axes: vec![AXIS_ASYNC_CONCURRENCY_LOCK, AXIS_SCHEMA_CRDT_MIGRATION],
            tier2_energy_threshold: 0.25,
        }
    }
}

/// Classifies a unit risk vector. Tier 3 is tested first, so the strictest matching tier wins.
pub fn classify_risk_tier(
    risk_vector: &[f64],
    policy: &RiskTierPolicy,
) -> Result<RiskTier, OmpError> {
    let thresholds_ok = [policy.tier3_energy_threshold, policy.tier2_energy_threshold]
        .iter()
        .all(|threshold| threshold.is_finite() && (0.0..=1.0).contains(threshold));
    let axes_ok = policy
        .tier3_axes
        .iter()
        .chain(&policy.tier2_axes)
        .all(|axis| *axis < risk_vector.len());
    if !thresholds_ok || !axes_ok || !all_finite(risk_vector) {
        return Err(OmpError::InvalidInput(
            "risk tier policy does not fit the vector",
        ));
    }
    let energy = |axes: &[usize]| {
        axes.iter()
            .map(|axis| risk_vector[*axis].powi(2))
            .sum::<f64>()
    };
    Ok(
        if energy(&policy.tier3_axes) >= policy.tier3_energy_threshold {
            RiskTier::Tier3Critical
        } else if energy(&policy.tier2_axes) >= policy.tier2_energy_threshold {
            RiskTier::Tier2Elevated
        } else {
            RiskTier::Tier1Standard
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fused_vector_is_the_weighted_sum_normalized_to_unit_length() {
        let f_ast = [3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let f_llm = [0.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let fused = fuse_risk_vector(&f_ast, &f_llm, 0.5).unwrap();
        // f~ = [1.5, 2.0, 0, ...], ||f~|| = 2.5.
        assert!((fused[0] - 0.6).abs() < 1e-9);
        assert!((fused[1] - 0.8).abs() < 1e-9);
        assert!((l2_norm(&fused) - 1.0).abs() < 1e-9);
        assert!((fused.iter().map(|v| v * v).sum::<f64>() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn fusion_rejects_out_of_range_alpha_negative_counters_and_zero_vectors() {
        let ones = [1.0; 8];
        let zeros = [0.0; 8];
        assert!(fuse_risk_vector(&ones, &ones, 0.34).is_err());
        assert!(fuse_risk_vector(&ones, &ones, 0.66).is_err());
        assert!(fuse_risk_vector(&ones, &ones, f64::NAN).is_err());
        assert!(fuse_risk_vector(&zeros, &zeros, 0.5).is_err());
        assert!(fuse_risk_vector(&ones, &ones[..7], 0.5).is_err());
        let mut negative = ones;
        negative[3] = -1.0;
        assert!(fuse_risk_vector(&negative, &ones, 0.5).is_err());
        let mut infinite = ones;
        infinite[3] = f64::INFINITY;
        assert!(fuse_risk_vector(&ones, &infinite, 0.5).is_err());
    }

    #[test]
    fn ast_counter_reads_only_changed_lines_and_is_deterministic() {
        let diff = "\
diff --git a/src/lease.rs b/src/lease.rs
--- a/src/lease.rs
+++ b/src/lease.rs
@@ -1,3 +1,4 @@
 let guard = state.mutex.lock();
-let key = load().unwrap();
+let key = verify(signature, nonce)?;
+tokio::spawn(async move { rotate(key).await });
";
        let extractor = AstRiskExtractor::default();
        let counters = extractor.count(diff, 8).unwrap();
        assert_eq!(counters, extractor.count(diff, 8).unwrap());
        // Context line `mutex` is ignored; the added line has `async `, `.await`, `tokio::`, `spawn`.
        assert_eq!(counters[1], 4.0);
        // `verify`, `signature`, `nonce` on the added line.
        assert_eq!(counters[2], 3.0);
        // `.unwrap()` on the removed line.
        assert_eq!(counters[5], 1.0);
        assert_eq!(counters[6], 0.0);
    }

    #[test]
    fn extra_patterns_feed_expanded_axes() {
        let extractor = AstRiskExtractor::with_extra_patterns(vec![AxisPattern {
            axis_index: 8,
            token: "symlink_metadata".to_owned(),
            weight: 2.0,
        }])
        .unwrap();
        let counters = extractor
            .count("+fs::symlink_metadata(path)?;\n", 9)
            .unwrap();
        assert_eq!(counters[8], 2.0);
        assert!(extractor.count("+x\n", 8).is_err());
        assert!(
            AstRiskExtractor::with_extra_patterns(vec![AxisPattern {
                axis_index: 8,
                token: "Upper".to_owned(),
                weight: 1.0,
            }])
            .is_err()
        );
    }

    #[test]
    fn tier_thresholds_match_the_specification() {
        assert_eq!(RiskTier::Tier1Standard.eps_policy(), 0.30);
        assert_eq!(RiskTier::Tier2Elevated.eps_policy(), 0.22);
        assert_eq!(RiskTier::Tier3Critical.eps_policy(), 0.15);
    }

    #[test]
    fn classifier_escalates_on_crypto_then_concurrency_energy() {
        let policy = RiskTierPolicy::default();
        let unit = |axis: usize| {
            let mut vector = vec![0.0; 8];
            vector[axis] = 1.0;
            vector
        };
        assert_eq!(
            classify_risk_tier(&unit(6), &policy).unwrap(),
            RiskTier::Tier1Standard
        );
        assert_eq!(
            classify_risk_tier(&unit(1), &policy).unwrap(),
            RiskTier::Tier2Elevated
        );
        assert_eq!(
            classify_risk_tier(&unit(3), &policy).unwrap(),
            RiskTier::Tier2Elevated
        );
        assert_eq!(
            classify_risk_tier(&unit(2), &policy).unwrap(),
            RiskTier::Tier3Critical
        );
        assert_eq!(
            classify_risk_tier(&unit(4), &policy).unwrap(),
            RiskTier::Tier3Critical
        );

        // Crypto energy 0.49^2 = 0.2401 stays under 0.25; schema energy 0.75 escalates to Tier 2.
        let mut mixed = vec![0.0; 8];
        mixed[2] = 0.49;
        mixed[3] = (1.0_f64 - 0.49 * 0.49).sqrt();
        assert_eq!(
            classify_risk_tier(&mixed, &policy).unwrap(),
            RiskTier::Tier2Elevated
        );
        // Crypto energy 0.25 reaches the Tier 3 threshold even with larger schema energy.
        mixed[2] = 0.5;
        mixed[3] = 0.75_f64.sqrt();
        assert_eq!(
            classify_risk_tier(&mixed, &policy).unwrap(),
            RiskTier::Tier3Critical
        );

        let bad_axis = RiskTierPolicy {
            tier3_axes: vec![8],
            ..RiskTierPolicy::default()
        };
        assert!(classify_risk_tier(&unit(0), &bad_axis).is_err());
    }
}
