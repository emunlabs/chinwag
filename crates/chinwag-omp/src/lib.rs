// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! # `chinwag-omp`
//!
//! The CHWG-PAT-10 two-loop quorum controller as a synchronous, dependency-light library.
//!
//! - [`dictionary`]: the signed defect-catch basis dictionary `D_t` and sycophancy tensor.
//! - [`extractor`]: the task risk vector `f` and its risk tier.
//! - [`solver`]: Loop 2, coherence-penalized orthogonal matching pursuit with Pair, Triad, and
//!   Quad escalation and the subscription-drain preference.
//! - [`cwcard`]: the zero-smalltalk handoff packet and its chatter, token, diff, and scope gates.
//! - [`scrutinizer`]: Loop 1, counterfactual attribution, online basis expansion, and the
//!   zero-plaintext federated export.
//! - [`merge_gate`]: the fail-closed reference-update gate and its key-lifecycle checks.
//! - [`jcs`]: RFC 8785 canonical JSON, the signing encoding for every wire type.
//!
//! Nothing here performs network or asynchronous work, and the crate forbids `unsafe`.

#![forbid(unsafe_code)]

pub mod cwcard;
pub mod dictionary;
mod encoding;
pub mod error;
pub mod extractor;
pub mod jcs;
mod linalg;
pub mod merge_gate;
pub mod pqc_quorum;
pub mod scrutinizer;
pub mod solver;

pub use cwcard::{
    MAX_CWCARD_TOKENS, MAX_LEASED_DIFF_LOC, StructuredDefectVectorV1, ZeroSmalltalkCwCardPacketV1,
    contains_conversational_smalltalk, cwcard_inner_commitment_sha256,
    validate_zero_smalltalk_cwcard,
};
pub use dictionary::{
    CANONICAL_RISK_AXES_V1, OmpDictionaryStateV1, seed_structural_collinearity_prior,
};
pub use error::OmpError;
pub use extractor::{RiskTier, classify_risk_tier, fuse_risk_vector};
pub use linalg::MIN_BASIS_NORM;
pub use merge_gate::{
    AllowedSigners, CwKeyDescriptorV1, KeyPurposeV1, MergeGatePolicy, OmpQuorumManifestV1,
    OmpQuorumReceiptV1, VerifiedRepoKeysMirrorV1, derive_cwkey1_id,
};
#[cfg(any(test, feature = "legacy-ed25519-quorum"))]
pub use merge_gate::{MergeGateInputs, verify_omp_quorum_merge_gate};
pub use scrutinizer::{AttributionRegime, DeltaD0ExportV1};
pub use solver::{
    CpOmpConfig, CpOmpRequest, CpOmpSolution, CreditTier, QuorumShape, ResidualProjectionMode,
    SubscriptionWaterfall, SubscriptionWaterfallSeatBudget, solve_cp_omp, solve_nnls_residual,
};

// The known-answer suite calls the v1 verifier through the public API. `cfg(test)` is set
// for this crate only when the vectors live here; an integration-test crate would not see it.
#[cfg(test)]
extern crate self as chinwag_omp;
#[cfg(test)]
mod pat10_vectors;
