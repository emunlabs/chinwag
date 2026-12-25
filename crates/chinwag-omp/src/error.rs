// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use thiserror::Error;

pub const ERR_CHWG_CHATTER_REJECTED: &str = "ERR_CHWG_CHATTER_REJECTED";
pub const ERR_CHWG_CWCARD_TOKEN_BUDGET_EXCEEDED: &str = "ERR_CHWG_CWCARD_TOKEN_BUDGET_EXCEEDED";
pub const ERR_CHWG_DIFF_LOC_BUDGET_EXCEEDED: &str = "ERR_CHWG_DIFF_LOC_BUDGET_EXCEEDED";
pub const ERR_CHWG_FILE_SCOPE_VIOLATION: &str = "ERR_CHWG_FILE_SCOPE_VIOLATION";
pub const ERR_CHWG_MISSING_CWCARD_HANDOFF: &str = "ERR_CHWG_MISSING_CWCARD_HANDOFF";
pub const ERR_CHWG_SANDBOX_TEST_OR_TREE_OID_MISMATCH: &str =
    "ERR_CHWG_SANDBOX_TEST_OR_TREE_OID_MISMATCH";
pub const ERR_CHWG_INVALID_QUORUM_CARDINALITY: &str = "ERR_CHWG_INVALID_QUORUM_CARDINALITY";
pub const ERR_CHWG_COLLINEAR_MODEL_FAMILY_REJECTED: &str =
    "ERR_CHWG_COLLINEAR_MODEL_FAMILY_REJECTED";
pub const ERR_CHWG_DEGENERATE_COLLINEAR_BASIS: &str = "ERR_CHWG_DEGENERATE_COLLINEAR_BASIS";
pub const EXIT_QUORUM_RESIDUAL_EXCEEDED: &str = "EXIT_QUORUM_RESIDUAL_EXCEEDED";
pub const ERR_CHWG_OWNER_FREEZE_ACTIVE: &str = "ERR_CHWG_OWNER_FREEZE_ACTIVE";
pub const ERR_CHWG_KEY_FLOOR_ROLLBACK: &str = "ERR_CHWG_KEY_FLOOR_ROLLBACK";
pub const ERR_CHWG_TOMBSTONED_SEAT_KEY: &str = "ERR_CHWG_TOMBSTONED_SEAT_KEY";
pub const ERR_CHWG_FORBIDDEN_DOT_QUORUM_FILE: &str = "ERR_CHWG_FORBIDDEN_DOT_QUORUM_FILE";
pub const ERR_CHWG_SOLE_KEYPAIR_PER_SEAT_VIOLATION: &str =
    "ERR_CHWG_SOLE_KEYPAIR_PER_SEAT_VIOLATION";

/// Every failure in this crate. [`OmpError::code`] is the stable machine-readable identifier.
#[derive(Clone, Debug, PartialEq, Error)]
#[non_exhaustive]
pub enum OmpError {
    #[error("ERR_CHWG_CHATTER_REJECTED")]
    ChatterRejected,
    #[error("ERR_CHWG_CWCARD_TOKEN_BUDGET_EXCEEDED")]
    CwcardTokenBudgetExceeded,
    #[error("ERR_CHWG_DIFF_LOC_BUDGET_EXCEEDED")]
    DiffLocBudgetExceeded,
    #[error("ERR_CHWG_FILE_SCOPE_VIOLATION")]
    FileScopeViolation,
    #[error("ERR_CHWG_CWCARD_SCHEMA_INVALID: {0}")]
    CwcardSchemaInvalid(&'static str),
    #[error("ERR_CHWG_CWCARD_SIGNATURE_INVALID")]
    CwcardSignatureInvalid,
    #[error("ERR_CHWG_MISSING_CWCARD_HANDOFF")]
    MissingCwcardHandoff,
    #[error("ERR_CHWG_SANDBOX_TEST_OR_TREE_OID_MISMATCH")]
    SandboxTestOrTreeOidMismatch,
    #[error("ERR_CHWG_INVALID_QUORUM_CARDINALITY")]
    InvalidQuorumCardinality,
    #[error("ERR_CHWG_COLLINEAR_MODEL_FAMILY_REJECTED")]
    CollinearModelFamilyRejected,
    #[error("ERR_CHWG_DEGENERATE_COLLINEAR_BASIS")]
    DegenerateCollinearBasis,
    #[error("EXIT_QUORUM_RESIDUAL_EXCEEDED: residual {residual_norm} > eps_policy {eps_policy}")]
    QuorumResidualExceeded { residual_norm: f64, eps_policy: f64 },
    #[error(
        "EXIT_QUORUM_RESIDUAL_EXCEEDED: manifest eps_policy {manifest_eps} is looser than the required tier threshold {required_eps}"
    )]
    EpsPolicyTooLoose {
        manifest_eps: f64,
        required_eps: f64,
    },
    #[error(
        "EXIT_QUORUM_RESIDUAL_EXCEEDED: pairwise sycophancy {max_sycophancy} > sigma_max {sigma_max}"
    )]
    SycophancyCeilingExceeded { max_sycophancy: f64, sigma_max: f64 },
    #[error("ERR_CHWG_OWNER_FREEZE_ACTIVE")]
    OwnerFreezeActive,
    #[error("ERR_CHWG_KEY_FLOOR_ROLLBACK")]
    KeyFloorRollback,
    #[error("ERR_CHWG_TOMBSTONED_SEAT_KEY")]
    TombstonedSeatKey,
    #[error("ERR_CHWG_FORBIDDEN_DOT_QUORUM_FILE")]
    ForbiddenDotQuorumFile,
    #[error("ERR_CHWG_QUORUM_SIGNATURE_INVALID")]
    QuorumSignatureInvalid,
    #[error("ERR_CHWG_SOLE_KEYPAIR_PER_SEAT_VIOLATION")]
    SoleKeypairPerSeatViolation,
    #[error("ERR_CHWG_SEAT_KEY_NOT_ALLOWED")]
    SeatKeyNotAllowed,
    #[error("ERR_CHWG_SEAT_KEY_BINDING_INVALID: {0}")]
    SeatKeyBindingInvalid(&'static str),
    #[error("ERR_CHWG_UNKNOWN_SEAT")]
    UnknownSeat,
    #[error("ERR_CHWG_SEAT_INELIGIBLE")]
    SeatIneligible,
    #[error("ERR_CHWG_SEAT_BUDGET_EXHAUSTED")]
    SeatBudgetExhausted,
    #[error("ERR_CHWG_FROZEN_CLASSICAL_SCHEME_REJECTED: {0}")]
    FrozenClassicalSchemeRejected(&'static str),
    #[error("ERR_CHWG_APPROVAL_CONTEXT_MISMATCH: {0}")]
    ApprovalContextMismatch(&'static str),
    #[error("ERR_CHWG_APPROVAL_EXPIRED_OR_NOT_YET_VALID")]
    ApprovalExpiredOrNotYetValid,
    #[error("ERR_CHWG_DUPLICATE_PRINCIPAL_VIOLATION")]
    DuplicatePrincipalViolation,
    #[error("ERR_CHWG_DICTIONARY_INVALID: {0}")]
    DictionaryInvalid(&'static str),
    #[error("ERR_CHWG_DICTIONARY_SIGNATURE_INVALID")]
    DictionarySignatureInvalid,
    #[error("ERR_CHWG_MANIFEST_INVALID: {0}")]
    ManifestInvalid(&'static str),
    #[error("ERR_CHWG_KEYS_MIRROR_INVALID: {0}")]
    KeysMirrorInvalid(&'static str),
    #[error("ERR_CHWG_ALLOWED_SIGNERS_INVALID: line {line}")]
    AllowedSignersInvalid { line: usize },
    #[error("ERR_CHWG_FEDERATED_EXPORT_INVALID: {0}")]
    FederatedExportInvalid(&'static str),
    #[error("ERR_CHWG_CANONICALIZATION: {0}")]
    Canonicalization(&'static str),
    #[error("ERR_CHWG_INVALID_INPUT: {0}")]
    InvalidInput(&'static str),
    #[error("ERR_CHWG_PERSISTENCE: {0:?}")]
    Persistence(std::io::ErrorKind),
}

impl OmpError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ChatterRejected => ERR_CHWG_CHATTER_REJECTED,
            Self::CwcardTokenBudgetExceeded => ERR_CHWG_CWCARD_TOKEN_BUDGET_EXCEEDED,
            Self::DiffLocBudgetExceeded => ERR_CHWG_DIFF_LOC_BUDGET_EXCEEDED,
            Self::FileScopeViolation => ERR_CHWG_FILE_SCOPE_VIOLATION,
            Self::CwcardSchemaInvalid(_) => "ERR_CHWG_CWCARD_SCHEMA_INVALID",
            Self::CwcardSignatureInvalid => "ERR_CHWG_CWCARD_SIGNATURE_INVALID",
            Self::MissingCwcardHandoff => ERR_CHWG_MISSING_CWCARD_HANDOFF,
            Self::SandboxTestOrTreeOidMismatch => ERR_CHWG_SANDBOX_TEST_OR_TREE_OID_MISMATCH,
            Self::InvalidQuorumCardinality => ERR_CHWG_INVALID_QUORUM_CARDINALITY,
            Self::CollinearModelFamilyRejected => ERR_CHWG_COLLINEAR_MODEL_FAMILY_REJECTED,
            Self::DegenerateCollinearBasis => ERR_CHWG_DEGENERATE_COLLINEAR_BASIS,
            Self::QuorumResidualExceeded { .. }
            | Self::EpsPolicyTooLoose { .. }
            | Self::SycophancyCeilingExceeded { .. } => EXIT_QUORUM_RESIDUAL_EXCEEDED,
            Self::OwnerFreezeActive => ERR_CHWG_OWNER_FREEZE_ACTIVE,
            Self::KeyFloorRollback => ERR_CHWG_KEY_FLOOR_ROLLBACK,
            Self::TombstonedSeatKey => ERR_CHWG_TOMBSTONED_SEAT_KEY,
            Self::ForbiddenDotQuorumFile => ERR_CHWG_FORBIDDEN_DOT_QUORUM_FILE,
            Self::QuorumSignatureInvalid => "ERR_CHWG_QUORUM_SIGNATURE_INVALID",
            Self::SoleKeypairPerSeatViolation => ERR_CHWG_SOLE_KEYPAIR_PER_SEAT_VIOLATION,
            Self::SeatKeyNotAllowed => "ERR_CHWG_SEAT_KEY_NOT_ALLOWED",
            Self::SeatKeyBindingInvalid(_) => "ERR_CHWG_SEAT_KEY_BINDING_INVALID",
            Self::UnknownSeat => "ERR_CHWG_UNKNOWN_SEAT",
            Self::SeatIneligible => "ERR_CHWG_SEAT_INELIGIBLE",
            Self::SeatBudgetExhausted => "ERR_CHWG_SEAT_BUDGET_EXHAUSTED",
            Self::FrozenClassicalSchemeRejected(_) => "ERR_CHWG_FROZEN_CLASSICAL_SCHEME_REJECTED",
            Self::ApprovalContextMismatch(_) => "ERR_CHWG_APPROVAL_CONTEXT_MISMATCH",
            Self::ApprovalExpiredOrNotYetValid => "ERR_CHWG_APPROVAL_EXPIRED_OR_NOT_YET_VALID",
            Self::DuplicatePrincipalViolation => "ERR_CHWG_DUPLICATE_PRINCIPAL_VIOLATION",
            Self::DictionaryInvalid(_) => "ERR_CHWG_DICTIONARY_INVALID",
            Self::DictionarySignatureInvalid => "ERR_CHWG_DICTIONARY_SIGNATURE_INVALID",
            Self::ManifestInvalid(_) => "ERR_CHWG_MANIFEST_INVALID",
            Self::KeysMirrorInvalid(_) => "ERR_CHWG_KEYS_MIRROR_INVALID",
            Self::AllowedSignersInvalid { .. } => "ERR_CHWG_ALLOWED_SIGNERS_INVALID",
            Self::FederatedExportInvalid(_) => "ERR_CHWG_FEDERATED_EXPORT_INVALID",
            Self::Canonicalization(_) => "ERR_CHWG_CANONICALIZATION",
            Self::InvalidInput(_) => "ERR_CHWG_INVALID_INPUT",
            Self::Persistence(_) => "ERR_CHWG_PERSISTENCE",
        }
    }

    /// Label a Git/Jujutsu reference-update hook reports when it aborts on this error.
    ///
    /// CHWG-PAT-10 Claim 22 folds collinear co-signers into `EXIT_QUORUM_RESIDUAL_EXCEEDED`;
    /// every other failure keeps its own code.
    #[must_use]
    pub const fn reference_update_exit_label(&self) -> &'static str {
        match self {
            Self::CollinearModelFamilyRejected => EXIT_QUORUM_RESIDUAL_EXCEEDED,
            other => other.code(),
        }
    }
}
