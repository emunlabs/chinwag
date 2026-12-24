//! Deterministic 7-Store AI Plugin Compiler, Structural/Native Validator, and Ed25519/SLSA Provenance Signer.
#![forbid(unsafe_code)]

pub mod archive;
pub mod compiler;
pub mod manifest;
pub mod targets;
pub mod verification;

use thiserror::Error;

/// Domain-separation prefix for detached Ed25519 signatures on Chinwag plugin release bundles (`INV-PLUGIN-PROVENANCE-01`).
pub const PLUGIN_RELEASE_DOMAIN_TAG: &[u8] = b"CHINWAG_PLUGIN_RELEASE_V1\0";

/// Domain-separation prefix for Post-Quantum (`ML-DSA-65`) DSSE plugin release signatures (`CHWG-PQC-01` Wave 2 Check #9).
pub const PLUGIN_RELEASE_DOMAIN_TAG_V2: &[u8] = b"CHINWAG_PLUGIN_RELEASE_V2\0";

/// Signs a plugin release payload (or DSSE PAE) with `ML-DSA-65` under `CHINWAG_PLUGIN_RELEASE_V2\0`.
pub fn sign_plugin_release_mldsa65_v2(
    seed: &chinwag_pqc::mldsa::MlDsa65Seed,
    payload: &[u8],
) -> Result<chinwag_pqc::mldsa::MlDsa65Signature, PackError> {
    seed.sign_domain(PLUGIN_RELEASE_DOMAIN_TAG_V2, payload)
        .map_err(|e| PackError::ProvenanceVerification {
            detail: format!("ML-DSA-65 plugin release sign failed: {e}"),
        })
}

/// Verifies a `CHINWAG_PLUGIN_RELEASE_V2\0` `ML-DSA-65` signature strictly.
pub fn verify_plugin_release_mldsa65_v2(
    pubkey: &chinwag_pqc::mldsa::MlDsa65PublicKey,
    payload: &[u8],
    sig: &chinwag_pqc::mldsa::MlDsa65Signature,
) -> Result<(), PackError> {
    pubkey
        .verify_domain(PLUGIN_RELEASE_DOMAIN_TAG_V2, payload, sig)
        .map_err(|e| PackError::ProvenanceVerification {
            detail: format!("ML-DSA-65 plugin release verify failed: {e}"),
        })
}

/// Errors returned by `chinwag-plugin-pack` during manifest loading, deterministic compilation, or verification.
#[derive(Debug, Error)]
pub enum PackError {
    #[error("I/O error on `{path}`: {message}")]
    Io { path: String, message: String },

    #[error("symlink or non-regular file refused on `{path}`")]
    SymlinkOrUnsafeFile { path: String },

    #[error("manifest parse error in `{path}`: {message}")]
    ManifestParse { path: String, message: String },

    #[error("forbidden hook declaration (`PreToolUse`/`PostToolUse`/`hooks`) in `{context}`")]
    ForbiddenHook { context: String },

    #[error("forbidden environment interpolation (`${{...}}`/`$ENV_VAR`/`%VAR%`) in `{context}`")]
    ForbiddenEnvInterpolation { context: String },

    #[error("forbidden hardcoded workstation path or internal IP in `{context}`")]
    ForbiddenHardcodedHost { context: String },

    #[error("compliance policy violation (`INV-COPY-SOC2-01`) in `{context}`: {detail}")]
    ComplianceViolation { context: String, detail: String },

    #[error("OpenAI ChatGPT Apps policy violation in `{context}`: {detail}")]
    OpenAiPolicyViolation { context: String, detail: String },

    #[error("MCP Registry 2025-12-11 schema violation: {detail}")]
    McpRegistryViolation { detail: String },

    #[error("tool catalog or annotation drift detected: {detail}")]
    CatalogDrift { detail: String },

    #[error("archive construction or extraction failed: {detail}")]
    Archive { detail: String },

    #[error("non-deterministic double-build mismatch on `{artifact}`")]
    NonDeterministicBuild { artifact: String },

    #[error("cryptographic provenance or digest verification failed: {detail}")]
    ProvenanceVerification { detail: String },

    #[error("store validation failed for `{target}`: {detail}")]
    StoreValidation { target: String, detail: String },

    #[error("native CLI validator `{validator}` failed: {detail}")]
    NativeValidator { validator: String, detail: String },
}

#[cfg(test)]
mod pqc_v2_tests {
    use super::*;
    use chinwag_pqc::mldsa::MlDsa65Seed;

    #[test]
    fn check_09_plugin_release_dsse_v2_mldsa65_roundtrip_and_tamper() {
        let seed = MlDsa65Seed::from_bytes([0x81u8; 32]).unwrap();
        let rogue = MlDsa65Seed::from_bytes([0x82u8; 32]).unwrap();
        let pae = verification::dsse_pae("application/vnd.in-toto+json", b"{\"slsa\":\"v1\"}");
        let sig = sign_plugin_release_mldsa65_v2(&seed, &pae).unwrap();
        verify_plugin_release_mldsa65_v2(&seed.verifying_key(), &pae, &sig).unwrap();
        assert!(verify_plugin_release_mldsa65_v2(&rogue.verifying_key(), &pae, &sig).is_err());
        assert!(
            verify_plugin_release_mldsa65_v2(&seed.verifying_key(), b"tampered", &sig).is_err()
        );
    }
}
