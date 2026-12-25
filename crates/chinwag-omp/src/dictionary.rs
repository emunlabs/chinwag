// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Empirical defect-catch basis dictionary `D_t` and sycophancy tensor `Sigma` (CHWG-PAT-10 §6.1).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::encoding::{
    ct_eq, domain_separated, is_lower_hex, is_valid_seat_id, sign_hex, verify_strict_hex,
};
use crate::error::OmpError;
use crate::jcs;
use crate::linalg::{all_finite, dot, l2_norm, normalized};

pub const OMP_DICTIONARY_SCHEMA_V1: &str = "chinwag-omp-dictionary/v1";

/// Baseline risk axes, in wire order. Online basis expansion appends after these.
pub const CANONICAL_RISK_AXES_V1: [&str; 8] = [
    "AST_LIFETIME_MEMORY",
    "ASYNC_CONCURRENCY_LOCK",
    "CRYPTO_AUTH_BOUNDARY",
    "SCHEMA_CRDT_MIGRATION",
    "FFI_KERNEL_SANDBOX",
    "ERROR_PROPAGATION_PANIC",
    "UI_GEOMETRY_STATE",
    "ALGORITHMIC_COMPLEXITY_EDGE",
];

pub const BASELINE_AXIS_COUNT: usize = CANONICAL_RISK_AXES_V1.len();
pub const DEFAULT_SIGMA_SAME_CHECKPOINT: f64 = 10.0;
pub const DEFAULT_SIGMA_SAME_VENDOR: f64 = 2.5;
/// Largest accepted deviation of `||g_m||_2` (and of `||f||_2`) from 1.
pub const UNIT_NORM_TOLERANCE: f64 = 1e-6;
pub const MAX_SEATS: usize = 256;
pub const MAX_RISK_AXES: usize = 256;
pub const MAX_DICTIONARY_JSON_BYTES: usize = 64 * 1024 * 1024;
/// Longest accepted model-family or checkpoint label.
pub const MAX_MODEL_LABEL_BYTES: usize = 64;

/// Schema for the table a host store uses to persist dictionary epochs. This crate carries no
/// SQLite driver; the owner of `.chinwag/state.crdb` binds [`OmpDictionarySqliteRowV1`] to it.
pub const OMP_DICTIONARY_SQLITE_DDL: &str = "CREATE TABLE IF NOT EXISTS omp_dictionary_state_v1 (\
repo_id_blake3 TEXT NOT NULL, \
epoch INTEGER NOT NULL, \
content_blake3 TEXT NOT NULL, \
canonical_json BLOB NOT NULL, \
PRIMARY KEY (repo_id_blake3, epoch))";

const DICTIONARY_SIG_DOMAIN: &[u8] = b"chinwag-omp-dictionary-sig-v1\0";
const DICTIONARY_DIGEST_DOMAIN: &[u8] = b"chinwag-omp-dictionary-blake3-v1\0";
const SIGNATURE_PROPERTY: &str = "controller_sig_ed25519";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpDictionaryStateV1 {
    pub schema: String,
    pub repo_id_blake3: String,
    pub epoch: u64,
    pub risk_axis_slugs: Vec<String>,
    pub seat_ids: Vec<String>,
    pub model_families: Vec<String>,
    pub basis_columns: Vec<Vec<f64>>,
    pub sycophancy_penalty: Vec<Vec<Vec<f64>>>,
    pub precision_weights: Vec<Vec<f64>>,
    pub controller_sig_ed25519: String,
}

/// One seat's entry when seeding a baseline dictionary.
#[derive(Clone, Debug, PartialEq)]
pub struct SeatRegistrationV1 {
    pub seat_id: String,
    pub model_family: String,
    pub checkpoint: String,
    /// Capability prior over the eight baseline axes. Any positive length; it is normalized.
    pub capability_prior: Vec<f64>,
}

/// A dictionary epoch as a host SQLite store persists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmpDictionarySqliteRowV1 {
    pub repo_id_blake3: String,
    pub epoch: u64,
    pub content_blake3: String,
    pub canonical_json: Vec<u8>,
}

/// Structural family-collinearity prior `Sigma^(0)` (CHWG-PAT-10 [0020]).
///
/// The diagonal is zero. Off the diagonal, seats on one checkpoint get `sigma_same_ckpt`, seats
/// in one model family on different checkpoints get `sigma_same_vendor`, and seats in different
/// families get `|<g_m, g_n>|^2`. The value is identical along every axis.
///
/// Labels are compared after trimming whitespace and folding ASCII case, so `"OpenAI"` and
/// `"openai "` are one family. This function is callable without a dictionary, so it cannot rely
/// on [`is_canonical_model_label`] having run: a seat whose folded checkpoint or family is still
/// not a canonical label gives no evidence of independence, and every pair it belongs to takes
/// `sigma_same_ckpt`.
pub fn seed_structural_collinearity_prior(
    checkpoints: &[String],
    model_families: &[String],
    basis_columns: &[Vec<f64>],
    sigma_same_ckpt: f64,
    sigma_same_vendor: f64,
) -> Result<Vec<Vec<Vec<f64>>>, OmpError> {
    const SHAPE: OmpError = OmpError::InvalidInput("collinearity prior inputs disagree in shape");
    let seat_count = basis_columns.len();
    let axis_count = basis_columns.first().map_or(0, Vec::len);
    if seat_count == 0
        || axis_count == 0
        || checkpoints.len() != seat_count
        || model_families.len() != seat_count
        || basis_columns
            .iter()
            .any(|column| column.len() != axis_count || !all_finite(column))
    {
        return Err(SHAPE);
    }
    for sigma in [sigma_same_ckpt, sigma_same_vendor] {
        if !sigma.is_finite() || sigma < 0.0 {
            return Err(OmpError::InvalidInput(
                "collinearity prior must be finite and non-negative",
            ));
        }
    }
    let fold = |label: &String| label.trim().to_ascii_lowercase();
    let checkpoints: Vec<String> = checkpoints.iter().map(fold).collect();
    let model_families: Vec<String> = model_families.iter().map(fold).collect();
    let trusted: Vec<bool> = checkpoints
        .iter()
        .zip(&model_families)
        .map(|(checkpoint, family)| {
            is_canonical_model_label(checkpoint) && is_canonical_model_label(family)
        })
        .collect();
    let mut prior = Vec::with_capacity(seat_count);
    for m in 0..seat_count {
        let mut row = Vec::with_capacity(seat_count);
        for n in 0..seat_count {
            let value = if m == n {
                0.0
            } else if !(trusted[m] && trusted[n]) || checkpoints[m] == checkpoints[n] {
                sigma_same_ckpt
            } else if model_families[m] == model_families[n] {
                sigma_same_vendor
            } else {
                dot(&basis_columns[m], &basis_columns[n]).powi(2)
            };
            row.push(vec![value; axis_count]);
        }
        prior.push(row);
    }
    Ok(prior)
}

impl OmpDictionaryStateV1 {
    /// Builds epoch 0 over the eight baseline axes with normalized columns, the structural
    /// collinearity prior, and unit precision weights. The result is unsigned.
    ///
    /// Every registration's `model_family` and `checkpoint` must satisfy
    /// [`is_canonical_model_label`]. Checkpoints are not stored in the dictionary, so this is the
    /// only place they can be checked.
    pub fn seed_baseline(
        repo_id_blake3: &str,
        seats: &[SeatRegistrationV1],
        sigma_same_ckpt: f64,
        sigma_same_vendor: f64,
    ) -> Result<Self, OmpError> {
        let mut basis_columns = Vec::with_capacity(seats.len());
        for seat in seats {
            if !is_canonical_model_label(&seat.model_family)
                || !is_canonical_model_label(&seat.checkpoint)
            {
                return Err(OmpError::DictionaryInvalid(
                    "model family and checkpoint must be canonical lowercase labels",
                ));
            }
            if seat.capability_prior.len() != BASELINE_AXIS_COUNT
                || !all_finite(&seat.capability_prior)
            {
                return Err(OmpError::DictionaryInvalid(
                    "capability prior must hold eight finite values",
                ));
            }
            basis_columns.push(normalized(&seat.capability_prior).ok_or(
                OmpError::DictionaryInvalid("capability prior has no direction"),
            )?);
        }
        let checkpoints: Vec<String> = seats.iter().map(|seat| seat.checkpoint.clone()).collect();
        let model_families: Vec<String> =
            seats.iter().map(|seat| seat.model_family.clone()).collect();
        let sycophancy_penalty = seed_structural_collinearity_prior(
            &checkpoints,
            &model_families,
            &basis_columns,
            sigma_same_ckpt,
            sigma_same_vendor,
        )?;
        let dictionary = Self {
            schema: OMP_DICTIONARY_SCHEMA_V1.to_owned(),
            repo_id_blake3: repo_id_blake3.to_owned(),
            epoch: 0,
            risk_axis_slugs: CANONICAL_RISK_AXES_V1
                .iter()
                .map(|slug| (*slug).to_owned())
                .collect(),
            seat_ids: seats.iter().map(|seat| seat.seat_id.clone()).collect(),
            model_families,
            basis_columns,
            sycophancy_penalty,
            precision_weights: vec![vec![1.0; BASELINE_AXIS_COUNT]; seats.len()],
            controller_sig_ed25519: String::new(),
        };
        dictionary.validate()?;
        Ok(dictionary)
    }

    #[must_use]
    pub fn axis_count(&self) -> usize {
        self.risk_axis_slugs.len()
    }

    #[must_use]
    pub fn seat_count(&self) -> usize {
        self.seat_ids.len()
    }

    #[must_use]
    pub fn seat_index(&self, seat_id: &str) -> Option<usize> {
        self.seat_ids.iter().position(|seat| seat == seat_id)
    }

    /// Checks every structural invariant. It does not verify the controller signature.
    pub fn validate(&self) -> Result<(), OmpError> {
        let invalid = |reason| Err(OmpError::DictionaryInvalid(reason));
        if self.schema != OMP_DICTIONARY_SCHEMA_V1 {
            return invalid("unexpected schema");
        }
        if !is_lower_hex(&self.repo_id_blake3, 32) {
            return invalid("repo_id_blake3 must be 64 lowercase hex characters");
        }
        let axis_count = self.axis_count();
        if !(BASELINE_AXIS_COUNT..=MAX_RISK_AXES).contains(&axis_count) {
            return invalid("axis count out of range");
        }
        if self.risk_axis_slugs[..BASELINE_AXIS_COUNT] != CANONICAL_RISK_AXES_V1 {
            return invalid("baseline risk axes are missing or reordered");
        }
        if !self
            .risk_axis_slugs
            .iter()
            .all(|slug| is_valid_axis_slug(slug))
            || !all_unique(&self.risk_axis_slugs)
        {
            return invalid("risk axis slugs must be unique upper snake case");
        }
        let seat_count = self.seat_count();
        if !(1..=MAX_SEATS).contains(&seat_count) {
            return invalid("seat count out of range");
        }
        if !self.seat_ids.iter().all(|seat| is_valid_seat_id(seat)) || !all_unique(&self.seat_ids) {
            return invalid("seat identifiers must be unique canonical seat names");
        }
        if self.model_families.len() != seat_count
            || !self
                .model_families
                .iter()
                .all(|family| is_canonical_model_label(family))
        {
            return invalid("model families must give every seat a canonical lowercase label");
        }
        if self.basis_columns.len() != seat_count {
            return invalid("basis columns must cover every seat");
        }
        for column in &self.basis_columns {
            if column.len() != axis_count || !all_finite(column) {
                return invalid("basis column has the wrong shape or a non-finite entry");
            }
            if (l2_norm(column) - 1.0).abs() > UNIT_NORM_TOLERANCE {
                return invalid("basis column is not unit length");
            }
        }
        if self.sycophancy_penalty.len() != seat_count {
            return invalid("sycophancy tensor must cover every seat");
        }
        for row in &self.sycophancy_penalty {
            if row.len() != seat_count {
                return invalid("sycophancy tensor must be square");
            }
            for cell in row {
                if cell.len() != axis_count
                    || !cell.iter().all(|value| value.is_finite() && *value >= 0.0)
                {
                    return invalid("sycophancy penalties must be finite and non-negative");
                }
            }
        }
        if self.precision_weights.len() != seat_count {
            return invalid("precision weights must cover every seat");
        }
        for weights in &self.precision_weights {
            if weights.len() != axis_count
                || !weights
                    .iter()
                    .all(|value| value.is_finite() && (0.0..=1.0).contains(value))
            {
                return invalid("precision weights must lie in [0, 1]");
            }
        }
        if !self.controller_sig_ed25519.is_empty()
            && !is_lower_hex(&self.controller_sig_ed25519, 64)
        {
            return invalid("controller signature must be 128 lowercase hex characters");
        }
        Ok(())
    }

    /// Detached-signature preimage: domain tag, then JCS of the state without its signature.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, OmpError> {
        self.validate()?;
        let canonical = jcs::to_canonical_bytes_without(self, &[SIGNATURE_PROPERTY])?;
        Ok(domain_separated(DICTIONARY_SIG_DOMAIN, &canonical))
    }

    pub fn sign(&mut self, controller: &SigningKey) -> Result<(), OmpError> {
        self.controller_sig_ed25519 = sign_hex(controller, &self.signing_bytes()?);
        Ok(())
    }

    pub fn verify_signature(&self, controller: &VerifyingKey) -> Result<(), OmpError> {
        let message = self.signing_bytes()?;
        if verify_strict_hex(controller, &message, &self.controller_sig_ed25519) {
            Ok(())
        } else {
            Err(OmpError::DictionarySignatureInvalid)
        }
    }

    /// BLAKE3 of the signed content, hex encoded. Independent of the signature bytes.
    pub fn content_blake3(&self) -> Result<String, OmpError> {
        self.validate()?;
        let canonical = jcs::to_canonical_bytes_without(self, &[SIGNATURE_PROPERTY])?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(DICTIONARY_DIGEST_DOMAIN);
        hasher.update(&canonical);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn to_canonical_json(&self) -> Result<Vec<u8>, OmpError> {
        self.validate()?;
        jcs::to_canonical_bytes(self)
    }

    /// Accepts only the exact canonical encoding of a structurally valid dictionary.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self, OmpError> {
        if bytes.len() > MAX_DICTIONARY_JSON_BYTES {
            return Err(OmpError::DictionaryInvalid(
                "encoded dictionary is too large",
            ));
        }
        let dictionary: Self = jcs::parse_canonical(bytes)?;
        dictionary.validate()?;
        Ok(dictionary)
    }

    /// Writes the canonical encoding through a synced sibling temporary file and a rename.
    pub fn write_json_file(&self, path: &Path) -> Result<(), OmpError> {
        let bytes = self.to_canonical_json()?;
        let file_name = path
            .file_name()
            .ok_or(OmpError::Persistence(std::io::ErrorKind::InvalidInput))?;
        let mut temporary_name = std::ffi::OsString::from(".");
        temporary_name.push(file_name);
        temporary_name.push(".tmp");
        let temporary = path.with_file_name(temporary_name);
        let io = |error: std::io::Error| OmpError::Persistence(error.kind());
        let mut file = fs::File::create(&temporary).map_err(io)?;
        file.write_all(&bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        drop(file);
        fs::rename(&temporary, path).map_err(io)
    }

    pub fn read_json_file(path: &Path) -> Result<Self, OmpError> {
        let io = |error: std::io::Error| OmpError::Persistence(error.kind());
        let length = fs::metadata(path).map_err(io)?.len();
        if length > MAX_DICTIONARY_JSON_BYTES as u64 {
            return Err(OmpError::DictionaryInvalid(
                "encoded dictionary is too large",
            ));
        }
        Self::from_canonical_json(&fs::read(path).map_err(io)?)
    }

    pub fn to_sqlite_row(&self) -> Result<OmpDictionarySqliteRowV1, OmpError> {
        Ok(OmpDictionarySqliteRowV1 {
            repo_id_blake3: self.repo_id_blake3.clone(),
            epoch: self.epoch,
            content_blake3: self.content_blake3()?,
            canonical_json: self.to_canonical_json()?,
        })
    }

    /// Decodes a stored row and rejects it unless every indexed column matches the payload.
    pub fn from_sqlite_row(row: &OmpDictionarySqliteRowV1) -> Result<Self, OmpError> {
        let dictionary = Self::from_canonical_json(&row.canonical_json)?;
        let digest = dictionary.content_blake3()?;
        if dictionary.repo_id_blake3 != row.repo_id_blake3
            || dictionary.epoch != row.epoch
            || !ct_eq(digest.as_bytes(), row.content_blake3.as_bytes())
        {
            return Err(OmpError::DictionaryInvalid(
                "stored row columns disagree with the payload",
            ));
        }
        Ok(dictionary)
    }
}

/// Repository-invariant slugs minted by basis expansion share this grammar with the baseline.
pub(crate) fn is_valid_axis_slug(slug: &str) -> bool {
    (3..=64).contains(&slug.len())
        && slug.as_bytes()[0].is_ascii_uppercase()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Canonical model-family and checkpoint grammar: `[a-z0-9][a-z0-9._-]{0,63}`.
///
/// One spelling per label is what lets family and checkpoint equality be decided bytewise.
/// Uppercase, whitespace, and non-ASCII look-alikes would each let two seats of one family
/// present as two families.
#[must_use]
pub fn is_canonical_model_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    let lower_or_digit = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    bytes.len() <= MAX_MODEL_LABEL_BYTES
        && bytes.first().is_some_and(lower_or_digit)
        && bytes
            .iter()
            .all(|byte| lower_or_digit(byte) || b"._-".contains(byte))
}

fn all_unique(values: &[String]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    type DictionaryMutator = Box<dyn Fn(&mut OmpDictionaryStateV1)>;

    fn seat(id: &str, family: &str, checkpoint: &str, prior: [f64; 8]) -> SeatRegistrationV1 {
        SeatRegistrationV1 {
            seat_id: id.to_owned(),
            model_family: family.to_owned(),
            checkpoint: checkpoint.to_owned(),
            capability_prior: prior.to_vec(),
        }
    }

    fn sample() -> OmpDictionaryStateV1 {
        OmpDictionaryStateV1::seed_baseline(
            &"ab".repeat(32),
            &[
                seat(
                    "A1",
                    "fam-a",
                    "ckpt-a1",
                    [3.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                seat(
                    "A2",
                    "fam-a",
                    "ckpt-a1",
                    [3.0, 4.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                seat(
                    "A3",
                    "fam-a",
                    "ckpt-a3",
                    [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
                seat(
                    "B1",
                    "fam-b",
                    "ckpt-b1",
                    [0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
                ),
            ],
            DEFAULT_SIGMA_SAME_CHECKPOINT,
            DEFAULT_SIGMA_SAME_VENDOR,
        )
        .unwrap()
    }

    #[test]
    fn structural_prior_follows_checkpoint_vendor_and_cross_family_rules() {
        let dictionary = sample();
        assert_eq!(dictionary.basis_columns[0][..2], [0.6, 0.8]);
        let sigma = &dictionary.sycophancy_penalty;
        assert_eq!(sigma[0][0], vec![0.0; 8]);
        assert_eq!(sigma[0][1], vec![10.0; 8]);
        assert_eq!(sigma[1][0], vec![10.0; 8]);
        assert_eq!(sigma[0][2], vec![2.5; 8]);
        let cross = sigma[0][3][0];
        assert!((cross - 0.64).abs() < 1e-12, "{cross}");
        assert_eq!(sigma[3][0], sigma[0][3]);
        assert_eq!(sigma[2][3], vec![0.0; 8]);
    }

    #[test]
    fn structural_prior_rejects_mismatched_shapes() {
        let columns = vec![vec![1.0, 0.0], vec![0.0, 1.0]];
        let labels = vec!["x".to_owned(), "y".to_owned()];
        assert!(
            seed_structural_collinearity_prior(&labels[..1], &labels, &columns, 10.0, 2.5).is_err()
        );
        assert!(
            seed_structural_collinearity_prior(&labels, &labels, &columns, f64::NAN, 2.5).is_err()
        );
        assert!(
            seed_structural_collinearity_prior(&labels, &labels, &columns, 10.0, -1.0).is_err()
        );
    }

    #[test]
    fn validate_rejects_each_broken_invariant() {
        let cases: Vec<(&str, DictionaryMutator)> = vec![
            ("schema", Box::new(|d| d.schema.push('x'))),
            ("repo id", Box::new(|d| d.repo_id_blake3 = "AB".repeat(32))),
            ("axis order", Box::new(|d| d.risk_axis_slugs.swap(0, 1))),
            (
                "duplicate seat",
                Box::new(|d| d.seat_ids[1] = "A1".to_owned()),
            ),
            (
                "lowercase seat",
                Box::new(|d| d.seat_ids[1] = "a2".to_owned()),
            ),
            ("family count", Box::new(|d| d.model_families.truncate(3))),
            ("non-unit column", Box::new(|d| d.basis_columns[0][0] = 0.7)),
            ("nan column", Box::new(|d| d.basis_columns[0][0] = f64::NAN)),
            (
                "negative sigma",
                Box::new(|d| d.sycophancy_penalty[0][1][0] = -0.1),
            ),
            (
                "ragged sigma",
                Box::new(|d| d.sycophancy_penalty[0][1].truncate(7)),
            ),
            (
                "precision range",
                Box::new(|d| d.precision_weights[0][0] = 1.5),
            ),
            (
                "signature form",
                Box::new(|d| d.controller_sig_ed25519 = "zz".to_owned()),
            ),
        ];
        for (label, mutate) in cases {
            let mut dictionary = sample();
            mutate(&mut dictionary);
            assert!(
                matches!(dictionary.validate(), Err(OmpError::DictionaryInvalid(_))),
                "{label}"
            );
        }
    }

    #[test]
    fn controller_signature_binds_content_and_rejects_wrong_key_and_tampering() {
        let controller = SigningKey::from_bytes(&[7; 32]);
        let mut dictionary = sample();
        dictionary.sign(&controller).unwrap();
        dictionary
            .verify_signature(&controller.verifying_key())
            .unwrap();

        let stranger = SigningKey::from_bytes(&[8; 32]).verifying_key();
        assert_eq!(
            dictionary.verify_signature(&stranger),
            Err(OmpError::DictionarySignatureInvalid)
        );

        let mut replayed = dictionary.clone();
        replayed.epoch += 1;
        assert_eq!(
            replayed.verify_signature(&controller.verifying_key()),
            Err(OmpError::DictionarySignatureInvalid)
        );

        let mut softened = dictionary.clone();
        softened.sycophancy_penalty[0][1][0] = 0.0;
        assert_eq!(
            softened.verify_signature(&controller.verifying_key()),
            Err(OmpError::DictionarySignatureInvalid)
        );

        let mut unsigned = dictionary;
        unsigned.controller_sig_ed25519.clear();
        assert_eq!(
            unsigned.verify_signature(&controller.verifying_key()),
            Err(OmpError::DictionarySignatureInvalid)
        );
    }

    #[test]
    fn canonical_json_and_sqlite_row_round_trip_and_reject_drift() {
        let controller = SigningKey::from_bytes(&[7; 32]);
        let mut dictionary = sample();
        dictionary.sign(&controller).unwrap();

        let bytes = dictionary.to_canonical_json().unwrap();
        assert_eq!(
            OmpDictionaryStateV1::from_canonical_json(&bytes).unwrap(),
            dictionary
        );
        let mut padded = bytes.clone();
        padded.push(b'\n');
        assert!(OmpDictionaryStateV1::from_canonical_json(&padded).is_err());

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("omp-dictionary.json");
        dictionary.write_json_file(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            OmpDictionaryStateV1::read_json_file(&path).unwrap(),
            dictionary
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        let row = dictionary.to_sqlite_row().unwrap();
        assert_eq!(
            OmpDictionaryStateV1::from_sqlite_row(&row).unwrap(),
            dictionary
        );
        let mut wrong_epoch = row.clone();
        wrong_epoch.epoch = 9;
        assert!(OmpDictionaryStateV1::from_sqlite_row(&wrong_epoch).is_err());
        let mut wrong_digest = row;
        wrong_digest.content_blake3 = "00".repeat(32);
        assert!(OmpDictionaryStateV1::from_sqlite_row(&wrong_digest).is_err());
    }

    // SOP-MERGE-01 F-01: family and checkpoint labels are canonical lowercase identifiers.

    const NON_CANONICAL_LABELS: [&str; 14] = [
        "OpenAI",
        "OPENAI",
        "openai ",
        " openai",
        "open ai",
        "open\tai",
        "openai\n",
        "",
        "-openai",
        ".openai",
        "_openai",
        "openai/gpt-6.1",
        "ope\u{43d}ai",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];

    #[test]
    fn f01_validate_rejects_non_canonical_model_family_labels() {
        assert_eq!(NON_CANONICAL_LABELS[13].len(), 65);
        for label in NON_CANONICAL_LABELS {
            let mut dictionary = sample();
            dictionary.model_families[3] = label.to_owned();
            assert!(
                matches!(dictionary.validate(), Err(OmpError::DictionaryInvalid(_))),
                "{label:?}"
            );
            // An invalid dictionary has no signing preimage, so it can be neither signed nor
            // verified, and it has no canonical encoding to load.
            assert!(dictionary.signing_bytes().is_err(), "{label:?}");
            assert!(dictionary.to_canonical_json().is_err(), "{label:?}");
        }
        let longest = "a".repeat(64);
        for label in [
            "openai",
            "local-mlx",
            "gpt-6.1",
            "fam_a",
            "4o",
            longest.as_str(),
        ] {
            let mut dictionary = sample();
            dictionary.model_families[3] = label.to_owned();
            dictionary.validate().unwrap();
        }
    }

    #[test]
    fn f01_seed_baseline_rejects_non_canonical_family_and_checkpoint_labels() {
        let prior = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        let seed = |family: &str, checkpoint: &str| {
            OmpDictionaryStateV1::seed_baseline(
                &"ab".repeat(32),
                &[
                    seat("A1", "anthropic", "claude-5", prior),
                    seat("B1", family, checkpoint, prior),
                ],
                DEFAULT_SIGMA_SAME_CHECKPOINT,
                DEFAULT_SIGMA_SAME_VENDOR,
            )
        };
        seed("openai", "gpt-6.1-sol").unwrap();
        for label in NON_CANONICAL_LABELS {
            assert!(
                matches!(
                    seed(label, "gpt-6.1-sol"),
                    Err(OmpError::DictionaryInvalid(_))
                ),
                "family {label:?}"
            );
            assert!(
                matches!(seed("openai", label), Err(OmpError::DictionaryInvalid(_))),
                "checkpoint {label:?}"
            );
        }
    }

    #[test]
    fn f01_structural_prior_folds_case_and_whitespace_and_distrusts_malformed_labels() {
        let columns = vec![
            vec![1.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
            vec![0.0, 0.0, 1.0],
        ];
        let owned =
            |labels: [&str; 3]| -> Vec<String> { labels.iter().map(|l| (*l).to_owned()).collect() };
        let prior = |checkpoints: [&str; 3], families: [&str; 3]| {
            seed_structural_collinearity_prior(
                &owned(checkpoints),
                &owned(families),
                &columns,
                10.0,
                2.5,
            )
            .unwrap()
        };
        let cell = |value: f64| vec![value; 3];

        // One checkpoint spelled in two cases is still one checkpoint.
        let sigma = prior(
            ["GPT-6.1-SOL", "gpt-6.1-sol", "claude-5"],
            ["OpenAI", "openai", "anthropic"],
        );
        assert_eq!(sigma[0][1], cell(10.0));
        assert_eq!(sigma[1][0], cell(10.0));
        assert_eq!(sigma[0][2], cell(0.0));
        assert_eq!(sigma[1][2], cell(0.0));

        // One family spelled with case and surrounding whitespace variants is still one family.
        for variant in ["OpenAI", "OPENAI", "openai ", " openai", "\topenai\n"] {
            let sigma = prior(
                ["gpt-6.1-sol", "gpt-6.1-luna", "claude-5"],
                ["openai", variant, "anthropic"],
            );
            assert_eq!(sigma[0][1], cell(2.5), "{variant:?}");
            assert_eq!(sigma[1][0], cell(2.5), "{variant:?}");
            assert_eq!(sigma[0][2], cell(0.0), "{variant:?}");
            assert_eq!(sigma[1][2], cell(0.0), "{variant:?}");
        }

        // A label that is not an identifier even after folding cannot vouch for independence:
        // every pair involving that seat takes the same-checkpoint penalty.
        for malformed in ["", "   ", "open ai", "ope\u{43d}ai", "openai/gpt"] {
            for sigma in [
                prior(
                    ["gpt-6.1-sol", "gemini-4", "claude-5"],
                    ["openai", malformed, "anthropic"],
                ),
                prior(
                    ["gpt-6.1-sol", malformed, "claude-5"],
                    ["openai", "google", "anthropic"],
                ),
            ] {
                assert_eq!(sigma[1][0], cell(10.0), "{malformed:?}");
                assert_eq!(sigma[0][1], cell(10.0), "{malformed:?}");
                assert_eq!(sigma[1][2], cell(10.0), "{malformed:?}");
                assert_eq!(sigma[2][1], cell(10.0), "{malformed:?}");
                assert_eq!(sigma[0][2], cell(0.0), "{malformed:?}");
                assert_eq!(sigma[1][1], cell(0.0), "{malformed:?}");
            }
        }
    }

    #[test]
    fn unknown_fields_are_rejected_on_the_wire() {
        let mut value = serde_json::to_value(sample()).unwrap();
        value["shadow_policy"] = serde_json::json!(true);
        assert!(serde_json::from_value::<OmpDictionaryStateV1>(value).is_err());
    }
}
