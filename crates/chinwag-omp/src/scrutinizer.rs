// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Loop 1: counterfactual attribution, online basis expansion, and the zero-plaintext federated
//! export (CHWG-PAT-10 §6.2).
//!
//! Every update is transactional: it validates, works on a copy, and commits only on success.
//! A committed update advances `epoch` and clears the controller signature, so a stale
//! signature can never cover new content.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::dictionary::{
    BASELINE_AXIS_COUNT, MAX_RISK_AXES, OmpDictionaryStateV1, UNIT_NORM_TOLERANCE,
    is_valid_axis_slug,
};
use crate::error::OmpError;
use crate::linalg::{
    MIN_BASIS_NORM, all_finite, dot, l2_norm, normalized, orthonormalize_against, project_out,
};

pub const DELTA_D0_EXPORT_SCHEMA_V1: &str = "chinwag-omp-delta-d0-export/v1";
pub const MIN_NOVEL_CLUSTER: usize = 3;
pub const MAX_FAILURE_WINDOW: usize = 256;
pub const POST_MERGE_REVERT_MULTIPLIER: f64 = 1.5;

const JACOBI_MAX_SWEEPS: usize = 64;
const EXPORT_EPSILON: f64 = 1e-12;

#[derive(Clone, Debug, PartialEq)]
pub struct ScrutinizerParams {
    /// Blind-spot attenuation rate `eta_-`, in `[0.05, 0.20]`.
    pub eta_minus: f64,
    /// Catch reinforcement rate `eta_+`, in `[0.05, 0.20]`.
    pub eta_plus: f64,
    /// Rubber-stamp attenuation rate, in `[0.05, 0.20]`.
    pub eta_rubber: f64,
    /// Clean-survival reinforcement, positive and strictly below `eta_plus`.
    pub eta_survive: f64,
    /// Sycophancy decay on an orthogonal catch, in `[0.02, 0.10]`.
    pub beta_decay: f64,
    /// Sycophancy increment `Delta_syc`, in `[0.50, 2.50]`.
    pub delta_syc: f64,
    /// Precision EWMA rate `alpha_prec`, in `(0, 1]`.
    pub alpha_prec: f64,
    /// Axes with `f[j] > tau_active` are updated.
    pub tau_active: f64,
    /// Also raise `Sigma_{reviewer, driver}` on a rubber stamp. The specification's update is
    /// directional, so this is off by default.
    pub symmetric_sycophancy_update: bool,
}

impl Default for ScrutinizerParams {
    fn default() -> Self {
        Self {
            eta_minus: 0.10,
            eta_plus: 0.10,
            eta_rubber: 0.10,
            eta_survive: 0.015,
            beta_decay: 0.05,
            delta_syc: 1.0,
            alpha_prec: 0.20,
            tau_active: 0.10,
            symmetric_sycophancy_update: false,
        }
    }
}

impl ScrutinizerParams {
    fn validate(&self) -> Result<(), OmpError> {
        let rate = |value: f64| (0.05..=0.20).contains(&value);
        if !rate(self.eta_minus)
            || !rate(self.eta_plus)
            || !rate(self.eta_rubber)
            || !(self.eta_survive > 0.0 && self.eta_survive < self.eta_plus)
            || !(0.02..=0.10).contains(&self.beta_decay)
            || !(0.50..=2.50).contains(&self.delta_syc)
            || !(self.alpha_prec > 0.0 && self.alpha_prec <= 1.0)
            || !(self.tau_active >= 0.0 && self.tau_active < 1.0)
        {
            return Err(OmpError::InvalidInput(
                "scrutinizer parameters out of range",
            ));
        }
        Ok(())
    }
}

/// The four counterfactual attribution regimes. Regime 3 has one variant per test outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributionRegime {
    /// Regime 1: the reviewers caught a real driver defect in round 1.
    OrthogonalCatch,
    /// Regime 2: the reviewers approved a defect that CI, a referee, or a revert later exposed.
    RubberStampedFailure { post_merge_revert: bool },
    /// Regime 3: a sandbox test refuted the reviewers' critique.
    FalsePositiveRefutedByTest,
    /// Regime 3: a sandbox test confirmed the reviewers' critique.
    ValidatedCritique,
    /// Regime 4: the commit survived seven days on the protected branch.
    CleanSevenDaySurvival,
}

#[derive(Clone, Debug)]
pub struct VerificationEpisode<'a> {
    pub driver: &'a str,
    /// The reviewers the regime applies to: the catchers, the rubber-stampers, the critics, or
    /// every ratifying seat.
    pub reviewers: &'a [&'a str],
    pub risk_vector: &'a [f64],
    /// Defect severity weight `s_sev`, in `[0.5, 2.0]`.
    pub severity: f64,
    pub regime: AttributionRegime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributionReport {
    pub active_axes: Vec<usize>,
    pub new_epoch: u64,
}

/// Applies one episode to the dictionary. With no active axis the dictionary is left untouched.
pub fn apply_attribution(
    dictionary: &mut OmpDictionaryStateV1,
    episode: &VerificationEpisode<'_>,
    params: &ScrutinizerParams,
) -> Result<AttributionReport, OmpError> {
    params.validate()?;
    dictionary.validate()?;
    let f = episode.risk_vector;
    if f.len() != dictionary.axis_count()
        || !all_finite(f)
        || (l2_norm(f) - 1.0).abs() > UNIT_NORM_TOLERANCE
    {
        return Err(OmpError::InvalidInput(
            "risk vector is not a unit vector of the dictionary",
        ));
    }
    if !(0.5..=2.0).contains(&episode.severity) {
        return Err(OmpError::InvalidInput("severity outside [0.5, 2.0]"));
    }
    let driver = dictionary
        .seat_index(episode.driver)
        .ok_or(OmpError::UnknownSeat)?;
    let mut reviewers = Vec::with_capacity(episode.reviewers.len());
    for seat in episode.reviewers {
        let index = dictionary.seat_index(seat).ok_or(OmpError::UnknownSeat)?;
        if index == driver || reviewers.contains(&index) {
            return Err(OmpError::InvalidInput("episode seats must be distinct"));
        }
        reviewers.push(index);
    }
    if reviewers.is_empty() {
        return Err(OmpError::InvalidInput("episode has no reviewer"));
    }

    let active_axes: Vec<usize> = (0..f.len())
        .filter(|axis| f[*axis] > params.tau_active)
        .collect();
    if active_axes.is_empty() {
        return Ok(AttributionReport {
            active_axes,
            new_epoch: dictionary.epoch,
        });
    }

    let mut next = dictionary.clone();
    let severity = episode.severity;
    let mut touched = reviewers.clone();
    for &axis in &active_axes {
        let exposure = f[axis] * severity;
        match episode.regime {
            AttributionRegime::OrthogonalCatch => {
                next.basis_columns[driver][axis] *= (-params.eta_minus * exposure).exp();
                for &reviewer in &reviewers {
                    let precision = next.precision_weights[reviewer][axis];
                    next.basis_columns[reviewer][axis] += params.eta_plus * precision * exposure;
                    next.sycophancy_penalty[driver][reviewer][axis] *= 1.0 - params.beta_decay;
                }
            }
            AttributionRegime::RubberStampedFailure { post_merge_revert } => {
                let multiplier = if post_merge_revert {
                    POST_MERGE_REVERT_MULTIPLIER
                } else {
                    1.0
                };
                let increment = params.delta_syc * multiplier * f[axis].powi(2) * severity;
                next.basis_columns[driver][axis] *= (-params.eta_minus * exposure).exp();
                for &reviewer in &reviewers {
                    next.basis_columns[reviewer][axis] *= (-params.eta_rubber * exposure).exp();
                    next.sycophancy_penalty[driver][reviewer][axis] += increment;
                    if params.symmetric_sycophancy_update {
                        next.sycophancy_penalty[reviewer][driver][axis] += increment;
                    }
                }
            }
            AttributionRegime::FalsePositiveRefutedByTest
            | AttributionRegime::ValidatedCritique => {
                let validated = if episode.regime == AttributionRegime::ValidatedCritique {
                    1.0
                } else {
                    0.0
                };
                for &reviewer in &reviewers {
                    let weight = &mut next.precision_weights[reviewer][axis];
                    *weight = ((1.0 - params.alpha_prec) * *weight + params.alpha_prec * validated)
                        .clamp(0.0, 1.0);
                    next.basis_columns[reviewer][axis] *= *weight;
                }
            }
            AttributionRegime::CleanSevenDaySurvival => {
                next.basis_columns[driver][axis] += params.eta_survive * f[axis];
                for &reviewer in &reviewers {
                    next.basis_columns[reviewer][axis] += params.eta_survive * f[axis];
                }
            }
        }
    }
    if !matches!(
        episode.regime,
        AttributionRegime::FalsePositiveRefutedByTest | AttributionRegime::ValidatedCritique
    ) {
        touched.push(driver);
    }
    for seat in touched {
        next.basis_columns[seat] = normalized(&next.basis_columns[seat]).ok_or(
            OmpError::DictionaryInvalid("update left a seat with no capability direction"),
        )?;
    }
    commit(dictionary, next)?;
    Ok(AttributionReport {
        active_axes,
        new_epoch: dictionary.epoch,
    })
}

fn commit(
    dictionary: &mut OmpDictionaryStateV1,
    mut next: OmpDictionaryStateV1,
) -> Result<(), OmpError> {
    next.epoch = dictionary
        .epoch
        .checked_add(1)
        .ok_or(OmpError::DictionaryInvalid("epoch overflow"))?;
    next.controller_sig_ed25519.clear();
    next.validate()?;
    *dictionary = next;
    Ok(())
}

/// The projector `W_proj` from embedding space onto the dictionary's axes: `d_t` orthonormal
/// rows in `R^{D_emb}`.
#[derive(Clone, Debug, PartialEq)]
pub struct SubspaceProjector {
    rows: Vec<Vec<f64>>,
}

impl SubspaceProjector {
    pub fn new(rows: Vec<Vec<f64>>) -> Result<Self, OmpError> {
        const INVALID: OmpError = OmpError::InvalidInput("projector rows must be orthonormal");
        let width = rows.first().map_or(0, Vec::len);
        if width == 0 || rows.len() > width || rows.iter().any(|row| row.len() != width) {
            return Err(INVALID);
        }
        for (index, row) in rows.iter().enumerate() {
            if !all_finite(row) || (l2_norm(row) - 1.0).abs() > UNIT_NORM_TOLERANCE {
                return Err(INVALID);
            }
            if rows[..index]
                .iter()
                .any(|earlier| dot(earlier, row).abs() > UNIT_NORM_TOLERANCE)
            {
                return Err(INVALID);
            }
        }
        Ok(Self { rows })
    }

    #[must_use]
    pub fn rows(&self) -> &[Vec<f64>] {
        &self.rows
    }

    #[must_use]
    pub fn embedding_dimension(&self) -> usize {
        self.rows[0].len()
    }

    /// `z - W^T W z`, the part of an embedding the current axes do not explain.
    pub fn novelty_residual(&self, embedding: &[f64]) -> Result<Vec<f64>, OmpError> {
        if embedding.len() != self.embedding_dimension() || !all_finite(embedding) {
            return Err(OmpError::InvalidInput(
                "embedding does not fit the projector",
            ));
        }
        Ok(project_out(embedding, &self.rows))
    }

    /// `r_novel(z) = ||z - W^T W z||_2`.
    pub fn novelty_residual_norm(&self, embedding: &[f64]) -> Result<f64, OmpError> {
        Ok(l2_norm(&self.novelty_residual(embedding)?))
    }
}

#[derive(Clone, Debug)]
pub struct BasisExpansionRequest<'a> {
    /// Failure embeddings `z_e` in the sliding window.
    pub failure_embeddings: &'a [Vec<f64>],
    pub tau_novel: f64,
    /// Slug of the invariant the new axis represents, for example `INV_REPO_SYMLINK_KEY_GUARD`.
    pub invariant_slug: &'a str,
    /// Initial capability `g_m^new` of each seat on the new axis, non-negative.
    pub new_axis_prior: &'a [f64],
}

#[derive(Clone, Debug, PartialEq)]
pub enum BasisExpansionOutcome {
    /// Fewer than three embeddings exceeded `tau_novel`; nothing changed.
    BelowNoveltyThreshold { novel_count: usize },
    Expanded {
        new_axis_index: usize,
        novel_count: usize,
        principal_singular_value: f64,
        /// `u_1`, the unit principal left singular vector of the residual matrix.
        principal_vector: Vec<f64>,
    },
}

/// Online rank-1 basis expansion (CHWG-PAT-10 §6.2.3, Claim 5).
///
/// When at least three embeddings leave a residual above `tau_novel`, the principal left
/// singular vector of their residual matrix becomes a new projector row and the dictionary
/// gains a matching axis. Sycophancy on the new axis starts at each pair's mean over the
/// existing axes, and precision starts at 1.
pub fn expand_basis_if_novel(
    dictionary: &mut OmpDictionaryStateV1,
    projector: &mut SubspaceProjector,
    request: &BasisExpansionRequest<'_>,
) -> Result<BasisExpansionOutcome, OmpError> {
    dictionary.validate()?;
    let axis_count = dictionary.axis_count();
    if projector.rows.len() != axis_count {
        return Err(OmpError::InvalidInput(
            "projector does not match the dictionary axes",
        ));
    }
    if !(request.tau_novel.is_finite() && request.tau_novel > 0.0)
        || request.failure_embeddings.len() > MAX_FAILURE_WINDOW
    {
        return Err(OmpError::InvalidInput("novelty window out of range"));
    }
    let mut residuals = Vec::new();
    for embedding in request.failure_embeddings {
        let residual = projector.novelty_residual(embedding)?;
        if l2_norm(&residual) > request.tau_novel {
            residuals.push(residual);
        }
    }
    let novel_count = residuals.len();
    if novel_count < MIN_NOVEL_CLUSTER {
        return Ok(BasisExpansionOutcome::BelowNoveltyThreshold { novel_count });
    }

    if axis_count >= MAX_RISK_AXES || axis_count >= projector.embedding_dimension() {
        return Err(OmpError::DictionaryInvalid("no room for another risk axis"));
    }
    if !is_valid_axis_slug(request.invariant_slug)
        || dictionary
            .risk_axis_slugs
            .iter()
            .any(|slug| slug == request.invariant_slug)
    {
        return Err(OmpError::InvalidInput(
            "invariant slug is malformed or already present",
        ));
    }
    if request.new_axis_prior.len() != dictionary.seat_count()
        || !request
            .new_axis_prior
            .iter()
            .all(|value| value.is_finite() && *value >= 0.0)
    {
        return Err(OmpError::InvalidInput(
            "new axis prior must be non-negative per seat",
        ));
    }

    let (principal_singular_value, principal_vector) = principal_left_singular_vector(&residuals)?;
    // Residuals are already orthogonal to the rows; this removes accumulated rounding.
    let new_row = orthonormalize_against(&principal_vector, &projector.rows)
        .and_then(|row| orthonormalize_against(&row, &projector.rows))
        .ok_or(OmpError::DegenerateCollinearBasis)?;

    let mut next = dictionary.clone();
    next.risk_axis_slugs.push(request.invariant_slug.to_owned());
    for (seat, column) in next.basis_columns.iter_mut().enumerate() {
        column.push(request.new_axis_prior[seat]);
        *column = normalized(column).ok_or(OmpError::DictionaryInvalid(
            "expansion left a seat with no capability direction",
        ))?;
    }
    for row in &mut next.sycophancy_penalty {
        for cell in row {
            let mean = cell.iter().sum::<f64>() / cell.len() as f64;
            cell.push(mean);
        }
    }
    for weights in &mut next.precision_weights {
        weights.push(1.0);
    }
    let mut next_projector = projector.clone();
    next_projector.rows.push(new_row);

    commit(dictionary, next)?;
    *projector = next_projector;
    Ok(BasisExpansionOutcome::Expanded {
        new_axis_index: axis_count,
        novel_count,
        principal_singular_value,
        principal_vector,
    })
}

/// Largest singular value and unit left singular vector of the matrix whose columns are
/// `columns`, through a cyclic Jacobi eigendecomposition of the small Gram matrix.
///
/// The sign is fixed so the component of largest magnitude is positive.
pub fn principal_left_singular_vector(columns: &[Vec<f64>]) -> Result<(f64, Vec<f64>), OmpError> {
    let count = columns.len();
    let height = columns.first().map_or(0, Vec::len);
    if count == 0
        || count > MAX_FAILURE_WINDOW
        || height == 0
        || columns
            .iter()
            .any(|column| column.len() != height || !all_finite(column))
    {
        return Err(OmpError::InvalidInput(
            "singular vector inputs disagree in shape",
        ));
    }
    let mut gram: Vec<Vec<f64>> = columns
        .iter()
        .map(|left| columns.iter().map(|right| dot(left, right)).collect())
        .collect();
    let mut vectors: Vec<Vec<f64>> = (0..count)
        .map(|row| {
            (0..count)
                .map(|column| f64::from(u8::from(row == column)))
                .collect()
        })
        .collect();
    let scale: f64 = (0..count).map(|index| gram[index][index]).sum();
    if !(scale.is_finite() && scale > 0.0) {
        return Err(OmpError::DegenerateCollinearBasis);
    }

    let off_diagonal = |gram: &[Vec<f64>]| -> f64 {
        (0..count)
            .flat_map(|p| ((p + 1)..count).map(move |q| (p, q)))
            .map(|(p, q)| gram[p][q].powi(2))
            .sum::<f64>()
            .sqrt()
    };
    let mut converged = false;
    for _ in 0..JACOBI_MAX_SWEEPS {
        if off_diagonal(&gram) <= f64::EPSILON * scale {
            converged = true;
            break;
        }
        for p in 0..count {
            for q in (p + 1)..count {
                if gram[p][q].abs() <= f64::MIN_POSITIVE {
                    continue;
                }
                let theta = (gram[q][q] - gram[p][p]) / (2.0 * gram[p][q]);
                let tangent = theta.signum() / (theta.abs() + (theta * theta + 1.0).sqrt());
                let cosine = 1.0 / (tangent * tangent + 1.0).sqrt();
                let sine = tangent * cosine;
                for row in gram.iter_mut() {
                    let (left, right) = (row[p], row[q]);
                    row[p] = cosine * left - sine * right;
                    row[q] = sine * left + cosine * right;
                }
                let (row_p, row_q) = (gram[p].clone(), gram[q].clone());
                for index in 0..count {
                    gram[p][index] = cosine * row_p[index] - sine * row_q[index];
                    gram[q][index] = sine * row_p[index] + cosine * row_q[index];
                }
                for row in vectors.iter_mut() {
                    let (left, right) = (row[p], row[q]);
                    row[p] = cosine * left - sine * right;
                    row[q] = sine * left + cosine * right;
                }
            }
        }
    }
    if !converged && off_diagonal(&gram) > f64::EPSILON * scale {
        return Err(OmpError::InvalidInput(
            "eigendecomposition did not converge",
        ));
    }

    let top = (0..count)
        .max_by(|a, b| gram[*a][*a].total_cmp(&gram[*b][*b]))
        .unwrap_or(0);
    let eigenvalue = gram[top][top];
    if !(eigenvalue.is_finite() && eigenvalue > MIN_BASIS_NORM * MIN_BASIS_NORM) {
        return Err(OmpError::DegenerateCollinearBasis);
    }
    let mut left_vector = vec![0.0; height];
    for (column, eigenvector_row) in columns.iter().zip(&vectors) {
        for (target, value) in left_vector.iter_mut().zip(column) {
            *target += eigenvector_row[top] * value;
        }
    }
    let mut unit = normalized(&left_vector).ok_or(OmpError::DegenerateCollinearBasis)?;
    let dominant = unit.iter().copied().fold(0.0_f64, |held, value| {
        if value.abs() > held.abs() {
            value
        } else {
            held
        }
    });
    if dominant < 0.0 {
        for value in &mut unit {
            *value = -*value;
        }
    }
    Ok((eigenvalue.sqrt(), unit))
}

/// Zero-plaintext federated baseline update `Delta D_0` (CHWG-PAT-10 [0033], Claim 6).
///
/// Carries checkpoint-level scalars over the eight baseline axes only. The closed schema has no
/// field that could hold source code, a path, a commit, a seat name, or a repository identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaD0ExportV1 {
    pub schema: String,
    pub baseline_axis_count: u8,
    pub capability_deltas: Vec<CheckpointCapabilityDeltaV1>,
    pub sycophancy_deltas: Vec<CheckpointPairSycophancyDeltaV1>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointCapabilityDeltaV1 {
    pub checkpoint_id: String,
    pub axis_index: u8,
    pub delta_capability: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointPairSycophancyDeltaV1 {
    pub driver_checkpoint_id: String,
    pub reviewer_checkpoint_id: String,
    pub axis_index: u8,
    pub delta_sycophancy: f64,
}

impl DeltaD0ExportV1 {
    /// Differences `current - previous`, averaged over the seats on each checkpoint and
    /// restricted to the baseline axes. `checkpoint_ids[m]` is the public checkpoint identifier
    /// of seat `m`; it must not be a seat name or the repository identity.
    pub fn from_dictionaries(
        previous: &OmpDictionaryStateV1,
        current: &OmpDictionaryStateV1,
        checkpoint_ids: &[String],
    ) -> Result<Self, OmpError> {
        previous.validate()?;
        current.validate()?;
        if previous.repo_id_blake3 != current.repo_id_blake3
            || previous.seat_ids != current.seat_ids
            || checkpoint_ids.len() != current.seat_count()
        {
            return Err(OmpError::FederatedExportInvalid(
                "dictionaries and checkpoints must describe the same seats",
            ));
        }
        for checkpoint in checkpoint_ids {
            if !is_anonymous_checkpoint_id(checkpoint)
                || current
                    .seat_ids
                    .iter()
                    .any(|seat| seat.eq_ignore_ascii_case(checkpoint))
                || checkpoint == &current.repo_id_blake3
            {
                return Err(OmpError::FederatedExportInvalid(
                    "checkpoint identifier could identify the tenant",
                ));
            }
        }

        let mut capability: BTreeMap<(&str, u8), (f64, f64)> = BTreeMap::new();
        let mut sycophancy: BTreeMap<(&str, &str, u8), (f64, f64)> = BTreeMap::new();
        for (m, driver_checkpoint) in checkpoint_ids.iter().map(String::as_str).enumerate() {
            for axis in 0..BASELINE_AXIS_COUNT {
                let axis_index = axis as u8;
                let delta = current.basis_columns[m][axis] - previous.basis_columns[m][axis];
                let slot = capability
                    .entry((driver_checkpoint, axis_index))
                    .or_default();
                *slot = (slot.0 + delta, slot.1 + 1.0);
                for (n, reviewer_checkpoint) in
                    checkpoint_ids.iter().map(String::as_str).enumerate()
                {
                    if m == n {
                        continue;
                    }
                    let delta = current.sycophancy_penalty[m][n][axis]
                        - previous.sycophancy_penalty[m][n][axis];
                    let slot = sycophancy
                        .entry((driver_checkpoint, reviewer_checkpoint, axis_index))
                        .or_default();
                    *slot = (slot.0 + delta, slot.1 + 1.0);
                }
            }
        }
        let export = Self {
            schema: DELTA_D0_EXPORT_SCHEMA_V1.to_owned(),
            baseline_axis_count: BASELINE_AXIS_COUNT as u8,
            capability_deltas: capability
                .into_iter()
                .map(
                    |((checkpoint, axis_index), (sum, seats))| CheckpointCapabilityDeltaV1 {
                        checkpoint_id: checkpoint.to_owned(),
                        axis_index,
                        delta_capability: sum / seats,
                    },
                )
                .filter(|delta| delta.delta_capability.abs() > EXPORT_EPSILON)
                .collect(),
            sycophancy_deltas: sycophancy
                .into_iter()
                .map(|((driver, reviewer, axis_index), (sum, pairs))| {
                    CheckpointPairSycophancyDeltaV1 {
                        driver_checkpoint_id: driver.to_owned(),
                        reviewer_checkpoint_id: reviewer.to_owned(),
                        axis_index,
                        delta_sycophancy: sum / pairs,
                    }
                })
                .filter(|delta| delta.delta_sycophancy.abs() > EXPORT_EPSILON)
                .collect(),
        };
        export.validate()?;
        Ok(export)
    }

    /// Receiver-side check: baseline axes only, finite scalars, anonymous identifiers.
    pub fn validate(&self) -> Result<(), OmpError> {
        let invalid = |reason| Err(OmpError::FederatedExportInvalid(reason));
        if self.schema != DELTA_D0_EXPORT_SCHEMA_V1
            || usize::from(self.baseline_axis_count) != BASELINE_AXIS_COUNT
        {
            return invalid("unexpected schema or axis count");
        }
        let axis_ok = |axis: u8| usize::from(axis) < BASELINE_AXIS_COUNT;
        if !self.capability_deltas.iter().all(|delta| {
            axis_ok(delta.axis_index)
                && delta.delta_capability.is_finite()
                && is_anonymous_checkpoint_id(&delta.checkpoint_id)
        }) {
            return invalid("capability delta outside the baseline contract");
        }
        if !self.sycophancy_deltas.iter().all(|delta| {
            axis_ok(delta.axis_index)
                && delta.delta_sycophancy.is_finite()
                && is_anonymous_checkpoint_id(&delta.driver_checkpoint_id)
                && is_anonymous_checkpoint_id(&delta.reviewer_checkpoint_id)
        }) {
            return invalid("sycophancy delta outside the baseline contract");
        }
        Ok(())
    }
}

/// Public checkpoint names such as `vendor-model-4.1`: short, lowercase, and unable to hold a
/// path, a URL, or a 64-hex digest.
fn is_anonymous_checkpoint_id(value: &str) -> bool {
    (1..=48).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jacobi_recovers_the_principal_direction_of_a_known_matrix() {
        // Columns 3*e1, 4*e1, and 1*e2: E E^T = diag(25, 1), so sigma_1 = 5 and u_1 = e1.
        let columns = vec![
            vec![3.0, 0.0, 0.0],
            vec![4.0, 0.0, 0.0],
            vec![0.0, 1.0, 0.0],
        ];
        let (sigma, vector) = principal_left_singular_vector(&columns).unwrap();
        assert!((sigma - 5.0).abs() < 1e-12, "{sigma}");
        assert!((vector[0] - 1.0).abs() < 1e-12);
        assert!(vector[1].abs() < 1e-12 && vector[2].abs() < 1e-12);
    }

    #[test]
    fn jacobi_handles_correlated_columns_and_fixes_the_sign() {
        // Columns (1,1) and (1,-1) scaled 2 and 1: E E^T = [[5,3],[3,5]], eigenvalues 8 and 2,
        // top eigenvector (1,1)/sqrt(2).
        let columns = vec![vec![-2.0, -2.0], vec![1.0, -1.0]];
        let (sigma, vector) = principal_left_singular_vector(&columns).unwrap();
        assert!((sigma - 8.0_f64.sqrt()).abs() < 1e-12, "{sigma}");
        let expected = 0.5_f64.sqrt();
        assert!((vector[0] - expected).abs() < 1e-12 && (vector[1] - expected).abs() < 1e-12);
    }

    #[test]
    fn jacobi_rejects_degenerate_and_malformed_input() {
        assert!(principal_left_singular_vector(&[]).is_err());
        assert!(principal_left_singular_vector(&[vec![0.0, 0.0]]).is_err());
        assert!(principal_left_singular_vector(&[vec![1.0], vec![1.0, 2.0]]).is_err());
        assert!(principal_left_singular_vector(&[vec![f64::NAN]]).is_err());
    }

    #[test]
    fn projector_requires_orthonormal_rows() {
        assert!(SubspaceProjector::new(vec![vec![1.0, 0.0, 0.0], vec![0.0, 1.0, 0.0]]).is_ok());
        assert!(SubspaceProjector::new(vec![vec![2.0, 0.0]]).is_err());
        assert!(SubspaceProjector::new(vec![vec![1.0, 0.0], vec![0.6, 0.8]]).is_err());
        assert!(SubspaceProjector::new(vec![]).is_err());
        let projector = SubspaceProjector::new(vec![vec![1.0, 0.0, 0.0]]).unwrap();
        assert_eq!(
            projector.novelty_residual(&[3.0, 4.0, 0.0]).unwrap(),
            vec![0.0, 4.0, 0.0]
        );
        assert_eq!(
            projector.novelty_residual_norm(&[3.0, 4.0, 0.0]).unwrap(),
            4.0
        );
        assert!(projector.novelty_residual(&[1.0]).is_err());
    }

    #[test]
    fn parameter_ranges_follow_the_specification() {
        let valid = ScrutinizerParams::default();
        assert!(valid.validate().is_ok());
        for broken in [
            ScrutinizerParams {
                eta_minus: 0.04,
                ..valid.clone()
            },
            ScrutinizerParams {
                eta_plus: 0.21,
                ..valid.clone()
            },
            ScrutinizerParams {
                eta_survive: 0.10,
                ..valid.clone()
            },
            ScrutinizerParams {
                beta_decay: 0.11,
                ..valid.clone()
            },
            ScrutinizerParams {
                delta_syc: 0.49,
                ..valid.clone()
            },
            ScrutinizerParams {
                alpha_prec: 0.0,
                ..valid.clone()
            },
            ScrutinizerParams {
                tau_active: f64::NAN,
                ..valid.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }
}
