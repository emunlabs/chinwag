// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

//! Loop 2: synchronous coherence-penalized orthogonal matching pursuit (CHWG-PAT-10 §6.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::dictionary::{OmpDictionaryStateV1, UNIT_NORM_TOLERANCE};
use crate::error::OmpError;
use crate::linalg::{
    all_finite, dot, l1_norm, l2_norm, normalized, orthonormalize_against, project_out,
    subtract_scaled,
};

pub const DEFAULT_LAMBDA_SYC: f64 = 1.0;
pub const DEFAULT_MU_COH: f64 = 0.25;
pub const MIN_QUORUM_CARDINALITY: u8 = 2;
pub const MAX_QUORUM_CARDINALITY: u8 = 4;
pub const SYCOPHANCY_L1_EPSILON: f64 = 1e-12;
/// Implementation default for the pairwise sycophancy ceiling `Sigma_max`. The specification
/// names the ceiling without a value; 2.0 sits below the 2.5 same-vendor prior.
pub const DEFAULT_SIGMA_MAX: f64 = 2.0;
pub const MAX_WATERFALL_WEIGHT: f64 = 1.0;

const NNLS_TOLERANCE: f64 = 1e-12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumShape {
    Pair,
    Triad,
    Quad,
}

impl QuorumShape {
    #[must_use]
    pub const fn from_cardinality(k: u8) -> Option<Self> {
        match k {
            2 => Some(Self::Pair),
            3 => Some(Self::Triad),
            4 => Some(Self::Quad),
            _ => None,
        }
    }
}

/// How the residual `R^k f` is computed once seats are selected (CHWG-PAT-10 Claim 16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResidualProjectionMode {
    /// Orthogonal projection through Modified Gram-Schmidt QR. The preferred embodiment.
    #[default]
    GramSchmidtQr,
    /// `min_{w >= 0} ||f - D_S w||_2`: only positive capability alignment reduces residual risk.
    NonNegativeLeastSquares,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CpOmpConfig {
    pub lambda_syc: f64,
    pub mu_coh: f64,
    pub eps_policy: f64,
    pub k_max: u8,
    /// Seats whose weighted sycophancy with an already selected seat exceeds this are not
    /// recruited, so the solver never proposes a quorum the merge gate would reject.
    pub sigma_max: Option<f64>,
    pub projection_mode: ResidualProjectionMode,
    pub risk_vector_norm_tolerance: f64,
}

impl CpOmpConfig {
    /// `lambda_syc = 1.0`, `mu_coh = 0.25`, `K_max = 4`, QR projection, default `Sigma_max`.
    #[must_use]
    pub const fn pat10_baseline(eps_policy: f64) -> Self {
        Self {
            lambda_syc: DEFAULT_LAMBDA_SYC,
            mu_coh: DEFAULT_MU_COH,
            eps_policy,
            k_max: MAX_QUORUM_CARDINALITY,
            sigma_max: Some(DEFAULT_SIGMA_MAX),
            projection_mode: ResidualProjectionMode::GramSchmidtQr,
            risk_vector_norm_tolerance: UNIT_NORM_TOLERANCE,
        }
    }

    fn validate(&self) -> Result<(), OmpError> {
        let finite_non_negative = |value: f64| value.is_finite() && value >= 0.0;
        if !(self.lambda_syc.is_finite() && self.lambda_syc > 0.0)
            || !finite_non_negative(self.mu_coh)
            || !(self.eps_policy.is_finite() && self.eps_policy > 0.0 && self.eps_policy < 1.0)
            || !(MIN_QUORUM_CARDINALITY..=MAX_QUORUM_CARDINALITY).contains(&self.k_max)
            || !self.sigma_max.is_none_or(finite_non_negative)
            || !finite_non_negative(self.risk_vector_norm_tolerance)
        {
            return Err(OmpError::InvalidInput("CP-OMP configuration out of range"));
        }
        Ok(())
    }
}

/// Where a seat's inference spend comes from, cheapest-to-drain first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CreditTier {
    Tier0PersonalUltraOAuth,
    Tier1MeteredApiGateway,
    Tier2LocalMlxSkint,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionWaterfallSeatBudget {
    pub tier: CreditTier,
    /// Fraction of the seat's quota still available, in `[0, 1]`.
    pub remaining_quota_ratio: f64,
    pub exhausted: bool,
}

impl SubscriptionWaterfallSeatBudget {
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted || self.remaining_quota_ratio <= 0.0
    }
}

/// Three-tier subscription-drain preference over otherwise admissible reviewers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionWaterfall {
    /// `score = base_score * (1 + waterfall_weight * tier_bonus)`. Zero disables the preference
    /// while still skipping exhausted seats.
    pub waterfall_weight: f64,
    /// Budget telemetry by seat identifier. Seats without an entry are neutral.
    pub budgets: BTreeMap<String, SubscriptionWaterfallSeatBudget>,
}

/// Preference in `[0, 1]`. The tier bands do not overlap, so any Tier 0 seat with headroom
/// outranks every Tier 1 seat, which outranks every Tier 2 seat.
#[must_use]
pub fn tier_bonus(tier: CreditTier, remaining_quota_ratio: f64) -> f64 {
    let band = match tier {
        CreditTier::Tier0PersonalUltraOAuth => 2.0,
        CreditTier::Tier1MeteredApiGateway => 1.0,
        CreditTier::Tier2LocalMlxSkint => 0.0,
    };
    (band + remaining_quota_ratio.clamp(0.0, 1.0)) / 3.0
}

#[derive(Clone, Debug)]
pub struct CpOmpRequest<'a> {
    pub dictionary: &'a OmpDictionaryStateV1,
    pub risk_vector: &'a [f64],
    /// The human's active IDE driver or the assigned author. `None` selects by alignment.
    pub pinned_driver: Option<&'a str>,
    /// Seats that must not be recruited, for example seats whose key is tombstoned.
    pub ineligible_seats: &'a [String],
    pub waterfall: Option<&'a SubscriptionWaterfall>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CandidateScore {
    pub seat_index: usize,
    /// `|<R^k f, g_m>|`, or its positive part in non-negative mode.
    pub alignment: f64,
    /// `sum_i Sigma_{gamma_i, m}^{(R^k f)}`.
    pub sycophancy_sum: f64,
    /// `sum_i |<g_{gamma_i}, g_m>|^2`.
    pub coherence_sum: f64,
    pub base_score: f64,
    pub waterfall_multiplier: f64,
    pub score: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CpOmpStepTrace {
    /// Recruitment step `k >= 1`.
    pub step: usize,
    pub candidates: Vec<CandidateScore>,
    pub selected_seat_index: usize,
    /// `||R^{k+1} f||_2` after the recruited seat is projected out.
    pub residual_norm_after: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct CpOmpSolution {
    pub risk_vector: Vec<f64>,
    pub selected_seat_indices: Vec<usize>,
    pub selected_seats: Vec<String>,
    pub quorum_cardinality_k: u8,
    pub quorum_shape: QuorumShape,
    /// `<f, g_{gamma_0}>`.
    pub driver_alignment: f64,
    /// `residual_norms[i] = ||R^{i+1} f||_2` under the configured projection mode.
    pub residual_norms: Vec<f64>,
    /// `Q_K` as `K` orthonormal vectors of length `d_t`.
    pub orthonormal_basis_q: Vec<Vec<f64>>,
    /// `(I - Q_K Q_K^T) f`, the residual the merge gate recomputes.
    pub residual_vector: Vec<f64>,
    pub residual_norm_l2: f64,
    pub eps_policy: f64,
    /// Non-negative weights over the selected columns, present in non-negative mode.
    pub nnls_weights: Option<Vec<f64>>,
    pub trace: Vec<CpOmpStepTrace>,
    /// True when the subscription waterfall changed the outcome relative to the pure objective.
    pub waterfall_applied: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NnlsSolution {
    pub weights: Vec<f64>,
    pub residual: Vec<f64>,
    pub residual_norm_l2: f64,
}

/// `Sigma_{from, to}^{(w)} = sum_j |w[j]| / (||w||_1 + eps_0) * Sigma_{from, to}^{(j)}`.
pub fn weighted_sycophancy(
    dictionary: &OmpDictionaryStateV1,
    from: usize,
    to: usize,
    weights: &[f64],
) -> Result<f64, OmpError> {
    dictionary.validate()?;
    let seats = dictionary.seat_count();
    if from >= seats
        || to >= seats
        || weights.len() != dictionary.axis_count()
        || !all_finite(weights)
    {
        return Err(OmpError::InvalidInput(
            "sycophancy query does not fit the dictionary",
        ));
    }
    Ok(weighted_sycophancy_unchecked(dictionary, from, to, weights))
}

/// Callers guarantee a validated dictionary and in-range indices.
pub(crate) fn weighted_sycophancy_unchecked(
    dictionary: &OmpDictionaryStateV1,
    from: usize,
    to: usize,
    weights: &[f64],
) -> f64 {
    let scale = l1_norm(weights) + SYCOPHANCY_L1_EPSILON;
    dictionary.sycophancy_penalty[from][to]
        .iter()
        .zip(weights)
        .map(|(penalty, weight)| weight.abs() / scale * penalty)
        .sum()
}

/// The base CP-OMP objective for one candidate, whether or not the candidate is eligible.
pub fn cp_omp_base_score(
    dictionary: &OmpDictionaryStateV1,
    residual: &[f64],
    selected: &[usize],
    candidate: usize,
    config: &CpOmpConfig,
) -> Result<CandidateScore, OmpError> {
    config.validate()?;
    dictionary.validate()?;
    let seats = dictionary.seat_count();
    if candidate >= seats
        || selected.iter().any(|seat| *seat >= seats)
        || residual.len() != dictionary.axis_count()
        || !all_finite(residual)
    {
        return Err(OmpError::InvalidInput(
            "score query does not fit the dictionary",
        ));
    }
    Ok(base_score_unchecked(
        dictionary, residual, selected, candidate, config,
    ))
}

fn base_score_unchecked(
    dictionary: &OmpDictionaryStateV1,
    residual: &[f64],
    selected: &[usize],
    candidate: usize,
    config: &CpOmpConfig,
) -> CandidateScore {
    let columns = &dictionary.basis_columns;
    let raw_alignment = dot(residual, &columns[candidate]);
    let alignment = match config.projection_mode {
        ResidualProjectionMode::GramSchmidtQr => raw_alignment.abs(),
        ResidualProjectionMode::NonNegativeLeastSquares => raw_alignment.max(0.0),
    };
    let sycophancy_sum: f64 = selected
        .iter()
        .map(|seat| weighted_sycophancy_unchecked(dictionary, *seat, candidate, residual))
        .sum();
    let coherence_sum: f64 = selected
        .iter()
        .map(|seat| dot(&columns[*seat], &columns[candidate]).powi(2))
        .sum();
    let base_score =
        alignment / (1.0 + config.lambda_syc * sycophancy_sum + config.mu_coh * coherence_sum);
    CandidateScore {
        seat_index: candidate,
        alignment,
        sycophancy_sum,
        coherence_sum,
        base_score,
        waterfall_multiplier: 1.0,
        score: base_score,
    }
}

/// Lawson-Hanson active-set solution of `min_{w >= 0} ||f - D w||_2` over the given columns.
pub fn solve_nnls_residual(columns: &[Vec<f64>], f: &[f64]) -> Result<NnlsSolution, OmpError> {
    let count = columns.len();
    if count == 0
        || !all_finite(f)
        || columns
            .iter()
            .any(|column| column.len() != f.len() || !all_finite(column))
    {
        return Err(OmpError::InvalidInput("NNLS inputs disagree in shape"));
    }
    let residual_of = |weights: &[f64]| {
        let mut residual = f.to_vec();
        for (weight, column) in weights.iter().zip(columns) {
            subtract_scaled(&mut residual, *weight, column);
        }
        residual
    };

    let mut weights = vec![0.0; count];
    let mut passive = vec![false; count];
    let mut converged = false;
    for _ in 0..=(3 * count) {
        let residual = residual_of(&weights);
        let entering = (0..count)
            .filter(|index| !passive[*index])
            .map(|index| (index, dot(&columns[index], &residual)))
            .filter(|(_, gradient)| *gradient > NNLS_TOLERANCE)
            .fold(None, |best: Option<(usize, f64)>, current| match best {
                Some(held) if held.1 >= current.1 => Some(held),
                _ => Some(current),
            });
        let Some((entering, _)) = entering else {
            converged = true;
            break;
        };
        passive[entering] = true;

        for _ in 0..=count {
            let trial = least_squares_on(columns, f, &passive)?;
            let blocking = (0..count)
                .filter(|index| passive[*index] && trial[*index] <= NNLS_TOLERANCE)
                .map(|index| {
                    let span = weights[index] - trial[index];
                    if span > 0.0 {
                        weights[index] / span
                    } else {
                        0.0
                    }
                })
                .fold(None, |least: Option<f64>, step| {
                    Some(least.map_or(step, |held| held.min(step)))
                });
            let Some(step) = blocking else {
                weights = trial;
                break;
            };
            for index in 0..count {
                weights[index] += step * (trial[index] - weights[index]);
                if passive[index] && weights[index] <= NNLS_TOLERANCE {
                    passive[index] = false;
                    weights[index] = 0.0;
                }
            }
        }
    }
    if !converged || !all_finite(&weights) {
        return Err(OmpError::InvalidInput("NNLS did not converge"));
    }
    let residual = residual_of(&weights);
    let residual_norm_l2 = l2_norm(&residual);
    Ok(NnlsSolution {
        weights,
        residual,
        residual_norm_l2,
    })
}

/// Unconstrained least squares restricted to the passive columns; zero elsewhere.
fn least_squares_on(
    columns: &[Vec<f64>],
    f: &[f64],
    passive: &[bool],
) -> Result<Vec<f64>, OmpError> {
    let active: Vec<usize> = (0..columns.len()).filter(|index| passive[*index]).collect();
    let size = active.len();
    let mut system: Vec<Vec<f64>> = active
        .iter()
        .map(|row| {
            let mut entries: Vec<f64> = active
                .iter()
                .map(|column| dot(&columns[*row], &columns[*column]))
                .collect();
            entries.push(dot(&columns[*row], f));
            entries
        })
        .collect();
    for pivot in 0..size {
        let best = (pivot..size)
            .max_by(|a, b| system[*a][pivot].abs().total_cmp(&system[*b][pivot].abs()))
            .unwrap_or(pivot);
        system.swap(pivot, best);
        let diagonal = system[pivot][pivot];
        if diagonal.abs() < NNLS_TOLERANCE {
            return Err(OmpError::DegenerateCollinearBasis);
        }
        for row in (pivot + 1)..size {
            let factor = system[row][pivot] / diagonal;
            let (upper, lower) = system.split_at_mut(row);
            for (target, source) in lower[0][pivot..].iter_mut().zip(&upper[pivot][pivot..]) {
                *target -= factor * source;
            }
        }
    }
    let mut solution = vec![0.0; size];
    for row in (0..size).rev() {
        let tail: f64 = ((row + 1)..size)
            .map(|column| system[row][column] * solution[column])
            .sum();
        solution[row] = (system[row][size] - tail) / system[row][row];
    }
    let mut full = vec![0.0; columns.len()];
    for (slot, value) in active.into_iter().zip(solution) {
        full[slot] = value;
    }
    Ok(full)
}

/// Selects the driver, recruits reviewers by the coherence-penalized objective, and escalates
/// Pair to Triad to Quad until `||R^K f||_2 <= eps_policy`.
///
/// Fails closed with [`OmpError::QuorumResidualExceeded`] when no admissible quorum of at most
/// `k_max` seats reaches the threshold, and with [`OmpError::CollinearModelFamilyRejected`] when
/// the only seats left that could reduce the residual share a model family with a reviewer
/// already in the quorum.
pub fn solve_cp_omp(
    request: &CpOmpRequest<'_>,
    config: &CpOmpConfig,
) -> Result<CpOmpSolution, OmpError> {
    config.validate()?;
    let dictionary = request.dictionary;
    dictionary.validate()?;
    let f = request.risk_vector;
    if f.len() != dictionary.axis_count() || !all_finite(f) {
        return Err(OmpError::InvalidInput(
            "risk vector does not fit the dictionary",
        ));
    }
    if (l2_norm(f) - 1.0).abs() > config.risk_vector_norm_tolerance {
        return Err(OmpError::InvalidInput("risk vector is not unit length"));
    }
    if let Some(waterfall) = request.waterfall {
        validate_waterfall(waterfall)?;
    }

    let context = SolveContext::new(request, config)?;
    let driver = context.select_driver(request.pinned_driver)?;
    let baseline = context.recruit(driver, 0.0);
    let weight = request
        .waterfall
        .map_or(0.0, |waterfall| waterfall.waterfall_weight);
    if weight <= 0.0 {
        return baseline;
    }
    // The preference must never cost a seat or a pass: keep it only when it reaches the
    // threshold with no more seats than the pure objective needs.
    match (baseline, context.recruit(driver, weight)) {
        (Ok(pure), Ok(preferred)) => {
            if preferred.quorum_cardinality_k <= pure.quorum_cardinality_k
                && preferred.selected_seat_indices != pure.selected_seat_indices
            {
                Ok(CpOmpSolution {
                    waterfall_applied: true,
                    ..preferred
                })
            } else {
                Ok(pure)
            }
        }
        (Err(_), Ok(preferred)) => Ok(CpOmpSolution {
            waterfall_applied: true,
            ..preferred
        }),
        (pure, Err(_)) => pure,
    }
}

fn validate_waterfall(waterfall: &SubscriptionWaterfall) -> Result<(), OmpError> {
    let weight = waterfall.waterfall_weight;
    let ratios_ok = waterfall.budgets.values().all(|budget| {
        budget.remaining_quota_ratio.is_finite()
            && (0.0..=1.0).contains(&budget.remaining_quota_ratio)
    });
    if !weight.is_finite() || !(0.0..=MAX_WATERFALL_WEIGHT).contains(&weight) || !ratios_ok {
        return Err(OmpError::InvalidInput(
            "subscription waterfall out of range",
        ));
    }
    Ok(())
}

struct SolveContext<'a> {
    dictionary: &'a OmpDictionaryStateV1,
    f: &'a [f64],
    config: &'a CpOmpConfig,
    waterfall: Option<&'a SubscriptionWaterfall>,
    /// False for seats that are ineligible or out of budget.
    available: Vec<bool>,
}

impl<'a> SolveContext<'a> {
    fn new(request: &CpOmpRequest<'a>, config: &'a CpOmpConfig) -> Result<Self, OmpError> {
        let dictionary = request.dictionary;
        if request
            .ineligible_seats
            .iter()
            .any(|seat| dictionary.seat_index(seat).is_none())
        {
            return Err(OmpError::UnknownSeat);
        }
        let available = dictionary
            .seat_ids
            .iter()
            .map(|seat| {
                !request.ineligible_seats.contains(seat)
                    && !Self::out_of_budget(request.waterfall, seat)
            })
            .collect();
        Ok(Self {
            dictionary,
            f: request.risk_vector,
            config,
            waterfall: request.waterfall,
            available,
        })
    }

    fn out_of_budget(waterfall: Option<&SubscriptionWaterfall>, seat: &str) -> bool {
        waterfall
            .and_then(|waterfall| waterfall.budgets.get(seat))
            .is_some_and(SubscriptionWaterfallSeatBudget::is_exhausted)
    }

    fn select_driver(&self, pinned: Option<&str>) -> Result<usize, OmpError> {
        if let Some(seat) = pinned {
            let index = self
                .dictionary
                .seat_index(seat)
                .ok_or(OmpError::UnknownSeat)?;
            if Self::out_of_budget(self.waterfall, seat) {
                return Err(OmpError::SeatBudgetExhausted);
            }
            if !self.available[index] {
                return Err(OmpError::SeatIneligible);
            }
            return Ok(index);
        }
        let mut best: Option<(usize, f64)> = None;
        for index in (0..self.dictionary.seat_count()).filter(|index| self.available[*index]) {
            let alignment = dot(self.f, &self.dictionary.basis_columns[index]).abs();
            if best.is_none_or(|(_, held)| alignment > held) {
                best = Some((index, alignment));
            }
        }
        best.map(|(index, _)| index).ok_or(OmpError::SeatIneligible)
    }

    fn residual_for(&self, selected: &[usize], basis: &[Vec<f64>]) -> Result<Vec<f64>, OmpError> {
        match self.config.projection_mode {
            ResidualProjectionMode::GramSchmidtQr => Ok(project_out(self.f, basis)),
            ResidualProjectionMode::NonNegativeLeastSquares => {
                let columns: Vec<Vec<f64>> = selected
                    .iter()
                    .map(|seat| self.dictionary.basis_columns[*seat].clone())
                    .collect();
                Ok(solve_nnls_residual(&columns, self.f)?.residual)
            }
        }
    }

    fn multiplier(&self, seat: usize, weight: f64) -> f64 {
        let bonus = self
            .waterfall
            .and_then(|waterfall| waterfall.budgets.get(&self.dictionary.seat_ids[seat]))
            .map_or(0.0, |budget| {
                tier_bonus(budget.tier, budget.remaining_quota_ratio)
            });
        1.0 + weight * bonus
    }

    /// Every admission check except model-family distinctness.
    fn recruitable(&self, candidate: usize, selected: &[usize], basis: &[Vec<f64>]) -> bool {
        let within_ceiling = self.config.sigma_max.is_none_or(|ceiling| {
            selected.iter().all(|seat| {
                weighted_sycophancy_unchecked(self.dictionary, *seat, candidate, self.f) <= ceiling
            })
        });
        self.available[candidate]
            && !selected.contains(&candidate)
            && within_ceiling
            && orthonormalize_against(&self.dictionary.basis_columns[candidate], basis).is_some()
    }

    /// True when `candidate` shares a model family with any of `seats`. A validated dictionary
    /// holds lowercase labels only; the case fold keeps this correct if that ever stops holding.
    fn shares_family_with(&self, candidate: usize, seats: &[usize]) -> bool {
        let families = &self.dictionary.model_families;
        seats
            .iter()
            .any(|seat| families[candidate].eq_ignore_ascii_case(&families[*seat]))
    }

    /// A candidate must differ in model family from every seat already in the quorum, the
    /// driver and each recruited reviewer alike (CHWG-PAT-10 Claim 22).
    fn admissible(&self, candidate: usize, selected: &[usize], basis: &[Vec<f64>]) -> bool {
        self.recruitable(candidate, selected, basis)
            && !self.shares_family_with(candidate, selected)
    }

    /// True when some seat would have been scored and could have reduced the residual, and is
    /// withheld only because an already recruited reviewer is of its model family.
    ///
    /// Seats of the driver's own family are never candidates, and a quorum they could have
    /// completed is reported as the residual shortfall it leaves (§6.6). This identifies the
    /// other case: a quorum that could only be completed by two reviewers of one family.
    fn reviewer_family_blocks_recruitment(
        &self,
        residual: &[f64],
        selected: &[usize],
        basis: &[Vec<f64>],
    ) -> bool {
        let (driver, reviewers) = selected.split_at(1);
        (0..self.dictionary.seat_count()).any(|candidate| {
            self.recruitable(candidate, selected, basis)
                && !self.shares_family_with(candidate, driver)
                && self.shares_family_with(candidate, reviewers)
                && base_score_unchecked(self.dictionary, residual, selected, candidate, self.config)
                    .base_score
                    > 0.0
        })
    }

    fn recruit(&self, driver: usize, waterfall_weight: f64) -> Result<CpOmpSolution, OmpError> {
        let columns = &self.dictionary.basis_columns;
        let q0 = normalized(&columns[driver]).ok_or(OmpError::DegenerateCollinearBasis)?;
        let mut selected = vec![driver];
        let mut basis = vec![q0];
        let mut residual = self.residual_for(&selected, &basis)?;
        let mut residual_norms = vec![l2_norm(&residual)];
        let mut trace = Vec::new();
        let exceeded = |residual_norm: f64| OmpError::QuorumResidualExceeded {
            residual_norm,
            eps_policy: self.config.eps_policy,
        };

        for step in 1..usize::from(self.config.k_max) {
            let candidates: Vec<CandidateScore> = (0..self.dictionary.seat_count())
                .filter(|candidate| self.admissible(*candidate, &selected, &basis))
                .map(|candidate| {
                    let mut scored = base_score_unchecked(
                        self.dictionary,
                        &residual,
                        &selected,
                        candidate,
                        self.config,
                    );
                    scored.waterfall_multiplier = self.multiplier(candidate, waterfall_weight);
                    scored.score = scored.base_score * scored.waterfall_multiplier;
                    scored
                })
                .collect();
            let winner = candidates
                .iter()
                .filter(|candidate| candidate.score > 0.0)
                .fold(None, |best: Option<&CandidateScore>, current| match best {
                    Some(held) if held.score >= current.score => Some(held),
                    _ => Some(current),
                })
                .map(|candidate| candidate.seat_index);
            let Some(winner) = winner else {
                return Err(
                    if self.reviewer_family_blocks_recruitment(&residual, &selected, &basis) {
                        OmpError::CollinearModelFamilyRejected
                    } else {
                        exceeded(l2_norm(&residual))
                    },
                );
            };

            let unit = orthonormalize_against(&columns[winner], &basis)
                .ok_or(OmpError::DegenerateCollinearBasis)?;
            selected.push(winner);
            basis.push(unit);
            residual = self.residual_for(&selected, &basis)?;
            let residual_norm = l2_norm(&residual);
            residual_norms.push(residual_norm);
            trace.push(CpOmpStepTrace {
                step,
                candidates,
                selected_seat_index: winner,
                residual_norm_after: residual_norm,
            });
            if residual_norm <= self.config.eps_policy {
                return self.finish(selected, basis, residual_norms, trace);
            }
        }
        Err(exceeded(l2_norm(&residual)))
    }

    fn finish(
        &self,
        selected: Vec<usize>,
        basis: Vec<Vec<f64>>,
        residual_norms: Vec<f64>,
        trace: Vec<CpOmpStepTrace>,
    ) -> Result<CpOmpSolution, OmpError> {
        let cardinality = u8::try_from(selected.len())
            .ok()
            .filter(|k| (MIN_QUORUM_CARDINALITY..=MAX_QUORUM_CARDINALITY).contains(k))
            .ok_or(OmpError::InvalidQuorumCardinality)?;
        let quorum_shape =
            QuorumShape::from_cardinality(cardinality).ok_or(OmpError::InvalidQuorumCardinality)?;
        let residual_vector = project_out(self.f, &basis);
        let residual_norm_l2 = l2_norm(&residual_vector);
        let nnls_weights = match self.config.projection_mode {
            ResidualProjectionMode::GramSchmidtQr => None,
            ResidualProjectionMode::NonNegativeLeastSquares => {
                let columns: Vec<Vec<f64>> = selected
                    .iter()
                    .map(|seat| self.dictionary.basis_columns[*seat].clone())
                    .collect();
                Some(solve_nnls_residual(&columns, self.f)?.weights)
            }
        };
        Ok(CpOmpSolution {
            risk_vector: self.f.to_vec(),
            selected_seats: selected
                .iter()
                .map(|seat| self.dictionary.seat_ids[*seat].clone())
                .collect(),
            driver_alignment: dot(self.f, &self.dictionary.basis_columns[selected[0]]),
            selected_seat_indices: selected,
            quorum_cardinality_k: cardinality,
            quorum_shape,
            residual_norms,
            orthonormal_basis_q: basis,
            residual_vector,
            residual_norm_l2,
            eps_policy: self.config.eps_policy,
            nnls_weights,
            trace,
            waterfall_applied: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nnls_matches_least_squares_when_all_weights_are_positive() {
        // f = 0.5 * a + 0.25 * b exactly, so the residual is zero and both weights are positive.
        let a = vec![1.0, 0.0, 0.0];
        let b = vec![0.6, 0.8, 0.0];
        let f = vec![0.65, 0.2, 0.0];
        let solution = solve_nnls_residual(&[a, b], &f).unwrap();
        assert!((solution.weights[0] - 0.5).abs() < 1e-12);
        assert!((solution.weights[1] - 0.25).abs() < 1e-12);
        assert!(solution.residual_norm_l2 < 1e-12);
    }

    #[test]
    fn nnls_clamps_a_negative_coefficient_to_zero() {
        // Unconstrained least squares gives f = 1.0 * a - 0.5 * b. With w >= 0 the best fit
        // uses a alone: w_a = <f, a> = 0.7, residual = f - 0.7 a = [0, -0.4].
        let a = vec![1.0, 0.0];
        let b = vec![0.6, 0.8];
        let f = vec![0.7, -0.4];
        let solution = solve_nnls_residual(&[a, b], &f).unwrap();
        assert!((solution.weights[0] - 0.7).abs() < 1e-12);
        assert_eq!(solution.weights[1], 0.0);
        assert!((solution.residual_norm_l2 - 0.4).abs() < 1e-12);
    }

    #[test]
    fn nnls_rejects_shape_mismatch_and_duplicate_columns() {
        assert!(solve_nnls_residual(&[], &[1.0]).is_err());
        assert!(solve_nnls_residual(&[vec![1.0, 0.0]], &[1.0]).is_err());
        assert!(solve_nnls_residual(&[vec![f64::NAN]], &[1.0]).is_err());
    }

    #[test]
    fn tier_bonus_bands_never_overlap() {
        let t0_empty = tier_bonus(CreditTier::Tier0PersonalUltraOAuth, 0.01);
        let t1_full = tier_bonus(CreditTier::Tier1MeteredApiGateway, 1.0);
        let t1_empty = tier_bonus(CreditTier::Tier1MeteredApiGateway, 0.01);
        let t2_full = tier_bonus(CreditTier::Tier2LocalMlxSkint, 1.0);
        assert!(t0_empty > t1_full);
        assert!(t1_empty > t2_full);
        assert_eq!(tier_bonus(CreditTier::Tier0PersonalUltraOAuth, 1.0), 1.0);
        assert_eq!(tier_bonus(CreditTier::Tier2LocalMlxSkint, 0.0), 0.0);
        assert_eq!(tier_bonus(CreditTier::Tier2LocalMlxSkint, 7.0), 1.0 / 3.0);
    }

    // SOP-MERGE-01 F-01: model families are pairwise distinct across the whole quorum.

    /// One seat per axis: seat `n` covers axis `n` alone. `sigma_same_vendor` is far below
    /// `Sigma_max`, as it would be after online updates decayed the structural prior, so the
    /// sycophancy ceiling does not mask the family rule.
    fn axis_aligned_dictionary(families: &[&str]) -> OmpDictionaryStateV1 {
        use crate::dictionary::SeatRegistrationV1;
        let seats: Vec<SeatRegistrationV1> = families
            .iter()
            .enumerate()
            .map(|(index, family)| {
                let mut capability_prior = vec![0.0; 8];
                capability_prior[index] = 1.0;
                SeatRegistrationV1 {
                    seat_id: format!("SEAT_{index}"),
                    model_family: (*family).to_owned(),
                    checkpoint: format!("{family}-checkpoint-{index}"),
                    capability_prior,
                }
            })
            .collect();
        OmpDictionaryStateV1::seed_baseline(&"ab".repeat(32), &seats, 10.0, 0.05).unwrap()
    }

    /// Unit risk spread evenly over the first `axes` axes, so it takes `axes` seats to cover.
    fn even_risk(axes: usize) -> Vec<f64> {
        let mut f = vec![0.0; 8];
        f[..axes].fill(1.0);
        normalized(&f).unwrap()
    }

    fn solve_from_seat_0(
        dictionary: &OmpDictionaryStateV1,
        f: &[f64],
    ) -> Result<CpOmpSolution, OmpError> {
        solve_cp_omp(
            &CpOmpRequest {
                dictionary,
                risk_vector: f,
                pinned_driver: Some("SEAT_0"),
                ineligible_seats: &[],
                waterfall: None,
            },
            &CpOmpConfig::pat10_baseline(0.2),
        )
    }

    #[test]
    fn f01_triad_with_two_same_family_reviewers_is_refused_as_collinear() {
        let dictionary = axis_aligned_dictionary(&["anthropic", "openai", "openai"]);
        // The two reviewers sit well under the sycophancy ceiling, so only the family rule
        // stands between them and a shared quorum.
        let f = even_risk(3);
        assert!(weighted_sycophancy(&dictionary, 1, 2, &f).unwrap() < DEFAULT_SIGMA_MAX);
        let refused = solve_from_seat_0(&dictionary, &f).unwrap_err();
        assert_eq!(refused, OmpError::CollinearModelFamilyRejected);
        assert_eq!(
            refused.code(),
            crate::error::ERR_CHWG_COLLINEAR_MODEL_FAMILY_REJECTED
        );
        assert_eq!(
            refused.reference_update_exit_label(),
            crate::error::EXIT_QUORUM_RESIDUAL_EXCEEDED
        );
    }

    #[test]
    fn f01_quad_never_seats_two_reviewers_of_one_family() {
        // Reviewers 1 and 3 share a family. The Quad needs all four axes, so it cannot form.
        let dictionary = axis_aligned_dictionary(&["anthropic", "openai", "google", "openai"]);
        let refused = solve_from_seat_0(&dictionary, &even_risk(4)).unwrap_err();
        assert_eq!(refused, OmpError::CollinearModelFamilyRejected);

        // With a fourth family available the same risk is covered by four distinct families.
        let dictionary =
            axis_aligned_dictionary(&["anthropic", "openai", "google", "openai", "inception"]);
        let mut f = vec![0.0; 8];
        for axis in [0, 1, 2, 4] {
            f[axis] = 1.0;
        }
        let solution = solve_from_seat_0(&dictionary, &normalized(&f).unwrap()).unwrap();
        assert_eq!(solution.quorum_shape, QuorumShape::Quad);
        let families: std::collections::BTreeSet<&str> = solution
            .selected_seat_indices
            .iter()
            .map(|seat| dictionary.model_families[*seat].as_str())
            .collect();
        assert_eq!(families.len(), 4, "{:?}", solution.selected_seats);
    }

    #[test]
    fn f01_a_distinct_family_reviewer_is_recruited_past_a_same_family_sibling() {
        // Seat 2 shares seat 1's family and seat 3 does not: the Triad takes seat 3.
        let dictionary = axis_aligned_dictionary(&["anthropic", "openai", "openai", "google"]);
        let mut f = vec![0.0; 8];
        for axis in [0, 1, 3] {
            f[axis] = 1.0;
        }
        let solution = solve_from_seat_0(&dictionary, &normalized(&f).unwrap()).unwrap();
        assert_eq!(solution.selected_seats, ["SEAT_0", "SEAT_1", "SEAT_3"]);
    }

    #[test]
    fn f01_a_shortfall_no_family_rule_causes_stays_a_residual_failure() {
        // Three distinct families cover three of the four risk axes: nothing was withheld.
        let dictionary = axis_aligned_dictionary(&["anthropic", "openai", "google"]);
        let refused = solve_from_seat_0(&dictionary, &even_risk(4)).unwrap_err();
        assert!(
            matches!(refused, OmpError::QuorumResidualExceeded { .. }),
            "{refused}"
        );
        // A sibling of the driver was never a candidate, which the solver reports as the
        // residual shortfall it leaves (CHWG-PAT-10 §6.6).
        let dictionary = axis_aligned_dictionary(&["anthropic", "anthropic"]);
        let refused = solve_from_seat_0(&dictionary, &even_risk(2)).unwrap_err();
        assert!(
            matches!(refused, OmpError::QuorumResidualExceeded { .. }),
            "{refused}"
        );
    }

    #[test]
    fn f01_mixed_case_families_never_reach_the_solver() {
        let mut dictionary = axis_aligned_dictionary(&["openai", "google"]);
        dictionary.model_families[1] = "OpenAI".to_owned();
        let refused = solve_from_seat_0(&dictionary, &even_risk(2)).unwrap_err();
        assert!(
            matches!(refused, OmpError::DictionaryInvalid(_)),
            "{refused}"
        );
    }

    #[test]
    fn config_validation_rejects_out_of_range_parameters() {
        let valid = CpOmpConfig::pat10_baseline(0.22);
        assert!(valid.validate().is_ok());
        for broken in [
            CpOmpConfig {
                lambda_syc: 0.0,
                ..valid.clone()
            },
            CpOmpConfig {
                mu_coh: -0.1,
                ..valid.clone()
            },
            CpOmpConfig {
                eps_policy: 0.0,
                ..valid.clone()
            },
            CpOmpConfig {
                eps_policy: 1.0,
                ..valid.clone()
            },
            CpOmpConfig {
                eps_policy: f64::NAN,
                ..valid.clone()
            },
            CpOmpConfig {
                k_max: 1,
                ..valid.clone()
            },
            CpOmpConfig {
                k_max: 5,
                ..valid.clone()
            },
            CpOmpConfig {
                sigma_max: Some(-1.0),
                ..valid.clone()
            },
        ] {
            assert!(broken.validate().is_err(), "{broken:?}");
        }
    }
}
