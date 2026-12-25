// Copyright (c) 2026 Emun Labs, Inc. (1401 Lavaca St STE 81335, Austin, TX 78701)
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

/// Below this norm a Gram-Schmidt remainder is treated as linearly dependent on the basis.
pub const MIN_BASIS_NORM: f64 = 1e-9;

pub(crate) fn dot(left: &[f64], right: &[f64]) -> f64 {
    left.iter().zip(right).map(|(a, b)| a * b).sum()
}

pub(crate) fn l2_norm(vector: &[f64]) -> f64 {
    dot(vector, vector).sqrt()
}

pub(crate) fn l1_norm(vector: &[f64]) -> f64 {
    vector.iter().map(|value| value.abs()).sum()
}

pub(crate) fn all_finite(vector: &[f64]) -> bool {
    vector.iter().all(|value| value.is_finite())
}

pub(crate) fn subtract_scaled(target: &mut [f64], scale: f64, direction: &[f64]) {
    for (value, component) in target.iter_mut().zip(direction) {
        *value -= scale * component;
    }
}

/// Unit-length copy, or `None` when the vector is too short to normalize safely.
pub(crate) fn normalized(vector: &[f64]) -> Option<Vec<f64>> {
    let norm = l2_norm(vector);
    (norm.is_finite() && norm >= MIN_BASIS_NORM)
        .then(|| vector.iter().map(|value| value / norm).collect())
}

/// One Modified Gram-Schmidt step: the unit vector orthogonal to `basis` spanning the new
/// direction of `column`, or `None` when `column` already lies in the span.
pub(crate) fn orthonormalize_against(column: &[f64], basis: &[Vec<f64>]) -> Option<Vec<f64>> {
    let mut remainder = column.to_vec();
    for unit in basis {
        let projection = dot(&remainder, unit);
        subtract_scaled(&mut remainder, projection, unit);
    }
    normalized(&remainder)
}

/// `(I - Q Q^T) vector` for an orthonormal `basis`.
pub(crate) fn project_out(vector: &[f64], basis: &[Vec<f64>]) -> Vec<f64> {
    let mut residual = vector.to_vec();
    for unit in basis {
        let projection = dot(&residual, unit);
        subtract_scaled(&mut residual, projection, unit);
    }
    residual
}
