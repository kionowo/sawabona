//! Assertion helpers and test utilities
//!
//! This module provides custom assertion functions and test setup utilities.
#![allow(dead_code)]

use std::fmt::Debug;

/// Assert that two floating-point numbers are approximately equal
pub fn assert_approx_eq(left: f64, right: f64, epsilon: f64) {
    let diff = (left - right).abs();
    assert!(
        diff < epsilon,
        "Values not approximately equal: {} vs {} (diff: {}, epsilon: {})",
        left,
        right,
        diff,
        epsilon
    );
}

/// Assert that two floating-point numbers are approximately equal with default epsilon
pub fn assert_approx_eq_default(left: f64, right: f64) {
    assert_approx_eq(left, right, 1e-6);
}

/// Assert that a value is within a range
pub fn assert_in_range<T: PartialOrd + Debug>(value: T, min: T, max: T) {
    assert!(
        value >= min && value <= max,
        "Value {:?} not in range [{:?}, {:?}]",
        value,
        min,
        max
    );
}

/// Assert that a value is positive
pub fn assert_positive(value: f64) {
    assert!(value > 0.0, "Value {} is not positive", value);
}

/// Assert that a value is non-negative
pub fn assert_non_negative(value: f64) {
    assert!(value >= 0.0, "Value {} is negative", value);
}

/// Initialize test logging with tracing
pub fn setup_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_assert_approx_eq() {
        assert_approx_eq(1.0, 1.0000001, 1e-5);
    }

    #[test]
    #[should_panic]
    fn test_assert_approx_eq_fails() {
        assert_approx_eq(1.0, 2.0, 1e-5);
    }

    #[test]
    fn test_assert_positive() {
        assert_positive(0.1);
    }

    #[test]
    #[should_panic]
    fn test_assert_positive_fails() {
        assert_positive(-0.1);
    }

    #[test]
    fn test_assert_non_negative() {
        assert_non_negative(0.0);
        assert_non_negative(0.1);
    }

    #[test]
    #[should_panic]
    fn test_assert_non_negative_fails() {
        assert_non_negative(-0.1);
    }
}
