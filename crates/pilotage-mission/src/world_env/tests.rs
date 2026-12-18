//! Tests for WMM2025 geomagnetic helpers.

#![allow(clippy::expect_used)]

use super::{MagneticEpoch, magnetic_field_at};

#[test]
fn magnetic_field_and_epoch_resolve_n51_declination() {
    let epoch = MagneticEpoch::from_decimal_year(2026.5);
    let field = magnetic_field_at(40.58, -74.74, 40.0, epoch).expect("WMM2025 valid");
    assert!(field.declination_rad().abs() > 0.05);
}
