//! Shared geomagnetic epoch/field evaluation (`world-core` + `world-geomag`).

use world_core::{DecimalYear, GeodeticPosition};
use world_geomag::{GeomagError, MagneticField};

#[cfg(test)]
mod tests;

/// Fixed geomagnetic epoch used when resolving magnetic (`P4`) courses.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MagneticEpoch {
    decimal_year: f64,
}

impl MagneticEpoch {
    /// Constructs an epoch from a decimal year such as `2026.5`.
    #[must_use]
    pub const fn from_decimal_year(decimal_year: f64) -> Self {
        Self { decimal_year }
    }

    /// Constructs an epoch from a Unix timestamp in seconds.
    #[must_use]
    pub fn from_unix_seconds(unix_seconds: i64) -> Self {
        Self::from_decimal_year(DecimalYear::from_unix_seconds(unix_seconds).value())
    }

    /// Returns the decimal year.
    #[must_use]
    pub const fn decimal_year(self) -> f64 {
        self.decimal_year
    }
}

/// Failure evaluating the shared WMM2025 geomagnetic field at a waypoint.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error(
    "geomagnetic field unavailable at ({latitude_deg:.4}°, {longitude_deg:.4}°, {height_m:.1} m) for year {decimal_year}: {source}"
)]
pub struct GeomagneticError {
    /// Geodetic latitude, degrees.
    pub latitude_deg: f64,
    /// Geodetic longitude, degrees.
    pub longitude_deg: f64,
    /// Height above the WGS-84 ellipsoid, metres.
    pub height_m: f64,
    /// Requested decimal year.
    pub decimal_year: f64,
    /// Underlying `world-geomag` refusal.
    #[source]
    pub source: GeomagError,
}

/// Evaluates WMM2025 at `(latitude_deg, longitude_deg, height_m)` and `epoch`.
///
/// # Errors
///
/// Returns [`GeomagneticError`] when coordinates or epoch fall outside WMM2025 bounds.
pub fn magnetic_field_at(
    latitude_deg: f64,
    longitude_deg: f64,
    height_m: f64,
    epoch: MagneticEpoch,
) -> Result<MagneticField, GeomagneticError> {
    let decimal_year = epoch.decimal_year();
    world_geomag::wmm2025(
        GeodeticPosition::wgs84(latitude_deg, longitude_deg, height_m),
        DecimalYear(decimal_year),
    )
    .map_err(|source| GeomagneticError {
        latitude_deg,
        longitude_deg,
        height_m,
        decimal_year,
        source,
    })
}
