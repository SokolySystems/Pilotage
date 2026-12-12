//! Shared geomagnetic epoch/field evaluation (`world-core` + `world-geomag`)
//! and canonical non-moving aeronautical queries backed by `SokolySystems/Flightbag`.

use flightbag_core::{
    AirportDatabase, AirportRecord, AirspaceVolume, AltitudeDatum, LandingRunwayGeometry,
    VerticalDatum, VerticalLimit, egm96_undulation_deg,
};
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

/// Canonical `Flightbag` built-in global aerodrome database (`SIMAPT01`).
#[must_use]
pub fn builtin_airports() -> &'static AirportDatabase {
    flightbag_airports::builtin()
}

/// Resolves an airport by ICAO, FAA, or IATA code from `database`.
#[must_use]
pub fn resolve_airport<'a>(database: &'a AirportDatabase, code: &str) -> Option<&'a AirportRecord> {
    database.by_code(code).map(|(_, record)| record)
}

/// Resolves a runway's landing geometry from `Flightbag` in the requested `datum`.
#[must_use]
pub fn resolve_runway_landing(
    database: &AirportDatabase,
    airport_code: &str,
    runway_designator: &str,
    datum: VerticalDatum,
) -> Option<LandingRunwayGeometry> {
    database
        .by_code(airport_code)?
        .1
        .landing_runway(runway_designator, datum)
}

/// Converts WGS-84 ellipsoidal height (metres) to EGM96 orthometric MSL height (metres).
#[must_use]
pub fn ellipsoidal_to_msl_m(latitude_deg: f64, longitude_deg: f64, ellipsoidal_m: f64) -> f64 {
    ellipsoidal_m - egm96_undulation_deg(latitude_deg, longitude_deg)
}

/// Converts EGM96 orthometric MSL height (metres) to WGS-84 ellipsoidal height (metres).
#[must_use]
pub fn msl_to_ellipsoidal_m(latitude_deg: f64, longitude_deg: f64, msl_m: f64) -> f64 {
    msl_m + egm96_undulation_deg(latitude_deg, longitude_deg)
}

/// Checks whether `(latitude_deg, longitude_deg, altitude_msl_m)` lies horizontally and
/// vertically inside `volume` (`altitude_msl_m` in metres MSL).
#[must_use]
pub fn airspace_contains_point(
    volume: &AirspaceVolume,
    latitude_deg: f64,
    longitude_deg: f64,
    altitude_msl_m: f64,
) -> bool {
    if !(latitude_deg.is_finite() && longitude_deg.is_finite() && altitude_msl_m.is_finite()) {
        return false;
    }
    if !within_vertical_bounds(volume.lower, volume.upper, altitude_msl_m) {
        return false;
    }
    let pt = GeodeticPosition::wgs84(latitude_deg, longitude_deg, 0.0);
    volume.polygons.iter().any(|poly| {
        point_in_ring(&poly.exterior, pt)
            && !poly.interiors.iter().any(|hole| point_in_ring(hole, pt))
    })
}

fn within_vertical_bounds(lower: VerticalLimit, upper: VerticalLimit, altitude_msl_m: f64) -> bool {
    let lower_ok = limit_msl_m(lower).is_none_or(|min_m| altitude_msl_m >= min_m);
    let upper_ok = limit_msl_m(upper).is_none_or(|max_m| altitude_msl_m <= max_m);
    lower_ok && upper_ok
}

fn limit_msl_m(limit: VerticalLimit) -> Option<f64> {
    match limit.datum {
        AltitudeDatum::Surface => Some(f64::NEG_INFINITY),
        AltitudeDatum::Unlimited | AltitudeDatum::Agl => None,
        AltitudeDatum::Msl | AltitudeDatum::FlightLevel => Some(limit.metres()),
    }
}

fn point_in_ring(ring: &[GeodeticPosition], point: GeodeticPosition) -> bool {
    let len = ring.len();
    if len < 3 {
        return false;
    }
    let mut inside = false;
    let mut prev_idx = len - 1;
    for (idx, cur) in ring.iter().enumerate() {
        if let Some(prev) = ring.get(prev_idx) {
            let intersects = ((cur.latitude_deg > point.latitude_deg)
                != (prev.latitude_deg > point.latitude_deg))
                && (point.longitude_deg
                    < (prev.longitude_deg - cur.longitude_deg)
                        * (point.latitude_deg - cur.latitude_deg)
                        / (prev.latitude_deg - cur.latitude_deg)
                        + cur.longitude_deg);
            if intersects {
                inside = !inside;
            }
        }
        prev_idx = idx;
    }
    inside
}
