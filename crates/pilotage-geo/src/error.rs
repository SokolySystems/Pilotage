//! Typed, fail-closed failure model for datum-explicit geodetic coordinates.

/// Why constructing or validating a geospatial value failed.
#[derive(Debug, Clone, Copy, PartialEq, thiserror::Error)]
pub enum GeoError {
    /// A field that must be finite is NaN or infinite.
    #[error("geospatial field {field} is not finite")]
    NonFinite {
        /// The offending field.
        field: &'static str,
    },
    /// Latitude is outside `[-90, 90]` degrees.
    #[error("latitude {lat_deg} deg is outside [-90, 90]")]
    LatitudeOutOfRange {
        /// The offending latitude, degrees.
        lat_deg: f64,
    },
    /// The horizontal datum is unknown to this build; the position has no
    /// interpretable frame and is refused rather than guessed.
    #[error("horizontal datum is unknown; position has no interpretable frame")]
    UnknownHorizontalDatum,
    /// A realization-bearing horizontal datum (NAD83, ITRF) was supplied
    /// without a declared realization/reference-epoch identity.
    #[error("horizontal datum realization/reference epoch was not declared")]
    UndeclaredDatumRealization,
    /// The vertical datum is unknown to this build; the height has no
    /// interpretable reference and is refused rather than guessed.
    #[error("vertical datum is unknown; height has no interpretable reference")]
    UnknownVerticalDatum,
    /// A geometric-MSL height was supplied without a declared geoid model, so
    /// the ellipsoid↔MSL separation is undefined.
    #[error("geometric-MSL height requires a declared geoid model")]
    UndeclaredGeoidModel,
    /// An AGL height was supplied without a declared terrain/ground reference,
    /// so the ground it is measured above is unidentified.
    #[error("AGL height requires a declared terrain/ground reference")]
    UndeclaredTerrainReference,
    /// A barometric-indicated height was supplied without a declared applied
    /// altimeter-setting identity, so its datum surface is unidentified.
    #[error("barometric-indicated height requires a declared applied-setting identity")]
    UndeclaredBaroSetting,
    /// A local-relative height was supplied without a declared local origin.
    #[error("local-relative height requires a declared local origin")]
    UndeclaredLocalOrigin,
    /// A tile size was non-positive or non-finite, so no tile index is defined.
    #[error("tile size {tile_deg} deg is not a positive finite value")]
    InvalidTileSize {
        /// The offending tile size, degrees.
        tile_deg: f64,
    },
}
