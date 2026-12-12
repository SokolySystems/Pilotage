//! Datum-explicit geospatial vocabulary for vehicle adapters, telemetry,
//! and mission planning (`#![no_std]`).
//!
//! Every height carries a [`VerticalDatum`] and the identity that datum needs
//! ([`GeoidModelId`], [`TerrainRefId`], [`BaroSettingId`], or [`LocalOriginId`]),
//! and every horizontal position carries a [`HorizontalDatum`] and
//! [`DatumRealizationId`]. Construction and normalization fail closed on
//! unknown datums or missing declarations rather than guessing.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

mod datum;
mod error;
mod identity;

pub use datum::{
    BaroSettingId, DatumRealizationId, GeoTile, GeodeticPosition, GeoidModelId, HorizontalDatum,
    LocalOriginId, SIMULATOR_GEOID_MODEL_ID, TerrainRefId, VerticalDatum, VerticalPosition,
    wrap_longitude_deg,
};
pub use error::GeoError;
pub use identity::{PositionQuality, SourceIncarnation};
