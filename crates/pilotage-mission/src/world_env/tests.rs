//! Tests for WMM2025 geomagnetic helpers and Flightbag aerodrome/airspace/geoid queries.

#![allow(clippy::expect_used)]

use flightbag_core::{
    AirspaceClassification, AirspacePolygon, AirspaceVolume, ControlledAirspaceClass,
    ControlledLocalType, METRES_PER_FOOT, VerticalDatum, VerticalLimit,
};
use world_core::GeodeticPosition;

use super::{
    MagneticEpoch, airspace_contains_point, builtin_airports, ellipsoidal_to_msl_m,
    magnetic_field_at, msl_to_ellipsoidal_m, resolve_airport, resolve_runway_landing,
};

#[test]
fn magnetic_field_and_epoch_resolve_n51_declination() {
    let epoch = MagneticEpoch::from_decimal_year(2026.5);
    let field = magnetic_field_at(40.58, -74.74, 40.0, epoch).expect("WMM2025 valid");
    assert!(field.declination_rad().abs() > 0.05);
}

#[test]
fn flightbag_builtin_resolves_airports_runways_and_egm96() {
    let db = builtin_airports();
    let n51 = resolve_airport(db, "N51").expect("N51 in builtin airports");
    let pos = n51.arp_position(VerticalDatum::OrthometricMslEgm96);
    assert!((pos.latitude_deg - 40.58).abs() < 0.05);

    let rwy = resolve_runway_landing(db, "N51", "04", VerticalDatum::EllipsoidWgs84)
        .expect("N51 runway 04");
    assert!(rwy.full_length_m > 500.0);

    let round_trip = ellipsoidal_to_msl_m(
        pos.latitude_deg,
        pos.longitude_deg,
        msl_to_ellipsoidal_m(pos.latitude_deg, pos.longitude_deg, 100.0),
    );
    assert!((round_trip - 100.0).abs() < 1e-12);
}

#[test]
fn flightbag_airspace_volume_checks_lateral_and_vertical_bounds() {
    let volume = AirspaceVolume {
        airspace_key: "TEST_CLASS_C".into(),
        ident: "TST".into(),
        name: "TEST_CLASS_C".into(),
        sector: None,
        classification: AirspaceClassification::Controlled {
            class: ControlledAirspaceClass::ClassC,
            local_type: ControlledLocalType::ClassC,
        },
        lower: VerticalLimit::msl_ft(1_200),
        upper: VerticalLimit::msl_ft(4_000),
        hours_of_use: None,
        controlling_agency: None,
        polygons: vec![AirspacePolygon {
            exterior: vec![
                GeodeticPosition::wgs84(40.0, -75.0, 0.0),
                GeodeticPosition::wgs84(40.0, -74.0, 0.0),
                GeodeticPosition::wgs84(41.0, -74.0, 0.0),
                GeodeticPosition::wgs84(41.0, -75.0, 0.0),
            ],
            interiors: Vec::new(),
        }],
    };
    let mid_alt_m = 2_500.0 * METRES_PER_FOOT;
    assert!(airspace_contains_point(&volume, 40.5, -74.5, mid_alt_m));
    assert!(!airspace_contains_point(&volume, 39.5, -74.5, mid_alt_m));
    assert!(!airspace_contains_point(
        &volume,
        40.5,
        -74.5,
        5_000.0 * METRES_PER_FOOT
    ));
}
