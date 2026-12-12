//! The `--site` vocabulary: named airfields (`n51`, `zurich`), any
//! aerodrome resolved from `SokolySystems/Flightbag` (`airport:<CODE>`), or
//! explicit `latitude_deg,longitude_deg,elevation_m,heading_deg` coordinates.

use flightbag_core::{AirportDatabase, VerticalDatum};
use world_core::{GeodeticPosition, LocalTangentPlane, Ned, PositionError};

use crate::error::XtaskError;

/// An airfield vehicles stand on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Site {
    /// The name a launcher selects it by, or `"custom"` / airport code.
    pub name: &'static str,
    /// Latitude of the runway threshold, degrees north (WGS-84).
    pub latitude_deg: f64,
    /// Longitude of the runway threshold, degrees east (WGS-84).
    pub longitude_deg: f64,
    /// Declared ground elevation at the threshold, metres above mean sea level.
    pub elevation_m: f64,
    /// The runway's true course from the threshold, degrees clockwise from north.
    pub heading_deg: f64,
}

/// Solberg-Hunterdon Airport (N51), Readington, New Jersey: threshold of runway 04.
pub const N51: Site = Site {
    name: "n51",
    latitude_deg: 40.577_186_1,
    longitude_deg: -74.738_191_8,
    elevation_m: 56.419,
    heading_deg: 29.5,
};

/// Zurich Airport (LSZH), Kloten: PX4's default Gazebo home.
pub const ZURICH: Site = Site {
    name: "zurich",
    latitude_deg: 47.397_741_9,
    longitude_deg: 8.545_593_8,
    elevation_m: 488.227,
    heading_deg: 90.0,
};

/// The site vehicles stand on when none is selected.
pub const DEFAULT_SITE: Site = N51;

/// Built-in named shortcut sites.
pub const NAMED_SITES: [Site; 2] = [N51, ZURICH];

const RUNWAY_SPACING_M: f64 = 60.0;
const FIELD_SPACING_M: f64 = 40.0;
const FIELD_OFFSET_M: f64 = 40.0;

/// Where on a site a vehicle starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ground {
    /// On the runway centreline, for a vehicle that takes off along it.
    Runway,
    /// On the grass beside the runway, for one that lifts off in place.
    Field,
}

/// Where one vehicle starts: a point on the WGS-84 ellipsoid, the ground
/// height there, and the way the vehicle faces.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    /// Latitude, degrees north.
    pub latitude_deg: f64,
    /// Longitude, degrees east.
    pub longitude_deg: f64,
    /// Ground elevation, metres above mean sea level.
    pub elevation_m: f64,
    /// True heading of the vehicle's nose, degrees clockwise from north.
    pub heading_deg: f64,
}

impl Site {
    /// Returns the named shortcut site matching `name`, if any.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        NAMED_SITES.iter().find(|site| site.name == name).copied()
    }

    /// Resolves an airport site from `Flightbag`'s canonical `AirportDatabase`.
    #[must_use]
    pub fn from_flightbag(database: &AirportDatabase, code: &str) -> Option<Self> {
        let (_, record) = database.by_code(code)?;
        let arp = record.arp_position(VerticalDatum::OrthometricMslEgm96);
        let (latitude_deg, longitude_deg, heading_deg) = record
            .runways
            .first()
            .and_then(|runway| {
                let end = runway.ends.first()?;
                let course = if end.true_heading_deg.is_finite() {
                    f64::from(end.true_heading_deg).rem_euclid(360.0)
                } else {
                    0.0
                };
                Some((end.lat_deg, end.lon_deg, course))
            })
            .unwrap_or((arp.latitude_deg, arp.longitude_deg, 0.0));
        Some(Self {
            name: "flightbag",
            latitude_deg,
            longitude_deg,
            elevation_m: arp.ellipsoidal_height_m,
            heading_deg,
        })
    }

    /// Computes where the `index`-th vehicle (from 0) on `ground` starts.
    ///
    /// # Errors
    ///
    /// Returns [`PositionError`] for a site position that is not well formed.
    pub fn placement(&self, ground: Ground, index: usize) -> Result<Placement, PositionError> {
        let step = index as f64;
        let (along_m, left_m) = match ground {
            Ground::Runway => (RUNWAY_SPACING_M * step, 0.0),
            Ground::Field => (FIELD_SPACING_M * (step + 1.0), FIELD_OFFSET_M),
        };
        let heading = self.heading_deg.to_radians();
        let (sin, cos) = (libm::sin(heading), libm::cos(heading));
        let plane = LocalTangentPlane::new(GeodeticPosition::wgs84(
            self.latitude_deg,
            self.longitude_deg,
            self.elevation_m,
        ))?;
        let point = plane.to_geodetic(Ned {
            north_m: along_m * cos + left_m * sin,
            east_m: along_m * sin - left_m * cos,
            down_m: 0.0,
        });
        Ok(Placement {
            latitude_deg: point.latitude_deg,
            longitude_deg: point.longitude_deg,
            elevation_m: self.elevation_m,
            heading_deg: self.heading_deg,
        })
    }
}

/// Parses `--site`: a name from [`NAMED_SITES`], `airport:<CODE>` from
/// `Flightbag`, or `latitude_deg,longitude_deg,elevation_m,heading_deg`.
///
/// # Errors
///
/// Returns [`XtaskError::Usage`] for an unknown name, a malformed
/// list, or a value out of range.
pub fn parse(spec: &str) -> Result<Site, XtaskError> {
    if let Some(site) = Site::named(spec) {
        return Ok(site);
    }
    if let Some(code) = spec.strip_prefix("airport:") {
        return Site::from_flightbag(flightbag_airports::builtin(), code).ok_or_else(|| {
            XtaskError::Usage {
                message: format!("--site {spec:?}: unknown airport code in Flightbag"),
            }
        });
    }
    let usage = |reason: &str| XtaskError::Usage {
        message: format!(
            "--site {spec:?}: {reason}; give one of {}, airport:<CODE>, or \
             latitude_deg,longitude_deg,elevation_m,heading_deg",
            NAMED_SITES.map(|site| site.name).join(", ")
        ),
    };
    let values: Vec<f64> = spec
        .split(',')
        .map(|value| value.trim().parse::<f64>())
        .collect::<Result<_, _>>()
        .map_err(|_| usage("not a known site or a list of numbers"))?;
    let [latitude_deg, longitude_deg, elevation_m, heading_deg] = values[..] else {
        return Err(usage("a stated site has four values"));
    };
    if !values.iter().all(|value| value.is_finite()) {
        return Err(usage("every value must be finite"));
    }
    if latitude_deg.abs() > 85.0 || longitude_deg.abs() > 180.0 {
        return Err(usage("the position is off the map"));
    }
    if !(0.0..360.0).contains(&heading_deg) {
        return Err(usage("the heading must be 0 to 360 degrees"));
    }
    Ok(Site {
        name: "custom",
        latitude_deg,
        longitude_deg,
        elevation_m,
        heading_deg,
    })
}

/// Where the `index`-th vehicle on `ground` of `site` starts.
///
/// # Errors
///
/// Returns [`XtaskError::SitePosition`] for a site position `world-core` refuses.
pub fn place(site: &Site, ground: Ground, index: usize) -> Result<Placement, XtaskError> {
    site.placement(ground, index)
        .map_err(|source| XtaskError::SitePosition {
            site: site.name,
            source,
        })
}

#[cfg(test)]
mod tests;
