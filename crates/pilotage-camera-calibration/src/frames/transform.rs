//! Checked frame transforms: construction, composition, inversion.

use super::error::FrameError;
use super::frame::FrameId;
use super::rotation::Quat;
use super::time::Timestamp;

/// How far a transform rotation's norm may drift before construction refuses it.
pub const ROTATION_NORM_TOLERANCE: f32 = 0.02;

/// A rigid transform from one frame's coordinates to another's, valid at `at`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameTransform {
    from: FrameId,
    to: FrameId,
    at: Timestamp,
    rotation: Quat,
    translation_m: [f64; 3],
}

impl FrameTransform {
    /// Builds a transform after validating rotation norm and finite translation.
    ///
    /// # Errors
    /// Returns [`FrameError::InvalidTransform`] for non-rotation or non-finite translation.
    pub fn new(
        from: FrameId,
        to: FrameId,
        at: Timestamp,
        rotation: Quat,
        translation_m: [f64; 3],
    ) -> Result<Self, FrameError> {
        let rotation = rotation
            .renormalized(ROTATION_NORM_TOLERANCE)
            .map_err(|_| FrameError::InvalidTransform)?;
        if !translation_m.iter().all(|component| component.is_finite()) {
            return Err(FrameError::InvalidTransform);
        }
        Ok(Self {
            from,
            to,
            at,
            rotation,
            translation_m,
        })
    }

    /// The frame this transform consumes coordinates in.
    #[must_use]
    pub const fn from_frame(&self) -> FrameId {
        self.from
    }

    /// The frame this transform produces coordinates in.
    #[must_use]
    pub const fn to_frame(&self) -> FrameId {
        self.to
    }

    /// The instant this transform is valid at.
    #[must_use]
    pub const fn at(&self) -> Timestamp {
        self.at
    }

    /// The validated rotation.
    #[must_use]
    pub const fn rotation(&self) -> Quat {
        self.rotation
    }

    /// The origin of `from` expressed in `to`, meters.
    #[must_use]
    pub const fn translation_m(&self) -> [f64; 3] {
        self.translation_m
    }

    /// Composes `self` (`A -> B`) with `next` (`B -> C`) into `A -> C`.
    ///
    /// # Errors
    /// Refuses mismatched junction frames or timestamps.
    pub fn then(&self, next: &Self) -> Result<Self, FrameError> {
        if next.from != self.to {
            return Err(FrameError::FrameMismatch {
                expected: self.to,
                found: next.from,
            });
        }
        check_timestamps(self.at, next.at)?;
        let rotation = next.rotation.compose(self.rotation);
        let moved = next.rotation.rotate(self.translation_m);
        Ok(Self {
            from: self.from,
            to: next.to,
            at: self.at,
            rotation,
            translation_m: [
                moved[0] + next.translation_m[0],
                moved[1] + next.translation_m[1],
                moved[2] + next.translation_m[2],
            ],
        })
    }

    /// The inverse transform (`B -> A` from `A -> B`), same timestamp.
    #[must_use]
    pub fn inverse(&self) -> Self {
        let rotation = self.rotation.inverse();
        let back = rotation.rotate(self.translation_m);
        Self {
            from: self.to,
            to: self.from,
            at: self.at,
            rotation,
            translation_m: [-back[0], -back[1], -back[2]],
        }
    }
}

pub(crate) fn check_timestamps(a: Timestamp, b: Timestamp) -> Result<(), FrameError> {
    if a.clock != b.clock {
        return Err(FrameError::ClockMismatch);
    }
    if a.scale != b.scale {
        return Err(FrameError::TimeScaleMismatch);
    }
    if a.nanos != b.nanos {
        return Err(FrameError::TimestampMismatch {
            expected: a,
            found: b,
        });
    }
    Ok(())
}
