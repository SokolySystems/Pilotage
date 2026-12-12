//! The single SO(3) rotation kernel (FRAME-01).
//!
//! Unit quaternions are the only three-dimensional rotation implementation in the
//! workspace; every frame transform and every attitude representation composes
//! through this type.

use libm::{asinf, atan2f, cosf, sinf, sqrtf};

/// A unit quaternion rotating one frame's coordinates into another's.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Quat {
    /// Scalar part.
    pub w: f32,
    /// Vector x (roll axis).
    pub x: f32,
    /// Vector y (pitch axis).
    pub y: f32,
    /// Vector z (yaw axis).
    pub z: f32,
}

impl Quat {
    /// The identity rotation (level, north).
    pub const IDENTITY: Self = Self {
        w: 1.0,
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };

    /// Builds the rotation from `(roll, pitch, yaw)` in radians (aerospace ZYX).
    #[must_use]
    pub fn from_euler(roll: f32, pitch: f32, yaw: f32) -> Self {
        let (sr, cr) = (sinf(roll * 0.5), cosf(roll * 0.5));
        let (sp, cp) = (sinf(pitch * 0.5), cosf(pitch * 0.5));
        let (sy, cy) = (sinf(yaw * 0.5), cosf(yaw * 0.5));
        Self {
            w: cr * cp * cy + sr * sp * sy,
            x: sr * cp * cy - cr * sp * sy,
            y: cr * sp * cy + sr * cp * sy,
            z: cr * cp * sy - sr * sp * cy,
        }
    }

    /// Aerospace ZYX Euler angles `(roll, pitch, yaw)` in radians.
    #[must_use]
    pub fn to_euler(self) -> (f32, f32, f32) {
        let (w, x, y, z) = (self.w, self.x, self.y, self.z);
        let roll = atan2f(2.0 * (w * x + y * z), 1.0 - 2.0 * (x * x + y * y));
        let sinp = (2.0 * (w * y - z * x)).clamp(-1.0, 1.0);
        let pitch = asinf(sinp);
        let yaw = atan2f(2.0 * (w * z + x * y), 1.0 - 2.0 * (y * y + z * z));
        (roll, pitch, yaw)
    }

    /// Hamilton product `self * rhs`: applying `rhs` first, then `self`.
    #[must_use]
    pub fn compose(self, rhs: Self) -> Self {
        Self {
            w: self.w * rhs.w - self.x * rhs.x - self.y * rhs.y - self.z * rhs.z,
            x: self.w * rhs.x + self.x * rhs.w + self.y * rhs.z - self.z * rhs.y,
            y: self.w * rhs.y - self.x * rhs.z + self.y * rhs.w + self.z * rhs.x,
            z: self.w * rhs.z + self.x * rhs.y - self.y * rhs.x + self.z * rhs.w,
        }
    }

    /// The inverse rotation (conjugate; valid for unit quaternions).
    #[must_use]
    pub fn inverse(self) -> Self {
        Self {
            w: self.w,
            x: -self.x,
            y: -self.y,
            z: -self.z,
        }
    }

    /// Rotates a vector, promoting to `f64` so large translations do not lose precision.
    #[must_use]
    pub fn rotate(self, v: [f64; 3]) -> [f64; 3] {
        let (w, x, y, z) = (
            f64::from(self.w),
            f64::from(self.x),
            f64::from(self.y),
            f64::from(self.z),
        );
        let qv = [x, y, z];
        let c1 = cross(qv, v);
        let c2 = cross(qv, c1);
        [
            v[0] + 2.0 * (w * c1[0] + c2[0]),
            v[1] + 2.0 * (w * c1[1] + c2[1]),
            v[2] + 2.0 * (w * c1[2] + c2[2]),
        ]
    }

    /// Renormalizes a quaternion whose norm drifted within `tolerance` of unity.
    ///
    /// # Errors
    /// Returns [`NotARotation`] when any component is non-finite or norm drift exceeds `tolerance`.
    pub fn renormalized(self, tolerance: f32) -> Result<Self, NotARotation> {
        let finite =
            self.w.is_finite() && self.x.is_finite() && self.y.is_finite() && self.z.is_finite();
        if !finite {
            return Err(NotARotation);
        }
        let norm = sqrtf(self.w * self.w + self.x * self.x + self.y * self.y + self.z * self.z);
        if !norm.is_finite() || (norm - 1.0).abs() > tolerance {
            return Err(NotARotation);
        }
        Ok(Self {
            w: self.w / norm,
            x: self.x / norm,
            y: self.y / norm,
            z: self.z / norm,
        })
    }
}

/// The value offered as a rotation has zero, gross, or non-finite norm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotARotation;

fn cross(a: [f64; 3], b: [f64; 3]) -> [f64; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}
