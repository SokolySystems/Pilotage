//! Source attachment identity and position accuracy types.

/// An opaque 128-bit source attachment/boot identity, compared only for
/// equality (a new incarnation is authorized at a lifecycle boundary, never
/// ordered against an old one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceIncarnation(pub [u8; 16]);

/// A 1-sigma accuracy estimate for a position, in millimeters — a length.
///
/// **Zero is UNSTATED, never perfect.** Use [`Self::stated_horizontal_mm`]
/// and [`Self::stated_vertical_mm`] rather than reading fields directly so
/// unstated accuracy is explicit in the type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositionQuality {
    /// Horizontal 1-sigma estimate, millimeters. Zero is unstated.
    pub horizontal_mm: u32,
    /// Vertical 1-sigma estimate, millimeters. Zero is unstated.
    pub vertical_mm: u32,
}

impl PositionQuality {
    /// The horizontal 1-sigma the producer stated, or `None` when it stated
    /// none.
    #[must_use]
    pub const fn stated_horizontal_mm(&self) -> Option<u32> {
        if self.horizontal_mm == 0 {
            None
        } else {
            Some(self.horizontal_mm)
        }
    }

    /// The vertical 1-sigma the producer stated, or `None` when it stated
    /// none.
    #[must_use]
    pub const fn stated_vertical_mm(&self) -> Option<u32> {
        if self.vertical_mm == 0 {
            None
        } else {
            Some(self.vertical_mm)
        }
    }
}

#[cfg(test)]
mod tests;
