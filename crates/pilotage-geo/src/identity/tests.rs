//! Tests for position accuracy and source incarnation types.

use super::{PositionQuality, SourceIncarnation};

#[test]
fn zero_accuracy_is_unstated_while_positive_values_report() {
    let unstated = PositionQuality {
        horizontal_mm: 0,
        vertical_mm: 0,
    };
    assert_eq!(unstated.stated_horizontal_mm(), None);
    assert_eq!(unstated.stated_vertical_mm(), None);

    let stated = PositionQuality {
        horizontal_mm: 1_500,
        vertical_mm: 3_000,
    };
    assert_eq!(stated.stated_horizontal_mm(), Some(1_500));
    assert_eq!(stated.stated_vertical_mm(), Some(3_000));
}

#[test]
fn source_incarnation_compares_all_bytes() {
    let a = SourceIncarnation([1; 16]);
    let b = SourceIncarnation([1; 16]);
    let c = SourceIncarnation([2; 16]);
    assert_eq!(a, b);
    assert_ne!(a, c);
}
