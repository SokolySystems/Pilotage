//! Everything a session settles before it has children: which manifest
//! wins, which port was actually taken, what the viewer serves.

#![allow(clippy::expect_used, clippy::panic)]

use super::*;

#[test]
fn compiled_manifest_is_the_outside_cargo_fallback() {
    let compiled = Path::new("/compiled/Pilotage/tools/xtask");

    assert_eq!(resolve_manifest(None, compiled), compiled);
}

#[test]
fn listening_port_must_match_the_requested_port() {
    assert!(verify_listening_port(4433, 4433).is_ok());
    assert!(matches!(
        verify_listening_port(4433, 4434),
        Err(XtaskError::PortMismatch {
            requested: 4433,
            actual: 4434,
        })
    ));
}
