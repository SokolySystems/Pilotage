//! Out-of-the-box build preflight: builds the release session host binary
//! before any stage starts.

use std::process::Command;

use crate::error::XtaskError;

pub(crate) mod stamp;

/// Builds the session host in release, the binary every session runs.
///
/// # Errors
///
/// Returns a typed [`XtaskError`] when the build cannot spawn or fails.
pub(super) fn build_host(repo_root: &std::path::Path) -> Result<(), XtaskError> {
    let status = Command::new("cargo")
        .args(["build", "--release", "-p", "pilotage-session-host"])
        .current_dir(repo_root)
        .status()
        .map_err(|source| XtaskError::Io {
            context: "building the session host",
            source,
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(XtaskError::CommandFailed {
            context: "cargo build --release -p pilotage-session-host",
            status: status.to_string(),
        })
    }
}
