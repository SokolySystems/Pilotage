//! The terrain base layer guard: the cosmetic terrain build stays apart
//! from the SVS-02 package path.

mod files;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

/// The guard name in the runner's report.
pub(crate) const NAME: &str = "terrain-base-layer";

/// The files the guard reads, relative to the repository root.
pub(super) struct Paths {
    pub(super) root: PathBuf,
}

impl Paths {
    fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    pub(super) fn at(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

pub(super) const BUILDER: &str = "crates/pilotage-terrain-build";
pub(super) const BUILDER_LIB: &str = "crates/pilotage-terrain-build/src/lib.rs";
pub(super) const BUILDER_TESTS: &str = "crates/pilotage-terrain-build/src/tests.rs";
pub(super) const BUILDER_MANIFEST: &str = "crates/pilotage-terrain-build/Cargo.toml";

const REQUIRED: [&str; 3] = [BUILDER_LIB, BUILDER_TESTS, BUILDER_MANIFEST];

/// The parsed inputs that checks share.
pub(super) struct Inputs {
    pub(super) paths: Paths,
}

impl Inputs {
    fn read(paths: Paths) -> Self {
        Self { paths }
    }

    /// The text of a file; empty when it cannot be read.
    pub(super) fn text(&self, relative: &str) -> String {
        std::fs::read_to_string(self.paths.at(relative)).unwrap_or_default()
    }
}

/// Runs every check against the tree at `root` and returns each refusal
/// as one `FORBIDDEN:` line. An empty list is a pass.
pub(crate) fn check(root: &Path) -> Vec<String> {
    let paths = Paths::new(root);
    let missing: Vec<String> = REQUIRED
        .iter()
        .filter(|relative| !paths.at(relative).is_file())
        .map(|relative| {
            format!(
                "FORBIDDEN: required terrain file is missing: {}",
                paths.at(relative).display()
            )
        })
        .collect();
    if !missing.is_empty() {
        return missing;
    }
    let inputs = Inputs::read(paths);
    let mut refusals = Vec::new();
    files::check_builder(&inputs, &mut refusals);
    refusals
}

/// Adds the refusal `message` unless `holds`.
pub(super) fn require(holds: bool, message: &str, refusals: &mut Vec<String>) {
    if !holds {
        refusals.push(format!("FORBIDDEN: {message}"));
    }
}
