//! The terrain build crate isolation checks against the SVS-02 package path.

use std::path::Path;

use super::{BUILDER, BUILDER_LIB, BUILDER_MANIFEST, BUILDER_TESTS, Inputs, require};

/// The names that belong to the SVS-02 package path.
const PACKAGE_NAMES: [&str; 4] = [
    "CandidatePackage",
    "build_package",
    "decode_package",
    "verify_artifact",
];

/// The terrain build crate takes a source dataset, never touches an
/// SVS-02 package, and compares complete archive bytes in its tests.
pub(super) fn check_builder(inputs: &Inputs, refusals: &mut Vec<String>) {
    require(
        takes_source_dataset(&inputs.text(BUILDER_LIB)),
        "the terrain build must take SourceDataset directly",
        refusals,
    );
    require(
        !any_rust_file_names_a_package(&inputs.paths.at(BUILDER)),
        "the cosmetic terrain build must not read or build an SVS-02 package",
        refusals,
    );
    require(
        !inputs.text(BUILDER_MANIFEST).contains("pilotage-svs-db"),
        "the cosmetic terrain crate must not depend on pilotage-svs-db",
        refusals,
    );
    require(
        inputs
            .text(BUILDER_TESTS)
            .contains("assert_eq!(first.bytes(), second.bytes())"),
        "the terrain build must compare complete archive bytes",
        refusals,
    );
}

/// True when some `source: &` parameter has a type that ends in
/// `SourceDataset`, written with letters and underscores only.
pub(super) fn takes_source_dataset(text: &str) -> bool {
    text.match_indices("source: &").any(|(start, marker)| {
        let rest = text.get(start + marker.len()..).unwrap_or_default();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '_')
            .collect();
        name.contains("SourceDataset")
    })
}

fn any_rust_file_names_a_package(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            any_rust_file_names_a_package(&path)
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            std::fs::read_to_string(&path)
                .is_ok_and(|text| PACKAGE_NAMES.iter().any(|name| text.contains(name)))
        } else {
            false
        }
    })
}
