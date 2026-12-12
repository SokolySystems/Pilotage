//! Tests for the cosmetic terrain-build SVS-02 isolation guard.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use super::check;
use super::files::takes_source_dataset;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn the_committed_tree_passes() {
    assert_eq!(check(&repo_root()), Vec::<String>::new());
}

#[test]
fn source_dataset_parameter_check_matches_expected_signatures() {
    assert!(takes_source_dataset("fn build(source: &SourceDataset) {}"));
    assert!(takes_source_dataset(
        "fn build(source: &TerrainSourceDataset) {}"
    ));
    assert!(!takes_source_dataset("fn build(source: &Package) {}"));
}
