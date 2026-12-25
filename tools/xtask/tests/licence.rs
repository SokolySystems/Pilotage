//! Every package of the workspace states the licence of the repository.

use std::process::Command;

#[test]
fn every_package_states_the_licence_of_the_repository() {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .arg("--manifest-path")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
        .output()
        .expect("cargo runs");
    assert!(output.status.success(), "cargo metadata failed");
    let metadata = String::from_utf8(output.stdout).expect("text");
    let packages = metadata.matches("\"manifest_path\":").count();
    let licensed = metadata
        .matches("\"license\":\"AGPL-3.0-or-later\"")
        .count();
    assert!(packages > 1, "the workspace has packages");
    assert_eq!(
        licensed, packages,
        "a manifest lacks `license.workspace = true`"
    );
}
