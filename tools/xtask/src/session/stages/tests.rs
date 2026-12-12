//! A session's private web root serves the working-tree client and only
//! its own connect manifest.

#![allow(clippy::expect_used, clippy::panic)]

#[test]
fn host_stage_binds_locally_unless_lan_has_an_explicit_join_code_file() {
    use crate::backend::{SessionContext, backend_for};

    let mut ctx = SessionContext::for_test(std::env::temp_dir());
    let backend = backend_for("ardupilot-sitl").expect("known adapter");
    let local = super::host_stage(&ctx, backend.as_ref()).expect("local stage");
    assert_eq!(
        local.spec.args,
        [
            "--port",
            "4433",
            "--adapter",
            "ardupilot",
            "--bind",
            "127.0.0.1"
        ]
    );
    ctx.lan = true;
    assert!(super::host_stage(&ctx, backend.as_ref()).is_err());
    ctx.join_token_file = Some(std::path::PathBuf::from("relative-code"));
    assert!(super::host_stage(&ctx, backend.as_ref()).is_err());
    ctx.join_token_file = Some(std::env::temp_dir().join("operator-code"));
    let lan = super::host_stage(&ctx, backend.as_ref()).expect("explicit remote stage");
    assert_eq!(
        lan.spec.args,
        [
            "--port".to_owned(),
            "4433".to_owned(),
            "--adapter".to_owned(),
            "ardupilot".to_owned(),
            "--bind".to_owned(),
            "0.0.0.0".to_owned(),
            "--join-token-file".to_owned(),
            std::env::temp_dir()
                .join("operator-code")
                .display()
                .to_string(),
        ]
    );
}

#[test]
fn join_code_bytes_never_enter_process_arguments() {
    use crate::backend::{SessionContext, backend_for};

    let token_path = std::env::temp_dir().join(format!("plt_join_code_{}", std::process::id()));
    let secret = "b7".repeat(32);
    std::fs::write(&token_path, &secret).expect("private code file");
    let mut ctx = SessionContext::for_test(std::env::temp_dir());
    ctx.lan = true;
    ctx.join_token_file = Some(token_path.clone());
    let backend = backend_for("ardupilot-sitl").expect("known adapter");
    let stage = super::host_stage(&ctx, backend.as_ref()).expect("LAN stage");
    assert!(!format!("{:?}", stage.spec).contains(&secret));
    std::fs::remove_file(&token_path).expect("remove private code fixture");
}
