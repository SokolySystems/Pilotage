//! The host stage every session runs after its backend's own.

use crate::backend::{SessionContext, SimBackend, Stage};
use crate::error::XtaskError;
use crate::process::ProcessSpec;
use crate::readiness::{Readiness, stage_log};

/// The host stage, with the environment derived from the backend.
pub(crate) fn host_stage(
    ctx: &SessionContext,
    backend: &dyn SimBackend,
) -> Result<Stage, XtaskError> {
    let adapter = backend.host_adapter();
    let mut env = crate::backend::host_env_for(backend, ctx);
    env.push((
        "PILOTAGE_AVIATE_PROFILE".to_owned(),
        ctx.profile.as_env_value().to_owned(),
    ));
    if std::env::var_os("RUST_LOG").is_none() {
        env.push(("RUST_LOG".to_owned(), "info".to_owned()));
    }
    Ok(Stage {
        spec: ProcessSpec {
            name: "session-host",
            program: ctx
                .repo_root
                .join("target/release/pilotage-session-host")
                .display()
                .to_string(),
            args: host_arguments(ctx, adapter)?,
            cwd: Some(ctx.repo_root.clone()),
            env,
            remove_env: vec![],
            log_path: stage_log(&ctx.log_dir, "session-host"),
        },
        readiness: Readiness::HostListening { timeout_s: 60 },
    })
}

fn host_arguments(ctx: &SessionContext, adapter: &str) -> Result<Vec<String>, XtaskError> {
    if ctx.lan && ctx.join_token_file.is_none() {
        return Err(XtaskError::Usage {
            message: "--lan requires --join-token-file with an absolute local path".to_owned(),
        });
    }
    let mut args = vec![
        "--port".to_owned(),
        ctx.host_port.to_string(),
        "--adapter".to_owned(),
        adapter.to_owned(),
        "--bind".to_owned(),
        if ctx.lan { "0.0.0.0" } else { "127.0.0.1" }.to_owned(),
    ];
    if let Some(path) = &ctx.join_token_file {
        if !path.is_absolute() {
            return Err(XtaskError::Usage {
                message: "--join-token-file requires an absolute local path".to_owned(),
            });
        }
        args.extend(["--join-token-file".to_owned(), path.display().to_string()]);
    }
    Ok(args)
}

#[cfg(test)]
mod tests;
