//! CLI entry point for verifying `cap.v1.*` tokens without logging secrets.

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use pilotage_protocol::{SignedCapabilityToken, decode_public_key_hex};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            write_line(&mut std::io::stderr(), &format!("error: {msg}"));
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        write_line(
            &mut std::io::stdout(),
            "pilotage-identity-admission\n\
             Usage: pilotage-identity-admission --verify-token <cap.v1...> --pubkey-hex <64-hex> [--now-unix-ms <ms>]",
        );
        return Ok(());
    }

    let mut token: Option<&str> = None;
    let mut pubkey_hex: Option<&str> = None;
    let mut now_unix_ms: Option<u64> = None;

    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--verify-token" => {
                token = Some(
                    iter.next()
                        .map(String::as_str)
                        .ok_or_else(|| "--verify-token requires a value".to_owned())?,
                );
            }
            "--pubkey-hex" => {
                pubkey_hex = Some(
                    iter.next()
                        .map(String::as_str)
                        .ok_or_else(|| "--pubkey-hex requires a value".to_owned())?,
                );
            }
            "--now-unix-ms" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "--now-unix-ms requires a value".to_owned())?;
                now_unix_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|_| "invalid --now-unix-ms value".to_owned())?,
                );
            }
            other => return Err(format!("unrecognized argument: {other}")),
        }
    }

    let token = token.ok_or_else(|| "--verify-token is required".to_owned())?;
    let pubkey_hex = pubkey_hex.ok_or_else(|| "--pubkey-hex is required".to_owned())?;
    let pubkey = decode_public_key_hex(pubkey_hex).map_err(|err| err.to_string())?;
    let now = now_unix_ms.unwrap_or_else(current_unix_ms);
    let verified =
        SignedCapabilityToken::verify(token, &pubkey, now).map_err(|err| err.to_string())?;
    let claims = verified.claims();
    write_line(
        &mut std::io::stdout(),
        &format!(
            "valid token_id={} sub={} org={} class={} may_approve={} expires_at_unix_ms={}",
            claims.token_id,
            claims.sub,
            claims.org_or_faction,
            claims.authority_class.as_str(),
            claims.may_approve,
            claims.expires_at_unix_ms
        ),
    );
    Ok(())
}

fn write_line(stream: &mut impl std::io::Write, line: &str) {
    stream.write_all(line.as_bytes()).ok();
    stream.write_all(b"\n").ok();
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
