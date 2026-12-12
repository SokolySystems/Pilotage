//! The ready banner and the served connect facts.

use crate::backend::SessionContext;
use crate::cli::SimArgs;
use crate::output::print_line;

/// Resolves the session's reachable address and prints the banner.
pub(super) fn publish_connect_facts(
    args: &SimArgs,
    ctx: &SessionContext,
    actual_port: u16,
    certificate: &str,
) -> Option<MdnsAlias> {
    let lan_ip = if ctx.lan { lan_address() } else { None };
    let mdns = if ctx.lan { mdns_hostname() } else { None };
    let alias = lan_ip
        .as_deref()
        .and_then(|ip| register_mdns_alias(ip, args.viewer_port));
    let session_host = alias
        .as_ref()
        .map(|_| MDNS_ALIAS_HOST.to_owned())
        .or(mdns)
        .or_else(|| lan_ip.clone())
        .unwrap_or_else(|| "127.0.0.1".to_owned());
    announce_ready(
        args,
        &session_host,
        lan_ip.as_deref(),
        actual_port,
        certificate,
    );
    alias
}

/// The device-independent LAN name a session answers to while it runs.
const MDNS_ALIAS_HOST: &str = "pilotage.local";

/// A best-effort mDNS host alias held for the session's lifetime: the
/// spawned `dns-sd -P` proxy keeps the registration alive, and dropping
/// this kills it, so the name never outlives the session it names.
pub(super) struct MdnsAlias {
    child: std::process::Child,
}

impl Drop for MdnsAlias {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Registers `pilotage.local` as a proxy for this machine's address.
fn register_mdns_alias(ip: &str, viewer_port: u16) -> Option<MdnsAlias> {
    let child = std::process::Command::new("dns-sd")
        .args([
            "-P",
            "Pilotage",
            "_pilotage._tcp",
            "local",
            &viewer_port.to_string(),
            MDNS_ALIAS_HOST,
            ip,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    Some(MdnsAlias { child })
}

/// This machine's mDNS name (`<name>.local`), the LAN identity Bonjour
/// already publishes. On macOS that identity is the LOCAL host name
/// (`scutil --get LocalHostName`), which can differ from the kernel
/// hostname — mDNS answers only for the advertised one, so publishing
/// the kernel name would hand out a URL no other device can resolve.
/// `None` when no usable name exists; the caller falls back to the
/// numeric address.
fn mdns_hostname() -> Option<String> {
    let advertised = std::process::Command::new("scutil")
        .args(["--get", "LocalHostName"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok());
    let fallback = || {
        std::process::Command::new("hostname")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
    };
    let name = advertised.or_else(fallback)?.trim().to_owned();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    Some(if name.ends_with(".local") {
        name
    } else {
        format!("{name}.local")
    })
}

/// Prints the ready URL and opens it in the default browser when asked.
/// Under `--lan` the native connect facts follow: the same three values a
/// browser takes from the query string, for a client that takes them from
/// a settings screen instead.
fn announce_ready(
    args: &SimArgs,
    session_host: &str,
    lan_ip: Option<&str>,
    actual_port: u16,
    certificate: &str,
) {
    print_line("");
    print_line(&format!(
        "session ready: https://127.0.0.1:{actual_port}/pilotage"
    ));
    print_line(&format!("  certificate sha-256: {certificate}"));
    if args.lan {
        print_line(&format!(
            "on the LAN:    https://{session_host}:{actual_port}/pilotage"
        ));
        if let Some(ip) = lan_ip.filter(|ip| *ip != session_host) {
            print_line(&format!(
                "  by address:  https://{ip}:{actual_port}/pilotage"
            ));
        }
    }
    print_line("press ctrl-c to stop the session");
}

/// The address another device on this network reaches this machine at:
/// the local address of a routed UDP socket. No datagram is sent; a
/// machine with no route reports nothing and the caller falls back to
/// loopback rather than guessing among interfaces.
fn lan_address() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    Some(socket.local_addr().ok()?.ip().to_string())
}
