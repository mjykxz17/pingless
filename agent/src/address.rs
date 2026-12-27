//! Where this agent may send things.
//!
//! It has two destinations, the hub and the model provider, and a key travels
//! to each. So an address must be HTTPS, or plain HTTP to this machine itself.

use anyhow::{bail, Result};

/// True for `http://` followed by 127.0.0.1, localhost or [::1], with or
/// without a port. Anything unusual in the host part is refused rather than
/// interpreted: `http://localhost@evil.example` is not this machine.
pub fn is_loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.strip_prefix("[::1]") {
        Some(after) => ("[::1]", after),
        None => authority.split_at(authority.find(':').unwrap_or(authority.len())),
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    port_ok && (host == "[::1]" || host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
}

/// Refuses a hub address that would carry this agent's key in the clear.
pub fn check_hub(hub: &str) -> Result<()> {
    if hub.starts_with("https://") || is_loopback_http(hub) {
        return Ok(());
    }
    bail!(
        "this agent will not use the hub address {hub:?}: it must start with https://. Plain http:// is \
         accepted only for this machine (127.0.0.1, localhost, ::1), because the agent's key travels on that connection."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_only_for_this_machine() {
        for local in [
            "http://127.0.0.1:9000",
            "http://127.0.0.1",
            "http://localhost:9000/",
            "http://LOCALHOST/path?x=1",
            "http://[::1]:9000",
            "http://[::1]/agent",
        ] {
            assert!(is_loopback_http(local) && check_hub(local).is_ok(), "refused {local}");
        }
        for elsewhere in [
            "http://hub.example.invalid",
            "http://192.168.1.20:9000",
            "http://127.0.0.1.example.team",
            "http://localhost.example.team:9000",
            "http://localhost@hub.example.invalid",
            "http://127.0.0.1:9000@hub.example.invalid/",
            "http://[::1].example.team",
            "http://127.0.0.1:",
            "http://127.0.0.1:90x0",
            "http://",
            "ws://127.0.0.1:9000",
            "hub.example.invalid",
            "",
        ] {
            assert!(!is_loopback_http(elsewhere) && check_hub(elsewhere).is_err(), "accepted {elsewhere}");
        }
        assert!(check_hub("https://hub.example.invalid").is_ok());
        assert!(!is_loopback_http("https://127.0.0.1:9000"));
    }
}
