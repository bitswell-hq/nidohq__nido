//! Hand a raw `.eml` to a gateway the way Email Routing would.
//!
//! * `local`: `wrangler dev`'s local email endpoint (`/cdn-cgi/local/email`),
//!   which runs the Worker's real `email()` handler.
//! * `replay`: the gateway's admin `POST /v1/deliver`, the same delivery path
//!   without SMTP; works against the live Worker and the offline gateway.

use std::time::Duration;

use clap::ValueEnum;
use nido_inbox_relay::client::GatewayAdmin;

use crate::home::Res;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Via {
    Local,
    Replay,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Sent {
    Delivered,
    Rejected(String),
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn send(
    gateway: &str,
    via: Via,
    from: &str,
    to: &str,
    raw: &[u8],
    admin_token: Option<&str>,
) -> Res<Sent> {
    let gateway = gateway.trim_end_matches('/');
    match via {
        Via::Local => {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .timeout_global(Some(Duration::from_secs(30)))
                .build()
                .into();
            let url = format!(
                "{gateway}/cdn-cgi/local/email?from={}&to={}",
                encode(from),
                encode(to)
            );
            let resp = agent.post(&url).send(raw).map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let text = resp
                .into_body()
                .read_to_string()
                .map_err(|e| e.to_string())?;
            const REJECTED: &str = "Worker rejected email with the following reason: ";
            match status {
                200 => Ok(Sent::Delivered),
                _ if text.starts_with(REJECTED) => {
                    Ok(Sent::Rejected(text[REJECTED.len()..].trim().to_string()))
                }
                _ => Err(format!("gateway answered HTTP {status}: {text}")),
            }
        }
        Via::Replay => {
            let token = admin_token.ok_or("--via replay needs the admin token")?;
            let r = GatewayAdmin::new(gateway, token)
                .deliver(to, raw)
                .map_err(|e| e.to_string())?;
            match r.outcome.as_str() {
                "delivered" => Ok(Sent::Delivered),
                _ => Ok(Sent::Rejected(r.reason.unwrap_or_default())),
            }
        }
    }
}

/// The envelope sender of a raw message: its `From:` address, or a
/// placeholder.
pub fn envelope_from(raw: &[u8]) -> String {
    mail_parser::MessageParser::default()
        .parse(raw)
        .and_then(|m| {
            m.from()
                .and_then(|f| f.first())
                .and_then(|a| a.address())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "sender@example.com".into())
}
