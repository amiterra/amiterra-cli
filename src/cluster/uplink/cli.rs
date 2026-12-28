//! `ami console connect` and `ami channel status|debug` (Design 0039 §4.2,
//! Appendix A).

use anyhow::{Context, Result};
use clap::Subcommand;

use crate::secret::SecretString;

use super::config::{self, UplinkFile};
use super::platform::{self, DEFAULT_API_URL, PlatformClient, verify_enroll_pins};
use super::session::UplinkSession;
use super::status::UplinkStatus;

#[derive(Subcommand, Debug, Clone)]
pub enum ConsoleCommand {
    /// Enroll this cluster into the platform channel with a one-time claim code
    Connect {
        /// One-time claim code from the console (or a path to a file holding it)
        #[arg(long)]
        code: SecretString,
        /// Enrollment API base URL (default: https://channel.amiterra.io:8443)
        #[arg(long)]
        endpoint: Option<String>,
        /// SHA-256 fingerprint of the platform CA (hex) — required for the first enrollment
        #[arg(long)]
        pin: Option<String>,
        /// Machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ChannelCommand {
    /// Platform channel state: session, endpoints, lease, last failures (never secrets)
    Status {
        /// Machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Status plus the event journal and the files the uplink uses
    Debug,
}

pub async fn handle_console(command: ConsoleCommand) -> Result<()> {
    match command {
        ConsoleCommand::Connect {
            code,
            endpoint,
            pin,
            json,
        } => connect(code, endpoint, pin, json).await,
    }
}

pub fn handle_channel(command: ChannelCommand) -> Result<()> {
    match command {
        ChannelCommand::Status { json } => status(json),
        ChannelCommand::Debug => debug(),
    }
}

async fn connect(
    code: SecretString,
    endpoint: Option<String>,
    pin: Option<String>,
    json: bool,
) -> Result<()> {
    let code = crate::secret::resolve_secret_or_file(code)?;
    let existing = config::load().map(|(_, f)| f);
    let api_url = endpoint
        .or_else(|| std::env::var("AMITERRA_CHANNEL_URL").ok())
        .unwrap_or_else(|| DEFAULT_API_URL.to_owned());
    let pinset = match pin.or_else(|| std::env::var("AMITERRA_CHANNEL_PIN").ok()) {
        Some(p) => vec![normalize_pin(&p)?],
        None => existing
            .as_ref()
            .map(|f| f.pinset.clone())
            .filter(|p| !p.is_empty())
            .context(
                "no platform pin: pass --pin <sha256 of the platform CA> or set AMITERRA_CHANNEL_PIN",
            )?,
    };
    let client = PlatformClient::new(&api_url, &pinset)?;
    let cluster_id = local_cluster_id();
    let (key_pem, csr_pem) = platform::generate_key_and_csr()?;
    let resp = client
        .enroll(
            code.expose(),
            &csr_pem,
            &cluster_id,
            &hostname(),
            crate::VERSION,
        )
        .await
        .with_context(|| {
            format!(
                "enrollment failed (trace id: {})",
                client.last_trace_id().unwrap_or_else(|| "none".into())
            )
        })?;
    verify_enroll_pins(&resp, &pinset)?;

    let base = config::write_base_dir();
    let config_path = base.join("uplink.json");
    let (cert, key, ca) = config::install_credentials(
        &base.join("uplink"),
        &resp.cert_pem,
        Some(&key_pem),
        &resp.ca_pem,
    )?;
    let now = now_ms();
    let file = UplinkFile {
        tenant_id: resp.tenant_id.clone(),
        agent_id: resp.agent_id.clone(),
        endpoints: resp.endpoints.clone(),
        pinset,
        cert_path: cert.display().to_string(),
        key_path: key.display().to_string(),
        ca_path: ca.display().to_string(),
        metrics_interval_secs: 60,
        api_url: api_url.clone(),
        cluster_id,
        issued_at_ms: now,
        not_after_ms: resp.not_after_utc.saturating_mul(1000),
    };
    file.save(&config_path)?;

    // Read-your-write (§4.2): the platform answers after applying the ACL, so
    // the session must come up now — prove it before reporting success.
    let session = UplinkSession::open(&file.to_config(), now)
        .await
        .context("enrolled, but the channel session did not come up")?;
    drop(session);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "tenant_id": file.tenant_id,
                "agent_id": file.agent_id,
                "endpoints": file.endpoints,
                "api_url": file.api_url,
                "not_after_ms": file.not_after_ms,
                "renew_at_ms": file.renew_at_ms(),
                "config_path": config_path.display().to_string(),
                "verified": true,
            }))?
        );
        return Ok(());
    }
    println!("enrolled   : {}/{}", file.tenant_id, file.agent_id);
    println!("endpoints  : {}", file.endpoints.join(", "));
    println!("api        : {}", file.api_url);
    println!(
        "certificate: valid until {}, renews at {}",
        rfc3339_ms(file.not_after_ms),
        rfc3339_ms(file.renew_at_ms())
    );
    println!("config     : {}", config_path.display());
    println!("channel    : verified — the session is up and subscribed to commands");
    println!("the running daemon picks the channel up within 15 s (`ami channel status`)");
    Ok(())
}

fn status(json: bool) -> Result<()> {
    let cfg = config::load().map(|(_, f)| f);
    let st = UplinkStatus::read();
    if cfg.is_none() && st.is_none() {
        anyhow::bail!(
            "uplink is not configured (opt-in) — enroll with `ami console connect --code <CODE> --pin <SHA256>`"
        );
    }
    if json {
        let config_json = cfg.as_ref().map(|f| {
            serde_json::json!({
                "tenant_id": f.tenant_id,
                "agent_id": f.agent_id,
                "endpoints": f.endpoints,
                "api_url": f.api_url,
                "pins": f.pinset.len(),
                "cert_not_after_ms": f.not_after_ms,
                "renew_at_ms": f.renew_at_ms(),
            })
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "configured": cfg.is_some(),
                "config": config_json,
                "status": st,
            }))?
        );
        return Ok(());
    }
    match &st {
        Some(st) => print_status(st),
        None => {
            println!("daemon     : no uplink state yet — is amiterra.service running?");
            if let Some(f) = &cfg {
                println!("agent      : {}/{}", f.tenant_id, f.agent_id);
                println!("endpoints  : {}", f.endpoints.join(", "));
                println!("api        : {}", f.api_url);
                println!(
                    "certificate: valid until {}, renews at {}",
                    rfc3339_ms(f.not_after_ms),
                    rfc3339_ms(f.renew_at_ms())
                );
            }
        }
    }
    Ok(())
}

fn debug() -> Result<()> {
    let cfg = config::load().map(|(path, f)| (path, f));
    let st = UplinkStatus::read();
    if cfg.is_none() && st.is_none() {
        anyhow::bail!(
            "uplink is not configured (opt-in) — enroll with `ami console connect --code <CODE> --pin <SHA256>`"
        );
    }
    if let Some(st) = &st {
        print_status(st);
    } else {
        println!("daemon     : no uplink state yet — is amiterra.service running?");
    }
    if let Some((path, f)) = &cfg {
        println!("files      : config {}", path.display());
        println!("             cert   {}", f.cert_path);
        println!("             key    {} (0600, never printed)", f.key_path);
        println!("             ca     {}", f.ca_path);
        println!("pinset     : {} pinned CA fingerprint(s)", f.pinset.len());
    }
    if let Some(st) = &st {
        println!("events     :");
        for e in &st.events {
            println!("  {}  {:<13} {}", rfc3339_ms(e.at_ms), e.kind, e.detail);
        }
    }
    let ledger_path = crate::cluster::cli::state_dir().join("uplink-ledger.jsonl");
    if ledger_path.exists() {
        let ledger = super::ledger::CommandLedger::open(ledger_path)?;
        println!(
            "commands   : {} journaled, {} pending",
            ledger.len(),
            ledger.pending().count()
        );
    }
    Ok(())
}

fn print_status(st: &UplinkStatus) {
    println!(
        "state      : {} (since {}, {} reconnects)",
        st.state,
        rfc3339_ms(st.since_ms),
        st.reconnects
    );
    println!("agent      : {}/{}", st.tenant_id, st.agent_id);
    println!("endpoints  : {}", st.endpoints.join(", "));
    println!("api        : {}", st.api_url);
    println!(
        "lease      : until {} (last heartbeat {})",
        rfc3339_ms(st.lease_expires_at_ms),
        rfc3339_ms(st.last_heartbeat_at_ms)
    );
    println!(
        "certificate: valid until {}, renews at {} (last reissued {})",
        rfc3339_ms(st.cert_not_after_ms),
        rfc3339_ms(st.renew_at_ms),
        rfc3339_ms(st.last_renew_at_ms)
    );
    println!("queue      : {} command(s)", st.queue_depth);
    println!(
        "metrics    : last batch {}",
        rfc3339_ms(st.last_metrics_at_ms)
    );
    if st.last_error.is_empty() {
        println!("last error : none");
    } else {
        println!(
            "last error : {} ({}, trace {})",
            st.last_error,
            rfc3339_ms(st.last_error_at_ms),
            if st.last_trace_id.is_empty() {
                "none"
            } else {
                &st.last_trace_id
            }
        );
    }
}

fn normalize_pin(pin: &str) -> Result<String> {
    let p = pin
        .trim()
        .trim_start_matches("sha256:")
        .to_ascii_lowercase();
    anyhow::ensure!(
        p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()),
        "platform pin must be the SHA-256 of the platform CA certificate (64 hex characters)"
    );
    Ok(p)
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn local_cluster_id() -> String {
    crate::cluster::cli::read_status()
        .map(|s| s.cluster_id)
        .unwrap_or_default()
}

fn rfc3339_ms(ms: u64) -> String {
    if ms == 0 {
        return "-".into();
    }
    time::OffsetDateTime::from_unix_timestamp((ms / 1000) as i64)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ms.to_string())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_normalized_and_bounded() {
        let pin = "AB".repeat(32);
        assert_eq!(
            normalize_pin(&format!("  sha256:{pin} ")).unwrap(),
            "ab".repeat(32)
        );
        assert!(normalize_pin("abcd").is_err());
        assert!(normalize_pin(&"z".repeat(64)).is_err());
    }

    #[test]
    fn timestamps_render_as_rfc3339() {
        assert_eq!(rfc3339_ms(0), "-");
        assert_eq!(rfc3339_ms(1_700_000_000_000), "2023-11-14T22:13:20Z");
    }
}
