//! `ami update` CLI surface (Design Doc 0036).

use crate::release::keyset::VendorKeyset;
use crate::release::store::UpdatePaths;
use crate::release::update::{
    install_from_dir, plan_from_manifest, rollback_to_known_good, UpdatePlan, CHANNEL,
    DEFAULT_BASE_URL,
};
use anyhow::{bail, Context, Result};
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Args)]
pub struct UpdateArgs {
    /// Only report whether an update is available
    #[arg(long)]
    pub check: bool,
    /// Install a specific version (e.g. v0.2.0)
    #[arg(long)]
    pub to: Option<String>,
    /// Roll back to the last known-good version
    #[arg(long)]
    pub rollback: bool,
    /// Install from a local signed release directory (offline bundle)
    #[arg(long)]
    pub from: Option<PathBuf>,
    /// Release channel (default: stable)
    #[arg(long)]
    pub channel: Option<String>,
    /// Show the plan without touching the system
    #[arg(long)]
    pub dry_run: bool,
    /// Non-interactive confirmations (downgrade etc.)
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// Machine-readable report
    #[arg(long)]
    pub json: bool,
    /// Allow installing a yanked release
    #[arg(long)]
    pub allow_yanked: bool,
    /// Override vendor keyset (dev/fixtures only — production uses the embedded pinset)
    #[arg(long)]
    pub keyset: Option<PathBuf>,
}

pub fn handle_update(args: UpdateArgs) -> Result<()> {
    // Never treat the running binary's own path as the install target in tests
    // or when an explicit install dir is set (Design Doc 0036 groundworks).
    let install_dir = match std::env::var_os("AMITERRA_INSTALL_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("amiterra"));
            exe.parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("/usr/local/bin"))
        }
    };
    let paths = UpdatePaths::resolve(&install_dir, None);
    let keyset = load_keyset(args.keyset.as_deref())?;

    if args.rollback {
        if args.dry_run {
            println!("dry-run: would rollback to known-good");
            return Ok(());
        }
        let report = rollback_to_known_good(&paths, true)?;
        return emit(&report, args.json);
    }

    if let Some(dir) = args.from {
        if args.dry_run {
            let m = crate::release::update::verify_only(&keyset, &dir)?;
            println!(
                "dry-run: verified {} ({} artifacts) — would install",
                m.version,
                m.artifacts.len()
            );
            return Ok(());
        }
        let report = install_from_dir(
            &keyset,
            &dir,
            &paths,
            current_os(),
            current_arch(),
            args.yes || args.allow_yanked,
            true,
        )?;
        return emit(&report, args.json);
    }

    // Channel / --to resolution over HTTPS (install.sh-compatible layout).
    let channel = args.channel.as_deref().unwrap_or(CHANNEL);
    let base = std::env::var("AMITERRA_DOMAIN")
        .map(|d| format!("https://{d}"))
        .unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());
    let version_dir = match args.to.as_deref() {
        Some(v) => v.trim_start_matches('/').to_string(),
        None => {
            // Resolve signed channel pointer
            let url = format!("{base}/dist/channels/{channel}.json");
            let body = http_get(&url)?;
            // Channel pointer authenticity: same keyset signs channels/*.json.sig
            let sig_url = format!("{url}.sig");
            match http_get(&sig_url) {
                Ok(sig) => {
                    crate::release::verify::verify_detached(&keyset, &body, &sig)
                        .map_err(|e| anyhow::anyhow!("channel pointer verify failed: {e}"))
                        .context("fail-closed: unsigned/invalid channel pointer")?;
                }
                Err(_) if args.check || args.dry_run => {
                    eprintln!("warn: channel signature missing (dev server?)");
                }
                Err(e) => {
                    bail!("channel signature required for update: {e}");
                }
            }
            let v: serde_json::Value =
                serde_json::from_slice(&body).context("channel pointer json")?;
            let ver = v
                .get("version")
                .and_then(|x| x.as_str())
                .context("channel pointer has no version")?
                .to_string();
            // Prefer manifestPath if present
            let _manifest_path = v.get("manifestPath").and_then(|x| x.as_str());
            ver
        }
    };

    let manifest_url = format!("{base}/dist/{version_dir}/release-manifest.json");
    let mbytes = http_get(&manifest_url)?;
    let sig = http_get(&format!("{manifest_url}.sig"))?;
    crate::release::verify::verify_detached(&keyset, &mbytes, &sig)
        .map_err(|e| anyhow::anyhow!("manifest verify failed: {e}"))
        .context("fail-closed: release manifest not authentic")?;
    let manifest = crate::release::manifest::parse_manifest(&mbytes).map_err(anyhow::Error::msg)?;
    crate::release::update::ensure_manifest_schema(&manifest)?;

    let current = read_current_version(&paths.store_path);
    let plan: Option<UpdatePlan> = plan_from_manifest(
        &manifest,
        current_os(),
        current_arch(),
        current.as_deref(),
        &base,
        &version_dir,
    )?;

    let Some(plan) = plan else {
        if args.json {
            println!(
                "{}",
                serde_json::json!({ "status": "already-current", "version": manifest.version })
            );
        } else {
            println!("Already up to date: {}", manifest.version);
        }
        std::process::exit(2);
    };

    if args.check || args.dry_run {
        if args.json {
            println!(
                "{}",
                serde_json::json!({
                    "status": "update-available",
                    "version": plan.version,
                    "digest": plan.digest_sha256,
                    "url": plan.url
                })
            );
        } else {
            println!("Update available: {}", plan.version);
            println!("  target : {}", plan.target_name);
            println!("  digest : {}", plan.digest_sha256);
            println!("  url    : {}", plan.url);
        }
        return Ok(());
    }

    // Download to a temp dir and reuse the verified local install path.
    let tmp = std::env::temp_dir().join(format!("amiterra-update-{}", plan.version));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    std::fs::write(tmp.join("release-manifest.json"), &mbytes)?;
    std::fs::write(tmp.join("release-manifest.json.sig"), &sig)?;
    let art = http_get(&plan.url)?;
    std::fs::write(tmp.join(&plan.target_name), &art)?;

    let report = install_from_dir(
        &keyset,
        &tmp,
        &paths,
        current_os(),
        current_arch(),
        args.yes,
        true,
    )?;
    emit(&report, args.json)
}

fn emit(report: &crate::release::update::UpdateReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        println!(
            "Updated {} → {} (digest {})",
            report.from_version.as_deref().unwrap_or("(none)"),
            report.to_version,
            report.digest_sha256
        );
        for e in &report.events {
            println!("  · {e}");
        }
    }
    Ok(())
}

fn load_keyset(path: Option<&std::path::Path>) -> Result<VendorKeyset> {
    if let Some(p) = path {
        let j = std::fs::read_to_string(p)
            .with_context(|| format!("read keyset {}", p.display()))?;
        return VendorKeyset::from_json(&j).map_err(anyhow::Error::msg);
    }
    if let Ok(p) = std::env::var("AMITERRA_VENDOR_KEYSET") {
        if !p.is_empty() {
            let j = std::fs::read_to_string(&p)
                .with_context(|| format!("read keyset {p}"))?;
            return VendorKeyset::from_json(&j).map_err(anyhow::Error::msg);
        }
    }
    VendorKeyset::embedded().map_err(anyhow::Error::msg)
}

fn current_os() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else {
        "unknown"
    }
}

fn current_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "unknown"
    }
}

fn read_current_version(store_path: &std::path::Path) -> Option<String> {
    crate::release::store::UpdateStore::load(store_path)
        .ok()?
        .current
        .map(|c| c.version)
}

fn http_get(url: &str) -> Result<Vec<u8>> {
    // Prefer reqwest when available in this build; fall back to curl for
    // environments without an async runtime in this call path.
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
        return rt.block_on(async {
            let client = reqwest::Client::builder()
                .use_rustls_tls()
                .https_only(true)
                .timeout(std::time::Duration::from_secs(60))
                .build()?;
            let resp = client.get(url).send().await?;
            if !resp.status().is_success() {
                bail!("GET {url} → {}", resp.status());
            }
            Ok(resp.bytes().await?.to_vec())
        });
    }
    let out = std::process::Command::new("curl")
        .args(["--proto", "=https", "--tlsv1.2", "-fsSL", url])
        .output()
        .context("curl")?;
    if !out.status.success() {
        bail!("GET {url} failed");
    }
    Ok(out.stdout)
}
