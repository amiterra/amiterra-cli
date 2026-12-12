//! `ami update` CLI surface (Design Doc 0036).

use crate::release::keyset::VendorKeyset;
use crate::release::store::UpdatePaths;
use crate::release::update::{
    install_from_dir, install_from_dir_only, plan_from_manifest, rollback_to_known_good,
    UpdatePlan, CHANNEL,
    DEFAULT_BASE_URL,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, Args)]
pub struct UpdateArgs {
    #[command(subcommand)]
    pub command: Option<UpdateCommand>,
    /// Install a specific version (e.g. v0.2.0)
    #[arg(long, global = true)]
    pub to: Option<String>,
    /// Install from a local signed release directory (offline bundle)
    #[arg(long, global = true)]
    pub from: Option<PathBuf>,
    /// Release channel (default: stable)
    #[arg(long, global = true)]
    pub channel: Option<String>,
    /// Show the plan without touching the system
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Non-interactive confirmations (downgrade etc.)
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
    /// Machine-readable report
    #[arg(long, global = true)]
    pub json: bool,
    /// Allow installing a yanked release
    #[arg(long, global = true)]
    pub allow_yanked: bool,
    /// Override vendor keyset (dev/fixtures only — production uses the embedded pinset)
    #[arg(long, global = true)]
    pub keyset: Option<PathBuf>,
    /// Release source: dist | github (default: auto — GitHub for pre-release --to)
    #[arg(long, value_name = "dist|github", global = true)]
    pub source: Option<String>,
    /// Alias of `update check` (kept for compatibility)
    #[arg(long, hide = true)]
    pub check: bool,
    /// Alias of `update rollback` (kept for compatibility)
    #[arg(long, hide = true)]
    pub rollback: bool,
}

/// Verb surface of `ami update`: the default (no subcommand) installs.
#[derive(Debug, Clone, Subcommand)]
pub enum UpdateCommand {
    /// Only report whether an update is available
    Check,
    /// Roll back to the last known-good version
    Rollback,
}

pub fn handle_update(mut args: UpdateArgs) -> Result<()> {
    // Normalize the verb surface: `update check|rollback` subcommands and the
    // legacy `--check`/`--rollback` flags map onto the same behavior.
    match args.command.take() {
        Some(UpdateCommand::Check) => args.check = true,
        Some(UpdateCommand::Rollback) => args.rollback = true,
        None => {}
    }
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

    if let Some(bundle) = args.from {
        // Air-gapped installs accept a tarball as well as a directory
        // (TD 0012 item 6): everything is verified offline against the keyset.
        let dir = crate::release::update::materialize_bundle(&bundle)?;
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

    // Channel / --to resolution. Sources (Design Doc 0036 / e2e unstable flow):
    //   dist   - get.amiterra.io/dist/<ver>/ (canonical)
    //   github - GitHub Releases (same signed bytes; used for rc before mirror)
    // Auto: --to with pre-release or dist 404 falls back to GitHub.
    let channel = args.channel.as_deref().unwrap_or(CHANNEL);
    let dist_base = std::env::var("AMITERRA_DOMAIN")
        .map(|d| format!("https://{d}"))
        .unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());
    let github_repo = std::env::var("AMITERRA_GITHUB_REPO")
        .unwrap_or_else(|_| "amiterra/amiterra-cli".to_string());

    enum Source {
        Dist { base: String, version: String },
        GitHub { repo: String, version: String },
    }
    let (source, _version_dir) = match args.to.as_deref() {
        Some(v) => {
            let ver = v.trim_start_matches('/').to_string();
            let prerelease = ver.contains('-');
            let prefer_github = args.source.as_deref() == Some("github")
                || (prerelease && args.source.as_deref() != Some("dist"));
            if prefer_github {
                (Source::GitHub { repo: github_repo.clone(), version: ver.clone() }, ver)
            } else {
                (Source::Dist { base: dist_base.clone(), version: ver.clone() }, ver)
            }
        }
        None => {
            let ver = resolve_channel(&keyset, &dist_base, channel, args.check || args.dry_run)?;
            (Source::Dist { base: dist_base.clone(), version: ver.clone() }, ver)
        }
    };

    let (mbytes, sig, artifact_url_fmt) = match &source {
        Source::Dist { base, version } => {
            let manifest_url = format!("{base}/dist/{version}/release-manifest.json");
            match fetch_manifest_pair(&manifest_url) {
                Ok(x) => x,
                Err(e) if matches!(source_probe(&e), Probe::NotFound) => {
                    // Dist mirror not yet populated (e.g. rc.8 before deploy-getamiterra)
                    let gh = Source::GitHub { repo: github_repo.clone(), version: version.clone() };
                    let url = format!(
                        "https://github.com/{github_repo}/releases/download/{version}/release-manifest.json"
                    );
                    let x = fetch_manifest_pair(&url).with_context(|| {
                        format!("dist and GitHub both failed for {version}: dist={e}")
                    })?;
                    let _ = &gh;
                    x
                }
                Err(e) => return Err(e),
            }
        }
        Source::GitHub { repo, version } => {
            let url = format!(
                "https://github.com/{repo}/releases/download/{version}/release-manifest.json"
            );
            fetch_manifest_pair(&url)?
        }
    };
    let artifact_base = artifact_url_fmt;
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
        &artifact_base,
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

    let report = install_from_dir_only(
        &keyset,
        &tmp,
        &paths,
        current_os(),
        current_arch(),
        args.yes,
        true,
        &plan.target_name,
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

/// Fetch release-manifest.json + .sig; return bytes and base URL template for artifacts.
pub fn fetch_manifest_pair(manifest_url: &str) -> Result<(Vec<u8>, Vec<u8>, String)> {
    let mbytes = http_get(manifest_url)?;
    let sig = http_get(&format!("{manifest_url}.sig"))?;
    let base = manifest_url.trim_end_matches("release-manifest.json").trim_end_matches('/').to_string();
    Ok((mbytes, sig, base))
}

enum Probe {
    NotFound,
    Other,
}

fn source_probe(err: &anyhow::Error) -> Probe {
    let s = format!("{err:#}").to_ascii_lowercase();
    if s.contains("404") || s.contains("not found") {
        Probe::NotFound
    } else {
        Probe::Other
    }
}

fn resolve_channel(
    keyset: &VendorKeyset,
    base: &str,
    channel: &str,
    dry: bool,
) -> Result<String> {
    let url = format!("{base}/dist/channels/{channel}.json");
    let body = http_get(&url)?;
    let sig_url = format!("{url}.sig");
    match http_get(&sig_url) {
        Ok(sig) => {
            crate::release::verify::verify_detached(keyset, &body, &sig)
                .map_err(|e| anyhow::anyhow!("channel pointer verify failed: {e}"))
                .context("fail-closed: unsigned/invalid channel pointer")?;
        }
        Err(_) if dry => {
            eprintln!("warn: channel signature missing (dev server?)");
        }
        Err(e) => {
            bail!("channel signature required for update: {e}");
        }
    }
    let v: serde_json::Value = serde_json::from_slice(&body).context("channel pointer json")?;
    v.get("version")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .context("channel pointer has no version")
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

fn read_current_version(_store_path: &std::path::Path) -> Option<String> {
    live_binary_version()
}

/// Version of the installed binary (source of truth after `curl | bash`).
pub fn live_binary_version() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let out = std::process::Command::new(exe).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let ver = text.lines().next()?.trim().split_whitespace().last()?;
    if ver.starts_with('v') {
        Some(ver.to_string())
    } else {
        Some(format!("v{ver}"))
    }
}

pub fn http_get(url: &str) -> Result<Vec<u8>> {
    // Nested tokio runtimes panic; CLI `update` is driven from async_main.
    // Use the current multi-thread handle via block_in_place, else curl.
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return tokio::task::block_in_place(|| {
            handle.block_on(async {
                let client = reqwest::Client::builder()
                    .use_rustls_tls()
                    .https_only(true)
                    .timeout(std::time::Duration::from_secs(300))
                    .build()?;
                let resp = client.get(url).send().await?;
                if !resp.status().is_success() {
                    bail!("GET {url} -> {}", resp.status());
                }
                Ok(resp.bytes().await?.to_vec())
            })
        });
    }
    let out = std::process::Command::new("curl")
        .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time", "300", url])
        .output()
        .context("curl")?;
    if !out.status.success() {
        bail!("GET {url} failed (curl exit {})", out.status);
    }
    Ok(out.stdout)
}
