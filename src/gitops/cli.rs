//! CLI surface for `ami gitops`.

use anyhow::{Result, bail};
use clap::{Args, Subcommand};

use super::target::RepoTarget;
use super::{BootstrapOptions, RetargetOptions, DEFAULT_BRANCH, DEFAULT_CLUSTER_ID, bootstrap, print_status, retarget};
use crate::delivery::cli::IntentServeArgs;

#[derive(Args, Debug, Clone, Default)]
pub struct GitopsArgs {
    #[command(subcommand)]
    pub command: Option<GitopsCommand>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum GitopsCommand {
    /// Enable the GitOps layer: install Flux and bind it to the Git repository (idempotent converge)
    #[command(visible_alias = "bootstrap")]
    Apply {
        /// Repository URL (ssh:// with deploy keys; https needs PAT — Task 0016 remainder)
        #[arg(long, value_name = "URL", conflicts_with = "path")]
        git: Option<String>,
        /// Repository filesystem path (LocalBare target; default: the converged one)
        #[arg(long, value_name = "PATH", conflicts_with = "git")]
        path: Option<String>,
        /// SSH known-hosts file for non-pinned hosts (github.com is pinned in the binary)
        #[arg(long, value_name = "FILE")]
        known_hosts: Option<std::path::PathBuf>,
        /// Branch tracked by Flux
        #[arg(long, default_value = DEFAULT_BRANCH)]
        branch: String,
        /// Cluster id used in the `clusters/<id>/` layout
        #[arg(long, default_value = DEFAULT_CLUSTER_ID)]
        cluster_id: String,
        /// Node IP used in the LocalBare SSH remote (required for local provider)
        #[arg(long)]
        node_ip: Option<String>,
        /// Skip interactive confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show planned steps only
        #[arg(long)]
        dry_run: bool,
        /// Do not wait for the root Kustomization to become Ready
        #[arg(long)]
        no_wait: bool,
    },
    /// Rebind the cluster to another repository target (deliberate migration, Design 0020 §9)
    Retarget {
        /// New repository target: absolute path or ssh:// URL
        #[arg(long, value_name = "URL-OR-PATH")]
        to: String,
        /// SSH known-hosts file for non-pinned hosts (github.com is pinned in the binary)
        #[arg(long, value_name = "FILE")]
        known_hosts: Option<std::path::PathBuf>,
        /// Node IP used in the LocalBare SSH remote
        #[arg(long)]
        node_ip: Option<String>,
        /// Start from the infrastructure seed even when the current repository
        /// carries history (Flux prunes what the new tree does not contain)
        #[arg(long)]
        seed_fresh: bool,
        /// Skip interactive confirmation
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show planned steps only
        #[arg(long)]
        dry_run: bool,
        /// Do not wait for the root Kustomization to become Ready
        #[arg(long)]
        no_wait: bool,
    },
    /// Show bootstrap state, deploy key fingerprint and remote (read-only)
    Status {
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Run the gitops-agent intent channel (signed TopologyChange → commit)
    IntentServe(IntentServeArgs),
}

/// Build the unified repo target from `--git` (URL) / `--path` (local path).
/// Each flag accepts exactly one form — the hint points at its sibling.
fn repo_target_from_flags(git: Option<String>, path: Option<String>) -> Result<Option<RepoTarget>> {
    match (git, path) {
        (None, None) => Ok(None),
        (Some(url), None) => match RepoTarget::parse(&url)? {
            t @ RepoTarget::Url(_) => Ok(Some(t)),
            RepoTarget::Path(_) => bail!(
                "`--git` takes a repository URL — use `--path {url}` for a \
                 filesystem path"
            ),
        },
        (None, Some(p)) => match RepoTarget::parse(&p)? {
            t @ RepoTarget::Path(_) => Ok(Some(t)),
            RepoTarget::Url(_) => bail!(
                "`--path` takes a filesystem path — use `--git {p}` for a \
                 repository URL"
            ),
        },
        (Some(_), Some(_)) => bail!("`--git` and `--path` are mutually exclusive"),
    }
}

pub fn handle_gitops(args: GitopsArgs) -> Result<()> {
    match args
        .command
        .unwrap_or(GitopsCommand::Status { json: false })
    {
        GitopsCommand::Apply {
            git,
            path,
            known_hosts,
            branch,
            cluster_id,
            node_ip,
            yes,
            dry_run,
            no_wait,
        } => {
            let repo = repo_target_from_flags(git, path)?;
            let node_ip = node_ip.unwrap_or_else(detect_node_ip);
            let opts = BootstrapOptions {
                repo,
                branch,
                cluster_id,
                node_ip,
                yes,
                dry_run,
                wait_ready: !no_wait,
                allow_rebind: false,
                known_hosts,
            };
            bootstrap(&opts)?;
            Ok(())
        }
        GitopsCommand::Retarget {
            to,
            known_hosts,
            node_ip,
            seed_fresh,
            yes,
            dry_run,
            no_wait,
        } => {
            let to = RepoTarget::parse(&to)?;
            let node_ip = node_ip.unwrap_or_else(detect_node_ip);
            retarget(&RetargetOptions {
                to,
                node_ip,
                seed_fresh,
                yes,
                dry_run,
                wait_ready: !no_wait,
                known_hosts,
            })?;
            Ok(())
        }
        GitopsCommand::Status { json } => print_status(json),
        GitopsCommand::IntentServe(args) => crate::delivery::cli::handle_intent_serve(args),
    }
}

/// Best-effort primary node IP for the LocalBare SSH remote.
fn detect_node_ip() -> String {
    // Route-based detection: the source IP of the default route.
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "route", "get", "1.1.1.1"])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(pos) = text.find(" src ") {
            let rest = &text[pos + 5..];
            if let Some(ip) = rest.split_whitespace().next() {
                return ip.to_string();
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_build_the_unified_target() {
        assert_eq!(repo_target_from_flags(None, None).unwrap(), None);
        let t = repo_target_from_flags(None, Some("/srv/git/infra.git".into()))
            .unwrap()
            .unwrap();
        assert_eq!(t.kind(), "path");
        let t = repo_target_from_flags(Some("ssh://git@host/x.git".into()), None)
            .unwrap()
            .unwrap();
        assert_eq!(t.kind(), "url");
    }

    #[test]
    fn flags_reject_the_wrong_form_with_a_hint() {
        let err = repo_target_from_flags(Some("/srv/git/infra.git".into()), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--path"), "unexpected: {err}");
        let err = repo_target_from_flags(None, Some("ssh://git@host/x.git".into()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("--git"), "unexpected: {err}");
    }

    #[test]
    fn retarget_flag_parses_both_forms() {
        use clap::Parser;
        #[derive(Parser)]
        struct T {
            #[command(flatten)]
            g: GitopsArgs,
        }
        let t = T::try_parse_from([
            "t",
            "retarget",
            "--to",
            "/srv/git/new.git",
            "--seed-fresh",
            "--yes",
        ])
        .unwrap();
        match t.g.command.unwrap() {
            GitopsCommand::Retarget {
                to,
                seed_fresh,
                yes,
                ..
            } => {
                assert_eq!(to, "/srv/git/new.git");
                assert!(seed_fresh && yes);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
