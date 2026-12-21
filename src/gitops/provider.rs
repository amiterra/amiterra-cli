//! Git provider abstraction (anti-corruption layer).
//!
//! One write-path contract for every Git topology — local bare repo on the node,
//! GitHub, GitLab.com, self-hosted GitLab/Gitea, private git. The providers
//! differ only in remote URL and in how the read-only deploy key is registered;
//! Flux binding code is provider-independent.
//!
//! `LocalBare` (filesystem bare repo) and `remote::RemoteSshProvider` (ssh
//! remotes — GitHub / self-hosted, deploy keys) implement it today; https
//! remotes (PAT) are the Task 0016 remainder — same trait, new impl.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use super::keys::DeployKey;
use super::seed::{self, SeedTree};
use crate::delivery::repo::RepoTransport;

/// Which Git topology backs the cluster's infrastructure repo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GitProviderKind {
    /// Bare repository on the node itself (default).
    LocalBare,
    /// github.com (planned).
    GitHub,
    /// gitlab.com (planned).
    GitLab,
    /// Self-hosted GitLab / Gitea / private git (planned).
    SelfHosted,
}

impl std::fmt::Display for GitProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            GitProviderKind::LocalBare => "local-bare",
            GitProviderKind::GitHub => "github",
            GitProviderKind::GitLab => "gitlab",
            GitProviderKind::SelfHosted => "self-hosted",
        };
        f.write_str(s)
    }
}

/// Privilege level of a registered key. `ReadOnly` is what Flux gets;
/// `ReadWrite` is the agent's write key on external remotes and is never
/// issued on LocalBare (there the write channel is the filesystem path).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAccess {
    ReadOnly,
    ReadWrite,
}

/// Provider-agnostic description of the target repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoSpec {
    /// Branch tracked by Flux.
    pub branch: String,
    /// Path inside the repo synced by the root Kustomization (e.g. `clusters/c0`).
    pub path_in_repo: String,
    /// Cluster identifier used for `clusters/<id>/` layout.
    pub cluster_id: String,
}

/// Result of provisioning the repository.
#[derive(Debug, Clone)]
pub struct ProvisionedRepo {
    /// Unified SSH remote URL.
    pub remote_url: String,
    /// True when this call created the repository, false when it already existed.
    pub created: bool,
}

/// Result of a seed commit.
#[derive(Debug, Clone)]
pub struct SeedCommit {
    /// Commit sha of the seed commit.
    pub sha: String,
    /// True when the desired tree was already present and no commit was made.
    pub skipped: bool,
}

/// Machine-readable provider status for `ami gitops status --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub kind: GitProviderKind,
    pub remote_url: String,
    /// Local filesystem path of the repo, when applicable.
    pub repo_path: Option<String>,
    /// Deploy key fingerprint (SHA256:…), never key material.
    pub key_fingerprint: Option<String>,
}

/// Contract every Git topology must implement.
///
/// Narrower than `GitRemote` in 0021 §7.1 (read path / PR API / webhooks): the
/// bootstrap needs provision, key registration, a remote URL, known-hosts
/// material and one seed commit. The future gitops-agent widens this same seam.
pub trait GitProvider {
    fn kind(&self) -> GitProviderKind;

    /// Ensure the repository exists (create bare / verify remote reachable).
    fn provision(&mut self) -> Result<ProvisionedRepo>;

    /// Register the public key with least privilege (read-only deploy key).
    fn register_key(&mut self, key: &DeployKey, access: KeyAccess) -> Result<()>;

    /// Remote URL in the unified SSH form.
    fn remote_url(&self) -> String;

    /// known_hosts entry material (zero-TOFU source).
    fn known_hosts(&self) -> Result<String>;

    /// Seed commit of the infrastructure layer.
    fn seed_commit(&mut self, tree: &SeedTree, spec: &RepoSpec) -> Result<SeedCommit>;

    /// Machine-readable provider status.
    fn describe(&self) -> ProviderStatus;
}

/// Run one git command on a local worktree (seed helper).
fn run(git_bin: &str, args: &[&str]) -> Result<String> {
    let out = std::process::Command::new(git_bin)
        .args(args)
        .output()?;
    if !out.status.success() {
        bail!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Shared seed converge for every provider (LocalBare and ssh remotes).
///
/// Semantics (overlay — safe on live repositories):
/// * an empty repository gets a fresh root seed commit;
/// * an existing repository must *look like* an amiterra fleet repo (it
///   carries the seed layout or amiterra commits) — a stranger's repository
///   is never polluted;
/// * the seed layer is overlaid onto the current history (clone → write →
///   commit), so re-running bootstrap after intent or human commits is a
///   no-op when nothing changed and a fast-forward when the seed moved.
///
/// Reads and the push go through the provider's [`RepoTransport`]; only the
/// worktree operations are plain local git.
pub fn converge_seed(
    tree: &SeedTree,
    spec: &RepoSpec,
    transport: &dyn RepoTransport,
    git_bin: &str,
) -> Result<SeedCommit> {
    let desired_hash = seed::tree_hash(tree);
    let desired_msg = seed::seed_message(&desired_hash);
    let branch = spec.branch.as_str();

    // Fast path: the last commit is exactly this seed (fresh-cluster re-run).
    let head_msg = transport.head_message(branch)?.unwrap_or_default();
    if head_msg == desired_msg {
        let sha = transport
            .head(branch)?
            .ok_or_else(|| anyhow!("head of '{branch}' vanished during seed"))?;
        return Ok(SeedCommit { sha, skipped: true });
    }

    let has_history = transport.head(branch)?.is_some();
    if has_history {
        // Only seed into repositories that are (or were) ours: either an
        // amiterra commit sits at HEAD (seed or intent apply) or the seed
        // layout is already in the tree (human/merge commits may top it).
        let ours = head_msg.starts_with("amiterra:")
            || tree.keys().any(|p| {
                let rel = p.to_string_lossy().into_owned();
                transport
                    .read_file(branch, &rel)
                    .ok()
                    .flatten()
                    .is_some()
            });
        if !ours {
            bail!(
                "repository {} does not look like an amiterra fleet repository \
                 (HEAD: '{}', no seed layout in the tree). Refusing to seed into \
                 it; use a fresh repository or `ami gitops retarget --to …`.",
                transport.describe(),
                head_msg
            );
        }
    }

    // Overlay the seed layer on the current history (or start a root commit).
    let work = tempfile::tempdir().context("failed to create temp worktree")?;
    let work_s = work.path().to_string_lossy().to_string();
    if has_history {
        transport.clone_to(work.path(), branch)?;
    } else {
        run(git_bin, &["init", "--initial-branch=main", &work_s])?;
    }
    seed::write_tree_to(tree, work.path())?;
    run(git_bin, &["-C", &work_s, "add", "-A"])?;
    let dirty = !run(git_bin, &["-C", &work_s, "status", "--porcelain"])?.is_empty();
    if !dirty {
        // Seed layer already matches — idempotent converge on a live repo.
        let sha = transport
            .head(branch)?
            .ok_or_else(|| anyhow!("head of '{branch}' vanished during seed"))?;
        return Ok(SeedCommit { sha, skipped: true });
    }
    run(
        git_bin,
        &[
            "-C",
            &work_s,
            "-c",
            "user.name=amiterra",
            "-c",
            "user.email=gitops@amiterra.local",
            "commit",
            "-m",
            &desired_msg,
        ],
    )?;
    transport.push(work.path(), branch)?;
    let sha = transport
        .head(branch)?
        .ok_or_else(|| anyhow!("head of '{branch}' missing after seed push"))?;
    Ok(SeedCommit {
        sha,
        skipped: false,
    })
}
