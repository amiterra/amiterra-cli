//! External ssh-remote git provider (GitHub / self-hosted GitLab, Gitea…).
//!
//! The repository itself is provisioned by the operator (a GitHub repo, a
//! GitLab project). This provider covers the rest of the bootstrap contract:
//! two deploy keys (Flux read-only, agent read-write) are generated locally
//! and printed for the operator to add, the seed is pushed over ssh, and the
//! known-hosts set is pinned (never TOFU'd — `gitops/knownhosts.rs`).
//!
//! The write transport of the agent is `delivery/repo.rs::UrlTransport`
//! (same key, same known-hosts) — one connection model for bootstrap and
//! steady state.

use anyhow::{Result, bail};
use std::path::PathBuf;

use super::keys::DeployKey;
use super::provider::{
    GitProvider, GitProviderKind, KeyAccess, ProvisionedRepo, ProviderStatus, RepoSpec,
    SeedCommit, converge_seed,
};
use super::seed::SeedTree;
use crate::delivery::repo::{RepoCreds, UrlTransport};
use crate::ui::Palette;

/// Everything the remote provider needs; injectable for tests.
#[derive(Debug, Clone)]
pub struct RemoteSshConfig {
    /// Repository URL (`ssh://…` only — https/PAT is the F2 remainder).
    pub url: String,
    /// `git` binary (test seam).
    pub git_bin: String,
    /// Agent write credentials (identity + known-hosts).
    pub creds: RepoCreds,
    /// Operator-supplied known-hosts file (`--known-hosts`); `None` → the
    /// pinned set of well-known hosts.
    pub operator_known_hosts: Option<PathBuf>,
}

impl RemoteSshConfig {
    pub fn production(url: String, operator_known_hosts: Option<PathBuf>) -> Self {
        Self {
            url,
            git_bin: "git".to_string(),
            creds: RepoCreds::production(),
            operator_known_hosts,
        }
    }
}

/// ssh-remote provider: one contract with LocalBare, different transport.
#[derive(Debug)]
pub struct RemoteSshProvider {
    cfg: RemoteSshConfig,
}

impl RemoteSshProvider {
    pub fn new(cfg: RemoteSshConfig) -> Self {
        Self { cfg }
    }

    fn transport(&self) -> UrlTransport {
        UrlTransport::new(self.cfg.url.clone(), self.cfg.git_bin.clone(), self.cfg.creds.clone())
    }

    /// `https://github.com/<org>/<repo>/settings/keys` hint for GitHub,
    /// generic wording elsewhere.
    fn keys_settings_hint(&self) -> String {
        let no_scheme = self.cfg.url.split_once("://").map(|(_, r)| r).unwrap_or(&self.cfg.url);
        let no_user = no_scheme.rsplit_once('@').map(|(_, r)| r).unwrap_or(no_scheme);
        let path = no_user.split_once('/').map(|(_, p)| p).unwrap_or("");
        let repo = path.trim_end_matches('/').trim_end_matches(".git");
        if self.cfg.url.contains("github.com") && !repo.is_empty() {
            format!("https://github.com/{repo}/settings/keys")
        } else {
            "the repository's deploy-key settings".to_string()
        }
    }
}

/// Provider kind from the URL host.
fn kind_of(url: &str) -> GitProviderKind {
    let host = super::knownhosts::url_host(url).unwrap_or_default();
    if host == "github.com" || host == "ssh.github.com" {
        GitProviderKind::GitHub
    } else if host.contains("gitlab") {
        GitProviderKind::GitLab
    } else {
        GitProviderKind::SelfHosted
    }
}

/// A fleet repository needs a *write* channel: only `ssh://` remotes are
/// connectable today (deploy keys). `https://` remotes (PAT) are the Task
/// 0016 remainder and `git://` is read-only by protocol — both are refused
/// at the door, never half-supported.
pub fn require_connectable(target: &super::target::RepoTarget) -> Result<()> {
    use super::target::RepoTarget;
    match target {
        RepoTarget::Path(_) => Ok(()),
        RepoTarget::Url(u) if u.starts_with("ssh://") => Ok(()),
        RepoTarget::Url(u) => bail!(
            "repository URL `{u}` is not connectable: the fleet repository needs \
             a write channel — use ssh:// with deploy keys (https remotes need \
             PAT support — Task 0016 remainder; git:// is read-only)"
        ),
    }
}

impl GitProvider for RemoteSshProvider {
    fn kind(&self) -> GitProviderKind {
        kind_of(&self.cfg.url)
    }

    fn provision(&mut self) -> Result<ProvisionedRepo> {
        // The remote repository is created and owned by the operator (ADR
        // 0011: no cloud-side rights over the customer's git). Nothing to
        // create here — reachability is proven by the seed push and the
        // smoke fetch once the deploy keys are added.
        if self.cfg.url.split_once("://").map(|(s, _)| s) != Some("ssh") {
            bail!(
                "only ssh:// repository URLs are connectable (deploy keys); \
                 https remotes need PAT support (Task 0016 remainder)"
            );
        }
        Ok(ProvisionedRepo {
            remote_url: self.cfg.url.clone(),
            created: false,
        })
    }

    fn register_key(&mut self, key: &DeployKey, access: KeyAccess) -> Result<()> {
        let (title, write) = match access {
            KeyAccess::ReadOnly => ("read-only (Flux fetch)", "WITHOUT \"Allow write access\""),
            KeyAccess::ReadWrite => ("read-write (agent push)", "WITH \"Allow write access\""),
        };
        println!(
            "  {} {} deploy key — add it at {}",
            Palette::cyan("›"),
            title,
            self.keys_settings_hint()
        );
        println!("    Title: {}  ({})", key.comment, key.fingerprint);
        println!("    {}", key.public_line);
        println!(
            "    {}",
            Palette::dim(&format!("(add {write}; the private key never leaves this node)"))
        );
        Ok(())
    }

    fn remote_url(&self) -> String {
        self.cfg.url.clone()
    }

    fn known_hosts(&self) -> Result<String> {
        super::knownhosts::resolve(&self.cfg.url, self.cfg.operator_known_hosts.as_deref())
    }

    fn seed_commit(&mut self, tree: &SeedTree, spec: &RepoSpec) -> Result<SeedCommit> {
        let transport = self.transport();
        converge_seed(tree, spec, &transport, &self.cfg.git_bin)
    }

    fn describe(&self) -> ProviderStatus {
        ProviderStatus {
            kind: self.kind(),
            remote_url: self.cfg.url.clone(),
            repo_path: None,
            key_fingerprint: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::repo::RepoTransport;
    use crate::gitops::keys;
    use std::path::Path;

    /// `ssh` replacement that runs the requested remote command locally.
    fn fake_ssh(dir: &Path) -> PathBuf {
        let script = dir.join("fake-ssh");
        std::fs::write(&script, "#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        script
    }

    fn test_provider(dir: &Path, repo: &Path) -> RemoteSshProvider {
        let key = keys::generate(&dir.join("agent-key")).unwrap();
        assert!(key.public_line.starts_with("ssh-ed25519 "));
        let creds = RepoCreds {
            key: dir.join("agent-key"),
            known_hosts: dir.join("known_hosts"),
            ssh_program: fake_ssh(dir).to_string_lossy().into_owned(),
        };
        std::fs::write(dir.join("known_hosts"), "fake ssh-ed25519 AAAAtest\n").unwrap();
        RemoteSshProvider::new(RemoteSshConfig {
            url: format!("ssh://git@fakehost{}", repo.to_string_lossy()),
            git_bin: "git".into(),
            creds,
            operator_known_hosts: None,
        })
    }

    #[test]
    fn kind_follows_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let p = test_provider(dir.path(), std::path::Path::new("/tmp/x.git"));
        assert_eq!(p.kind(), GitProviderKind::SelfHosted);
        let mut cfg = p.cfg.clone();
        cfg.url = "ssh://git@github.com/o/r.git".into();
        assert_eq!(
            RemoteSshProvider::new(cfg.clone()).kind(),
            GitProviderKind::GitHub
        );
        cfg.url = "ssh://git@gitlab.example.com/o/r.git".into();
        assert_eq!(RemoteSshProvider::new(cfg).kind(), GitProviderKind::GitLab);
    }

    #[test]
    fn provision_accepts_ssh_and_refuses_https() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = test_provider(dir.path(), std::path::Path::new("/tmp/x.git"));
        let prov = p.provision().unwrap();
        assert!(!prov.created);
        assert!(prov.remote_url.starts_with("ssh://"));

        p.cfg.url = "https://github.com/o/r.git".into();
        let err = p.provision().unwrap_err().to_string();
        assert!(err.contains("https remotes"), "unexpected: {err}");
    }

    #[test]
    fn seed_converges_idempotently_over_ssh_plumbing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&repo)
            .output()
            .unwrap();

        let mut p = test_provider(dir.path(), &repo);
        let spec = RepoSpec {
            branch: "main".into(),
            path_in_repo: "clusters/c0".into(),
            cluster_id: "c0".into(),
        };
        let tree = crate::gitops::seed::render_seed_tree(&spec, &p.cfg.url);

        let first = p.seed_commit(&tree, &spec).unwrap();
        assert!(!first.skipped);
        let second = p.seed_commit(&tree, &spec).unwrap();
        assert!(second.skipped, "re-run must be a no-op");
        assert_eq!(first.sha, second.sha);

        // A changed seed on amiterra history converges forward (appends).
        let changed = RepoSpec {
            branch: "main".into(),
            path_in_repo: "clusters/c1".into(),
            cluster_id: "c1".into(),
        };
        let other = crate::gitops::seed::render_seed_tree(&changed, &p.cfg.url);
        let again = p.seed_commit(&other, &changed).unwrap();
        assert!(!again.skipped, "new tree converges with a fresh seed commit");
    }

    #[test]
    fn keys_settings_hint_targets_github() {
        let dir = tempfile::tempdir().unwrap();
        let p = test_provider(dir.path(), std::path::Path::new("/tmp/x.git"));
        let mut cfg = p.cfg.clone();
        cfg.url = "ssh://git@github.com/acme/infra.git".into();
        assert_eq!(
            RemoteSshProvider::new(cfg).keys_settings_hint(),
            "https://github.com/acme/infra/settings/keys"
        );
    }

    #[test]
    fn seed_is_noop_after_human_commits_and_converges_fast_forward() {
        // GitHub flow: intents and human commits top the history — re-running
        // bootstrap must be a no-op (idempotent converge), and a changed seed
        // must land as a fast-forward, not a rejected push.
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&repo)
            .output()
            .unwrap();
        let mut p = test_provider(dir.path(), &repo);
        let spec = RepoSpec {
            branch: "main".into(),
            path_in_repo: "clusters/c0".into(),
            cluster_id: "c0".into(),
        };
        let tree = crate::gitops::seed::render_seed_tree(&spec, &p.cfg.url);
        p.seed_commit(&tree, &spec).unwrap();

        // A human commit (e.g. a merged PR) on top of the seed.
        let t = UrlTransport::new(p.cfg.url.clone(), "git".into(), p.cfg.creds.clone());
        let work = dir.path().join("human");
        t.clone_to(&work, "main").unwrap();
        std::fs::write(work.join("README.md"), "ours\n").unwrap();
        std::process::Command::new("git")
            .args(["-C", &work.to_string_lossy(), "add", "-A"])
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args([
                "-C",
                &work.to_string_lossy(),
                "-c",
                "user.name=human",
                "-c",
                "user.email=h@h",
                "commit",
                "-m",
                "docs: fleet notes",
            ])
            .output()
            .unwrap();
        t.push(&work, "main").unwrap();

        // Re-run with the same seed → no-op despite the human HEAD.
        let again = p.seed_commit(&tree, &spec).unwrap();
        assert!(again.skipped, "bootstrap re-run after human commit is a no-op");

        // Changed seed converges forward on top of the human commit (FF push).
        let moved = RepoSpec {
            branch: "main".into(),
            path_in_repo: "clusters/c1".into(),
            cluster_id: "c1".into(),
        };
        let new_tree = crate::gitops::seed::render_seed_tree(&moved, &p.cfg.url);
        let converged = p.seed_commit(&new_tree, &moved).unwrap();
        assert!(!converged.skipped);
        let head = t.head("main").unwrap().unwrap();
        assert_eq!(converged.sha, head, "seed lands as the new head (push accepted)");
    }

    #[test]
    fn stranger_repository_is_never_polluted() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("foreign.git");
        std::process::Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&repo)
            .output()
            .unwrap();
        // A repository with somebody else's history.
        let work = dir.path().join("foreign-work");
        std::process::Command::new("git")
            .args(["init", "--initial-branch=main", &work.to_string_lossy()])
            .output()
            .unwrap();
        std::fs::write(work.join("app.py"), "print('hi')\n").unwrap();
        for args in [
            vec!["-C", &work.to_string_lossy(), "add", "-A"],
            vec!["-C", &work.to_string_lossy(), "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-m", "my app"],
            vec!["-C", &work.to_string_lossy(), "push", &repo.to_string_lossy(), "HEAD:main"],
        ] {
            std::process::Command::new("git").args(&args).output().unwrap();
        }

        let mut p = test_provider(dir.path(), &repo);
        let spec = RepoSpec {
            branch: "main".into(),
            path_in_repo: "clusters/c0".into(),
            cluster_id: "c0".into(),
        };
        let tree = crate::gitops::seed::render_seed_tree(&spec, &p.cfg.url);
        let err = p.seed_commit(&tree, &spec).unwrap_err().to_string();
        assert!(err.contains("does not look like an amiterra"), "unexpected: {err}");
    }
}
