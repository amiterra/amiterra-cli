//! Transport seam for the fleet repository (Task 0013).
//!
//! `RepoWriter` (commit / replace logic) never learns whether the fleet
//! repository is a local bare repo or a remote URL — every reach-out goes
//! through [`RepoTransport`]:
//!
//! * [`LocalTransport`] — LocalBare: `--git-dir` reads, push through the
//!   protected `--receive-pack` override (`safe.directory` for the spawned
//!   `git receive-pack` child, see `gitops/local_bare.rs`);
//! * [`UrlTransport`] — external remotes (ssh/https/git). Connection setup
//!   (deploy key / narrow PAT) is Task 0016 (`ami gitops connect`); until
//!   then every operation fails with one clear refusal instead of leaking
//!   raw git errors or half-applied state.
//!
//! Tests inject their own transport through `RepoWriter::with_transport` to
//! prove the commit/replace logic is transport-agnostic.

use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::gitops::target::RepoTarget;

/// What a [`super::agent::RepoWriter`] needs from whatever holds the repository.
pub trait RepoTransport: Send + Sync + std::fmt::Debug {
    /// Human-readable form of the target (path or URL) for logs and errors.
    fn describe(&self) -> String;

    /// Source string for `git clone` (local path or remote URL).
    fn clone_source(&self) -> String;

    /// HEAD sha of the tracked branch — `None` when the repository has no history.
    fn head(&self, branch: &str) -> Result<Option<String>>;

    /// File content at HEAD — `None` when the file is absent.
    fn read_file(&self, rel: &str) -> Result<Option<String>>;

    /// Sorted list of tracked files at HEAD.
    fn list_files(&self) -> Result<Vec<String>>;

    /// Push `HEAD:branch` from a prepared worktree.
    fn push(&self, work: &Path, branch: &str) -> Result<()>;
}

/// Minimal git invocation shared by the transports (test seam: `git_bin`).
fn git(git_bin: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(git_bin)
        .args(args)
        .output()
        .with_context(|| format!("spawn {git_bin}"))?;
    if !out.status.success() {
        return Err(anyhow!(
            "git {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// True when a git failure means "genuinely absent" (missing ref, missing
/// file, no repository here) rather than "cannot determine". Everything
/// else — spawn failures, dubious ownership, corrupt objects — is
/// undetermined and must NOT be read as absence: safety gates built on
/// these reads treat `Err` as "assume the data is there".
fn is_absent(git_err: &str) -> bool {
    ["unknown revision", "not a git repository", "does not exist in", "invalid object name"]
        .iter()
        .any(|m| git_err.contains(m))
}

/// LocalBare transport: filesystem bare repository, read via `--git-dir`,
/// write via a worktree push with the `--receive-pack` override.
#[derive(Debug)]
pub struct LocalTransport {
    repo_path: PathBuf,
    git_bin: String,
    /// `--receive-pack` override (`safe.directory` for the receive-pack child).
    receive_pack: Option<String>,
}

impl LocalTransport {
    pub fn new(repo_path: PathBuf, git_bin: String) -> Self {
        let receive_pack = crate::gitops::local_bare::receive_pack_override(&repo_path);
        Self {
            repo_path,
            git_bin,
            receive_pack: Some(receive_pack),
        }
    }

    /// LocalTransport without the `--receive-pack` override (tests over
    /// repositories that are not chowned to the git-shell user).
    pub fn without_receive_pack(repo_path: PathBuf, git_bin: String) -> Self {
        Self {
            repo_path,
            git_bin,
            receive_pack: None,
        }
    }

    fn git(&self, args: &[&str]) -> Result<String> {
        git(&self.git_bin, args)
    }
}

impl RepoTransport for LocalTransport {
    fn describe(&self) -> String {
        self.repo_path.to_string_lossy().into_owned()
    }

    fn clone_source(&self) -> String {
        self.repo_path.to_string_lossy().into_owned()
    }

    fn head(&self, branch: &str) -> Result<Option<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        match self.git(&["--git-dir", &git_dir, "rev-parse", branch]) {
            Ok(sha) if !sha.is_empty() => Ok(Some(sha)),
            Ok(_) => Ok(None),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn read_file(&self, rel: &str) -> Result<Option<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        let spec = format!("HEAD:{rel}");
        match self.git(&["--git-dir", &git_dir, "show", &spec]) {
            Ok(content) => Ok(Some(content)),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list_files(&self) -> Result<Vec<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        let out = self.git(&[
            "--git-dir",
            &git_dir,
            "ls-tree",
            "-r",
            "--name-only",
            "HEAD",
        ])?;
        let mut files: Vec<String> = out.lines().map(|l| l.to_string()).collect();
        files.sort();
        Ok(files)
    }

    fn push(&self, work: &Path, branch: &str) -> Result<()> {
        let work_s = work.to_string_lossy().to_string();
        let repo_s = self.repo_path.to_string_lossy().to_string();
        let receive_arg = self
            .receive_pack
            .as_ref()
            .map(|rp| format!("--receive-pack={rp}"));
        let mut push = vec!["-C", &work_s, "push", "--quiet"];
        if let Some(arg) = &receive_arg {
            push.push(arg.as_str());
        }
        push.push(&repo_s);
        let refspec = format!("HEAD:{branch}");
        push.push(&refspec);
        self.git(&push)
            .context("push to fleet repository (single write channel)")?;
        Ok(())
    }
}

/// External remote transport (ssh/https/git). Connection setup — deploy key
/// or narrow PAT — is Task 0016 (`ami gitops connect`); every operation is a
/// clear, early refusal so callers never see a partial write or a raw
/// authentication failure dressed up as success.
#[derive(Debug)]
pub struct UrlTransport {
    url: String,
}

impl UrlTransport {
    pub fn new(url: String) -> Self {
        Self { url }
    }

    fn refuse<T>(&self) -> Result<T> {
        bail!(
            "external repository target `{}` is not connectable yet: connecting \
             external Git repositories (deploy key / PAT) is `ami gitops connect` \
             (Task 0016). Nothing was changed.",
            self.url
        );
    }
}

impl RepoTransport for UrlTransport {
    fn describe(&self) -> String {
        self.url.clone()
    }

    fn clone_source(&self) -> String {
        self.url.clone()
    }

    fn head(&self, _branch: &str) -> Result<Option<String>> {
        self.refuse()
    }

    fn read_file(&self, _rel: &str) -> Result<Option<String>> {
        self.refuse()
    }

    fn list_files(&self) -> Result<Vec<String>> {
        self.refuse()
    }

    fn push(&self, _work: &Path, _branch: &str) -> Result<()> {
        self.refuse()
    }
}

/// Build the transport for a target: local path → [`LocalTransport`],
/// remote URL → [`UrlTransport`] (Task 0016 stub).
pub fn transport_for(target: &RepoTarget, git_bin: &str) -> Box<dyn RepoTransport> {
    match target {
        RepoTarget::Path(p) => Box::new(LocalTransport::new(p.clone(), git_bin.to_string())),
        RepoTarget::Url(u) => Box::new(UrlTransport::new(u.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_transport_refuses_everything_clearly() {
        let t = UrlTransport::new("ssh://git@example.com/org/infra.git".into());
        let err = t.head("main").unwrap_err().to_string();
        assert!(err.contains("Task 0016"), "unexpected: {err}");
        assert!(err.contains("Nothing was changed"), "unexpected: {err}");
        assert!(t.read_file("x").is_err());
        assert!(t.list_files().is_err());
        assert!(t.push(Path::new("/tmp"), "main").is_err());
    }

    #[test]
    fn transport_for_maps_target_forms() {
        let local = transport_for(&RepoTarget::default_local(), "git");
        assert!(local.describe().starts_with('/'));
        let remote = transport_for(
            &RepoTarget::parse("https://example.com/a/b.git").unwrap(),
            "git",
        );
        assert_eq!(remote.describe(), "https://example.com/a/b.git");
        assert!(remote.head("main").is_err());
    }

    #[test]
    fn local_transport_reads_and_pushes_a_bare_repo() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        let bare = LocalTransport::without_receive_pack(repo.clone(), "git".into());
        git("git", &["init", "--bare", "--initial-branch=main", &repo.to_string_lossy()]).unwrap();

        assert_eq!(bare.head("main").unwrap(), None);

        // Build a commit in a temp worktree and push it through the transport.
        let work = dir.path().join("work");
        git("git", &["init", "--initial-branch=main", &work.to_string_lossy()]).unwrap();
        std::fs::write(work.join("a.txt"), "hello").unwrap();
        git("git", &["-C", &work.to_string_lossy(), "add", "-A"]).unwrap();
        git(
            "git",
            &[
                "-C",
                &work.to_string_lossy(),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-m",
                "seed",
            ],
        )
        .unwrap();
        bare.push(&work, "main").unwrap();

        let head = bare.head("main").unwrap().expect("head after push");
        assert_eq!(bare.read_file("a.txt").unwrap().as_deref(), Some("hello"));
        assert_eq!(bare.list_files().unwrap(), vec!["a.txt".to_string()]);
        assert!(bare.read_file("missing").unwrap().is_none());
        assert_eq!(bare.clone_source(), repo.to_string_lossy());
        assert_eq!(bare.describe(), repo.to_string_lossy());
        assert!(!head.is_empty());
    }

    #[test]
    fn absent_is_not_undetermined() {
        // `Ok(None)` means genuinely absent — a probe failure must surface as
        // `Err` so safety gates (retarget history gate) can fail closed.
        let dir = tempfile::tempdir().unwrap();
        let missing = LocalTransport::without_receive_pack(
            dir.path().join("nope.git"),
            "git".into(),
        );
        assert_eq!(missing.head("main").unwrap(), None); // repo absent
        assert_eq!(missing.read_file("x").unwrap(), None);

        let repo = dir.path().join("empty.git");
        git("git", &["init", "--bare", "--initial-branch=main", &repo.to_string_lossy()]).unwrap();
        let empty = LocalTransport::without_receive_pack(repo, "git".into());
        assert_eq!(empty.head("main").unwrap(), None); // empty repo = no history

        // A failing git is UNDETERMINED, never "no history".
        let broken = LocalTransport::without_receive_pack(
            dir.path().join("x.git"),
            "definitely-not-a-git-binary".into(),
        );
        assert!(broken.head("main").is_err());
        assert!(broken.read_file("x").is_err());
    }

    #[test]
    fn absent_classifier_is_narrow() {
        assert!(is_absent("fatal: ambiguous argument 'main': unknown revision or path not in the working tree."));
        assert!(is_absent("fatal: not a git repository: '/x'"));
        assert!(is_absent("fatal: path 'a' does not exist in 'HEAD'"));
        assert!(is_absent("fatal: invalid object name 'HEAD'."));
        assert!(!is_absent("fatal: detected dubious ownership in repository at '/x'"));
        assert!(!is_absent("fatal: loose object corrupt"));
        assert!(!is_absent("spawn git"));
    }
}
