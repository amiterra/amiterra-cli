//! Transport seam for the fleet repository (Task 0013 / Task 0017 step 1).
//!
//! `RepoWriter` (commit / replace logic) never learns whether the fleet
//! repository is a local bare repo or a remote URL — every reach-out goes
//! through [`RepoTransport`]:
//!
//! * [`LocalTransport`] — LocalBare: `--git-dir` reads, push through the
//!   protected `--receive-pack` override (`safe.directory` for the spawned
//!   `git receive-pack` child, see `gitops/local_bare.rs`);
//! * [`UrlTransport`] — external ssh remotes (GitHub / self-hosted): all
//!   operations run over `GIT_SSH_COMMAND` with an identity file and a
//!   pinned known-hosts set (zero-TOFU — `gitops/knownhosts.rs`). Reads are
//!   served from a shallow snapshot refreshed on head change.
//!
//! Error discipline: `Ok(None)` means *genuinely absent*; anything
//! undetermined (auth failure, corrupt objects, missing binary) is `Err` —
//! safety gates built on these reads must treat `Err` as "the data may be
//! there" (fail-closed).
//!
//! Tests inject their own transport through `RepoWriter::with_transport` to
//! prove the commit/replace logic is transport-agnostic.

use anyhow::{Context, Result, anyhow, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::gitops::target::RepoTarget;

/// Credential material for ssh-remote transports.
#[derive(Debug, Clone)]
pub struct RepoCreds {
    /// Identity file (the agent's write key).
    pub key: PathBuf,
    /// known-hosts file (pinned; never TOFU'd).
    pub known_hosts: PathBuf,
    /// ssh program (test seam; production is the system `ssh`).
    pub ssh_program: String,
}

impl RepoCreds {
    /// Production paths: agent write key + known-hosts set resolved by
    /// `ami gitops bootstrap` (`gitops/keys.rs`, `gitops/knownhosts.rs`).
    pub fn production() -> Self {
        Self {
            key: PathBuf::from(crate::gitops::keys::AGENT_PRIVATE_KEY_PATH),
            known_hosts: PathBuf::from(crate::gitops::knownhosts::KNOWN_HOSTS_PATH),
            ssh_program: "ssh".to_string(),
        }
    }
}

/// What a [`super::agent::RepoWriter`] needs from whatever holds the repository.
pub trait RepoTransport: Send + Sync + std::fmt::Debug {
    /// Human-readable form of the target (path or URL) for logs and errors.
    fn describe(&self) -> String;

    /// Clone the tracked `branch` into `work` (the commit worktree).
    fn clone_to(&self, work: &Path, branch: &str) -> Result<()>;

    /// HEAD sha of the tracked branch — `None` when the repository has no history.
    fn head(&self, branch: &str) -> Result<Option<String>>;

    /// Commit subject of the tracked branch head — `None` when no history.
    fn head_message(&self, branch: &str) -> Result<Option<String>>;

    /// File content at `branch` head — `None` when the file is absent.
    fn read_file(&self, branch: &str, rel: &str) -> Result<Option<String>>;

    /// Sorted list of tracked files at `branch` head.
    fn list_files(&self, branch: &str) -> Result<Vec<String>>;

    /// Push `HEAD:branch` from a prepared worktree.
    fn push(&self, work: &Path, branch: &str) -> Result<()>;
}

/// Minimal git invocation shared by the transports (test seam: `git_bin`).
fn git(git_bin: &str, args: &[&str]) -> Result<String> {
    git_env(git_bin, args, &[])
}

/// Same, with extra environment (ssh credentials for remote transports).
fn git_env(git_bin: &str, args: &[&str], env: &[(&str, String)]) -> Result<String> {
    let mut cmd = Command::new(git_bin);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().with_context(|| format!("spawn {git_bin}"))?;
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
/// else — spawn failures, dubious ownership, auth failures, corrupt
/// objects — is undetermined and must NOT be read as absence: safety gates
/// built on these reads treat `Err` as "assume the data is there".
///
/// Note: GitHub answers a missing repo and a repo the key cannot see with
/// the same "Repository not found." — that stays *undetermined* on purpose.
fn is_absent(git_err: &str) -> bool {
    [
        "unknown revision",
        "not a git repository",
        "does not exist in",
        "invalid object name",
        "not a valid object name",
        "not found in upstream",
    ]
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
        // The bare repo is chowned to the git-shell user so it can be served,
        // while these commands often run as root — git's ownership check
        // (CVE-2022-24765) refuses that without an explicit exception.
        // `-c safe.directory` covers THIS process; the spawned receive-pack
        // child gets its own override via `--receive-pack` (see
        // `gitops/local_bare.rs::receive_pack_override`).
        let safe = format!("safe.directory={}", self.repo_path.to_string_lossy());
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
        full.push("-c");
        full.push(&safe);
        full.extend_from_slice(args);
        git(&self.git_bin, &full)
    }
}

impl RepoTransport for LocalTransport {
    fn describe(&self) -> String {
        self.repo_path.to_string_lossy().into_owned()
    }

    fn clone_to(&self, work: &Path, branch: &str) -> Result<()> {
        let repo_s = self.repo_path.to_string_lossy().to_string();
        let work_s = work.to_string_lossy().to_string();
        self.git(&[
            "clone",
            "--quiet",
            "--branch",
            branch,
            "--single-branch",
            &repo_s,
            &work_s,
        ])
        .context("clone fleet repository")?;
        Ok(())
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

    fn head_message(&self, branch: &str) -> Result<Option<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        match self.git(&["--git-dir", &git_dir, "log", "-1", "--format=%s", branch]) {
            Ok(msg) if !msg.is_empty() => Ok(Some(msg)),
            Ok(_) => Ok(None),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn read_file(&self, branch: &str, rel: &str) -> Result<Option<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        let spec = format!("{branch}:{rel}");
        match self.git(&["--git-dir", &git_dir, "show", &spec]) {
            Ok(content) => Ok(Some(content)),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list_files(&self, branch: &str) -> Result<Vec<String>> {
        let git_dir = self.repo_path.to_string_lossy().to_string();
        match self.git(&["--git-dir", &git_dir, "ls-tree", "-r", "--name-only", branch]) {
            Ok(out) => {
                let mut files: Vec<String> = out.lines().map(|l| l.to_string()).collect();
                files.sort();
                Ok(files)
            }
            Err(e) if is_absent(&e.to_string()) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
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

/// Shallow read snapshot of a remote branch, refreshed when the remote head
/// moves (or the tracked branch changes).
#[derive(Debug)]
struct Snapshot {
    key: String,
    dir: tempfile::TempDir,
}

/// External ssh-remote transport (GitHub / self-hosted). Every git call runs
/// with pinned known-hosts and the agent's write key — no TOFU, no
/// credential prompts (`GIT_TERMINAL_PROMPT=0`).
///
/// Non-ssh URLs are refused at the transport layer, not only at the CLI
/// gates: git's http(s) and git:// transports ignore `GIT_SSH_COMMAND`, so
/// an un-gated URL would silently connect anonymously. https (PAT) is the
/// Task 0016 remainder; git:// is read-only by protocol.
#[derive(Debug)]
pub struct UrlTransport {
    url: String,
    git_bin: String,
    creds: RepoCreds,
    cache: std::sync::Mutex<Option<Snapshot>>,
    /// Last `ls-remote` answer per branch with its age: a burst of reads
    /// (one `ami topology diff` reads every file) must cost one round trip,
    /// not one per file. `head()` and `push()` never trust it.
    head_cache: std::sync::Mutex<Option<(String, Option<String>, std::time::Instant)>>,
    /// Set for non-ssh URLs: every operation fails with this message.
    scheme_refusal: Option<String>,
}

impl UrlTransport {
    pub fn new(url: String, git_bin: String, creds: RepoCreds) -> Self {
        let scheme_refusal = if url.starts_with("ssh://") {
            None
        } else {
            Some(format!(
                "repository URL `{url}` is not connectable: the fleet repository \
                 needs a write channel — use ssh:// with deploy keys (https remotes \
                 need PAT support — Task 0016 remainder; git:// is read-only)"
            ))
        };
        Self {
            url,
            git_bin,
            creds,
            cache: std::sync::Mutex::new(None),
            head_cache: std::sync::Mutex::new(None),
            scheme_refusal,
        }
    }

    /// Scheme gate: `https://`/`git://` (and anything not ssh) never reach git.
    fn check_scheme(&self) -> Result<()> {
        match &self.scheme_refusal {
            None => Ok(()),
            Some(msg) => bail!("{msg}"),
        }
    }

    fn ssh_env(&self) -> [(&'static str, String); 2] {
        let ssh = format!(
            "{} -i {} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
             -o UserKnownHostsFile={}",
            self.creds.ssh_program,
            self.creds.key.display(),
            self.creds.known_hosts.display()
        );
        [
            ("GIT_SSH_COMMAND", ssh),
            ("GIT_TERMINAL_PROMPT", "0".to_string()),
        ]
    }

    fn git(&self, args: &[&str]) -> Result<String> {
        self.check_scheme()?;
        git_env(&self.git_bin, args, &self.ssh_env())
    }

    /// Remote head of `branch` via `ls-remote` (no snapshot needed).
    fn remote_head(&self, branch: &str) -> Result<Option<String>> {
        let out = self.git(&["ls-remote", &self.url, &format!("refs/heads/{branch}")]);
        match out {
            Ok(stdout) => {
                let sha = stdout.split_whitespace().next().unwrap_or_default().to_string();
                if sha.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(sha))
                }
            }
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Head for read snapshots: `remote_head`, remembered for
    /// [`HEAD_CACHE_TTL`]. Only reads use it — the write path asks
    /// `head()` and pushes, which invalidate it.
    fn snapshot_head(&self, branch: &str) -> Result<Option<String>> {
        const HEAD_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(2);
        let mut guard = self.head_cache.lock().expect("head cache poisoned");
        if let Some((cached_branch, head, at)) = guard.as_ref()
            && cached_branch == branch
            && at.elapsed() < HEAD_CACHE_TTL
        {
            return Ok(head.clone());
        }
        let head = self.remote_head(branch)?;
        *guard = Some((branch.to_owned(), head.clone(), std::time::Instant::now()));
        Ok(head)
    }

    /// Materialize (or reuse) a shallow snapshot of `branch`'s head.
    fn snapshot(&self, branch: &str) -> Result<std::sync::MutexGuard<'_, Option<Snapshot>>> {
        let mut guard = self.cache.lock().expect("snapshot cache poisoned");
        let head = self.snapshot_head(branch)?;
        let want = format!("{branch}:{}", head.as_deref().unwrap_or_default());
        let fresh = matches!(&*guard, Some(s) if s.key == want);
        if !fresh {
            *guard = match head {
                Some(head) => {
                    let dir = tempfile::tempdir().context("remote snapshot dir")?;
                    let dir_s = dir.path().to_string_lossy().to_string();
                    self.git(&[
                        "clone",
                        "--quiet",
                        "--bare",
                        "--depth=1",
                        "--single-branch",
                        "--branch",
                        branch,
                        &self.url,
                        &dir_s,
                    ])
                    .context("fetch remote snapshot")?;
                    Some(Snapshot {
                        key: format!("{branch}:{head}"),
                        dir,
                    })
                }
                None => None,
            };
        }
        Ok(guard)
    }
}

impl RepoTransport for UrlTransport {
    fn describe(&self) -> String {
        self.url.clone()
    }

    fn clone_to(&self, work: &Path, branch: &str) -> Result<()> {
        let work_s = work.to_string_lossy().to_string();
        self.git(&[
            "clone",
            "--quiet",
            "--branch",
            branch,
            "--single-branch",
            &self.url,
            &work_s,
        ])
        .context("clone fleet repository")?;
        Ok(())
    }

    fn head(&self, branch: &str) -> Result<Option<String>> {
        self.remote_head(branch)
    }

    fn head_message(&self, branch: &str) -> Result<Option<String>> {
        let guard = self.snapshot(branch)?;
        let Some(snap) = guard.as_ref() else {
            return Ok(None);
        };
        let git_dir = snap.dir.path().to_string_lossy().to_string();
        match git(&self.git_bin, &["--git-dir", &git_dir, "log", "-1", "--format=%s", branch]) {
            Ok(msg) if !msg.is_empty() => Ok(Some(msg)),
            Ok(_) => Ok(None),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn read_file(&self, branch: &str, rel: &str) -> Result<Option<String>> {
        let guard = self.snapshot(branch)?;
        let Some(snap) = guard.as_ref() else {
            return Ok(None);
        };
        let git_dir = snap.dir.path().to_string_lossy().to_string();
        let spec = format!("{branch}:{rel}");
        match git(&self.git_bin, &["--git-dir", &git_dir, "show", &spec]) {
            Ok(content) => Ok(Some(content)),
            Err(e) if is_absent(&e.to_string()) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn list_files(&self, branch: &str) -> Result<Vec<String>> {
        let guard = self.snapshot(branch)?;
        let Some(snap) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let git_dir = snap.dir.path().to_string_lossy().to_string();
        match git(
            &self.git_bin,
            &["--git-dir", &git_dir, "ls-tree", "-r", "--name-only", branch],
        ) {
            Ok(out) => {
                let mut files: Vec<String> = out.lines().map(|l| l.to_string()).collect();
                files.sort();
                Ok(files)
            }
            Err(e) if is_absent(&e.to_string()) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn push(&self, work: &Path, branch: &str) -> Result<()> {
        let work_s = work.to_string_lossy().to_string();
        let refspec = format!("HEAD:{branch}");
        self.git(&["-C", &work_s, "push", "--quiet", &self.url, &refspec])
            .context("push to fleet repository (single write channel)")?;
        *self.head_cache.lock().expect("head cache poisoned") = None;
        Ok(())
    }
}

/// Build the transport for a target: local path → [`LocalTransport`],
/// remote ssh URL → [`UrlTransport`].
pub fn transport_for(target: &RepoTarget, git_bin: &str, creds: &RepoCreds) -> Box<dyn RepoTransport> {
    match target {
        RepoTarget::Path(p) => Box::new(LocalTransport::new(p.clone(), git_bin.to_string())),
        RepoTarget::Url(u) => Box::new(UrlTransport::new(u.clone(), git_bin.to_string(), creds.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ssh` replacement that ignores host and options and runs the
    /// requested remote command locally — exercises our full ssh plumbing
    /// (URL construction, identity, known-hosts) with real git, without a
    /// server. `git` invokes `ssh <opts…> <host> "git-upload-pack '<path>'"`,
    /// so the *last* argument is the remote command.
    fn fake_ssh(dir: &Path) -> PathBuf {
        let script = dir.join("fake-ssh");
        std::fs::write(
            &script,
            "#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        script
    }

    fn creds_for(dir: &Path) -> RepoCreds {
        let key = dir.join("key");
        let kh = dir.join("known_hosts");
        std::fs::write(&key, "not-a-real-key\n").unwrap();
        std::fs::write(&kh, "fake ssh-ed25519 AAAAtest\n").unwrap();
        RepoCreds {
            key,
            known_hosts: kh,
            ssh_program: fake_ssh(dir).to_string_lossy().into_owned(),
        }
    }

    fn url_transport(dir: &Path, repo: &Path) -> UrlTransport {
        // The fake ssh executes the remote command locally, so an ssh URL
        // whose "path" is the local repo path round-trips through the real
        // ssh command line.
        let url = format!("ssh://git@fakehost{}", repo.to_string_lossy());
        UrlTransport::new(url, "git".into(), creds_for(dir))
    }

    #[test]
    fn url_transport_round_trips_a_real_repo_through_ssh_plumbing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        git("git", &["init", "--bare", "--initial-branch=main", &repo.to_string_lossy()]).unwrap();

        let t = url_transport(dir.path(), &repo);
        assert_eq!(t.head("main").unwrap(), None, "empty remote has no history");
        assert_eq!(t.read_file("main", "a.txt").unwrap(), None);
        assert_eq!(t.list_files("main").unwrap(), Vec::<String>::new());

        // First commit: an empty remote cannot be cloned — init a worktree
        // and push through the transport (the seed-commit shape).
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
                "one",
            ],
        )
        .unwrap();
        t.push(&work, "main").unwrap();

        let head = t.head("main").unwrap().expect("head after push");
        assert!(!head.is_empty());
        assert_eq!(t.read_file("main", "a.txt").unwrap().as_deref(), Some("hello"));
        assert_eq!(t.list_files("main").unwrap(), vec!["a.txt".to_string()]);

        // Now the remote has history — clone_to must materialize it.
        let clone_dir = dir.path().join("cloned");
        std::fs::create_dir_all(&clone_dir).unwrap();
        t.clone_to(&clone_dir, "main").unwrap();
        assert!(clone_dir.join("a.txt").exists(), "clone_to materializes the branch");
    }

    #[test]
    fn a_burst_of_reads_costs_one_ls_remote() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        git("git", &["init", "--bare", "--initial-branch=main", &repo.to_string_lossy()]).unwrap();
        let t = url_transport(dir.path(), &repo);

        let work = dir.path().join("w");
        git("git", &["init", "--initial-branch=main", &work.to_string_lossy()]).unwrap();
        for (name, body) in [("a.txt", "a"), ("b.txt", "b"), ("c.txt", "c")] {
            std::fs::write(work.join(name), body).unwrap();
        }
        git("git", &["-C", &work.to_string_lossy(), "add", "-A"]).unwrap();
        git("git", &["-C", &work.to_string_lossy(), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "1"]).unwrap();
        t.push(&work, "main").unwrap();

        // Count remote round trips: the fake ssh records every remote command.
        // Both `ls-remote` and `clone` reach the remote as `git-upload-pack`.
        let log = dir.path().join("ssh.log");
        let script = dir.path().join("logging-ssh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nfor last; do :; done\necho \"$last\" >> {}\nexec /bin/sh -c \"$last\"\n",
                log.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let t = UrlTransport::new(
            format!("ssh://git@fakehost{}", repo.to_string_lossy()),
            "git".into(),
            RepoCreds {
                ssh_program: script.to_string_lossy().into_owned(),
                ..creds_for(dir.path())
            },
        );

        for name in ["a.txt", "b.txt", "c.txt"] {
            assert!(t.read_file("main", name).unwrap().is_some());
        }
        assert_eq!(t.list_files("main").unwrap().len(), 3);
        let round_trips = |log: &Path| {
            std::fs::read_to_string(log)
                .unwrap()
                .lines()
                .filter(|l| l.contains("git-upload-pack"))
                .count()
        };
        assert_eq!(
            round_trips(&log),
            2,
            "five reads must share one ls-remote (plus one clone for the snapshot)"
        );

        // The write path never trusts the cache.
        t.head("main").unwrap().expect("head");
        assert_eq!(round_trips(&log), 3, "head() always asks the remote");
    }

    #[test]
    fn url_reads_cache_by_head_and_invalidate_on_new_commits() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("infra.git");
        git("git", &["init", "--bare", "--initial-branch=main", &repo.to_string_lossy()]).unwrap();
        let t = url_transport(dir.path(), &repo);

        let work = dir.path().join("w1");
        git("git", &["init", "--initial-branch=main", &work.to_string_lossy()]).unwrap();
        std::fs::write(work.join("a.txt"), "1").unwrap();
        git("git", &["-C", &work.to_string_lossy(), "add", "-A"]).unwrap();
        git("git", &["-C", &work.to_string_lossy(), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "1"]).unwrap();
        t.push(&work, "main").unwrap();
        assert_eq!(t.read_file("main", "a.txt").unwrap().as_deref(), Some("1"));

        // New remote commit must invalidate the snapshot.
        let work2 = dir.path().join("w2");
        t.clone_to(&work2, "main").unwrap();
        std::fs::write(work2.join("a.txt"), "2").unwrap();
        git("git", &["-C", &work2.to_string_lossy(), "add", "-A"]).unwrap();
        git("git", &["-C", &work2.to_string_lossy(), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-m", "2"]).unwrap();
        t.push(&work2, "main").unwrap();
        assert_eq!(t.read_file("main", "a.txt").unwrap().as_deref(), Some("2"), "stale snapshot");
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
        assert_eq!(missing.read_file("main", "x").unwrap(), None);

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
        assert!(broken.read_file("main", "x").is_err());
    }

    #[test]
    fn absent_classifier_is_narrow() {
        assert!(is_absent("fatal: ambiguous argument 'main': unknown revision or path not in the working tree."));
        assert!(is_absent("fatal: not a git repository: '/x'"));
        assert!(is_absent("fatal: path 'a' does not exist in 'HEAD'"));
        assert!(is_absent("fatal: invalid object name 'HEAD'."));
        assert!(is_absent("fatal: not a valid object name: 'main'."));
        assert!(is_absent("fatal: Remote branch main not found in upstream origin"));
        assert!(!is_absent("ERROR: Repository not found.")); // GitHub auth ambiguity
        assert!(!is_absent("fatal: detected dubious ownership in repository at '/x'"));
        assert!(!is_absent("git@github.com: Permission denied (publickey)."));
        assert!(!is_absent("Host key verification failed."));
        assert!(!is_absent("spawn git"));
    }

    #[test]
    fn transport_for_maps_target_forms() {
        let dir = tempfile::tempdir().unwrap();
        let creds = creds_for(dir.path());
        let local = transport_for(&RepoTarget::default_local(), "git", &creds);
        assert!(local.describe().starts_with('/'));
        let remote = transport_for(
            &RepoTarget::parse("ssh://git@example.com/a/b.git").unwrap(),
            "git",
            &creds,
        );
        assert_eq!(remote.describe(), "ssh://git@example.com/a/b.git");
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
        assert_eq!(bare.read_file("main", "a.txt").unwrap().as_deref(), Some("hello"));
        assert_eq!(bare.list_files("main").unwrap(), vec!["a.txt".to_string()]);
        assert!(bare.read_file("main", "missing").unwrap().is_none());
        let clone_dir = dir.path().join("cloned");
        std::fs::create_dir_all(&clone_dir).unwrap();
        bare.clone_to(&clone_dir, "main").unwrap();
        assert!(clone_dir.join("a.txt").exists(), "clone_to materializes the branch");
        assert_eq!(bare.describe(), repo.to_string_lossy());
        assert!(!head.is_empty());
    }

    #[test]
    fn non_ssh_urls_are_refused_at_the_transport_layer() {
        // git's http(s)/git:// transports ignore GIT_SSH_COMMAND — an un-gated
        // URL would connect anonymously. The refusal must hold for every
        // operation, not only at the CLI gates.
        let dir = tempfile::tempdir().unwrap();
        for url in [
            "https://example.com/o/r.git",
            "http://example.com/o/r.git",
            "git://example.com/o/r.git",
        ] {
            let t = UrlTransport::new(url.to_string(), "git".into(), creds_for(dir.path()));
            let msg = t.head("main").unwrap_err().to_string();
            assert!(msg.contains("not connectable"), "unexpected for {url}: {msg}");
            assert!(t.clone_to(&dir.path().join("w"), "main").is_err());
            assert!(t.push(&dir.path().join("w"), "main").is_err());
            assert!(t.read_file("main", "x").is_err());
            assert!(t.list_files("main").is_err());
            assert!(t.head_message("main").is_err());
        }
    }
}
