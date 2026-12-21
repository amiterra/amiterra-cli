//! SSH host-key pinning for external repository targets (zero-TOFU).
//!
//! Host keys are never fetched at runtime: well-known hosts ship pinned in
//! the binary (GitHub publishes its keys), any other host must be supplied
//! by the operator (`--known-hosts`). The resolved set is written once to
//! [`KNOWN_HOSTS_PATH`] and used by every later connection — the Flux
//! binding, smoke fetches and the agent's write transport.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// Where the resolved known-hosts set lives for the agent's write transport.
pub const KNOWN_HOSTS_PATH: &str = "/var/lib/amiterra/gitops/repo-known-hosts";

/// Host keys published by GitHub
/// (<https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints>,
/// verified 2026-12-16). The same keys serve `ssh.github.com:443` (SSH over
/// the HTTPS port), whose known-hosts name is bracketed because the port is
/// not 22.
pub const PINNED_GITHUB: &str = "\
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
github.com ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=
[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
[ssh.github.com]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=
[ssh.github.com]:443 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=";

/// The host names covered by [`PINNED_GITHUB`].
const GITHUB_HOSTS: [&str; 2] = ["github.com", "ssh.github.com"];

/// Host name of an ssh URL (`scheme://[user@]host[:port]/path`), without
/// the port. Used to select the pinned set.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    let hostport = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = if let Some(inner) = hostport.strip_prefix('[') {
        inner.split(']').next()?
    } else {
        hostport.rsplit_once(':').map(|(h, p)| {
            if p.chars().all(|c| c.is_ascii_digit()) {
                h
            } else {
                hostport
            }
        }).unwrap_or(hostport)
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Resolve the known-hosts set for an ssh URL.
///
/// * operator-supplied file wins (any host, zero-TOFU stays — the operator
///   curates the keys, nothing is fetched at runtime);
/// * `github.com` / `ssh.github.com` fall back to [`PINNED_GITHUB`];
/// * anything else without a file is refused, never TOFU'd.
pub fn resolve(url: &str, operator_file: Option<&Path>) -> Result<String> {
    if let Some(file) = operator_file {
        let raw = std::fs::read_to_string(file)
            .with_context(|| format!("failed to read known-hosts file {}", file.display()))?;
        return normalize_lines(&raw, file);
    }
    let host = url_host(url).ok_or_else(|| anyhow::anyhow!("cannot determine host of '{url}'"))?;
    if GITHUB_HOSTS.contains(&host.as_str()) {
        return Ok(PINNED_GITHUB.to_string());
    }
    bail!(
        "no pinned SSH host keys for '{host}' — pass --known-hosts <file> with its \
         host keys (zero-TOFU: host keys are never fetched at runtime; \
         github.com and ssh.github.com are pinned in the binary)"
    )
}

/// Validate operator-provided known-hosts content: non-empty, one
/// `host keytype base64…` line per key, no private material.
fn normalize_lines(raw: &str, file: &Path) -> Result<String> {
    let mut lines: Vec<&str> = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        if parts.len() < 3 {
            bail!(
                "known-hosts file {}: malformed line '{t}' (expected `host keytype base64…`)",
                file.display()
            );
        }
        if !parts[1].starts_with("ssh-") && !parts[1].starts_with("ecdsa-") {
            bail!(
                "known-hosts file {}: '{t}' is not a public host key line",
                file.display()
            );
        }
        lines.push(t);
    }
    if lines.is_empty() {
        bail!("known-hosts file {} contains no host keys", file.display());
    }
    Ok(lines.join("\n"))
}

/// Persist the resolved set where the agent's write transport expects it.
pub fn persist(content: &str) -> Result<PathBuf> {
    let path = PathBuf::from(KNOWN_HOSTS_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(&path, format!("{content}\n"))
        .with_context(|| format!("failed to write {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("failed to chmod {}", path.display()))?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_github_covers_default_and_443_forms() {
        for needle in [
            "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
            "github.com ecdsa-sha2-nistp256",
            "github.com ssh-rsa",
            "[ssh.github.com]:443 ssh-ed25519",
        ] {
            assert!(PINNED_GITHUB.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn pinned_ed25519_fingerprint_is_the_published_one() {
        // SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU (docs.github.com).
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let line = PINNED_GITHUB
            .lines()
            .find(|l| l.starts_with("github.com ssh-ed25519 "))
            .unwrap();
        let b64 = line.split_whitespace().nth(2).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
        let digest = Sha256::digest(&raw);
        let fp = base64::engine::general_purpose::STANDARD
            .encode(digest)
            .trim_end_matches('=')
            .to_string();
        assert_eq!(fp, "+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
    }

    #[test]
    fn url_host_extracts_forms() {
        assert_eq!(url_host("ssh://git@github.com/org/r.git").as_deref(), Some("github.com"));
        assert_eq!(url_host("ssh://git@ssh.github.com:443/org/r.git").as_deref(), Some("ssh.github.com"));
        assert_eq!(url_host("ssh://git@[::1]:2222/x").as_deref(), Some("::1"));
        assert_eq!(url_host("not-a-url"), None);
    }

    #[test]
    fn resolve_uses_pins_for_github_and_refuses_unknown_hosts() {
        let pinned = resolve("ssh://git@github.com/o/r.git", None).unwrap();
        assert!(pinned.contains("github.com ssh-ed25519"));
        assert!(resolve("ssh://git@ssh.github.com:443/o/r.git", None).is_ok());

        let err = resolve("ssh://git@gitlab.internal/o/r.git", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--known-hosts"), "unexpected: {err}");

        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("kh");
        std::fs::write(&f, "gitlab.internal ssh-ed25519 AAAAtest\n").unwrap();
        let got = resolve("ssh://git@gitlab.internal/o/r.git", Some(&f)).unwrap();
        assert_eq!(got, "gitlab.internal ssh-ed25519 AAAAtest");
    }

    #[test]
    fn operator_file_is_validated() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("kh");
        std::fs::write(&f, "garbage line\n").unwrap();
        assert!(resolve("ssh://git@h/x", Some(&f)).is_err());
        std::fs::write(&f, "").unwrap();
        assert!(resolve("ssh://git@h/x", Some(&f)).is_err());
    }
}
