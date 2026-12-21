//! Unified fleet-repository target: "URL or path" (Task 0013).
//!
//! The agent's fleet repository is configured as exactly one target:
//! an absolute filesystem path (the LocalBare provider — default after
//! `ami gitops bootstrap`) or a remote git URL (external providers —
//! connection setup is Task 0016, `ami gitops connect`).
//!
//! The grammar here is deliberately conservative: every accepted value is
//! rendered into YAML (Flux objects) and into filesystem paths / forced
//! commands (`git-upload-pack '<path>'`), so quotes, whitespace, newlines,
//! `..` traversal and URI credentials are rejected at the door instead of
//! being escaped at each use site.

use anyhow::{Result, bail};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::path::{Path, PathBuf};

/// Conservative length cap for a repository target.
pub const MAX_TARGET_LEN: usize = 1024;

/// URL schemes that name a remote repository (Task 0016 adds auth for them).
const REMOTE_SCHEMES: [&str; 4] = ["ssh", "https", "http", "git"];

/// Where the fleet repository lives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RepoTarget {
    /// Absolute filesystem path of the (bare) repository — LocalBare.
    Path(PathBuf),
    /// Remote repository URL (`ssh://`, `https://`, `http://`, `git://`).
    Url(String),
}

impl RepoTarget {
    /// The LocalBare default: the bare repository provisioned by
    /// `ami gitops bootstrap` on this node.
    pub fn default_local() -> Self {
        RepoTarget::Path(PathBuf::from(super::local_bare::REPO_PATH))
    }

    /// Parse and normalize a "URL or path" value.
    ///
    /// Accepted:
    /// * `/absolute/path` — normalized (no `.`/`..`/empty components, no
    ///   trailing slash) and kept as [`RepoTarget::Path`];
    /// * `file:///absolute/path` — same, canonicalized to the path form;
    /// * `ssh://[user@]host[:port]/path`, `https://host/path`, `http://…`,
    ///   `git://…` — kept as [`RepoTarget::Url`].
    pub fn parse(input: &str) -> Result<Self> {
        let raw = input.trim();
        if raw.is_empty() {
            bail!("empty repository target");
        }
        if raw.len() > MAX_TARGET_LEN {
            bail!("repository target too long (max {MAX_TARGET_LEN} chars)");
        }
        check_charset(raw)?;

        if raw.starts_with('/') {
            return Ok(RepoTarget::Path(parse_path(raw)?));
        }
        if let Some(rest) = raw.strip_prefix("file://") {
            // file:// is just the URI spelling of a local path.
            let path = match rest.strip_prefix("localhost") {
                Some(r) => r,
                None => rest,
            };
            if !path.starts_with('/') {
                bail!(
                    "file:// repository target must name a local absolute path \
                     (file:///absolute/path), got '{input}'"
                );
            }
            return Ok(RepoTarget::Path(parse_path(path)?));
        }
        if let Some((scheme, rest)) = raw.split_once("://") {
            let scheme = scheme.to_ascii_lowercase();
            if scheme == "file" {
                bail!(
                    "file:// repository target must name a local absolute path \
                     (file:///absolute/path), got '{input}'"
                );
            }
            if !REMOTE_SCHEMES.contains(&scheme.as_str()) {
                bail!(
                    "unsupported repository URL scheme '{scheme}' \
                     (supported: {}, file)",
                    REMOTE_SCHEMES.join(", ")
                );
            }
            return Ok(RepoTarget::Url(parse_remote_url(&scheme, rest)?));
        }
        // `user@host:path` (scp-like) is ambiguous — refuse with a hint.
        if !raw.starts_with('/') && raw.contains(':') {
            bail!(
                "scp-style '{raw}' is ambiguous — use ssh://user@host/path \
                 (explicit scheme) for repository URLs"
            );
        }
        bail!(
            "expected an absolute filesystem path or a git URL \
             (ssh://, https://, http://, git://, file://), got '{input}'"
        );
    }

    /// `path` | `url` — the target form, for reports and contracts.
    pub fn kind(&self) -> &'static str {
        match self {
            RepoTarget::Path(_) => "path",
            RepoTarget::Url(_) => "url",
        }
    }

    /// Filesystem path when this target is local, `None` for URLs.
    pub fn as_path(&self) -> Option<&Path> {
        match self {
            RepoTarget::Path(p) => Some(p),
            RepoTarget::Url(_) => None,
        }
    }
}

impl std::fmt::Display for RepoTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RepoTarget::Path(p) => write!(f, "{}", p.to_string_lossy()),
            RepoTarget::Url(u) => f.write_str(u),
        }
    }
}

impl Serialize for RepoTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RepoTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        RepoTarget::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Global charset gate. Both forms end up in rendered YAML (Flux objects)
/// and paths, so anything outside this grammar is refused rather than
/// escaped later: ASCII alphanumerics plus the structural URI/path marks.
fn check_charset(raw: &str) -> Result<()> {
    let ok = raw.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '%' | '~' | '+' | '[' | ']')
    });
    if !ok {
        let bad = raw
            .chars()
            .find(|c| {
                !(*c).is_ascii_alphanumeric()
                    && !matches!(c, '/' | '.' | '_' | '-' | ':' | '@' | '%' | '~' | '+' | '[' | ']')
            })
            .unwrap_or('?');
        bail!(
            "repository target contains unsupported character '{bad}' \
             (allowed: A-Z a-z 0-9 and / . _ - : @ % ~ + [ ])"
        );
    }
    Ok(())
}

/// Normalize and validate an absolute filesystem path.
fn parse_path(raw: &str) -> Result<PathBuf> {
    if !raw.starts_with('/') {
        bail!("repository path must be absolute (start with '/'), got '{raw}'");
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in raw.split('/') {
        match comp {
            "" | "." => continue, // `//` and `/.` collapse
            ".." => bail!("repository path must not contain '..' (got '{raw}')"),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        bail!("repository path must name a repository, got '{raw}'");
    }
    let mut normalized = String::with_capacity(raw.len());
    for p in &parts {
        normalized.push('/');
        normalized.push_str(p);
    }
    Ok(PathBuf::from(normalized))
}

/// Validate `scheme://rest` and re-render the canonical URL string.
fn parse_remote_url(scheme: &str, rest: &str) -> Result<String> {
    if rest.is_empty() {
        bail!("repository URL has no host (expected {scheme}://host/path)");
    }
    // Split authority / path. Authority ends at the first '/'.
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        bail!("repository URL has no host (expected {scheme}://host/path)");
    }

    // userinfo@host[:port] — userinfo may only carry an SSH username.
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };
    if let Some(user) = userinfo {
        if user.is_empty() {
            bail!("repository URL has an empty userinfo before '@'");
        }
        if user.contains(':') {
            bail!(
                "repository URL must not embed credentials (user:password@...) — \
                 deploy keys are configured by `ami gitops bootstrap --git`)"
            );
        }
        if scheme == "https" || scheme == "http" {
            // A token pasted as https://token@host/... leaks into state and
            // logs; https URLs must never carry userinfo.
            bail!(
                "repository URL must not embed userinfo on {scheme}:// — \
                 configure the credential via `ami gitops bootstrap --git` (ssh deploy keys)"
            );
        }
    }

    // host[:port], or [v6]:port.
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            bail!("repository URL has an unterminated IPv6 literal: '{hostport}'");
        };
        let host = &hostport[..=end + 1];
        let tail = &rest[end + 1..];
        let port = tail.strip_prefix(':');
        (host, port)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
            _ => (hostport, None),
        }
    };
    if host.is_empty() {
        bail!("repository URL has no host (expected {scheme}://host/path)");
    }
    let host_ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
    } else {
        !host.starts_with('-')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !host_ok {
        bail!("repository URL has an invalid host '{host}'");
    }
    if let Some(p) = port {
        match p.parse::<u32>() {
            Ok(n) if (1..=65535).contains(&n) => {}
            _ => bail!("repository URL has an invalid port '{p}'"),
        }
    }

    Ok(format!("{scheme}://{authority}{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_path_parses_and_normalizes() {
        let t = RepoTarget::parse("/var/lib//amiterra/git/infra.git/").unwrap();
        assert_eq!(
            t,
            RepoTarget::Path(PathBuf::from("/var/lib/amiterra/git/infra.git"))
        );
        assert_eq!(t.kind(), "path");
        assert_eq!(t.to_string(), "/var/lib/amiterra/git/infra.git");
    }

    #[test]
    fn file_url_canonicalizes_to_path() {
        assert_eq!(
            RepoTarget::parse("file:///var/lib/amiterra/git/infra.git").unwrap(),
            RepoTarget::Path(PathBuf::from("/var/lib/amiterra/git/infra.git"))
        );
        assert_eq!(
            RepoTarget::parse("file://localhost/var/lib/x.git").unwrap(),
            RepoTarget::Path(PathBuf::from("/var/lib/x.git"))
        );
    }

    #[test]
    fn remote_urls_parse() {
        assert_eq!(
            RepoTarget::parse("ssh://git@10.0.0.5/var/lib/amiterra/git/infra.git").unwrap(),
            RepoTarget::Url("ssh://git@10.0.0.5/var/lib/amiterra/git/infra.git".into())
        );
        assert_eq!(
            RepoTarget::parse("ssh://git@github.com:2222/org/infra.git").unwrap(),
            RepoTarget::Url("ssh://git@github.com:2222/org/infra.git".into())
        );
        assert_eq!(
            RepoTarget::parse("https://gitlab.example.com/group/infra.git").unwrap(),
            RepoTarget::Url("https://gitlab.example.com/group/infra.git".into())
        );
        assert_eq!(
            RepoTarget::parse("git://host.example/repo").unwrap(),
            RepoTarget::Url("git://host.example/repo".into())
        );
    }

    #[test]
    fn scheme_is_lowercased() {
        assert_eq!(
            RepoTarget::parse("SSH://git@host/a.git").unwrap(),
            RepoTarget::Url("ssh://git@host/a.git".into())
        );
    }

    #[test]
    fn empty_and_overlong_targets_are_refused() {
        assert!(RepoTarget::parse("").is_err());
        assert!(RepoTarget::parse("   ").is_err());
        let long = format!("/{}", "a".repeat(MAX_TARGET_LEN));
        let err = RepoTarget::parse(&long).unwrap_err().to_string();
        assert!(err.contains("too long"), "unexpected: {err}");
    }

    #[test]
    fn whitespace_and_quotes_are_refused() {
        for bad in [
            "/var/lib/my repo/infra.git",
            "ssh://git@host/a b.git",
            "ssh://git@host/a'b",
            "ssh://git@host/a\"b",
            "/var/lib/x\n.git",
        ] {
            let err = RepoTarget::parse(bad).unwrap_err().to_string();
            assert!(
                err.contains("unsupported character") || err.contains("whitespace"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn traversal_and_relative_paths_are_refused() {
        assert!(RepoTarget::parse("/var/lib/../etc/passwd").is_err());
        assert!(RepoTarget::parse("/var/lib/./x.git").is_ok()); // `.` collapses
        assert!(RepoTarget::parse("infra.git").is_err());
        assert!(RepoTarget::parse("./infra.git").is_err());
        let err = RepoTarget::parse("/").unwrap_err().to_string();
        assert!(err.contains("name a repository"), "unexpected: {err}");
    }

    #[test]
    fn scp_syntax_gets_a_hint() {
        let err = RepoTarget::parse("git@github.com:org/infra.git")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ssh://"), "unexpected: {err}");
    }

    #[test]
    fn unsupported_schemes_are_refused() {
        for bad in ["ftp://host/x", "ext::sh -c x", "file://otherhost/x"] {
            assert!(RepoTarget::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn credentials_and_query_are_refused() {
        for bad in [
            "https://user:secret@host/x.git",
            "https://ghp_token@github.com/o/r.git",
            "ssh://git:pass@host/x.git",
            "ssh://git@host/x.git?token=1",
            "ssh://git@host/x.git#frag",
        ] {
            let err = RepoTarget::parse(bad).unwrap_err().to_string();
            assert!(!err.is_empty(), "accepted {bad:?}");
        }
    }

    #[test]
    fn ssh_username_is_not_a_credential() {
        // `git@` is the SSH account name (LocalBare's own URL shape).
        assert!(RepoTarget::parse("ssh://git@10.0.0.5/var/lib/amiterra/git/infra.git").is_ok());
    }

    #[test]
    fn missing_host_and_bad_port_are_refused() {
        assert!(RepoTarget::parse("ssh:///path/x.git").is_err());
        assert!(RepoTarget::parse("ssh://host:99999/x.git").is_err());
        assert!(RepoTarget::parse("ssh://host:abc/x.git").is_err());
        assert!(RepoTarget::parse("ssh://[::1]/x.git").is_ok());
        assert!(RepoTarget::parse("ssh://-bad/x").is_err());
    }

    #[test]
    fn serde_roundtrips_as_string() {
        let t = RepoTarget::parse("ssh://git@host/a.git").unwrap();
        let y = serde_yaml::to_string(&t).unwrap();
        assert_eq!(y.trim(), "ssh://git@host/a.git");
        let back: RepoTarget = serde_yaml::from_str(&y).unwrap();
        assert_eq!(back, t);

        let p = RepoTarget::default_local();
        let y = serde_yaml::to_string(&p).unwrap();
        let back: RepoTarget = serde_yaml::from_str(&y).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn default_local_is_the_localbare_path() {
        assert_eq!(
            RepoTarget::default_local(),
            RepoTarget::Path(PathBuf::from(super::super::local_bare::REPO_PATH))
        );
    }
}
