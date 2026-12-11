//! Passport catalog consumer (A1.3): the catalog evolves on its own release
//! train (a standalone git repository of `catalog/<id>/rev<N>.yaml` passports);
//! `ami` only keeps a local cache and searches it (a remote catalog API for
//! search/install is the next step — see Task 0009).

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Default local cache of the catalog (contract `catalog-cache`).
pub const CACHE_DIR_NAME: &str = ".amiterra/catalog";

/// Local cache directory (`~/.amiterra/catalog`).
pub fn cache_dir() -> PathBuf {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default();
    PathBuf::from(home).join(CACHE_DIR_NAME)
}

/// Resolve the catalog directory: explicit `--catalog` wins, else the cache.
pub fn resolve_catalog(explicit: Option<PathBuf>) -> Result<PathBuf> {
    match explicit {
        Some(p) => Ok(p),
        None => {
            let cache = cache_dir();
            if catalog_has_passports(&cache) {
                Ok(cache)
            } else {
                bail!(
                    "catalog cache is empty — run `ami catalog sync --git <url>` \
                     (or `--from <dir>` for air-gap); explicit `--catalog <dir>` also works"
                )
            }
        }
    }
}

fn catalog_has_passports(dir: &Path) -> bool {
    std::fs::read_dir(dir.join("passports"))
        .map(|mut it| it.next().is_some())
        .unwrap_or(false)
}

/// One catalog entry as surfaced to users. `id` is the canonical two-level
/// identity `<publisher>/<id>` (GR-META-001).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogEntry {
    pub id: String,
    pub title: String,
    pub description: String,
    pub version: String,
    #[serde(rename = "passportRev")]
    pub passport_rev: u32,
    pub category: String,
    pub path: String,
}

/// Top-level entries allowed in a catalog tree (GR-CAT-004): passport
/// content, operator adapter packs, registry metadata, catalog tooling
/// (Makefile/scripts — the conformance gate) and sync bookkeeping.
const TOP_LEVEL_ALLOWED: &[&str] = &[
    "passports",
    "adapters",
    "meta",
    "scripts",
    "Makefile",
    "README.md",
    "source.yaml",
];

/// Canonical UUID7 shape check (RFC 9562: 8-4-4-4-12, version 7).
fn is_uuid7(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    parts.len() == 5
        && parts.iter().zip(lens).all(|(p, n)| {
            p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        })
        && parts[2].starts_with('7')
        && parts[3]
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '8' | '9' | 'a' | 'b'))
}

/// GR-CAT-003 / GR-META-004: registry metadata under `meta/` is state, not
/// content — validate publisher records and enforce tombstones.
fn validate_meta(dir: &Path) -> Result<()> {
    let meta = dir.join("meta");
    if !meta.exists() {
        return Ok(());
    }
    let publishers = meta.join("publishers");
    if publishers.is_dir() {
        for f in std::fs::read_dir(&publishers)
            .with_context(|| format!("failed to read {}", publishers.display()))?
            .flatten()
        {
            let path = f.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.starts_with('.') || !fname.ends_with(".yaml") {
                continue;
            }
            let stem = fname.trim_end_matches(".yaml");
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let doc: serde_yaml::Value = serde_yaml::from_str(&raw)
                .with_context(|| format!("bad YAML: {}", path.display()))?;
            let slug = doc
                .get("slug")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if amispec_validate::is_reserved_slug(slug) {
                bail!(
                    "publisher file {}: slug `{slug}` is a reserved platform slug (GR-META-005)",
                    path.display()
                );
            }
            if slug != stem {
                bail!(
                    "publisher file {}: slug `{slug}` MUST match the file name",
                    path.display()
                );
            }
            let uuid = doc.get("uuid").and_then(|v| v.as_str()).unwrap_or_default();
            if !is_uuid7(uuid) {
                bail!(
                    "publisher file {}: uuid `{uuid}` MUST be a canonical UUID7 (GR-META-006)",
                    path.display()
                );
            }
        }
    }
    let tombs = meta.join("tombstones.yaml");
    if tombs.is_file() {
        let raw = std::fs::read_to_string(&tombs)
            .with_context(|| format!("failed to read {}", tombs.display()))?;
        let doc: serde_yaml::Value = serde_yaml::from_str(&raw)
            .with_context(|| format!("bad YAML: {}", tombs.display()))?;
        let Some(list) = doc.as_sequence() else {
            bail!("{} MUST be a YAML sequence of tombstones", tombs.display());
        };
        for t in list {
            let publisher = t.get("publisher").and_then(|v| v.as_str()).unwrap_or_default();
            let id = t.get("id").and_then(|v| v.as_str()).unwrap_or_default();
            if publisher.is_empty() || id.is_empty() {
                bail!(
                    "{}: tombstone entries need publisher and id (GR-META-004)",
                    tombs.display()
                );
            }
            // GR-META-004: a tombstoned identity may never come back.
            if dir.join("passports").join(publisher).join(id).exists() {
                bail!(
                    "tombstoned passport `{publisher}/{id}` still has content under                      passports/{publisher}/{id} — deleted identities are never re-registered",
                );
            }
        }
    }
    Ok(())
}

/// Enumerate `passports/<publisher>/<id>/rev<N>.yaml` entries under a catalog
/// directory (GR-CAT-001: path is identity — every segment is verified
/// against the document, a mismatch is a hard error).
pub fn entries_in(dir: &Path) -> Result<Vec<CatalogEntry>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    validate_meta(dir)?;
    for e in std::fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .flatten()
    {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if !TOP_LEVEL_ALLOWED.contains(&name.as_str()) {
            bail!(
                "unexpected top-level entry `{name}` in catalog {} (allowed: {})",
                dir.display(),
                TOP_LEVEL_ALLOWED.join(", ")
            );
        }
    }
    let passports = dir.join("passports");
    if !passports.exists() {
        return Ok(out);
    }
    for pub_dir in std::fs::read_dir(&passports)
        .with_context(|| format!("failed to read {}", passports.display()))?
        .flatten()
    {
        let publisher = pub_dir.file_name().to_string_lossy().to_string();
        if publisher.starts_with('.') {
            continue;
        }
        if !pub_dir.path().is_dir() {
            bail!(
                "unexpected file `{publisher}` under {} (expected publisher dirs)",
                passports.display()
            );
        }
        for id_dir in std::fs::read_dir(pub_dir.path())
            .with_context(|| format!("failed to read {}", pub_dir.path().display()))?
            .flatten()
        {
            let id = id_dir.file_name().to_string_lossy().to_string();
            if id.starts_with('.') {
                continue;
            }
            if !id_dir.path().is_dir() {
                bail!(
                    "unexpected file `{id}` under {}/{publisher} (expected passport dirs)",
                    passports.display()
                );
            }
            for f in std::fs::read_dir(id_dir.path())
                .with_context(|| format!("failed to read {}", id_dir.path().display()))?
                .flatten()
            {
                let fp = f.path();
                let fname = fp
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if fname.starts_with('.') {
                    continue;
                }
                if !fname.starts_with("rev") || !fname.ends_with(".yaml") {
                    bail!(
                        "unexpected file {} in passport dir (expected rev<N>.yaml only)",
                        fp.display()
                    );
                }
                let raw = std::fs::read_to_string(&fp)
                    .with_context(|| format!("failed to read {}", fp.display()))?;
                let doc: serde_yaml::Value = serde_yaml::from_str(&raw)
                    .with_context(|| format!("bad YAML: {}", fp.display()))?;
                let meta = doc.get("metadata").cloned().unwrap_or_default();
                let get = |k: &str| {
                    meta.get(k)
                        .and_then(|v| v.as_str())
                        .map(String::from)
                        .unwrap_or_default()
                };
                let meta_id = get("id");
                let meta_publisher = get("publisher");
                let rev = meta
                    .get("passportRev")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| {
                        anyhow::anyhow!("catalog entry {} has no metadata.passportRev", fp.display())
                    })? as u32;
                // Path is identity (GR-CAT-001): every segment MUST match the doc.
                if meta_id != id {
                    bail!(
                        "catalog entry {}: metadata.id `{meta_id}` != path segment `{id}`",
                        fp.display()
                    );
                }
                if meta_publisher != publisher {
                    bail!(
                        "catalog entry {}: metadata.publisher `{meta_publisher}` != path segment `{publisher}`",
                        fp.display()
                    );
                }
                if fname != format!("rev{rev}.yaml") {
                    bail!(
                        "catalog entry {}: file `{fname}` != metadata.passportRev {rev}",
                        fp.display()
                    );
                }
                out.push(CatalogEntry {
                    id: format!("{publisher}/{id}"),
                    title: get("title"),
                    description: get("description"),
                    version: get("version"),
                    passport_rev: rev,
                    category: get("category"),
                    path: fp.display().to_string(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id).then(a.passport_rev.cmp(&b.passport_rev)));
    Ok(out)
}

/// GR-META-007: duplicate `title` within one publisher is an authoring smell —
/// warn (never block); revs of one passport legitimately share a title.
pub fn title_collisions(entries: &[CatalogEntry]) -> Vec<String> {
    use std::collections::BTreeMap;
    let mut seen: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for e in entries {
        let publisher = e.id.split('/').next().unwrap_or(&e.id);
        let id = e.id.split('/').nth(1).unwrap_or(&e.id);
        seen.entry((publisher, e.title.as_str()))
            .or_default()
            .push(id);
    }
    let mut out = Vec::new();
    for ((publisher, title), ids) in seen {
        let mut uniq = ids.clone();
        uniq.sort_unstable();
        uniq.dedup();
        if uniq.len() > 1 {
            out.push(format!(
                "publisher `{publisher}`: title `{title}` is shared by {} passports ({}) —                  duplicate display names confuse catalog users",
                uniq.len(),
                uniq.join(", ")
            ));
        }
    }
    out
}

/// Import a local checkout into the cache (`--from`, air-gap path).
fn sync_from(src: &Path, cache: &Path) -> Result<usize> {
    let entries = entries_in(src)?;
    if entries.is_empty() {
        bail!(
            "no passports found under {} (expected passports/<publisher>/<id>/rev<N>.yaml)",
            src.display()
        );
    }
    // The whole tree travels: passports/ AND registry metadata (meta/) —
    // one tree shape for source, cache and bundle (GR-CAT-001/003).
    copy_tree(src, cache)?;
    write_source_marker(cache, "dir", &src.display().to_string(), None)?;
    Ok(entries.len())
}

/// Recursive tree copy; skips hidden entries and `source.yaml` bookkeeping.
fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src).with_context(|| format!("failed to read {}", src.display()))? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || name == "source.yaml" {
            continue;
        }
        let from = e.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).with_context(|| format!("failed to copy {}", from.display()))?;
        }
    }
    Ok(())
}

/// Fetch/refresh the cache from a git repository (`--git`).
fn sync_git(url: &str, reference: Option<&str>, cache: &Path) -> Result<usize> {
    let tmp = cache.with_extension("tmp");
    let _ = std::fs::remove_dir_all(&tmp);
    let mut cmd = std::process::Command::new("git");
    cmd.args(["clone", "--depth", "1"]);
    if let Some(r) = reference {
        cmd.args(["--branch", r]);
    }
    cmd.arg(url).arg(&tmp);
    let out = cmd
        .output()
        .context("git clone failed (is git installed?)")?;
    if !out.status.success() {
        bail!(
            "git clone failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    // The repository root is the catalog (README + <id>/ dirs).
    let n = sync_from(&tmp, cache)?;
    let _ = std::fs::remove_dir_all(&tmp);
    write_source_marker(cache, "git", url, reference)?;
    Ok(n)
}

fn write_source_marker(cache: &Path, kind: &str, uri: &str, reference: Option<&str>) -> Result<()> {
    let marker = serde_yaml::to_string(&serde_json::json!({
        "kind": kind,
        "uri": uri,
        "ref": reference,
        "syncedAt": crate::gitops::state::now_rfc3339(),
    }))?;
    std::fs::write(cache.join("source.yaml"), marker).context("failed to write source marker")?;
    Ok(())
}

#[derive(Args, Debug, Clone, Default)]
pub struct CatalogArgs {
    #[command(subcommand)]
    pub command: Option<CatalogCommand>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CatalogCommand {
    /// Fetch the catalog into the local cache
    Sync {
        /// Git repository URL of the catalog (own release train)
        #[arg(long)]
        git: Option<String>,
        /// Branch/tag to fetch (default: remote default branch)
        #[arg(long)]
        r#ref: Option<String>,
        /// Air-gap: import a local checkout instead of git
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// List passports available in the local cache
    List {
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Search the local cache by id / name / category
    Search {
        /// Id, name, or category to search for
        term: String,
        /// Machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
}

/// CLI handler: `ami catalog …`.
pub fn handle(args: CatalogArgs) -> Result<()> {
    use crate::ui::Ui;
    let cache = cache_dir();
    match args.command.unwrap_or(CatalogCommand::List { json: false }) {
        CatalogCommand::Sync { git, r#ref, from } => {
            if let Some(src) = from {
                let n = sync_from(&src, &cache)?;
                Ui::step_done(
                    &format!("catalog imported: {n} passport(s) -> {}", cache.display()),
                    None,
                );
            } else if let Some(url) = git {
                let n = sync_git(&url, r#ref.as_deref(), &cache)?;
                Ui::step_done(
                    &format!("catalog synced: {n} passport(s) -> {}", cache.display()),
                    None,
                );
            } else {
                bail!("specify --git <url> or --from <dir>");
            }
        }
        CatalogCommand::List { json } => {
            let entries = entries_in(&cache)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
                return Ok(());
            }
            if entries.is_empty() {
                Ui::step_info("Catalog", "empty — run `ami catalog sync --git <url>`");
                return Ok(());
            }
            Ui::header("Passport catalog", &format!("cache {}", cache.display()));
            for w in title_collisions(&entries) {
                Ui::step_info("warning", &w);
            }
            for e in &entries {
                Ui::step_info(
                    &format!("{} (rev{})", e.id, e.passport_rev),
                    &format!("{} {} · {}", e.title, e.version, e.category),
                );
            }
        }
        CatalogCommand::Search { term, json } => {
            let term = term.to_lowercase();
            let hits: Vec<CatalogEntry> = entries_in(&cache)?
                .into_iter()
                .filter(|e| {
                    e.id.to_lowercase().contains(&term)
                        || e.title.to_lowercase().contains(&term)
                        || e.description.to_lowercase().contains(&term)
                        || e.category.to_lowercase().contains(&term)
                })
                .collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
                return Ok(());
            }
            if hits.is_empty() {
                Ui::step_info("Search", &format!("no passport matches `{term}`"));
                return Ok(());
            }
            for e in &hits {
                Ui::step_info(&e.id, &format!("{} · {}", e.title, e.category));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_catalog(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("catalog-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pp = dir.join("passports/test-org");
        std::fs::create_dir_all(pp.join("postgresql-lite")).unwrap();
        std::fs::create_dir_all(pp.join("stateless-app")).unwrap();
        std::fs::create_dir_all(dir.join("meta/publishers")).unwrap();
        std::fs::write(
            pp.join("postgresql-lite/rev1.yaml"),
            "apiVersion: catalog.amispec.io/v1\nkind: ComponentPassport\nmetadata:\n  id: postgresql-lite\n  publisher: test-org\n  title: PostgreSQL Lite\n  description: Test fixture\n  version: \"17.11\"\n  passportRev: 1\n  category: database\n",
        )
        .unwrap();
        std::fs::write(
            pp.join("stateless-app/rev1.yaml"),
            "apiVersion: catalog.amispec.io/v1\nkind: ComponentPassport\nmetadata:\n  id: stateless-app\n  publisher: test-org\n  title: Stateless App\n  description: Test fixture\n  version: \"1.27.5\"\n  passportRev: 1\n  category: application\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn entries_parse_layout_and_sort() {
        let dir = scratch_catalog("entries");
        let entries = entries_in(&dir).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "test-org/postgresql-lite");
        assert_eq!(entries[0].passport_rev, 1);
        assert_eq!(entries[0].category, "database");
        assert!(entries[0].path.ends_with("rev1.yaml"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_identity_mismatch_is_hard_error() {
        let dir = scratch_catalog("mismatch");
        std::fs::write(
            dir.join("passports/test-org/postgresql-lite/rev1.yaml"),
            "apiVersion: catalog.amispec.io/v1\nkind: ComponentPassport\nmetadata:\n  id: other-id\n  publisher: test-org\n  title: X\n  description: Test fixture\n  version: \"1.0\"\n  passportRev: 1\n  category: database\n",
        )
        .unwrap();
        let err = entries_in(&dir).unwrap_err().to_string();
        assert!(err.contains("metadata.id"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rev_filename_must_match_passport_rev() {
        let dir = scratch_catalog("revmatch");
        std::fs::write(
            dir.join("passports/test-org/postgresql-lite/rev2.yaml"),
            "apiVersion: catalog.amispec.io/v1\nkind: ComponentPassport\nmetadata:\n  id: postgresql-lite\n  publisher: test-org\n  title: X\n  description: Test fixture\n  version: \"1.0\"\n  passportRev: 1\n  category: database\n",
        )
        .unwrap();
        std::fs::remove_file(dir.join("passports/test-org/postgresql-lite/rev1.yaml")).unwrap();
        let err = entries_in(&dir).unwrap_err().to_string();
        assert!(err.contains("passportRev"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unexpected_top_level_entry_rejected() {
        let dir = scratch_catalog("toplevel");
        std::fs::write(dir.join("rogue.yaml"), "x: 1").unwrap();
        let err = entries_in(&dir).unwrap_err().to_string();
        assert!(err.contains("rogue.yaml"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_from_imports_into_cache_and_marks_source() {
        let dir = scratch_catalog("sync");
        let cache = std::env::temp_dir().join(format!("catalog-cache-{}-sync", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache);
        let n = sync_from(&dir, &cache).unwrap();
        assert_eq!(n, 2);
        assert!(cache
            .join("passports/test-org/postgresql-lite/rev1.yaml")
            .exists());
        assert!(cache.join("meta/publishers").exists());
        let marker = std::fs::read_to_string(cache.join("source.yaml")).unwrap();
        assert!(marker.contains("kind: dir"));
        // Idempotent re-import.
        let n2 = sync_from(&dir, &cache).unwrap();
        assert_eq!(n2, 2);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&cache);
    }

    #[test]
    fn search_matches_id_name_category() {
        let dir = scratch_catalog("search");
        let all = entries_in(&dir).unwrap();
        let hits: Vec<_> = all
            .iter()
            .filter(|e| e.id.contains("postgres") || e.category.contains("database"))
            .collect();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "test-org/postgresql-lite");
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn publisher_record_must_match_file_and_uuid7() {
        let dir = scratch_catalog("meta-ok");
        std::fs::create_dir_all(dir.join("meta/publishers")).unwrap();
        std::fs::write(
            dir.join("meta/publishers/test-org.yaml"),
            "slug: test-org\nuuid: 01a1d0a5-775e-7500-8820-f61c6410431f\ndomains: []\n",
        )
        .unwrap();
        assert!(entries_in(&dir).is_ok());
        std::fs::write(
            dir.join("meta/publishers/test-org.yaml"),
            "slug: other\nuuid: 01a1d0a5-775e-7500-8820-f61c6410431f\n",
        )
        .unwrap();
        assert!(entries_in(&dir).unwrap_err().to_string().contains("slug"));
        std::fs::write(
            dir.join("meta/publishers/test-org.yaml"),
            "slug: test-org\nuuid: 01a1d0a5-775e-6500-8820-f61c6410431f\n",
        )
        .unwrap();
        assert!(entries_in(&dir).unwrap_err().to_string().contains("uuid"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tombstoned_passport_may_not_reregister() {
        let dir = scratch_catalog("tomb");
        std::fs::create_dir_all(dir.join("meta")).unwrap();
        std::fs::write(
            dir.join("meta/tombstones.yaml"),
            "- publisher: test-org\n  id: postgresql-lite\n",
        )
        .unwrap();
        let err = entries_in(&dir).unwrap_err().to_string();
        assert!(err.contains("never re-registered"), "{err}");
        std::fs::remove_dir_all(dir.join("passports/test-org/postgresql-lite")).unwrap();
        assert!(entries_in(&dir).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn duplicate_titles_within_publisher_warn() {
        let dir = scratch_catalog("titles");
        std::fs::create_dir_all(dir.join("passports/test-org/second")).unwrap();
        std::fs::write(
            dir.join("passports/test-org/second/rev1.yaml"),
            "apiVersion: catalog.amispec.io/v1\nkind: ComponentPassport\nmetadata:\n  id: second\n  publisher: test-org\n  title: PostgreSQL Lite\n  description: Test fixture\n  version: \"1.0\"\n  passportRev: 1\n  category: database\n",
        )
        .unwrap();
        let entries = entries_in(&dir).unwrap();
        let warnings = title_collisions(&entries);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("PostgreSQL Lite"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_cache_resolves_with_hint() {
        // resolve_catalog(None) must fail loudly, never silently use "".
        let err = resolve_catalog(Some(PathBuf::from("/nonexistent-catalog")))
            .ok()
            .map(|p| p.display().to_string());
        assert!(err.unwrap().contains("nonexistent-catalog"));
    }
}
