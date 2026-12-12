//! Release transparency log (TD 0012 item 3).
//!
//! Every release the host *accepts* is appended to a local, hash-chained,
//! append-only log. The chain makes after-the-fact tampering evident: each
//! entry commits to the previous entry's hash, so editing history breaks
//! verification. External witnesses/monitors (community or our own) can
//! later compare chains across hosts — the on-disk format is the stable
//! interface.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::release::update::now_utc_ms;

/// One transparency record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransparencyEntry {
    pub version: String,
    pub sequence: Option<u64>,
    pub digest_sha256: String,
    pub recorded_at_utc: u64,
    /// Hash of the previous entry ("genesis" for the first).
    pub prev_hash: String,
    /// `sha256(version|sequence|digest|recorded_at|prev_hash)`.
    pub hash: String,
}

const GENESIS: &str = "genesis";

fn entry_hash(
    version: &str,
    sequence: Option<u64>,
    digest_sha256: &str,
    recorded_at_utc: u64,
    prev_hash: &str,
) -> String {
    let seq = sequence.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
    let material = format!("{version}|{seq}|{digest_sha256}|{recorded_at_utc}|{prev_hash}");
    crate::cluster::pki::hex_sha256(material.as_bytes())
}

/// Append an accepted release to the log (durable: fsync before return).
pub fn record_release(
    path: &Path,
    version: &str,
    sequence: Option<u64>,
    digest_sha256: &str,
) -> Result<TransparencyEntry> {
    let prev_hash = last_hash(path)?.unwrap_or_else(|| GENESIS.to_string());
    let recorded_at_utc = now_utc_ms();
    let entry = TransparencyEntry {
        version: version.to_owned(),
        sequence,
        digest_sha256: digest_sha256.to_owned(),
        recorded_at_utc,
        prev_hash: prev_hash.clone(),
        hash: entry_hash(
            version,
            sequence,
            digest_sha256,
            recorded_at_utc,
            &prev_hash,
        ),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let line = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        entry.version,
        entry
            .sequence
            .map(|s| s.to_string())
            .unwrap_or_else(|| "-".into()),
        entry.digest_sha256,
        entry.recorded_at_utc,
        entry.prev_hash,
        entry.hash
    );
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open transparency log {}", path.display()))?;
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    Ok(entry)
}

/// Verify the whole chain; returns the number of valid entries.
pub fn verify_chain(path: &Path) -> Result<usize> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let mut prev_hash = GENESIS.to_string();
    let mut count = 0usize;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 6 {
            bail!("malformed transparency entry: {line}");
        }
        let [version, seq, digest, at, prev, hash] = fields[..] else {
            unreachable!()
        };
        if prev != prev_hash {
            bail!("transparency chain broken at {version}: prev hash mismatch");
        }
        let sequence = match seq {
            "-" => None,
            s => Some(s.parse::<u64>().context("bad sequence in log")?),
        };
        let at: u64 = at.parse().context("bad timestamp in log")?;
        let expected = entry_hash(version, sequence, digest, at, &prev_hash);
        if expected != hash {
            bail!("transparency entry {version} hash mismatch (tampered)");
        }
        prev_hash = hash.to_string();
        count += 1;
    }
    Ok(count)
}

fn last_hash(path: &Path) -> Result<Option<String>> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    Ok(raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .last()
        .and_then(|l| l.split('\t').nth(5))
        .map(|h| h.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transparency.log");
        assert_eq!(verify_chain(&path).unwrap(), 0);

        record_release(&path, "v0.1.0", Some(1), "aaa").unwrap();
        record_release(&path, "v0.2.0", Some(2), "bbb").unwrap();
        assert_eq!(verify_chain(&path).unwrap(), 2);

        // A historical edit must break the chain.
        let raw = fs::read_to_string(&path).unwrap();
        let tampered = raw.replace("aaa", "zzz");
        fs::write(&path, tampered).unwrap();
        assert!(verify_chain(&path).is_err());
    }
}
