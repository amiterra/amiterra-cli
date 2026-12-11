//! `amiterra-release` — maintainer/CI release tooling (NOT shipped to customers).
//!
//! Design Doc 0036 `[[gha-signing]]` / groundworks: keygen and signing are kept
//! out of the `amiterra` client binary (attack surface, least privilege) while
//! sharing the same verification core (`amiterra::release`) so CI gates and
//! `ami update` cannot drift.
//!
//! Never log or write private keys outside the explicit `--out` / `--key-dir`
//! path. Private key material is 0600 and must be moved to a vault — not git.

use amiterra::release::keyset::{VendorKeyset, KEYSET_SCHEMA};
use amiterra::release::manifest::{
    parse_manifest, CryptoProfile, ReleaseFile, ReleaseManifest, ReleaseTarget, SignatureBundle,
    SignatureEntry, MANIFEST_SCHEMA, SIG_SCHEMA,
};
use amiterra::release::verify::{sha256_hex, verify_release_dir};
use amiterra::release::update::signed_field;
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use std::path::{Path, PathBuf};

fn main() -> Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = parse(&argv)?;
    handle(args)
}

#[derive(Debug, Clone)]
enum Cmd {
    Help,
    Keygen {
        out_dir: PathBuf,
        keyset_id: String,
        n_keys: u32,
        threshold: u32,
    },
    Sign {
        dir: PathBuf,
        key_dir: PathBuf,
        key_dirs: Vec<PathBuf>,
    },
    SignFile {
        file: PathBuf,
        key_dir: PathBuf,
        key_dirs: Vec<PathBuf>,
    },
    Verify {
        dir: PathBuf,
        keyset: Option<PathBuf>,
    },
    Manifest {
        dir: PathBuf,
        version: String,
        channel: String,
        prev: Option<String>,
    },
}

fn parse(argv: &[String]) -> Result<Cmd> {
    if argv.is_empty() {
        return Ok(Cmd::Help);
    }
    let cmd = argv[0].as_str();
    let mut key_dir = PathBuf::from(".");
    let mut key_dirs: Vec<PathBuf> = Vec::new();
    let mut n_keys: u32 = 3;
    let mut threshold: u32 = 2;
    let mut dir = PathBuf::from(".");
    let mut out_dir = PathBuf::from("./keys-out");
    let mut keyset_id = "amiterra-release-2026".to_string();
    let mut version = String::new();
    let mut channel = "stable".to_string();
    let mut prev: Option<String> = None;
    let mut keyset: Option<PathBuf> = None;
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--out" => {
                i += 1;
                out_dir = PathBuf::from(argv.get(i).context("--out")?);
            }
            "--dir" => {
                i += 1;
                dir = PathBuf::from(argv.get(i).context("--dir")?);
            }
            "--key-dir" => {
                i += 1;
                key_dir = PathBuf::from(argv.get(i).context("--key-dir")?);
                key_dirs.push(key_dir.clone());
            }
            "--n" => {
                i += 1;
                n_keys = argv.get(i).context("--n")?.parse().context("--n")?;
            }
            "--threshold" => {
                i += 1;
                threshold = argv
                    .get(i)
                    .context("--threshold")?
                    .parse()
                    .context("--threshold")?;
            }
            "--keyset-id" => {
                i += 1;
                keyset_id = argv.get(i).context("--keyset-id")?.clone();
            }
            "--keyset" => {
                i += 1;
                keyset = Some(PathBuf::from(argv.get(i).context("--keyset")?));
            }
            "--version" => {
                i += 1;
                version = argv.get(i).context("--version")?.clone();
            }
            "--channel" => {
                i += 1;
                channel = argv.get(i).context("--channel")?.clone();
            }
            "--prev" => {
                i += 1;
                prev = Some(argv.get(i).context("--prev")?.clone());
            }
            other => bail!("unknown flag {other}"),
        }
        i += 1;
    }
    Ok(match cmd {
        "keygen" => Cmd::Keygen {
            out_dir,
            keyset_id,
            n_keys,
            threshold,
        },
        "sign" => Cmd::Sign {
            dir,
            key_dir,
            key_dirs,
        },
        "sign-file" => Cmd::SignFile { file: dir, key_dir, key_dirs },
        "verify" => Cmd::Verify { dir, keyset },
        "manifest" => {
            if version.is_empty() {
                bail!("manifest requires --version");
            }
            Cmd::Manifest {
                dir,
                version,
                channel,
                prev,
            }
        }
        "help" | "--help" | "-h" => Cmd::Help,
        other => bail!("unknown command {other}"),
    })
}

fn handle(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Help => {
            print!(
                "amiterra-release — supply-chain tooling (CI/maintainers)\n\
                 \n\
                 commands:\n\
                 \n  keygen --out <dir> [--keyset-id <id>]\n\
                 \n  manifest --dir <out/release/ver> --version vX.Y.Z [--channel stable] [--prev vX]\n\
                 \n  sign --dir <dir> --key-dir <keygen-out>\n\
                 \n  sign-file --dir <file> --key-dir <keygen-out>\n\
                 \n  verify --dir <dir> [--keyset <vendor_keys.json>]\n\
                 \nPrivate keys stay in <keygen-out>/ed25519.sec (0600). Never commit.\n"
            );
            Ok(())
        }
        Cmd::Keygen {
            out_dir,
            keyset_id,
            n_keys,
            threshold,
        } => keygen(&out_dir, &keyset_id, n_keys, threshold),
        Cmd::Sign {
            dir,
            key_dir,
            key_dirs,
        } => {
            let dirs = if key_dirs.is_empty() {
                vec![key_dir]
            } else {
                key_dirs
            };
            sign_dir(&dir, &dirs)
        }
        Cmd::SignFile {
            file,
            key_dir,
            key_dirs,
        } => {
            let dirs = if key_dirs.is_empty() {
                vec![key_dir]
            } else {
                key_dirs
            };
            sign_one(&file, &dirs)
        }
        Cmd::Verify { dir, keyset } => verify_cmd(&dir, keyset.as_deref()),
        Cmd::Manifest {
            dir,
            version,
            channel,
            prev,
        } => write_manifest(&dir, &version, &channel, prev.as_deref()),
    }
}

fn keygen(out_dir: &Path, keyset_id: &str, n_keys: u32, threshold: u32) -> Result<()> {
    use amiterra::release::keyset::{KeyStatus, VendorKey};
    use amiterra::release::signing::{generate_ml_dsa65, SigningMaterial};
    use amiterra::release::verify::{ALG_ED25519, ALG_ML_DSA_65};

    if !(1..=n_keys).contains(&threshold) {
        bail!("threshold must satisfy 1 <= threshold <= n_keys (got {threshold}/{n_keys})");
    }
    std::fs::create_dir_all(out_dir)?;
    let mut keys = Vec::new();

    for i in 1..=n_keys {
        let dir = out_dir.join(format!("key{i}"));
        std::fs::create_dir_all(&dir)?;

        // Ed25519
        let seed = random_32();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk_b64 = base64::engine::general_purpose::STANDARD
            .encode(sk.verifying_key().to_bytes());
        let e_id = format!(
            "{}:{}",
            ALG_ED25519,
            &sha256_hex(&sk.verifying_key().to_bytes())[..16]
        );
        std::fs::write(dir.join("ed25519.pub"), format!("{pk_b64}\n"))?;
        let e_sec = dir.join("ed25519.sec");
        std::fs::write(&e_sec, base64::engine::general_purpose::STANDARD.encode(seed))?;
        set_mode(&e_sec, 0o600)?;
        keys.push(VendorKey {
            key_id: e_id.clone(),
            alg: ALG_ED25519.into(),
            pubkey: pk_b64,
            status: KeyStatus::Active,
            not_before: None,
            not_after: None,
        });

        // ML-DSA-65 (dual-alg AND)
        let (mat, m_seed) = generate_ml_dsa65()?;
        let m_id = mat.key_id();
        let m_pub = mat.public_b64();
        let m_sec = dir.join("ml-dsa-65.sec");
        std::fs::write(
            &m_sec,
            base64::engine::general_purpose::STANDARD.encode(&m_seed),
        )?;
        set_mode(&m_sec, 0o600)?;
        let _ = matches!(&mat, SigningMaterial::MlDsa65(_));
        keys.push(VendorKey {
            key_id: m_id,
            alg: ALG_ML_DSA_65.into(),
            pubkey: m_pub,
            status: KeyStatus::Active,
            not_before: None,
            not_after: None,
        });
    }

    let mut th = std::collections::BTreeMap::new();
    th.insert(ALG_ED25519.to_string(), threshold);
    th.insert(ALG_ML_DSA_65.to_string(), threshold);
    let ks = VendorKeyset {
        schema: KEYSET_SCHEMA.into(),
        keyset_id: keyset_id.to_string(),
        threshold_policy: th,
        keys,
    };
    std::fs::write(out_dir.join("vendor_keys.json"), serde_json::to_string_pretty(&ks)?)?;
    println!("keyset id : {keyset_id}");
    println!("policy    : threshold {threshold}-of-{n_keys} per alg (ed25519 AND ml-dsa-65)");
    println!("public    : {}", out_dir.join("vendor_keys.json").display());
    println!("secrets   : {}/keyN/ed25519.sec, ml-dsa-65.sec (0600, vault only)", out_dir.display());
    println!("ceremony  : distribute keyN/ into independent stores (e.g. 2 secrets + 1 offline)");
    Ok(())
}

fn write_manifest(dir: &Path, version: &str, channel: &str, prev: Option<&str>) -> Result<()> {
    let mut artifacts = vec![];
    let mut files = vec![];
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    for p in entries {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if name == "release-manifest.json" || name.ends_with(".sig") || name == "build-info.json" {
            continue;
        }
        let bytes = std::fs::read(&p)?;
        let digest = sha256_hex(&bytes);
        if name.starts_with("amiterra-cli-") {
            let rest = name.trim_start_matches("amiterra-cli-");
            let (os, arch) = rest.split_once('-').unwrap_or(("unknown", "unknown"));
            artifacts.push(ReleaseTarget {
                name: name.clone(),
                os: os.to_string(),
                arch: arch.to_string(),
                size: bytes.len() as u64,
                digest_sha256: digest,
            });
        } else {
            files.push(ReleaseFile {
                name: name.clone(),
                digest_sha256: digest,
            });
        }
    }
    if artifacts.is_empty() {
        bail!("no amiterra-cli-* artifacts in {}", dir.display());
    }
    let manifest = ReleaseManifest {
        schema: MANIFEST_SCHEMA.into(),
        product: "amiterra-cli".into(),
        version: version.to_string(),
        channel: channel.to_string(),
        released_at: now_rfc3339(),
        crypto: CryptoProfile::hybrid(),
        min_cli_config_schema: Some("0.1.0".into()),
        artifacts,
        files,
        prev_version: prev.map(str::to_string),
        yanked: false,
        expires_at_utc: None,
        sequence: None,
    };
    let path = dir.join("release-manifest.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest)?)?;
    println!("wrote {}", path.display());
    Ok(())
}

/// Load every signing key found under `key_dir` (single key or keyN/ layout).
fn load_all_keys(key_dir: &Path) -> Result<Vec<amiterra::release::signing::SigningMaterial>> {
    use amiterra::release::signing::{load_ed25519_sec, load_ml_dsa_sec};
    let mut out = Vec::new();
    // Direct files in key_dir (single-key ceremony dir)
    let e = key_dir.join("ed25519.sec");
    if e.exists() {
        out.push(load_ed25519_sec(&e)?);
    }
    let m = key_dir.join("ml-dsa-65.sec");
    if m.exists() {
        out.push(load_ml_dsa_sec(&m)?);
    }
    // keyN/ subdirectories (threshold layout)
    if let Ok(rd) = std::fs::read_dir(key_dir) {
        let mut sub: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        sub.sort();
        for d in sub {
            let e = d.join("ed25519.sec");
            if e.exists() {
                out.push(load_ed25519_sec(&e)?);
            }
            let m = d.join("ml-dsa-65.sec");
            if m.exists() {
                out.push(load_ml_dsa_sec(&m)?);
            }
        }
    }
    if out.is_empty() {
        bail!(
            "no signing keys under {} (need ed25519.sec / ml-dsa-65.sec)",
            key_dir.display()
        );
    }
    Ok(out)
}

/// Merge signatures from one or more key directories into a bundle over `bytes`.
fn collect_signatures(
    key_dirs: &[PathBuf],
    keyset_id: &str,
    bytes: &[u8],
) -> Result<Vec<SignatureEntry>> {
    use amiterra::release::signing::SigningMaterial;
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dir in key_dirs {
        for mat in load_all_keys(dir)? {
            let id = mat.key_id();
            if !seen.insert(id.clone()) {
                continue;
            }
            let _ = matches!(&mat, SigningMaterial::Ed25519(_));
            entries.push(mat.sign_entry(bytes)?);
        }
    }
    if entries.is_empty() {
        bail!("no signatures produced for keyset {keyset_id}");
    }
    Ok(entries)
}

fn sign_one(file: &Path, key_dirs: &[PathBuf]) -> Result<()> {
    let keyset_id = keyset_id_from_dir(&key_dirs[0])?;
    let bytes = std::fs::read(file)?;
    let signatures = collect_signatures(key_dirs, &keyset_id, &bytes)?;
    let bundle = SignatureBundle {
        schema: SIG_SCHEMA.into(),
        signed: signed_field(&bytes),
        keyset_id,
        signatures,
    };
    let mut sig_path = file.as_os_str().to_os_string();
    sig_path.push(".sig");
    std::fs::write(PathBuf::from(sig_path), serde_json::to_vec_pretty(&bundle)?)?;
    println!(
        "signed {} ({} signatures)",
        file.display(),
        bundle.signatures.len()
    );
    Ok(())
}

fn sign_dir(dir: &Path, key_dirs: &[PathBuf]) -> Result<()> {
    let manifest_path = dir.join("release-manifest.json");
    let mbytes = std::fs::read(&manifest_path)?;
    parse_manifest(&mbytes).map_err(anyhow::Error::msg)?;
    sign_one(&manifest_path, key_dirs)?;
    let sums = dir.join("SHA256SUMS");
    if sums.exists() {
        sign_one(&sums, key_dirs)?;
    }
    println!("signed release in {}", dir.display());
    Ok(())
}

/// Prefer vendor_keys.json keyset id; fall back to fixed id.
fn keyset_id_from_dir(key_dir: &Path) -> Result<String> {
    for cand in [
        key_dir.join("vendor_keys.json"),
        key_dir.join("../vendor_keys.json"),
    ] {
        if let Ok(s) = std::fs::read_to_string(&cand) {
            if let Ok(ks) = VendorKeyset::from_json(&s) {
                return Ok(ks.keyset_id);
            }
        }
    }
    Ok("amiterra-release-2026".to_string())
}

fn verify_cmd(dir: &Path, keyset_path: Option<&Path>) -> Result<()> {
    let ks = match keyset_path {
        Some(p) => VendorKeyset::from_json(&std::fs::read_to_string(p)?).map_err(anyhow::Error::msg)?,
        None => VendorKeyset::embedded().map_err(anyhow::Error::msg)?,
    };
    let m = verify_release_dir(&ks, dir).map_err(|e| anyhow::anyhow!("{e}"))?;
    println!(
        "OK {} channel={} artifacts={}",
        m.version,
        m.channel,
        m.artifacts.len()
    );
    Ok(())
}

fn random_32() -> [u8; 32] {
    use std::io::Read;
    let mut b = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    } else {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        b[..8].copy_from_slice(&d.as_nanos().to_le_bytes()[..8]);
    }
    b
}

fn set_mode(p: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(p)?.permissions();
    perm.set_mode(mode);
    std::fs::set_permissions(p, perm)?;
    Ok(())
}

fn now_rfc3339() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("unix:{}", d.as_secs())
}
