//! `amiterra-release` — maintainer/CI release tooling (NOT shipped to customers).
//!
//! Design Doc 0036 `[[gha-signing]]` / groundworks: keygen and signing are kept
//! out of the `amiterra` client binary (attack surface, least privilege) while
//! sharing the same verification core (`amiterra::release`) so CI gates and
//! `ami update` cannot drift.
//!
//! Never log or write private keys outside the explicit `--out` / `--key-dir`
//! path. Private key material is 0600 and must be moved to a vault — not git.

use amiterra::release::keyset::{VendorKey, VendorKeyset, KEYSET_SCHEMA};
use amiterra::release::manifest::{
    parse_manifest, CryptoProfile, ReleaseFile, ReleaseManifest, ReleaseTarget, SignatureBundle,
    SignatureEntry, MANIFEST_SCHEMA, SIG_SCHEMA,
};
use amiterra::release::verify::{sha256_hex, verify_release_dir, ALG_ED25519};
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
    },
    Sign {
        dir: PathBuf,
        key_dir: PathBuf,
    },
    SignFile {
        file: PathBuf,
        key_dir: PathBuf,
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
        "keygen" => Cmd::Keygen { out_dir, keyset_id },
        "sign" => Cmd::Sign { dir, key_dir },
        "sign-file" => Cmd::SignFile { file: dir, key_dir },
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
        Cmd::Keygen { out_dir, keyset_id } => keygen(&out_dir, &keyset_id),
        Cmd::Sign { dir, key_dir } => sign_dir(&dir, &key_dir),
        Cmd::SignFile { file, key_dir } => sign_one(&file, &key_dir),
        Cmd::Verify { dir, keyset } => verify_cmd(&dir, keyset.as_deref()),
        Cmd::Manifest {
            dir,
            version,
            channel,
            prev,
        } => write_manifest(&dir, &version, &channel, prev.as_deref()),
    }
}

fn keygen(out_dir: &Path, keyset_id: &str) -> Result<()> {
    std::fs::create_dir_all(out_dir)?;
    let seed = random_32();
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key();
    let pk_bytes = pk.to_bytes();
    let key_id = format!("{}:{}", ALG_ED25519, &sha256_hex(&pk_bytes)[..16]);

    let pk_b64 = base64::engine::general_purpose::STANDARD.encode(pk_bytes);
    let mut th = std::collections::BTreeMap::new();
    th.insert(ALG_ED25519.to_string(), 1u32);
    let ks = VendorKeyset {
        schema: KEYSET_SCHEMA.into(),
        keyset_id: keyset_id.to_string(),
        threshold_policy: th,
        keys: vec![VendorKey {
            key_id: key_id.clone(),
            alg: ALG_ED25519.into(),
            pubkey: pk_b64.clone(),
            status: amiterra::release::keyset::KeyStatus::Active,
            not_before: None,
            not_after: None,
        }],
    };
    std::fs::write(out_dir.join("vendor_keys.json"), serde_json::to_string_pretty(&ks)?)?;
    std::fs::write(out_dir.join("ed25519.pub"), format!("{pk_b64}\n"))?;
    let sk_path = out_dir.join("ed25519.sec");
    std::fs::write(&sk_path, base64::engine::general_purpose::STANDARD.encode(seed))?;
    set_mode(&sk_path, 0o600)?;
    println!("keyset id : {keyset_id}");
    println!("key id    : {key_id}");
    println!("public    : {}", out_dir.join("vendor_keys.json").display());
    println!(
        "secret    : {}  (0600 — vault only, NEVER git)",
        sk_path.display()
    );
    println!("fingerprint(sha256 pubkey): {}", sha256_hex(&pk_bytes));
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
    };
    let path = dir.join("release-manifest.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&manifest)?)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn load_signing_key(key_dir: &Path) -> Result<(ed25519_dalek::SigningKey, String, String)> {
    let sec_b64 = std::fs::read_to_string(key_dir.join("ed25519.sec"))
        .context("read ed25519.sec (private key is required only in amiterra-release)")?;
    let sec = base64::engine::general_purpose::STANDARD
        .decode(sec_b64.trim())
        .context("decode ed25519.sec")?;
    let sk_bytes: [u8; 32] = sec.as_slice().try_into().context("ed25519.sec must be 32 bytes")?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let pk = sk.verifying_key();
    let key_id = format!("{}:{}", ALG_ED25519, &sha256_hex(&pk.to_bytes())[..16]);
    let keyset = VendorKeyset::from_json(&std::fs::read_to_string(
        key_dir.join("vendor_keys.json"),
    )?)
    .map_err(anyhow::Error::msg)?;
    Ok((sk, key_id, keyset.keyset_id))
}

fn sign_one(file: &Path, key_dir: &Path) -> Result<()> {
    let (sk, key_id, keyset_id) = load_signing_key(key_dir)?;
    let bytes = std::fs::read(file)?;
    sign_file(&sk, &keyset_id, &key_id, file, &bytes)?;
    println!("signed {}", file.display());
    Ok(())
}

fn sign_dir(dir: &Path, key_dir: &Path) -> Result<()> {
    let (sk, key_id, keyset_id) = load_signing_key(key_dir)?;
    let manifest_path = dir.join("release-manifest.json");
    let mbytes = std::fs::read(&manifest_path)?;
    parse_manifest(&mbytes).map_err(anyhow::Error::msg)?;
    sign_file(&sk, &keyset_id, &key_id, &manifest_path, &mbytes)?;
    let sums = dir.join("SHA256SUMS");
    if sums.exists() {
        let b = std::fs::read(&sums)?;
        sign_file(&sk, &keyset_id, &key_id, &sums, &b)?;
    }
    println!("signed release in {}", dir.display());
    Ok(())
}

fn sign_file(
    sk: &ed25519_dalek::SigningKey,
    keyset_id: &str,
    key_id: &str,
    path: &Path,
    bytes: &[u8],
) -> Result<()> {
    use ed25519_dalek::Signer;
    let sig = sk.sign(bytes);
    let bundle = SignatureBundle {
        schema: SIG_SCHEMA.into(),
        signed: signed_field(bytes),
        keyset_id: keyset_id.to_string(),
        signatures: vec![SignatureEntry {
            alg: ALG_ED25519.into(),
            key_id: key_id.to_string(),
            sig: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        }],
    };
    let mut sig_path = path.as_os_str().to_os_string();
    sig_path.push(".sig");
    std::fs::write(PathBuf::from(sig_path), serde_json::to_vec_pretty(&bundle)?)?;
    Ok(())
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
