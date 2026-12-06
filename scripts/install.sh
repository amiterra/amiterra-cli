#!/bin/sh
# Amiterra Day-0 Bootstrap Installer (Thin Courier)
# https://amiterra.io — Autonomous Private Cloud Infrastructure
set -eu

can_write_dir() {
    mkdir -p "$1" 2>/dev/null && touch "$1/.amiterra_probe" 2>/dev/null && rm -f "$1/.amiterra_probe" 2>/dev/null
}

can_write_existing_dir() {
    [ -d "$1" ] && touch "$1/.amiterra_probe" 2>/dev/null && rm -f "$1/.amiterra_probe" 2>/dev/null
}

link_into_active_path() {
    TARGET_BIN="$1"
    if [ -n "${AMITERRA_INSTALL_DIR:-}" ]; then
        return 0
    fi
    for CANDIDATE in "${HOME}/.local/bin" "/opt/homebrew/bin" "/usr/local/bin" "${HOME}/bin" "${HOME}/.cargo/bin"; do
        case ":${PATH}:" in
            *:"${CANDIDATE}":*)
                if [ "${CANDIDATE}" != "${INSTALL_DIR}" ] && can_write_existing_dir "${CANDIDATE}"; then
                    rm -f "${CANDIDATE}/amiterra" "${CANDIDATE}/ami"
                    ln -sf "${TARGET_BIN}" "${CANDIDATE}/amiterra"
                    ln -sf "${TARGET_BIN}" "${CANDIDATE}/ami"
                    printf "  ✔ Linked 'amiterra' and alias 'ami' into %s (active in PATH)\n" "${CANDIDATE}"
                    break
                fi
                ;;
        esac
    done
    return 0
}

run_ami() {
    # If stdin was consumed by a pipe (e.g. curl ... | bash), reconnect to /dev/tty
    # if available so that interactive terminal wizard prompts work as expected.
    if [ ! -t 0 ] && [ -e /dev/tty ]; then
        exec < /dev/tty 2>/dev/null || true
    fi

    if [ $# -eq 0 ]; then
        exec "${INSTALL_DIR}/amiterra" init
    elif [ "$1" = "--dev" ] || [ "$1" = "--server" ] || [ "$1" = "--dry-run" ] || [ "$1" = "-y" ] || [ "$1" = "--yes" ]; then
        exec "${INSTALL_DIR}/amiterra" init "$@"
    else
        exec "${INSTALL_DIR}/amiterra" "$@"
    fi
}

main() {
    DOMAIN="${AMITERRA_DOMAIN:-get.amiterra.io}"
    VERSION="${AMITERRA_VERSION:-latest}"

    # 1. Determine privileges and target installation directory
    if [ -n "${AMITERRA_INSTALL_DIR:-}" ]; then
        INSTALL_DIR="${AMITERRA_INSTALL_DIR}"
        mkdir -p "${INSTALL_DIR}"
    elif [ "$(id -u)" -eq 0 ]; then
        INSTALL_DIR="/usr/local/bin"
        mkdir -p "${INSTALL_DIR}"
    else
        INSTALL_DIR="${HOME}/.amiterra/bin"
        if ! can_write_dir "${INSTALL_DIR}"; then
            # Fallback if home root is restricted by a sandbox
            INSTALL_DIR="${HOME}/.cargo/bin"
            mkdir -p "${INSTALL_DIR}"
            export AMITERRA_HOME="${HOME}/.cargo/amiterra"
        fi
    fi

    # 2. Local offline mode for development and testing
    if [ -n "${AMITERRA_LOCAL_BIN:-}" ] && [ -f "${AMITERRA_LOCAL_BIN}" ]; then
        printf "  • Using local binary: %s\n" "${AMITERRA_LOCAL_BIN}"
        rm -f "${INSTALL_DIR}/amiterra" "${INSTALL_DIR}/ami"
        cp "${AMITERRA_LOCAL_BIN}" "${INSTALL_DIR}/amiterra"
        chmod +x "${INSTALL_DIR}/amiterra"
        ln -sf "${INSTALL_DIR}/amiterra" "${INSTALL_DIR}/ami"
        printf "  ✔ Installed amiterra to %s\n" "${INSTALL_DIR}"
        link_into_active_path "${INSTALL_DIR}/amiterra"
        run_ami "$@"
    fi

    # 3. Detect OS and CPU architecture
    OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
    ARCH="$(uname -m)"
    case "${ARCH}" in
        x86_64|amd64) ARCH="x86_64" ;;
        aarch64|arm64) ARCH="aarch64" ;;
        *) echo "Error: Unsupported CPU architecture: ${ARCH}" >&2; exit 1 ;;
    esac

    # Canonical artifact name (Design Doc 0036): amiterra-cli-<os>-<arch>
    BIN_NAME="amiterra-cli-${OS}-${ARCH}"
    # VERSION=latest → resolve signed channel pointer; otherwise pin exact version dir
    TMP_DIR="$(mktemp -d -t amiterra-install.XXXXXX)"
    trap 'rm -rf "${TMP_DIR}"' EXIT INT TERM

    printf "  • Resolving release channel (stable) via TLS...\n"
    CURL_OPTS="--proto =https --tlsv1.2 -fsSL"
    if [ -n "${AMITERRA_DEV_CA:-}" ] && [ -f "${AMITERRA_DEV_CA}" ]; then
        CURL_OPTS="${CURL_OPTS} --cacert ${AMITERRA_DEV_CA}"
    fi

    VENDOR_KEYSET_JSON="${TMP_DIR}/vendor_keys.json"
    cat > "${VENDOR_KEYSET_JSON}" <<'KEYSET'
{
  "threshold_ed25519": 2,
  "keys": [
    {
      "key_id": "ed25519:ea7114185d7fc902",
      "status": "active",
      "pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAwUZKhiGhAO1kZ5+HG1DBDtHswC5fMSfGX0dhGJNqMlQ=\n-----END PUBLIC KEY-----\n"
    },
    {
      "key_id": "ed25519:b8c151b26ace5ab6",
      "status": "active",
      "pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA/eHaumyIY5Bp4Y0g56vV8IBiqbVCQRZ1iJwXgx/u0R4=\n-----END PUBLIC KEY-----\n"
    },
    {
      "key_id": "ed25519:b9cf12e786f86ffe",
      "status": "active",
      "pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAliqs8wkR0G01wCLUX7plqaun+KGH56TUmM2ScBc97Do=\n-----END PUBLIC KEY-----\n"
    },
    {
      "key_id": "ed25519:c741b70acf1c2dd9",
      "status": "rotating",
      "pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAQpIBBYjPQCdtcP63aJtMwJJdV7CMJVFiN8in6e2d9Fo=\n-----END PUBLIC KEY-----\n"
    }
  ]
}
KEYSET

    verify_sig() {
        _sf="$1"; _sig="$2"
        [ -f "${_sig}" ] || { echo "Error: missing signature ${_sig}" >&2; exit 1; }
        command -v python3 >/dev/null 2>&1 || {
            echo "Error: python3 required for threshold signature verification" >&2; exit 1
        }
        python3 - "${_sf}" "${_sig}" "${VENDOR_KEYSET_JSON}" "${TMP_DIR}" <<'PY'

import base64, hashlib, json, subprocess, sys
from pathlib import Path

signed_file, sig_file, keyset_file, tmp = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
data = Path(signed_file).read_bytes()
bundle = json.loads(Path(sig_file).read_text())
ks = json.loads(Path(keyset_file).read_text())
want = "sha256:" + hashlib.sha256(data).hexdigest()
if bundle.get("signed") != want:
    print("Error: signed digest mismatch", bundle.get("signed"), want, file=sys.stderr)
    sys.exit(1)
ok_keys = set()
for entry in bundle.get("signatures", []):
    if entry.get("alg") != "ed25519":
        continue
    kid = entry.get("keyId") or entry.get("key_id")
    k = next((x for x in ks["keys"] if x["key_id"] == kid and x["status"] != "revoked"), None)
    if not k:
        continue
    try:
        sig = base64.b64decode(entry["sig"])
    except Exception:
        continue
    sig_path = Path(tmp) / "sig.bin"
    pem_path = Path(tmp) / "key.pem"
    sig_path.write_bytes(sig)
    pem_path.write_text(k["pem"])
    r = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pem_path),
         "-rawin", "-in", signed_file, "-sigfile", str(sig_path)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if r.returncode == 0:
        ok_keys.add(kid)
need = int(ks.get("threshold_ed25519", 2))
if len(ok_keys) < need:
    print("Error: threshold ed25519 %d not met (valid=%d) - refusing to install" % (need, len(ok_keys)), file=sys.stderr)
    sys.exit(1)
print("  - Verified %d Ed25519 signatures (threshold %d)" % (len(ok_keys), need))

PY
    }

    if [ "${VERSION}" = "latest" ]; then
        curl ${CURL_OPTS} "https://${DOMAIN}/dist/channels/stable.json" -o "${TMP_DIR}/stable.json"
        curl ${CURL_OPTS} "https://${DOMAIN}/dist/channels/stable.json.sig" -o "${TMP_DIR}/stable.json.sig"
        verify_sig "${TMP_DIR}/stable.json" "${TMP_DIR}/stable.json.sig"
        VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${TMP_DIR}/stable.json" | head -1)"
        [ -n "${VERSION}" ] || { echo "Error: channel pointer has no version" >&2; exit 1; }
        printf "  ✔ Channel stable → %s (signature verified)\n" "${VERSION}"
    fi

    BASE_URL="https://${DOMAIN}/dist/${VERSION}"
    printf "  • Downloading amiterra-cli (%s/%s) %s via TLS...\n" "${OS}" "${ARCH}" "${VERSION}"
    curl ${CURL_OPTS} "${BASE_URL}/release-manifest.json" -o "${TMP_DIR}/release-manifest.json"
    curl ${CURL_OPTS} "${BASE_URL}/release-manifest.json.sig" -o "${TMP_DIR}/release-manifest.json.sig"
    verify_sig "${TMP_DIR}/release-manifest.json" "${TMP_DIR}/release-manifest.json.sig"
    printf "  ✔ Verified release-manifest signature (Ed25519, pinned vendor key)\n"

    curl ${CURL_OPTS} "${BASE_URL}/${BIN_NAME}" -o "${TMP_DIR}/amiterra"
    # Digest must come from the *signed* manifest (never from a sibling mutable file)
    _want=""
    if command -v python3 >/dev/null 2>&1; then
        _want="$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); n=sys.argv[2]; print(next((a.get("digest_sha256") or a.get("digestSha256") for a in m.get("artifacts",[]) if a.get("name")==n), ""))' "${TMP_DIR}/release-manifest.json" "${BIN_NAME}")"
    fi
    if [ -z "${_want}" ]; then
        _want="$(tr -d '\n' < "${TMP_DIR}/release-manifest.json" | sed -n "s/.*\"name\"[[:space:]]*:[[:space:]]*\"${BIN_NAME}\"[^}]*\"digest_sha256\"[[:space:]]*:[[:space:]]*\"\([a-f0-9]\{64\}\)\".*/\1/p")"
    fi
    if [ -z "${_want}" ]; then
        echo "Error: artifact ${BIN_NAME} not found in signed manifest" >&2; exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        _got="$(sha256sum "${TMP_DIR}/amiterra" | awk '{print $1}')"
    else
        _got="$(shasum -a 256 "${TMP_DIR}/amiterra" | awk '{print $1}')"
    fi
    [ "${_got}" = "${_want}" ] || {
        echo "Error: binary digest mismatch (manifest ${_want} != file ${_got})" >&2; exit 1
    }
    printf "  ✔ Verified SHA-256 digest against signed manifest\n"

    rm -f "${INSTALL_DIR}/amiterra" "${INSTALL_DIR}/ami"
    mv "${TMP_DIR}/amiterra" "${INSTALL_DIR}/amiterra"
    chmod +x "${INSTALL_DIR}/amiterra"
    ln -sf "${INSTALL_DIR}/amiterra" "${INSTALL_DIR}/ami"
    printf "  ✔ Installed amiterra-cli %s to %s\n" "${VERSION}" "${INSTALL_DIR}"
    link_into_active_path "${INSTALL_DIR}/amiterra"
    run_ami "$@"
}

main "$@"
