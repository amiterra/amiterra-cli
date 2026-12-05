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

    # Vendor release public key (Ed25519, pinned — Design Doc 0036).
    # Fingerprint must match keys/release/public + landing.
    VENDOR_PUB_PEM="${TMP_DIR}/vendor-pub.pem"
    cat > "${VENDOR_PUB_PEM}" <<'PKEY'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAQpIBBYjPQCdtcP63aJtMwJJdV7CMJVFiN8in6e2d9Fo=
-----END PUBLIC KEY-----
PKEY

    verify_sig() {
        # verify_sig <signed-file> <sig-bundle-json>
        _sf="$1"; _sig="$2"
        [ -f "${_sig}" ] || { echo "Error: missing signature ${_sig}" >&2; exit 1; }
        command -v openssl >/dev/null 2>&1 || { echo "Error: openssl required for release signature verification" >&2; exit 1; }
        # Extract base64 signature (first "sig":"..." occurrence) and expected digest
        _sig_b64="$(sed -n 's/.*"sig"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${_sig}" | head -1)"
        _digest_field="$(sed -n 's/.*"signed"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${_sig}" | head -1)"
        [ -n "${_sig_b64}" ] || { echo "Error: no signature entry" >&2; exit 1; }
        printf '%s' "${_sig_b64}" | openssl base64 -d -A -out "${TMP_DIR}/sig.bin" 2>/dev/null \
            || printf '%s\n' "${_sig_b64}" | openssl base64 -d -out "${TMP_DIR}/sig.bin"
        if command -v sha256sum >/dev/null 2>&1; then
            _actual="sha256:$(sha256sum "${_sf}" | awk '{print $1}')"
        else
            _actual="sha256:$(shasum -a 256 "${_sf}" | awk '{print $1}')"
        fi
        [ "${_digest_field}" = "${_actual}" ] || {
            echo "Error: signed digest mismatch (bundle ${_digest_field} != file ${_actual})" >&2; exit 1
        }
        openssl pkeyutl -verify -pubin -inkey "${VENDOR_PUB_PEM}" -rawin \
            -in "${_sf}" -sigfile "${TMP_DIR}/sig.bin" >/dev/null 2>&1 || {
            echo "Error: release signature verification FAILED (Ed25519) — refusing to install" >&2; exit 1
        }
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
