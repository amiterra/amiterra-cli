# =============================================================================
# Amiterra CLI & Host Tuner (ami) — Open Core Standalone Engine
# https://amiterra.io — Autonomous Private Cloud Infrastructure
# =============================================================================

ARCH ?= $(shell uname -m)

# Normalization of architecture for Docker cross-compilation
ifeq ($(ARCH),x86_64)
	DOCKER_ARCH = amd64
	DIST_ARCH = x86_64
else ifeq ($(ARCH),amd64)
	DOCKER_ARCH = amd64
	DIST_ARCH = x86_64
else ifeq ($(ARCH),aarch64)
	DOCKER_ARCH = arm64
	DIST_ARCH = aarch64
else ifeq ($(ARCH),arm64)
	DOCKER_ARCH = arm64
	DIST_ARCH = aarch64
else
	DOCKER_ARCH ?= amd64
	DIST_ARCH ?= x86_64
endif

TARGET_PLATFORM = linux/$(DOCKER_ARCH)
BUILDER_IMAGE = amiterra-cli-builder-$(DOCKER_ARCH)

# Run container with current directory and Cargo cache mounted
DOCKER_RUN = docker run --rm \
	--platform $(TARGET_PLATFORM) \
	-v $(CURDIR):/app \
	-v cargo-cache:/usr/local/cargo/registry \
	-v cargo-target-$(DOCKER_ARCH):/app/target \
	-w /app

# Remote publication server credentials (get.amiterra.io)
AMITERRA_DEV_HOST ?= amiterra.dev
AMITERRA_DEV_USER ?= root
AMITERRA_DEV_PORT ?= 22
AMITERRA_DEV_DIR  ?= /var/www/get.amiterra.io

.PHONY: all help dev-env check test build build-linux clean shell \
	dist dist-darwin dist-linux-amd64 dist-linux-arm64 \
	publish publish-dist publish-linux \
	key-ceremony key-ceremony-2of3 release-manifest release-sign release-verify \
	test-cluster cluster-up cluster-down cluster-status cluster-ssh

all: build

help:
	@echo "Amiterra CLI & Engine (ami) Build System:"
	@echo "  make build             - Build native binary for host OS"
	@echo "  make test              - Run Rust unit and integration tests"
	@echo "  make check             - Run cargo check syntax and types"
	@echo "  make dev-env           - Build isolated Docker builder container"
	@echo "  make shell             - Open interactive shell in builder container"
	@echo "  make dist              - Build complete distribution bundle (macOS + Linux)"
	@echo "  make dist-linux-amd64  - Build Linux x86_64 release binary via Docker"
	@echo "  make dist-linux-arm64  - Build Linux arm64 release binary via Docker"
	@echo "  make publish           - Deploy distribution bundle to https://get.amiterra.io"
	@echo "  make key-ceremony      - Generate release signing keypair (isolated host; OUT=dir required)"
	@echo "  make key-ceremony-2of3 - Software threshold 2-of-3 ceremony (3 key dirs, dual-alg)"
	@echo "  make release-manifest  - Build release-manifest.json in staged out/release/<ver>"
	@echo "  make release-sign      - Sign staged release (KEY_DIR= or RELEASE_ED25519_SEC)"
	@echo "  make release-verify    - Verify staged release against vendor keyset"
	@echo "  make test-cluster      - Run multi-node cluster e2e test (QEMU CoW Ubuntu 26.04)"
	@echo "  make cluster-up        - Start local test cluster instances"
	@echo "  make cluster-down      - Stop local test cluster instances and wipe storage"
	@echo "  make cluster-status    - Display status of local cluster instances"
	@echo "  make cluster-ssh       - Connect to node via SSH (e.g. make cluster-ssh NODE=1)"
	@echo "  make clean             - Clean build artifacts and temporary files"

# -----------------------------------------------------------------------------
# Development & Testing
# -----------------------------------------------------------------------------
dev-env:
	docker build --platform $(TARGET_PLATFORM) -t $(BUILDER_IMAGE) -f ci/app/Dockerfile .

shell: dev-env
	$(DOCKER_RUN) -it $(BUILDER_IMAGE) bash

check:
	cargo check

test:
	cargo test

build:
	@cargo build --release
	@mkdir -p out/
	@cp target/release/amiterra out/amiterra
	@ln -sf amiterra out/ami
	@echo "✔ Native binary built: out/amiterra (alias: out/ami)"

# -----------------------------------------------------------------------------
# Distribution Packaging
# -----------------------------------------------------------------------------
dist-darwin:
	@echo "==> Building macOS release binary..."
	@cargo build --release
	@mkdir -p dist/dist/latest dist/latest
	@cp target/release/amiterra dist/dist/latest/amiterra-darwin-aarch64
	@cp target/release/amiterra dist/latest/amiterra-darwin-aarch64
	@echo "  ✔ Built dist/dist/latest/amiterra-darwin-aarch64"

dist-linux-amd64:
	@echo "==> Building Linux x86_64 release binary via Docker..."
	@$(MAKE) build-docker-binary DOCKER_ARCH=amd64 DIST_ARCH=x86_64

dist-linux-arm64:
	@echo "==> Building Linux arm64 release binary via Docker..."
	@$(MAKE) build-docker-binary DOCKER_ARCH=arm64 DIST_ARCH=aarch64

build-docker-binary:
	@docker build --platform linux/$(DOCKER_ARCH) -t $(BUILDER_IMAGE) -f ci/app/Dockerfile .
	@echo "=> Building release binary for linux/$(DOCKER_ARCH)..."
	# The parent workspace is mounted (not just amiterra-cli) so the path
	# dependencies on ../amispec-core/crates resolve inside the container.
	@docker run --rm --platform linux/$(DOCKER_ARCH) \
		-v $(CURDIR)/..:/workspace \
		-v cargo-cache:/usr/local/cargo/registry \
		-v cargo-target-$(DOCKER_ARCH):/workspace/amiterra-cli/target \
		-w /workspace/amiterra-cli $(BUILDER_IMAGE) cargo build --release
	@mkdir -p out/ dist/dist/latest dist/latest
	@docker run --rm --platform linux/$(DOCKER_ARCH) \
		-v cargo-target-$(DOCKER_ARCH):/workspace/amiterra-cli/target \
		-v $(CURDIR)/out:/out \
		$(BUILDER_IMAGE) cp /workspace/amiterra-cli/target/release/amiterra /out/amiterra-linux-$(DIST_ARCH)
	@cp out/amiterra-linux-$(DIST_ARCH) out/amiterra
	@ln -sf amiterra out/ami
	@cp out/amiterra-linux-$(DIST_ARCH) dist/dist/latest/amiterra-linux-$(DIST_ARCH)
	@cp out/amiterra-linux-$(DIST_ARCH) dist/latest/amiterra-linux-$(DIST_ARCH)
	@echo "  ✔ Built dist/dist/latest/amiterra-linux-$(DIST_ARCH)"

dist: dist-darwin dist-linux-amd64 dist-linux-arm64
	@echo "==> Packaging complete distribution bundle and calculating checksums..."
	@mkdir -p dist/dist/latest dist/latest
	@cp scripts/install.sh dist/install.sh
	@cd dist/dist/latest && ( shasum -a 256 amiterra-* 2>/dev/null || sha256sum amiterra-* ) > SHA256SUMS
	@cp dist/dist/latest/SHA256SUMS dist/latest/SHA256SUMS
	@printf "\033[32m✔ Distribution bundle prepared in dist/:\033[0m\n"
	@ls -lh dist/install.sh dist/dist/latest/

# -----------------------------------------------------------------------------
# Release signing ceremony & tooling (Design Doc 0036 / docs/components)
# Customer binary `amiterra` NEVER contains keygen/sign — use `amiterra-release`.
# -----------------------------------------------------------------------------
RELEASE_BIN ?= target/release/amiterra-release
KEYSET_ID ?= amiterra-release-2026

# Generate the vendor release signing keypair ONCE, on an isolated machine.
# Usage:
#   make key-ceremony OUT=/secure/keys/amiterra-release-2026
#   make key-ceremony OUT=/secure/keys/KEYSET_ID=amiterra-release-2027
#
# The output directory MUST NOT be inside a git checkout (refused below).
# Private key: OUT/ed25519.sec (0600) → vault + GitHub Environment secret.
# Public keyset: OUT/vendor_keys.json → commit to assets/release/ (PR review).
key-ceremony:
	@if [ -z "$(OUT)" ]; then \
		printf '\033[31mError: OUT= is required. Example:\033[0m\n'; \
		printf '  make key-ceremony OUT=/secure/keys/$(KEYSET_ID)\n'; \
		exit 1; \
	fi
	@case "$(abspath $(OUT))" in \
		$(abspath $(CURDIR))/*|$(abspath $(CURDIR)/..)/*) \
			printf '\033[31mError: OUT must be OUTSIDE any git worktree (got $(OUT)).\033[0m\n'; \
			printf 'Use e.g. OUT=/secure/keys/$(KEYSET_ID) or a removable volume.\n'; \
			exit 1 ;; \
	esac
	@command -v openssl >/dev/null || true
	@echo "==> Building amiterra-release (signing tool — not shipped to customers)"
	@cargo build --release --bin amiterra-release
	@umask 077; $(RELEASE_BIN) keygen --out "$(OUT)" --keyset-id "$(KEYSET_ID)"
	@echo ""
	@printf '\033[33m=== Key ceremony follow-up (do these now) ===\033[0m\n'
	@echo "1. Copy PUBLIC keyset into the repo (never the .sec file):"
	@echo "     cp $(OUT)/vendor_keys.json assets/release/vendor_keys.json"
	@echo "2. Put fingerprint from above into keys/release/README.adoc + landing page."
	@echo "3. Store PRIVATE key offline: age/7z → 1Password/vault (backup)."
	@echo "4. GitHub → Settings → Environments → 'release' (required reviewers):"
	@echo "     secret RELEASE_ED25519_SEC       = contents of $(OUT)/ed25519.sec (already base64)"
	@echo "     secret RELEASE_VENDOR_KEYS_JSON  = full text of $(OUT)/vendor_keys.json"
	@echo "   read-only view (do not echo in CI logs):"
	@echo "     cat $(OUT)/ed25519.sec"
	@echo "5. Smoke: make release-manifest VERSION=v0.0.0-rc.1 && make release-sign && make release-verify"
	@echo "6. Shred nothing yet — keep $(OUT)/ed25519.sec until backup is verified."
	@printf '\033[31mNever commit ed25519.sec. Never paste it into CI logs.\033[0m\n'

# -----------------------------------------------------------------------------
# Software threshold 2-of-3 ceremony (Task 0011). No HSM required.
# Usage:
#   make key-ceremony-2of3 OUT=/secure/keys/amiterra-release-2026
#
# Produces OUT/key1..key3/ (ed25519.sec + ml-dsa-65.sec each, 0600) and
# OUT/vendor_keys.json with threshold 2 per algorithm (ed25519 AND ml-dsa-65).
# Distribute keyN/ into THREE independent stores; put secrets in GitHub
# Environment `release` as documented below.
# -----------------------------------------------------------------------------
key-ceremony-2of3:
	@if [ -z "$(OUT)" ]; then \
		printf '\033[31mError: OUT= is required. Example:\033[0m\n'; \
		printf '  make key-ceremony-2of3 OUT=/secure/keys/$(KEYSET_ID)\n'; \
		exit 1; \
	fi
	@case "$(abspath $(OUT))" in \
		$(abspath $(CURDIR))/*|$(abspath $(CURDIR)/..)/*) \
			printf '\033[31mError: OUT must be OUTSIDE any git worktree (got $(OUT)).\033[0m\n'; \
			exit 1 ;; \
	esac
	@echo "==> Building amiterra-release (signing tool — not shipped to customers)"
	@cargo build --release --bin amiterra-release
	@umask 077; $(RELEASE_BIN) keygen --out "$(OUT)" --keyset-id "$(KEYSET_ID)" --n 3 --threshold 2
	@echo ""
	@printf '\033[33m=== Threshold 2-of-3 ceremony follow-up ===\033[0m\n'
	@echo "1. PUBLIC keyset (commit only this):"
	@echo "     cp $(OUT)/vendor_keys.json assets/release/vendor_keys.json"
	@echo "2. PRIVATE material — THREE independent stores (never git):"
	@echo "     $(OUT)/key1/  -> vault A (or GitHub secret pair KEY1_*)"
	@echo "     $(OUT)/key2/  -> vault B / second holder"
	@echo "     $(OUT)/key3/  -> offline vault / paper backup"
	@echo "3. GitHub Environment 'release' secrets (for CI sign):"
	@echo "     RELEASE_KEY1_ED25519_SEC  = contents of $(OUT)/key1/ed25519.sec"
	@echo "     RELEASE_KEY1_ML_DSA_SEC   = contents of $(OUT)/key1/ml-dsa-65.sec"
	@echo "     RELEASE_KEY2_ED25519_SEC / RELEASE_KEY2_ML_DSA_SEC  (holder 2)"
	@echo "     RELEASE_KEY3_ED25519_SEC / RELEASE_KEY3_ML_DSA_SEC  (holder 3, optional online)"
	@echo "     RELEASE_KEYSET_JSON       = contents of $(OUT)/vendor_keys.json"
	@echo "4. Fingerprint printout above goes to keys/release/README.adoc + landing."
	@echo "5. Smoke: KEY_DIRS='$(OUT)/key1 $(OUT)/key2' make release-sign VERSION=v0.0.0-rc.1"
	@printf '\033[31mNever commit *.sec. Single key cannot sign a valid release (threshold 2).\033[0m\n'

# Staged release layout: out/release/$(VERSION)/amiterra-cli-*
VERSION ?=
release-manifest: $(RELEASE_BIN)
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release-manifest VERSION=v0.1.0" >&2; exit 1; fi
	@bash scripts/release/release.sh manifest \
		--dir "out/release/$(VERSION)" --version "$(VERSION)" $(if $(PREV),--prev $(PREV),)

release-sign: $(RELEASE_BIN)
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release-sign VERSION=v0.1.0 [KEY_DIR=/secure/keys/...]" >&2; exit 1; fi
	@bash scripts/release/sign-release.sh \
		--dir "out/release/$(VERSION)" --version "$(VERSION)" \
		$(if $(KEY_DIR),--key-dir $(KEY_DIR),)

release-verify: $(RELEASE_BIN)
	@if [ -z "$(VERSION)" ]; then echo "Usage: make release-verify VERSION=v0.1.0" >&2; exit 1; fi
	@bash scripts/release/verify-release.sh --dir "out/release/$(VERSION)" \
		$(if $(KEYSET),--keyset $(KEYSET),)

$(RELEASE_BIN):
	@cargo build --release --bin amiterra-release

# -----------------------------------------------------------------------------
# Deployment to get.amiterra.io
# -----------------------------------------------------------------------------
publish: publish-dist

publish-dist: dist
	@printf "\033[36m==> Deploying distribution artifacts to $(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST):$(AMITERRA_DEV_DIR)...\033[0m\n"
	@ssh -p $(AMITERRA_DEV_PORT) $(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST) "mkdir -p $(AMITERRA_DEV_DIR)/dist/latest"
	@rsync -avz --progress -e "ssh -p $(AMITERRA_DEV_PORT)" \
		dist/install.sh \
		$(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST):$(AMITERRA_DEV_DIR)/install.sh
	@rsync -avz --progress -e "ssh -p $(AMITERRA_DEV_PORT)" \
		dist/dist/latest/ \
		$(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST):$(AMITERRA_DEV_DIR)/dist/latest/
	@ssh -p $(AMITERRA_DEV_PORT) $(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST) \
		"chmod -R a+rX $(AMITERRA_DEV_DIR) && ls -lh $(AMITERRA_DEV_DIR)/dist/latest/"
	@printf "\033[32m✔ Successfully published to https://get.amiterra.io\033[0m\n"

publish-linux: dist-linux-amd64 dist-linux-arm64
	@printf "\033[36m==> Packaging Linux distribution bundle and calculating checksums...\033[0m\n"
	@mkdir -p dist/dist/latest dist/latest
	@cp scripts/install.sh dist/install.sh
	@cd dist/dist/latest && ( shasum -a 256 amiterra-* 2>/dev/null || sha256sum amiterra-* ) > SHA256SUMS
	@cp dist/dist/latest/SHA256SUMS dist/latest/SHA256SUMS
	@ssh -p $(AMITERRA_DEV_PORT) $(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST) "mkdir -p $(AMITERRA_DEV_DIR)/dist/latest"
	@rsync -avz --progress -e "ssh -p $(AMITERRA_DEV_PORT)" \
		dist/install.sh \
		$(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST):$(AMITERRA_DEV_DIR)/install.sh
	@rsync -avz --progress -e "ssh -p $(AMITERRA_DEV_PORT)" \
		dist/dist/latest/ \
		$(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST):$(AMITERRA_DEV_DIR)/dist/latest/
	@ssh -p $(AMITERRA_DEV_PORT) $(AMITERRA_DEV_USER)@$(AMITERRA_DEV_HOST) \
		"chmod -R a+rX $(AMITERRA_DEV_DIR) && ls -lh $(AMITERRA_DEV_DIR)/dist/latest/"
	@printf "\033[32m✔ Successfully published Linux binaries to https://get.amiterra.io\033[0m\n"

# -----------------------------------------------------------------------------
# Local Multi-Node Test Cluster — delegated to the foundation e2e harness
# (scripts/e2e/ in the amiterra monorepo). The legacy cluster-vm.sh pair was
# removed (tech-debt 0005: duplicated harness scripts).
# -----------------------------------------------------------------------------
E2E_HARNESS ?= ../scripts/e2e

test-cluster:
	@test -x "$(E2E_HARNESS)/run.sh" || { echo "e2e harness not found at $(E2E_HARNESS) — run from the amiterra monorepo (see 'make e2e' there)"; exit 1; }
	@"$(E2E_HARNESS)/run.sh" run all

cluster-up:
	@test -x "$(E2E_HARNESS)/vm.sh" || { echo "e2e harness not found at $(E2E_HARNESS)"; exit 1; }
	@"$(E2E_HARNESS)/vm.sh" up $(or $(NODES),3)

cluster-down:
	@"$(E2E_HARNESS)/vm.sh" down

cluster-status:
	@"$(E2E_HARNESS)/vm.sh" status

cluster-ssh:
	@"$(E2E_HARNESS)/vm.sh" ssh $(or $(NODE),1)

# -----------------------------------------------------------------------------
# Cleanup
# -----------------------------------------------------------------------------
clean:
	docker volume rm cargo-cache cargo-target-amd64 cargo-target-arm64 cargo-target 2>/dev/null || true
	rm -rf target/ out/ dist/ .cache/cluster-vms/
