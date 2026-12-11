# Releasing `amiterra-cli`

This document is the **release train** for maintainers and contributors:
how we cut pre-releases, prove them, and ship stable builds to users.

Users install artifacts we cannot patch in place. Every stable release must be
**signed, verifiable, and rehearsed** before it is published.

---

## Principles

1. **SemVer, always.** Stable is `vX.Y.Z`. Pre-releases are `vX.Y.Z-<phase>.N`
   where `<phase>` is one of `alpha`, `beta`, `rc` (for example `v0.2.0-rc.1`).
2. **Never move a published tag.** If a build is wrong, ship a new version.
3. **Sign before publish.** Artifacts are only usable after vendor signature
   verification against the embedded public keyset.
4. **Gate before stable.** A stable tag is cut only from a commit that already
   passed the pre-release checks you care about.
5. **One pipeline.** Humans do not copy binaries to production. GitHub Actions
   builds, signs, and (after review) publishes.

---

## Versioning

| Form | Example | GitHub Release label | `channels/stable` |
| --- | --- | --- | --- |
| Stable | `v0.1.0` | Latest | eligible |
| Release candidate | `v0.1.1-rc.1` | Pre-release | **not** eligible |
| Beta | `v0.1.1-beta.1` | Pre-release | **not** eligible |
| Alpha | `v0.2.0-alpha.0` | Pre-release | **not** eligible |

Pre-release identifiers are ordered `alpha` < `beta` < `rc`. Bump the patch
or minor component when you start a new candidate series (`v0.1.1-rc.1`,
`v0.1.1-rc.2`, …). Do not invent other suffixes: the pipeline validates tags
and rejects unknown formats.

The release build embeds the tag as the binary version (`amiterra --version`),
so health checks compare against `release-manifest.json` exactly.

---

## What a release contains

Every tag produces immutable assets under GitHub Releases and a
`release-manifest.json` that lists them with SHA-256 digests:

- `amiterra-cli-<os>-<arch>` for `linux`/`darwin` × `x86_64`/`aarch64`
- `release-manifest.json` and `release-manifest.json.sig` (vendor signature bundle)
- `SHA256SUMS` and `SHA256SUMS.sig` (compatibility layer)

**Authenticity** comes from the signature over the manifest, not from the
checksum file next to it. Clients verify signatures with the **public** keyset
embedded in `amiterra` (`assets/release/vendor_keys.json`). Private signing
material never lives in this repository.

---

## Release train

```text
main (green ci)
   → tag vX.Y.Z-rc.N
   → Actions "release" (sign → e2e-gate → publish Pre-release)
   → Actions "e2e-release" (install / update / rollback / negatives)
   → manual soak on a real host
   → tag vX.Y.Z  (same commit as the RC when possible)
   → Actions "release" (full gate again, publish Latest)
   → Actions "deploy-getamiterra" (mirror to get.amiterra.io + stable pointer)
```

### 1. Start a candidate

```bash
git checkout main
git pull
git tag v0.1.1-rc.1
git push origin v0.1.1-rc.1
```

The `release` workflow will:

1. run tests (`cargo test --locked`);
2. build all targets with `AMITERRA_RELEASE_VERSION` embedded;
3. assert security materials are compiled into the binary
   (vendor keyset and channel pinset present, no private key strings);
4. generate SLSA provenance attestations;
5. sign the release (Environment `release` — **reviewer approval required**);
6. run **e2e-gate** (see below);
7. publish a GitHub **Pre-release**.

### 2. e2e-gate (blocking for every tag)

Automatically before publish, on the **signed** artifacts:

- full signature verification (`amiterra-release verify`);
- security-negative fixtures (bad signature, wrong digest, unknown algorithm
  must be rejected);
- **previous → new → rollback → new** install loop;
- embedded trust-material assertions.

If any step fails, nothing is published.

### 3. Candidate validation (pre-release)

```bash
# Actions → e2e-release → version=v0.1.1-rc.1
```

Then smoke on a disposable host:

```bash
ami update --to v0.1.1-rc.1 --source github --yes
ami --version          # must print v0.1.1-rc.1
ami update rollback --yes
ami update --to v0.1.1-rc.1 --source github --yes
```

Do not cut `v0.1.1` until the candidate is green here.

### 4. Cut the stable tag

Prefer the **same commit** the RC was built from:

```bash
git checkout <sha-of-rc>
git tag v0.1.1
git push origin v0.1.1
```

The workflow repeats the full gate (including update/rollback from the previous
release) and publishes the version as **Latest**.

### 5. Publish to the install channel

```text
Actions → deploy-getamiterra   (run from TAG ref, e.g. v0.1.2)
  version         = v0.1.2
  promote_stable  = true
```

Promote is a **signing event**: job `sign-channel` runs in environment
`release` and signs `channels/stable.json` for *this* version. `deliver`
(environment `production`) only rsyncs pre-signed bytes. Always dispatch
this workflow from the version tag, never from `main`.

This mirrors already-signed assets to `get.amiterra.io` and writes the
**stable channel pointer**. `promote_stable` is refused for pre-release tags.

Verify from a clean machine:

```bash
curl -fsSL https://get.amiterra.io | bash
ami --version
ami update check   # expect "already current"
```

---

## Local verification helpers

Maintainers can rehearse without waiting on Actions:

```bash
make key-ceremony OUT=/path/outside/repo   # one-time signing key (keep offline)
make release-manifest VERSION=v0.1.1-rc.1
make release-sign VERSION=v0.1.1-rc.1 KEY_DIR=/path/to/keys
make release-verify VERSION=v0.1.1-rc.1
```

`ami update --from <dir>` installs a local signed directory (sandbox with
`AMITERRA_INSTALL_DIR`), and `amiterra-release verify` is the same gate CI uses.

---

## Emergency handling

| Situation | Action |
| --- | --- |
| Bad stable already on `get.amiterra.io` | Publish a fixed version; do **not** rewrite tags. Mark the bad release as withdrawn in notes if needed |
| Bad assets on GitHub Release only | Delete the Release **and** the tag, fix, ship a new version |
| Signing key exposure | Rotate keyset (new `vendor_keys.json` PR), dual-sign transition, revoke the old key |
| Broken candidate | Ship `vX.Y.Z-rc.N+1`; abandon the bad RC |

Yanked versions stay in the archive for forensics but must not be recommended.

---

## Checklist (copy into the release issue)

- [ ] `ci` green on `main`
- [ ] `vX.Y.Z-rc.N` published after `e2e-gate`
- [ ] `e2e-release` green for that RC
- [ ] Manual soak: update → rollback → update on a real host
- [ ] Changelog / release notes written
- [ ] `vX.Y.Z` cut from the proven commit
- [ ] `release` workflow green (sign approved, gate passed)
- [ ] `deploy-getamiterra` with `promote_stable=true`
- [ ] Clean-machine install smoke (`curl` installer + `ami update`)

---

## Related documentation

- [Safety & Reversibility](docs/public/modules/ROOT/pages/safety.adoc)
- [Command Reference](docs/public/modules/ROOT/pages/commands.adoc)
- Public keyset: [`assets/release/vendor_keys.json`](assets/release/vendor_keys.json)
- Release tooling: `scripts/release/`, `amiterra-release` (maintainer binary, not shipped to users)


== Reproducible builds (TD 0012)

The release toolchain is pinned (`rust-toolchain.toml`) and
`scripts/verify-rebuild.sh` builds the release binary twice with path
remapping and a fixed `SOURCE_DATE_EPOCH`, comparing digests — a release is
publishable only when the two builds match. Signing keys never enter the
build job: the customer binary links verification only (`amiterra`), while
signing lives in the separate `amiterra-release` tool (SLSA L3 intent — the
build job cannot see signing keys).


== Air-gapped updates and DR (TD 0012)

`ami update apply --from <bundle>` installs offline from a verified local
bundle — a release directory **or** a `.tar`/`.tar.gz`/`.tgz` archive
(`scripts/verify-rebuild.sh` output is packed as-is). Everything is checked
against the embedded keyset and the TUF-lite freshness rules (expiry +
monotonic sequence) before any binary is touched; accepted releases are
appended to the transparency log. Recovery without CDN:

. On a connected machine: download the release bundle for the target version.
. Copy it to the host (USB/SCP — no CDN needed there).
. `sudo ami update apply --from /path/to/bundle --yes`.
. `sudo ami update rollback` remains the DR escape hatch to known-good.

=== A0.1 release drill (typical VPS)

. Install the shipped binary; run `ami doctor` and `ami update check`.
. `sudo ami update apply --from <bundle> --yes` on a clean VPS; verify `ami version`.
. `sudo ami update rollback`; verify the previous version is active again.
. Record the two digests and the transparency log entry in the release journal.


== Crypto inventory (TD 0013)

[cols="2,2,3"]
|===
| Mechanism | Algorithm | Where

| Release signatures
| Ed25519 + ML-DSA-65 (hybrid, `hybrid-ed25519-ml-dsa-65`)
| `amiterra-release` signing; verified by `amiterra` (embedded keyset)

| Channel / uplink CA and node certs
| Ed25519 (X.509, 30-day node TTL)
| cluster channel PKI (`ca.crt`/`node.crt`)

| Transport security
| TLS 1.3 (rustls), mTLS both sides
| Zenoh links (channel + uplink)

| Digests
| SHA-256
| manifests, pins (`--channel-ca-sha256`), transparency log

| GitOps deploy keys
| Ed25519 (OpenSSH, SSHSIG)
| `ami gitops` bootstrap

| Secrets at rest (repo tooling)
| age / SOPS
| catalog and ops secrets
|===

PQ roadmap: release signing already carries ML-DSA-65; the next step is
hybrid key exchange (X25519+ML-KEM) for channel TLS once the transport
stack exposes it (TD 0013).

== Security maturity checklist (TD 0013, external dependencies)

* [ ] *HSM ceremony* — procure 2–3 hardware tokens (different holders), move
  the software-threshold keys into them, run the dual-control ceremony.
* [ ] *Second production-like VPS* — host the A0.1 drill on two independent
  hosts (see above).
* [ ] *External security audit* — update path + release pipeline review.
* [ ] *Hybrid TLS* (X25519+ML-KEM) for channel links once supported.
* [ ] *Host integrity* (IMA/EVM or eBPF) for `/usr/local/bin/amiterra`.
* [ ] *Multi-CDN mirror* with the same signatures and canary digest checks.
