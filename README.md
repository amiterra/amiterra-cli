# Amiterra CLI & Autonomous Host Engine (`ami`)

[![License: FSL-1.1-ALv2](https://img.shields.io/badge/License-FSL--1.1--ALv2-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg)](https://www.rust-lang.org/)

**Amiterra** (`ami`) is a single-binary, high-performance engine for autonomous private clouds, bare-metal servers, and edge nodes. Written in Rust, it delivers zero-touch Kubernetes clustering, Cilium eBPF host-routing, and workload-driven host kernel tuning.

**Documentation:** start at [`docs/public/`](docs/public/) — [Quickstart](docs/public/modules/ROOT/pages/quickstart.adoc), [Safety & Reversibility](docs/public/modules/ROOT/pages/safety.adoc), [Command Reference](docs/public/modules/ROOT/pages/commands.adoc), [FAQ](docs/public/modules/ROOT/pages/faq.adoc). Maintainers: [RELEASING](RELEASING.md) (pre-release → stable train).

**Safe by default:** optional layers (performance tuning, GitOps) are opt-in and reversible; join tokens are never printed in install output; deploy keys are generated on the node and never leave it; dangerous kernel parameters are refused by guardrails. Details: [Safety & Reversibility](docs/public/modules/ROOT/pages/safety.adoc).

---

## ⚡ Quickstart

Install the single static binary and launch the guided setup:

```bash
curl -fsSL https://get.amiterra.io | bash
```

Or install non-interactively:

```bash
# Initialize the first node (safe defaults: base install only)
sudo ami init -y

# Everything on: storage, tuning, GitOps (cluster-init node)
sudo ami init -y --all-features --role control-plane-init

# Join an existing cluster as an HA Control Plane
sudo ami join https://<primary-ip>:6443 --token <token> --control-plane -y

# Join an existing cluster as a Worker Node
sudo ami join https://<primary-ip>:6443 --token <token> -y
```

One unified flow: the interactive picker selects the target (production or
sandbox) and every optional layer — storage, tuning, GitOps — asks first.
`--yes` keeps optional layers off; `--all-features` (or per-layer flags like
`--tune-apply`, `--gitops-bootstrap`, `--storage-disk <name>`) turns them on
explicitly.

---

## 🚀 Key Features

* **Single Static Binary**: Zero external runtime dependencies. Self-contained Day-1 installer and Day-2 host daemon.
* **Headless Kubernetes**: Deploys lightweight K3s stripped of legacy overhead (no Traefik, no ServiceLB, no flannel).
* **Cilium eBPF Host-Routing**: Native eBPF replacing `kube-proxy` for line-rate packet processing, direct host-routing, and optional WireGuard transparent encryption.
* **Autonomous Kernel Tuner (Day-2 Daemon)**:
  * Uses Linux `inotify` on Kubelet pod directories combined with local mTLS Kubelet API (`https://127.0.0.1:10250/pods`).
  * **0% CPU in idle mode** — wakes up purely on container scheduling events.
  * Dynamically computes and applies optimal `sysctl`/`sysfs` invariants (e.g. `vm.max_map_count`, `net.core.somaxconn`, `TCP BBR`) based on pod annotations (`amiterra.io/tuning-role`).
  * Automatic rollback to baseline factory settings when workloads terminate or migrate.
* **Explicit, reversible host tuning (`ami tune`)**:
  * Parameter sources live in [`tuning/`](tuning/) (platform / performance / limits) and are embedded at build time.
  * `ami init` applies only minimal platform prep; performance profile is opt-in (`ami tune apply`) and shows which OS subsystems change plus a docs link.

---

## 🛠 Command Reference

| Command | Description |
| :--- | :--- |
| `ami init` | Initialize environment (Production Server or Local Dev Workstation) |
| `ami join <url>` | Join an existing cluster as Control-Plane (`--control-plane`) or Worker |
| `ami up` / `ami down` | Start / stop node services or the local sandbox |
| `ami status` | Context-aware health of the active environment (`--json` for scripts) |
| `ami doctor` | Preflight diagnostics (kernel, cgroups v2, eBPF BTF, BBR); alias `preflight` |
| `ami tune` | Inspect / apply / roll back host performance tuning (opt-in, reversible) |
| `ami gitops` | Bootstrap Flux + Git binding (`apply`/`bootstrap`), deliberate rebind (`retarget`), live sync state (`status`) |
| `ami join-command` | Print the full node-join command (reveals the cluster token on demand) |
| `ami storage` | Storage tier inventory, Order/Improve plan, opt-in LVM prepare |
| `ami uninstall` | Cleanly remove components, revert sysctl profiles, restore host state |

Full reference: [`docs/public/`](docs/public/) — quickstart, safety model, and FAQ.

---

## 🏗 Building from Source

### Prerequisites
* Rust 1.85+ (Edition 2024)
* Docker (for cross-compiling Linux release binaries on macOS)
* QEMU (for running the local multi-node test cluster)

### Build Targets

```bash
# Build native binary for current machine
make build

# Run unit and integration tests
make test

# Cross-compile distribution binaries (macOS + Linux x86_64 and arm64 via Docker)
make dist

# Run complete end-to-end multi-node lifecycle test in local QEMU VMs (Ubuntu 26.04)
make test-cluster
```

---

## 🧪 Local Multi-Node Test Suite

Amiterra CLI includes a self-contained local multi-node test environment running on Ubuntu 26.04 Resolute via QEMU:

```bash
# Spin up two minimal test instances using instant Copy-on-Write overlays (~10s)
make cluster-up

# Check running instances
make cluster-status

# SSH into node 1 or node 2
make cluster-ssh NODE=1

# Stop cluster and cleanly wipe temporary storage
make cluster-down
```

### QEMU fidelity sandbox (single node)

`ami init` can target a production-like Ubuntu micro-VM (real kernel, sysctl, `ami tune`):

```bash
# Requires qemu (brew install qemu / apt install qemu-system)
./scripts/sandbox-vm.sh up      # boot single-node CoW VM
./scripts/sandbox-vm.sh ssh     # login as ubuntu
./scripts/sandbox-vm.sh down    # stop and wipe ephemeral disk
```

Container sandbox remains the fastest first-touch path (~60s, zero host pollution).

---

## 📄 License & Trademark

* **License:** Distributed under the **Functional Source License, Version 1.1, ALv2 Future License ([FSL-1.1-ALv2](LICENSE))**.
  * **Free to use, view, modify, and redistribute** for personal, academic, and internal production operations.
  * **Commercial Protection:** You may not make the software available to others as a competing commercial product or managed hosting service.
  * **Automatic Open Source Conversion:** On the second anniversary of each version release, that specific version automatically and irrevocably transforms into the **Apache License, Version 2.0 (ALv2)**.
* **Copyright:** Copyright © 2026 Evgenii Myzgin. All rights reserved.
* **Trademarks:** **Amiterra™**, **Amiterra Technologies™**, and **ami™** are trademarks of Evgenii Myzgin. Refer to [TRADEMARK.md](TRADEMARK.md) for brand usage and guidelines.
