//! Shared library for `amiterra` (client) and `amiterra-release` (CI/maintainer tool).
//!
//! Design Doc 0036: the *customer* binary links verification and update only.
//! Key generation and signing live exclusively in the `amiterra-release` binary
//! and never ship inside `dist/` artifacts.

pub mod cluster;
pub mod release;
pub mod secret;

// FlatBuffers generated bindings (R11 wire format). Registered at crate root
// because flatc output references `crate::<file>_generated::*`. Regenerate:
//   flatc --rust -I schemas/cluster/v1 -o src/cluster/fbs schemas/cluster/v1/*.fbs
#[path = "cluster/fbs/envelope_generated.rs"]
pub mod envelope_generated;
#[path = "cluster/fbs/bootstrap_generated.rs"]
pub mod bootstrap_generated;
#[path = "cluster/fbs/payloads_generated.rs"]
pub mod payloads_generated;
#[allow(unused_imports)]
#[path = "cluster/fbs/uplink_generated.rs"]
pub mod uplink_generated;

/// Version reported by `--version` / health checks.
///
/// Release CI sets `AMITERRA_RELEASE_VERSION` (e.g. `v0.1.0-rc.6`) so the
/// binary matches `release-manifest.json`; local dev builds fall back to the
/// crate version from Cargo.toml.
pub const VERSION: &str = match option_env!("AMITERRA_RELEASE_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};
