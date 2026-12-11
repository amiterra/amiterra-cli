//! Release integrity: manifest, vendor keyset, signatures, known-good store.
//!
//! Design Doc 0036 — distribution trust is independent of TLS and of the
//! runtime channel. Verification is fail-closed: an unknown required algorithm
//! or a missing keyset is a hard error, never a soft skip.
//!
//! This module is part of the *client* surface (verify + update). Signing and
//! key generation are intentionally **not** here — they live in the
//! `amiterra-release` binary so customer artifacts carry no key-handling code.

pub mod channel_trust;
pub mod cli;
pub mod keyset;
pub mod manifest;
pub mod transparency;
pub mod runtime_poller;
pub mod signing;
pub mod runtime_release;
pub mod store;
pub mod update;
pub mod verify;

pub use keyset::VendorKeyset;
pub use manifest::{ReleaseManifest, ReleaseTarget};
pub use runtime_release::RuntimeRelease;
pub use store::UpdateStore;
pub use verify::{verify_detached, verify_release_dir, VerifyError};
