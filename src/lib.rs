//! Shared library for `amiterra` (client) and `amiterra-release` (CI/maintainer tool).
//!
//! Design Doc 0036: the *customer* binary links verification and update only.
//! Key generation and signing live exclusively in the `amiterra-release` binary
//! and never ship inside `dist/` artifacts.

pub mod release;
