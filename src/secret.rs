//! Redacting wrapper for secret values (R22: secrets never reach logs).
//!
//! [`Debug`]/[`Display`] print `«redacted»`, so `tracing::debug!("{:?}")` on a
//! config struct cannot leak tokens. Serialization is transparent — persisted
//! config keeps its value — and [`SecretString::expose`] is the single,
//! explicit point of use.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A secret string that refuses to print itself.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The underlying value. Call only at the point of use (I/O, rendering).
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("«redacted»")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("«redacted»")
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Transparent on purpose: persisted config (0600) must keep the value.
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

/// Resolve a secret that is either the value itself or a path to a file
/// holding it (`--token /path/to/file` keeps the secret out of the process
/// list). An existing file wins over the literal value.
pub fn resolve_secret_or_file(value: SecretString) -> anyhow::Result<SecretString> {
    use anyhow::Context;
    use std::path::Path;

    let path = Path::new(value.expose());
    if path.is_file() {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read secret file {}", path.display()))?;
        let trimmed = content.trim();
        anyhow::ensure!(
            !trimmed.is_empty(),
            "secret file {} is empty",
            path.display()
        );
        return Ok(SecretString::new(trimmed));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_never_reveal() {
        let s = SecretString::new("super-secret-token");
        assert_eq!(format!("{s:?}"), "«redacted»");
        assert_eq!(format!("{s}"), "«redacted»");
    }

    #[test]
    fn serde_roundtrip_preserves_value() {
        let s = SecretString::new("super-secret-token");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"super-secret-token\"");
        let back: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(back.expose(), "super-secret-token");
    }

    #[test]
    fn struct_with_secret_is_redacted_in_debug() {
        // Fields are observed through the derived Debug output only.
        #[allow(dead_code)]
        #[derive(Debug)]
        struct Cfg {
            name: String,
            token: Option<SecretString>,
        }
        let cfg = Cfg {
            name: "node".into(),
            token: Some(SecretString::new("super-secret-token")),
        };
        let out = format!("{cfg:?}");
        assert!(out.contains("«redacted»"), "{out}");
        assert!(!out.contains("super-secret-token"), "{out}");
    }

    #[test]
    fn resolve_reads_file_and_prefers_it_over_literal() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("node-token");
        std::fs::write(&file, "abc123::server:xyz\n").unwrap();

        let from_file = resolve_secret_or_file(SecretString::new(file.display().to_string()))
            .unwrap();
        assert_eq!(from_file.expose(), "abc123::server:xyz");

        let literal = resolve_secret_or_file(SecretString::new("not-a-real-path-9f2c")).unwrap();
        assert_eq!(literal.expose(), "not-a-real-path-9f2c");

        let empty = dir.path().join("empty");
        std::fs::write(&empty, "  \n").unwrap();
        assert!(
            resolve_secret_or_file(SecretString::new(empty.display().to_string())).is_err(),
            "empty secret file must be refused"
        );
    }
}
