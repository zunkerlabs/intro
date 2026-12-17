//! Operator configuration (TOML). SPEC § Operators, § Denial of service.

use std::net::SocketAddr;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use serde::Deserialize;

/// Server settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address to listen on (the onion service forwards here).
    pub listen: SocketAddr,
    /// This operator's `server_id` from the signed Server List, 64 hex.
    pub server_id: String,
    /// SQLite path, or `:memory:`.
    pub database: PathBuf,
    /// Proof-of-work difficulty, in leading zero bits.
    #[serde(default = "default_pow_bits")]
    pub pow_bits: u32,
    /// Per-handle fetch bucket size.
    #[serde(default = "default_rate_capacity")]
    pub rate_capacity: u32,
    /// Per-handle fetch refill, per hour.
    #[serde(default = "default_rate_per_hour")]
    pub rate_per_hour: u32,
    /// Most entries (served or not) one handle may have here.
    #[serde(default = "default_max_entries")]
    pub max_entries_per_handle: u32,
    /// This operator's Ed25519 operator key, as a 64-hex seed. Its public
    /// key MUST be the operator's `operator_pubkey` in the signed Server
    /// List. **Required to serve**: it signs a receipt for every Fetch
    /// (SPEC § 10), and an operator without it refuses Fetch. In split mode
    /// it also signs tickets (SPEC § 20). The seed is a secret: it never appears in
    /// `Debug` output ([`SecretSeed`]).
    #[serde(default)]
    pub operator_key: Option<SecretSeed>,
}

/// A secret hex seed from the configuration. Its `Debug` output is
/// redacted, so printing a [`Config`] cannot leak it.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SecretSeed(String);

impl SecretSeed {
    /// The hex text. Use only to build the key.
    fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretSeed(<redacted>)")
    }
}

pub use intro_core::params::DEFAULT_POW_BITS;

fn default_pow_bits() -> u32 {
    DEFAULT_POW_BITS
}
fn default_rate_capacity() -> u32 {
    10
}
fn default_rate_per_hour() -> u32 {
    20
}
fn default_max_entries() -> u32 {
    10_000
}

/// Why a configuration was rejected.
#[derive(Debug)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parses and checks a TOML configuration. Spec: none (configuration).
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let c: Config = toml::from_str(text).map_err(|e| ConfigError(e.to_string()))?;
        c.server_id_bytes()?;
        if c.pow_bits > 32 {
            return Err(ConfigError("pow_bits above 32 is not useful".into()));
        }
        if c.rate_capacity == 0 {
            return Err(ConfigError("rate_capacity must be at least 1".into()));
        }
        c.operator_signing_key()?;
        Ok(c)
    }

    /// The operator key, if configured. SPEC § 10, § 20.
    pub fn operator_signing_key(&self) -> Result<Option<SigningKey>, ConfigError> {
        self.operator_key
            .as_ref()
            .map(|k| {
                hex::decode(k.expose().trim())
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .map(|b| SigningKey::from_bytes(&b))
                    .ok_or_else(|| ConfigError("operator_key must be 64 hex characters".into()))
            })
            .transpose()
    }

    /// `server_id` as bytes. Spec: none (configuration).
    pub fn server_id_bytes(&self) -> Result<[u8; 32], ConfigError> {
        hex::decode(self.server_id.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ConfigError("server_id must be 64 hex characters".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "6161616161616161616161616161616161616161616161616161616161616161";

    fn toml(extra: &str) -> String {
        format!(
            "listen = \"127.0.0.1:0\"\nserver_id = \"{}\"\ndatabase = \":memory:\"\n{extra}",
            "aa".repeat(32)
        )
    }

    /// The signing seed never appears in `Debug` output of the config or of
    /// the seed, plain or pretty-printed, nor in a configuration error.
    #[test]
    fn operator_seed_is_never_printed() {
        let c = Config::from_toml(&toml(&format!("operator_key = \"{SEED}\"\n"))).unwrap();
        assert!(c.operator_signing_key().unwrap().is_some());
        for text in [
            format!("{c:?}"),
            format!("{c:#?}"),
            format!("{:?}", c.operator_key),
        ] {
            assert!(!text.contains(SEED), "{text}");
            assert!(!text.contains("6161"), "{text}");
        }
        assert!(format!("{c:?}").contains("<redacted>"));
        // A malformed seed is refused without echoing it.
        let bad = format!("{}zz", &SEED[..60]);
        let e = Config::from_toml(&toml(&format!("operator_key = \"{bad}\"\n")))
            .unwrap_err()
            .to_string();
        assert!(!e.contains(&bad[..8]), "{e}");
    }
}
