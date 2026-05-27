/// Cryptographic key manager abstraction.
///
/// Production implementations must never expose raw keys and must use secure
/// memory primitives. This crate provides a `NoopKeyManager` for development
/// and tests only.
pub trait KeyManager {
    /// Derive or unlock the encryption key used for storage. Implementations
    /// should return an opaque handle or keep the key in secure memory.
    fn derive_key(&mut self, passphrase: &str) -> anyhow::Result<()>;

    /// Clear any keys from memory.
    fn clear(&mut self);
}

/// Development key manager that does nothing secure — only for tests.
#[derive(Default, Debug, Clone)]
pub struct NoopKeyManager {
    pub unlocked: bool,
}

impl KeyManager for NoopKeyManager {
    fn derive_key(&mut self, _passphrase: &str) -> anyhow::Result<()> {
        self.unlocked = true;
        Ok(())
    }

    fn clear(&mut self) {
        self.unlocked = false;
    }
}

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Argon2id-based key manager. Derives a fixed-size key from a passphrase and
/// keeps it in zeroized memory while unlocked.
#[derive(Debug, Default)]
pub struct Argon2KeyManager {
    key: Option<Zeroizing<Vec<u8>>>,
}

impl Argon2KeyManager {
    /// Create a new manager with no key unlocked.
    pub fn new() -> Self {
        Self {
            key: None,
        }
    }

    /// Access the derived key bytes if unlocked. Returns `None` in tests and
    /// production code you should avoid exposing raw key material.
    #[allow(dead_code)]
    pub(crate) fn key_bytes(&self) -> Option<&[u8]> {
        self.key.as_ref().map(|k| k.as_slice())
    }
}

/// Configurable Argon2 parameters to allow persisting and reusing tuned
/// parameters across encrypt/open operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Argon2Params {
    pub time_cost: u32,
    /// Memory in KiB
    pub memory_kib: u32,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            time_cost: 3,
            memory_kib: 65536, // 64 MiB
            parallelism: 1,
        }
    }
}
impl Argon2KeyManager {
    /// Derive a key while allowing the caller to supply the salt bytes.
    /// This is useful for re-deriving a key from persisted salt values.
    pub fn derive_key_with_salt(&mut self, passphrase: &str, salt: &[u8]) -> anyhow::Result<()> {
        let params = Argon2Params::default();
        self.derive_key_with_salt_and_params(passphrase, salt, &params)
    }

    /// Derive a key using explicit Argon2 parameters and salt.
    pub fn derive_key_with_salt_and_params(
        &mut self,
        passphrase: &str,
        salt: &[u8],
        params: &Argon2Params,
    ) -> anyhow::Result<()> {
        use argon2::{Algorithm, Argon2, Params as AParams, Version};

        let aparams = AParams::new(
            params.memory_kib,
            params.time_cost,
            params.parallelism,
            Some(32),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        let arg = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            aparams,
        );

        let mut out = vec![0u8; 32];
        arg.hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|e| anyhow::anyhow!(e))?;

        self.key = Some(Zeroizing::new(out));
        Ok(())
    }

    /// Derive a new key and return the randomly generated salt used.
    pub fn derive_key_and_salt(&mut self, passphrase: &str) -> anyhow::Result<Vec<u8>> {
        use rand::rngs::OsRng;
        use rand::RngCore;

        let mut salt = vec![0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let params = Argon2Params::default();
        self.derive_key_with_salt_and_params(passphrase, &salt, &params)?;
        Ok(salt)
    }
}

impl KeyManager for Argon2KeyManager {
    fn derive_key(&mut self, passphrase: &str) -> anyhow::Result<()> {
        use argon2::{Algorithm, Argon2, Params as AParams, Version};
        use rand::rngs::OsRng;
        use rand::RngCore;

        // Derive a 32-byte key using Argon2id with a random salt.
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);

        // Use a reasonable default param set. Default: time=3, memory=64MiB,
        // parallelism=1.
        let params = Argon2Params::default();
        let aparams = AParams::new(
            params.memory_kib,
            params.time_cost,
            params.parallelism,
            Some(32),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        let arg = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            aparams,
        );

        let mut out = vec![0u8; 32];
        arg.hash_password_into(passphrase.as_bytes(), &salt, &mut out)
            .map_err(|e| anyhow::anyhow!(e))?;

        self.key = Some(Zeroizing::new(out));
        Ok(())
    }

    fn clear(&mut self) {
        self.key = None;
    }
}

#[cfg(test)]
mod argon_tests {
    use super::*;

    #[test]
    fn derive_and_clear() {
        let mut km = Argon2KeyManager::new();
        assert!(km.key_bytes().is_none());
        km.derive_key("correct horse battery staple").unwrap();
        let k = km.key_bytes().unwrap();
        assert_eq!(k.len(), 32);
        km.clear();
        assert!(km.key_bytes().is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_key_manager_behaviour() {
        let mut km = NoopKeyManager::default();
        assert!(!km.unlocked);
        km.derive_key("password").unwrap();
        assert!(km.unlocked);
        km.clear();
        assert!(!km.unlocked);
    }
}
