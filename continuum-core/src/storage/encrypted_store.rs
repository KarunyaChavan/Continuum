use anyhow;
use petgraph::graph::DiGraph;
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use crate::graph::{DependencyEdge, IdentityNode};

/// Encrypted store that uses Argon2-derived key and XChaCha20-Poly1305 AEAD
/// to encrypt stored blobs. The salt and algorithm info are persisted in
/// the `meta` table so the key can be re-derived on open.
pub struct EncryptedSqliteStore {
    conn: Connection,
    key: Zeroizing<Vec<u8>>,
}

impl EncryptedSqliteStore {
    /// Create a new encrypted store at `path`, deriving a fresh salt from
    /// `passphrase` and storing the salt in `meta`.
    pub fn create_new(path: &str, passphrase: &str) -> anyhow::Result<Self> {
        use bincode;

        use crate::crypto::{Argon2KeyManager, Argon2Params};

        let conn = Connection::open(path)?;
        conn.execute_batch(
            "BEGIN;
             CREATE TABLE IF NOT EXISTS objects (
                 id TEXT PRIMARY KEY,
                 nonce BLOB,
                 blob BLOB NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS meta (
                 k TEXT PRIMARY KEY,
                 v BLOB NOT NULL
             );
             COMMIT;",
        )?;

        // Derive key and get salt to persist; also persist Argon2 params.
        let mut km = Argon2KeyManager::new();
        let params = Argon2Params::default();
        let salt = km.derive_key_and_salt(passphrase)?;
        let key_bytes = km.key_bytes().unwrap().to_vec();

        // Persist salt and params in meta
        let params_blob = bincode::serialize(&params)?;
        conn.execute(
            "INSERT OR REPLACE INTO meta (k,v) VALUES ('salt', ?1)",
            params![salt],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO meta (k,v) VALUES ('argon2_params', ?1)",
            params![params_blob],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO meta (k,v) VALUES ('aead','xchacha20poly1305')",
            params![b"1"],
        )?;

        Ok(Self {
            conn,
            key: Zeroizing::new(key_bytes),
        })
    }

    /// Open an existing encrypted store and derive key from the provided
    /// `passphrase` using the persisted salt.
    pub fn open_existing(path: &str, passphrase: &str) -> anyhow::Result<Self> {
        use bincode;

        use crate::crypto::{Argon2KeyManager, Argon2Params};

        let conn = Connection::open(path)?;

        // Read salt from meta
        let salt: Vec<u8> = conn.query_row(
            "SELECT v FROM meta WHERE k = 'salt'",
            params![],
            |r| r.get::<usize, Vec<u8>>(0),
        )?;

        // Attempt to read persisted Argon2 params; fall back to defaults.
        let params_blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM meta WHERE k = 'argon2_params'",
                params![],
                |r| r.get::<usize, Vec<u8>>(0),
            )
            .optional()?;

        let params = if let Some(pb) = params_blob {
            bincode::deserialize::<Argon2Params>(&pb)?
        } else {
            Argon2Params::default()
        };

        let mut km = Argon2KeyManager::new();
        km.derive_key_with_salt_and_params(passphrase, &salt, &params)?;
        let key_bytes = km.key_bytes().unwrap().to_vec();

        Ok(Self {
            conn,
            key: Zeroizing::new(key_bytes),
        })
    }

    fn aead(&self) -> chacha20poly1305::XChaCha20Poly1305 {
        use chacha20poly1305::aead::KeyInit;
        use chacha20poly1305::{Key, XChaCha20Poly1305};
        let key = Key::from_slice(&self.key);
        XChaCha20Poly1305::new(key)
    }

    fn encrypt_blob(&self, plaintext: &[u8]) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::XNonce;
        use rand::rngs::OsRng;
        use rand::RngCore;

        let aead = self.aead();
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);

        // Use object id as AAD
        let aad = b"graph";
        let ciphertext = aead
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| anyhow::anyhow!(e))?;

        Ok((nonce_bytes.to_vec(), ciphertext))
    }

    fn decrypt_blob(&self, nonce: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        use chacha20poly1305::XNonce;

        if nonce.len() != 24 {
            return Err(anyhow::anyhow!("invalid nonce length"));
        }
        let nonce = XNonce::from_slice(nonce);
        let aead = self.aead();
        let aad = b"graph";
        let plaintext = aead
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok(plaintext)
    }
}

impl crate::storage::Storage for EncryptedSqliteStore {
    fn save_graph(&mut self, graph: &DiGraph<IdentityNode, DependencyEdge>) -> anyhow::Result<()> {
        let plaintext = bincode::serialize(graph)?;
        let (nonce, blob) = self.encrypt_blob(&plaintext)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO objects (id, nonce, blob, created_at) VALUES ('graph', ?1, \
             ?2, strftime('%s','now'))",
            params![nonce, blob],
        )?;
        Ok(())
    }

    fn load_graph(&self) -> anyhow::Result<DiGraph<IdentityNode, DependencyEdge>> {
        let row: Option<(Option<Vec<u8>>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, blob FROM objects WHERE id = 'graph'",
                params![],
                |r| {
                    Ok((
                        r.get::<usize, Option<Vec<u8>>>(0)?,
                        r.get::<usize, Vec<u8>>(1)?,
                    ))
                },
            )
            .optional()?;

        if let Some((nonce_opt, bytes)) = row {
            if let Some(nonce) = nonce_opt {
                let plaintext = self.decrypt_blob(&nonce, &bytes)?;
                let g: DiGraph<IdentityNode, DependencyEdge> = bincode::deserialize(&plaintext)?;
                Ok(g)
            } else {
                // Plaintext legacy blob
                let g: DiGraph<IdentityNode, DependencyEdge> = bincode::deserialize(&bytes)?;
                Ok(g)
            }
        } else {
            Ok(DiGraph::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;
    use crate::graph::NodeType;
    use crate::storage::Storage;

    #[test]
    fn encrypt_migrate_and_open() {
        // Create a plain DB first
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();

        let mut plain = crate::storage::SqliteStore::open(&path).unwrap();
        let mut g = DiGraph::new();
        let _a = g.add_node(IdentityNode {
            id: "a".into(),
            name: "A".into(),
            node_type: NodeType::IdentityAnchor,
            base_vulnerability: 0.1,
        });
        plain.save_graph(&g).unwrap();

        // Now create encrypted store over the same path
        let mut enc = EncryptedSqliteStore::create_new(&path, "password").unwrap();
        // Re-encrypt existing plaintext blob if present
        if let Ok(Some(plain_blob)) = enc
            .conn
            .query_row(
                "SELECT blob FROM objects WHERE id = 'graph'",
                params![],
                |r| r.get::<usize, Vec<u8>>(0),
            )
            .optional()
        {
            // plain_blob is plaintext db blob; encrypt it and replace
            let plaintext_graph: DiGraph<IdentityNode, DependencyEdge> =
                bincode::deserialize(&plain_blob).unwrap();
            enc.save_graph(&plaintext_graph).unwrap();
        }

        // Open again using passphrase
        let enc2 = EncryptedSqliteStore::open_existing(&path, "password").unwrap();
        let g2 = enc2.load_graph().unwrap();
        assert_eq!(g2.node_count(), 1);
    }
}
