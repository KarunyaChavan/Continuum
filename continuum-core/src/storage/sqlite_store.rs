use anyhow;
use petgraph::graph::DiGraph;
use rusqlite::{params, Connection, OptionalExtension};

use crate::graph::{DependencyEdge, IdentityNode};

pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    /// Open or create a database at the given path and prepare schema.
    /// Uses an `objects` table for stored blobs and a `meta` table for
    /// key/value metadata. This schema is forward-looking and replaces the
    /// older single-row `continuum_store` layout.
    pub fn open(path: &str) -> anyhow::Result<Self> {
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

        // Backwards-compat: migrate old `continuum_store` single-row blob
        // into the `objects` table if it exists.
        let mut stmt = conn.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='continuum_store';",
        )?;
        let has_old = stmt.exists(params![])?;
        drop(stmt);

        if has_old {
            if let Ok(Some(blob)) = conn
                .query_row(
                    "SELECT blob FROM continuum_store WHERE id = 1",
                    params![],
                    |r| r.get::<usize, Vec<u8>>(0),
                )
                .optional()
            {
                conn.execute(
                    "INSERT OR REPLACE INTO objects (id, blob, created_at) VALUES ('graph', ?1, \
                     strftime('%s','now'))",
                    params![blob],
                )?;
            }
            // Drop old table to avoid confusion.
            conn.execute_batch("DROP TABLE IF EXISTS continuum_store;")?;
        }

        Ok(Self {
            conn,
        })
    }
}

impl crate::storage::Storage for SqliteStore {
    fn save_graph(&mut self, graph: &DiGraph<IdentityNode, DependencyEdge>) -> anyhow::Result<()> {
        let bytes = bincode::serialize(graph)?;
        // nonce is NULL for plaintext store
        self.conn.execute(
            "INSERT OR REPLACE INTO objects (id, nonce, blob, created_at) VALUES ('graph', NULL, \
             ?1, strftime('%s','now'))",
            params![bytes],
        )?;
        Ok(())
    }

    fn load_graph(&self) -> anyhow::Result<DiGraph<IdentityNode, DependencyEdge>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT blob FROM objects WHERE id = 'graph'",
                params![],
                |r| r.get::<usize, Vec<u8>>(0),
            )
            .optional()?;

        if let Some(bytes) = blob {
            let g: DiGraph<IdentityNode, DependencyEdge> = bincode::deserialize(&bytes)?;
            Ok(g)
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
    fn sqlite_roundtrip() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();

        let mut store = SqliteStore::open(&path).unwrap();

        let mut g = DiGraph::new();
        let _a = g.add_node(IdentityNode {
            id: "a".into(),
            name: "A".into(),
            node_type: NodeType::IdentityAnchor,
            base_vulnerability: 0.1,
        });

        store.save_graph(&g).unwrap();
        let g2 = store.load_graph().unwrap();
        assert_eq!(g.node_count(), g2.node_count());
    }
}
