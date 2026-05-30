use petgraph::graph::DiGraph;

use crate::graph::{DependencyEdge, IdentityNode};

/// Storage trait abstracts persistence for the Continuum engine.
/// Implementations must ensure encryption and secure key handling in real
/// storage backends.
pub trait Storage {
    /// Persist the provided graph. Implementations decide the serialization
    /// format and encryption.
    fn save_graph(&mut self, graph: &DiGraph<IdentityNode, DependencyEdge>) -> anyhow::Result<()>;

    /// Load a graph previously saved. Returns an empty graph if nothing is
    /// stored.
    fn load_graph(&self) -> anyhow::Result<DiGraph<IdentityNode, DependencyEdge>>;
}

#[cfg(feature = "sqlite")]
mod encrypted_store;
mod in_memory;
#[cfg(feature = "sqlite")]
mod sqlite_store;

#[cfg(feature = "sqlite")]
pub use encrypted_store::EncryptedSqliteStore;
pub use in_memory::InMemoryStore;
#[cfg(feature = "sqlite")]
pub use sqlite_store::SqliteStore;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::NodeType;

    #[test]
    fn in_memory_store_roundtrip() {
        let mut store = InMemoryStore::new();
        let mut g = DiGraph::new();
        let a = g.add_node(IdentityNode {
            id: "a".into(),
            name: "A".into(),
            node_type: NodeType::IdentityAnchor,
            base_vulnerability: 0.1,
        });
        let b = g.add_node(IdentityNode {
            id: "b".into(),
            name: "B".into(),
            node_type: NodeType::TargetService,
            base_vulnerability: 0.05,
        });
        g.add_edge(
            a,
            b,
            DependencyEdge {
                edge_type: crate::graph::EdgeType::RecoveryAuthority,
                propagation_weight: 0.5,
            },
        );

        store.save_graph(&g).unwrap();
        let g2 = store.load_graph().unwrap();
        assert_eq!(g.node_count(), g2.node_count());
        assert_eq!(g.edge_count(), g2.edge_count());
    }
}
