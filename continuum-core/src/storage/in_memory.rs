use anyhow;
use petgraph::graph::DiGraph;
use serde::{Deserialize, Serialize};

use crate::graph::{DependencyEdge, IdentityNode};

/// Simple in-memory store used for tests and scaffolding.
#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct InMemoryStore {
    // Serialized graph bytes stored in memory.
    data: Option<Vec<u8>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self {
            data: None,
        }
    }
}

impl crate::storage::Storage for InMemoryStore {
    fn save_graph(&mut self, graph: &DiGraph<IdentityNode, DependencyEdge>) -> anyhow::Result<()> {
        let bytes = bincode::serialize(graph)?;
        self.data = Some(bytes);
        Ok(())
    }

    fn load_graph(&self) -> anyhow::Result<DiGraph<IdentityNode, DependencyEdge>> {
        if let Some(ref bytes) = self.data {
            let g: DiGraph<IdentityNode, DependencyEdge> = bincode::deserialize(bytes)?;
            Ok(g)
        } else {
            Ok(DiGraph::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::NodeType;
    use crate::storage::Storage;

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
