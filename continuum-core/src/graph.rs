//! Continuum core graph model.
//!
//! The graph models identity anchors, authentication providers, devices and
//! target services as nodes and directed dependency edges that describe how
//! compromise risk propagates across the user's digital ecosystem.
//!
//! Public APIs here are intentionally small and well-documented to ensure the
//! Rust core can be audited and exercised by tests and the application layer.
use std::collections::{HashMap, VecDeque};

use petgraph::algo::kosaraju_scc;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};

/// Node kind in the Continuum dependency graph.
///
/// # Variants
///
/// - `IdentityAnchor`: primary email or account controlling identity.
/// - `AuthProvider`: third-party authentication/SSO provider.
/// - `TargetService`: services that depend on identity (banking, github).
/// - `PhysicalDevice`: devices used for recovery or second factors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeType {
    IdentityAnchor,
    AuthProvider,
    TargetService,
    PhysicalDevice,
}

/// A single identity graph node.
///
/// # Fields
///
/// * `id` - Opaque local identifier. Not intended to be globally unique.
/// * `name` - Human-readable label for UI and logs.
/// * `node_type` - Category of the node for heuristics and reporting.
/// * `base_vulnerability` - Baseline vulnerability estimate in `[0,1]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityNode {
    /// Opaque node identifier (local only).
    pub id: String,
    /// Human-friendly name for UI and logs.
    pub name: String,
    /// The category/type of this node.
    pub node_type: NodeType,
    /// Baseline vulnerability score in [0,1]. Used for local inference.
    pub base_vulnerability: f64,
}

/// The kind of relationship a directed edge models.
///
/// These variants match the four dependency types described in the spec:
/// recovery authority, SSO trust, authentication dependency, and fallback
/// ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeType {
    /// Source node can initiate recovery of the target (e.g. email → service).
    RecoveryAuthority,
    /// Source is an SSO provider for the target service.
    SsoTrust,
    /// Target requires the source for day-to-day authentication.
    AuthenticationDependency,
    /// Source acts as a fallback access path if the target's primary auth
    /// fails.
    FallbackOwnership,
}

/// Directed dependency edge containing relationship type and propagation
/// weight.
///
/// The `propagation_weight` models how much compromise probability is
/// transmitted from the source node to the target node. Values should be in
/// the `[0,1]` interval where `0.0` means no propagation and `1.0` means full
/// propagation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyEdge {
    /// The nature of the dependency relationship between the two nodes.
    pub edge_type: EdgeType,
    /// Weight applied when propagating compromise probability.
    /// Should be in the range [0,1].
    pub propagation_weight: f64,
}

/// Core graph engine. Keeps the directed graph and provides simulation helpers.
pub struct ContinuumEngine {
    /// Internal directed graph storing nodes and edges.
    ///
    /// Tests may access this directly for convenience, but higher-level code
    /// should use the API methods provided on `ContinuumEngine`.
    pub graph: DiGraph<IdentityNode, DependencyEdge>,
}

type RiskMap = HashMap<NodeIndex, f64>;

impl ContinuumEngine {
    /// Create a new, empty engine.
    ///
    /// # Returns
    ///
    /// A `ContinuumEngine` instance with an empty directed graph.
    pub fn new() -> Self {
        Self {
            graph: DiGraph::new(),
        }
    }

    /// Add a node to the graph and return its `NodeIndex`.
    ///
    /// # Arguments
    ///
    /// * `node` - The `IdentityNode` to insert into the graph.
    ///
    /// # Returns
    ///
    /// The `NodeIndex` assigned to the inserted node.
    pub fn add_node(&mut self, node: IdentityNode) -> NodeIndex {
        self.graph.add_node(node)
    }

    /// Add a directed edge from `from` -> `to` with the provided metadata.
    ///
    /// # Arguments
    ///
    /// * `from` - Source node index.
    /// * `to` - Target node index.
    /// * `edge` - Metadata attached to the directed edge.
    pub fn add_edge(&mut self, from: NodeIndex, to: NodeIndex, edge: DependencyEdge) {
        self.graph.add_edge(from, to, edge);
    }

    /// Propagate compromise probabilities starting from `start` node.
    ///
    /// This performs a BFS-like propagation where each outgoing edge multiplies
    /// the current node's compromise probability by the edge's
    /// `propagation_weight`. The algorithm is monotonic: a node's stored risk
    /// only increases when a higher propagated value is found.
    ///
    /// # Arguments
    ///
    /// * `start` - Index of the node where compromise originates.
    /// * `start_prob` - Initial compromise probability for `start` in [0,1].
    ///
    /// # Returns
    ///
    /// Mapping from `NodeIndex` to propagated compromise probability.
    pub fn propagate_risk(&self, start: NodeIndex, start_prob: f64) -> RiskMap {
        let mut risks: RiskMap = HashMap::new();
        let mut queue: VecDeque<NodeIndex> = VecDeque::new();

        risks.insert(start, start_prob);
        queue.push_back(start);

        while let Some(current_node) = queue.pop_front() {
            let current_prob = *risks.get(&current_node).unwrap_or(&0.0);

            for edge in self.graph.edges(current_node) {
                let target = edge.target();
                let weight = edge.weight().propagation_weight;
                let propagated = current_prob * weight;

                let entry = risks.entry(target).or_insert(0.0);
                if propagated > *entry {
                    *entry = propagated;
                    queue.push_back(target);
                }
            }
        }

        risks
    }

    /// Compute the blast radius: fraction of nodes whose propagated risk is at
    /// or above `threshold`.
    ///
    /// # Arguments
    ///
    /// * `risks` - Map returned by `propagate_risk`.
    /// * `threshold` - Probability threshold for counting a node as
    ///   compromised.
    ///
    /// # Returns
    ///
    /// Fraction in `[0,1]` representing the proportion of nodes affected.
    pub fn blast_radius(&self, risks: &RiskMap, threshold: f64) -> f64 {
        let total_nodes = self.graph.node_count() as f64;
        if total_nodes == 0.0 {
            return 0.0;
        }

        let compromised_count = risks.iter().filter(|(_, &r)| r >= threshold).count() as f64;
        compromised_count / total_nodes
    }

    /// Return strongly-connected components with more than one node. These
    /// often indicate circular recovery/dependency deadlocks worth
    /// flagging.
    pub fn find_cycles(&self) -> Vec<Vec<NodeIndex>> {
        let components = kosaraju_scc(&self.graph);
        components.into_iter().filter(|c| c.len() > 1).collect()
    }
}

impl Default for ContinuumEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CONFIG;

    #[test]
    fn test_basic_propagation_and_blast() {
        let mut engine = ContinuumEngine::new();

        let a = engine.add_node(IdentityNode {
            id: "a".into(),
            name: "PrimaryEmail".into(),
            node_type: NodeType::IdentityAnchor,
            base_vulnerability: 0.1,
        });

        let b = engine.add_node(IdentityNode {
            id: "b".into(),
            name: "GitHub".into(),
            node_type: NodeType::TargetService,
            base_vulnerability: 0.05,
        });

        let c = engine.add_node(IdentityNode {
            id: "c".into(),
            name: "Bank".into(),
            node_type: NodeType::TargetService,
            base_vulnerability: 0.02,
        });

        engine.add_edge(
            a,
            b,
            DependencyEdge {
                edge_type: EdgeType::RecoveryAuthority,
                propagation_weight: 0.8,
            },
        );
        engine.add_edge(
            b,
            c,
            DependencyEdge {
                edge_type: EdgeType::AuthenticationDependency,
                propagation_weight: 0.5,
            },
        );

        let risks = engine.propagate_risk(a, CONFIG.default_start_prob);
        let rb = risks.get(&b).cloned().unwrap_or(0.0);
        assert!(rb > 0.7);

        let rc = risks.get(&c).cloned().unwrap_or(0.0);
        assert!(rc > 0.3);

        let br = engine.blast_radius(
            &risks,
            CONFIG.default_compromise_threshold,
        );
        assert!(br > 0.0);
    }
}
