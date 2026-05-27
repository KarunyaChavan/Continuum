//! Simulation helpers and scenario orchestrators.
//!
//! Provides higher-level convenience APIs for executing reproducible
//! attack and compromise simulations on the identity graph.
//!
//! These utilities compose lower-level graph operations into deterministic
//! MVP security scenarios for testing and analysis.
use petgraph::graph::NodeIndex;

use crate::config::CONFIG;
use crate::graph::ContinuumEngine;

impl ContinuumEngine {
    /// Executes the "Compromised Primary Email" attack scenario.
    ///
    /// Propagates compromise risk starting from the supplied primary
    /// identity node and computes the resulting blast radius.
    ///
    /// # Arguments
    ///
    /// * `primary` - Node index representing the compromised identity.
    /// * `threshold` - Minimum compromise probability required for a node to be
    ///   classified as compromised.
    ///
    /// # Returns
    ///
    /// Returns a tuple containing:
    ///
    /// * `blast_radius` - Fraction of affected nodes in the graph.
    /// * `compromised_nodes` - Collection of nodes whose compromise probability
    ///   meets or exceeds `threshold`.
    pub fn run_compromised_primary(
        &self,
        primary: NodeIndex,
        threshold: f64,
    ) -> (f64, Vec<NodeIndex>) {
        let risks = self.propagate_risk(primary, CONFIG.default_start_prob);

        let blast = self.blast_radius(&risks, threshold);

        let compromised_nodes: Vec<NodeIndex> = risks
            .into_iter()
            .filter(|(_, prob)| *prob >= threshold)
            .map(|(node_idx, _)| node_idx)
            .collect();

        (blast, compromised_nodes)
    }
}
