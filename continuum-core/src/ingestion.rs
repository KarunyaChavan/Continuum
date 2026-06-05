//! Provider metadata ingestion.
//!
//! Converts browser-extension observations into typed graph nodes and
//! dependency edges. The ingestion layer keeps extraction details out of the
//! simulation engine while preserving a deterministic graph shape for tests and
//! UI rendering.

use petgraph::graph::NodeIndex;
use serde::{Deserialize, Serialize};

use crate::graph::{ContinuumEngine, DependencyEdge, EdgeType, IdentityNode, NodeType};

/// Payload sent by the browser extension representing inferred identity
/// metadata from a specific provider session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInferencePayload {
    /// Stable provider identifier from the extension manifest.
    pub provider_id: String,
    /// Stable identity-anchor node id for the signed-in account.
    pub anchor_id: String,
    /// Human-readable account label for the identity anchor.
    pub anchor_name: String,
    /// Recovery email addresses configured on the provider account.
    #[serde(default)]
    pub recovery_emails: Vec<String>,
    /// Recovery phone numbers configured on the provider account.
    #[serde(default)]
    pub recovery_phones: Vec<String>,
    /// Downstream apps or services using this provider for SSO.
    #[serde(default)]
    pub connected_services: Vec<String>,
    /// Whether MFA appears enabled for this provider account.
    #[serde(default)]
    pub mfa_enabled: bool,
    /// Whether passkeys appear enabled for this provider account.
    #[serde(default)]
    pub passkey_enabled: bool,
}

impl ContinuumEngine {
    /// Ingests a provider payload and updates the graph with inferred
    /// relationships.
    pub fn ingest_provider_payload(
        &mut self,
        payload: ProviderInferencePayload,
    ) -> Result<(), String> {
        // 1. Find or create the primary anchor node
        let anchor_idx = self.find_or_create_node(
            &payload.anchor_id,
            &payload.anchor_name,
            NodeType::IdentityAnchor,
            0.15, // Default vulnerability for an anchor
        );

        // 2. Adjust vulnerability based on MFA
        let mut base_vuln: f64 = 0.15;
        if payload.mfa_enabled {
            base_vuln -= 0.05;
        }
        if payload.passkey_enabled {
            base_vuln -= 0.05;
        }

        // Update the anchor's vulnerability
        if let Some(node) = self.graph.node_weight_mut(anchor_idx) {
            node.base_vulnerability = base_vuln.max(0.01);
        }

        // 3. Create an auth-provider node for services that use this account
        // as a sign-in authority.
        let auth_provider_id = format!("{}-sso", payload.provider_id);
        let auth_provider_name = format!("{} SSO", payload.anchor_name);
        let auth_provider_idx = self.find_or_create_node(
            &auth_provider_id,
            &auth_provider_name,
            NodeType::AuthProvider,
            0.10,
        );
        self.ensure_edge(
            anchor_idx,
            auth_provider_idx,
            EdgeType::AuthenticationDependency,
            0.95,
        );

        // 4. Map recovery emails as new anchors that provide RecoveryAuthority.
        for email in payload.recovery_emails {
            let email_id = format!(
                "recovery-{}",
                stable_node_fragment(&email)
            );
            let rec_idx = self.find_or_create_node(
                &email_id,
                &format!("Recovery: {}", email),
                NodeType::IdentityAnchor,
                0.12,
            );
            self.ensure_edge(
                rec_idx,
                anchor_idx,
                EdgeType::RecoveryAuthority,
                0.60,
            );
        }

        // 5. Map recovery phones as physical devices providing RecoveryAuthority.
        for phone in payload.recovery_phones {
            let phone_id = format!("phone-{}", stable_node_fragment(&phone));
            let phone_idx = self.find_or_create_node(
                &phone_id,
                &format!("Phone: {}", phone),
                NodeType::PhysicalDevice,
                0.08,
            );
            self.ensure_edge(
                phone_idx,
                anchor_idx,
                EdgeType::RecoveryAuthority,
                0.50,
            );
        }

        // 6. Map connected apps/services as SSO targets. These are the
        // accounts where "Sign in with Google" creates blast-radius risk.
        for service in payload.connected_services {
            let service_id = format!(
                "service-{}",
                stable_node_fragment(&service)
            );
            let service_idx = self.find_or_create_node(
                &service_id,
                &service,
                NodeType::TargetService,
                0.08,
            );
            self.ensure_edge(
                auth_provider_idx,
                service_idx,
                EdgeType::SsoTrust,
                0.90,
            );
        }

        Ok(())
    }

    /// Finds a node by id, or creates it when absent.
    fn find_or_create_node(
        &mut self,
        id: &str,
        name: &str,
        node_type: NodeType,
        vuln: f64,
    ) -> NodeIndex {
        for node_idx in self.graph.node_indices() {
            if self.graph[node_idx].id == id {
                return node_idx;
            }
        }
        self.add_node(IdentityNode {
            id: id.to_string(),
            name: name.to_string(),
            node_type,
            base_vulnerability: vuln,
        })
    }

    /// Ensures a typed edge exists between two nodes, updating the existing
    /// edge when one already connects the same endpoints.
    fn ensure_edge(
        &mut self,
        source: NodeIndex,
        target: NodeIndex,
        edge_type: EdgeType,
        weight: f64,
    ) {
        if let Some(edge_idx) = self.graph.find_edge(source, target) {
            if let Some(edge_weight) = self.graph.edge_weight_mut(edge_idx) {
                edge_weight.edge_type = edge_type;
                edge_weight.propagation_weight = weight;
            }
        } else {
            self.add_edge(
                source,
                target,
                DependencyEdge {
                    edge_type,
                    propagation_weight: weight,
                },
            );
        }
    }
}

/// Converts arbitrary observed text into a stable local graph id fragment.
fn stable_node_fragment(value: &str) -> String {
    let mut fragment = String::new();
    let mut previous_dash = false;

    for ch in value.chars().flat_map(|c| c.to_lowercase()) {
        if ch.is_ascii_alphanumeric() {
            fragment.push(ch);
            previous_dash = false;
        } else if !previous_dash {
            fragment.push('-');
            previous_dash = true;
        }
    }

    let trimmed = fragment.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ingestion() {
        let mut engine = ContinuumEngine::new();
        let payload = ProviderInferencePayload {
            provider_id: "google_account".into(),
            anchor_id: "primary-test".into(),
            anchor_name: "Test Primary".into(),
            recovery_emails: vec!["backup@proton.me".into()],
            recovery_phones: vec!["+15550100".into()],
            connected_services: vec!["GitHub".into(), "Notion".into()],
            mfa_enabled: true,
            passkey_enabled: false,
        };

        engine.ingest_provider_payload(payload).unwrap();

        assert_eq!(engine.graph.node_count(), 6);
        assert_eq!(engine.graph.edge_count(), 5);
    }

    #[test]
    fn test_stable_node_fragment() {
        assert_eq!(
            stable_node_fragment("GitHub / Work"),
            "github-work"
        );
        assert_eq!(
            stable_node_fragment("+1 (555) 0100"),
            "1-555-0100"
        );
    }
}
