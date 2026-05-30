use continuum_core::graph::{ContinuumEngine, DependencyEdge, IdentityNode, NodeType};

#[test]
fn end_to_end_compromise_scenario() {
    let mut engine = ContinuumEngine::new();

    let primary = engine.add_node(IdentityNode {
        id: "primary".into(),
        name: "PrimaryEmail".into(),
        node_type: NodeType::IdentityAnchor,
        base_vulnerability: 0.1,
    });
    let gh = engine.add_node(IdentityNode {
        id: "gh".into(),
        name: "GitHub".into(),
        node_type: NodeType::TargetService,
        base_vulnerability: 0.05,
    });
    let bank = engine.add_node(IdentityNode {
        id: "bank".into(),
        name: "Bank".into(),
        node_type: NodeType::TargetService,
        base_vulnerability: 0.02,
    });

    engine.add_edge(
        primary,
        gh,
        DependencyEdge {
            edge_type: continuum_core::graph::EdgeType::RecoveryAuthority,
            propagation_weight: 0.8,
        },
    );
    engine.add_edge(
        primary,
        bank,
        DependencyEdge {
            edge_type: continuum_core::graph::EdgeType::RecoveryAuthority,
            propagation_weight: 0.3,
        },
    );

    let (blast, compromised) = engine.run_compromised_primary(primary, 0.4);
    assert!(blast > 0.0);
    assert!(!compromised.is_empty());
}
