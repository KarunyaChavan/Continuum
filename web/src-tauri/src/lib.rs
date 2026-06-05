//! Continuum Tauri Application Library
//!
//! This module acts as the bridge between the desktop shell (Tauri) and the
//! local-first digital survivability engine (continuum-core). It manages
//! secure DB lifecycle, handles user commands, and maintains application state.
//!
//! # Architecture
//! - AppState: Holds the thread-safe connection to the SQLCipher encrypted
//!   store.
//! - Commands: Exposes IPC methods for graph CRUD, simulation, locking and
//!   unlocking.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use continuum_core::storage::{EncryptedSqliteStore, Storage};
use continuum_core::{ContinuumEngine, DependencyEdge, EdgeType, IdentityNode, NodeType, CONFIG};
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};

/// Serializable data representation of a node for the frontend.
#[derive(Serialize, Clone)]
pub struct UINode {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub node_type: String,
    pub base_vulnerability: f64,
}

/// Serializable data representation of an edge for the frontend.
#[derive(Serialize, Clone)]
pub struct UIEdge {
    pub source: usize,
    pub target: usize,
    pub edge_type: String,
    pub propagation_weight: f64,
}

/// Serializable digital survivability graph representation.
#[derive(Serialize, Clone)]
pub struct UIGraph {
    pub nodes: Vec<UINode>,
    pub edges: Vec<UIEdge>,
}

/// Complete report containing metrics and results of a compromise simulation.
#[derive(Serialize, Clone)]
pub struct SimulationReport {
    pub blast_radius: f64,
    pub compromised_nodes: Vec<usize>,
    pub risks: HashMap<usize, f64>,
    pub cycles: Vec<Vec<usize>>,
    pub centralization_index: f64,
    pub critical_nodes: Vec<usize>,
}

pub mod server;

/// Thread-safe global state for the Tauri application.
/// Manages the connection to the database and the graph engine in memory.
pub struct AppState {
    pub store: Mutex<Option<EncryptedSqliteStore>>,
    pub engine: Mutex<Option<ContinuumEngine>>,
    pub db_path: Mutex<Option<std::path::PathBuf>>,
}

impl AppState {
    /// Creates a new AppState with no database connection (locked state).
    fn new() -> Self {
        Self {
            store: Mutex::new(None),
            engine: Mutex::new(None),
            db_path: Mutex::new(None),
        }
    }
}

/// Populates the graph with a default survivability scenario mapping.
/// Represents a typical modern user's digital identity topology.
fn populate_default_graph(engine: &mut ContinuumEngine) {
    let gmail = engine.add_node(IdentityNode {
        id: "primary-gmail".into(),
        name: "Primary Gmail".into(),
        node_type: NodeType::IdentityAnchor,
        base_vulnerability: 0.15,
    });
    let yubikey = engine.add_node(IdentityNode {
        id: "yubikey".into(),
        name: "YubiKey 5C (MFA)".into(),
        node_type: NodeType::PhysicalDevice,
        base_vulnerability: 0.02,
    });
    let iphone = engine.add_node(IdentityNode {
        id: "iphone".into(),
        name: "iPhone (SMS/Authenticator)".into(),
        node_type: NodeType::PhysicalDevice,
        base_vulnerability: 0.08,
    });
    let sso = engine.add_node(IdentityNode {
        id: "google-sso".into(),
        name: "Google Auth SSO".into(),
        node_type: NodeType::AuthProvider,
        base_vulnerability: 0.10,
    });
    let github = engine.add_node(IdentityNode {
        id: "github".into(),
        name: "GitHub".into(),
        node_type: NodeType::TargetService,
        base_vulnerability: 0.08,
    });
    let proton = engine.add_node(IdentityNode {
        id: "recovery-proton".into(),
        name: "Recovery ProtonMail".into(),
        node_type: NodeType::IdentityAnchor,
        base_vulnerability: 0.12,
    });
    let bank = engine.add_node(IdentityNode {
        id: "chase-bank".into(),
        name: "Chase Banking".into(),
        node_type: NodeType::TargetService,
        base_vulnerability: 0.04,
    });
    let kraken = engine.add_node(IdentityNode {
        id: "kraken-exchange".into(),
        name: "Kraken Crypto Exchange".into(),
        node_type: NodeType::TargetService,
        base_vulnerability: 0.06,
    });

    // Establish dependencies
    engine.add_edge(
        gmail,
        sso,
        DependencyEdge {
            edge_type: EdgeType::AuthenticationDependency,
            propagation_weight: 0.95,
        },
    );
    engine.add_edge(
        sso,
        github,
        DependencyEdge {
            edge_type: EdgeType::SsoTrust,
            propagation_weight: 0.90,
        },
    );
    engine.add_edge(
        gmail,
        github,
        DependencyEdge {
            edge_type: EdgeType::RecoveryAuthority,
            propagation_weight: 0.85,
        },
    );
    engine.add_edge(
        gmail,
        bank,
        DependencyEdge {
            edge_type: EdgeType::RecoveryAuthority,
            propagation_weight: 0.75,
        },
    );
    engine.add_edge(
        gmail,
        proton,
        DependencyEdge {
            edge_type: EdgeType::RecoveryAuthority,
            propagation_weight: 0.60,
        },
    );
    engine.add_edge(
        proton,
        gmail,
        DependencyEdge {
            edge_type: EdgeType::RecoveryAuthority,
            propagation_weight: 0.60, // Circular deadlock recovery chain
        },
    );
    engine.add_edge(
        yubikey,
        sso,
        DependencyEdge {
            edge_type: EdgeType::FallbackOwnership,
            propagation_weight: 0.15,
        },
    );
    engine.add_edge(
        iphone,
        gmail,
        DependencyEdge {
            edge_type: EdgeType::AuthenticationDependency,
            propagation_weight: 0.70,
        },
    );
    engine.add_edge(
        gmail,
        kraken,
        DependencyEdge {
            edge_type: EdgeType::RecoveryAuthority,
            propagation_weight: 0.80,
        },
    );
}

/// Unlocks the vault by decrypting or creating a SQLite database using the
/// passphrase. Automatically seeds default mock data if the database is newly
/// initialized.
#[tauri::command]
fn unlock_db(
    app_handle: AppHandle,
    state: State<'_, Arc<AppState>>,
    passphrase: String,
) -> Result<String, String> {
    if passphrase.trim().is_empty() {
        return Err("Passphrase cannot be empty".into());
    }

    let app_data_dir = app_handle.path().app_data_dir().map_err(|e| {
        format!(
            "Failed to resolve app data directory: {}",
            e
        )
    })?;

    std::fs::create_dir_all(&app_data_dir).map_err(|e| {
        format!(
            "Failed to create local data folder: {}",
            e
        )
    })?;

    let db_path = app_data_dir.join("continuum.db");
    let path_str = db_path.to_string_lossy().to_string();

    let mut store_guard = state
        .store
        .lock()
        .map_err(|_| "Failed to lock store lock")?;
    let mut engine_guard = state
        .engine
        .lock()
        .map_err(|_| "Failed to lock engine lock")?;
    let mut path_guard = state
        .db_path
        .lock()
        .map_err(|_| "Failed to lock path lock")?;

    let db_exists = db_path.exists();

    let mut store = if db_exists {
        EncryptedSqliteStore::open_existing(&path_str, &passphrase).map_err(|e| {
            format!(
                "Authentication failed: wrong passphrase or corrupted database. Details: {}",
                e
            )
        })?
    } else {
        EncryptedSqliteStore::create_new(&path_str, &passphrase)
            .map_err(|e| format!("Failed to create secure vault: {}", e))?
    };

    let mut engine = ContinuumEngine::new();

    if db_exists {
        let graph = store.load_graph().map_err(|e| {
            format!(
                "Passphrase decryption check failed: wrong passphrase. Details: {}",
                e
            )
        })?;
        engine.graph = graph;
    }

    // Populate with a default graph if newly created or empty
    if engine.graph.node_count() == 0 {
        populate_default_graph(&mut engine);
        store.save_graph(&engine.graph).map_err(|e| {
            format!(
                "Failed to save default graph mapping: {}",
                e
            )
        })?;
    }

    *store_guard = Some(store);
    *engine_guard = Some(engine);
    *path_guard = Some(db_path);

    Ok("Vault successfully decrypted".to_string())
}

/// Locks the vault, clearing the SQLite database connection and engine from
/// memory.
#[tauri::command]
fn lock_db(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let mut store_guard = state.store.lock().map_err(|_| "Failed to lock store")?;
    let mut engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;

    *store_guard = None;
    *engine_guard = None;

    Ok("Vault locked".to_string())
}

/// Retrieves the current digital identity graph topology.
#[tauri::command]
fn get_graph(state: State<'_, Arc<AppState>>) -> Result<UIGraph, String> {
    let engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;
    let engine = engine_guard
        .as_ref()
        .ok_or_else(|| "Vault is locked".to_string())?;

    let mut ui_nodes = Vec::new();
    for node_idx in engine.graph.node_indices() {
        let node = &engine.graph[node_idx];
        let node_type_str = match node.node_type {
            NodeType::IdentityAnchor => "IdentityAnchor",
            NodeType::AuthProvider => "AuthProvider",
            NodeType::TargetService => "TargetService",
            NodeType::PhysicalDevice => "PhysicalDevice",
        };
        ui_nodes.push(UINode {
            index: node_idx.index(),
            id: node.id.clone(),
            name: node.name.clone(),
            node_type: node_type_str.to_string(),
            base_vulnerability: node.base_vulnerability,
        });
    }

    let mut ui_edges = Vec::new();
    for edge in engine.graph.edge_references() {
        let edge_type_str = match edge.weight().edge_type {
            EdgeType::RecoveryAuthority => "RecoveryAuthority",
            EdgeType::SsoTrust => "SsoTrust",
            EdgeType::AuthenticationDependency => "AuthenticationDependency",
            EdgeType::FallbackOwnership => "FallbackOwnership",
        };
        ui_edges.push(UIEdge {
            source: edge.source().index(),
            target: edge.target().index(),
            edge_type: edge_type_str.to_string(),
            propagation_weight: edge.weight().propagation_weight,
        });
    }

    Ok(UIGraph {
        nodes: ui_nodes,
        edges: ui_edges,
    })
}

/// Adds a node to the identity graph and persists it in the secure DB.
#[tauri::command]
fn add_node(
    state: State<'_, Arc<AppState>>,
    id: String,
    name: String,
    node_type: String,
    base_vulnerability: f64,
) -> Result<UIGraph, String> {
    let mut store_guard = state.store.lock().map_err(|_| "Failed to lock store")?;
    let mut engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;

    let store = store_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;
    let engine = engine_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;

    let node_enum = match node_type.as_str() {
        "IdentityAnchor" => NodeType::IdentityAnchor,
        "AuthProvider" => NodeType::AuthProvider,
        "PhysicalDevice" => NodeType::PhysicalDevice,
        _ => NodeType::TargetService,
    };

    engine.add_node(IdentityNode {
        id,
        name,
        node_type: node_enum,
        base_vulnerability,
    });

    store
        .save_graph(&engine.graph)
        .map_err(|e| format!("Failed to save graph changes: {}", e))?;

    drop(engine_guard);
    drop(store_guard);

    get_graph(state)
}

/// Adds a dependency edge between two nodes and persists it in the secure DB.
#[tauri::command]
fn add_edge(
    state: State<'_, Arc<AppState>>,
    source: usize,
    target: usize,
    edge_type: String,
    propagation_weight: f64,
) -> Result<UIGraph, String> {
    let mut store_guard = state.store.lock().map_err(|_| "Failed to lock store")?;
    let mut engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;

    let store = store_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;
    let engine = engine_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;

    let src_idx = NodeIndex::new(source);
    let tgt_idx = NodeIndex::new(target);

    if engine.graph.node_weight(src_idx).is_none() || engine.graph.node_weight(tgt_idx).is_none() {
        return Err("Source or target node not found in graph".into());
    }

    let edge_enum = match edge_type.as_str() {
        "RecoveryAuthority" => EdgeType::RecoveryAuthority,
        "SsoTrust" => EdgeType::SsoTrust,
        "FallbackOwnership" => EdgeType::FallbackOwnership,
        _ => EdgeType::AuthenticationDependency,
    };

    engine.add_edge(
        src_idx,
        tgt_idx,
        DependencyEdge {
            edge_type: edge_enum,
            propagation_weight,
        },
    );

    store
        .save_graph(&engine.graph)
        .map_err(|e| format!("Failed to save graph changes: {}", e))?;

    drop(engine_guard);
    drop(store_guard);

    get_graph(state)
}

/// Resets the graph back to the default demo state.
#[tauri::command]
fn reset_graph(state: State<'_, Arc<AppState>>) -> Result<UIGraph, String> {
    let mut store_guard = state.store.lock().map_err(|_| "Failed to lock store")?;
    let mut engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;

    let store = store_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;
    let engine = engine_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;

    engine.graph.clear();
    populate_default_graph(engine);
    store
        .save_graph(&engine.graph)
        .map_err(|e| format!("Failed to save graph changes: {}", e))?;

    drop(engine_guard);
    drop(store_guard);

    get_graph(state)
}

#[tauri::command]
fn clear_graph(state: State<'_, Arc<AppState>>) -> Result<UIGraph, String> {
    let mut store_guard = state.store.lock().map_err(|_| "Failed to lock store")?;
    let mut engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;

    let store = store_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;
    let engine = engine_guard
        .as_mut()
        .ok_or_else(|| "Vault is locked".to_string())?;

    engine.graph.clear();
    store
        .save_graph(&engine.graph)
        .map_err(|e| format!("Failed to save graph changes: {}", e))?;

    drop(engine_guard);
    drop(store_guard);

    get_graph(state)
}

/// Runs a cascading failure compromise simulation starting from a node.
/// Computes blast radius, node risk levels, circular deadlocks, and critical
/// vulnerabilities.
#[tauri::command]
fn run_simulation(
    state: State<'_, Arc<AppState>>,
    start_index: usize,
) -> Result<SimulationReport, String> {
    let engine_guard = state.engine.lock().map_err(|_| "Failed to lock engine")?;
    let engine = engine_guard
        .as_ref()
        .ok_or_else(|| "Vault is locked".to_string())?;

    let start_node = NodeIndex::new(start_index);
    if engine.graph.node_weight(start_node).is_none() {
        return Err("Start node index not found in graph".into());
    }

    // Run propagation risk starting with default_start_prob
    let risks = engine.propagate_risk(start_node, CONFIG.default_start_prob);

    // Compute blast radius fraction
    let blast_radius = engine.blast_radius(
        &risks,
        CONFIG.default_compromise_threshold,
    );

    // Filter node indices that meet the compromise threshold
    let mut compromised_indices = Vec::new();
    for (&node_idx, &prob) in &risks {
        if prob >= CONFIG.default_compromise_threshold {
            compromised_indices.push(node_idx.index());
        }
    }

    // Map risks HashMap to index-based keys for JSON serialization
    let mut ui_risks = HashMap::new();
    for (node_idx, &prob) in &risks {
        ui_risks.insert(node_idx.index(), prob);
    }

    // Find cycles / deadlocks
    let cycle_components = engine.find_cycles();
    let mut cycles = Vec::new();
    for comp in cycle_components {
        cycles.push(comp.iter().map(|n| n.index()).collect::<Vec<usize>>());
    }

    // Compute Identity Centralization score (proportion of nodes reachable from the
    // single most central node)
    let total_nodes = engine.graph.node_count();
    let mut max_reach = 0;
    for node_idx in engine.graph.node_indices() {
        let reached_nodes = engine.propagate_risk(node_idx, 1.0);
        let count = reached_nodes.len();
        if count > max_reach {
            max_reach = count;
        }
    }
    let centralization_index = if total_nodes > 0 {
        max_reach as f64 / total_nodes as f64
    } else {
        0.0
    };

    // Find Critical Nodes (nodes whose compromise reaches >= 50% of the graph)
    let mut critical_scores = Vec::new();
    for node_idx in engine.graph.node_indices() {
        let reached_nodes = engine.propagate_risk(node_idx, 1.0);
        let reach_count = reached_nodes.len();
        if reach_count >= (total_nodes + 1) / 2 {
            critical_scores.push((node_idx.index(), reach_count));
        }
    }
    critical_scores.sort_by(|a, b| b.1.cmp(&a.1));
    let critical_nodes = critical_scores.into_iter().map(|(idx, _)| idx).collect();

    Ok(SimulationReport {
        blast_radius,
        compromised_nodes: compromised_indices,
        risks: ui_risks,
        cycles,
        centralization_index,
        critical_nodes,
    })
}

/// Tauri application entrypoint. Sets up plugins, registers commands, and
/// starts the app.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new());
    let state_for_server = app_state.clone();

    tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                server::start_ingestion_server(app_handle, state_for_server).await;
            });

            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            unlock_db,
            lock_db,
            get_graph,
            add_node,
            add_edge,
            reset_graph,
            clear_graph,
            run_simulation
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
