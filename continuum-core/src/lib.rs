//! Continuum core library.
//!
//! Small, well-tested core engine implementing the in-memory identity graph
//! and deterministic simulation primitives used by the application.
//!
//! Exposes a minimal API for integration with the Tauri backend and test
//! harnesses:
//!
//! - `ContinuumEngine` - core graph and simulation APIs
//! - `IdentityNode`, `DependencyEdge`, `NodeType` - typed graph model
pub mod graph;
pub mod simulation;

pub use graph::{ContinuumEngine, DependencyEdge, IdentityNode, NodeType};
