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
pub mod config;
pub mod crypto;
pub mod graph;
pub mod ingestion;
pub mod simulation;
pub mod storage;

pub use config::{Config, CONFIG};
#[cfg(feature = "sqlite")]
pub use crypto::Argon2KeyManager;
pub use crypto::{KeyManager, NoopKeyManager};
pub use graph::{ContinuumEngine, DependencyEdge, EdgeType, IdentityNode, NodeType};
pub use ingestion::ProviderInferencePayload;
#[cfg(feature = "sqlite")]
pub use storage::SqliteStore;
pub use storage::{InMemoryStore, Storage};
