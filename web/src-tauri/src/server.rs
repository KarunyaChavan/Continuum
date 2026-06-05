//! Local browser-extension ingestion server.
//!
//! Hosts a loopback-only HTTP API used by the Continuum browser extension to
//! deliver provider observations into the unlocked encrypted vault. The server
//! never opens or decrypts storage itself; it only writes through the shared
//! in-memory app state that exists after the user unlocks the Tauri app.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use continuum_core::{ProviderInferencePayload, Storage};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::net::TcpListener;
use tower_http::cors::{Any, CorsLayer};

use crate::AppState;

/// Shared dependencies required by the Axum request handlers.
struct ServerState {
    app_handle: AppHandle,
    app_state: Arc<AppState>,
}

/// Health information returned to the browser extension.
#[derive(Serialize)]
struct ServerStatus {
    /// Whether the loopback ingestion server is running.
    running: bool,
    /// Whether the encrypted vault is currently unlocked in the Tauri app.
    vault_unlocked: bool,
}

/// Starts the background local ingestion server.
pub async fn start_ingestion_server(app_handle: AppHandle, app_state: Arc<AppState>) {
    let server_state = Arc::new(ServerState {
        app_handle,
        app_state,
    });

    let cors = CorsLayer::new()
        .allow_origin(Any) // For MVP extension, ideally restrict to Chrome extension ID later
        .allow_headers(Any)
        .allow_methods(Any);

    let app = Router::new()
        .route("/ingest", post(handle_ingest))
        .route("/status", get(handle_status))
        .layer(cors)
        .with_state(server_state);

    let listener = TcpListener::bind("127.0.0.1:1421").await.unwrap();
    log::info!("Local ingestion server listening on 127.0.0.1:1421");

    axum::serve(listener, app).await.unwrap();
}

/// Reports local engine availability and vault readiness.
async fn handle_status(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<ServerStatus>, (StatusCode, String)> {
    let engine_guard = state.app_state.engine.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to lock engine".into(),
        )
    })?;

    Ok(Json(ServerStatus {
        running: true,
        vault_unlocked: engine_guard.is_some(),
    }))
}

/// Ingests one normalized provider payload into the unlocked graph.
async fn handle_ingest(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(payload): Json<ProviderInferencePayload>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Basic Origin check (MVP)
    if let Some(origin) = headers.get("origin") {
        let _origin_str = origin.to_str().unwrap_or("");
        // In a real production app, validate against the exact extension ID.
        // if !origin_str.starts_with("chrome-extension://") {
        //     log::warn!("Rejected request from unknown origin: {}",
        // origin_str);     return Err((StatusCode::FORBIDDEN, "Invalid
        // Origin".into())); }
    }

    log::info!(
        "Received ingestion payload: {:?}",
        payload
    );

    let mut engine_guard = state.app_state.engine.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to lock engine".into(),
        )
    })?;

    let engine = engine_guard.as_mut().ok_or_else(|| {
        (
            StatusCode::LOCKED,
            "Vault is locked. Unlock Continuum and keep this tab open to retry ingestion.".into(),
        )
    })?;

    // Ingest the payload
    engine.ingest_provider_payload(payload).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Ingestion failed: {}", e),
        )
    })?;

    // Save the updated graph
    if let Ok(mut store_guard) = state.app_state.store.lock() {
        if let Some(store) = store_guard.as_mut() {
            if let Err(e) = store.save_graph(&engine.graph) {
                log::error!("Failed to save graph: {}", e);
            }
        }
    }

    drop(engine_guard);

    // Emit event to update the UI
    let _ = state.app_handle.emit("graph-updated", ());

    Ok(StatusCode::OK)
}
