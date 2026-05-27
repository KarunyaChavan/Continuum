use std::env;

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};

/// Central configuration for Continuum core.
///
/// This module provides a single source of truth for tunable defaults and
/// constants. The global `CONFIG` can be overridden via environment
/// variables in development or by loading config files in future.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Default initial compromise probability for scenario runs.
    pub default_start_prob: f64,
    /// Default threshold used to classify a node as compromised.
    pub default_compromise_threshold: f64,
    /// Default propagation weight used for synthetic or missing edges.
    pub default_propagation_weight: f64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_start_prob: 1.0,
            default_compromise_threshold: 0.4,
            default_propagation_weight: 0.5,
        }
    }
}

impl Config {
    /// Create a configuration that optionally reads overrides from
    /// environment variables. This keeps the API simple while allowing
    /// CI/ops to change behavior without changing code.
    pub fn from_env() -> Self {
        let mut cfg = Config::default();

        if let Ok(s) = env::var("CONTINUUM_START_PROB") {
            if let Ok(v) = s.parse::<f64>() {
                cfg.default_start_prob = v;
            }
        }

        if let Ok(s) = env::var("CONTINUUM_THRESHOLD") {
            if let Ok(v) = s.parse::<f64>() {
                cfg.default_compromise_threshold = v;
            }
        }

        if let Ok(s) = env::var("CONTINUUM_DEFAULT_PROP_WEIGHT") {
            if let Ok(v) = s.parse::<f64>() {
                cfg.default_propagation_weight = v;
            }
        }

        cfg
    }
}

/// Global read-only configuration instance.
pub static CONFIG: Lazy<Config> = Lazy::new(Config::from_env);
