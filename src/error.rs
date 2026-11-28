//! Error types for `mcp-pulse`.

use std::path::PathBuf;
use thiserror::Error;

/// Top-level error type returned by `mcp-pulse` operations.
#[derive(Debug, Error)]
pub enum PulseError {
    /// Failed to read or write a file on disk.
    #[error("I/O error at {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Generic I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse TOML configuration.
    #[error("invalid TOML configuration: {0}")]
    TomlParse(#[from] toml::de::Error),

    /// Invalid regular expression in policy or redaction rules.
    #[error("invalid regex pattern `{pattern}` in rule `{rule}`: {source}")]
    InvalidRegex {
        rule: String,
        pattern: String,
        #[source]
        source: regex::Error,
    },

    /// Failed to parse JSON data.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Failed to spawn or communicate with the wrapped MCP server process.
    #[error("failed to spawn MCP server `{command}`: {source}")]
    Spawn {
        command: String,
        #[source]
        source: std::io::Error,
    },

    /// Configuration validation failed.
    #[error("configuration validation failed: {0}")]
    ConfigValidation(String),
}
