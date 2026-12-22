//! Online password-notebook server core and protocol state machines.
//!
//! The transport-independent core implements OPAQUE setup/login/reauth,
//! hashed sessions and refresh-token families, idempotent CAS writes,
//! immutable record history, snapshot/delta pagination and the migration
//! maintenance state machine. Server operations are written to daily
//! JSON-line log files via [`ServerLogger`].

pub mod backend;
pub mod core;
pub mod db;
pub mod error;
pub mod http;
pub mod logging;
pub mod notify;

pub use core::{
    ACCESS_TOKEN_TTL_SECONDS, AuthContext, IDEMPOTENCY_RETENTION_SECONDS,
    LOGIN_TTL_SECONDS, MAINTENANCE_TTL_SECONDS, MAX_MIGRATION_CHUNKS,
    MAX_STAGED_BYTES, MAX_WS_TICKETS, MAX_WS_TICKETS_PER_ACCOUNT,
    MIGRATION_LEASE_SECONDS, MaintenanceContext,
    REFRESH_GRACE_SECONDS, REFRESH_TOKEN_TTL_SECONDS, SETUP_TTL_SECONDS,
    ServerConfig, ServerCore, StoredHttpResponse, WS_TICKET_TTL_SECONDS,
    WsTicketContext,
};
pub use db::OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS;
pub use error::ServerError;
pub use logging::{
    DEFAULT_LOG_DIRECTORY, DEFAULT_RETENTION_DAYS, LOG_DIRECTORY_ENV, LogLevel,
    ServerLogConfig, ServerLogger,
};
