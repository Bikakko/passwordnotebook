//! PostgreSQL-backed stage-2 server implementation.

mod migration;
mod records;
mod rotation;
mod ws;
mod events;

use std::collections::HashMap;
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind};
use pnb_protocol::keyslot::{HkdfParams, KeySlot, KsfParams, SlotType};
use pnb_protocol::opaque::{PnbOpaqueSuite, identifiers};
use pnb_protocol::{ProtocolError, SCHEMA_VERSION};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use zeroize::Zeroizing;

use crate::backend::ServerBackend;
use crate::core::{
    MaintenanceContext, ServerConfig, ServerCore, StoredHttpResponse, WsTicketContext,
    constant_time_eq, credential_identifier, hex, is_lower_hex_id, merge_objects,
    normalize_username, random_bytes, random_id, random_token, slot_name, token_hash,
    unix_now, username_log_fields, validate_device_id, validate_device_name,
};
use crate::error::ServerError;
use crate::logging::{LogLevel, ServerLogger};
use crate::notify::{NotificationHub, WsCloseReason};

pub const INITIAL_SCHEMA: &str = include_str!("../../migrations/0001_init.sql");
pub use events::OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS;
pub(crate) use events::{OUTBOX_DRAIN_MAX_BATCHES, publish_pending_events};

struct PendingLogin {
    username: String,
    slot_type: SlotType,
    known_account: bool,
    account_id: Option<[u8; 16]>,
    credential_generation: Option<u64>,
    state: ServerLogin<PnbOpaqueSuite>,
    expires_at: u64,
}

struct PendingReauth {
    account_id: [u8; 16],
    vault_id: [u8; 16],
    session_id: [u8; 16],
    slot_type: SlotType,
    credential_generation: u64,
    purpose: MaintenancePurpose,
    state: ServerLogin<PnbOpaqueSuite>,
    expires_at: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct MaintenanceSessionRequest {
    pub(crate) session_id: Option<[u8; 16]>,
    pub(crate) session_epoch: u64,
    pub(crate) account_id: [u8; 16],
    pub(crate) vault_id: [u8; 16],
    pub(crate) purpose: MaintenancePurpose,
    pub(crate) slot_type: SlotType,
    pub(crate) credential_generation: u64,
    pub(crate) now: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct PgAuth {
    pub(crate) account_id: [u8; 16],
    pub(crate) vault_id: [u8; 16],
    pub(crate) session_id: [u8; 16],
    pub(crate) session_epoch: u64,
    pub(crate) username: String,
}

pub struct PostgresBackend {
    pub(crate) pool: PgPool,
    pub(crate) setup: ServerSetup<PnbOpaqueSuite>,
    pub(crate) config: ServerConfig,
    pub(crate) logger: ServerLogger,
    pending_logins: AsyncMutex<HashMap<String, PendingLogin>>,
    pending_reauths: AsyncMutex<HashMap<String, PendingReauth>>,
    pub(crate) hub: Arc<NotificationHub>,
    outbox_notify: Arc<Notify>,
    background_tasks: std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl PostgresBackend {
    pub async fn connect(
        database_url: &str,
        config: ServerConfig,
        logger: ServerLogger,
        setup: ServerSetup<PnbOpaqueSuite>,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .min_connections(2)
            .idle_timeout(None::<std::time::Duration>)
            .max_lifetime(Some(std::time::Duration::from_secs(24 * 60 * 60)))
            .test_before_acquire(true)
            .connect(database_url)
            .await
            .map_err(db_err)?;
        apply_migrations(&pool).await?;
        let hub = Arc::new(NotificationHub::new());
        let outbox_notify = Arc::new(Notify::new());
        let cleanup_pool = pool.clone();
        let cleanup_logger = logger.clone();
        let cleanup_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                if let Err(err) = cleanup_expired_state(&cleanup_pool).await {
                    let _ = cleanup_logger.log(
                        LogLevel::Warn,
                        "cleanup_failed",
                        json!({ "error": err.code() }),
                    );
                }
            }
        });
        let publisher_pool = pool.clone();
        let publisher_hub = Arc::clone(&hub);
        let publisher_logger = logger.clone();
        let publisher_notify = Arc::clone(&outbox_notify);
        let publisher_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(
                OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS,
            ));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let notified = publisher_notify.notified();
            tokio::pin!(notified);
            let mut last_error_log: Option<std::time::Instant> = None;
            loop {
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = &mut notified => {
                        notified.set(publisher_notify.notified());
                    }
                }
                let mut batches = 0usize;
                loop {
                    match publish_pending_events(&publisher_pool, &publisher_hub).await {
                        Ok(0) => {
                            last_error_log = None;
                            break;
                        }
                        Ok(_) => {
                            last_error_log = None;
                            batches += 1;
                            if batches >= OUTBOX_DRAIN_MAX_BATCHES {
                                // Return to the outer select so interval ticks and
                                // other tasks are scheduled, then immediately drain
                                // again if more events may remain.
                                publisher_notify.notify_one();
                                break;
                            }
                            tokio::task::yield_now().await;
                        }
                        Err(err) => {
                            let now = std::time::Instant::now();
                            if last_error_log.is_none_or(|last| {
                                now.duration_since(last)
                                    >= std::time::Duration::from_secs(5)
                            }) {
                                let _ = publisher_logger.log(
                                    LogLevel::Warn,
                                    "notification_publish_failed",
                                    json!({ "error": err.code() }),
                                );
                                last_error_log = Some(now);
                            }
                            break;
                        }
                    }
                }
            }
        });
        let backend = Self {
            pool,
            setup,
            config,
            logger,
            pending_logins: AsyncMutex::new(HashMap::new()),
            pending_reauths: AsyncMutex::new(HashMap::new()),
            hub,
            outbox_notify,
            background_tasks: std::sync::Mutex::new(vec![cleanup_task, publisher_task]),
        };
        let params = ServerCore::protocol_params();
        backend.log(
            LogLevel::Info,
            "server_started",
            json!({
                "log_directory": backend.logger.directory().display().to_string(),
                "retention_days": backend.logger.retention_days(),
                "protocol_version": params.protocol_version,
                "suite_id": params.suite_id,
            }),
        );
        Ok(backend)
    }

    pub async fn connect_from_env(logger: ServerLogger) -> Result<Self, ServerError> {
        let database_url = env::var("PNB_SERVER_DATABASE_URL")
            .or_else(|_| env::var("DATABASE_URL"))
            .map_err(|_| {
                ServerError::InvalidInput(
                    "PNB_SERVER_DATABASE_URL or DATABASE_URL is required".into(),
                )
            })?;
        let setup = load_server_setup_from_env()?;
        Self::connect(
            &database_url,
            ServerConfig::default(),
            logger,
            setup,
        )
        .await
    }

    fn abort_background_tasks(&self) {
        let mut tasks = self
            .background_tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }

    pub async fn close(&self) {
        self.abort_background_tasks();
        self.hub.close();
        self.pool.close().await;
    }

    #[must_use]
    pub fn notification_hub(&self) -> Arc<NotificationHub> {
        Arc::clone(&self.hub)
    }

    /// Wakes the outbox publisher after a transaction that inserted outbox or
    /// vault state events has committed successfully.
    pub(crate) fn wake_outbox_publisher(&self) {
        self.outbox_notify.notify_one();
    }

    pub fn generate_server_setup() -> Result<ServerSetup<PnbOpaqueSuite>, ServerError> {
        let mut rng = UnwrapErr(SysRng);
        Ok(ServerSetup::<PnbOpaqueSuite>::new(&mut rng))
    }

    pub(crate) fn log(&self, level: LogLevel, event: &str, fields: Value) {
        let _ = self.logger.log(level, event, fields);
    }

    pub(crate) fn log_result<T>(
        &self,
        event: &str,
        fields: Value,
        result: Result<T, ServerError>,
    ) -> Result<T, ServerError> {
        let mut record = match fields {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            other => {
                let mut map = Map::new();
                map.insert("detail".into(), other);
                map
            }
        };
        match &result {
            Ok(_) => {
                record.insert("outcome".into(), Value::String("ok".into()));
                self.log(LogLevel::Info, event, Value::Object(record));
            }
            Err(err) => {
                record.insert("outcome".into(), Value::String("error".into()));
                record.insert("error".into(), Value::String(err.code().into()));
                if let ServerError::VersionConflict {
                    current_version, ..
                } = err
                {
                    record.insert("current_version".into(), Value::from(*current_version));
                }
                if let ServerError::ManifestConflict {
                    current_manifest_version,
                    ..
                } = err
                {
                    record.insert(
                        "current_manifest_version".into(),
                        Value::from(*current_manifest_version),
                    );
                }
                self.log(LogLevel::Warn, event, Value::Object(record));
            }
        }
        result
    }

    pub(crate) fn log_write_reply(
        &self,
        event: &str,
        mut fields: Value,
        result: Result<StoredHttpResponse, ServerError>,
    ) -> Result<StoredHttpResponse, ServerError> {
        match &result {
            Ok(reply) if reply.status < 400 => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&reply.body)
                    && let Some(revision) =
                        parsed.get("vault_revision").and_then(Value::as_u64)
                    && let Value::Object(map) = &mut fields
                {
                    map.insert("vault_revision".into(), Value::from(revision));
                }
                if let Value::Object(map) = &mut fields {
                    map.insert("outcome".into(), Value::String("ok".into()));
                }
                self.log(LogLevel::Info, event, fields);
            }
            Ok(reply) => {
                if let Ok(parsed) = serde_json::from_slice::<Value>(&reply.body)
                    && let Value::Object(map) = &mut fields
                {
                    map.insert("outcome".into(), Value::String("error".into()));
                    if let Some(code) = parsed.get("code").and_then(Value::as_str) {
                        map.insert("error".into(), Value::String(code.into()));
                    }
                    if let Some(current_version) = parsed
                        .get("conflict")
                        .and_then(|conflict| conflict.get("current_version"))
                        .and_then(Value::as_u64)
                    {
                        map.insert("current_version".into(), Value::from(current_version));
                    }
                }
                self.log(LogLevel::Warn, event, fields);
            }
            Err(err) => {
                if let Value::Object(map) = &mut fields {
                    map.insert("outcome".into(), Value::String("error".into()));
                    map.insert("error".into(), Value::String(err.code().into()));
                    if let ServerError::VersionConflict {
                        current_version, ..
                    } = err
                    {
                        map.insert("current_version".into(), Value::from(*current_version));
                    }
                }
                self.log(LogLevel::Warn, event, fields);
            }
        }
        result
    }

    pub(crate) async fn session_log_fields(&self, access_token: &str) -> Value {
        let hash = token_hash(access_token);
        let result = sqlx::query(
            "SELECT s.account_id, v.id AS vault_id, s.device_id
             FROM sessions s JOIN vaults v ON v.account_id = s.account_id
             WHERE s.access_token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await;
        match result {
            Ok(Some(row)) => {
                let account_id: Vec<u8> = match col(&row, "account_id") {
                    Ok(value) => value,
                    Err(_) => return json!({}),
                };
                let vault_id: Vec<u8> = match col(&row, "vault_id") {
                    Ok(value) => value,
                    Err(_) => return json!({}),
                };
                let device_id: String = match col(&row, "device_id") {
                    Ok(value) => value,
                    Err(_) => return json!({}),
                };
                match (array16(&account_id), array16(&vault_id)) {
                    (Ok(account_id), Ok(vault_id)) => json!({
                        "account_id": hex(&account_id),
                        "vault_id": hex(&vault_id),
                        "device_id": device_id,
                    }),
                    _ => json!({}),
                }
            }
            _ => json!({}),
        }
    }

    pub(crate) async fn authenticate_access(&self, access_token: &str) -> Result<PgAuth, ServerError> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        authenticate_access_on(&mut conn, access_token).await
    }

    pub(crate) async fn create_maintenance_session_tx(
        &self,
        conn: &mut PgConnection,
        request: MaintenanceSessionRequest,
    ) -> Result<(String, u64), ServerError> {
        let id = random_id()?;
        let token = random_token()?;
        let expires_at = request
            .now
            .saturating_add(self.config.maintenance_ttl_seconds);
        sqlx::query(
            "INSERT INTO maintenance_sessions (id, session_id, session_epoch, account_id, vault_id, purpose, slot_type, credential_generation, token_hash, reauthenticated_at, expires_at, consumed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL)",
        )
        .bind(id.as_slice())
        .bind(request.session_id.map(|id| id.to_vec()))
        .bind(request.session_epoch as i64)
        .bind(request.account_id.as_slice())
        .bind(request.vault_id.as_slice())
        .bind(purpose_name(request.purpose))
        .bind(i16::from(request.slot_type.as_u8()))
        .bind(request.credential_generation as i64)
        .bind(token_hash(&token).as_slice())
        .bind(request.now as i64)
        .bind(expires_at as i64)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
        Ok((token, expires_at))
    }

    pub(crate) async fn register_start(
        &self,
        username: &str,
        slot_type: SlotType,
        setup_id: Option<&str>,
        setup_token: Option<&str>,
        request_bytes: &[u8],
    ) -> Result<RegisterStartResponse, ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self
            .register_start_inner(username, slot_type, setup_id, setup_token, request_bytes)
            .await;
        let fields = match &result {
            Ok(started) => merge_objects(fields, json!({ "setup_id": started.setup_id.as_str() })),
            Err(_) => fields,
        };
        self.log_result("register_start", fields, result)
    }

    async fn register_start_inner(
        &self,
        username: &str,
        slot_type: SlotType,
        setup_id: Option<&str>,
        setup_token: Option<&str>,
        request_bytes: &[u8],
    ) -> Result<RegisterStartResponse, ServerError> {
        let user = normalize_username(username)?;
        let slot = slot_type.as_u8();
        let request =
            RegistrationRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let credential_id = credential_identifier(&user, slot_type);
        let now = unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;

        let (setup_id, issued_token, message) = match (setup_id, setup_token) {
            (None, None) => {
                if slot_type != SlotType::Master {
                    return Err(ServerError::InvalidCredentials);
                }
                let result = ServerRegistration::<PnbOpaqueSuite>::start(
                    &self.setup,
                    request,
                    &credential_id,
                )
                .map_err(|err| opaque_error(&err))?;
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(SETUP_CREATION_ADVISORY_LOCK_KEY)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                let count_row = sqlx::query(
                    "SELECT COUNT(*) AS count FROM setup_operations WHERE expires_at > $1",
                )
                .bind(now as i64)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                let active_setups = col::<i64>(&count_row, "count")?;
                if active_setups >= i64::try_from(crate::core::MAX_SETUPS).unwrap_or(i64::MAX) {
                    return Err(ServerError::RateLimited {
                        retry_after_seconds: 60,
                    });
                }
                let id = hex(&random_id()?);
                let token = hex(&random_bytes::<32>()?);
                let token_hash = token_hash(&token);
                let expires_at = now.saturating_add(self.config.setup_ttl_seconds) as i64;
                sqlx::query(
                    "INSERT INTO setup_operations (id, username_normalized, mode, setup_token_hash, state, vault_id, created_at, expires_at, consumed_at)
                     VALUES ($1, $2, NULL, $3, 'provisioning', NULL, $4, $5, NULL)",
                )
                .bind(&id)
                .bind(&user)
                .bind(token_hash.as_slice())
                .bind(now as i64)
                .bind(expires_at)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                sqlx::query(
                    "INSERT INTO staged_credentials (setup_operation_id, slot_type, opaque_registration, credential_generation, suite_id, oprf_key_id, ksf_m_cost_kib, ksf_t_cost, ksf_p_cost, created_at, updated_at)
                     VALUES ($1, $2, NULL, 1, 1, 1, $3, $4, $5, $6, $6)",
                )
                .bind(&id)
                .bind(i16::from(slot))
                .bind(pnb_protocol::KSF_M_COST_KIB as i32)
                .bind(pnb_protocol::KSF_T_COST as i32)
                .bind(pnb_protocol::KSF_P_COST as i32)
                .bind(now as i64)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                tx.commit().await.map_err(db_err)?;
                (
                    id,
                    Some(token),
                    result.message.serialize().to_vec(),
                )
            }
            (Some(id), Some(token)) => {
                if !is_lower_hex_id(id) {
                    return Err(ServerError::InvalidInput("invalid setup id".into()));
                }
                let row = sqlx::query(
                    "SELECT username_normalized, setup_token_hash, state, expires_at FROM setup_operations WHERE id = $1 FOR UPDATE",
                )
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .ok_or(ServerError::RegistrationNotStarted)?;
                let stored_username: String = col(&row, "username_normalized")?;
                let stored_hash: Vec<u8> = col(&row, "setup_token_hash")?;
                let state: String = col(&row, "state")?;
                let expires_at: i64 = col(&row, "expires_at")?;
                if !constant_time_eq(&token_hash(token), &stored_hash)
                    || stored_username != user
                {
                    return Err(ServerError::InvalidCredentials);
                }
                if (now as i64) >= expires_at {
                    return Err(ServerError::RegistrationNotStarted);
                }
                match state.as_str() {
                    "provisioning" => {}
                    "completed" => return Err(ServerError::SetupAlreadyCompleted),
                    "aborted" => return Err(ServerError::SetupAborted),
                    _ => return Err(ServerError::Io("invalid setup state".into())),
                }
                let staged = sqlx::query(
                    "SELECT opaque_registration FROM staged_credentials WHERE setup_operation_id = $1 AND slot_type = $2 FOR UPDATE",
                )
                .bind(id)
                .bind(i16::from(slot))
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
                if let Some(staged) = staged {
                    let registration: Option<Vec<u8>> = col(&staged, "opaque_registration")?;
                    if registration.is_some() {
                        return Err(ServerError::CredentialAlreadyExists);
                    }
                }
                let result = ServerRegistration::<PnbOpaqueSuite>::start(
                    &self.setup,
                    request,
                    &credential_id,
                )
                .map_err(|err| opaque_error(&err))?;
                sqlx::query(
                    "INSERT INTO staged_credentials (setup_operation_id, slot_type, opaque_registration, credential_generation, suite_id, oprf_key_id, ksf_m_cost_kib, ksf_t_cost, ksf_p_cost, created_at, updated_at)
                     VALUES ($1, $2, NULL, 1, 1, 1, $3, $4, $5, $6, $6)
                     ON CONFLICT (setup_operation_id, slot_type) DO UPDATE SET updated_at = EXCLUDED.updated_at",
                )
                .bind(id)
                .bind(i16::from(slot))
                .bind(pnb_protocol::KSF_M_COST_KIB as i32)
                .bind(pnb_protocol::KSF_T_COST as i32)
                .bind(pnb_protocol::KSF_P_COST as i32)
                .bind(now as i64)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                tx.commit().await.map_err(db_err)?;
                (id.to_owned(), None, result.message.serialize().to_vec())
            }
            _ => return Err(ServerError::InvalidCredentials),
        };

        Ok(RegisterStartResponse {
            setup_id,
            setup_token: issued_token,
            message,
        })
    }

    pub(crate) async fn register_finish(
        &self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        let fields = merge_objects(
            self.setup_log_fields(setup_id).await,
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self
            .register_finish_inner(setup_id, slot_type, setup_token, upload_bytes)
            .await;
        self.log_result("register_finish", fields, result)
    }

    async fn register_finish_inner(
        &self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let slot = slot_type.as_u8();
        let upload = RegistrationUpload::<PnbOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|err| opaque_error(&err))?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::finish(upload);
        let now = unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT setup_token_hash, state, expires_at FROM setup_operations WHERE id = $1 FOR UPDATE",
        )
        .bind(setup_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RegistrationNotStarted)?;
        let stored_hash: Vec<u8> = col(&row, "setup_token_hash")?;
        let state: String = col(&row, "state")?;
        let expires_at: i64 = col(&row, "expires_at")?;
        if !constant_time_eq(&token_hash(setup_token), &stored_hash) {
            return Err(ServerError::InvalidCredentials);
        }
        if (now as i64) >= expires_at {
            return Err(ServerError::RegistrationNotStarted);
        }
        match state.as_str() {
            "provisioning" => {}
            "completed" => return Err(ServerError::SetupAlreadyCompleted),
            "aborted" => return Err(ServerError::SetupAborted),
            _ => return Err(ServerError::Io("invalid setup state".into())),
        }
        let staged = sqlx::query(
            "SELECT opaque_registration FROM staged_credentials WHERE setup_operation_id = $1 AND slot_type = $2 FOR UPDATE",
        )
        .bind(setup_id)
        .bind(i16::from(slot))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RegistrationNotStarted)?;
        let current: Option<Vec<u8>> = col(&staged, "opaque_registration")?;
        if current.is_some() {
            return Err(ServerError::CredentialAlreadyExists);
        }
        let serialized = registration.serialize().to_vec();
        sqlx::query(
            "UPDATE staged_credentials SET opaque_registration = $1, updated_at = $2 WHERE setup_operation_id = $3 AND slot_type = $4",
        )
        .bind(serialized)
        .bind(now as i64)
        .bind(setup_id)
        .bind(i16::from(slot))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub(crate) async fn setup_status(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        let fields = self.setup_log_fields(setup_id).await;
        let result = self.setup_status_inner(setup_id, setup_token).await;
        self.log_result("setup_status", fields, result)
    }

    async fn setup_status_inner(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let now = unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let row = sqlx::query(
            "SELECT setup_token_hash, state, expires_at, vault_id FROM setup_operations WHERE id = $1",
        )
        .bind(setup_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RegistrationNotStarted)?;
        let stored_hash: Vec<u8> = col(&row, "setup_token_hash")?;
        if !constant_time_eq(&token_hash(setup_token), &stored_hash) {
            return Err(ServerError::InvalidCredentials);
        }
        let state_text: String = col(&row, "state")?;
        let expires_at: i64 = col(&row, "expires_at")?;
        if (now as i64) >= expires_at {
            sqlx::query(
                "DELETE FROM setup_operations WHERE id = $1 AND expires_at <= $2",
            )
            .bind(setup_id)
            .bind(now as i64)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
            return Err(ServerError::RegistrationNotStarted);
        }
        let vault_id: Option<Vec<u8>> = col(&row, "vault_id")?;
        let state = match state_text.as_str() {
            "provisioning" => SetupState::Provisioning,
            "completed" => SetupState::Completed,
            "aborted" => SetupState::Aborted,
            _ => return Err(ServerError::Io("invalid setup state".into())),
        };
        let staged = sqlx::query(
            "SELECT slot_type FROM staged_credentials WHERE setup_operation_id = $1 AND opaque_registration IS NOT NULL",
        )
        .bind(setup_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(db_err)?;
        let mut has_master = false;
        let mut has_recovery = false;
        for staged_row in staged {
            let slot: i16 = col(&staged_row, "slot_type")?;
            match slot {
                1 => has_master = true,
                2 => has_recovery = true,
                _ => {}
            }
        }
        let vault_id = vault_id.map(|bytes| array16(&bytes)).transpose()?;
        let vault = match vault_id {
            Some(vault_id) => Some(vault_summary_on(&mut conn, vault_id).await?),
            None => None,
        };
        Ok(SetupStatusResponse {
            setup_id: setup_id.to_owned(),
            state,
            expires_at: expires_at.max(0) as u64,
            has_master_credential: has_master,
            has_recovery_credential: has_recovery,
            vault_id,
            vault,
        })
    }

    pub(crate) async fn setup_finish(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        let fields = merge_objects(
            self.setup_log_fields(setup_id).await,
            json!({
                "request_vault_id": hex(&request.vault_id),
                "key_slots": request.slots.len(),
                "mode": match request.mode { SetupMode::Empty => "empty", SetupMode::Migration => "migration" },
            }),
        );
        let result = self
            .setup_finish_inner(setup_id, setup_token, request)
            .await;
        let fields = match &result {
            Ok(response) => merge_objects(
                fields,
                json!({
                    "state": vault_state_str(response.vault.state),
                    "current_revision": response.vault.current_revision,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("vault_setup", fields, result)
    }

    async fn setup_finish_inner(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let now = unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let setup_row = sqlx::query(
            "SELECT username_normalized, setup_token_hash, state, mode, vault_id, expires_at FROM setup_operations WHERE id = $1 FOR UPDATE",
        )
        .bind(setup_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RegistrationNotStarted)?;
        let username: String = col(&setup_row, "username_normalized")?;
        let stored_hash: Vec<u8> = col(&setup_row, "setup_token_hash")?;
        let state_text: String = col(&setup_row, "state")?;
        let existing_mode: Option<String> = col(&setup_row, "mode")?;
        let existing_vault_id: Option<Vec<u8>> = col(&setup_row, "vault_id")?;
        let expires_at: i64 = col(&setup_row, "expires_at")?;
        if !constant_time_eq(&token_hash(setup_token), &stored_hash) {
            return Err(ServerError::InvalidCredentials);
        }
        if (now as i64) >= expires_at {
            return Err(ServerError::RegistrationNotStarted);
        }
        match state_text.as_str() {
            "provisioning" => {}
            "aborted" => return Err(ServerError::SetupAborted),
            "completed" => {
                let vault_id = existing_vault_id
                    .ok_or(ServerError::OperationStateConflict)
                    .and_then(|bytes| array16(&bytes))?;
                if vault_id != request.vault_id {
                    return Err(ServerError::InvalidInput(
                        "vault id does not match completed setup".into(),
                    ));
                }
                let request_mode = match request.mode {
                    SetupMode::Empty => "empty",
                    SetupMode::Migration => "migration",
                };
                if existing_mode.as_deref() != Some(request_mode) {
                    return Err(ServerError::InvalidInput(
                        "setup mode does not match completed setup".into(),
                    ));
                }
                let vault = vault_summary_on(&mut tx, vault_id).await?;
                tx.commit().await.map_err(db_err)?;
                return Ok(SetupFinishResponse {
                    vault,
                    maintenance_token: None,
                    maintenance_expires_at: None,
                });
            }
            _ => return Err(ServerError::Io("invalid setup state".into())),
        }

        let staged_rows = sqlx::query(
            "SELECT slot_type, opaque_registration, credential_generation FROM staged_credentials WHERE setup_operation_id = $1 AND opaque_registration IS NOT NULL FOR UPDATE",
        )
        .bind(setup_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut staged: HashMap<u8, (Vec<u8>, u64)> = HashMap::new();
        for row in staged_rows {
            let slot: i16 = col(&row, "slot_type")?;
            let registration: Vec<u8> = col(&row, "opaque_registration")?;
            let generation: i64 = col(&row, "credential_generation")?;
            staged.insert(slot as u8, (registration, generation.max(0) as u64));
        }
        if !staged.contains_key(&SlotType::Master.as_u8())
            || !staged.contains_key(&SlotType::Recovery.as_u8())
        {
            return Err(ServerError::InvalidInput(
                "master and recovery credentials are required".into(),
            ));
        }
        let key_slots = validate_initial_slots(request.vault_id, &request.slots)?;
        let initial_manifest = match request.mode {
            SetupMode::Empty => {
                let manifest = request.initial_manifest.ok_or_else(|| {
                    ServerError::InvalidInput(
                        "empty setup requires an initial encrypted manifest".into(),
                    )
                })?;
                validate_initial_manifest(request.vault_id, &manifest)?;
                Some(manifest)
            }
            SetupMode::Migration => {
                if request.initial_manifest.is_some() {
                    return Err(ServerError::InvalidInput(
                        "migration setup must not include an initial manifest".into(),
                    ));
                }
                None
            }
        };
        let account_exists = sqlx::query("SELECT 1 FROM accounts WHERE username_normalized = $1")
            .bind(&username)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if account_exists.is_some() {
            return Err(ServerError::UsernameTaken);
        }
        let vault_exists = sqlx::query("SELECT 1 FROM vaults WHERE id = $1")
            .bind(request.vault_id.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if vault_exists.is_some() {
            return Err(ServerError::VaultIdTaken);
        }

        let account_id = random_id()?;
        let vault_id = request.vault_id;
        let restore_epoch = random_id()?;
        let state = match request.mode {
            SetupMode::Empty => VaultState::Active,
            SetupMode::Migration => VaultState::Provisioning,
        };
        let current_revision = match request.mode {
            SetupMode::Empty => 1i64,
            SetupMode::Migration => 0i64,
        };
        let account_insert = sqlx::query(
            "INSERT INTO accounts (id, username_normalized, session_epoch, created_at) VALUES ($1, $2, 1, $3)",
        )
        .bind(account_id.as_slice())
        .bind(&username)
        .bind(now as i64)
        .execute(&mut *tx)
        .await;
        if let Err(err) = account_insert {
            if is_unique_violation(&err) {
                return Err(ServerError::UsernameTaken);
            }
            return Err(db_err(err));
        }
        let mut credential_ids: HashMap<u8, [u8; 16]> = HashMap::new();
        let mut credential_rows: Vec<(u8, [u8; 16], Vec<u8>)> = Vec::with_capacity(2);
        for slot in [SlotType::Master, SlotType::Recovery] {
            let slot_u8 = slot.as_u8();
            let (registration, generation) = staged
                .get(&slot_u8)
                .cloned()
                .ok_or_else(|| ServerError::InvalidInput("missing staged credential".into()))?;
            if generation != 1 {
                return Err(ServerError::InvalidInput(
                    "initial credential generation must be 1".into(),
                ));
            }
            let credential_id = random_id()?;
            credential_ids.insert(slot_u8, credential_id);
            credential_rows.push((slot_u8, credential_id, registration));
        }
        let mut credential_builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO auth_credentials (id, account_id, slot_type, opaque_registration, credential_generation, suite_id, oprf_key_id, ksf_m_cost_kib, ksf_t_cost, ksf_p_cost, status, created_at, updated_at) ",
        );
        credential_builder.push_values(
            &credential_rows,
            |mut binds, (slot_u8, credential_id, registration)| {
                binds
                    .push_bind(credential_id.as_slice())
                    .push_bind(account_id.as_slice())
                    .push_bind(i16::from(*slot_u8))
                    .push_bind(registration.as_slice())
                    .push_bind(1i64)
                    .push_bind(1i16)
                    .push_bind(1i16)
                    .push_bind(pnb_protocol::KSF_M_COST_KIB as i32)
                    .push_bind(pnb_protocol::KSF_T_COST as i32)
                    .push_bind(pnb_protocol::KSF_P_COST as i32)
                    .push_bind("active")
                    .push_bind(now as i64)
                    .push_bind(now as i64);
            },
        );
        credential_builder
            .build()
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let vault_insert = sqlx::query(
            "INSERT INTO vaults (id, account_id, state, current_revision, min_retained_revision, restore_epoch, key_version, password_generation, recovery_generation, created_at)
             VALUES ($1, $2, $3, $4, 0, $5, 1, 1, 1, $6)",
        )
        .bind(vault_id.as_slice())
        .bind(account_id.as_slice())
        .bind(vault_state_str(state))
        .bind(current_revision)
        .bind(restore_epoch.as_slice())
        .bind(now as i64)
        .execute(&mut *tx)
        .await;
        if let Err(err) = vault_insert {
            if is_unique_violation(&err) {
                return Err(ServerError::VaultIdTaken);
            }
            return Err(db_err(err));
        }
        let mut slot_rows = Vec::with_capacity(key_slots.len());
        for (slot_u8, slot) in &key_slots {
            let credential_id = *credential_ids
                .get(slot_u8)
                .ok_or(ServerError::InvalidInput("missing credential id".into()))?;
            slot_rows.push((*slot_u8, credential_id, slot));
        }
        let mut slot_builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO key_slots (vault_id, slot_type, credential_id, credential_generation, key_version, slot_generation, suite_id, oprf_key_id, ksf_m_cost_kib, ksf_t_cost, ksf_p_cost, hkdf_version, salt, nonce, wrapped_dek, schema_version) ",
        );
        slot_builder.push_values(
            &slot_rows,
            |mut binds, (slot_u8, credential_id, slot)| {
                binds
                    .push_bind(vault_id.as_slice())
                    .push_bind(i16::from(*slot_u8))
                    .push_bind(credential_id.as_slice())
                    .push_bind(slot.credential_generation as i64)
                    .push_bind(slot.key_version as i64)
                    .push_bind(slot.slot_generation as i64)
                    .push_bind(slot.suite_id as i16)
                    .push_bind(slot.oprf_key_id as i16)
                    .push_bind(slot.ksf_params.m_cost_kib as i32)
                    .push_bind(slot.ksf_params.t_cost as i32)
                    .push_bind(slot.ksf_params.p_cost as i32)
                    .push_bind(slot.hkdf_params.version as i16)
                    .push_bind(slot.salt.as_slice())
                    .push_bind(slot.nonce.as_slice())
                    .push_bind(slot.wrapped_dek.as_slice())
                    .push_bind(slot.schema_version as i16);
            },
        );
        slot_builder
            .build()
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if let Some(manifest) = initial_manifest {
            insert_record_tx(&mut tx, vault_id, &manifest, 1, now).await?;
            sqlx::query(
                "INSERT INTO outbox (vault_id, revision, published_at, created_at) VALUES ($1, 1, NULL, $2)",
            )
            .bind(vault_id.as_slice())
            .bind(now as i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        insert_vault_state_event_tx(
            &mut tx,
            vault_id,
            state,
            current_revision.max(0) as u64,
            restore_epoch,
            now,
        )
        .await?;
        let mode_name = match request.mode {
            SetupMode::Empty => "empty",
            SetupMode::Migration => "migration",
        };
        sqlx::query(
            "UPDATE setup_operations SET state = 'completed', mode = $1, vault_id = $2, consumed_at = $3 WHERE id = $4",
        )
        .bind(mode_name)
        .bind(vault_id.as_slice())
        .bind(now as i64)
        .bind(setup_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        let (maintenance_token, maintenance_expires_at) = if request.mode == SetupMode::Migration {
            let (token, expires_at) = self
                .create_maintenance_session_tx(
                    &mut tx,
                    MaintenanceSessionRequest {
                        account_id,
                        vault_id,
                        session_id: None,
                        session_epoch: 1,
                        purpose: MaintenancePurpose::Migration,
                        slot_type: SlotType::Master,
                        credential_generation: 1,
                        now,
                    },
                )
                .await?;
            (Some(token), Some(expires_at))
        } else {
            (None, None)
        };
        tx.commit().await.map_err(db_err)?;
        self.wake_outbox_publisher();
        Ok(SetupFinishResponse {
            vault: VaultSummary {
                vault_id,
                state,
                current_revision: current_revision.max(0) as u64,
                min_retained_revision: 0,
                restore_epoch,
                key_version: 1,
                password_generation: 1,
                recovery_generation: 1,
            },
            maintenance_token,
            maintenance_expires_at,
        })
    }

    pub(crate) async fn abort_setup(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<(), ServerError> {
        let fields = self.setup_log_fields(setup_id).await;
        let result = self.abort_setup_inner(setup_id, setup_token).await;
        self.log_result("setup_abort", fields, result)
    }

    async fn abort_setup_inner(&self, setup_id: &str, setup_token: &str) -> Result<(), ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let now = unix_now();
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT setup_token_hash, state, expires_at FROM setup_operations WHERE id = $1 FOR UPDATE",
        )
        .bind(setup_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::RegistrationNotStarted)?;
        let stored_hash: Vec<u8> = col(&row, "setup_token_hash")?;
        let state: String = col(&row, "state")?;
        let expires_at: i64 = col(&row, "expires_at")?;
        if !constant_time_eq(&token_hash(setup_token), &stored_hash) {
            return Err(ServerError::InvalidCredentials);
        }
        if (now as i64) >= expires_at {
            return Err(ServerError::RegistrationNotStarted);
        }
        match state.as_str() {
            "provisioning" => {
                sqlx::query(
                    "UPDATE setup_operations SET state = 'aborted', consumed_at = $1 WHERE id = $2",
                )
                .bind(now as i64)
                .bind(setup_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                tx.commit().await.map_err(db_err)?;
                Ok(())
            }
            "aborted" => {
                tx.commit().await.map_err(db_err)?;
                Ok(())
            }
            "completed" => Err(ServerError::SetupAlreadyCompleted),
            _ => Err(ServerError::Io("invalid setup state".into())),
        }
    }

    pub(crate) async fn login_start(
        &self,
        username: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self
            .login_start_inner(username, slot_type, request_bytes)
            .await;
        self.log_result("login_start", fields, result)
    }

    async fn login_start_inner(
        &self,
        username: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        let user = normalize_username(username)?;
        let request =
            CredentialRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let now = unix_now();
        {
            let mut pending = self.pending_logins.lock().await;
            pending.retain(|_, login| login.expires_at > now);
            if pending.len() >= crate::core::MAX_PENDING_LOGINS
                || pending
                    .values()
                    .filter(|login| login.username == user)
                    .count()
                    >= crate::core::MAX_PENDING_PER_SUBJECT
            {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        let slot = slot_type.as_u8();
        let row = sqlx::query(
            "SELECT a.id AS account_id, c.opaque_registration, c.credential_generation
             FROM accounts a JOIN auth_credentials c ON c.account_id = a.id AND c.slot_type = $2 AND c.status = 'active'
             WHERE a.username_normalized = $1",
        )
        .bind(&user)
        .bind(i16::from(slot))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let (known_account, account_id, credential_generation, password_file) = match row {
            Some(row) => {
                let account_bytes: Vec<u8> = col(&row, "account_id")?;
                let registration: Vec<u8> = col(&row, "opaque_registration")?;
                let generation: i64 = col(&row, "credential_generation")?;
                let registration =
                    ServerRegistration::<PnbOpaqueSuite>::deserialize(&registration)
                        .map_err(|err| opaque_error(&err))?;
                (
                    true,
                    Some(array16(&account_bytes)?),
                    Some(generation.max(0) as u64),
                    Some(registration),
                )
            }
            None => (false, None, None, None),
        };
        let credential_id = credential_identifier(&user, slot_type);
        let params = ServerLoginParameters {
            context: None,
            identifiers: identifiers(),
        };
        let mut rng = UnwrapErr(SysRng);
        let started = ServerLogin::<PnbOpaqueSuite>::start(
            &mut rng,
            &self.setup,
            password_file,
            request,
            &credential_id,
            params,
        )
        .map_err(|err| opaque_error(&err))?;
        let login_id = hex(&random_id()?);
        let message = started.message.serialize().to_vec();
        {
            let mut pending = self.pending_logins.lock().await;
            pending.retain(|_, login| login.expires_at > now);
            if pending.len() >= crate::core::MAX_PENDING_LOGINS
                || pending
                    .values()
                    .filter(|login| login.username == user)
                    .count()
                    >= crate::core::MAX_PENDING_PER_SUBJECT
            {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
            pending.insert(
                login_id.clone(),
                PendingLogin {
                    username: user,
                    slot_type,
                    known_account,
                    account_id,
                    credential_generation,
                    state: started.state,
                    expires_at: now.saturating_add(self.config.login_ttl_seconds),
                },
            );
        }
        Ok(LoginStartResponse { login_id, message })
    }

    pub(crate) async fn login_finish_with_device(
        &self,
        login_id: &str,
        finalization_bytes: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        let fields = {
            let pending = self.pending_logins.lock().await;
            pending.get(login_id).map_or_else(
                || json!({}),
                |login| {
                    json!({
                        "username": login.username,
                        "slot_type": slot_name(login.slot_type),
                    })
                },
            )
        };
        let result = self
            .login_finish_inner(login_id, finalization_bytes, device_id, device_name)
            .await;
        self.log_result("login_finish", fields, result)
    }

    async fn login_finish_inner(
        &self,
        login_id: &str,
        finalization_bytes: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        let now = unix_now();
        let pending = {
            let mut pending = self.pending_logins.lock().await;
            pending.retain(|_, login| login.expires_at > now);
            pending.remove(login_id)
        }
        .ok_or(ServerError::InvalidLogin)?;
        let finalization =
            CredentialFinalization::<PnbOpaqueSuite>::deserialize(finalization_bytes)
                .map_err(|_| ServerError::InvalidCredentials)?;
        let params = ServerLoginParameters {
            context: None,
            identifiers: identifiers(),
        };
        let finished = pending
            .state
            .finish(finalization, params)
            .map_err(|_| ServerError::InvalidCredentials)?;
        let _session_key = finished.session_key;
        if !pending.known_account {
            return Err(ServerError::InvalidCredentials);
        }
        let account_id = pending.account_id.ok_or(ServerError::InvalidCredentials)?;
        let credential_generation = pending
            .credential_generation
            .ok_or(ServerError::InvalidCredentials)?;
        let row = sqlx::query(
            "SELECT a.session_epoch, c.credential_generation
             FROM accounts a
             JOIN auth_credentials c ON c.account_id = a.id AND c.slot_type = $2 AND c.status = 'active'
             JOIN vaults v ON v.account_id = a.id
             WHERE a.id = $1",
        )
        .bind(account_id.as_slice())
        .bind(i16::from(pending.slot_type.as_u8()))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::InvalidCredentials)?;
        let session_epoch: i64 = col(&row, "session_epoch")?;
        let active_generation: i64 = col(&row, "credential_generation")?;
        if active_generation.max(0) as u64 != credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let device_id = match device_id {
            Some(value) => validate_device_id(value)?,
            None => hex(&random_id()?),
        };
        let device_name = match device_name {
            Some(value) => validate_device_name(value)?,
            None => format!("device-{}", &device_id[..device_id.len().min(8)]),
        };
        let session_id = random_id()?;
        let family_id = random_id()?;
        let access_token = random_token()?;
        let refresh_token = random_token()?;
        let access_token_hash = token_hash(&access_token);
        let refresh_token_hash = token_hash(&refresh_token);
        let access_expires_at = now.saturating_add(self.config.access_token_ttl_seconds);
        let refresh_expires_at = now.saturating_add(self.config.refresh_token_ttl_seconds);
        sqlx::query(
            "INSERT INTO sessions (id, account_id, device_id, device_name, family_id, access_token_hash, access_token_expires_at, refresh_token_hash, previous_refresh_token_hash, refresh_grace_until, session_epoch, slot_type, credential_generation, reauth_at, last_refreshed_at, expires_at, revoked_at, revoked_reason, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, 0, $9, $10, $11, NULL, NULL, $12, NULL, NULL, $13)",
        )
        .bind(session_id.as_slice())
        .bind(account_id.as_slice())
        .bind(&device_id)
        .bind(&device_name)
        .bind(family_id.as_slice())
        .bind(access_token_hash.as_slice())
        .bind(access_expires_at as i64)
        .bind(refresh_token_hash.as_slice())
        .bind(session_epoch)
        .bind(i16::from(pending.slot_type.as_u8()))
        .bind(credential_generation as i64)
        .bind(refresh_expires_at as i64)
        .bind(now as i64)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(LoginFinishResponse {
            account_id,
            session_id,
            device_id,
            access_token,
            refresh_token,
            access_expires_at,
            refresh_expires_at,
        })
    }

    pub(crate) async fn refresh(&self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        let result = self.refresh_inner(refresh_token).await;
        let fields = match &result {
            Ok(_) => json!({ "outcome": "ok" }),
            Err(err) => json!({ "outcome": "error", "error": err.code() }),
        };
        self.log(LogLevel::Info, "auth_refresh", fields);
        result
    }

    async fn refresh_inner(&self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        let now = unix_now();
        let hash = token_hash(refresh_token);
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let row = sqlx::query(
            "SELECT id, account_id, family_id, access_token_hash, refresh_token_hash, previous_refresh_token_hash,
                    refresh_grace_until, session_epoch, slot_type, credential_generation, expires_at, revoked_at
             FROM sessions
             WHERE refresh_token_hash = $1 OR previous_refresh_token_hash = $1
             FOR UPDATE",
        )
        .bind(hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::InvalidRefreshToken)?;
        let session_id = array16(&col::<Vec<u8>>(&row, "id")?)?;
        let account_id = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
        let family_id = array16(&col::<Vec<u8>>(&row, "family_id")?)?;
        let access_hash = col::<Vec<u8>>(&row, "access_token_hash")?;
        let current_refresh_hash = col::<Vec<u8>>(&row, "refresh_token_hash")?;
        let previous_refresh_hash: Option<Vec<u8>> = col(&row, "previous_refresh_token_hash")?;
        let grace_until: i64 = col(&row, "refresh_grace_until")?;
        let session_epoch: i64 = col(&row, "session_epoch")?;
        let slot_type = slot_from_i16(col(&row, "slot_type")?)?;
        let credential_generation: i64 = col(&row, "credential_generation")?;
        let expires_at: i64 = col(&row, "expires_at")?;
        let revoked_at: Option<i64> = col(&row, "revoked_at")?;
        if revoked_at.is_some() || expires_at <= now as i64 {
            return Err(ServerError::SessionRevoked);
        }
        let account_row = sqlx::query(
            "SELECT a.session_epoch, c.credential_generation
             FROM accounts a LEFT JOIN auth_credentials c ON c.account_id = a.id AND c.slot_type = $2 AND c.status = 'active'
             WHERE a.id = $1",
        )
        .bind(account_id.as_slice())
        .bind(i16::from(slot_type.as_u8()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::SessionRevoked)?;
        let account_epoch: i64 = col(&account_row, "session_epoch")?;
        let active_generation: Option<i64> = col(&account_row, "credential_generation")?;
        if account_epoch != session_epoch {
            return Err(ServerError::SessionRevoked);
        }
        let active_generation =
            active_generation.ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation.max(0) as u64 != credential_generation.max(0) as u64 {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let matches_current = hash.as_slice() == current_refresh_hash.as_slice();
        let matches_previous = previous_refresh_hash
            .as_deref()
            .is_some_and(|value| value == hash.as_slice());
        if !matches_current {
            if matches_previous && (now as i64) < grace_until {
                // A grace retry consumes the previous token once without
                // extending the fixed grace deadline.
            } else if matches_previous {
                let revoked_rows = sqlx::query(
                    "UPDATE sessions SET revoked_at = $1, revoked_reason = 'refresh_token_reuse'
                     WHERE family_id = $2 AND account_id = $3 AND revoked_at IS NULL
                     RETURNING id",
                )
                .bind(now as i64)
                .bind(family_id.as_slice())
                .bind(account_id.as_slice())
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
                let mut revoked_session_ids = Vec::with_capacity(revoked_rows.len());
                for row in &revoked_rows {
                    revoked_session_ids.push(array16(&col::<Vec<u8>>(row, "id")?)?);
                }
                sqlx::query(
                    "DELETE FROM ws_tickets w USING sessions s
                     WHERE w.session_id = s.id AND s.family_id = $1 AND s.account_id = $2",
                )
                .bind(family_id.as_slice())
                .bind(account_id.as_slice())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                tx.commit().await.map_err(db_err)?;
                self.hub.close_sessions(
                    &revoked_session_ids,
                    WsCloseReason::SessionRevoked,
                );
                return Err(ServerError::SessionRevoked);
            } else {
                return Err(ServerError::InvalidRefreshToken);
            }
        }
        let new_access_token = random_token()?;
        let new_refresh_token = random_token()?;
        let new_access_hash = token_hash(&new_access_token);
        let new_refresh_hash = token_hash(&new_refresh_token);
        let new_access_expires_at = now.saturating_add(self.config.access_token_ttl_seconds);
        let new_refresh_expires_at = now.saturating_add(self.config.refresh_token_ttl_seconds);
        let previous_hash = matches_current.then(|| current_refresh_hash.clone());
        let new_grace_until = if matches_current {
            now.saturating_add(self.config.refresh_grace_seconds) as i64
        } else {
            grace_until
        };
        sqlx::query(
            "UPDATE sessions SET access_token_hash = $1, access_token_expires_at = $2,
                    previous_refresh_token_hash = $3, refresh_token_hash = $4,
                    refresh_grace_until = $5, expires_at = $6, last_refreshed_at = $7
             WHERE id = $8",
        )
        .bind(new_access_hash.as_slice())
        .bind(new_access_expires_at as i64)
        .bind(previous_hash)
        .bind(new_refresh_hash.as_slice())
        .bind(new_grace_until)
        .bind(new_refresh_expires_at as i64)
        .bind(now as i64)
        .bind(session_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        // Keep old access hash unused; sessions store only the current access hash.
        let _ = access_hash;
        tx.commit().await.map_err(db_err)?;
        Ok(RefreshResponse {
            access_token: new_access_token,
            refresh_token: new_refresh_token,
            access_expires_at: new_access_expires_at,
            refresh_expires_at: new_refresh_expires_at,
        })
    }

    pub(crate) async fn logout(&self, access_token: &str) -> Result<(), ServerError> {
        let fields = self.session_log_fields(access_token).await;
        let result = self.logout_inner(access_token).await;
        self.log_result("auth_logout", fields, result)
    }

    async fn logout_inner(&self, access_token: &str) -> Result<(), ServerError> {
        let now = unix_now();
        let now_i64 = u64_to_i64(now, "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        sqlx::query(
            "UPDATE sessions SET revoked_at = $1, revoked_reason = 'logout' WHERE id = $2",
        )
        .bind(now_i64)
        .bind(auth.session_id.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("DELETE FROM ws_tickets WHERE session_id = $1")
            .bind(auth.session_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.hub
            .close_session(auth.session_id, WsCloseReason::SessionRevoked);
        Ok(())
    }

    pub(crate) async fn delete_account(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({ "confirm": request.confirm }),
        );
        let result = self
            .delete_account_inner(access_token, maintenance_token, request)
            .await;
        self.log_result("account_delete", fields, result)
    }

    async fn delete_account_inner(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        if !request.confirm {
            return Err(ServerError::InvalidInput(
                "explicit account deletion confirmation is required".into(),
            ));
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        let maint = authenticate_maintenance_for_auth_on(
            &mut tx,
            &auth,
            maintenance_token,
            auth.vault_id,
            None,
        )
        .await?;
        if maint.account_id != auth.account_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        let vault = records::lock_vault(&mut tx, auth.vault_id).await?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        if vault.state != VaultState::Provisioning {
            return Err(ServerError::InvalidInput(
                "only provisioning accounts can be deleted".into(),
            ));
        }
        sqlx::query("DELETE FROM maintenance_operations WHERE account_id = $1")
            .bind(auth.account_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM maintenance_sessions WHERE account_id = $1")
            .bind(auth.account_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM setup_operations WHERE vault_id = $1")
            .bind(auth.vault_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM key_slots WHERE vault_id = $1")
            .bind(auth.vault_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let session_rows = sqlx::query(
            "DELETE FROM sessions WHERE account_id = $1 RETURNING id",
        )
        .bind(auth.account_id.as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut session_ids = Vec::with_capacity(session_rows.len());
        for row in &session_rows {
            session_ids.push(array16(&col::<Vec<u8>>(row, "id")?)?);
        }
        sqlx::query("SELECT set_config('pnb.allow_record_history_delete', 'on', true)")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(auth.account_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.hub
            .close_sessions(&session_ids, WsCloseReason::SessionRevoked);
        self.hub
            .close_account(auth.account_id, WsCloseReason::SessionRevoked);
        self.pending_logins
            .lock()
            .await
            .retain(|_, pending| pending.account_id != Some(auth.account_id));
        self.pending_reauths
            .lock()
            .await
            .retain(|_, pending| pending.account_id != auth.account_id);
        Ok(EmptyResponse {})
    }

    pub(crate) async fn reauth_start(
        &self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        let fields = self.session_log_fields(access_token).await;
        let result = self.reauth_start_inner(access_token, request).await;
        self.log_result("reauth_start", fields, result)
    }

    async fn reauth_start_inner(
        &self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let now = unix_now();
        {
            let mut pending = self.pending_reauths.lock().await;
            pending.retain(|_, reauth| reauth.expires_at > now);
            if pending.len() >= crate::core::MAX_PENDING_LOGINS
                || pending
                    .values()
                    .filter(|reauth| reauth.account_id == auth.account_id)
                    .count()
                    >= crate::core::MAX_PENDING_PER_SUBJECT
            {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        let opaque_request = CredentialRequest::deserialize(&request.request)
            .map_err(|err| opaque_error(&err))?;
        let row = sqlx::query(
            "SELECT opaque_registration, credential_generation FROM auth_credentials
             WHERE account_id = $1 AND slot_type = $2 AND status = 'active'",
        )
        .bind(auth.account_id.as_slice())
        .bind(i16::from(request.slot_type.as_u8()))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::InvalidCredentials)?;
        let registration: Vec<u8> = col(&row, "opaque_registration")?;
        let generation: i64 = col(&row, "credential_generation")?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::deserialize(&registration)
            .map_err(|err| opaque_error(&err))?;
        let credential_id = credential_identifier(&auth.username, request.slot_type);
        let params = ServerLoginParameters {
            context: None,
            identifiers: identifiers(),
        };
        let mut rng = UnwrapErr(SysRng);
        let started = ServerLogin::<PnbOpaqueSuite>::start(
            &mut rng,
            &self.setup,
            Some(registration),
            opaque_request,
            &credential_id,
            params,
        )
        .map_err(|err| opaque_error(&err))?;
        let login_id = hex(&random_id()?);
        let message = started.message.serialize().to_vec();
        {
            let mut pending = self.pending_reauths.lock().await;
            pending.retain(|_, reauth| reauth.expires_at > now);
            if pending.len() >= crate::core::MAX_PENDING_LOGINS
                || pending
                    .values()
                    .filter(|reauth| reauth.account_id == auth.account_id)
                    .count()
                    >= crate::core::MAX_PENDING_PER_SUBJECT
            {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
            pending.insert(
                login_id.clone(),
                PendingReauth {
                    account_id: auth.account_id,
                    vault_id: auth.vault_id,
                    session_id: auth.session_id,
                    slot_type: request.slot_type,
                    credential_generation: generation.max(0) as u64,
                    purpose: request.purpose,
                    state: started.state,
                    expires_at: now.saturating_add(self.config.login_ttl_seconds),
                },
            );
        }
        Ok(ReauthStartResponse { login_id, message })
    }

    pub(crate) async fn reauth_finish(
        &self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        let fields = self.session_log_fields(access_token).await;
        let result = self.reauth_finish_inner(access_token, request).await;
        self.log_result("reauth_finish", fields, result)
    }

    async fn reauth_finish_inner(
        &self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let now = unix_now();
        let pending = {
            let mut pending = self.pending_reauths.lock().await;
            pending.retain(|_, reauth| reauth.expires_at > now);
            pending.remove(&request.login_id)
        }
        .ok_or(ServerError::InvalidLogin)?;
        if pending.account_id != auth.account_id
            || pending.vault_id != auth.vault_id
            || pending.session_id != auth.session_id
        {
            return Err(ServerError::InvalidLogin);
        }
        let finalization =
            CredentialFinalization::<PnbOpaqueSuite>::deserialize(&request.finalization)
                .map_err(|_| ServerError::InvalidCredentials)?;
        let params = ServerLoginParameters {
            context: None,
            identifiers: identifiers(),
        };
        let finished = pending
            .state
            .finish(finalization, params)
            .map_err(|_| ServerError::InvalidCredentials)?;
        let _session_key = finished.session_key;
        let row = sqlx::query(
            "SELECT credential_generation FROM auth_credentials
             WHERE account_id = $1 AND slot_type = $2 AND status = 'active'",
        )
        .bind(auth.account_id.as_slice())
        .bind(i16::from(pending.slot_type.as_u8()))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or(ServerError::CredentialGenerationChanged)?;
        let active_generation: i64 = col(&row, "credential_generation")?;
        if active_generation.max(0) as u64 != pending.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = sqlx::Connection::begin(&mut *conn)
            .await
            .map_err(db_err)?;
        sqlx::query("UPDATE sessions SET reauth_at = $1 WHERE id = $2")
            .bind(now as i64)
            .bind(auth.session_id.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let (maintenance_token, expires_at) = self
            .create_maintenance_session_tx(
                &mut tx,
                MaintenanceSessionRequest {
                    session_id: Some(auth.session_id),
                    session_epoch: auth.session_epoch,
                    account_id: auth.account_id,
                    vault_id: auth.vault_id,
                    purpose: pending.purpose,
                    slot_type: pending.slot_type,
                    credential_generation: pending.credential_generation,
                    now,
                },
            )
            .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(ReauthFinishResponse {
            maintenance_token,
            expires_at,
        })
    }

    pub(crate) async fn log_http_request_impl(
        &self,
        request_id: &str,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        access_token: Option<&str>,
    ) {
        let base = match access_token {
            Some(token) => self.session_log_fields(token).await,
            None => json!({}),
        };
        let fields = merge_objects(
            base,
            json!({
                "request_id": request_id,
                "method": method,
                "path": path,
                "status": status,
                "latency_ms": latency_ms,
            }),
        );
        self.log(LogLevel::Info, "http_request", fields);
    }

    pub(crate) async fn get_current_vault(
        &self,
        access_token: &str,
    ) -> Result<VaultSummary, ServerError> {
        let fields = self.session_log_fields(access_token).await;
        let result = self.get_current_vault_inner(access_token).await;
        self.log_result("vault_get", fields, result)
    }

    async fn get_current_vault_inner(
        &self,
        access_token: &str,
    ) -> Result<VaultSummary, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        vault_summary_on(&mut conn, auth.vault_id).await
    }

    pub(crate) async fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.get_vault_inner(access_token, vault_id).await;
        self.log_result("vault_get", fields, result)
    }

    async fn get_vault_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        vault_summary_on(&mut conn, vault_id).await
    }

    pub(crate) async fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.get_key_slots_inner(access_token, vault_id).await;
        self.log_result("key_slot_get", fields, result)
    }

    async fn get_key_slots_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let vault = vault_summary_on(&mut conn, vault_id).await?;
        let rows = sqlx::query(
            "SELECT slot_type, credential_generation, key_version, slot_generation, suite_id, oprf_key_id,
                    ksf_m_cost_kib, ksf_t_cost, ksf_p_cost, hkdf_version, salt, nonce, wrapped_dek, schema_version
             FROM key_slots WHERE vault_id = $1",
        )
        .bind(vault_id.as_slice())
        .fetch_all(&mut *conn)
        .await
        .map_err(db_err)?;
        let mut slots = Vec::with_capacity(rows.len());
        for row in rows {
            let slot_type = slot_from_i16(col(&row, "slot_type")?)?;
            let credential_generation: i64 = col(&row, "credential_generation")?;
            let key_version: i64 = col(&row, "key_version")?;
            let slot_generation: i64 = col(&row, "slot_generation")?;
            let suite_id: i16 = col(&row, "suite_id")?;
            let oprf_key_id: i16 = col(&row, "oprf_key_id")?;
            let ksf_m_cost_kib: i32 = col(&row, "ksf_m_cost_kib")?;
            let ksf_t_cost: i32 = col(&row, "ksf_t_cost")?;
            let ksf_p_cost: i32 = col(&row, "ksf_p_cost")?;
            let hkdf_version: i16 = col(&row, "hkdf_version")?;
            let salt: Vec<u8> = col(&row, "salt")?;
            let nonce: Vec<u8> = col(&row, "nonce")?;
            let wrapped_dek: Vec<u8> = col(&row, "wrapped_dek")?;
            let schema_version: i16 = col(&row, "schema_version")?;
            let slot = KeySlot {
                schema_version: schema_version.max(0) as u16,
                suite_id: suite_id.max(0) as u16,
                oprf_key_id: oprf_key_id.max(0) as u16,
                vault_id,
                slot_type,
                credential_generation: credential_generation.max(0) as u64,
                key_version: key_version.max(0) as u64,
                slot_generation: slot_generation.max(0) as u64,
                ksf_params: KsfParams {
                    m_cost_kib: ksf_m_cost_kib.max(0) as u32,
                    t_cost: ksf_t_cost.max(0) as u32,
                    p_cost: ksf_p_cost.max(0) as u32,
                },
                hkdf_params: HkdfParams {
                    version: hkdf_version.max(0) as u16,
                },
                salt: array16(&salt)?,
                nonce: array12(&nonce)?,
                wrapped_dek,
            };
            slot.validate()?;
            slots.push(slot);
        }
        slots.sort_by_key(|slot| slot.slot_type.as_u8());
        Ok(KeySlotsResponse {
            vault_id,
            key_version: vault.key_version,
            slots,
        })
    }

    pub(crate) async fn get_key_slot(
        &self,
        access_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        let auth = self.authenticate_access(access_token).await?;
        let response = self.get_key_slots_inner(access_token, auth.vault_id).await?;
        response
            .slots
            .into_iter()
            .find(|slot| slot.slot_type == slot_type)
            .ok_or(ServerError::VaultNotFound)
    }

    async fn setup_log_fields(&self, setup_id: &str) -> Value {
        if !is_lower_hex_id(setup_id) {
            return json!({});
        }
        json!({ "setup_id": setup_id })
    }
}

impl Drop for PostgresBackend {
    fn drop(&mut self) {
        self.abort_background_tasks();
        self.hub.close();
        self.log(
            LogLevel::Info,
            "server_stopped",
            json!({ "backend": "postgres" }),
        );
    }
}

#[async_trait]
impl ServerBackend for PostgresBackend {
    fn max_body_bytes(&self) -> usize {
        self.config.max_batch_body_bytes
    }

    fn public_protocol_params(&self) -> PublicProtocolParams {
        PublicProtocolParams {
            params: ServerCore::protocol_params(),
            min_client_version: self.config.min_client_version.clone(),
        }
    }

    fn notification_hub(&self) -> Arc<NotificationHub> {
        Arc::clone(&self.hub)
    }

    async fn issue_ws_ticket(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        PostgresBackend::issue_ws_ticket(self, access_token, vault_id).await
    }

    async fn consume_ws_ticket(
        &self,
        ticket: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketContext, ServerError> {
        PostgresBackend::consume_ws_ticket(self, ticket, vault_id).await
    }

    async fn log_http_request(
        &self,
        request_id: &str,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        access_token: Option<&str>,
    ) {
        self.log_http_request_impl(request_id, method, path, status, latency_ms, access_token)
            .await;
    }

    async fn register_start(
        &self,
        username: &str,
        slot_type: SlotType,
        setup_id: Option<&str>,
        setup_token: Option<&str>,
        request: &[u8],
    ) -> Result<RegisterStartResponse, ServerError> {
        PostgresBackend::register_start(self, username, slot_type, setup_id, setup_token, request)
            .await
    }

    async fn register_finish(
        &self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload: &[u8],
    ) -> Result<(), ServerError> {
        PostgresBackend::register_finish(self, setup_id, slot_type, setup_token, upload).await
    }

    async fn setup_status(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        PostgresBackend::setup_status(self, setup_id, setup_token).await
    }

    async fn setup_finish(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        PostgresBackend::setup_finish(self, setup_id, setup_token, request).await
    }

    async fn abort_setup(&self, setup_id: &str, setup_token: &str) -> Result<(), ServerError> {
        PostgresBackend::abort_setup(self, setup_id, setup_token).await
    }

    async fn login_start(
        &self,
        username: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        PostgresBackend::login_start(self, username, slot_type, request).await
    }

    async fn login_finish_with_device(
        &self,
        login_id: &str,
        finalization: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        PostgresBackend::login_finish_with_device(
            self,
            login_id,
            finalization,
            device_id,
            device_name,
        )
        .await
    }

    async fn refresh(&self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        PostgresBackend::refresh(self, refresh_token).await
    }

    async fn shutdown(&self) {
        self.close().await;
    }

    async fn logout(&self, access_token: &str) -> Result<(), ServerError> {
        PostgresBackend::logout(self, access_token).await
    }

    async fn delete_account(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        PostgresBackend::delete_account(self, access_token, maintenance_token, request).await
    }

    async fn reauth_start(
        &self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        PostgresBackend::reauth_start(self, access_token, request).await
    }

    async fn reauth_finish(
        &self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        PostgresBackend::reauth_finish(self, access_token, request).await
    }

    async fn rotate_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        PostgresBackend::rotate_start(self, access_token, maintenance_token, slot_type, request)
            .await
    }

    async fn rotate_finish(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        PostgresBackend::rotate_finish(self, access_token, maintenance_token, slot_type, request)
            .await
    }

    async fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        PostgresBackend::rotate_status(self, access_token, slot_type, rotation_id).await
    }

    async fn list_devices(&self, access_token: &str) -> Result<DevicesResponse, ServerError> {
        PostgresBackend::list_devices(self, access_token).await
    }

    async fn delete_device(
        &self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        PostgresBackend::delete_device(self, access_token, session_id).await
    }

    async fn get_current_vault(&self, access_token: &str) -> Result<VaultSummary, ServerError> {
        PostgresBackend::get_current_vault(self, access_token).await
    }

    async fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        PostgresBackend::get_vault(self, access_token, vault_id).await
    }

    async fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        PostgresBackend::get_key_slots(self, access_token, vault_id).await
    }

    async fn get_key_slot(
        &self,
        access_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        PostgresBackend::get_key_slot(self, access_token, slot_type).await
    }

    async fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        PostgresBackend::get_record(self, access_token, vault_id, record_id).await
    }

    async fn put_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        PostgresBackend::put_record(
            self,
            access_token,
            vault_id,
            record_id,
            idempotency_key,
            raw_body,
        )
        .await
    }

    async fn write_batch(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        PostgresBackend::write_batch(self, access_token, vault_id, idempotency_key, raw_body).await
    }

    async fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        PostgresBackend::snapshot(
            self,
            access_token,
            vault_id,
            snapshot_revision,
            after_record_id,
            limit,
        )
        .await
    }

    async fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        PostgresBackend::delta(self, access_token, vault_id, since, limit).await
    }

    async fn migration_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError> {
        PostgresBackend::migration_start(
            self,
            access_token,
            maintenance_token,
            vault_id,
            request,
        )
        .await
    }

    async fn migration_status(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        PostgresBackend::migration_status(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        )
        .await
    }

    async fn migration_heartbeat(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        PostgresBackend::migration_heartbeat(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        )
        .await
    }

    async fn migration_takeover(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        PostgresBackend::migration_takeover(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        )
        .await
    }

    async fn migration_upload_chunk(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
        sequence: u64,
        raw_body: &[u8],
    ) -> Result<MigrationChunkResponse, ServerError> {
        PostgresBackend::migration_upload_chunk(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
            sequence,
            raw_body,
        )
        .await
    }

    async fn migration_activate(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        PostgresBackend::migration_activate(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        )
        .await
    }

    async fn migration_abort(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        PostgresBackend::migration_abort(
            self,
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
        )
        .await
    }
}

// --- shared helpers ---

fn db_err(err: sqlx::Error) -> ServerError {
    ServerError::Io(format!("database error: {err}"))
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|db_err| db_err.is_unique_violation())
}

fn col<'r, T>(row: &'r PgRow, name: &str) -> Result<T, ServerError>
where
    T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(name).map_err(db_err)
}

fn array16(bytes: &[u8]) -> Result<[u8; 16], ServerError> {
    bytes
        .try_into()
        .map_err(|_| ServerError::Io("invalid 16-byte database column".into()))
}

fn array12(bytes: &[u8]) -> Result<[u8; 12], ServerError> {
    bytes
        .try_into()
        .map_err(|_| ServerError::Io("invalid 12-byte database column".into()))
}

fn array32(bytes: &[u8]) -> Result<[u8; 32], ServerError> {
    bytes
        .try_into()
        .map_err(|_| ServerError::Io("invalid 32-byte database column".into()))
}

pub(crate) fn slot_from_i16(value: i16) -> Result<SlotType, ServerError> {
    match value {
        1 => Ok(SlotType::Master),
        2 => Ok(SlotType::Recovery),
        _ => Err(ServerError::Io("invalid slot_type in database".into())),
    }
}

pub(crate) fn purpose_name(purpose: MaintenancePurpose) -> &'static str {
    match purpose {
        MaintenancePurpose::Migration => "migration",
        MaintenancePurpose::Import => "import",
        MaintenancePurpose::CredentialRotation => "credential_rotation",
    }
}

pub(crate) fn purpose_from_str(value: &str) -> Result<MaintenancePurpose, ServerError> {
    match value {
        "migration" => Ok(MaintenancePurpose::Migration),
        "import" => Ok(MaintenancePurpose::Import),
        "credential_rotation" => Ok(MaintenancePurpose::CredentialRotation),
        _ => Err(ServerError::Io("invalid maintenance purpose in database".into())),
    }
}

pub(crate) fn vault_state_str(state: VaultState) -> &'static str {
    match state {
        VaultState::Provisioning => "provisioning",
        VaultState::Migrating => "migrating",
        VaultState::Active => "active",
        VaultState::Restoring => "restoring",
    }
}

pub(crate) fn vault_state_from_str(value: &str) -> Result<VaultState, ServerError> {
    match value {
        "provisioning" => Ok(VaultState::Provisioning),
        "migrating" => Ok(VaultState::Migrating),
        "active" => Ok(VaultState::Active),
        "restoring" => Ok(VaultState::Restoring),
        _ => Err(ServerError::Io("invalid vault state in database".into())),
    }
}

pub(crate) fn op_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Upsert => "upsert",
        Operation::Purge => "purge",
        Operation::ManifestUpdate => "manifest_update",
    }
}

pub(crate) fn record_kind_str(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Entry => "entry",
        RecordKind::Manifest => "manifest",
        RecordKind::PurgeTombstone => "purge_tombstone",
    }
}

pub(crate) async fn vault_summary_on(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
) -> Result<VaultSummary, ServerError> {
    let row = sqlx::query(
        "SELECT id, state, current_revision, min_retained_revision, restore_epoch, key_version, password_generation, recovery_generation
         FROM vaults WHERE id = $1",
    )
    .bind(vault_id.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::VaultNotFound)?;
    let id = array16(&col::<Vec<u8>>(&row, "id")?)?;
    let state = vault_state_from_str(&col::<String>(&row, "state")?)?;
    let current_revision: i64 = col(&row, "current_revision")?;
    let min_retained_revision: i64 = col(&row, "min_retained_revision")?;
    let restore_epoch = array16(&col::<Vec<u8>>(&row, "restore_epoch")?)?;
    let key_version: i64 = col(&row, "key_version")?;
    let password_generation: i64 = col(&row, "password_generation")?;
    let recovery_generation: i64 = col(&row, "recovery_generation")?;
    Ok(VaultSummary {
        vault_id: id,
        state,
        current_revision: current_revision.max(0) as u64,
        min_retained_revision: min_retained_revision.max(0) as u64,
        restore_epoch,
        key_version: key_version.max(0) as u64,
        password_generation: password_generation.max(0) as u64,
        recovery_generation: recovery_generation.max(0) as u64,
    })
}

pub(crate) async fn authenticate_access_on(
    conn: &mut PgConnection,
    access_token: &str,
) -> Result<PgAuth, ServerError> {
    let hash = token_hash(access_token);
    let row = sqlx::query(
        "SELECT s.id, s.account_id, v.id AS vault_id, s.device_id, s.slot_type, s.credential_generation,
                s.access_token_expires_at, s.expires_at, s.revoked_at, s.session_epoch,
                a.session_epoch AS account_session_epoch, a.username_normalized,
                c.credential_generation AS active_generation
         FROM sessions s
         JOIN accounts a ON a.id = s.account_id
         JOIN vaults v ON v.account_id = a.id
         LEFT JOIN auth_credentials c ON c.account_id = a.id AND c.slot_type = s.slot_type AND c.status = 'active'
         WHERE s.access_token_hash = $1",
    )
    .bind(hash.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::InvalidAccessToken)?;
    let now = unix_now();
    let revoked_at: Option<i64> = col(&row, "revoked_at")?;
    if revoked_at.is_some() {
        return Err(ServerError::SessionRevoked);
    }
    let access_expires_at: i64 = col(&row, "access_token_expires_at")?;
    let expires_at: i64 = col(&row, "expires_at")?;
    if (now as i64) >= access_expires_at || (now as i64) >= expires_at {
        return Err(ServerError::TokenExpired);
    }
    let session_epoch: i64 = col(&row, "session_epoch")?;
    let account_epoch: i64 = col(&row, "account_session_epoch")?;
    if session_epoch != account_epoch {
        return Err(ServerError::SessionRevoked);
    }
    slot_from_i16(col(&row, "slot_type")?)?;
    let credential_generation: i64 = col(&row, "credential_generation")?;
    let active_generation: Option<i64> = col(&row, "active_generation")?;
    let active_generation =
        active_generation.ok_or(ServerError::CredentialGenerationChanged)?;
    if active_generation.max(0) as u64 != credential_generation.max(0) as u64 {
        return Err(ServerError::CredentialGenerationChanged);
    }
    Ok(PgAuth {
        account_id: array16(&col::<Vec<u8>>(&row, "account_id")?)?,
        vault_id: array16(&col::<Vec<u8>>(&row, "vault_id")?)?,
        session_id: array16(&col::<Vec<u8>>(&row, "id")?)?,
        session_epoch: u64::try_from(session_epoch)
            .map_err(|_| ServerError::Io("invalid session epoch".into()))?,
        username: col(&row, "username_normalized")?,
    })
}

pub(crate) async fn authenticate_maintenance_on(
    conn: &mut PgConnection,
    access_token: &str,
    maintenance_token: &str,
    vault_id: [u8; 16],
    purpose: MaintenancePurpose,
) -> Result<MaintenanceContext, ServerError> {
    authenticate_maintenance_with_purpose_on(
        conn,
        access_token,
        maintenance_token,
        vault_id,
        Some(purpose),
    )
    .await
}

async fn authenticate_maintenance_with_purpose_on(
    conn: &mut PgConnection,
    access_token: &str,
    maintenance_token: &str,
    vault_id: [u8; 16],
    required_purpose: Option<MaintenancePurpose>,
) -> Result<MaintenanceContext, ServerError> {
    let auth = authenticate_access_on(&mut *conn, access_token).await?;
    authenticate_maintenance_for_auth_on(
        conn,
        &auth,
        maintenance_token,
        vault_id,
        required_purpose,
    )
    .await
}

pub(crate) async fn authenticate_maintenance_for_auth_on(
    conn: &mut PgConnection,
    auth: &PgAuth,
    maintenance_token: &str,
    vault_id: [u8; 16],
    required_purpose: Option<MaintenancePurpose>,
) -> Result<MaintenanceContext, ServerError> {
    if auth.vault_id != vault_id {
        return Err(ServerError::VaultNotFound);
    }
    let hash = token_hash(maintenance_token);
    let row = sqlx::query(
        "SELECT ms.id, ms.session_id, ms.session_epoch, ms.account_id, ms.vault_id, ms.purpose,
                ms.slot_type, ms.credential_generation, ms.expires_at, ms.consumed_at,
                c.credential_generation AS active_generation
         FROM maintenance_sessions ms
         LEFT JOIN auth_credentials c ON c.account_id = ms.account_id AND c.slot_type = ms.slot_type AND c.status = 'active'
         WHERE ms.token_hash = $1",
    )
    .bind(hash.as_slice())
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?
    .ok_or(ServerError::InvalidMaintenanceToken)?;
    let account_id = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
    let session_vault = array16(&col::<Vec<u8>>(&row, "vault_id")?)?;
    if account_id != auth.account_id || session_vault != auth.vault_id {
        return Err(ServerError::InvalidMaintenanceToken);
    }
    let session_purpose = purpose_from_str(&col::<String>(&row, "purpose")?)?;
    if required_purpose.is_some_and(|purpose| session_purpose != purpose) {
        return Err(ServerError::InvalidMaintenanceToken);
    }
    let stored_session_id: Option<Vec<u8>> = col(&row, "session_id")?;
    let stored_session_id = stored_session_id.map(|bytes| array16(&bytes)).transpose()?;
    let stored_session_epoch: i64 = col(&row, "session_epoch")?;
    if u64::try_from(stored_session_epoch).ok() != Some(auth.session_epoch)
        || stored_session_id.is_some_and(|session_id| session_id != auth.session_id)
    {
        return Err(ServerError::InvalidMaintenanceToken);
    }
    let consumed_at: Option<i64> = col(&row, "consumed_at")?;
    if consumed_at.is_some() {
        return Err(ServerError::InvalidMaintenanceToken);
    }
    let expires_at: i64 = col(&row, "expires_at")?;
    if (unix_now() as i64) >= expires_at {
        return Err(ServerError::MaintenanceTokenExpired);
    }
    slot_from_i16(col(&row, "slot_type")?)?;
    let credential_generation: i64 = col(&row, "credential_generation")?;
    let active_generation: Option<i64> = col(&row, "active_generation")?;
    let active_generation =
        active_generation.ok_or(ServerError::CredentialGenerationChanged)?;
    if active_generation.max(0) as u64 != credential_generation.max(0) as u64 {
        return Err(ServerError::CredentialGenerationChanged);
    }
    Ok(MaintenanceContext {
        account_id,
        vault_id: session_vault,
        purpose: session_purpose,
        maintenance_session_id: array16(&col::<Vec<u8>>(&row, "id")?)?,
    })
}

pub(crate) fn validate_initial_slots(
    vault_id: [u8; 16],
    slots: &[KeySlot],
) -> Result<HashMap<u8, KeySlot>, ServerError> {
    if slots.len() != 2 {
        return Err(ServerError::InvalidInput(
            "exactly two initial key slots are required".into(),
        ));
    }
    let mut key_slots = HashMap::new();
    for slot in slots {
        slot.validate()?;
        if slot.vault_id != vault_id
            || slot.key_version != 1
            || slot.credential_generation != 1
            || slot.slot_generation != 1
        {
            return Err(ServerError::InvalidInput(
                "invalid initial key slot metadata".into(),
            ));
        }
        if key_slots.insert(slot.slot_type.as_u8(), slot.clone()).is_some() {
            return Err(ServerError::InvalidInput(
                "duplicate initial key slot type".into(),
            ));
        }
    }
    if !key_slots.contains_key(&SlotType::Master.as_u8())
        || !key_slots.contains_key(&SlotType::Recovery.as_u8())
    {
        return Err(ServerError::InvalidInput(
            "master and recovery key slots are required".into(),
        ));
    }
    Ok(key_slots)
}

pub(crate) fn validate_initial_manifest(
    vault_id: [u8; 16],
    manifest: &EncryptedRecord,
) -> Result<(), ServerError> {
    manifest.validate_envelope()?;
    if manifest.vault_id != vault_id
        || manifest.record_id != MANIFEST_RECORD_ID
        || manifest.record_kind != RecordKind::Manifest
        || manifest.operation != Operation::ManifestUpdate
        || manifest.record_version != 1
        || manifest.key_version != 1
    {
        return Err(ServerError::InvalidRecordState);
    }
    Ok(())
}

const BULK_INSERT_ROWS: usize = 500;
const BULK_INSERT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Inserts or updates materialized record rows and appends immutable history
/// rows in bounded multi-row statements. The caller owns the transaction and
/// outbox/vault updates.
pub(crate) async fn insert_records_tx(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
    records: &[(&EncryptedRecord, u64)],
    now: u64,
) -> Result<(), ServerError> {
    if records.is_empty() {
        return Ok(());
    }
    let created_at = u64_to_i64(now, "timestamp")?;
    for (record, revision) in records {
        u64_to_i64(record.key_version, "key_version")?;
        u64_to_i64(record.record_version, "record_version")?;
        u64_to_i64(*revision, "revision")?;
    }
    let mut batch_start = 0usize;
    while batch_start < records.len() {
        let mut batch_end = batch_start;
        let mut batch_bytes = 0usize;
        while batch_end < records.len() && batch_end - batch_start < BULK_INSERT_ROWS {
            let (record, _) = records[batch_end];
            let record_bytes = record
                .nonce
                .len()
                .saturating_add(record.ciphertext.len())
                .saturating_add(128);
            if batch_end > batch_start
                && batch_bytes.saturating_add(record_bytes) > BULK_INSERT_MAX_BYTES
            {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(record_bytes);
            batch_end += 1;
        }
        let chunk = &records[batch_start..batch_end];
        let mut records_builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO records (vault_id, record_id, record_kind, operation, mutation_id, key_version, record_version, change_revision, nonce, ciphertext, server_created_at, server_updated_at) ",
        );
        records_builder.push_values(chunk, |mut binds, &(record, revision)| {
            binds
                .push_bind(vault_id.as_slice())
                .push_bind(record.record_id.as_slice())
                .push_bind(i16::from(record.record_kind.as_u8()))
                .push_bind(i16::from(record.operation.as_u8()))
                .push_bind(record.mutation_id.as_slice())
                .push_bind(record.key_version as i64)
                .push_bind(record.record_version as i64)
                .push_bind(revision as i64)
                .push_bind(record.nonce.as_slice())
                .push_bind(record.ciphertext.as_slice())
                .push_bind(created_at)
                .push_bind(created_at);
        });
        records_builder.push(
            " ON CONFLICT (vault_id, record_id) DO UPDATE SET
                 record_kind = EXCLUDED.record_kind,
                 operation = EXCLUDED.operation,
                 mutation_id = EXCLUDED.mutation_id,
                 key_version = EXCLUDED.key_version,
                 record_version = EXCLUDED.record_version,
                 change_revision = EXCLUDED.change_revision,
                 nonce = EXCLUDED.nonce,
                 ciphertext = EXCLUDED.ciphertext,
                 server_updated_at = EXCLUDED.server_updated_at",
        );
        records_builder
            .build()
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;

        let mut revisions_builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO record_revisions (vault_id, record_id, record_kind, operation, mutation_id, key_version, record_version, change_revision, nonce, ciphertext, server_created_at) ",
        );
        revisions_builder.push_values(chunk, |mut binds, &(record, revision)| {
            binds
                .push_bind(vault_id.as_slice())
                .push_bind(record.record_id.as_slice())
                .push_bind(i16::from(record.record_kind.as_u8()))
                .push_bind(i16::from(record.operation.as_u8()))
                .push_bind(record.mutation_id.as_slice())
                .push_bind(record.key_version as i64)
                .push_bind(record.record_version as i64)
                .push_bind(revision as i64)
                .push_bind(record.nonce.as_slice())
                .push_bind(record.ciphertext.as_slice())
                .push_bind(created_at);
        });
        revisions_builder
            .build()
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
        batch_start = batch_end;
    }
    Ok(())
}

pub(crate) async fn insert_record_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    vault_id: [u8; 16],
    record: &EncryptedRecord,
    revision: u64,
    now: u64,
) -> Result<(), ServerError> {
    insert_records_tx(&mut *tx, vault_id, &[(record, revision)], now).await
}

pub(crate) async fn insert_outbox_tx(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
    revisions: &[u64],
    now: u64,
) -> Result<(), ServerError> {
    if revisions.is_empty() {
        return Ok(());
    }
    let created_at = u64_to_i64(now, "timestamp")?;
    for revision in revisions {
        u64_to_i64(*revision, "revision")?;
    }
    for chunk in revisions.chunks(BULK_INSERT_ROWS) {
        let mut builder = sqlx::QueryBuilder::<sqlx::Postgres>::new(
            "INSERT INTO outbox (vault_id, revision, published_at, created_at) ",
        );
        builder.push_values(chunk, |mut binds, revision| {
            binds
                .push_bind(vault_id.as_slice())
                .push_bind(*revision as i64)
                .push_bind(None::<i64>)
                .push_bind(created_at);
        });
        builder
            .build()
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

pub(crate) async fn insert_vault_state_event_tx(
    conn: &mut PgConnection,
    vault_id: [u8; 16],
    state: VaultState,
    latest_revision: u64,
    restore_epoch: [u8; 16],
    now: u64,
) -> Result<(), ServerError> {
    let created_at = u64_to_i64(now, "timestamp")?;
    let latest_revision = u64_to_i64(latest_revision, "revision")?;
    sqlx::query(
        "INSERT INTO vault_state_events
         (vault_id, state, latest_revision, restore_epoch, published_at, created_at)
         VALUES ($1, $2, $3, $4, NULL, $5)",
    )
    .bind(vault_id.as_slice())
    .bind(vault_state_str(state))
    .bind(latest_revision)
    .bind(restore_epoch.as_slice())
    .bind(created_at)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub(crate) fn encrypted_record_from_row(row: &PgRow) -> Result<EncryptedRecord, ServerError> {
    let record_id = array16(&col::<Vec<u8>>(row, "record_id")?)?;
    let record_kind = RecordKind::from_u8(col::<i16>(row, "record_kind")?.max(0) as u8)
        .map_err(ServerError::Protocol)?;
    let operation = Operation::from_u8(col::<i16>(row, "operation")?.max(0) as u8)
        .map_err(ServerError::Protocol)?;
    let mutation_id = array16(&col::<Vec<u8>>(row, "mutation_id")?)?;
    let key_version: i64 = col(row, "key_version")?;
    let record_version: i64 = col(row, "record_version")?;
    let nonce = array12(&col::<Vec<u8>>(row, "nonce")?)?;
    let ciphertext: Vec<u8> = col(row, "ciphertext")?;
    Ok(EncryptedRecord {
        schema_version: SCHEMA_VERSION,
        vault_id: array16(&col::<Vec<u8>>(row, "vault_id")?)?,
        record_id,
        record_kind,
        operation,
        mutation_id,
        key_version: key_version.max(0) as u64,
        record_version: record_version.max(0) as u64,
        nonce,
        ciphertext,
    })
}

pub(crate) fn u64_to_i64(value: u64, name: &str) -> Result<i64, ServerError> {
    i64::try_from(value).map_err(|_| ServerError::InvalidInput(format!("{name} out of range")))
}

pub(crate) fn u64_col(row: &PgRow, name: &str) -> Result<u64, ServerError> {
    let value: i64 = col(row, name)?;
    u64::try_from(value).map_err(|_| ServerError::Io(format!("invalid {name} in database")))
}

pub(crate) fn usize_col(row: &PgRow, name: &str) -> Result<usize, ServerError> {
    let value: i64 = col(row, name)?;
    usize::try_from(value).map_err(|_| ServerError::Io(format!("invalid {name} in database")))
}

pub(crate) fn optional_u64_col(row: &PgRow, name: &str) -> Result<Option<u64>, ServerError> {
    let value: Option<i64> = col(row, name)?;
    value
        .map(|value| {
            u64::try_from(value)
                .map_err(|_| ServerError::Io(format!("invalid {name} in database")))
        })
        .transpose()
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn opaque_error<E: std::fmt::Debug>(_err: &E) -> ServerError {
    ServerError::Protocol(ProtocolError::Opaque("opaque protocol error".into()))
}

const MAX_SERVER_SETUP_BYTES: usize = 64 * 1024;
const MAX_SERVER_SETUP_HEX_CHARS: usize = MAX_SERVER_SETUP_BYTES * 2;

fn open_setup_file(path: &Path) -> Result<File, ServerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| {
                if err.raw_os_error() == Some(libc::ELOOP) {
                    ServerError::InvalidInput(
                        "PNB_SERVER_SETUP_FILE must not be a symlink".into(),
                    )
                } else {
                    ServerError::Io(err.to_string())
                }
            })?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(ServerError::InvalidInput(
                "PNB_SERVER_SETUP_FILE must be a regular file".into(),
            ));
        }
        Ok(File::open(path)?)
    }
}

fn read_setup_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, ServerError> {
    let file = open_setup_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(ServerError::InvalidInput(
            "PNB_SERVER_SETUP_FILE must be a regular file".into(),
        ));
    }
    if metadata.len() > MAX_SERVER_SETUP_BYTES as u64 {
        return Err(ServerError::InvalidInput(
            "PNB_SERVER_SETUP_FILE is too large".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let current_uid = unsafe { libc::geteuid() };
        if metadata.uid() != current_uid {
            return Err(ServerError::InvalidInput(
                "PNB_SERVER_SETUP_FILE must be owned by the current user".into(),
            ));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(ServerError::InvalidInput(
                "PNB_SERVER_SETUP_FILE permissions must not allow group or other access".into(),
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    let mut reader = file.take(MAX_SERVER_SETUP_BYTES as u64 + 1);
    reader.read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SERVER_SETUP_BYTES {
        return Err(ServerError::InvalidInput(
            "PNB_SERVER_SETUP_FILE is too large".into(),
        ));
    }
    Ok(bytes)
}

pub fn load_server_setup_from_env() -> Result<ServerSetup<PnbOpaqueSuite>, ServerError> {
    let hex = env::var("PNB_SERVER_SETUP_HEX")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let path = env::var("PNB_SERVER_SETUP_FILE")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let bytes: Zeroizing<Vec<u8>> = if let Some(encoded) = hex {
        let encoded = Zeroizing::new(encoded);
        let trimmed = encoded.trim();
        if trimmed.len() > MAX_SERVER_SETUP_HEX_CHARS {
            return Err(ServerError::InvalidInput(
                "PNB_SERVER_SETUP_HEX is too large".into(),
            ));
        }
        decode_hex(trimmed)?
    } else if let Some(path) = path {
        read_setup_file(Path::new(path.trim()))?
    } else {
        return Err(ServerError::InvalidInput(
            "PNB_SERVER_SETUP_HEX or PNB_SERVER_SETUP_FILE is required".into(),
        ));
    };
    ServerSetup::<PnbOpaqueSuite>::deserialize(&bytes)
        .map_err(|_| ServerError::InvalidInput("invalid server setup encoding".into()))
}

fn decode_hex(encoded: &str) -> Result<Zeroizing<Vec<u8>>, ServerError> {
    let encoded = encoded.trim();
    if !encoded.len().is_multiple_of(2) {
        return Err(ServerError::InvalidInput(
            "PNB_SERVER_SETUP_HEX must have even length".into(),
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(encoded.len() / 2));
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        let high = hex_nibble(pair[0])
            .ok_or_else(|| ServerError::InvalidInput("invalid hex in server setup".into()))?;
        let low = hex_nibble(pair[1])
            .ok_or_else(|| ServerError::InvalidInput("invalid hex in server setup".into()))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const MIGRATION_ADVISORY_LOCK_KEY: i64 = 0x504e_4200_0001;
const SETUP_CREATION_ADVISORY_LOCK_KEY: i64 = 0x504e_4200_0002;
const TERMINAL_OPERATION_RETENTION_SECONDS: i64 = 24 * 60 * 60;
const PUBLISHED_NOTIFICATION_RETENTION_SECONDS: i64 = 24 * 60 * 60;
const NOTIFICATION_CLEANUP_BATCH: i64 = 10_000;

async fn cleanup_expired_state(pool: &PgPool) -> Result<(), ServerError> {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .map_err(|_| ServerError::Io("system time out of range".into()))?;
    sqlx::query("DELETE FROM setup_operations WHERE expires_at <= $1")
        .bind(now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM idempotency_keys WHERE expires_at <= $1")
        .bind(now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM staged_records sr
         USING maintenance_operations mo
         WHERE sr.operation_id = mo.id AND mo.state IN ('completed', 'aborted')",
    )
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM staged_record_ids ids
         USING maintenance_operations mo
         WHERE ids.operation_id = mo.id AND mo.state IN ('completed', 'aborted')",
    )
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM maintenance_operations
         WHERE state IN ('completed', 'aborted') AND updated_at <= $1",
    )
    .bind(now.saturating_sub(TERMINAL_OPERATION_RETENTION_SECONDS))
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query("DELETE FROM credential_rotations WHERE updated_at <= $1")
        .bind(now.saturating_sub(TERMINAL_OPERATION_RETENTION_SECONDS))
        .execute(pool)
        .await
        .map_err(db_err)?;
    sqlx::query("DELETE FROM ws_tickets WHERE expires_at <= $1")
        .bind(now)
        .execute(pool)
        .await
        .map_err(db_err)?;
    let published_cutoff = now.saturating_sub(PUBLISHED_NOTIFICATION_RETENTION_SECONDS);
    sqlx::query(
        "DELETE FROM outbox
         WHERE (vault_id, revision) IN (
             SELECT vault_id, revision
             FROM outbox
             WHERE published_at IS NOT NULL AND published_at <= $1
             ORDER BY published_at ASC
             LIMIT $2
         )",
    )
    .bind(published_cutoff)
    .bind(NOTIFICATION_CLEANUP_BATCH)
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM vault_state_events
         WHERE id IN (
             SELECT id
             FROM vault_state_events
             WHERE published_at IS NOT NULL AND published_at <= $1
             ORDER BY published_at ASC
             LIMIT $2
         )",
    )
    .bind(published_cutoff)
    .bind(NOTIFICATION_CLEANUP_BATCH)
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM maintenance_sessions ms
         WHERE ms.expires_at <= $1
           AND NOT EXISTS (
               SELECT 1 FROM maintenance_operations mo WHERE mo.owner_session_id = ms.id
           )",
    )
    .bind(now)
    .execute(pool)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "DELETE FROM sessions
         WHERE expires_at <= $1
            OR (revoked_at IS NOT NULL AND revoked_at <= $2)",
    )
    .bind(now)
    .bind(now.saturating_sub(60))
    .execute(pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn apply_migrations(pool: &PgPool) -> Result<(), ServerError> {
    let checksum = sha256(INITIAL_SCHEMA.as_bytes());
    let applied_at = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .map_err(|_| ServerError::Io("system time out of range".into()))?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_ADVISORY_LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pnb_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at BIGINT NOT NULL,
            checksum BYTEA NOT NULL
        )",
    )
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query("ALTER TABLE pnb_schema_migrations ADD COLUMN IF NOT EXISTS checksum BYTEA")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let applied = sqlx::query("SELECT checksum FROM pnb_schema_migrations WHERE version = 1")
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
    if let Some(row) = applied {
        let stored: Option<Vec<u8>> = col(&row, "checksum")?;
        if stored.as_deref() != Some(checksum.as_slice()) {
            return Err(ServerError::Io(
                "schema migration checksum mismatch or missing".into(),
            ));
        }
    } else {
        sqlx::raw_sql(INITIAL_SCHEMA)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO pnb_schema_migrations (version, applied_at, checksum) VALUES (1, $1, $2)",
        )
        .bind(applied_at)
        .bind(checksum.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "pnb-server-setup-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn setup_file_requires_regular_file_and_owner_only_permissions() {
        let path = temp_path("regular");
        std::fs::write(&path, b"abc").expect("write setup file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
            assert_eq!(read_setup_file(&path).expect("read setup").as_slice(), b"abc");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))
                .expect("chmod 0400");
            assert_eq!(read_setup_file(&path).expect("read setup").as_slice(), b"abc");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o560))
                .expect("chmod 0560");
            assert!(reads_permission_denied(&path));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");
            assert!(reads_permission_denied(&path));
        }
        let dir = temp_path("dir");
        std::fs::create_dir_all(&dir).expect("create dir");
        assert!(read_setup_file(&dir).is_err());
        let oversized = temp_path("oversized");
        std::fs::write(&oversized, vec![0u8; MAX_SERVER_SETUP_BYTES + 1]).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        assert!(read_setup_file(&oversized).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let target = temp_path("symlink-target");
            let link = temp_path("symlink-link");
            std::fs::write(&target, b"abc").expect("write symlink target");
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            symlink(&target, &link).expect("create symlink");
            assert!(matches!(
                read_setup_file(&link),
                Err(ServerError::InvalidInput(message)) if message.contains("symlink")
            ));
            let _ = std::fs::remove_file(&link);
            let _ = std::fs::remove_file(&target);
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&oversized);
    }

    #[test]
    fn generated_setup_is_128_raw_bytes_and_256_hex_chars() {
        let setup = PostgresBackend::generate_server_setup().expect("generate setup");
        let bytes = setup.serialize();
        assert_eq!(bytes.len(), 128, "文档承诺当前套件序列化为 128 字节");
        let restored = ServerSetup::<PnbOpaqueSuite>::deserialize(&bytes).expect("deserialize 128 bytes");
        assert_eq!(restored.serialize().as_slice(), bytes.as_slice());
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 256, "文档承诺 --generate-setup 输出 256 个 hex 字符");
        assert_eq!(decode_hex(&hex).expect("hex decode").as_slice(), bytes.as_slice());
    }

    #[cfg(unix)]
    fn reads_permission_denied(path: &std::path::Path) -> bool {
        matches!(
            read_setup_file(path),
            Err(ServerError::InvalidInput(message)) if message.contains("permissions")
        )
    }
}
