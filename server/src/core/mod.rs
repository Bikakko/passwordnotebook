//! Stage-2 in-memory server core implementing the protocol state machine:
//! OPAQUE setup/login/reauth, hashed session and refresh tokens, immutable
//! record history, snapshot/delta pagination, idempotent writes and the
//! migration operation state machine.
//!
//! The PostgreSQL backend mirrors this state machine; keeping this backend
//! in-process makes the full protocol flow and invariants testable without an
//! external service. All secrets (OPAQUE messages, passwords, registration
//! records, tokens) stay out of logs.

mod migration;
mod records;
mod rotation;
mod ws;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{EncryptedRecord, MANIFEST_RECORD_ID};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::opaque::{CREDENTIAL_IDENTIFIER_PREFIX, PnbOpaqueSuite, identifiers};
use pnb_protocol::{ProtocolError, ProtocolParams, random_array};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::error::ServerError;
use crate::logging::{LogLevel, ServerLogger};
use crate::notify::{NotificationEvent, WsCloseReason};

pub const SETUP_TTL_SECONDS: u64 = 15 * 60;
pub const LOGIN_TTL_SECONDS: u64 = 5 * 60;
pub const ACCESS_TOKEN_TTL_SECONDS: u64 = 15 * 60;
pub const REFRESH_TOKEN_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;
pub const REFRESH_GRACE_SECONDS: u64 = 10;
pub const MAINTENANCE_TTL_SECONDS: u64 = 30 * 60;
pub const IDEMPOTENCY_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
pub const MIGRATION_LEASE_SECONDS: u64 = 5 * 60;
pub const WS_TICKET_TTL_SECONDS: u64 = 60;
pub const MAX_WS_TICKETS: usize = 10_000;
pub const MAX_WS_TICKETS_PER_ACCOUNT: usize = 64;
pub const MAX_STAGED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_MIGRATION_CHUNKS: usize = 10_000;
pub(crate) const MAX_PENDING_LOGINS: usize = 10_000;
pub(crate) const MAX_PENDING_PER_SUBJECT: usize = 64;
pub(crate) const MAX_SETUPS: usize = 10_000;
pub(crate) const MAX_SESSIONS: usize = 100_000;
pub(crate) const MAX_MAINTENANCE_SESSIONS: usize = 100_000;
pub(crate) const MAX_DEVICE_LIST: usize = 1_000;
pub(crate) const MAX_CREDENTIAL_ROTATIONS: usize = 10_000;
pub(crate) const MAX_CREDENTIAL_ROTATIONS_PER_ACCOUNT: usize = 64;
pub(crate) const CREDENTIAL_ROTATION_RETENTION_SECONDS: u64 = 24 * 60 * 60;
const MAX_CONFIG_TTL_SECONDS: u64 = 10 * 365 * 24 * 60 * 60;
const CLEANUP_INTERVAL_SECONDS: u64 = 60;
const MIGRATION_TERMINAL_RETENTION_SECONDS: u64 = 24 * 60 * 60;
const PAGE_WRAPPER_ALLOWANCE: usize = 4096;
pub const MIN_CLIENT_VERSION: &str = "0.0.0";

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub setup_ttl_seconds: u64,
    pub login_ttl_seconds: u64,
    pub access_token_ttl_seconds: u64,
    pub refresh_token_ttl_seconds: u64,
    pub refresh_grace_seconds: u64,
    pub maintenance_ttl_seconds: u64,
    pub idempotency_retention_seconds: u64,
    pub migration_lease_seconds: u64,
    pub ws_ticket_ttl_seconds: u64,
    pub max_batch_records: usize,
    pub max_batch_body_bytes: usize,
    pub max_page_bytes: usize,
    pub default_page_limit: usize,
    pub max_page_limit: usize,
    pub max_staged_bytes: usize,
    pub max_migration_chunks: usize,
    pub min_client_version: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            setup_ttl_seconds: SETUP_TTL_SECONDS,
            login_ttl_seconds: LOGIN_TTL_SECONDS,
            access_token_ttl_seconds: ACCESS_TOKEN_TTL_SECONDS,
            refresh_token_ttl_seconds: REFRESH_TOKEN_TTL_SECONDS,
            refresh_grace_seconds: REFRESH_GRACE_SECONDS,
            maintenance_ttl_seconds: MAINTENANCE_TTL_SECONDS,
            idempotency_retention_seconds: IDEMPOTENCY_RETENTION_SECONDS,
            migration_lease_seconds: MIGRATION_LEASE_SECONDS,
            ws_ticket_ttl_seconds: WS_TICKET_TTL_SECONDS,
            max_batch_records: MAX_BATCH_RECORDS,
            max_batch_body_bytes: MAX_BATCH_BODY_BYTES,
            max_page_bytes: MAX_PAGE_BODY_BYTES,
            default_page_limit: DEFAULT_PAGE_LIMIT,
            max_page_limit: MAX_PAGE_LIMIT,
            max_staged_bytes: MAX_STAGED_BYTES,
            max_migration_chunks: MAX_MIGRATION_CHUNKS,
            min_client_version: MIN_CLIENT_VERSION.to_owned(),
        }
    }
}

impl ServerConfig {
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.setup_ttl_seconds == 0
            || self.login_ttl_seconds == 0
            || self.access_token_ttl_seconds == 0
            || self.refresh_token_ttl_seconds == 0
            || self.maintenance_ttl_seconds == 0
            || self.idempotency_retention_seconds == 0
            || self.migration_lease_seconds == 0
            || self.ws_ticket_ttl_seconds == 0
        {
            return Err(ServerError::InvalidInput(
                "token and lease TTLs must be positive".into(),
            ));
        }
        if [
            self.setup_ttl_seconds,
            self.login_ttl_seconds,
            self.access_token_ttl_seconds,
            self.refresh_token_ttl_seconds,
            self.refresh_grace_seconds,
            self.maintenance_ttl_seconds,
            self.idempotency_retention_seconds,
            self.migration_lease_seconds,
            self.ws_ticket_ttl_seconds,
        ]
        .into_iter()
        .any(|seconds| seconds > MAX_CONFIG_TTL_SECONDS)
        {
            return Err(ServerError::InvalidInput(
                "token, lease and retention durations exceed the supported maximum".into(),
            ));
        }
        if self.max_batch_records == 0 || self.max_batch_records > MAX_BATCH_RECORDS {
            return Err(ServerError::InvalidInput(
                "max_batch_records must be within protocol hard limits".into(),
            ));
        }
        if self.max_batch_body_bytes == 0 || self.max_batch_body_bytes > MAX_BATCH_BODY_BYTES {
            return Err(ServerError::InvalidInput(
                "max_batch_body_bytes must be within protocol hard limits".into(),
            ));
        }
        if self.max_page_bytes < self.max_batch_body_bytes.saturating_add(PAGE_WRAPPER_ALLOWANCE) {
            return Err(ServerError::InvalidInput(
                "max_page_bytes must cover one complete revision and response wrapper".into(),
            ));
        }
        if self.default_page_limit == 0
            || self.max_page_limit < self.default_page_limit
            || self.max_page_limit > MAX_PAGE_LIMIT
        {
            return Err(ServerError::InvalidInput(
                "invalid page limit configuration".into(),
            ));
        }
        if self.max_staged_bytes == 0 || self.max_migration_chunks == 0 {
            return Err(ServerError::InvalidInput(
                "staged migration limits must be positive".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub account_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub session_id: [u8; 16],
    pub session_epoch: u64,
    pub device_id: String,
    pub device_name: String,
    pub slot_type: SlotType,
    pub credential_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsTicketContext {
    pub account_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub session_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingWsCloseTarget {
    Session([u8; 16]),
    Account([u8; 16]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingWsClose {
    pub(crate) target: PendingWsCloseTarget,
    pub(crate) reason: WsCloseReason,
}

#[derive(Clone, Debug)]
pub struct MaintenanceContext {
    pub account_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub purpose: MaintenancePurpose,
    pub maintenance_session_id: [u8; 16],
}

#[derive(Clone, Debug)]
struct StagedCredential {
    registration: Vec<u8>,
    credential_generation: u64,
}

#[derive(Clone, Debug)]
struct SetupOperation {
    username: String,
    token_hash: [u8; 32],
    state: SetupState,
    mode: Option<SetupMode>,
    expires_at: u64,
    credentials: HashMap<u8, StagedCredential>,
    pending_slots: HashSet<u8>,
    has_master: bool,
    has_recovery: bool,
    vault_id: Option<[u8; 16]>,
}

#[derive(Clone, Debug)]
struct Credential {
    registration: Vec<u8>,
    credential_generation: u64,
}

#[derive(Clone, Debug)]
struct Account {
    id: [u8; 16],
    username: String,
    session_epoch: u64,
    credentials: HashMap<u8, Credential>,
    vault_id: [u8; 16],
}

#[derive(Clone, Debug)]
struct CurrentRecord {
    record: EncryptedRecord,
}

#[derive(Clone, Debug)]
struct HistoryEntry {
    change_revision: u64,
    record: EncryptedRecord,
}

#[derive(Clone, Debug)]
struct IdempotencyEntry {
    request_hash: [u8; 32],
    status: u16,
    body: Vec<u8>,
    expires_at: u64,
}

#[derive(Clone, Debug)]
struct WsTicket {
    account_id: [u8; 16],
    vault_id: [u8; 16],
    session_id: [u8; 16],
    #[allow(dead_code)]
    created_at: u64,
    expires_at: u64,
    consumed_at: Option<u64>,
}

#[derive(Clone, Debug)]
struct Vault {
    id: [u8; 16],
    account_id: [u8; 16],
    state: VaultState,
    current_revision: u64,
    min_retained_revision: u64,
    restore_epoch: [u8; 16],
    key_version: u64,
    password_generation: u64,
    recovery_generation: u64,
    key_slots: HashMap<u8, KeySlot>,
    records: HashMap<[u8; 16], CurrentRecord>,
    record_history: HashMap<[u8; 16], Vec<HistoryEntry>>,
    revisions: BTreeMap<u64, Vec<EncryptedRecord>>,
    tombstones: HashSet<[u8; 16]>,
    outbox: Vec<u64>,
    idempotency: HashMap<[u8; 16], IdempotencyEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RotationState {
    Staged,
    Active,
    Aborted,
}

#[derive(Clone, Debug)]
struct CredentialRotation {
    id: [u8; 16],
    account_id: [u8; 16],
    vault_id: [u8; 16],
    slot_type: SlotType,
    state: RotationState,
    expected_credential_generation: u64,
    expected_slot_generation: u64,
    expected_key_version: u64,
    request_hash: Option<[u8; 32]>,
    result: Option<RotateFinishResponse>,
    updated_at: u64,
    consumed_at: Option<u64>,
}

#[derive(Clone, Debug)]
struct Session {
    id: [u8; 16],
    account_id: [u8; 16],
    vault_id: [u8; 16],
    device_id: String,
    device_name: String,
    family_id: [u8; 16],
    created_at: u64,
    access_token_hash: [u8; 32],
    access_token_expires_at: u64,
    refresh_token_hash: [u8; 32],
    previous_refresh_token_hash: Option<[u8; 32]>,
    refresh_grace_until: u64,
    session_epoch: u64,
    slot_type: SlotType,
    credential_generation: u64,
    reauth_at: Option<u64>,
    last_refreshed_at: Option<u64>,
    expires_at: u64,
    revoked_at: Option<u64>,
    revoked_reason: Option<String>,
}

#[derive(Clone, Debug)]
struct MaintenanceSession {
    id: [u8; 16],
    session_id: Option<[u8; 16]>,
    session_epoch: u64,
    account_id: [u8; 16],
    vault_id: [u8; 16],
    purpose: MaintenancePurpose,
    slot_type: SlotType,
    credential_generation: u64,
    expires_at: u64,
    consumed_at: Option<u64>,
}

struct NewMaintenanceSession {
    account_id: [u8; 16],
    vault_id: [u8; 16],
    session_id: Option<[u8; 16]>,
    session_epoch: u64,
    purpose: MaintenancePurpose,
    slot_type: SlotType,
    credential_generation: u64,
    now: u64,
}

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
struct MigrationOperation {
    id: [u8; 16],
    vault_id: [u8; 16],
    account_id: [u8; 16],
    owner_session_id: [u8; 16],
    state: MigrationState,
    lease_expires_at: u64,
    expected_revision: u64,
    chunks: BTreeMap<u64, StagedChunk>,
    staged_record_ids: HashSet<[u8; 16]>,
    has_manifest: bool,
    staged_bytes: usize,
    updated_at: u64,
    final_revision: Option<u64>,
    revisions_written: u64,
    records_written: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MigrationState {
    Staged,
    Uploading,
    Completed,
    Aborted,
}

#[derive(Clone, Debug)]
struct StagedChunk {
    chunk_hash: [u8; 32],
    records: Vec<EncryptedRecord>,
}

/// In-process stage-2 server state machine.
pub struct ServerCore {
    setup: ServerSetup<PnbOpaqueSuite>,
    config: ServerConfig,
    setups: HashMap<String, SetupOperation>,
    accounts_by_username: HashMap<String, [u8; 16]>,
    accounts: HashMap<[u8; 16], Account>,
    vaults: HashMap<[u8; 16], Vault>,
    sessions: HashMap<[u8; 16], Session>,
    session_by_access_hash: HashMap<[u8; 32], [u8; 16]>,
    session_by_refresh_hash: HashMap<[u8; 32], [u8; 16]>,
    maintenance_sessions: HashMap<[u8; 16], MaintenanceSession>,
    maintenance_by_token_hash: HashMap<[u8; 32], [u8; 16]>,
    pending_logins: HashMap<String, PendingLogin>,
    pending_reauths: HashMap<String, PendingReauth>,
    migrations: HashMap<[u8; 16], MigrationOperation>,
    active_migration_by_vault: HashMap<[u8; 16], [u8; 16]>,
    credential_rotations: HashMap<[u8; 16], CredentialRotation>,
    ws_tickets: HashMap<[u8; 32], WsTicket>,
    pending_events: Vec<NotificationEvent>,
    pending_ws_closes: Vec<PendingWsClose>,
    last_cleanup_at: u64,
    logger: ServerLogger,
}

impl ServerCore {
    pub fn new() -> Result<Self, ServerError> {
        let logger = ServerLogger::from_env()?;
        Self::with_logger(logger)
    }

    pub fn with_logger(logger: ServerLogger) -> Result<Self, ServerError> {
        Self::with_config_and_logger(ServerConfig::default(), logger)
    }

    pub fn with_config_and_logger(
        config: ServerConfig,
        logger: ServerLogger,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let mut rng = UnwrapErr(SysRng);
        let setup = ServerSetup::<PnbOpaqueSuite>::new(&mut rng);
        let core = Self {
            setup,
            config,
            setups: HashMap::new(),
            accounts_by_username: HashMap::new(),
            accounts: HashMap::new(),
            vaults: HashMap::new(),
            sessions: HashMap::new(),
            session_by_access_hash: HashMap::new(),
            session_by_refresh_hash: HashMap::new(),
            maintenance_sessions: HashMap::new(),
            maintenance_by_token_hash: HashMap::new(),
            pending_logins: HashMap::new(),
            pending_reauths: HashMap::new(),
            migrations: HashMap::new(),
            active_migration_by_vault: HashMap::new(),
            credential_rotations: HashMap::new(),
            ws_tickets: HashMap::new(),
            pending_events: Vec::new(),
            pending_ws_closes: Vec::new(),
            last_cleanup_at: 0,
            logger,
        };
        let params = Self::protocol_params();
        core.log(
            LogLevel::Info,
            "server_started",
            json!({
                "log_directory": core.logger.directory().display().to_string(),
                "retention_days": core.logger.retention_days(),
                "protocol_version": params.protocol_version,
                "suite_id": params.suite_id,
            }),
        );
        Ok(core)
    }

    #[must_use]
    pub fn protocol_params() -> ProtocolParams {
        pnb_protocol::opaque::protocol_params()
    }

    #[must_use]
    pub fn public_protocol_params(&self) -> PublicProtocolParams {
        PublicProtocolParams {
            params: Self::protocol_params(),
            min_client_version: self.config.min_client_version.clone(),
        }
    }

    #[must_use]
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub fn register_start(
        &mut self,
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
        let result = self.register_start_inner(
            username,
            slot_type,
            setup_id,
            setup_token,
            request_bytes,
        );
        let fields = match &result {
            Ok(started) => merge_objects(fields, json!({ "setup_id": started.setup_id.as_str() })),
            Err(_) => fields,
        };
        self.log_result("register_start", fields, result)
    }

    fn register_start_inner(
        &mut self,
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

        let (setup_id, issued_token, new_setup) = match (setup_id, setup_token) {
            (None, None) => {
                if slot_type != SlotType::Master {
                    return Err(ServerError::InvalidCredentials);
                }
                if self.setups.len() >= MAX_SETUPS {
                    self.prune_expired_setups(now);
                    if self.setups.len() >= MAX_SETUPS {
                        return Err(ServerError::RateLimited {
                            retry_after_seconds: 60,
                        });
                    }
                }
                let setup_id = hex(&random_id()?);
                let token = hex(&random_bytes::<32>()?);
                let setup = SetupOperation {
                    username: user.clone(),
                    token_hash: token_hash(&token),
                    state: SetupState::Provisioning,
                    mode: None,
                    expires_at: now.saturating_add(self.config.setup_ttl_seconds),
                    credentials: HashMap::new(),
                    pending_slots: HashSet::new(),
                    has_master: false,
                    has_recovery: false,
                    vault_id: None,
                };
                (setup_id, Some(token), Some(setup))
            }
            (Some(id), Some(token)) => {
                if !is_lower_hex_id(id) {
                    return Err(ServerError::InvalidInput("invalid setup id".into()));
                }
                let setup = self
                    .setups
                    .get(id)
                    .ok_or(ServerError::RegistrationNotStarted)?;
                if setup.expires_at <= now {
                    return Err(ServerError::RegistrationNotStarted);
                }
                if !constant_time_eq(&token_hash(token), &setup.token_hash)
                    || setup.username != user
                {
                    return Err(ServerError::InvalidCredentials);
                }
                match setup.state {
                    SetupState::Provisioning => {}
                    SetupState::Completed => return Err(ServerError::SetupAlreadyCompleted),
                    SetupState::Aborted => return Err(ServerError::SetupAborted),
                }
                if setup.credentials.contains_key(&slot) {
                    return Err(ServerError::CredentialAlreadyExists);
                }
                (id.to_owned(), None, None)
            }
            _ => return Err(ServerError::InvalidCredentials),
        };

        let result =
            ServerRegistration::<PnbOpaqueSuite>::start(&self.setup, request, &credential_id)
                .map_err(|err| opaque_error(&err))?;
        if let Some(setup) = new_setup {
            self.setups.insert(setup_id.clone(), setup);
        }
        let setup = self
            .setups
            .get_mut(&setup_id)
            .ok_or(ServerError::RegistrationNotStarted)?;
        setup.pending_slots.insert(slot);
        Ok(RegisterStartResponse {
            setup_id,
            setup_token: issued_token,
            message: result.message.serialize().to_vec(),
        })
    }

    pub fn register_finish(
        &mut self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        let fields = merge_objects(
            self.setup_log_fields(setup_id),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result =
            self.register_finish_inner(setup_id, slot_type, setup_token, upload_bytes);
        self.log_result("register_finish", fields, result)
    }

    fn register_finish_inner(
        &mut self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        let slot = slot_type.as_u8();
        let upload = RegistrationUpload::<PnbOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|err| opaque_error(&err))?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::finish(upload);
        let setup = self.ensure_setup_active(setup_id, setup_token)?;
        let already_registered = match slot_type {
            SlotType::Master => setup.has_master,
            SlotType::Recovery => setup.has_recovery,
        };
        if already_registered || setup.credentials.contains_key(&slot) {
            return Err(ServerError::CredentialAlreadyExists);
        }
        if !setup.pending_slots.remove(&slot) {
            return Err(ServerError::RegistrationNotStarted);
        }
        match slot_type {
            SlotType::Master => setup.has_master = true,
            SlotType::Recovery => setup.has_recovery = true,
        }
        setup.credentials.insert(
            slot,
            StagedCredential {
                registration: registration.serialize().to_vec(),
                credential_generation: 1,
            },
        );
        Ok(())
    }

    pub fn setup_status(
        &mut self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        let fields = self.setup_log_fields(setup_id);
        let result = self.setup_status_inner(setup_id, setup_token);
        self.log_result("setup_status", fields, result)
    }

    fn setup_status_inner(
        &mut self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        let setup = self.ensure_setup(setup_id, setup_token)?;
        let has_master = setup.has_master;
        let has_recovery = setup.has_recovery;
        let state = setup.state;
        let expires_at = setup.expires_at;
        let vault_id = setup.vault_id;
        let vault = vault_id.and_then(|id| self.vaults.get(&id).map(vault_summary));
        Ok(SetupStatusResponse {
            setup_id: setup_id.to_owned(),
            state,
            expires_at,
            has_master_credential: has_master,
            has_recovery_credential: has_recovery,
            vault_id,
            vault,
        })
    }

    pub fn setup_finish(
        &mut self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        let fields = merge_objects(
            self.setup_log_fields(setup_id),
            json!({
                "request_vault_id": hex(&request.vault_id),
                "key_slots": request.slots.len(),
                "mode": setup_mode_name(request.mode),
            }),
        );
        let result = self.setup_finish_inner(setup_id, setup_token, request);
        let fields = match &result {
            Ok(response) => merge_objects(
                fields,
                json!({
                    "state": vault_state_name(response.vault.state),
                    "current_revision": response.vault.current_revision,
                }),
            ),
            Err(_) => fields,
        };
        self.log_result("vault_setup", fields, result)
    }

    fn setup_finish_inner(
        &mut self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let now = unix_now();
        let setup_snapshot = {
            let setup = self
                .setups
                .get(setup_id)
                .ok_or(ServerError::RegistrationNotStarted)?;
            if setup.expires_at <= now {
                return Err(ServerError::RegistrationNotStarted);
            }
            if !constant_time_eq(&token_hash(setup_token), &setup.token_hash) {
                return Err(ServerError::InvalidCredentials);
            }
            if setup.state == SetupState::Completed {
                let Some(vault_id) = setup.vault_id else {
                    return Err(ServerError::OperationStateConflict);
                };
                if vault_id != request.vault_id {
                    return Err(ServerError::InvalidInput(
                        "vault id does not match completed setup".into(),
                    ));
                }
                if setup.mode.is_some_and(|mode| mode != request.mode) {
                    return Err(ServerError::InvalidInput(
                        "setup mode does not match completed setup".into(),
                    ));
                }
                let vault = self
                    .vaults
                    .get(&vault_id)
                    .ok_or(ServerError::VaultNotFound)?;
                return Ok(SetupFinishResponse {
                    vault: vault_summary(vault),
                    maintenance_token: None,
                    maintenance_expires_at: None,
                });
            }
            if setup.state == SetupState::Aborted {
                return Err(ServerError::SetupAborted);
            }
            (
                setup.username.clone(),
                setup.credentials.clone(),
                setup.has_master,
                setup.has_recovery,
            )
        };
        let (username, credentials, has_master, has_recovery) = setup_snapshot;

        if !has_master
            || !has_recovery
            || !credentials.contains_key(&SlotType::Master.as_u8())
            || !credentials.contains_key(&SlotType::Recovery.as_u8())
        {
            return Err(ServerError::InvalidInput(
                "master and recovery credentials are required".into(),
            ));
        }
        if self.accounts_by_username.contains_key(&username) {
            return Err(ServerError::UsernameTaken);
        }
        if self.vaults.contains_key(&request.vault_id) {
            return Err(ServerError::VaultIdTaken);
        }
        let key_slots = validate_initial_slots(request.vault_id, &request.slots)?;
        let initial_manifest = match request.mode {
            SetupMode::Empty => {
                let manifest = request.initial_manifest.ok_or_else(|| {
                    ServerError::InvalidInput(
                        "empty setup requires an initial encrypted manifest".into(),
                    )
                })?;
                manifest.validate_envelope()?;
                if manifest.vault_id != request.vault_id
                    || manifest.record_id != MANIFEST_RECORD_ID
                    || manifest.record_kind != pnb_protocol::envelope::RecordKind::Manifest
                    || manifest.operation != pnb_protocol::envelope::Operation::ManifestUpdate
                    || manifest.record_version != 1
                    || manifest.key_version != 1
                {
                    return Err(ServerError::InvalidRecordState);
                }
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

        let maintenance_grant = if request.mode == SetupMode::Migration {
            if self.maintenance_sessions.len() >= MAX_MAINTENANCE_SESSIONS {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
            let id = random_id()?;
            let token = random_token()?;
            let token_hash = token_hash(&token);
            let expires_at = now.saturating_add(self.config.maintenance_ttl_seconds);
            Some((id, token, token_hash, expires_at))
        } else {
            None
        };
        let account_id = random_id()?;
        let restore_epoch = random_id()?;
        let mut active_credentials = HashMap::new();
        for (slot, staged) in &credentials {
            active_credentials.insert(
                *slot,
                Credential {
                    registration: staged.registration.clone(),
                    credential_generation: staged.credential_generation,
                },
            );
        }
        let mut vault = Vault {
            id: request.vault_id,
            account_id,
            state: match request.mode {
                SetupMode::Empty => VaultState::Active,
                SetupMode::Migration => VaultState::Provisioning,
            },
            current_revision: 0,
            min_retained_revision: 0,
            restore_epoch,
            key_version: 1,
            password_generation: 1,
            recovery_generation: 1,
            key_slots,
            records: HashMap::new(),
            record_history: HashMap::new(),
            revisions: BTreeMap::new(),
            tombstones: HashSet::new(),
            outbox: Vec::new(),
            idempotency: HashMap::new(),
        };
        if let Some(manifest) = initial_manifest {
            vault.current_revision = 1;
            vault.records.insert(
                MANIFEST_RECORD_ID,
                CurrentRecord {
                    record: manifest.clone(),
                },
            );
            vault.record_history.insert(
                MANIFEST_RECORD_ID,
                vec![HistoryEntry {
                    change_revision: 1,
                    record: manifest.clone(),
                }],
            );
            vault.revisions.insert(1, vec![manifest]);
            vault.outbox.push(1);
        }
        let summary = vault_summary(&vault);
        let initial_state = vault.state;
        let initial_revision = vault.current_revision;
        let restore_epoch = vault.restore_epoch;
        self.accounts.insert(
            account_id,
            Account {
                id: account_id,
                username: username.clone(),
                session_epoch: 1,
                credentials: active_credentials,
                vault_id: request.vault_id,
            },
        );
        self.accounts_by_username.insert(username, account_id);
        self.vaults.insert(request.vault_id, vault);
        let setup = self
            .setups
            .get_mut(setup_id)
            .ok_or(ServerError::RegistrationNotStarted)?;
        setup.state = SetupState::Completed;
        setup.mode = Some(request.mode);
        setup.vault_id = Some(request.vault_id);
        setup.pending_slots.clear();
        setup.credentials.clear();

        let (maintenance_token, maintenance_expires_at) =
            if let Some((id, token, hash, expires_at)) = maintenance_grant {
                self.maintenance_sessions.insert(
                    id,
                    MaintenanceSession {
                        id,
                        session_id: None,
                        session_epoch: 1,
                        account_id,
                        vault_id: request.vault_id,
                        purpose: MaintenancePurpose::Migration,
                        slot_type: SlotType::Master,
                        credential_generation: 1,
                        expires_at,
                        consumed_at: None,
                    },
                );
                self.maintenance_by_token_hash.insert(hash, id);
                (Some(token), Some(expires_at))
            } else {
                (None, None)
            };
        if initial_revision > 0 {
            self.pending_events.push(NotificationEvent::vault_changed(
                account_id,
                request.vault_id,
                initial_revision,
                restore_epoch,
            ));
        }
        self.pending_events.push(NotificationEvent::vault_state_changed(
            account_id,
            request.vault_id,
            initial_state,
            initial_revision,
            restore_epoch,
        ));
        Ok(SetupFinishResponse {
            vault: summary,
            maintenance_token,
            maintenance_expires_at,
        })
    }

    pub fn abort_setup(
        &mut self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<(), ServerError> {
        let fields = self.setup_log_fields(setup_id);
        let result = self.abort_setup_inner(setup_id, setup_token);
        self.log_result("setup_abort", fields, result)
    }

    fn abort_setup_inner(&mut self, setup_id: &str, setup_token: &str) -> Result<(), ServerError> {
        let setup = self.ensure_setup(setup_id, setup_token)?;
        match setup.state {
            SetupState::Provisioning => {
                setup.state = SetupState::Aborted;
                setup.pending_slots.clear();
                setup.credentials.clear();
                Ok(())
            }
            SetupState::Aborted => Ok(()),
            SetupState::Completed => Err(ServerError::SetupAlreadyCompleted),
        }
    }

    fn ensure_setup(
        &mut self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<&mut SetupOperation, ServerError> {
        if !is_lower_hex_id(setup_id) {
            return Err(ServerError::InvalidInput("invalid setup id".into()));
        }
        let now = unix_now();
        if self
            .setups
            .get(setup_id)
            .is_some_and(|setup| setup.expires_at <= now)
        {
            self.setups.remove(setup_id);
            return Err(ServerError::RegistrationNotStarted);
        }
        let setup = self
            .setups
            .get_mut(setup_id)
            .ok_or(ServerError::RegistrationNotStarted)?;
        if !constant_time_eq(&token_hash(setup_token), &setup.token_hash) {
            return Err(ServerError::InvalidCredentials);
        }
        Ok(setup)
    }

    fn ensure_setup_active(
        &mut self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<&mut SetupOperation, ServerError> {
        let setup = self.ensure_setup(setup_id, setup_token)?;
        match setup.state {
            SetupState::Provisioning => Ok(setup),
            SetupState::Completed => Err(ServerError::SetupAlreadyCompleted),
            SetupState::Aborted => Err(ServerError::SetupAborted),
        }
    }

    pub fn login_start(
        &mut self,
        username: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self.login_start_inner(username, slot_type, request_bytes);
        self.log_result("login_start", fields, result)
    }

    fn login_start_inner(
        &mut self,
        username: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        let user = normalize_username(username)?;
        let request =
            CredentialRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let now = unix_now();
        if self.pending_logins.len() >= MAX_PENDING_LOGINS {
            self.prune_expired_logins(now);
            if self.pending_logins.len() >= MAX_PENDING_LOGINS {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        if self
            .pending_logins
            .values()
            .filter(|pending| pending.expires_at > now && pending.username == user)
            .count()
            >= MAX_PENDING_PER_SUBJECT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let slot = slot_type.as_u8();
        let stored = self
            .accounts_by_username
            .get(&user)
            .and_then(|account_id| self.accounts.get(account_id))
            .and_then(|account| {
                account
                    .credentials
                    .get(&slot)
                    .map(|credential| (account.id, credential.clone()))
            });
        let (known_account, account_id, credential_generation, password_file) = match stored {
            Some((account_id, credential)) => {
                let registration = ServerRegistration::<PnbOpaqueSuite>::deserialize(
                    &credential.registration,
                )
                .map_err(|err| opaque_error(&err))?;
                (
                    true,
                    Some(account_id),
                    Some(credential.credential_generation),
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
        let result = ServerLogin::<PnbOpaqueSuite>::start(
            &mut rng,
            &self.setup,
            password_file,
            request,
            &credential_id,
            params,
        )
        .map_err(|err| opaque_error(&err))?;

        let login_id = hex(&random_id()?);
        let message = result.message.serialize().to_vec();
        if self.pending_logins.len() >= MAX_PENDING_LOGINS {
            self.prune_expired_logins(now);
            if self.pending_logins.len() >= MAX_PENDING_LOGINS {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        if self
            .pending_logins
            .values()
            .filter(|pending| pending.expires_at > now && pending.username == user)
            .count()
            >= MAX_PENDING_PER_SUBJECT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        self.pending_logins.insert(
            login_id.clone(),
            PendingLogin {
                username: user,
                slot_type,
                known_account,
                account_id,
                credential_generation,
                state: result.state,
                expires_at: now.saturating_add(self.config.login_ttl_seconds),
            },
        );
        Ok(LoginStartResponse { login_id, message })
    }

    pub fn login_finish(
        &mut self,
        login_id: &str,
        finalization_bytes: &[u8],
    ) -> Result<LoginFinishResponse, ServerError> {
        self.login_finish_with_device(login_id, finalization_bytes, None, None)
    }

    pub fn login_finish_with_device(
        &mut self,
        login_id: &str,
        finalization_bytes: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        let fields = self
            .pending_logins
            .get(login_id)
            .map_or_else(|| json!({}), |pending| {
                json!({
                    "username": pending.username,
                    "slot_type": slot_name(pending.slot_type),
                })
            });
        let result = self.login_finish_inner(
            login_id,
            finalization_bytes,
            device_id,
            device_name,
        );
        self.log_result("login_finish", fields, result)
    }

    fn login_finish_inner(
        &mut self,
        login_id: &str,
        finalization_bytes: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        let now = unix_now();
        let pending = self
            .pending_logins
            .remove(login_id)
            .ok_or(ServerError::InvalidLogin)?;
        if pending.expires_at <= now {
            return Err(ServerError::InvalidLogin);
        }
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
        let account = self
            .accounts
            .get(&account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        let slot = pending.slot_type.as_u8();
        let active_generation = account
            .credentials
            .get(&slot)
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::InvalidCredentials)?;
        if active_generation != credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let vault_id = account.vault_id;
        let session_epoch = account.session_epoch;

        let device_id = match device_id {
            Some(value) => validate_device_id(value)?,
            None => hex(&random_id()?),
        };
        let device_name = match device_name {
            Some(value) => validate_device_name(value)?,
            None => format!("device-{}", &device_id[..device_id.len().min(8)]),
        };

        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let session_id = random_id()?;
        let family_id = random_id()?;
        let access_token = random_token()?;
        let refresh_token = random_token()?;
        let access_token_hash = token_hash(&access_token);
        let refresh_token_hash = token_hash(&refresh_token);
        let access_expires_at = now.saturating_add(self.config.access_token_ttl_seconds);
        let refresh_expires_at = now.saturating_add(self.config.refresh_token_ttl_seconds);
        self.sessions.insert(
            session_id,
            Session {
                id: session_id,
                account_id,
                vault_id,
                device_id: device_id.clone(),
                device_name: device_name.clone(),
                family_id,
                created_at: now,
                access_token_hash,
                access_token_expires_at: access_expires_at,
                refresh_token_hash,
                previous_refresh_token_hash: None,
                refresh_grace_until: 0,
                session_epoch,
                slot_type: pending.slot_type,
                credential_generation,
                reauth_at: None,
                last_refreshed_at: None,
                expires_at: refresh_expires_at,
                revoked_at: None,
                revoked_reason: None,
            },
        );
        self.session_by_access_hash.insert(access_token_hash, session_id);
        self.session_by_refresh_hash
            .insert(refresh_token_hash, session_id);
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

    pub fn authenticate_access(&self, access_token: &str) -> Result<AuthContext, ServerError> {
        let hash = token_hash(access_token);
        let session_id = self
            .session_by_access_hash
            .get(&hash)
            .ok_or(ServerError::InvalidAccessToken)?;
        let session = self
            .sessions
            .get(session_id)
            .ok_or(ServerError::InvalidAccessToken)?;
        self.validate_session(session, unix_now())?;
        let account = self
            .accounts
            .get(&session.account_id)
            .ok_or(ServerError::SessionRevoked)?;
        if account.session_epoch != session.session_epoch {
            return Err(ServerError::SessionRevoked);
        }
        let active_generation = account
            .credentials
            .get(&session.slot_type.as_u8())
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation != session.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let vault = self
            .vaults
            .get(&session.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != account.id {
            return Err(ServerError::VaultNotFound);
        }
        Ok(AuthContext {
            account_id: session.account_id,
            vault_id: session.vault_id,
            session_id: session.id,
            session_epoch: account.session_epoch,
            device_id: session.device_id.clone(),
            device_name: session.device_name.clone(),
            slot_type: session.slot_type,
            credential_generation: session.credential_generation,
        })
    }

    fn validate_session(&self, session: &Session, now: u64) -> Result<(), ServerError> {
        if session.revoked_at.is_some() {
            return Err(ServerError::SessionRevoked);
        }
        if now >= session.access_token_expires_at {
            return Err(ServerError::TokenExpired);
        }
        if now >= session.expires_at {
            return Err(ServerError::TokenExpired);
        }
        Ok(())
    }

    pub fn refresh(&mut self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        let result = self.refresh_inner(refresh_token);
        let fields = match &result {
            Ok(_) => json!({ "outcome": "ok" }),
            Err(err) => json!({ "outcome": "error", "error": err.code() }),
        };
        self.log(LogLevel::Info, "auth_refresh", fields);
        result
    }

    fn refresh_inner(&mut self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        let now = unix_now();
        let hash = token_hash(refresh_token);
        let session_id = self
            .session_by_refresh_hash
            .get(&hash)
            .copied()
            .ok_or(ServerError::InvalidRefreshToken)?;
        let session = self
            .sessions
            .get(&session_id)
            .cloned()
            .ok_or(ServerError::InvalidRefreshToken)?;
        if session.revoked_at.is_some() || session.expires_at <= now {
            return Err(ServerError::SessionRevoked);
        }
        let account = self
            .accounts
            .get(&session.account_id)
            .ok_or(ServerError::SessionRevoked)?;
        if account.session_epoch != session.session_epoch {
            return Err(ServerError::SessionRevoked);
        }
        let active_generation = account
            .credentials
            .get(&session.slot_type.as_u8())
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation != session.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let matches_current = hash == session.refresh_token_hash;
        let matches_previous = session.previous_refresh_token_hash == Some(hash);
        if !matches_current {
            if matches_previous && now < session.refresh_grace_until {
                // A grace retry consumes the previous token once and does not
                // extend the fixed grace deadline from the first rotation.
            } else if matches_previous {
                let revoked_sessions =
                    self.revoke_session_family(session.family_id, now, "refresh_token_reuse");
                self.remove_ws_tickets_for_sessions(&revoked_sessions);
                self.queue_ws_close_sessions(
                    revoked_sessions,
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

        let old_access_hash = session.access_token_hash;
        let old_current_refresh = session.refresh_token_hash;
        let old_previous_refresh = session.previous_refresh_token_hash;
        self.session_by_access_hash.remove(&old_access_hash);
        self.session_by_access_hash.insert(new_access_hash, session_id);
        if matches_current {
            if let Some(previous) = old_previous_refresh {
                self.session_by_refresh_hash.remove(&previous);
            }
            self.session_by_refresh_hash
                .insert(old_current_refresh, session_id);
        } else {
            self.session_by_refresh_hash.remove(&old_current_refresh);
            if let Some(previous) = old_previous_refresh {
                self.session_by_refresh_hash.remove(&previous);
            }
        }
        self.session_by_refresh_hash
            .insert(new_refresh_hash, session_id);

        let stored = self
            .sessions
            .get_mut(&session_id)
            .ok_or(ServerError::InvalidRefreshToken)?;
        stored.access_token_hash = new_access_hash;
        stored.access_token_expires_at = new_access_expires_at;
        stored.previous_refresh_token_hash = matches_current.then_some(old_current_refresh);
        stored.refresh_token_hash = new_refresh_hash;
        if matches_current {
            stored.refresh_grace_until = now.saturating_add(self.config.refresh_grace_seconds);
        }
        stored.expires_at = new_refresh_expires_at;
        stored.last_refreshed_at = Some(now);
        Ok(RefreshResponse {
            access_token: new_access_token,
            refresh_token: new_refresh_token,
            access_expires_at: new_access_expires_at,
            refresh_expires_at: new_refresh_expires_at,
        })
    }

    pub fn logout(&mut self, access_token: &str) -> Result<(), ServerError> {
        let fields = self.session_log_fields(access_token);
        let result = self.logout_inner(access_token);
        self.log_result("auth_logout", fields, result)
    }

    fn logout_inner(&mut self, access_token: &str) -> Result<(), ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let now = unix_now();
        let session = self
            .sessions
            .get_mut(&auth.session_id)
            .ok_or(ServerError::InvalidAccessToken)?;
        session.revoked_at = Some(now);
        session.revoked_reason = Some("logout".into());
        self.remove_ws_tickets_for_session(auth.session_id);
        self.queue_ws_close_session(auth.session_id, WsCloseReason::SessionRevoked);
        Ok(())
    }

    fn revoke_session_family(
        &mut self,
        family_id: [u8; 16],
        now: u64,
        reason: &str,
    ) -> HashSet<[u8; 16]> {
        let mut revoked = HashSet::new();
        for (session_id, session) in self.sessions.iter_mut() {
            if session.family_id == family_id && session.revoked_at.is_none() {
                session.revoked_at = Some(now);
                session.revoked_reason = Some(reason.to_owned());
                revoked.insert(*session_id);
            }
        }
        revoked
    }

    pub fn delete_account(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "confirm": request.confirm }),
        );
        let result = self.delete_account_inner(access_token, maintenance_token, request);
        self.log_result("account_delete", fields, result)
    }

    fn delete_account_inner(
        &mut self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        if !request.confirm {
            return Err(ServerError::InvalidInput(
                "explicit account deletion confirmation is required".into(),
            ));
        }
        let auth = self.authenticate_access(access_token)?;
        let _maint =
            self.authenticate_maintenance_for_auth(&auth, maintenance_token, auth.vault_id, None)?;
        let vault = self
            .vaults
            .get(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.state != VaultState::Provisioning {
            return Err(ServerError::InvalidInput(
                "only provisioning accounts can be deleted".into(),
            ));
        }
        let username = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::VaultNotFound)?
            .username
            .clone();
        let vault_id = auth.vault_id;
        self.setups.retain(|_, setup| setup.vault_id != Some(vault_id));
        let session_ids: Vec<[u8; 16]> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.account_id == auth.account_id)
            .map(|(id, _)| *id)
            .collect();
        for &session_id in &session_ids {
            if let Some(session) = self.sessions.remove(&session_id) {
                self.session_by_access_hash.remove(&session.access_token_hash);
                if let Some(previous) = session.previous_refresh_token_hash {
                    self.session_by_refresh_hash.remove(&previous);
                }
                self.session_by_refresh_hash
                    .remove(&session.refresh_token_hash);
            }
        }
        let maintenance_ids: std::collections::HashSet<[u8; 16]> = self
            .maintenance_sessions
            .iter()
            .filter(|(_, session)| session.account_id == auth.account_id)
            .map(|(id, _)| *id)
            .collect();
        self.maintenance_by_token_hash
            .retain(|_, id| !maintenance_ids.contains(id));
        self.maintenance_sessions
            .retain(|id, _| !maintenance_ids.contains(id));
        self.pending_logins.retain(|_, pending| {
            pending.account_id != Some(auth.account_id) && pending.username != username
        });
        self.pending_reauths
            .retain(|_, pending| pending.account_id != auth.account_id);
        let migration_ids: HashSet<[u8; 16]> = self
            .migrations
            .iter()
            .filter(|(_, op)| op.account_id == auth.account_id || op.vault_id == vault_id)
            .map(|(id, _)| *id)
            .collect();
        self.migrations.retain(|id, _| !migration_ids.contains(id));
        self.active_migration_by_vault
            .retain(|_, id| !migration_ids.contains(id));
        self.credential_rotations
            .retain(|_, rotation| rotation.account_id != auth.account_id);
        self.ws_tickets
            .retain(|_, ticket| ticket.account_id != auth.account_id);
        self.pending_events
            .retain(|event| event.account_id != auth.account_id);
        self.vaults.remove(&vault_id);
        self.accounts.remove(&auth.account_id);
        self.accounts_by_username.remove(&username);
        self.queue_ws_close_sessions(session_ids, WsCloseReason::SessionRevoked);
        self.queue_ws_close_account(auth.account_id, WsCloseReason::SessionRevoked);
        Ok(EmptyResponse {})
    }

    pub fn reauth_start(
        &mut self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        let fields = self.session_log_fields(access_token);
        let result = self.reauth_start_inner(access_token, request);
        self.log_result("reauth_start", fields, result)
    }

    fn reauth_start_inner(
        &mut self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let now = unix_now();
        if self.pending_reauths.len() >= MAX_PENDING_LOGINS {
            self.prune_expired_logins(now);
            if self.pending_reauths.len() >= MAX_PENDING_LOGINS {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        if self
            .pending_reauths
            .values()
            .filter(|pending| pending.expires_at > now && pending.account_id == auth.account_id)
            .count()
            >= MAX_PENDING_PER_SUBJECT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let opaque_request = CredentialRequest::deserialize(&request.request)
            .map_err(|err| opaque_error(&err))?;
        let account = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        let slot = request.slot_type.as_u8();
        let credential = account
            .credentials
            .get(&slot)
            .cloned()
            .ok_or(ServerError::InvalidCredentials)?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::deserialize(
            &credential.registration,
        )
        .map_err(|err| opaque_error(&err))?;
        let credential_id = credential_identifier(&account.username, request.slot_type);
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
        if self.pending_reauths.len() >= MAX_PENDING_LOGINS {
            self.prune_expired_logins(now);
            if self.pending_reauths.len() >= MAX_PENDING_LOGINS {
                return Err(ServerError::RateLimited {
                    retry_after_seconds: 60,
                });
            }
        }
        if self
            .pending_reauths
            .values()
            .filter(|pending| pending.expires_at > now && pending.account_id == auth.account_id)
            .count()
            >= MAX_PENDING_PER_SUBJECT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        self.pending_reauths.insert(
            login_id.clone(),
            PendingReauth {
                account_id: auth.account_id,
                vault_id: auth.vault_id,
                session_id: auth.session_id,
                slot_type: request.slot_type,
                credential_generation: credential.credential_generation,
                purpose: request.purpose,
                state: started.state,
                expires_at: now.saturating_add(self.config.login_ttl_seconds),
            },
        );
        Ok(ReauthStartResponse { login_id, message })
    }

    pub fn reauth_finish(
        &mut self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        let fields = self.session_log_fields(access_token);
        let result = self.reauth_finish_inner(access_token, request);
        self.log_result("reauth_finish", fields, result)
    }

    fn reauth_finish_inner(
        &mut self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let now = unix_now();
        let pending = self
            .pending_reauths
            .remove(&request.login_id)
            .ok_or(ServerError::InvalidLogin)?;
        if pending.expires_at <= now
            || pending.account_id != auth.account_id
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
        let account = self
            .accounts
            .get(&auth.account_id)
            .ok_or(ServerError::InvalidCredentials)?;
        let active_generation = account
            .credentials
            .get(&pending.slot_type.as_u8())
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation != pending.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        if let Some(session) = self.sessions.get_mut(&auth.session_id) {
            session.reauth_at = Some(now);
        }
        let (maintenance_token, expires_at) =
            self.create_maintenance_session(NewMaintenanceSession {
                account_id: auth.account_id,
                vault_id: auth.vault_id,
                session_id: Some(auth.session_id),
                session_epoch: auth.session_epoch,
                purpose: pending.purpose,
                slot_type: pending.slot_type,
                credential_generation: pending.credential_generation,
                now,
            })?;
        Ok(ReauthFinishResponse {
            maintenance_token,
            expires_at,
        })
    }

    fn create_maintenance_session(
        &mut self,
        request: NewMaintenanceSession,
    ) -> Result<(String, u64), ServerError> {
        self.maybe_cleanup(request.now);
        if self.maintenance_sessions.len() >= MAX_MAINTENANCE_SESSIONS {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let id = random_id()?;
        let token = random_token()?;
        let token_hash = token_hash(&token);
        let expires_at = request
            .now
            .saturating_add(self.config.maintenance_ttl_seconds);
        self.maintenance_sessions.insert(
            id,
            MaintenanceSession {
                id,
                session_id: request.session_id,
                session_epoch: request.session_epoch,
                account_id: request.account_id,
                vault_id: request.vault_id,
                purpose: request.purpose,
                slot_type: request.slot_type,
                credential_generation: request.credential_generation,
                expires_at,
                consumed_at: None,
            },
        );
        self.maintenance_by_token_hash.insert(token_hash, id);
        Ok((token, expires_at))
    }

    pub fn authenticate_maintenance(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        purpose: MaintenancePurpose,
    ) -> Result<MaintenanceContext, ServerError> {
        self.authenticate_maintenance_for_purpose(
            access_token,
            maintenance_token,
            vault_id,
            Some(purpose),
        )
    }

    fn authenticate_maintenance_for_purpose(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        required_purpose: Option<MaintenancePurpose>,
    ) -> Result<MaintenanceContext, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        self.authenticate_maintenance_for_auth(
            &auth,
            maintenance_token,
            vault_id,
            required_purpose,
        )
    }

    fn authenticate_maintenance_for_auth(
        &self,
        auth: &AuthContext,
        maintenance_token: &str,
        vault_id: [u8; 16],
        required_purpose: Option<MaintenancePurpose>,
    ) -> Result<MaintenanceContext, ServerError> {
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let hash = token_hash(maintenance_token);
        let id = self
            .maintenance_by_token_hash
            .get(&hash)
            .ok_or(ServerError::InvalidMaintenanceToken)?;
        let session = self
            .maintenance_sessions
            .get(id)
            .ok_or(ServerError::InvalidMaintenanceToken)?;
        if session.account_id != auth.account_id || session.vault_id != auth.vault_id {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if required_purpose.is_some_and(|purpose| session.purpose != purpose) {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if session.session_epoch != auth.session_epoch
            || session
                .session_id
                .is_some_and(|session_id| session_id != auth.session_id)
        {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if session.consumed_at.is_some() {
            return Err(ServerError::InvalidMaintenanceToken);
        }
        if unix_now() >= session.expires_at {
            return Err(ServerError::MaintenanceTokenExpired);
        }
        let account = self
            .accounts
            .get(&session.account_id)
            .ok_or(ServerError::InvalidMaintenanceToken)?;
        let active_generation = account
            .credentials
            .get(&session.slot_type.as_u8())
            .map(|credential| credential.credential_generation)
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation != session.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        Ok(MaintenanceContext {
            account_id: session.account_id,
            vault_id: session.vault_id,
            purpose: session.purpose,
            maintenance_session_id: session.id,
        })
    }

    pub fn get_current_vault(&self, access_token: &str) -> Result<VaultSummary, ServerError> {
        let result = self.get_current_vault_inner(access_token);
        self.log_result(
            "vault_get",
            self.session_log_fields(access_token),
            result,
        )
    }

    fn get_current_vault_inner(&self, access_token: &str) -> Result<VaultSummary, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let vault = self
            .vaults
            .get(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        Ok(vault_summary(vault))
    }

    pub fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.get_vault_inner(access_token, vault_id);
        self.log_result("vault_get", fields, result)
    }

    fn get_vault_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        Ok(vault_summary(vault))
    }

    pub fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.get_key_slots_inner(access_token, vault_id);
        self.log_result("key_slot_get", fields, result)
    }

    fn get_key_slots_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        let mut slots = Vec::with_capacity(2);
        for slot_type in [SlotType::Master, SlotType::Recovery] {
            let slot = vault
                .key_slots
                .get(&slot_type.as_u8())
                .ok_or(ServerError::InvalidRecordState)?;
            slots.push(slot.clone());
        }
        Ok(KeySlotsResponse {
            vault_id,
            key_version: vault.key_version,
            slots,
        })
    }

    pub fn get_key_slot(
        &self,
        access_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        let vault = self
            .vaults
            .get(&auth.vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        vault
            .key_slots
            .get(&slot_type.as_u8())
            .cloned()
            .ok_or(ServerError::VaultNotFound)
    }

    fn session_log_fields(&self, access_token: &str) -> Value {
        let hash = token_hash(access_token);
        let Some(session_id) = self.session_by_access_hash.get(&hash) else {
            return json!({});
        };
        let Some(session) = self.sessions.get(session_id) else {
            return json!({});
        };
        let Some(account) = self.accounts.get(&session.account_id) else {
            return json!({});
        };
        let mut fields = json!({
            "account_id": hex(&account.id),
            "vault_id": hex(&session.vault_id),
            "device_id": session.device_id.as_str(),
        });
        if let Some(vault) = self.vaults.get(&session.vault_id) {
            fields["vault_id"] = Value::String(hex(&vault.id));
        }
        fields
    }

    fn setup_log_fields(&self, setup_id: &str) -> Value {
        if !is_lower_hex_id(setup_id) {
            return json!({});
        }
        json!({ "setup_id": setup_id })
    }

    fn prune_expired_setups(&mut self, now: u64) {
        self.setups.retain(|_, setup| setup.expires_at > now);
    }

    fn prune_expired_logins(&mut self, now: u64) {
        self.pending_logins
            .retain(|_, pending| pending.expires_at > now);
        self.pending_reauths
            .retain(|_, pending| pending.expires_at > now);
    }

    fn maybe_cleanup(&mut self, now: u64) {
        if now < self.last_cleanup_at.saturating_add(CLEANUP_INTERVAL_SECONDS) {
            return;
        }
        self.prune_expired_setups(now);
        self.prune_expired_logins(now);
        let expired_sessions: Vec<[u8; 16]> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.expires_at <= now)
            .map(|(id, _)| *id)
            .collect();
        for session_id in expired_sessions {
            if let Some(session) = self.sessions.remove(&session_id) {
                self.session_by_access_hash.remove(&session.access_token_hash);
                self.session_by_refresh_hash
                    .remove(&session.refresh_token_hash);
                if let Some(previous) = session.previous_refresh_token_hash {
                    self.session_by_refresh_hash.remove(&previous);
                }
            }
        }
        let expired_maintenance: HashSet<[u8; 16]> = self
            .maintenance_sessions
            .iter()
            .filter(|(_, session)| session.expires_at <= now)
            .map(|(id, _)| *id)
            .collect();
        if !expired_maintenance.is_empty() {
            self.maintenance_by_token_hash
                .retain(|_, id| !expired_maintenance.contains(id));
            self.maintenance_sessions
                .retain(|id, _| !expired_maintenance.contains(id));
        }
        for vault in self.vaults.values_mut() {
            vault
                .idempotency
                .retain(|_, entry| entry.expires_at > now);
            // Notifications are broadcast directly after each successful memory
            // mutation; the in-memory outbox only records revision history and
            // is trimmed during periodic cleanup.
            vault.outbox.clear();
        }
        let expired_migrations: HashSet<[u8; 16]> = self
            .migrations
            .iter()
            .filter(|(_, operation)| {
                matches!(
                    operation.state,
                    MigrationState::Completed | MigrationState::Aborted
                ) && now
                    >= operation
                        .updated_at
                        .saturating_add(MIGRATION_TERMINAL_RETENTION_SECONDS)
            })
            .map(|(id, _)| *id)
            .collect();
        if !expired_migrations.is_empty() {
            self.migrations
                .retain(|id, _| !expired_migrations.contains(id));
            self.active_migration_by_vault
                .retain(|_, id| !expired_migrations.contains(id));
        }
        let rotation_cutoff = now.saturating_sub(CREDENTIAL_ROTATION_RETENTION_SECONDS);
        self.credential_rotations
            .retain(|_, rotation| rotation.updated_at > rotation_cutoff);
        self.ws_tickets.retain(|_, ticket| ticket.expires_at > now);
        self.last_cleanup_at = now;
    }

    pub fn log_http_request(
        &mut self,
        request_id: &str,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        access_token: Option<&str>,
    ) {
        let authenticated = access_token.is_some_and(|token| self.authenticate_access(token).is_ok());
        if authenticated {
            self.maybe_cleanup(unix_now());
        }
        let base = access_token.map_or_else(|| json!({}), |token| self.session_log_fields(token));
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

    fn log(&self, level: LogLevel, event: &str, fields: Value) {
        let _ = self.logger.log(level, event, fields);
    }

    fn log_result<T>(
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
}

impl Drop for ServerCore {
    fn drop(&mut self) {
        self.log(
            LogLevel::Info,
            "server_stopped",
            json!({
                "sessions": self.sessions.len(),
                "vaults": self.vaults.len(),
            }),
        );
    }
}

impl Session {
    fn _assert_clone_is_used(&self) {}
}

fn vault_summary(vault: &Vault) -> VaultSummary {
    VaultSummary {
        vault_id: vault.id,
        state: vault.state,
        current_revision: vault.current_revision,
        min_retained_revision: vault.min_retained_revision,
        restore_epoch: vault.restore_epoch,
        key_version: vault.key_version,
        password_generation: vault.password_generation,
        recovery_generation: vault.recovery_generation,
    }
}

fn validate_initial_slots(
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

pub(crate) fn validate_device_id(value: &str) -> Result<String, ServerError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.')
    {
        return Err(ServerError::InvalidInput("invalid device id".into()));
    }
    Ok(value.to_owned())
}

pub(crate) fn validate_device_name(value: &str) -> Result<String, ServerError> {
    if value.is_empty() || value.len() > 100 || value.chars().any(char::is_control) {
        return Err(ServerError::InvalidInput("invalid device name".into()));
    }
    Ok(value.to_owned())
}

fn ensure_vault_active(vault: &Vault) -> Result<(), ServerError> {
    match vault.state {
        VaultState::Active => Ok(()),
        VaultState::Provisioning => Err(ServerError::VaultNotActive),
        VaultState::Migrating | VaultState::Restoring => Err(ServerError::MaintenanceInProgress),
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], ServerError> {
    random_array::<N>().map_err(ServerError::Protocol)
}

pub(crate) fn random_id() -> Result<[u8; 16], ServerError> {
    random_bytes::<16>()
}

pub(crate) fn random_token() -> Result<String, ServerError> {
    Ok(hex(&random_bytes::<32>()?))
}

pub(crate) fn token_hash(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

pub(crate) fn is_lower_hex_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn normalize_username(username: &str) -> Result<String, ServerError> {
    let trimmed = username.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(ServerError::InvalidInput("invalid username".into()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn credential_identifier(username: &str, slot_type: SlotType) -> Vec<u8> {
    let mut id = Vec::with_capacity(CREDENTIAL_IDENTIFIER_PREFIX.len() + username.len() + 2);
    id.extend_from_slice(CREDENTIAL_IDENTIFIER_PREFIX);
    id.extend_from_slice(username.as_bytes());
    id.push(0);
    id.push(slot_type.as_u8());
    id
}

pub(crate) fn username_log_fields(username: &str) -> Value {
    normalize_username(username).map_or_else(
        |_| json!({ "username_valid": false }),
        |user| json!({ "username": user }),
    )
}

pub(crate) fn slot_name(slot_type: SlotType) -> &'static str {
    match slot_type {
        SlotType::Master => "master",
        SlotType::Recovery => "recovery",
    }
}

pub(crate) fn setup_mode_name(mode: SetupMode) -> &'static str {
    match mode {
        SetupMode::Empty => "empty",
        SetupMode::Migration => "migration",
    }
}

pub(crate) fn vault_state_name(state: VaultState) -> &'static str {
    match state {
        VaultState::Provisioning => "provisioning",
        VaultState::Migrating => "migrating",
        VaultState::Active => "active",
        VaultState::Restoring => "restoring",
    }
}

pub(crate) fn merge_objects(base: Value, extra: Value) -> Value {
    match (base, extra) {
        (Value::Object(mut base), Value::Object(extra)) => {
            base.extend(extra);
            Value::Object(base)
        }
        _ => Value::Object(Map::new()),
    }
}

pub(crate) fn opaque_error<E: fmt::Debug>(_err: &E) -> ServerError {
    ServerError::Protocol(ProtocolError::Opaque("opaque protocol error".into()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

use std::fmt;
