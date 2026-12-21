//! Minimal 0.0.0 online server core for validating the OPAQUE single-password
//! flow, key-slot storage and encrypted record CAS.
//!
//! Storage is in-memory only; there is no HTTP transport, PostgreSQL or
//! production state machine in this validation slice yet. Server operations
//! are written to daily JSON-line log files via [`ServerLogger`].

mod logging;

pub use logging::{
    DEFAULT_LOG_DIRECTORY, DEFAULT_RETENTION_DAYS, LOG_DIRECTORY_ENV, LogLevel,
    ServerLogConfig, ServerLogger,
};

use std::collections::{HashMap, HashSet};
use std::fmt;

use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::opaque::{CREDENTIAL_IDENTIFIER_PREFIX, PnbOpaqueSuite, identifiers};
use pnb_protocol::{
    ProtocolError, ProtocolParams,
    envelope::{EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind},
    random_array,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    Protocol(ProtocolError),
    UsernameTaken,
    CredentialAlreadyExists,
    RegistrationNotStarted,
    InvalidCredentials,
    InvalidLogin,
    UnknownSession,
    VaultNotFound,
    RecordNotFound,
    RecordPurged,
    VersionConflict { current_version: u64 },
    InvalidRecordVersion,
    InvalidRecordState,
    KeyVersionMismatch,
    InvalidInput(String),
    Io(String),
}

impl ServerError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Protocol(_) => "protocol_error",
            Self::UsernameTaken => "username_taken",
            Self::CredentialAlreadyExists => "credential_exists",
            Self::RegistrationNotStarted => "registration_not_started",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidLogin => "invalid_login",
            Self::UnknownSession => "unknown_session",
            Self::VaultNotFound => "vault_not_found",
            Self::RecordNotFound => "record_not_found",
            Self::RecordPurged => "record_purged",
            Self::VersionConflict { .. } => "version_conflict",
            Self::InvalidRecordVersion => "invalid_record_version",
            Self::InvalidRecordState => "invalid_record_state",
            Self::KeyVersionMismatch => "key_version_mismatch",
            Self::InvalidInput(_) => "invalid_input",
            Self::Io(_) => "io_error",
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => write!(f, "protocol error: {err}"),
            Self::UsernameTaken => f.write_str("username is already taken"),
            Self::CredentialAlreadyExists => f.write_str("credential already exists"),
            Self::RegistrationNotStarted => f.write_str("registration was not started"),
            Self::InvalidCredentials => f.write_str("invalid credentials"),
            Self::InvalidLogin => f.write_str("invalid or expired login attempt"),
            Self::UnknownSession => f.write_str("unknown or expired session"),
            Self::VaultNotFound => f.write_str("vault not found"),
            Self::RecordNotFound => f.write_str("record not found"),
            Self::RecordPurged => f.write_str("purged record is terminal"),
            Self::VersionConflict { current_version } => {
                write!(f, "record version conflict (current {current_version})")
            }
            Self::InvalidRecordVersion => f.write_str("record version must equal base + 1"),
            Self::InvalidRecordState => f.write_str("invalid record state transition"),
            Self::KeyVersionMismatch => f.write_str("record key version does not match vault"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<ProtocolError> for ServerError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<std::io::Error> for ServerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct RegistrationStart {
    pub setup_token: String,
    pub message: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LoginStart {
    pub login_id: String,
    pub message: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct LoginSuccess {
    pub session_token: String,
    pub account_id: String,
}

struct SetupState {
    token: String,
    credentials: HashMap<u8, Vec<u8>>,
    pending_slots: HashSet<u8>,
}

struct Account {
    account_id: String,
    credentials: HashMap<u8, Vec<u8>>,
}

struct Vault {
    vault_id: [u8; 16],
    key_version: u64,
    key_slots: HashMap<u8, KeySlot>,
    current_revision: u64,
    records: HashMap<[u8; 16], EncryptedRecord>,
    tombstones: HashSet<[u8; 16]>,
}

struct Session {
    username: String,
}

struct PendingLogin {
    username: String,
    slot_type: SlotType,
    known_account: bool,
    state: ServerLogin<PnbOpaqueSuite>,
}

/// Minimal 0.0.0 in-memory validation server.
///
/// Not production-ready: `setups` is keyed by normalized username with no TTL,
/// cleanup or rate limiting (an unfinished setup can hold a username/pending
/// slot until restart, and `register_start` reveals existing accounts);
/// `pending_logins`/`sessions` are unbounded; tokens are stored in plaintext
/// and compared with `!=`. Phase 2 must use random setup IDs + short TTL +
/// cleanup/rate limits and hashed, constant-time-compared tokens before this is
/// exposed through a network transport (see `docs/client-server-design.md` §7/§8).
pub struct MinimalServer {
    setup: ServerSetup<PnbOpaqueSuite>,
    setups: HashMap<String, SetupState>,
    accounts: HashMap<String, Account>,
    vaults: HashMap<String, Vault>,
    sessions: HashMap<String, Session>,
    pending_logins: HashMap<String, PendingLogin>,
    logger: ServerLogger,
}

impl MinimalServer {
    pub fn new() -> Result<Self, ServerError> {
        let logger = ServerLogger::from_env()?;
        Self::with_logger(logger)
    }

    pub fn with_logger(logger: ServerLogger) -> Result<Self, ServerError> {
        let mut rng = UnwrapErr(SysRng);
        let setup = ServerSetup::<PnbOpaqueSuite>::new(&mut rng);
        let server = Self {
            setup,
            setups: HashMap::new(),
            accounts: HashMap::new(),
            vaults: HashMap::new(),
            sessions: HashMap::new(),
            pending_logins: HashMap::new(),
            logger,
        };
        let params = Self::protocol_params();
        server.log(
            LogLevel::Info,
            "server_started",
            json!({
                "log_directory": server.logger.directory().display().to_string(),
                "retention_days": server.logger.retention_days(),
                "protocol_version": params.protocol_version,
                "suite_id": params.suite_id,
            }),
        );
        Ok(server)
    }

    #[must_use]
    pub fn protocol_params() -> ProtocolParams {
        pnb_protocol::opaque::protocol_params()
    }

    pub fn register_start(
        &mut self,
        username: &str,
        slot_type: SlotType,
        setup_token: Option<&str>,
        request_bytes: &[u8],
    ) -> Result<RegistrationStart, ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self.register_start_inner(username, slot_type, setup_token, request_bytes);
        self.log_result("register_start", fields, result)
    }

    fn register_start_inner(
        &mut self,
        username: &str,
        slot_type: SlotType,
        setup_token: Option<&str>,
        request_bytes: &[u8],
    ) -> Result<RegistrationStart, ServerError> {
        let user = normalize_username(username)?;
        let slot = slot_type.as_u8();
        if self.accounts.contains_key(&user) {
            return Err(ServerError::CredentialAlreadyExists);
        }
        let request =
            RegistrationRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let credential_id = credential_identifier(&user, slot_type);

        if let Some(setup) = self.setups.get(&user) {
            if setup_token != Some(setup.token.as_str())
                || setup.credentials.contains_key(&slot)
                || setup.pending_slots.contains(&slot)
            {
                return Err(ServerError::InvalidCredentials);
            }
        } else if slot_type != SlotType::Master {
            return Err(ServerError::InvalidCredentials);
        }

        let result =
            ServerRegistration::<PnbOpaqueSuite>::start(&self.setup, request, &credential_id)
                .map_err(|err| opaque_error(&err))?;
        let setup = self.setups.entry(user).or_insert_with(|| SetupState {
            token: hex(&random_array::<16>().expect("random setup token")),
            credentials: HashMap::new(),
            pending_slots: HashSet::new(),
        });
        setup.pending_slots.insert(slot);
        Ok(RegistrationStart {
            setup_token: setup.token.clone(),
            message: result.message.serialize().to_vec(),
        })
    }

    pub fn register_finish(
        &mut self,
        username: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self.register_finish_inner(username, slot_type, setup_token, upload_bytes);
        self.log_result("register_finish", fields, result)
    }

    fn register_finish_inner(
        &mut self,
        username: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload_bytes: &[u8],
    ) -> Result<(), ServerError> {
        let user = normalize_username(username)?;
        let slot = slot_type.as_u8();
        let upload = RegistrationUpload::<PnbOpaqueSuite>::deserialize(upload_bytes)
            .map_err(|err| opaque_error(&err))?;
        let registration = ServerRegistration::<PnbOpaqueSuite>::finish(upload);
        let setup = self
            .setups
            .get_mut(&user)
            .ok_or(ServerError::RegistrationNotStarted)?;
        if setup_token != setup.token.as_str() {
            return Err(ServerError::InvalidCredentials);
        }
        if !setup.pending_slots.remove(&slot) {
            return Err(ServerError::RegistrationNotStarted);
        }
        if setup.credentials.contains_key(&slot) {
            return Err(ServerError::CredentialAlreadyExists);
        }
        setup
            .credentials
            .insert(slot, registration.serialize().to_vec());
        Ok(())
    }

    pub fn login_start(
        &mut self,
        username: &str,
        slot_type: SlotType,
        request_bytes: &[u8],
    ) -> Result<LoginStart, ServerError> {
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
    ) -> Result<LoginStart, ServerError> {
        let user = normalize_username(username)?;
        let request =
            CredentialRequest::deserialize(request_bytes).map_err(|err| opaque_error(&err))?;
        let slot = slot_type.as_u8();
        let stored = self
            .accounts
            .get(&user)
            .and_then(|account| account.credentials.get(&slot))
            .cloned();
        let password_file = match stored {
            Some(bytes) => Some(
                ServerRegistration::<PnbOpaqueSuite>::deserialize(&bytes)
                    .map_err(|err| opaque_error(&err))?,
            ),
            None => None,
        };
        let known_account = password_file.is_some();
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

        let login_id = hex(&random_array::<16>().expect("random login id"));
        let message = result.message.serialize().to_vec();
        self.pending_logins.insert(
            login_id.clone(),
            PendingLogin {
                username: user,
                slot_type,
                known_account,
                state: result.state,
            },
        );
        Ok(LoginStart { login_id, message })
    }

    pub fn login_finish(
        &mut self,
        login_id: &str,
        finalization_bytes: &[u8],
    ) -> Result<LoginSuccess, ServerError> {
        let fields = self
            .pending_logins
            .get(login_id)
            .map_or_else(|| json!({}), |pending| {
                json!({
                    "username": pending.username,
                    "slot_type": slot_name(pending.slot_type),
                })
            });
        let result = self.login_finish_inner(login_id, finalization_bytes);
        self.log_result("login_finish", fields, result)
    }

    fn login_finish_inner(
        &mut self,
        login_id: &str,
        finalization_bytes: &[u8],
    ) -> Result<LoginSuccess, ServerError> {
        let pending = self
            .pending_logins
            .remove(login_id)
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

        let account_id = self
            .accounts
            .get(&pending.username)
            .map(|account| account.account_id.clone())
            .ok_or(ServerError::InvalidCredentials)?;
        let session_token = hex(&random_array::<32>().expect("random session token"));
        self.sessions.insert(
            session_token.clone(),
            Session {
                username: pending.username,
            },
        );
        Ok(LoginSuccess {
            session_token,
            account_id,
        })
    }

    pub fn setup_vault(
        &mut self,
        username: &str,
        setup_token: &str,
        slots: [KeySlot; 2],
        initial_manifest: EncryptedRecord,
    ) -> Result<[u8; 16], ServerError> {
        let fields = merge_objects(
            username_log_fields(username),
            json!({
                "vault_id": hex(&initial_manifest.vault_id),
                "key_slots": slots.len(),
                "manifest_version": initial_manifest.record_version,
            }),
        );
        let result = self.setup_vault_inner(username, setup_token, slots, initial_manifest);
        self.log_result("vault_setup", fields, result)
    }

    fn setup_vault_inner(
        &mut self,
        username: &str,
        setup_token: &str,
        slots: [KeySlot; 2],
        initial_manifest: EncryptedRecord,
    ) -> Result<[u8; 16], ServerError> {
        let user = normalize_username(username)?;
        let setup = self
            .setups
            .get(&user)
            .ok_or(ServerError::RegistrationNotStarted)?;
        if setup_token != setup.token.as_str() {
            return Err(ServerError::InvalidCredentials);
        }
        if self.accounts.contains_key(&user) || self.vaults.contains_key(&user) {
            return Err(ServerError::CredentialAlreadyExists);
        }
        if setup.credentials.len() != 2
            || !setup.credentials.contains_key(&SlotType::Master.as_u8())
            || !setup.credentials.contains_key(&SlotType::Recovery.as_u8())
        {
            return Err(ServerError::InvalidInput(
                "master and recovery credentials are required".into(),
            ));
        }

        let vault_id = slots[0].vault_id;
        let mut key_slots = HashMap::new();
        for slot in &slots {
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
            key_slots.insert(slot.slot_type.as_u8(), slot.clone());
        }
        if key_slots.len() != 2
            || !key_slots.contains_key(&SlotType::Master.as_u8())
            || !key_slots.contains_key(&SlotType::Recovery.as_u8())
        {
            return Err(ServerError::InvalidInput(
                "master and recovery key slots are required".into(),
            ));
        }

        initial_manifest.validate_envelope()?;
        if initial_manifest.vault_id != vault_id
            || initial_manifest.record_id != MANIFEST_RECORD_ID
            || initial_manifest.record_kind != RecordKind::Manifest
            || initial_manifest.record_version != 1
            || initial_manifest.key_version != 1
        {
            return Err(ServerError::InvalidRecordState);
        }

        let account_id = hex(&random_array::<16>().expect("random account id"));
        let credentials = setup.credentials.clone();
        let mut records = HashMap::new();
        records.insert(MANIFEST_RECORD_ID, initial_manifest);
        self.accounts.insert(
            user.clone(),
            Account {
                account_id,
                credentials,
            },
        );
        self.vaults.insert(
            user.clone(),
            Vault {
                vault_id,
                key_version: 1,
                key_slots,
                current_revision: 1,
                records,
                tombstones: HashSet::new(),
            },
        );
        self.setups.remove(&user);
        Ok(vault_id)
    }

    pub fn get_key_slot(
        &self,
        session_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(session_token),
            json!({ "slot_type": slot_name(slot_type) }),
        );
        let result = self.get_key_slot_inner(session_token, slot_type);
        self.log_result("key_slot_get", fields, result)
    }

    fn get_key_slot_inner(
        &self,
        session_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        let session = self
            .sessions
            .get(session_token)
            .ok_or(ServerError::UnknownSession)?;
        let vault = self
            .vaults
            .get(&session.username)
            .ok_or(ServerError::VaultNotFound)?;
        vault
            .key_slots
            .get(&slot_type.as_u8())
            .cloned()
            .ok_or(ServerError::VaultNotFound)
    }

    pub fn put_record(
        &mut self,
        session_token: &str,
        base_version: u64,
        record: EncryptedRecord,
    ) -> Result<u64, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(session_token),
            json!({
                "request_vault_id": hex(&record.vault_id),
                "record_id": hex(&record.record_id),
                "record_kind": record_kind_name(record.record_kind),
                "operation": operation_name(record.operation),
                "key_version": record.key_version,
                "base_version": base_version,
                "record_version": record.record_version,
            }),
        );
        let result = self.put_record_inner(session_token, base_version, record);
        let fields = match &result {
            Ok(revision) => merge_objects(fields, json!({ "vault_revision": *revision })),
            Err(_) => fields,
        };
        self.log_result("record_put", fields, result)
    }

    fn put_record_inner(
        &mut self,
        session_token: &str,
        base_version: u64,
        record: EncryptedRecord,
    ) -> Result<u64, ServerError> {
        let session = self
            .sessions
            .get(session_token)
            .ok_or(ServerError::UnknownSession)?;
        let vault = self
            .vaults
            .get_mut(&session.username)
            .ok_or(ServerError::VaultNotFound)?;
        put_record_in_vault(vault, base_version, record)
    }

    pub fn get_record(
        &self,
        session_token: &str,
        record_id: &[u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(session_token),
            json!({ "record_id": hex(record_id) }),
        );
        let result = self.get_record_inner(session_token, record_id);
        self.log_result("record_get", fields, result)
    }

    fn get_record_inner(
        &self,
        session_token: &str,
        record_id: &[u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let session = self
            .sessions
            .get(session_token)
            .ok_or(ServerError::UnknownSession)?;
        let vault = self
            .vaults
            .get(&session.username)
            .ok_or(ServerError::VaultNotFound)?;
        vault
            .records
            .get(record_id)
            .cloned()
            .ok_or(ServerError::RecordNotFound)
    }

    fn session_log_fields(&self, session_token: &str) -> Value {
        let Some(session) = self.sessions.get(session_token) else {
            return json!({});
        };
        let Some(account) = self.accounts.get(&session.username) else {
            return json!({});
        };
        let mut fields = json!({ "account_id": account.account_id.as_str() });
        if let Some(vault) = self.vaults.get(&session.username) {
            fields["vault_id"] = Value::String(hex(&vault.vault_id));
        }
        fields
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
                if let ServerError::VersionConflict { current_version } = err {
                    record.insert("current_version".into(), Value::from(*current_version));
                }
                self.log(LogLevel::Warn, event, Value::Object(record));
            }
        }
        result
    }
}

impl Drop for MinimalServer {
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

fn put_record_in_vault(
    vault: &mut Vault,
    base_version: u64,
    record: EncryptedRecord,
) -> Result<u64, ServerError> {
    record.validate_envelope()?;
    if record.vault_id != vault.vault_id {
        return Err(ServerError::InvalidInput("vault id mismatch".into()));
    }
    if record.key_version != vault.key_version {
        return Err(ServerError::KeyVersionMismatch);
    }
    if vault.tombstones.contains(&record.record_id) {
        return Err(ServerError::RecordPurged);
    }

    let record_id = record.record_id;
    let existing = vault.records.get(&record_id);
    let current_version = existing.map_or(0, |existing| existing.record_version);
    if current_version != base_version {
        return Err(ServerError::VersionConflict { current_version });
    }
    let expected_version = base_version
        .checked_add(1)
        .ok_or(ServerError::InvalidRecordVersion)?;
    if record.record_version != expected_version {
        return Err(ServerError::InvalidRecordVersion);
    }

    let valid_transition = match (existing.map(|existing| existing.record_kind), record.record_kind) {
        (None, RecordKind::Entry) if record_id != MANIFEST_RECORD_ID => true,
        (Some(RecordKind::Entry), RecordKind::Entry) if record_id != MANIFEST_RECORD_ID => true,
        (Some(RecordKind::Entry), RecordKind::PurgeTombstone)
            if record_id != MANIFEST_RECORD_ID => true,
        (Some(RecordKind::Manifest), RecordKind::Manifest)
            if record_id == MANIFEST_RECORD_ID => true,
        _ => false,
    };
    if !valid_transition {
        return Err(ServerError::InvalidRecordState);
    }

    let next_revision = vault
        .current_revision
        .checked_add(1)
        .ok_or(ServerError::InvalidInput("revision overflow".into()))?;
    let is_purge = record.record_kind == RecordKind::PurgeTombstone;
    vault.records.insert(record_id, record);
    if is_purge {
        vault.tombstones.insert(record_id);
    }
    vault.current_revision = next_revision;
    Ok(next_revision)
}

fn normalize_username(username: &str) -> Result<String, ServerError> {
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

fn credential_identifier(username: &str, slot_type: SlotType) -> Vec<u8> {
    let mut id = Vec::with_capacity(CREDENTIAL_IDENTIFIER_PREFIX.len() + username.len() + 2);
    id.extend_from_slice(CREDENTIAL_IDENTIFIER_PREFIX);
    id.extend_from_slice(username.as_bytes());
    id.push(0);
    id.push(slot_type.as_u8());
    id
}

fn username_log_fields(username: &str) -> Value {
    normalize_username(username).map_or_else(
        |_| json!({ "username_valid": false }),
        |user| json!({ "username": user }),
    )
}

fn slot_name(slot_type: SlotType) -> &'static str {
    match slot_type {
        SlotType::Master => "master",
        SlotType::Recovery => "recovery",
    }
}

fn record_kind_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Entry => "entry",
        RecordKind::Manifest => "manifest",
        RecordKind::PurgeTombstone => "purge_tombstone",
    }
}

fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Upsert => "upsert",
        Operation::Purge => "purge",
        Operation::ManifestUpdate => "manifest_update",
    }
}

fn merge_objects(base: Value, extra: Value) -> Value {
    match (base, extra) {
        (Value::Object(mut base), Value::Object(extra)) => {
            base.extend(extra);
            Value::Object(base)
        }
        _ => Value::Object(Map::new()),
    }
}

fn opaque_error<E: fmt::Debug>(err: &E) -> ServerError {
    ServerError::Protocol(ProtocolError::Opaque(format!("{err:?}")))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::envelope::RecordMeta;

    fn sample_record(
        vault_id: [u8; 16],
        record_id: [u8; 16],
        record_version: u64,
        plaintext: &[u8],
    ) -> EncryptedRecord {
        EncryptedRecord::seal(
            &[7; 32],
            RecordMeta {
                vault_id,
                record_id,
                record_kind: RecordKind::Entry,
                operation: Operation::Upsert,
                mutation_id: [8; 16],
                key_version: 1,
                record_version,
            },
            plaintext,
        )
        .expect("seal test record")
    }

    fn empty_vault(vault_id: [u8; 16], current_revision: u64) -> Vault {
        Vault {
            vault_id,
            key_version: 1,
            key_slots: HashMap::new(),
            current_revision,
            records: HashMap::new(),
            tombstones: HashSet::new(),
        }
    }

    #[test]
    fn record_version_overflow_does_not_replace_existing_record() {
        let vault_id = [1; 16];
        let record_id = [2; 16];
        let existing = sample_record(vault_id, record_id, u64::MAX, b"old");
        let old_ciphertext = existing.ciphertext.clone();
        let mut vault = empty_vault(vault_id, 7);
        vault.records.insert(record_id, existing);

        let candidate = sample_record(vault_id, record_id, u64::MAX, b"new");
        assert_eq!(
            put_record_in_vault(&mut vault, u64::MAX, candidate),
            Err(ServerError::InvalidRecordVersion)
        );
        assert_eq!(vault.records[&record_id].ciphertext, old_ciphertext);
        assert_eq!(vault.current_revision, 7);
    }

    #[test]
    fn revision_overflow_does_not_insert_record() {
        let vault_id = [1; 16];
        let record_id = [2; 16];
        let mut vault = empty_vault(vault_id, u64::MAX);
        let candidate = sample_record(vault_id, record_id, 1, b"new");

        assert!(matches!(
            put_record_in_vault(&mut vault, 0, candidate),
            Err(ServerError::InvalidInput(message)) if message == "revision overflow"
        ));
        assert!(vault.records.is_empty());
        assert_eq!(vault.current_revision, u64::MAX);
    }
}
