//! Protected local secret storage boundary and the versioned session cache
//! payload stored through it.
//!
//! The cache deliberately contains only the material needed to restore an
//! online session: the origin/account/vault/device/session binding, the slot
//! metadata used for rollback checks, the refresh token and the DEK. Access
//! tokens, passwords, recovery codes, entries and vault data are never part of
//! the payload.

use std::fmt;
use std::sync::Mutex;

use pnb_protocol::ID_LEN;
use pnb_protocol::KEY_LEN;
use pnb_protocol::keyslot::{KeySlotExpectation, SlotType};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::flows::UnlockedLogin;
use crate::vault_keys::VaultKeys;

/// Current version of the protected cache payload.
pub const SECRET_CACHE_VERSION: u16 = 1;
/// Hard upper bound for one encoded cache payload.
pub const MAX_SECRET_CACHE_BYTES: usize = 4 * 1024;

const CACHE_MAGIC: [u8; 4] = *b"PNBC";
const MAX_ORIGIN_BYTES: usize = 256;
const MAX_DEVICE_ID_BYTES: usize = 64;
const MAX_REFRESH_TOKEN_BYTES: usize = 1024;
const SLOT_TYPE_MASTER: u8 = 1;
const SLOT_TYPE_RECOVERY: u8 = 2;
const REDACTED: &str = "<redacted>";

/// Errors returned by a [`SecretStore`] backend.
///
/// The variants carry no payload or backend error text: implementations must
/// not leak protected bytes through diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretStoreError {
    /// The protected store is not available on this device.
    Unavailable,
    /// The OS denied access to the protected store.
    AccessDenied,
    /// The protected store could not be read or written.
    Io,
    /// The stored payload failed authentication or is malformed.
    Corrupt,
    /// A fixed, caller-provided safe reason.
    Other(&'static str),
}

impl fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("protected secret store is unavailable"),
            Self::AccessDenied => f.write_str("protected secret store access denied"),
            Self::Io => f.write_str("protected secret store I/O failure"),
            Self::Corrupt => f.write_str("protected secret store payload is invalid"),
            Self::Other(reason) => write!(f, "protected secret store error: {reason}"),
        }
    }
}

impl std::error::Error for SecretStoreError {}

/// Synchronous, object-safe boundary for locally protected bytes.
///
/// # Contract
///
/// The production implementation injected by the Windows layer (for example
/// DPAPI `CurrentUser` or an equivalent OS-protected store) must:
///
/// - authenticate and encrypt the payload at rest, so callers can treat the
///   returned bytes as confidential even though they are the plaintext cache
///   encoding;
/// - replace the stored value atomically so a crash cannot expose a partial
///   payload;
/// - remove the stored value on `clear`;
/// - return errors that never contain the payload or backend error text.
///
/// The core crate never logs payload bytes and zeroizes every buffer it owns.
pub trait SecretStore: Send + Sync {
    /// Loads the protected payload, or `None` when nothing is stored.
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError>;

    /// Atomically replaces the protected payload.
    fn store(&self, payload: &[u8]) -> Result<(), SecretStoreError>;

    /// Removes the protected payload.
    fn clear(&self) -> Result<(), SecretStoreError>;
}

/// In-memory [`SecretStore`] for tests and for wiring checks.
///
/// Stored bytes are replaced/cleared under a mutex and the previous buffer is
/// dropped as `Zeroizing`, so stale copies are wiped. `Debug` only reports
/// whether a payload is present.
pub struct MemorySecretStore {
    payload: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl MemorySecretStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            payload: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<Vec<u8>>>> {
        self.payload
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Default for MemorySecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore for MemorySecretStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let guard = self.lock();
        Ok(guard
            .as_ref()
            .map(|payload| Zeroizing::new(payload.to_vec())))
    }

    fn store(&self, payload: &[u8]) -> Result<(), SecretStoreError> {
        let mut guard = self.lock();
        *guard = Some(Zeroizing::new(payload.to_vec()));
        Ok(())
    }

    fn clear(&self) -> Result<(), SecretStoreError> {
        let mut guard = self.lock();
        *guard = None;
        Ok(())
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let loaded = self.lock().is_some();
        f.debug_struct("MemorySecretStore")
            .field("loaded", &loaded)
            .finish()
    }
}

/// Versioned payload protected by [`SecretStore`].
///
/// The payload binds one refresh token and DEK to the server origin, account,
/// vault, device and session plus the credential/key-slot generations. It is
/// not `Clone`; secrets are zeroized on drop and hidden from `Debug`.
pub struct SecretCache {
    origin: String,
    account_id: [u8; ID_LEN],
    vault_id: [u8; ID_LEN],
    device_id: String,
    session_id: [u8; ID_LEN],
    slot_type: SlotType,
    credential_generation: u64,
    slot_generation: u64,
    key_version: u64,
    password_generation: u64,
    recovery_generation: u64,
    refresh_token: Zeroizing<String>,
    refresh_expires_at: u64,
    dek: Zeroizing<[u8; KEY_LEN]>,
}

impl SecretCache {
    /// Builds a cache payload from an unlocked login and the client endpoint
    /// origin (for example `https://example.com:8443`).
    pub fn from_unlocked_login(origin: &str, login: &UnlockedLogin) -> Result<Self, ClientError> {
        validate_origin(origin).map_err(ClientError::InvalidInput)?;
        let session = login.session();
        let keys = login.keys();
        validate_device_id(session.device_id()).map_err(ClientError::InvalidInput)?;
        Self::from_fields(
            origin.to_owned(),
            session.account_id(),
            keys.vault_id(),
            session.device_id().to_owned(),
            session.session_id(),
            keys.slot_type(),
            keys.credential_generation(),
            keys.slot_generation(),
            keys.key_version(),
            keys.password_generation(),
            keys.recovery_generation(),
            Zeroizing::new(session.refresh_token().to_owned()),
            session.refresh_expires_at(),
            keys.copy_dek(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_fields(
        origin: String,
        account_id: [u8; ID_LEN],
        vault_id: [u8; ID_LEN],
        device_id: String,
        session_id: [u8; ID_LEN],
        slot_type: SlotType,
        credential_generation: u64,
        slot_generation: u64,
        key_version: u64,
        password_generation: u64,
        recovery_generation: u64,
        refresh_token: Zeroizing<String>,
        refresh_expires_at: u64,
        dek: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Self, ClientError> {
        let cache = Self {
            origin,
            account_id,
            vault_id,
            device_id,
            session_id,
            slot_type,
            credential_generation,
            slot_generation,
            key_version,
            password_generation,
            recovery_generation,
            refresh_token,
            refresh_expires_at,
            dek,
        };
        cache.validate_invariants()?;
        Ok(cache)
    }

    /// Encodes the payload into a fresh zeroizing buffer. The caller's
    /// [`SecretStore`] is responsible for authenticating/encrypting it at
    /// rest.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        self.validate_invariants()?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(256));
        bytes.extend_from_slice(&CACHE_MAGIC);
        bytes.extend_from_slice(&SECRET_CACHE_VERSION.to_le_bytes());
        push_len_prefixed(
            &mut bytes,
            self.origin.as_bytes(),
            MAX_ORIGIN_BYTES,
            "cached origin is empty or too long",
        )?;
        bytes.extend_from_slice(&self.account_id);
        bytes.extend_from_slice(&self.vault_id);
        push_len_prefixed(
            &mut bytes,
            self.device_id.as_bytes(),
            MAX_DEVICE_ID_BYTES,
            "cached device identifier is empty or too long",
        )?;
        bytes.extend_from_slice(&self.session_id);
        bytes.push(match self.slot_type {
            SlotType::Master => SLOT_TYPE_MASTER,
            SlotType::Recovery => SLOT_TYPE_RECOVERY,
        });
        bytes.extend_from_slice(&self.credential_generation.to_le_bytes());
        bytes.extend_from_slice(&self.slot_generation.to_le_bytes());
        bytes.extend_from_slice(&self.key_version.to_le_bytes());
        bytes.extend_from_slice(&self.password_generation.to_le_bytes());
        bytes.extend_from_slice(&self.recovery_generation.to_le_bytes());
        push_len_prefixed(
            &mut bytes,
            self.refresh_token.as_bytes(),
            MAX_REFRESH_TOKEN_BYTES,
            "cached refresh token is empty or too long",
        )?;
        bytes.extend_from_slice(&self.refresh_expires_at.to_le_bytes());
        bytes.extend_from_slice(&self.dek[..]);
        if bytes.len() > MAX_SECRET_CACHE_BYTES {
            return Err(ClientError::InvalidCache("cached payload exceeds the size limit"));
        }
        Ok(bytes)
    }

    /// Parses and validates an encoded cache payload with strict bounds,
    /// exact-length fields, no trailing bytes and no allocation based on an
    /// unchecked claimed length.
    pub fn decode(payload: &[u8]) -> Result<Self, ClientError> {
        if payload.len() > MAX_SECRET_CACHE_BYTES {
            return Err(ClientError::InvalidCache("cached payload exceeds the size limit"));
        }
        let mut cursor = CacheCursor::new(payload);
        if cursor.read_array::<4>()? != CACHE_MAGIC {
            return Err(ClientError::InvalidCache("cached payload magic mismatch"));
        }
        let version = cursor.read_u16()?;
        if version != SECRET_CACHE_VERSION {
            return Err(ClientError::InvalidCache(
                "unsupported cached payload version",
            ));
        }

        let origin_bytes = cursor.read_len_prefixed(
            MAX_ORIGIN_BYTES,
            "cached origin is empty or too long",
        )?;
        let origin = std::str::from_utf8(origin_bytes)
            .map_err(|_| ClientError::InvalidCache("cached origin is not valid UTF-8"))?;
        validate_origin(origin).map_err(ClientError::InvalidCache)?;
        let origin = origin.to_owned();
        let account_id = cursor.read_array::<ID_LEN>()?;
        let vault_id = cursor.read_array::<ID_LEN>()?;
        let device_bytes = cursor.read_len_prefixed(
            MAX_DEVICE_ID_BYTES,
            "cached device identifier is empty or too long",
        )?;
        let device_id = std::str::from_utf8(device_bytes)
            .map_err(|_| ClientError::InvalidCache("cached device identifier is not valid UTF-8"))?;
        validate_device_id(device_id).map_err(ClientError::InvalidCache)?;
        let device_id = device_id.to_owned();
        let session_id = cursor.read_array::<ID_LEN>()?;
        let slot_type = match cursor.read_u8()? {
            SLOT_TYPE_MASTER => SlotType::Master,
            SLOT_TYPE_RECOVERY => SlotType::Recovery,
            _ => return Err(ClientError::InvalidCache("cached slot type is invalid")),
        };
        let credential_generation = cursor.read_u64()?;
        let slot_generation = cursor.read_u64()?;
        let key_version = cursor.read_u64()?;
        let password_generation = cursor.read_u64()?;
        let recovery_generation = cursor.read_u64()?;
        let refresh_bytes = cursor.read_len_prefixed(
            MAX_REFRESH_TOKEN_BYTES,
            "cached refresh token is empty or too long",
        )?;
        let refresh_token = std::str::from_utf8(refresh_bytes)
            .map_err(|_| ClientError::InvalidCache("cached refresh token is not valid UTF-8"))?;
        validate_refresh_token(refresh_token).map_err(ClientError::InvalidCache)?;
        let refresh_token = Zeroizing::new(refresh_token.to_owned());
        let refresh_expires_at = cursor.read_u64()?;
        let dek_bytes = cursor.read_array::<KEY_LEN>()?;
        if cursor.remaining() != 0 {
            return Err(ClientError::InvalidCache(
                "cached payload has trailing bytes",
            ));
        }

        Self::from_fields(
            origin,
            account_id,
            vault_id,
            device_id,
            session_id,
            slot_type,
            credential_generation,
            slot_generation,
            key_version,
            password_generation,
            recovery_generation,
            refresh_token,
            refresh_expires_at,
            Zeroizing::new(dek_bytes),
        )
    }

    fn validate_invariants(&self) -> Result<(), ClientError> {
        validate_origin(&self.origin).map_err(ClientError::InvalidCache)?;
        validate_device_id(&self.device_id).map_err(ClientError::InvalidCache)?;
        validate_refresh_token(&self.refresh_token).map_err(ClientError::InvalidCache)?;
        validate_generation(self.credential_generation)?;
        validate_generation(self.slot_generation)?;
        validate_generation(self.key_version)?;
        validate_generation(self.password_generation)?;
        validate_generation(self.recovery_generation)?;
        match self.slot_type {
            SlotType::Master if self.credential_generation != self.password_generation => {
                return Err(ClientError::InvalidCache(
                    "cached master generation does not match the password generation",
                ));
            }
            SlotType::Recovery if self.credential_generation != self.recovery_generation => {
                return Err(ClientError::InvalidCache(
                    "cached recovery generation does not match the recovery generation",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    #[must_use]
    pub fn account_id(&self) -> [u8; ID_LEN] {
        self.account_id
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub fn session_id(&self) -> [u8; ID_LEN] {
        self.session_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    #[must_use]
    pub fn credential_generation(&self) -> u64 {
        self.credential_generation
    }

    #[must_use]
    pub fn slot_generation(&self) -> u64 {
        self.slot_generation
    }

    #[must_use]
    pub fn key_version(&self) -> u64 {
        self.key_version
    }

    #[must_use]
    pub fn password_generation(&self) -> u64 {
        self.password_generation
    }

    #[must_use]
    pub fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    #[must_use]
    pub fn refresh_expires_at(&self) -> u64 {
        self.refresh_expires_at
    }

    /// Binding used to validate a cached DEK against current server key slots.
    #[must_use]
    pub fn expected_key_slot(&self) -> KeySlotExpectation {
        KeySlotExpectation {
            vault_id: self.vault_id,
            slot_type: self.slot_type,
            credential_generation: self.credential_generation,
            key_version: self.key_version,
            slot_generation: self.slot_generation,
        }
    }

    /// Compares the non-secret cache binding with a freshly unlocked key set.
    #[must_use]
    pub fn matches_vault_keys(&self, keys: &VaultKeys) -> bool {
        self.vault_id == keys.vault_id()
            && self.slot_type == keys.slot_type()
            && self.credential_generation == keys.credential_generation()
            && self.slot_generation == keys.slot_generation()
            && self.key_version == keys.key_version()
            && self.password_generation == keys.password_generation()
            && self.recovery_generation == keys.recovery_generation()
    }

    /// Validates this cached binding against current server metadata and
    /// restores [`VaultKeys`] using the cached DEK. No OPAQUE export key is
    /// needed because the cached DEK is already protected by the local store.
    pub fn restore_vault_keys(
        &self,
        summary: &pnb_protocol::api::VaultSummary,
        key_slots: &pnb_protocol::api::KeySlotsResponse,
    ) -> Result<VaultKeys, ClientError> {
        VaultKeys::from_cached_dek(
            summary,
            key_slots,
            self.slot_type,
            &self.expected_key_slot(),
            self.copy_dek(),
        )
    }

    /// Rebuilds the same cache binding with rotated tokens (for example after
    /// an auto-login refresh while the vault is still locally locked).
    pub(crate) fn with_refreshed_tokens(
        &self,
        refresh_token: &str,
        refresh_expires_at: u64,
    ) -> Result<Self, ClientError> {
        Self::from_fields(
            self.origin.clone(),
            self.account_id,
            self.vault_id,
            self.device_id.clone(),
            self.session_id,
            self.slot_type,
            self.credential_generation,
            self.slot_generation,
            self.key_version,
            self.password_generation,
            self.recovery_generation,
            Zeroizing::new(refresh_token.to_owned()),
            refresh_expires_at,
            self.copy_dek(),
        )
    }

    /// Crate-visible refresh token accessor. Never log or format the result.
    #[allow(dead_code)] // Consumed by session restore in the following stage.
    #[must_use]
    pub(crate) fn refresh_token(&self) -> &str {
        self.refresh_token.as_str()
    }

    /// Crate-visible DEK copy for session restore. The returned buffer zeroizes
    /// on drop and has no secret-revealing `Debug` implementation of its own.
    #[must_use]
    pub(crate) fn copy_dek(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.dek)
    }
}

impl fmt::Debug for SecretCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCache")
            .field("origin", &self.origin)
            .field("account_id", &self.account_id)
            .field("vault_id", &self.vault_id)
            .field("device_id", &self.device_id)
            .field("session_id", &self.session_id)
            .field("slot_type", &self.slot_type)
            .field("credential_generation", &self.credential_generation)
            .field("slot_generation", &self.slot_generation)
            .field("key_version", &self.key_version)
            .field("password_generation", &self.password_generation)
            .field("recovery_generation", &self.recovery_generation)
            .field("refresh_token", &REDACTED)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("dek", &REDACTED)
            .finish()
    }
}

struct CacheCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> CacheCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ClientError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(ClientError::InvalidCache("cached payload length overflow"))?;
        if end > self.bytes.len() {
            return Err(ClientError::InvalidCache("cached payload is truncated"));
        }
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ClientError> {
        let slice = self.read_exact(N)?;
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(slice);
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8, ClientError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, ClientError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u64(&mut self) -> Result<u64, ClientError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }

    fn read_len_prefixed(
        &mut self,
        max: usize,
        error: &'static str,
    ) -> Result<&'a [u8], ClientError> {
        let len = usize::from(self.read_u16()?);
        if len == 0 || len > max {
            return Err(ClientError::InvalidCache(error));
        }
        self.read_exact(len)
    }
}

fn push_len_prefixed(
    bytes: &mut Vec<u8>,
    value: &[u8],
    max: usize,
    error: &'static str,
) -> Result<(), ClientError> {
    if value.is_empty() || value.len() > max || value.len() > usize::from(u16::MAX) {
        return Err(ClientError::InvalidCache(error));
    }
    let len = u16::try_from(value.len())
        .map_err(|_| ClientError::InvalidCache("cached field length does not fit"))?;
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

pub(crate) fn validate_origin(origin: &str) -> Result<(), &'static str> {
    if origin.is_empty() {
        return Err("cached origin is empty");
    }
    if origin.len() > MAX_ORIGIN_BYTES {
        return Err("cached origin exceeds the length limit");
    }
    let (scheme, authority) = if let Some(authority) = origin.strip_prefix("https://") {
        ("https", authority)
    } else if let Some(authority) = origin.strip_prefix("http://") {
        ("http", authority)
    } else {
        return Err("cached origin must be an http or https origin");
    };
    if authority.is_empty() {
        return Err("cached origin is missing a host");
    }
    if authority.contains('/') || authority.contains('@') {
        return Err("cached origin must not contain a path or userinfo");
    }
    if origin
        .bytes()
        .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'?' || byte == b'#' || byte == b'\\')
    {
        return Err("cached origin contains invalid characters");
    }
    let url =
        reqwest::Url::parse(origin).map_err(|_| "cached origin is not a valid URL")?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        return Err("cached origin has unsupported URL components");
    }
    if scheme == "http" {
        let host = url.host_str().ok_or("cached origin is missing a host")?;
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || host == "[::1]";
        if !is_loopback {
            return Err("cached origin must use https or loopback http");
        }
    }
    Ok(())
}

fn validate_device_id(device_id: &str) -> Result<(), &'static str> {
    if device_id.is_empty() {
        return Err("cached device identifier is empty");
    }
    if device_id.len() > MAX_DEVICE_ID_BYTES {
        return Err("cached device identifier exceeds the length limit");
    }
    if !device_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("cached device identifier contains invalid characters");
    }
    Ok(())
}

fn validate_refresh_token(token: &str) -> Result<(), &'static str> {
    if token.is_empty() {
        return Err("cached refresh token is empty");
    }
    if token.len() > MAX_REFRESH_TOKEN_BYTES {
        return Err("cached refresh token exceeds the length limit");
    }
    if !token.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err("cached refresh token contains invalid characters");
    }
    Ok(())
}

fn validate_generation(value: u64) -> Result<(), ClientError> {
    if value == 0 || value > i64::MAX as u64 {
        return Err(ClientError::InvalidCache(
            "cached generation or key version is zero or out of range",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::api::{KeySlotsResponse, VaultState, VaultSummary};
    use pnb_protocol::keyslot::KeySlot;

    const ORIGIN: &str = "https://example.com:8443";
    const REFRESH: &str = "refresh-token-for-cache-tests";
    const DEK: [u8; KEY_LEN] = [0x5a; KEY_LEN];

    #[derive(Clone)]
    struct SampleFields {
        origin: String,
        account_id: [u8; ID_LEN],
        vault_id: [u8; ID_LEN],
        device_id: String,
        session_id: [u8; ID_LEN],
        slot_type: SlotType,
        credential_generation: u64,
        slot_generation: u64,
        key_version: u64,
        password_generation: u64,
        recovery_generation: u64,
        refresh_token: Zeroizing<String>,
        refresh_expires_at: u64,
        dek: Zeroizing<[u8; KEY_LEN]>,
    }

    impl SampleFields {
        fn build(self) -> Result<SecretCache, ClientError> {
            SecretCache::from_fields(
                self.origin,
                self.account_id,
                self.vault_id,
                self.device_id,
                self.session_id,
                self.slot_type,
                self.credential_generation,
                self.slot_generation,
                self.key_version,
                self.password_generation,
                self.recovery_generation,
                self.refresh_token,
                self.refresh_expires_at,
                self.dek,
            )
        }
    }

    fn sample_fields() -> SampleFields {
        SampleFields {
            origin: ORIGIN.to_owned(),
            account_id: [0x11; ID_LEN],
            vault_id: [0x22; ID_LEN],
            device_id: "device-cache".to_owned(),
            session_id: [0x33; ID_LEN],
            slot_type: SlotType::Master,
            credential_generation: 3,
            slot_generation: 4,
            key_version: 2,
            password_generation: 3,
            recovery_generation: 1,
            refresh_token: Zeroizing::new(REFRESH.to_owned()),
            refresh_expires_at: 1_700_000_000,
            dek: Zeroizing::new(DEK),
        }
    }

    fn sample_cache() -> SecretCache {
        sample_fields().build().expect("sample cache")
    }

    fn encoded() -> Zeroizing<Vec<u8>> {
        sample_cache().encode().expect("encode sample cache")
    }

    fn offset_after_origin(payload: &[u8]) -> usize {
        let origin_len = usize::from(u16::from_le_bytes([payload[6], payload[7]]));
        8 + origin_len
    }

    fn offset_after_device(payload: &[u8]) -> usize {
        offset_after_origin(payload) + ID_LEN + ID_LEN + 2 + "device-cache".len()
    }

    fn generation_offsets(payload: &[u8]) -> [usize; 5] {
        let credential_offset = offset_after_device(payload) + ID_LEN + 1;
        [
            credential_offset,
            credential_offset + 8,
            credential_offset + 16,
            credential_offset + 24,
            credential_offset + 32,
        ]
    }

    fn refresh_len_offset(payload: &[u8]) -> usize {
        generation_offsets(payload)[4] + 8
    }

    #[test]
    fn roundtrip_preserves_metadata_and_secret_binding() {
        let cache = sample_cache();
        let encoded = cache.encode().unwrap();
        assert!(encoded.len() <= MAX_SECRET_CACHE_BYTES);
        let decoded = SecretCache::decode(&encoded).unwrap();
        assert_eq!(decoded.origin(), ORIGIN);
        assert_eq!(decoded.account_id(), [0x11; ID_LEN]);
        assert_eq!(decoded.vault_id(), [0x22; ID_LEN]);
        assert_eq!(decoded.device_id(), "device-cache");
        assert_eq!(decoded.session_id(), [0x33; ID_LEN]);
        assert_eq!(decoded.slot_type(), SlotType::Master);
        assert_eq!(decoded.credential_generation(), 3);
        assert_eq!(decoded.slot_generation(), 4);
        assert_eq!(decoded.key_version(), 2);
        assert_eq!(decoded.password_generation(), 3);
        assert_eq!(decoded.recovery_generation(), 1);
        assert_eq!(decoded.refresh_expires_at(), 1_700_000_000);
        assert_eq!(decoded.refresh_token(), REFRESH);
        assert_eq!(decoded.copy_dek().as_ref(), &DEK);
        assert_eq!(
            decoded.expected_key_slot(),
            KeySlotExpectation {
                vault_id: [0x22; ID_LEN],
                slot_type: SlotType::Master,
                credential_generation: 3,
                key_version: 2,
                slot_generation: 4,
            }
        );
    }

    #[test]
    fn debug_never_exposes_refresh_token_or_dek() {
        let rendered = format!("{:?}", sample_cache());
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains(REFRESH));
        assert!(!rendered.contains(&format!("{DEK:?}")));
        assert!(!rendered.contains(&format!("{:?}", DEK[0])));
    }

    #[test]
    fn version_magic_and_trailing_bytes_are_strict() {
        let mut payload = encoded();
        payload[4..6].copy_from_slice(&(SECRET_CACHE_VERSION + 1).to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));

        let mut payload = encoded();
        payload[0] ^= 0xff;
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));

        let mut payload = encoded();
        payload.push(0);
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));
    }

    #[test]
    fn truncation_and_malformed_lengths_are_rejected() {
        let payload = encoded();
        for cut in 0..payload.len() {
            assert!(
                SecretCache::decode(&payload[..cut]).is_err(),
                "truncated at {cut} must fail"
            );
        }

        let mut zero_origin = encoded();
        zero_origin[6..8].copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&zero_origin),
            Err(ClientError::InvalidCache(_))
        ));

        let mut huge_origin = encoded();
        huge_origin[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&huge_origin),
            Err(ClientError::InvalidCache(_))
        ));

        let mut zero_device = encoded();
        let device_len_offset = offset_after_origin(&zero_device) + ID_LEN + ID_LEN;
        zero_device[device_len_offset..device_len_offset + 2]
            .copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&zero_device),
            Err(ClientError::InvalidCache(_))
        ));

        let mut huge_device = encoded();
        let device_len_offset = offset_after_origin(&huge_device) + ID_LEN + ID_LEN;
        huge_device[device_len_offset..device_len_offset + 2]
            .copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&huge_device),
            Err(ClientError::InvalidCache(_))
        ));

        let mut zero_token = encoded();
        let token_len_offset = refresh_len_offset(&zero_token);
        zero_token[token_len_offset..token_len_offset + 2].copy_from_slice(&0u16.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&zero_token),
            Err(ClientError::InvalidCache(_))
        ));

        let mut huge_token = encoded();
        let token_len_offset = refresh_len_offset(&huge_token);
        huge_token[token_len_offset..token_len_offset + 2]
            .copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&huge_token),
            Err(ClientError::InvalidCache(_))
        ));

        let mut huge_payload = Zeroizing::new(vec![0u8; MAX_SECRET_CACHE_BYTES + 1]);
        huge_payload[..4].copy_from_slice(&CACHE_MAGIC);
        huge_payload[4..6].copy_from_slice(&SECRET_CACHE_VERSION.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&huge_payload),
            Err(ClientError::InvalidCache(_))
        ));
    }

    #[test]
    fn invalid_utf8_origin_device_and_refresh_token_are_rejected() {
        let mut payload = encoded();
        payload[8] = 0xff;
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));

        let mut payload = encoded();
        let device_len_offset = offset_after_origin(&payload) + ID_LEN + ID_LEN;
        let device_start = device_len_offset + 2;
        payload[device_start] = 0xff;
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));

        let mut payload = encoded();
        let token_start = refresh_len_offset(&payload) + 2;
        payload[token_start] = 0xff;
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));

        let mut payload = encoded();
        let slot_type_offset = offset_after_device(&payload) + ID_LEN;
        payload[slot_type_offset] = 3;
        assert!(matches!(
            SecretCache::decode(&payload),
            Err(ClientError::InvalidCache(_))
        ));
    }

    #[test]
    fn generation_and_binding_rules_are_enforced() {
        for zero_index in 0..5 {
            let mut fields = sample_fields();
            match zero_index {
                0 => fields.credential_generation = 0,
                1 => fields.slot_generation = 0,
                2 => fields.key_version = 0,
                3 => fields.password_generation = 0,
                4 => fields.recovery_generation = 0,
                _ => unreachable!(),
            }
            assert!(
                fields.build().is_err(),
                "zero generation {zero_index} must fail"
            );
        }

        let mut overflow = sample_fields();
        overflow.credential_generation = i64::MAX as u64 + 1;
        assert!(overflow.build().is_err());

        let mut mismatch = sample_fields();
        mismatch.credential_generation = 9;
        assert!(mismatch.build().is_err());

        let mut recovery = sample_fields();
        recovery.slot_type = SlotType::Recovery;
        recovery.credential_generation = 7;
        recovery.recovery_generation = 1;
        assert!(recovery.build().is_err());
    }

    #[test]
    fn encoded_generation_tampering_is_rejected() {
        let payload = encoded();
        let offsets = generation_offsets(&payload);
        for (index, offset) in offsets.into_iter().enumerate() {
            let mut zero = payload.to_vec();
            zero[offset..offset + 8].copy_from_slice(&0u64.to_le_bytes());
            assert!(
                matches!(
                    SecretCache::decode(&zero),
                    Err(ClientError::InvalidCache(_))
                ),
                "zero generation field {index} must be rejected"
            );

            let mut overflow = payload.to_vec();
            overflow[offset..offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
            assert!(
                matches!(
                    SecretCache::decode(&overflow),
                    Err(ClientError::InvalidCache(_))
                ),
                "overflowing generation field {index} must be rejected"
            );
        }

        let mut mismatched = payload;
        let credential_offset = offsets[0];
        mismatched[credential_offset..credential_offset + 8]
            .copy_from_slice(&9u64.to_le_bytes());
        assert!(matches!(
            SecretCache::decode(&mismatched),
            Err(ClientError::InvalidCache(_))
        ));
    }

    #[test]
    fn invalid_origin_device_and_token_fields_are_rejected() {
        for origin in [
            "",
            "example.com",
            "https://example.com/path",
            "https://example.com?x=1",
            "http://example.com",
            "https://example.com:0",
        ] {
            let mut fields = sample_fields();
            fields.origin = origin.to_owned();
            assert!(fields.build().is_err(), "{origin}");
        }
        for origin in ["http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080"] {
            let mut fields = sample_fields();
            fields.origin = origin.to_owned();
            assert!(fields.build().is_ok(), "{origin}");
        }
        let mut fields = sample_fields();
        fields.origin = format!("https://{}", "a".repeat(MAX_ORIGIN_BYTES));
        assert!(fields.build().is_err());

        for device in ["", "bad device", "设备"] {
            let mut fields = sample_fields();
            fields.device_id = device.to_owned();
            assert!(fields.build().is_err(), "{device}");
        }
        let mut fields = sample_fields();
        fields.device_id = "a".repeat(MAX_DEVICE_ID_BYTES + 1);
        assert!(fields.build().is_err());

        for token in ["", "has space", "tab\tchar"] {
            let mut fields = sample_fields();
            fields.refresh_token = Zeroizing::new(token.to_owned());
            assert!(fields.build().is_err(), "{token}");
        }
        let mut fields = sample_fields();
        fields.refresh_token = Zeroizing::new("a".repeat(MAX_REFRESH_TOKEN_BYTES + 1));
        assert!(fields.build().is_err());
    }

    #[test]
    fn expected_binding_and_key_comparison_match_unlocked_keys() {
        let vault_id = [0x22; ID_LEN];
        let master_export = [0x61; 64];
        let recovery_export = [0x62; 64];
        let summary = VaultSummary {
            vault_id,
            state: VaultState::Active,
            current_revision: 1,
            min_retained_revision: 0,
            restore_epoch: [0x44; ID_LEN],
            key_version: 2,
            password_generation: 3,
            recovery_generation: 1,
        };
        let key_slots = KeySlotsResponse {
            vault_id,
            key_version: 2,
            slots: vec![
                KeySlot::seal_dek(
                    &master_export,
                    vault_id,
                    SlotType::Master,
                    3,
                    2,
                    4,
                    &DEK,
                )
                .unwrap(),
                KeySlot::seal_dek(
                    &recovery_export,
                    vault_id,
                    SlotType::Recovery,
                    1,
                    2,
                    2,
                    &DEK,
                )
                .unwrap(),
            ],
        };
        let keys =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &master_export).unwrap();
        let cache = sample_cache();
        assert!(cache.matches_vault_keys(&keys));
        assert_eq!(cache.expected_key_slot(), keys.expected_key_slot());
        assert_eq!(cache.copy_dek().as_ref(), keys.copy_dek().as_ref());

        let mut changed = sample_fields();
        changed.slot_generation = 5;
        assert!(!changed.build().unwrap().matches_vault_keys(&keys));

        let mut recovery = sample_fields();
        recovery.slot_type = SlotType::Recovery;
        recovery.credential_generation = 1;
        recovery.recovery_generation = 1;
        assert!(!recovery.build().unwrap().matches_vault_keys(&keys));
    }

    #[test]
    fn memory_store_roundtrip_and_redaction() {
        let store = MemorySecretStore::new();
        assert!(store.load().unwrap().is_none());
        store.store(b"secret-cache-payload").unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().as_slice(),
            b"secret-cache-payload"
        );
        store.store(b"replacement").unwrap();
        assert_eq!(store.load().unwrap().unwrap().as_slice(), b"replacement");
        let rendered = format!("{store:?}");
        assert!(rendered.contains("loaded: true"));
        assert!(!rendered.contains("replacement"));
        store.clear().unwrap();
        assert!(store.load().unwrap().is_none());
        assert!(format!("{store:?}").contains("loaded: false"));

        let boxed: Box<dyn SecretStore> = Box::new(MemorySecretStore::new());
        boxed.store(b"trait-object").unwrap();
        assert_eq!(boxed.load().unwrap().unwrap().as_slice(), b"trait-object");
        boxed.clear().unwrap();
    }

    #[test]
    fn store_errors_never_contain_payload_text() {
        for error in [
            SecretStoreError::Unavailable,
            SecretStoreError::AccessDenied,
            SecretStoreError::Io,
            SecretStoreError::Corrupt,
            SecretStoreError::Other("fixed reason"),
        ] {
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("secret-cache-payload"));
            assert!(!rendered.is_empty());
        }
    }
}
