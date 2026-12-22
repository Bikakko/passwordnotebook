//! Typed remote API client and secret-bearing response wrappers.
//!
//! Every method maps to an existing route in `server/src/http.rs` and uses
//! the exact token type required by that route. Secret-bearing values are
//! wrapped without `Clone` and with redacted `Debug` so tokens/tickets are
//! zeroized on drop and never printed through diagnostics.

use std::fmt;

use pnb_protocol::ID_LEN;
use pnb_protocol::api::{
    BatchWriteRequest, BatchWriteResponse, DeleteAccountRequest, DeltaResponse, DevicesResponse,
    EmptyResponse, KeySlotsResponse, LoginFinishRequest, LoginFinishResponse, LoginStartRequest,
    LoginStartResponse, PublicProtocolParams, PutRecordRequest, PutRecordResponse,
    ReauthFinishRequest, ReauthFinishResponse, ReauthStartRequest, ReauthStartResponse,
    RefreshRequest, RefreshResponse, RegisterFinishRequest, RegisterStartRequest,
    RegisterStartResponse, RotateFinishRequest, RotateFinishResponse, RotateStartRequest,
    RotateStartResponse, SetupFinishRequest, SetupFinishResponse, SetupStatusResponse,
    SnapshotResponse, VaultSummary, WsTicketRequest, WsTicketResponse, decode_id_hex,
    encode_id_hex,
};
use pnb_protocol::envelope::EncryptedRecord;
use pnb_protocol::keyslot::SlotType;
use zeroize::{Zeroize, Zeroizing};

use crate::error::ClientError;
use crate::transport::{
    DataQuery, HttpTransport, Method, RemoteEndpoint, RequestOptions, RetryMode, TransportConfig,
};
use crate::validate_public_protocol_params;
use crate::write::{
    ExpectedRecord, WriteOutcome, classify_batch_response, classify_put_response,
    encode_batch_request, encode_put_request,
};
use crate::ws::WsClient;

const REDACTED: &str = "<redacted>";

/// Zeroizing secret string with redacted Debug output and no Clone.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn zeroize_in_place(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretString").field(&REDACTED).finish()
    }
}

/// Login result with access/refresh tokens zeroized and redacted from Debug.
pub struct LoginSession {
    account_id: [u8; ID_LEN],
    session_id: [u8; ID_LEN],
    device_id: String,
    access_token: SecretString,
    refresh_token: SecretString,
    access_expires_at: u64,
    refresh_expires_at: u64,
}

/// Alias for callers that name the token pair explicitly.
pub type LoginTokens = LoginSession;

impl LoginSession {
    fn from_response(response: LoginFinishResponse) -> Self {
        Self {
            account_id: response.account_id,
            session_id: response.session_id,
            device_id: response.device_id,
            access_token: SecretString::new(response.access_token),
            refresh_token: SecretString::new(response.refresh_token),
            access_expires_at: response.access_expires_at,
            refresh_expires_at: response.refresh_expires_at,
        }
    }

    #[must_use]
    pub fn account_id(&self) -> [u8; ID_LEN] {
        self.account_id
    }

    #[must_use]
    pub fn session_id(&self) -> [u8; ID_LEN] {
        self.session_id
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[must_use]
    pub fn access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    #[must_use]
    pub fn refresh_token(&self) -> &str {
        self.refresh_token.expose_secret()
    }

    #[must_use]
    pub fn access_token_secret(&self) -> &SecretString {
        &self.access_token
    }

    #[must_use]
    pub fn refresh_token_secret(&self) -> &SecretString {
        &self.refresh_token
    }

    #[must_use]
    pub fn access_expires_at(&self) -> u64 {
        self.access_expires_at
    }

    #[must_use]
    pub fn refresh_expires_at(&self) -> u64 {
        self.refresh_expires_at
    }

    /// Moves the access and refresh tokens out without copying.
    #[must_use]
    pub fn into_tokens(self) -> (SecretString, SecretString) {
        (self.access_token, self.refresh_token)
    }

    /// Builds a session from cached non-secret identity fields and freshly
    /// refreshed tokens. Secret fields stay private and zeroizing.
    pub(crate) fn from_cached_identity(
        account_id: [u8; ID_LEN],
        session_id: [u8; ID_LEN],
        device_id: String,
        tokens: RefreshTokens,
    ) -> Self {
        let RefreshTokens {
            access_token,
            refresh_token,
            access_expires_at,
            refresh_expires_at,
        } = tokens;
        Self {
            account_id,
            session_id,
            device_id,
            access_token,
            refresh_token,
            access_expires_at,
            refresh_expires_at,
        }
    }

    /// Replaces the token pair after a refresh. The previous `SecretString`
    /// values are explicitly zeroized before being dropped.
    pub(crate) fn replace_tokens(&mut self, tokens: RefreshTokens) {
        let RefreshTokens {
            access_token,
            refresh_token,
            access_expires_at,
            refresh_expires_at,
        } = tokens;
        let mut old_access = std::mem::replace(&mut self.access_token, access_token);
        let mut old_refresh = std::mem::replace(&mut self.refresh_token, refresh_token);
        old_access.zeroize_in_place();
        old_refresh.zeroize_in_place();
        drop(old_access);
        drop(old_refresh);
        self.access_expires_at = access_expires_at;
        self.refresh_expires_at = refresh_expires_at;
    }
}

impl fmt::Debug for LoginSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginSession")
            .field("account_id", &self.account_id)
            .field("session_id", &self.session_id)
            .field("device_id", &self.device_id)
            .field("access_token", &REDACTED)
            .field("refresh_token", &REDACTED)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

/// Refreshed access/refresh token pair.
pub struct RefreshTokens {
    access_token: SecretString,
    refresh_token: SecretString,
    access_expires_at: u64,
    refresh_expires_at: u64,
}

impl RefreshTokens {
    fn from_response(response: RefreshResponse) -> Self {
        Self {
            access_token: SecretString::new(response.access_token),
            refresh_token: SecretString::new(response.refresh_token),
            access_expires_at: response.access_expires_at,
            refresh_expires_at: response.refresh_expires_at,
        }
    }

    #[must_use]
    pub fn access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    #[must_use]
    pub fn refresh_token(&self) -> &str {
        self.refresh_token.expose_secret()
    }

    #[must_use]
    pub fn access_token_secret(&self) -> &SecretString {
        &self.access_token
    }

    #[must_use]
    pub fn refresh_token_secret(&self) -> &SecretString {
        &self.refresh_token
    }

    #[must_use]
    pub fn access_expires_at(&self) -> u64 {
        self.access_expires_at
    }

    #[must_use]
    pub fn refresh_expires_at(&self) -> u64 {
        self.refresh_expires_at
    }

    #[must_use]
    pub fn into_tokens(self) -> (SecretString, SecretString) {
        (self.access_token, self.refresh_token)
    }
}

impl fmt::Debug for RefreshTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokens")
            .field("access_token", &REDACTED)
            .field("refresh_token", &REDACTED)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

/// Initial or continued `register/start` response.
pub struct SetupStart {
    setup_id: String,
    setup_token: Option<SecretString>,
    message: Vec<u8>,
}

impl SetupStart {
    fn from_response(response: RegisterStartResponse) -> Self {
        Self {
            setup_id: response.setup_id,
            setup_token: response.setup_token.map(SecretString::new),
            message: response.message,
        }
    }

    #[must_use]
    pub fn setup_id(&self) -> &str {
        &self.setup_id
    }

    #[must_use]
    pub fn setup_token(&self) -> Option<&str> {
        self.setup_token.as_ref().map(SecretString::expose_secret)
    }

    #[must_use]
    pub fn setup_token_secret(&self) -> Option<&SecretString> {
        self.setup_token.as_ref()
    }

    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Moves the setup identifier, optional setup token and OPAQUE message out
    /// without copying any bytes.
    #[must_use]
    pub fn into_parts(self) -> (String, Option<SecretString>, Vec<u8>) {
        (self.setup_id, self.setup_token, self.message)
    }
}

impl fmt::Debug for SetupStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = self.setup_token.as_ref().map(|_| REDACTED);
        f.debug_struct("SetupStart")
            .field("setup_id", &self.setup_id)
            .field("setup_token", &token)
            .field("message_bytes", &self.message.len())
            .finish()
    }
}

/// Result of `setup/finish` with the optional migration maintenance token.
pub struct SetupFinish {
    vault: VaultSummary,
    maintenance_token: Option<SecretString>,
    maintenance_expires_at: Option<u64>,
}

impl SetupFinish {
    fn from_response(response: SetupFinishResponse) -> Self {
        Self {
            vault: response.vault,
            maintenance_token: response.maintenance_token.map(SecretString::new),
            maintenance_expires_at: response.maintenance_expires_at,
        }
    }

    #[must_use]
    pub fn vault(&self) -> &VaultSummary {
        &self.vault
    }

    #[must_use]
    pub fn maintenance_token(&self) -> Option<&str> {
        self.maintenance_token
            .as_ref()
            .map(SecretString::expose_secret)
    }

    #[must_use]
    pub fn maintenance_token_secret(&self) -> Option<&SecretString> {
        self.maintenance_token.as_ref()
    }

    #[must_use]
    pub fn maintenance_expires_at(&self) -> Option<u64> {
        self.maintenance_expires_at
    }
}

impl fmt::Debug for SetupFinish {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupFinish")
            .field("vault", &self.vault)
            .field(
                "maintenance_token",
                &self.maintenance_token.as_ref().map(|_| REDACTED),
            )
            .field("maintenance_expires_at", &self.maintenance_expires_at)
            .finish()
    }
}

/// Re-authentication result with the short-lived maintenance token.
pub struct ReauthResult {
    maintenance_token: SecretString,
    expires_at: u64,
}

impl ReauthResult {
    fn from_response(response: ReauthFinishResponse) -> Self {
        Self {
            maintenance_token: SecretString::new(response.maintenance_token),
            expires_at: response.expires_at,
        }
    }

    #[must_use]
    pub fn maintenance_token(&self) -> &str {
        self.maintenance_token.expose_secret()
    }

    #[must_use]
    pub fn maintenance_token_secret(&self) -> &SecretString {
        &self.maintenance_token
    }

    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl fmt::Debug for ReauthResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReauthResult")
            .field("maintenance_token", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// One-time WebSocket ticket.
pub struct WsTicket {
    ticket: SecretString,
    expires_at: u64,
}

impl WsTicket {
    fn from_response(response: WsTicketResponse) -> Self {
        Self {
            ticket: SecretString::new(response.ticket),
            expires_at: response.expires_at,
        }
    }

    #[must_use]
    pub fn ticket(&self) -> &str {
        self.ticket.expose_secret()
    }

    #[must_use]
    pub fn ticket_secret(&self) -> &SecretString {
        &self.ticket
    }

    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl fmt::Debug for WsTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsTicket")
            .field("ticket", &REDACTED)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Typed remote API client.
#[derive(Clone, Debug)]
pub struct RemoteClient {
    transport: HttpTransport,
}

impl RemoteClient {
    pub fn new(endpoint: RemoteEndpoint, config: TransportConfig) -> Result<Self, ClientError> {
        Ok(Self {
            transport: HttpTransport::new(endpoint, config)?,
        })
    }

    pub fn from_url(base_url: &str, config: TransportConfig) -> Result<Self, ClientError> {
        Ok(Self {
            transport: HttpTransport::from_url(base_url, config)?,
        })
    }

    #[must_use]
    pub fn transport(&self) -> &HttpTransport {
        &self.transport
    }

    #[must_use]
    pub fn endpoint(&self) -> &RemoteEndpoint {
        self.transport.endpoint()
    }

    #[must_use]
    pub fn config(&self) -> &TransportConfig {
        self.transport.config()
    }

    /// `GET /v1/protocol/params`, validated against this client's baseline.
    pub async fn protocol_params(&self) -> Result<PublicProtocolParams, ClientError> {
        let params: PublicProtocolParams = self
            .transport
            .send_no_body(
                Method::GET,
                "/v1/protocol/params",
                RequestOptions::new(),
            )
            .await?;
        validate_public_protocol_params(&params).map_err(ClientError::Protocol)?;
        Ok(params)
    }

    /// `POST /v1/auth/opaque/register/start`.
    ///
    /// The initial call must pass neither `setup_id` nor a token (the request
    /// is anonymous). Subsequent calls for the same setup pass both.
    pub async fn register_start(
        &self,
        request: &RegisterStartRequest,
        setup_token: Option<&str>,
    ) -> Result<SetupStart, ClientError> {
        match (request.setup_id.as_deref(), setup_token) {
            (Some(_), None) => {
                return Err(ClientError::InvalidInput(
                    "setup token is required when setup_id is present",
                ));
            }
            (None, Some(_)) => {
                return Err(ClientError::InvalidInput(
                    "setup token must be omitted for the initial registration",
                ));
            }
            _ => {}
        }
        let mut options = RequestOptions::new().retry_mode(RetryMode::Never);
        if let Some(token) = setup_token {
            options = options.bearer(token);
        }
        let response: RegisterStartResponse = self
            .transport
            .send_json(
                Method::POST,
                "/v1/auth/opaque/register/start",
                options,
                request,
            )
            .await?;
        Ok(SetupStart::from_response(response))
    }

    /// `POST /v1/auth/opaque/register/finish` (Bearer setup token).
    pub async fn register_finish(
        &self,
        request: &RegisterFinishRequest,
        setup_token: &str,
    ) -> Result<(), ClientError> {
        let options = RequestOptions::new()
            .bearer(setup_token)
            .retry_mode(RetryMode::Never);
        let _: EmptyResponse = self
            .transport
            .send_json(
                Method::POST,
                "/v1/auth/opaque/register/finish",
                options,
                request,
            )
            .await?;
        Ok(())
    }

    /// `GET /v1/setup/{operation_id}` (Bearer setup token).
    pub async fn setup_status(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ClientError> {
        validate_hex_id(setup_id)?;
        let path = format!("/v1/setup/{setup_id}");
        self.transport
            .send_no_body(Method::GET, &path, RequestOptions::new().bearer(setup_token))
            .await
    }

    /// `POST /v1/setup/{operation_id}/finish` (Bearer setup token).
    pub async fn setup_finish(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: &SetupFinishRequest,
    ) -> Result<SetupFinish, ClientError> {
        validate_hex_id(setup_id)?;
        let path = format!("/v1/setup/{setup_id}/finish");
        let options = RequestOptions::new()
            .bearer(setup_token)
            .retry_mode(RetryMode::Never);
        let response: SetupFinishResponse = self
            .transport
            .send_json(Method::POST, &path, options, request)
            .await?;
        Ok(SetupFinish::from_response(response))
    }

    /// `POST /v1/setup/{operation_id}/abort` (Bearer setup token).
    pub async fn setup_abort(&self, setup_id: &str, setup_token: &str) -> Result<(), ClientError> {
        validate_hex_id(setup_id)?;
        let path = format!("/v1/setup/{setup_id}/abort");
        let options = RequestOptions::new()
            .bearer(setup_token)
            .retry_mode(RetryMode::Never);
        let _: EmptyResponse = self
            .transport
            .send_no_body(Method::POST, &path, options)
            .await?;
        Ok(())
    }

    /// `POST /v1/auth/opaque/login/start` (anonymous).
    pub async fn login_start(
        &self,
        request: &LoginStartRequest,
    ) -> Result<LoginStartResponse, ClientError> {
        self.transport
            .send_json(
                Method::POST,
                "/v1/auth/opaque/login/start",
                RequestOptions::new().retry_mode(RetryMode::Never),
                request,
            )
            .await
    }

    /// `POST /v1/auth/opaque/login/finish` (anonymous).
    pub async fn login_finish(
        &self,
        request: &LoginFinishRequest,
    ) -> Result<LoginSession, ClientError> {
        let response: LoginFinishResponse = self
            .transport
            .send_json(
                Method::POST,
                "/v1/auth/opaque/login/finish",
                RequestOptions::new().retry_mode(RetryMode::Never),
                request,
            )
            .await?;
        Ok(LoginSession::from_response(response))
    }

    /// `POST /v1/auth/refresh` (refresh token in the JSON body).
    pub async fn refresh(&self, request: &RefreshRequest) -> Result<RefreshTokens, ClientError> {
        let response: RefreshResponse = self
            .transport
            .send_json(
                Method::POST,
                "/v1/auth/refresh",
                RequestOptions::new().retry_mode(RetryMode::Never),
                request,
            )
            .await?;
        Ok(RefreshTokens::from_response(response))
    }

    /// `POST /v1/auth/logout` (Bearer access token).
    pub async fn logout(&self, access_token: &str) -> Result<(), ClientError> {
        let options = RequestOptions::new()
            .bearer(access_token)
            .retry_mode(RetryMode::Never);
        let _: EmptyResponse = self
            .transport
            .send_no_body(Method::POST, "/v1/auth/logout", options)
            .await?;
        Ok(())
    }

    /// `DELETE /v1/account` (Bearer access token + `X-Maintenance-Token`).
    pub async fn delete_account(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: &DeleteAccountRequest,
    ) -> Result<(), ClientError> {
        let options = RequestOptions::new()
            .bearer(access_token)
            .maintenance(maintenance_token)
            .retry_mode(RetryMode::Never);
        let _: EmptyResponse = self
            .transport
            .send_json(Method::DELETE, "/v1/account", options, request)
            .await?;
        Ok(())
    }

    /// `POST /v1/auth/reauth/start` (Bearer access token).
    pub async fn reauth_start(
        &self,
        access_token: &str,
        request: &ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ClientError> {
        let options = RequestOptions::new()
            .bearer(access_token)
            .retry_mode(RetryMode::Never);
        self.transport
            .send_json(Method::POST, "/v1/auth/reauth/start", options, request)
            .await
    }

    /// `POST /v1/auth/reauth/finish` (Bearer access token).
    pub async fn reauth_finish(
        &self,
        access_token: &str,
        request: &ReauthFinishRequest,
    ) -> Result<ReauthResult, ClientError> {
        let options = RequestOptions::new()
            .bearer(access_token)
            .retry_mode(RetryMode::Never);
        let response: ReauthFinishResponse = self
            .transport
            .send_json(Method::POST, "/v1/auth/reauth/finish", options, request)
            .await?;
        Ok(ReauthResult::from_response(response))
    }

    /// `POST /v1/auth/opaque/credentials/{slot_type}/rotate/start`
    /// (Bearer access token + `X-Maintenance-Token`).
    pub async fn rotate_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: &RotateStartRequest,
    ) -> Result<RotateStartResponse, ClientError> {
        let path = format!(
            "/v1/auth/opaque/credentials/{}/rotate/start",
            slot_type_segment(slot_type)
        );
        let options = RequestOptions::new()
            .bearer(access_token)
            .maintenance(maintenance_token)
            .retry_mode(RetryMode::Never);
        self.transport
            .send_json(Method::POST, &path, options, request)
            .await
    }

    /// `POST /v1/auth/opaque/credentials/{slot_type}/rotate/finish`
    /// (Bearer access token + `X-Maintenance-Token`).
    pub async fn rotate_finish(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: &RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ClientError> {
        let path = format!(
            "/v1/auth/opaque/credentials/{}/rotate/finish",
            slot_type_segment(slot_type)
        );
        let options = RequestOptions::new()
            .bearer(access_token)
            .maintenance(maintenance_token)
            .retry_mode(RetryMode::Never);
        self.transport
            .send_json(Method::POST, &path, options, request)
            .await
    }

    /// `GET /v1/auth/opaque/credentials/{slot_type}/rotate/{rotation_id}`
    /// (Bearer access token).
    pub async fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; ID_LEN],
    ) -> Result<RotateFinishResponse, ClientError> {
        let path = format!(
            "/v1/auth/opaque/credentials/{}/rotate/{}",
            slot_type_segment(slot_type),
            encode_id_hex(&rotation_id)
        );
        self.transport
            .send_no_body(Method::GET, &path, RequestOptions::new().bearer(access_token))
            .await
    }

    /// `GET /v1/devices` (Bearer access token).
    pub async fn list_devices(&self, access_token: &str) -> Result<DevicesResponse, ClientError> {
        self.transport
            .send_no_body(
                Method::GET,
                "/v1/devices",
                RequestOptions::new().bearer(access_token),
            )
            .await
    }

    /// `DELETE /v1/devices/{session_id}` (Bearer access token).
    pub async fn delete_device(
        &self,
        access_token: &str,
        session_id: [u8; ID_LEN],
    ) -> Result<(), ClientError> {
        let path = format!("/v1/devices/{}", encode_id_hex(&session_id));
        let options = RequestOptions::new()
            .bearer(access_token)
            .retry_mode(RetryMode::Never);
        let _: EmptyResponse = self
            .transport
            .send_no_body(Method::DELETE, &path, options)
            .await?;
        Ok(())
    }

    /// `GET /v1/vault` (Bearer access token).
    pub async fn get_current_vault(&self, access_token: &str) -> Result<VaultSummary, ClientError> {
        self.transport
            .send_no_body(
                Method::GET,
                "/v1/vault",
                RequestOptions::new().bearer(access_token),
            )
            .await
    }

    /// `GET /v1/vault/{vault_id}` (Bearer access token).
    pub async fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
    ) -> Result<VaultSummary, ClientError> {
        let path = format!("/v1/vault/{}", encode_id_hex(&vault_id));
        self.transport
            .send_no_body(Method::GET, &path, RequestOptions::new().bearer(access_token))
            .await
    }

    /// `GET /v1/vault/{vault_id}/key-slots` (Bearer access token).
    pub async fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
    ) -> Result<KeySlotsResponse, ClientError> {
        let path = format!("/v1/vault/{}/key-slots", encode_id_hex(&vault_id));
        self.transport
            .send_no_body(Method::GET, &path, RequestOptions::new().bearer(access_token))
            .await
    }

    /// `GET /v1/vault/{vault_id}/records/{record_id}` (Bearer access token,
    /// safe GET retry).
    pub async fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
        record_id: [u8; ID_LEN],
    ) -> Result<EncryptedRecord, ClientError> {
        let path = format!(
            "/v1/vault/{}/records/{}",
            encode_id_hex(&vault_id),
            encode_id_hex(&record_id)
        );
        let record: EncryptedRecord = self
            .transport
            .send_no_body(
                Method::GET,
                &path,
                RequestOptions::new().bearer(access_token),
            )
            .await?;
        if record.vault_id != vault_id || record.record_id != record_id {
            return Err(ClientError::InvalidResponse(
                "record response does not match request",
            ));
        }
        Ok(record)
    }

    /// `GET /v1/vault/{vault_id}/records/snapshot` with the fixed typed query
    /// `snapshot_revision=<u64>[&after_record_id=<hex>&]limit=<u32>` (safe
    /// GET retry). The token stays in the `Authorization` header; `limit` must
    /// be positive.
    pub async fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
        snapshot_revision: u64,
        after_record_id: Option<[u8; ID_LEN]>,
        limit: u32,
    ) -> Result<SnapshotResponse, ClientError> {
        let path = format!(
            "/v1/vault/{}/records/snapshot",
            encode_id_hex(&vault_id)
        );
        let query = DataQuery::Snapshot {
            snapshot_revision,
            after_record_id,
            limit,
        };
        self.transport
            .send_get_data(
                &path,
                &query,
                RequestOptions::new().bearer(access_token),
            )
            .await
    }

    /// `GET /v1/vault/{vault_id}/records/delta` with the fixed typed query
    /// `since=<u64>&limit=<u32>` (safe GET retry). `limit` must be positive.
    pub async fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
        since: u64,
        limit: u32,
    ) -> Result<DeltaResponse, ClientError> {
        let path = format!("/v1/vault/{}/records/delta", encode_id_hex(&vault_id));
        let query = DataQuery::Delta { since, limit };
        self.transport
            .send_get_data(
                &path,
                &query,
                RequestOptions::new().bearer(access_token),
            )
            .await
    }

    /// `PUT /v1/vault/{vault_id}/records/{record_id}` with the locally
    /// validated, once-serialized body and `Idempotency-Key` equal to the hex
    /// `mutation_id`. Retryable transport failures reuse the exact same bytes
    /// and key; 409 `version_conflict`/`manifest_conflict` map to
    /// [`WriteOutcome::Conflict`] without automatic retry.
    pub async fn put_record(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
        request: &PutRecordRequest,
    ) -> Result<WriteOutcome<PutRecordResponse>, ClientError> {
        let (mutation_id, body) = encode_put_request(vault_id, request)?;
        let expected = ExpectedRecord {
            record_id: request.record.record_id,
            record_version: request.record.record_version,
        };
        let idempotency_key = encode_id_hex(&mutation_id);
        let path = format!(
            "/v1/vault/{}/records/{}",
            encode_id_hex(&vault_id),
            encode_id_hex(&request.record.record_id)
        );
        let options = RequestOptions::new()
            .bearer(access_token)
            .idempotency_key(&idempotency_key)
            .retry_mode(RetryMode::Idempotent);
        let result = self
            .transport
            .send_encoded_json::<PutRecordResponse>(
                Method::PUT,
                &path,
                options,
                body.as_slice(),
            )
            .await;
        classify_put_response(result, mutation_id, expected)
    }

    /// `POST /v1/vault/{vault_id}/batches` with the locally validated,
    /// once-serialized body and `Idempotency-Key` equal to the hex batch
    /// `mutation_id`. Retryable transport failures reuse the exact same bytes
    /// and key; 409 `version_conflict`/`manifest_conflict` map to
    /// [`WriteOutcome::Conflict`] without automatic retry.
    pub async fn write_batch(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
        request: &BatchWriteRequest,
    ) -> Result<WriteOutcome<BatchWriteResponse>, ClientError> {
        let (mutation_id, body) = encode_batch_request(vault_id, request)?;
        let expected: Vec<ExpectedRecord> = request
            .changes
            .iter()
            .map(|change| ExpectedRecord {
                record_id: change.record_id,
                record_version: change.record.record_version,
            })
            .collect();
        let idempotency_key = encode_id_hex(&mutation_id);
        let path = format!("/v1/vault/{}/batches", encode_id_hex(&vault_id));
        let options = RequestOptions::new()
            .bearer(access_token)
            .idempotency_key(&idempotency_key)
            .retry_mode(RetryMode::Idempotent);
        let result = self
            .transport
            .send_encoded_json::<BatchWriteResponse>(Method::POST, &path, options, body.as_slice())
            .await;
        classify_batch_response(result, mutation_id, &expected)
    }

    /// `POST /v1/vault/{vault_id}/ws-ticket` (Bearer access token, body `{}`).
    pub async fn ws_ticket(
        &self,
        access_token: &str,
        vault_id: [u8; ID_LEN],
    ) -> Result<WsTicket, ClientError> {
        let path = format!("/v1/vault/{}/ws-ticket", encode_id_hex(&vault_id));
        let options = RequestOptions::new()
            .bearer(access_token)
            .retry_mode(RetryMode::Never);
        let response: WsTicketResponse = self
            .transport
            .send_json(
                Method::POST,
                &path,
                options,
                &WsTicketRequest::default(),
            )
            .await?;
        Ok(WsTicket::from_response(response))
    }

    /// Opens the vault WebSocket using `ticket` only in the `Authorization`
    /// header. A rejected/consumed ticket requires a fresh `ws_ticket` call;
    /// this method never retries automatically.
    pub async fn connect_ws(
        &self,
        vault_id: [u8; ID_LEN],
        ticket: &str,
    ) -> Result<WsClient, ClientError> {
        self.transport.connect_ws(vault_id, ticket).await
    }
}

fn validate_hex_id(value: &str) -> Result<(), ClientError> {
    decode_id_hex(value).map(|_| ()).map_err(|_| {
        ClientError::InvalidInput("identifier must be 32 lowercase hex characters")
    })
}

fn slot_type_segment(slot_type: SlotType) -> &'static str {
    match slot_type {
        SlotType::Master => "master",
        SlotType::Recovery => "recovery",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_wrappers_redact_debug() {
        let session = LoginSession::from_response(LoginFinishResponse {
            account_id: [1; ID_LEN],
            session_id: [2; ID_LEN],
            device_id: "device-1".into(),
            access_token: "secret-access-token".into(),
            refresh_token: "secret-refresh-token".into(),
            access_expires_at: 10,
            refresh_expires_at: 20,
        });
        let rendered = format!("{session:?}");
        assert!(!rendered.contains("secret-access-token"));
        assert!(!rendered.contains("secret-refresh-token"));
        assert_eq!(session.access_token(), "secret-access-token");
        assert_eq!(session.refresh_token(), "secret-refresh-token");
        assert_eq!(session.device_id(), "device-1");
        assert_eq!(format!("{:?}", session.access_token_secret()), "SecretString(\"<redacted>\")");

        let refreshed = RefreshTokens::from_response(RefreshResponse {
            access_token: "new-access".into(),
            refresh_token: "new-refresh".into(),
            access_expires_at: 1,
            refresh_expires_at: 2,
        });
        let rendered = format!("{refreshed:?}");
        assert!(!rendered.contains("new-access"));
        assert!(!rendered.contains("new-refresh"));

        let start = SetupStart::from_response(RegisterStartResponse {
            setup_id: "setup-id".into(),
            setup_token: Some("secret-setup-token".into()),
            message: vec![9, 8, 7, 6],
        });
        let rendered = format!("{start:?}");
        assert!(!rendered.contains("secret-setup-token"));
        assert!(!rendered.contains("9, 8"));
        assert_eq!(start.setup_token(), Some("secret-setup-token"));

        let finish = SetupFinish::from_response(SetupFinishResponse {
            vault: VaultSummary {
                vault_id: [3; ID_LEN],
                state: pnb_protocol::api::VaultState::Active,
                current_revision: 1,
                min_retained_revision: 0,
                restore_epoch: [4; ID_LEN],
                key_version: 1,
                password_generation: 1,
                recovery_generation: 1,
            },
            maintenance_token: Some("secret-maintenance-token".into()),
            maintenance_expires_at: Some(99),
        });
        let rendered = format!("{finish:?}");
        assert!(!rendered.contains("secret-maintenance-token"));
        assert_eq!(finish.maintenance_token(), Some("secret-maintenance-token"));

        let reauth = ReauthResult::from_response(ReauthFinishResponse {
            maintenance_token: "secret-reauth-token".into(),
            expires_at: 77,
        });
        assert!(!format!("{reauth:?}").contains("secret-reauth-token"));

        let ticket = WsTicket::from_response(WsTicketResponse {
            ticket: "secret-ws-ticket".into(),
            expires_at: 55,
        });
        assert!(!format!("{ticket:?}").contains("secret-ws-ticket"));
        assert_eq!(ticket.ticket(), "secret-ws-ticket");
    }

    #[test]
    fn cached_identity_and_token_replacement_zeroize_old_tokens() {
        let mut session = LoginSession::from_response(LoginFinishResponse {
            account_id: [1; ID_LEN],
            session_id: [2; ID_LEN],
            device_id: "device-old".into(),
            access_token: "old-access-token".into(),
            refresh_token: "old-refresh-token".into(),
            access_expires_at: 10,
            refresh_expires_at: 20,
        });
        session.replace_tokens(RefreshTokens::from_response(RefreshResponse {
            access_token: "new-access-token".into(),
            refresh_token: "new-refresh-token".into(),
            access_expires_at: 30,
            refresh_expires_at: 40,
        }));
        assert_eq!(session.access_token(), "new-access-token");
        assert_eq!(session.refresh_token(), "new-refresh-token");
        assert_eq!(session.access_expires_at(), 30);
        assert_eq!(session.refresh_expires_at(), 40);
        let rendered = format!("{session:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("old-access-token"));
        assert!(!rendered.contains("old-refresh-token"));
        assert!(!rendered.contains("new-access-token"));
        assert!(!rendered.contains("new-refresh-token"));

        let reconstructed = LoginSession::from_cached_identity(
            [3; ID_LEN],
            [4; ID_LEN],
            "device-cached".into(),
            RefreshTokens::from_response(RefreshResponse {
                access_token: "cached-access".into(),
                refresh_token: "cached-refresh".into(),
                access_expires_at: 50,
                refresh_expires_at: 60,
            }),
        );
        assert_eq!(reconstructed.account_id(), [3; ID_LEN]);
        assert_eq!(reconstructed.session_id(), [4; ID_LEN]);
        assert_eq!(reconstructed.device_id(), "device-cached");
        assert_eq!(reconstructed.access_token(), "cached-access");
        assert_eq!(reconstructed.refresh_token(), "cached-refresh");
        assert_eq!(reconstructed.refresh_expires_at(), 60);
        assert!(!format!("{reconstructed:?}").contains("cached-refresh"));

        let mut secret = SecretString::new("temporary-secret".into());
        assert!(!secret.0.is_empty());
        secret.zeroize_in_place();
        assert!(secret.0.is_empty());
    }

    #[test]
    fn slot_type_paths_are_fixed() {
        assert_eq!(slot_type_segment(SlotType::Master), "master");
        assert_eq!(slot_type_segment(SlotType::Recovery), "recovery");
        assert!(validate_hex_id(&encode_id_hex(&[0xab; ID_LEN])).is_ok());
        assert!(validate_hex_id("not-hex").is_err());
        assert!(validate_hex_id(&"A".repeat(32)).is_err());
    }
}
