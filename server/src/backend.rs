//! Backend abstraction shared by the in-memory and PostgreSQL server cores.

use std::sync::Arc;

use async_trait::async_trait;
use pnb_protocol::api::*;
use pnb_protocol::envelope::EncryptedRecord;
use pnb_protocol::keyslot::{KeySlot, SlotType};
use tokio::sync::Mutex;

use crate::core::{
    PendingWsClose, PendingWsCloseTarget, ServerCore, StoredHttpResponse, WsTicketContext,
};
use crate::error::ServerError;
use crate::notify::NotificationHub;

#[async_trait]
pub trait ServerBackend: Send + Sync {
    fn max_body_bytes(&self) -> usize;
    fn public_protocol_params(&self) -> PublicProtocolParams;

    async fn shutdown(&self) {}

    fn notification_hub(&self) -> Arc<NotificationHub>;

    async fn issue_ws_ticket(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError>;

    async fn consume_ws_ticket(
        &self,
        ticket: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketContext, ServerError>;

    async fn log_http_request(
        &self,
        request_id: &str,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        access_token: Option<&str>,
    );

    async fn register_start(
        &self,
        username: &str,
        slot_type: SlotType,
        setup_id: Option<&str>,
        setup_token: Option<&str>,
        request: &[u8],
    ) -> Result<RegisterStartResponse, ServerError>;

    async fn register_finish(
        &self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload: &[u8],
    ) -> Result<(), ServerError>;

    async fn setup_status(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError>;

    async fn setup_finish(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError>;

    async fn abort_setup(&self, setup_id: &str, setup_token: &str) -> Result<(), ServerError>;

    async fn login_start(
        &self,
        username: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<LoginStartResponse, ServerError>;

    async fn login_finish_with_device(
        &self,
        login_id: &str,
        finalization: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError>;

    async fn refresh(&self, refresh_token: &str) -> Result<RefreshResponse, ServerError>;

    async fn logout(&self, access_token: &str) -> Result<(), ServerError>;

    async fn delete_account(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError>;

    async fn reauth_start(
        &self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError>;

    async fn reauth_finish(
        &self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError>;

    async fn rotate_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<RotateStartResponse, ServerError>;

    async fn rotate_finish(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError>;

    async fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError>;

    async fn list_devices(&self, access_token: &str) -> Result<DevicesResponse, ServerError>;

    async fn delete_device(
        &self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError>;

    async fn get_current_vault(&self, access_token: &str) -> Result<VaultSummary, ServerError>;

    async fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError>;

    async fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError>;

    async fn get_key_slot(
        &self,
        access_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError>;

    async fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError>;

    async fn put_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError>;

    async fn write_batch(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError>;

    async fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError>;

    async fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError>;

    async fn migration_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError>;

    async fn migration_status(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError>;

    async fn migration_heartbeat(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError>;

    async fn migration_takeover(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError>;

    async fn migration_upload_chunk(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
        sequence: u64,
        raw_body: &[u8],
    ) -> Result<MigrationChunkResponse, ServerError>;

    async fn migration_activate(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError>;

    async fn migration_abort(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError>;
}

pub struct MemoryBackend {
    core: Mutex<ServerCore>,
    max_body_bytes: usize,
    public_params: PublicProtocolParams,
    hub: Arc<NotificationHub>,
}

impl MemoryBackend {
    #[must_use]
    pub fn new(core: ServerCore) -> Self {
        Self::with_hub(core, Arc::new(NotificationHub::new()))
    }

    #[must_use]
    pub fn with_hub(core: ServerCore, hub: Arc<NotificationHub>) -> Self {
        let max_body_bytes = core.config().max_batch_body_bytes;
        let public_params = core.public_protocol_params();
        Self {
            core: Mutex::new(core),
            max_body_bytes,
            public_params,
            hub,
        }
    }

    #[must_use]
    pub fn notification_hub(&self) -> Arc<NotificationHub> {
        Arc::clone(&self.hub)
    }

    async fn mutate<T>(
        &self,
        operation: impl FnOnce(&mut ServerCore) -> Result<T, ServerError>,
    ) -> Result<T, ServerError> {
        let mut core = self.core.lock().await;
        let result = operation(&mut core);
        let events = core.take_pending_events();
        let closes = core.take_pending_ws_closes();
        drop(core);
        if result.is_ok() {
            for event in events {
                self.hub.publish(event);
            }
        }
        // Closes are queued only at a committed state transition inside the
        // core. Refresh-token reuse intentionally revokes the family and then
        // returns `Err(SessionRevoked)`, so closes must still be applied.
        for close in closes {
            self.apply_ws_close(close);
        }
        result
    }

    fn apply_ws_close(&self, close: PendingWsClose) {
        match close.target {
            PendingWsCloseTarget::Session(session_id) => {
                self.hub.close_session(session_id, close.reason);
            }
            PendingWsCloseTarget::Account(account_id) => {
                self.hub.close_account(account_id, close.reason);
            }
        }
    }
}

#[async_trait]
impl ServerBackend for MemoryBackend {
    fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    fn public_protocol_params(&self) -> PublicProtocolParams {
        self.public_params.clone()
    }

    fn notification_hub(&self) -> Arc<NotificationHub> {
        Arc::clone(&self.hub)
    }

    async fn shutdown(&self) {
        self.hub.close();
    }

    async fn issue_ws_ticket(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.issue_ws_ticket(access_token, vault_id)
    }

    async fn consume_ws_ticket(
        &self,
        ticket: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketContext, ServerError> {
        let mut core = self.core.lock().await;
        core.consume_ws_ticket(ticket, vault_id)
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
        let mut core = self.core.lock().await;
        core.log_http_request(
            request_id,
            method,
            path,
            status,
            latency_ms,
            access_token,
        );
    }

    async fn register_start(
        &self,
        username: &str,
        slot_type: SlotType,
        setup_id: Option<&str>,
        setup_token: Option<&str>,
        request: &[u8],
    ) -> Result<RegisterStartResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.register_start(username, slot_type, setup_id, setup_token, request)
    }

    async fn register_finish(
        &self,
        setup_id: &str,
        slot_type: SlotType,
        setup_token: &str,
        upload: &[u8],
    ) -> Result<(), ServerError> {
        let mut core = self.core.lock().await;
        core.register_finish(setup_id, slot_type, setup_token, upload)
    }

    async fn setup_status(
        &self,
        setup_id: &str,
        setup_token: &str,
    ) -> Result<SetupStatusResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.setup_status(setup_id, setup_token)
    }

    async fn setup_finish(
        &self,
        setup_id: &str,
        setup_token: &str,
        request: SetupFinishRequest,
    ) -> Result<SetupFinishResponse, ServerError> {
        self.mutate(|core| core.setup_finish(setup_id, setup_token, request))
            .await
    }

    async fn abort_setup(&self, setup_id: &str, setup_token: &str) -> Result<(), ServerError> {
        let mut core = self.core.lock().await;
        core.abort_setup(setup_id, setup_token)
    }

    async fn login_start(
        &self,
        username: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<LoginStartResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.login_start(username, slot_type, request)
    }

    async fn login_finish_with_device(
        &self,
        login_id: &str,
        finalization: &[u8],
        device_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<LoginFinishResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.login_finish_with_device(login_id, finalization, device_id, device_name)
    }

    async fn refresh(&self, refresh_token: &str) -> Result<RefreshResponse, ServerError> {
        self.mutate(|core| core.refresh(refresh_token)).await
    }

    async fn logout(&self, access_token: &str) -> Result<(), ServerError> {
        self.mutate(|core| core.logout(access_token)).await
    }

    async fn delete_account(
        &self,
        access_token: &str,
        maintenance_token: &str,
        request: DeleteAccountRequest,
    ) -> Result<EmptyResponse, ServerError> {
        self.mutate(|core| core.delete_account(access_token, maintenance_token, request))
            .await
    }

    async fn reauth_start(
        &self,
        access_token: &str,
        request: ReauthStartRequest,
    ) -> Result<ReauthStartResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.reauth_start(access_token, request)
    }

    async fn reauth_finish(
        &self,
        access_token: &str,
        request: ReauthFinishRequest,
    ) -> Result<ReauthFinishResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.reauth_finish(access_token, request)
    }

    async fn rotate_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: &[u8],
    ) -> Result<RotateStartResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.rotate_start(access_token, maintenance_token, slot_type, request)
    }

    async fn rotate_finish(
        &self,
        access_token: &str,
        maintenance_token: &str,
        slot_type: SlotType,
        request: RotateFinishRequest,
    ) -> Result<RotateFinishResponse, ServerError> {
        self.mutate(|core| {
            core.rotate_finish(access_token, maintenance_token, slot_type, request)
        })
        .await
    }

    async fn rotate_status(
        &self,
        access_token: &str,
        slot_type: SlotType,
        rotation_id: [u8; 16],
    ) -> Result<RotateFinishResponse, ServerError> {
        let core = self.core.lock().await;
        core.rotate_status(access_token, slot_type, rotation_id)
    }

    async fn list_devices(&self, access_token: &str) -> Result<DevicesResponse, ServerError> {
        let core = self.core.lock().await;
        core.list_devices(access_token)
    }

    async fn delete_device(
        &self,
        access_token: &str,
        session_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        self.mutate(|core| core.delete_device(access_token, session_id))
            .await
    }

    async fn get_current_vault(&self, access_token: &str) -> Result<VaultSummary, ServerError> {
        let core = self.core.lock().await;
        core.get_current_vault(access_token)
    }

    async fn get_vault(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<VaultSummary, ServerError> {
        let core = self.core.lock().await;
        core.get_vault(access_token, vault_id)
    }

    async fn get_key_slots(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<KeySlotsResponse, ServerError> {
        let core = self.core.lock().await;
        core.get_key_slots(access_token, vault_id)
    }

    async fn get_key_slot(
        &self,
        access_token: &str,
        slot_type: SlotType,
    ) -> Result<KeySlot, ServerError> {
        let core = self.core.lock().await;
        core.get_key_slot(access_token, slot_type)
    }

    async fn get_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
    ) -> Result<EncryptedRecord, ServerError> {
        let core = self.core.lock().await;
        core.get_record(access_token, vault_id, record_id)
    }

    async fn put_record(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        record_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        self.mutate(|core| {
            core.put_record(
                access_token,
                vault_id,
                record_id,
                idempotency_key,
                raw_body,
            )
        })
        .await
    }

    async fn write_batch(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        idempotency_key: &str,
        raw_body: &[u8],
    ) -> Result<StoredHttpResponse, ServerError> {
        self.mutate(|core| core.write_batch(access_token, vault_id, idempotency_key, raw_body))
            .await
    }

    async fn snapshot(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        snapshot_revision: u64,
        after_record_id: Option<[u8; 16]>,
        limit: Option<usize>,
    ) -> Result<SnapshotResponse, ServerError> {
        let core = self.core.lock().await;
        core.snapshot(access_token, vault_id, snapshot_revision, after_record_id, limit)
    }

    async fn delta(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
        since: u64,
        limit: Option<usize>,
    ) -> Result<DeltaResponse, ServerError> {
        let core = self.core.lock().await;
        core.delta(access_token, vault_id, since, limit)
    }

    async fn migration_start(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        request: MigrationStartRequest,
    ) -> Result<MigrationStartResponse, ServerError> {
        self.mutate(|core| core.migration_start(access_token, maintenance_token, vault_id, request))
            .await
    }

    async fn migration_status(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let core = self.core.lock().await;
        core.migration_status(access_token, maintenance_token, vault_id, operation_id)
    }

    async fn migration_heartbeat(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationHeartbeatResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.migration_heartbeat(access_token, maintenance_token, vault_id, operation_id)
    }

    async fn migration_takeover(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationStatusResponse, ServerError> {
        let mut core = self.core.lock().await;
        core.migration_takeover(access_token, maintenance_token, vault_id, operation_id)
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
        let mut core = self.core.lock().await;
        core.migration_upload_chunk(
            access_token,
            maintenance_token,
            vault_id,
            operation_id,
            sequence,
            raw_body,
        )
    }

    async fn migration_activate(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<MigrationActivateResponse, ServerError> {
        self.mutate(|core| {
            core.migration_activate(access_token, maintenance_token, vault_id, operation_id)
        })
        .await
    }

    async fn migration_abort(
        &self,
        access_token: &str,
        maintenance_token: &str,
        vault_id: [u8; 16],
        operation_id: [u8; 16],
    ) -> Result<EmptyResponse, ServerError> {
        self.mutate(|core| {
            core.migration_abort(access_token, maintenance_token, vault_id, operation_id)
        })
        .await
    }
}
