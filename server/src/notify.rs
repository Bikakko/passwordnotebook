//! In-process WebSocket notification hub.
//!
//! Backend mutations publish committed vault events to this hub after the
//! storage transaction/commit point. Each WebSocket subscriber receives a
//! bounded broadcast queue; a slow subscriber observes [`WsRecvError::Lagged`]
//! and must be disconnected by the transport instead of buffering without
//! bound. Publishing is synchronous and non-blocking with respect to
//! subscribers, so one slow connection never stalls backend writes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pnb_protocol::api::VaultNotification;
use tokio::sync::{broadcast, watch};

use crate::error::ServerError;

pub const MAX_WS_CONNECTIONS: usize = 10_000;
pub const MAX_WS_CONNECTIONS_PER_ACCOUNT: usize = 64;
pub const MAX_WS_CONNECTIONS_PER_VAULT: usize = 64;
pub const WS_SEND_QUEUE_CAPACITY: usize = 64;
pub const WS_CONNECTION_RETRY_AFTER_SECONDS: u64 = 5;
pub const WS_PING_INTERVAL_SECONDS: u64 = 30;
pub const WS_IDLE_TIMEOUT_SECONDS: u64 = 90;
pub const WS_WRITE_TIMEOUT_SECONDS: u64 = 10;
/// Maximum inbound WebSocket message size accepted by the server (4 KiB).
pub const WS_MAX_MESSAGE_BYTES: usize = 4096;
/// Maximum inbound WebSocket frame size accepted by the server (4 KiB).
pub const WS_MAX_FRAME_BYTES: usize = 4096;
/// WebSocket close code used when the server actively closes a session.
pub const WS_POLICY_VIOLATION_CLOSE_CODE: u16 = 1008;
/// Stable machine-readable close reason for a revoked session.
pub const WS_CLOSE_REASON_SESSION_REVOKED: &str = "session_revoked";
/// Stable machine-readable close reason for credential generation changes.
pub const WS_CLOSE_REASON_CREDENTIAL_GENERATION_CHANGED: &str = "credential_generation_changed";
/// Stable machine-readable close reason for client data frames.
pub const WS_CLOSE_REASON_UNEXPECTED_DATA_FRAME: &str = "unexpected_data_frame";
/// How long a revoked-session tombstone blocks a late subscription after a
/// ticket was consumed but before the connection subscribed.
pub const WS_SESSION_TOMBSTONE_TTL_SECONDS: u64 = 300;
/// Hard cap on in-memory revoked-session tombstones.
pub const MAX_WS_SESSION_TOMBSTONES: usize = 10_000;

/// Stable reason carried by server-initiated WebSocket close frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsCloseReason {
    SessionRevoked,
    CredentialGenerationChanged,
}

impl WsCloseReason {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::SessionRevoked => WS_CLOSE_REASON_SESSION_REVOKED,
            Self::CredentialGenerationChanged => WS_CLOSE_REASON_CREDENTIAL_GENERATION_CHANGED,
        }
    }

    #[must_use]
    pub const fn close_code(self) -> u16 {
        WS_POLICY_VIOLATION_CLOSE_CODE
    }

    #[must_use]
    pub fn into_server_error(self) -> ServerError {
        match self {
            Self::SessionRevoked => ServerError::SessionRevoked,
            Self::CredentialGenerationChanged => ServerError::CredentialGenerationChanged,
        }
    }
}

/// A committed notification ready for local WebSocket fan-out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationEvent {
    pub account_id: [u8; 16],
    pub vault_id: [u8; 16],
    pub message: VaultNotification,
}

impl NotificationEvent {
    #[must_use]
    pub fn vault_changed(
        account_id: [u8; 16],
        vault_id: [u8; 16],
        latest_revision: u64,
        restore_epoch: [u8; 16],
    ) -> Self {
        Self {
            account_id,
            vault_id,
            message: VaultNotification::VaultChanged {
                vault_id,
                latest_revision,
                restore_epoch,
            },
        }
    }

    #[must_use]
    pub fn vault_state_changed(
        account_id: [u8; 16],
        vault_id: [u8; 16],
        state: pnb_protocol::api::VaultState,
        latest_revision: u64,
        restore_epoch: [u8; 16],
    ) -> Self {
        Self {
            account_id,
            vault_id,
            message: VaultNotification::VaultStateChanged {
                vault_id,
                state,
                latest_revision,
                restore_epoch,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsRecvError {
    /// The subscriber fell behind the bounded broadcast queue.
    Lagged,
    /// The hub closed or the channel was removed.
    Closed,
    /// The server actively closed this session's subscriptions.
    ClosedWith(WsCloseReason),
}

struct ConnectionEntry {
    session_id: [u8; 16],
    close: watch::Sender<Option<WsCloseReason>>,
}

struct SessionTombstone {
    reason: WsCloseReason,
    recorded_at: Instant,
}

struct HubState {
    total: usize,
    per_account: HashMap<[u8; 16], usize>,
    per_vault: HashMap<[u8; 16], usize>,
    channels: HashMap<([u8; 16], [u8; 16]), broadcast::Sender<VaultNotification>>,
    connections: HashMap<u64, ConnectionEntry>,
    session_connections: HashMap<[u8; 16], Vec<u64>>,
    account_connections: HashMap<[u8; 16], Vec<u64>>,
    next_connection_id: u64,
    session_tombstones: HashMap<[u8; 16], SessionTombstone>,
}

/// Bounded connection registry and per-vault broadcast channels.
pub struct NotificationHub {
    state: Mutex<HubState>,
    max_connections: usize,
    max_per_account: usize,
    max_per_vault: usize,
    queue_capacity: usize,
    tombstone_ttl: Duration,
    max_tombstones: usize,
}

impl NotificationHub {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits_and_capacity(
            MAX_WS_CONNECTIONS,
            MAX_WS_CONNECTIONS_PER_ACCOUNT,
            MAX_WS_CONNECTIONS_PER_VAULT,
            WS_SEND_QUEUE_CAPACITY,
        )
    }

    #[must_use]
    pub fn with_limits(
        max_connections: usize,
        max_per_account: usize,
        max_per_vault: usize,
    ) -> Self {
        Self::with_limits_and_capacity(
            max_connections,
            max_per_account,
            max_per_vault,
            WS_SEND_QUEUE_CAPACITY,
        )
    }

    #[must_use]
    pub fn with_limits_and_capacity(
        max_connections: usize,
        max_per_account: usize,
        max_per_vault: usize,
        queue_capacity: usize,
    ) -> Self {
        Self {
            state: Mutex::new(HubState {
                total: 0,
                per_account: HashMap::new(),
                per_vault: HashMap::new(),
                channels: HashMap::new(),
                connections: HashMap::new(),
                session_connections: HashMap::new(),
                account_connections: HashMap::new(),
                next_connection_id: 0,
                session_tombstones: HashMap::new(),
            }),
            max_connections,
            max_per_account,
            max_per_vault,
            queue_capacity: queue_capacity.max(1),
            tombstone_ttl: Duration::from_secs(WS_SESSION_TOMBSTONE_TTL_SECONDS),
            max_tombstones: MAX_WS_SESSION_TOMBSTONES,
        }
    }

    #[cfg(test)]
    fn with_tombstone_policy(mut self, ttl: Duration, max_tombstones: usize) -> Self {
        self.tombstone_ttl = ttl;
        self.max_tombstones = max_tombstones.max(1);
        self
    }

    fn prune_tombstones(&self, state: &mut HubState, now: Instant) {
        state.session_tombstones.retain(|_, tombstone| {
            now.saturating_duration_since(tombstone.recorded_at) < self.tombstone_ttl
        });
    }

    fn record_tombstone(
        &self,
        state: &mut HubState,
        session_id: [u8; 16],
        reason: WsCloseReason,
        now: Instant,
    ) {
        if state.session_tombstones.contains_key(&session_id) {
            return;
        }
        while state.session_tombstones.len() >= self.max_tombstones {
            let Some(oldest) = state
                .session_tombstones
                .iter()
                .min_by_key(|(_, tombstone)| tombstone.recorded_at)
                .map(|(id, _)| *id)
            else {
                break;
            };
            state.session_tombstones.remove(&oldest);
        }
        state.session_tombstones.insert(
            session_id,
            SessionTombstone {
                reason,
                recorded_at: now,
            },
        );
    }

    /// Registers a subscription before the HTTP upgrade completes; the
    /// returned guard releases its slot when dropped. A session revoked just
    /// after its ticket was consumed is rejected via the bounded tombstone.
    pub fn subscribe(
        self: &Arc<Self>,
        account_id: [u8; 16],
        vault_id: [u8; 16],
        session_id: [u8; 16],
    ) -> Result<WsSubscription, ServerError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        self.prune_tombstones(&mut state, now);
        if let Some(tombstone) = state.session_tombstones.get(&session_id) {
            return Err(tombstone.reason.into_server_error());
        }
        let account_count = state.per_account.get(&account_id).copied().unwrap_or(0);
        let vault_count = state.per_vault.get(&vault_id).copied().unwrap_or(0);
        if state.total >= self.max_connections
            || account_count >= self.max_per_account
            || vault_count >= self.max_per_vault
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: WS_CONNECTION_RETRY_AFTER_SECONDS,
            });
        }
        let key = (account_id, vault_id);
        let sender = state
            .channels
            .entry(key)
            .or_insert_with(|| broadcast::channel(self.queue_capacity).0);
        let receiver = sender.subscribe();
        let connection_id = state.next_connection_id;
        state.next_connection_id = state.next_connection_id.wrapping_add(1);
        let (close_tx, close_rx) = watch::channel(None);
        state.connections.insert(
            connection_id,
            ConnectionEntry {
                session_id,
                close: close_tx,
            },
        );
        state
            .session_connections
            .entry(session_id)
            .or_default()
            .push(connection_id);
        state
            .account_connections
            .entry(account_id)
            .or_default()
            .push(connection_id);
        state.total += 1;
        *state.per_account.entry(account_id).or_insert(0) += 1;
        *state.per_vault.entry(vault_id).or_insert(0) += 1;
        Ok(WsSubscription {
            hub: Arc::clone(self),
            connection_id,
            account_id,
            vault_id,
            session_id,
            receiver,
            close: close_rx,
        })
    }

    /// Records a revoked-session tombstone and signals matching subscriptions.
    pub fn close_session(&self, session_id: [u8; 16], reason: WsCloseReason) {
        self.close_sessions(&[session_id], reason);
    }

    /// Records tombstones for all listed sessions and signals their subscriptions.
    pub fn close_sessions(&self, session_ids: &[[u8; 16]], reason: WsCloseReason) {
        if session_ids.is_empty() {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        self.prune_tombstones(&mut state, now);
        for &session_id in session_ids {
            self.record_tombstone(&mut state, session_id, reason, now);
            let Some(connection_ids) = state.session_connections.get(&session_id).cloned() else {
                continue;
            };
            for connection_id in connection_ids {
                if let Some(connection) = state.connections.get(&connection_id) {
                    connection.close.send_replace(Some(reason));
                }
            }
        }
    }

    /// Signals every active subscription of an account and records tombstones
    /// for their sessions. Callers that know the exact revoked session set
    /// should also call [`Self::close_sessions`] for sessions that had not yet
    /// subscribed.
    pub fn close_account(&self, account_id: [u8; 16], reason: WsCloseReason) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        self.prune_tombstones(&mut state, now);
        let connection_ids = state
            .account_connections
            .get(&account_id)
            .cloned()
            .unwrap_or_default();
        let mut targets = Vec::with_capacity(connection_ids.len());
        for connection_id in connection_ids {
            if let Some(connection) = state.connections.get(&connection_id) {
                targets.push((connection.session_id, connection.close.clone()));
            }
        }
        for (session_id, close) in targets {
            self.record_tombstone(&mut state, session_id, reason, now);
            close.send_replace(Some(reason));
        }
    }

    /// Sends a committed event to local subscribers. Never blocks on client
    /// sockets and silently drops the event when nobody is subscribed.
    pub fn publish(&self, event: NotificationEvent) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(sender) = state
            .channels
            .get(&(event.account_id, event.vault_id))
            && sender.receiver_count() > 0
        {
            let _ = sender.send(event.message);
        }
    }

    /// Drops all live channels so connected handlers observe closure.
    pub fn close(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.channels.clear();
    }

    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }

    #[must_use]
    pub fn account_connection_count(&self, account_id: [u8; 16]) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .per_account
            .get(&account_id)
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn vault_connection_count(&self, vault_id: [u8; 16]) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .per_vault
            .get(&vault_id)
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .channels
            .len()
    }

    fn release(
        &self,
        connection_id: u64,
        account_id: [u8; 16],
        vault_id: [u8; 16],
        session_id: [u8; 16],
    ) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.connections.remove(&connection_id).is_none() {
            return;
        }
        let remove_session = if let Some(connections) = state.session_connections.get_mut(&session_id) {
            connections.retain(|id| *id != connection_id);
            connections.is_empty()
        } else {
            false
        };
        if remove_session {
            state.session_connections.remove(&session_id);
        }
        let remove_account = if let Some(connections) = state.account_connections.get_mut(&account_id) {
            connections.retain(|id| *id != connection_id);
            connections.is_empty()
        } else {
            false
        };
        if remove_account {
            state.account_connections.remove(&account_id);
        }
        state.total = state.total.saturating_sub(1);
        let account_remaining = state.per_account.get_mut(&account_id).map(|count| {
            *count = count.saturating_sub(1);
            *count
        });
        if account_remaining == Some(0) {
            state.per_account.remove(&account_id);
        }
        let vault_remaining = state.per_vault.get_mut(&vault_id).map(|count| {
            *count = count.saturating_sub(1);
            *count
        });
        if vault_remaining == Some(0) {
            state.per_vault.remove(&vault_id);
            state.channels.remove(&(account_id, vault_id));
        }
    }
}

impl Default for NotificationHub {
    fn default() -> Self {
        Self::new()
    }
}

/// Subscription guard. Dropping it removes the connection from hub counters
/// and drops the vault channel once the last subscriber leaves.
pub struct WsSubscription {
    hub: Arc<NotificationHub>,
    connection_id: u64,
    account_id: [u8; 16],
    vault_id: [u8; 16],
    session_id: [u8; 16],
    receiver: broadcast::Receiver<VaultNotification>,
    close: watch::Receiver<Option<WsCloseReason>>,
}

impl WsSubscription {
    pub async fn recv(&mut self) -> Result<VaultNotification, WsRecvError> {
        if let Some(reason) = *self.close.borrow() {
            return Err(WsRecvError::ClosedWith(reason));
        }
        tokio::select! {
            biased;
            changed = self.close.changed() => {
                match changed {
                    Ok(()) => match *self.close.borrow() {
                        Some(reason) => Err(WsRecvError::ClosedWith(reason)),
                        None => Err(WsRecvError::Closed),
                    },
                    Err(_) => Err(WsRecvError::Closed),
                }
            }
            result = self.receiver.recv() => match result {
                Ok(message) => Ok(message),
                Err(broadcast::error::RecvError::Lagged(_)) => Err(WsRecvError::Lagged),
                Err(broadcast::error::RecvError::Closed) => Err(WsRecvError::Closed),
            },
        }
    }
}

impl Drop for WsSubscription {
    fn drop(&mut self) {
        self.hub.release(
            self.connection_id,
            self.account_id,
            self.vault_id,
            self.session_id,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::api::VaultState;

    fn event(account_id: [u8; 16], vault_id: [u8; 16], revision: u64) -> NotificationEvent {
        NotificationEvent::vault_changed(account_id, vault_id, revision, [0x33; 16])
    }

    #[tokio::test]
    async fn hub_enforces_limits_and_cleans_up_channels() {
        let hub = Arc::new(NotificationHub::with_limits(2, 2, 1));
        let account = [1; 16];
        let vault_a = [2; 16];
        let vault_b = [3; 16];
        let first = hub
            .subscribe(account, vault_a, [10; 16])
            .expect("first subscription");
        assert_eq!(hub.connection_count(), 1);
        assert_eq!(hub.account_connection_count(account), 1);
        assert_eq!(hub.vault_connection_count(vault_a), 1);
        assert_eq!(hub.channel_count(), 1);
        assert!(matches!(
            hub.subscribe(account, vault_a, [11; 16]),
            Err(ServerError::RateLimited {
                retry_after_seconds: WS_CONNECTION_RETRY_AFTER_SECONDS
            })
        ));
        let second = hub
            .subscribe(account, vault_b, [12; 16])
            .expect("second vault");
        assert_eq!(hub.connection_count(), 2);
        assert!(matches!(
            hub.subscribe([9; 16], [8; 16], [13; 16]),
            Err(ServerError::RateLimited { .. })
        ));
        drop(first);
        assert_eq!(hub.connection_count(), 1);
        assert_eq!(hub.account_connection_count(account), 1);
        assert_eq!(hub.vault_connection_count(vault_a), 0);
        assert_eq!(hub.channel_count(), 1);
        drop(second);
        assert_eq!(hub.connection_count(), 0);
        assert_eq!(hub.account_connection_count(account), 0);
        assert_eq!(hub.vault_connection_count(vault_b), 0);
        assert_eq!(hub.channel_count(), 0);
    }

    #[tokio::test]
    async fn slow_subscriber_lags_instead_of_buffering_without_bound() {
        let hub = Arc::new(NotificationHub::with_limits_and_capacity(4, 4, 4, 2));
        let account = [1; 16];
        let vault = [2; 16];
        let mut subscription = hub.subscribe(account, vault, [4; 16]).expect("subscription");
        for revision in 1..=4 {
            hub.publish(event(account, vault, revision));
        }
        assert_eq!(subscription.recv().await, Err(WsRecvError::Lagged));
        drop(subscription);
        assert_eq!(hub.connection_count(), 0);
        assert_eq!(hub.channel_count(), 0);
    }

    #[tokio::test]
    async fn publish_without_subscribers_does_not_create_channels() {
        let hub = Arc::new(NotificationHub::new());
        hub.publish(event([1; 16], [2; 16], 5));
        assert_eq!(hub.connection_count(), 0);
        assert_eq!(hub.channel_count(), 0);
    }

    #[tokio::test]
    async fn close_wakes_subscribers_and_drops_channels() {
        let hub = Arc::new(NotificationHub::new());
        let mut subscription = hub.subscribe([1; 16], [2; 16], [5; 16]).expect("subscription");
        hub.publish(NotificationEvent::vault_state_changed(
            [1; 16],
            [2; 16],
            VaultState::Active,
            3,
            [0x44; 16],
        ));
        assert!(matches!(
            subscription.recv().await,
            Ok(VaultNotification::VaultStateChanged { .. })
        ));
        hub.close();
        assert_eq!(hub.channel_count(), 0);
        assert_eq!(subscription.recv().await, Err(WsRecvError::Closed));
        drop(subscription);
        assert_eq!(hub.connection_count(), 0);
    }
    #[tokio::test]
    async fn close_session_signals_bound_connection_and_blocks_late_subscribe() {
        let hub = Arc::new(NotificationHub::new());
        let account = [1; 16];
        let vault = [2; 16];
        let session = [10; 16];
        let other_session = [11; 16];
        let mut subscription = hub
            .subscribe(account, vault, session)
            .expect("bound subscription");
        let mut other = hub
            .subscribe(account, vault, other_session)
            .expect("other subscription");
        hub.close_session(session, WsCloseReason::SessionRevoked);
        assert_eq!(
            subscription.recv().await,
            Err(WsRecvError::ClosedWith(WsCloseReason::SessionRevoked))
        );
        hub.publish(event(account, vault, 1));
        assert!(matches!(
            other.recv().await,
            Ok(VaultNotification::VaultChanged {
                latest_revision: 1,
                ..
            })
        ));
        assert!(matches!(
            hub.subscribe(account, vault, session),
            Err(ServerError::SessionRevoked)
        ));
        let third = hub
            .subscribe(account, vault, [12; 16])
            .expect("unrevoked session");
        drop(subscription);
        drop(other);
        drop(third);
        assert_eq!(hub.connection_count(), 0);
        assert_eq!(hub.channel_count(), 0);
        assert_eq!(WsCloseReason::SessionRevoked.close_code(), 1008);
        assert_eq!(WsCloseReason::SessionRevoked.code(), "session_revoked");
        assert_eq!(
            WsCloseReason::CredentialGenerationChanged.code(),
            "credential_generation_changed"
        );
    }

    #[tokio::test]
    async fn close_account_signals_only_that_account_and_tombstones_sessions() {
        let hub = Arc::new(NotificationHub::new());
        let account = [1; 16];
        let other_account = [9; 16];
        let vault = [2; 16];
        let other_vault = [3; 16];
        let mut first = hub.subscribe(account, vault, [21; 16]).expect("first");
        let mut second = hub.subscribe(account, vault, [22; 16]).expect("second");
        let mut outsider = hub
            .subscribe(other_account, other_vault, [23; 16])
            .expect("outsider");
        hub.close_account(account, WsCloseReason::CredentialGenerationChanged);
        assert_eq!(
            first.recv().await,
            Err(WsRecvError::ClosedWith(
                WsCloseReason::CredentialGenerationChanged
            ))
        );
        assert_eq!(
            second.recv().await,
            Err(WsRecvError::ClosedWith(
                WsCloseReason::CredentialGenerationChanged
            ))
        );
        hub.publish(event(other_account, other_vault, 2));
        assert!(matches!(
            outsider.recv().await,
            Ok(VaultNotification::VaultChanged {
                latest_revision: 2,
                ..
            })
        ));
        assert!(matches!(
            hub.subscribe(account, vault, [21; 16]),
            Err(ServerError::CredentialGenerationChanged)
        ));
        drop(first);
        drop(second);
        drop(outsider);
        assert_eq!(hub.connection_count(), 0);
        assert_eq!(hub.channel_count(), 0);
    }

    #[tokio::test]
    async fn revoked_session_tombstones_expire_and_are_bounded() {
        let hub = Arc::new(
            NotificationHub::new().with_tombstone_policy(Duration::from_millis(30), 2),
        );
        let account = [1; 16];
        let vault = [2; 16];
        let first = [31; 16];
        let second = [32; 16];
        let third = [33; 16];
        hub.close_session(first, WsCloseReason::SessionRevoked);
        assert!(matches!(
            hub.subscribe(account, vault, first),
            Err(ServerError::SessionRevoked)
        ));
        hub.close_session(second, WsCloseReason::SessionRevoked);
        hub.close_session(third, WsCloseReason::SessionRevoked);
        // The cap keeps the two newest tombstones; the oldest is evicted.
        let evicted = hub
            .subscribe(account, vault, first)
            .expect("oldest tombstone evicted");
        drop(evicted);
        assert!(matches!(
            hub.subscribe(account, vault, second),
            Err(ServerError::SessionRevoked)
        ));
        assert!(matches!(
            hub.subscribe(account, vault, third),
            Err(ServerError::SessionRevoked)
        ));
        tokio::time::sleep(Duration::from_millis(40)).await;
        let expired = hub
            .subscribe(account, vault, second)
            .expect("tombstone expired");
        drop(expired);
        assert_eq!(hub.connection_count(), 0);
    }

}
