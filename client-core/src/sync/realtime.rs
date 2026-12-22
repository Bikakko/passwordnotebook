//! Realtime notification driver with WebSocket reconnects, new-ticket
//! issuance on every attempt and fallback HTTPS polling.

use std::sync::Arc;
use std::time::Duration;

use pnb_protocol::ID_LEN;
use tokio::sync::watch;
use tokio::time::Instant;

use super::{SyncEngine, SyncError, SyncStatus};
use crate::api::WsTicket;
use crate::error::ClientError;
use crate::ws::WsClient;

const REALTIME_SESSION_CHECK_INTERVAL: Duration = Duration::from_millis(100);
const WS_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) struct RealtimeControl {
    cancel_tx: watch::Sender<bool>,
}

impl RealtimeControl {
    fn new() -> Self {
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        Self { cancel_tx }
    }

    fn cancel(&self) {
        let _ = self.cancel_tx.send_replace(true);
    }

    fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }
}

struct RealtimeRegistration {
    engine: SyncEngine,
    control: Arc<RealtimeControl>,
}

impl Drop for RealtimeRegistration {
    fn drop(&mut self) {
        let mut slot = self
            .engine
            .inner
            .realtime
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &self.control))
        {
            *slot = None;
        }
    }
}

enum ReadOutcome {
    Cancel,
    Check,
    Poll,
    Result(Result<pnb_protocol::api::VaultNotification, ClientError>),
}

async fn close_websocket(ws: &mut WsClient) {
    let _ = tokio::time::timeout(WS_CLOSE_FLUSH_TIMEOUT, ws.close()).await;
}

fn doubled_backoff(current: Duration, max: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled > max {
        max
    } else {
        doubled
    }
}

impl SyncEngine {
    /// Requests cooperative cancellation of the active realtime driver.
    ///
    /// Idempotent and safe to call while no driver is running or repeatedly
    /// across start/stop cycles.
    pub fn stop_realtime(&self) {
        let control = {
            let slot = self
                .inner
                .realtime
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            slot.clone()
        };
        if let Some(control) = control {
            control.cancel();
        }
    }

    /// Runs the realtime notification loop until cooperative cancellation,
    /// session lock/generation change, fatal session close, restore/inactive
    /// state or an unrecoverable error.
    ///
    /// The driver never connects without a valid in-memory document/cursor:
    /// if none exists it first requires a successful sync_once. WebSocket
    /// tickets are always freshly requested per connection attempt; network
    /// and ticket/connect failures use exponential backoff and fallback HTTPS
    /// polling continues while disconnected. No Text/Binary frames are sent.
    pub async fn run_realtime(&self) -> Result<(), SyncError> {
        let control = Arc::new(RealtimeControl::new());
        {
            let mut slot = self
                .inner
                .realtime
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(existing) = slot.as_ref()
                && !existing.is_cancelled()
            {
                return Err(SyncError::State("realtime driver is already running"));
            }
            *slot = Some(control.clone());
        }
        let registration = RealtimeRegistration {
            engine: self.clone(),
            control: control.clone(),
        };
        let result = self.run_realtime_inner(control).await;
        drop(registration);
        result
    }

    async fn run_realtime_inner(
        &self,
        control: Arc<RealtimeControl>,
    ) -> Result<(), SyncError> {
        let (start_generation, _info) = self.capture_session_start()?;
        let status = self.status();
        match status {
            SyncStatus::Locked => return Err(SyncError::SessionLocked),
            SyncStatus::RestoreRequired => return Err(SyncError::RestoreRequired),
            SyncStatus::Inactive(vault_state) => return Err(SyncError::Inactive(vault_state)),
            SyncStatus::Error => {
                return Err(SyncError::State("sync engine is in an error state"));
            }
            _ => {}
        }
        if control.is_cancelled() {
            return Ok(());
        }

        match self.sync_once().await {
            Ok(_) => {}
            Err(error) => {
                if let Some(session_error) = self.loop_session_error(start_generation) {
                    return Err(session_error);
                }
                let has_valid_document = self.inner.session.is_unlocked()
                    && self.inner.session.generation() == start_generation
                    && self.with_vault(|_| ()).is_some();
                let retryable = matches!(
                    &error,
                    SyncError::Client(client) if client.is_retryable()
                );
                if has_valid_document && retryable {
                    self.mark_reconnecting();
                } else {
                    return Err(error);
                }
            }
        }
        if control.is_cancelled() {
            return Ok(());
        }
        if let Some(session_error) = self.loop_session_error(start_generation) {
            return Err(session_error);
        }
        if self.with_vault(|_| ()).is_none() {
            return Err(SyncError::NoDocument);
        }

        let config = self.inner.config.clone();
        let mut cancel_rx = control.subscribe();
        let mut ws: Option<(WsClient, u64)> = None;
        let mut backoff = config.reconnect_base_delay;
        let mut next_connect_at = Instant::now();
        let mut next_poll_at = Instant::now() + config.fallback_poll_interval;

        let outcome: Result<(), SyncError> = loop {
            if *cancel_rx.borrow_and_update() {
                break Ok(());
            }
            if let Some(error) = self.loop_session_error(start_generation) {
                break Err(error);
            }
            let now = Instant::now();
            if now >= next_poll_at {
                let poll_result = self.sync_once().await;
                next_poll_at = Instant::now() + config.fallback_poll_interval;
                if let Err(error) = poll_result
                    && let Err(exit) =
                        self.classify_realtime_sync_failure(error, start_generation)
                {
                    break Err(exit);
                }
                continue;
            }
            if ws.is_none() {
                if !config.websocket_enabled {
                    let sleep = tokio::time::sleep_until(next_poll_at);
                    let check = tokio::time::sleep(REALTIME_SESSION_CHECK_INTERVAL);
                    tokio::pin!(sleep);
                    tokio::pin!(check);
                    tokio::select! {
                        _ = cancel_rx.changed() => {}
                        _ = &mut sleep => {}
                        _ = &mut check => {}
                    }
                    continue;
                }
                let now = Instant::now();
                if now < next_connect_at {
                    let connect_sleep = tokio::time::sleep_until(next_connect_at);
                    let poll_sleep = tokio::time::sleep_until(next_poll_at);
                    let check = tokio::time::sleep(REALTIME_SESSION_CHECK_INTERVAL);
                    tokio::pin!(connect_sleep);
                    tokio::pin!(poll_sleep);
                    tokio::pin!(check);
                    tokio::select! {
                        _ = cancel_rx.changed() => {}
                        _ = &mut connect_sleep => {}
                        _ = &mut poll_sleep => {}
                        _ = &mut check => {}
                    }
                    continue;
                }
                match self.try_connect_ws(start_generation).await {
                    Ok((connected, connection_generation)) => {
                        let was_reconnecting = self.status() == SyncStatus::Reconnecting;
                        ws = Some((connected, connection_generation));
                        backoff = config.reconnect_base_delay;
                        if was_reconnecting {
                            next_poll_at = Instant::now();
                        }
                    }
                    Err(error) => {
                        if let Err(exit) =
                            self.classify_ws_connect_failure(error, start_generation)
                        {
                            break Err(exit);
                        }
                        next_connect_at = Instant::now() + backoff;
                        backoff = doubled_backoff(backoff, config.reconnect_max_delay);
                    }
                }
                continue;
            }

            let read_outcome = {
                let (ws_client, _connection_generation) =
                    ws.as_mut().expect("websocket connection must be present");
                let read_future = ws_client.next_notification(config.ws_poll_timeout);
                tokio::pin!(read_future);
                tokio::select! {
                    _ = cancel_rx.changed() => ReadOutcome::Cancel,
                    _ = tokio::time::sleep(REALTIME_SESSION_CHECK_INTERVAL) => ReadOutcome::Check,
                    _ = tokio::time::sleep_until(next_poll_at) => ReadOutcome::Poll,
                    result = &mut read_future => ReadOutcome::Result(result),
                }
            };
            match read_outcome {
                ReadOutcome::Cancel | ReadOutcome::Check | ReadOutcome::Poll => continue,
                ReadOutcome::Result(Ok(notification)) => {
                    if let Some(error) = self.loop_session_error(start_generation) {
                        break Err(error);
                    }
                    let connection_generation = ws
                        .as_ref()
                        .map(|(_, generation)| *generation)
                        .unwrap_or(start_generation);
                    if self.inner.session.generation() != connection_generation
                        && let Some(error) = self.loop_session_error(start_generation)
                    {
                        break Err(error);
                    }
                    match self.handle_notification(&notification).await {
                        Ok(_) => {}
                        Err(error) => {
                            if let Err(exit) =
                                self.classify_realtime_sync_failure(error, start_generation)
                            {
                                break Err(exit);
                            }
                        }
                    }
                }
                ReadOutcome::Result(Err(error)) => {
                    if error.is_session_fatal() {
                        let connection_generation = ws
                            .as_ref()
                            .map(|(_, generation)| *generation)
                            .unwrap_or(start_generation);
                        let handled = self
                            .inner
                            .session
                            .handle_session_error(connection_generation, &error);
                        if handled {
                            self.mark_locked_clear();
                            break Err(SyncError::Client(error));
                        }
                        let _ = self.invalidate_expected(connection_generation);
                        let exit = self
                            .loop_session_error(start_generation)
                            .unwrap_or(SyncError::SessionChanged);
                        break Err(exit);
                    }
                    if error.is_timeout() {
                        continue;
                    }
                    self.mark_reconnecting();
                    if let Some((mut client, _)) = ws.take() {
                        close_websocket(&mut client).await;
                    }
                    next_connect_at = Instant::now() + backoff;
                    backoff = doubled_backoff(backoff, config.reconnect_max_delay);
                }
            }
        };

        if let Some((mut client, _)) = ws.take() {
            close_websocket(&mut client).await;
        }
        outcome
    }

    fn loop_session_error(&self, start_generation: u64) -> Option<SyncError> {
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
            return Some(SyncError::SessionLocked);
        }
        if session.generation() != start_generation {
            let _ = self.invalidate_expected(start_generation);
            return Some(SyncError::SessionChanged);
        }
        None
    }

    fn classify_realtime_sync_failure(
        &self,
        error: SyncError,
        start_generation: u64,
    ) -> Result<(), SyncError> {
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        }
        if session.generation() != start_generation {
            let _ = self.invalidate_expected(start_generation);
            return Err(SyncError::SessionChanged);
        }
        match &error {
            SyncError::Client(client) if client.is_retryable() => {
                self.mark_reconnecting();
                Ok(())
            }
            SyncError::Client(client)
                if client.is_session_fatal() || client.is_token_expired() =>
            {
                self.handle_session_failure(start_generation, client);
                if !session.is_unlocked() {
                    self.mark_locked_clear();
                    Err(SyncError::SessionLocked)
                } else if session.generation() != start_generation {
                    let _ = self.invalidate_expected(start_generation);
                    Err(SyncError::SessionChanged)
                } else {
                    Err(error)
                }
            }
            _ => Err(error),
        }
    }

    fn classify_ws_connect_failure(
        &self,
        error: SyncError,
        start_generation: u64,
    ) -> Result<(), SyncError> {
        let session = &self.inner.session;
        if !session.is_unlocked() {
            self.mark_locked_clear();
            return Err(SyncError::SessionLocked);
        }
        if session.generation() != start_generation {
            let _ = self.invalidate_expected(start_generation);
            return Err(SyncError::SessionChanged);
        }
        match &error {
            SyncError::Client(client)
                if client.is_session_fatal() || client.is_token_expired() =>
            {
                self.handle_session_failure(start_generation, client);
                if !session.is_unlocked() {
                    self.mark_locked_clear();
                    Err(SyncError::SessionLocked)
                } else if session.generation() != start_generation {
                    let _ = self.invalidate_expected(start_generation);
                    Err(SyncError::SessionChanged)
                } else {
                    Err(error)
                }
            }
            SyncError::SessionLocked => Err(SyncError::SessionLocked),
            SyncError::SessionChanged => Err(SyncError::SessionChanged),
            SyncError::Client(client)
                if client.is_retryable()
                    || client.is_rate_limited()
                    || client.is_ws_reconnectable() =>
            {
                self.mark_reconnecting();
                Ok(())
            }
            _ => Err(error),
        }
    }

    async fn fetch_ws_ticket(
        &self,
        expected_generation: u64,
        vault_id: [u8; ID_LEN],
    ) -> Result<WsTicket, SyncError> {
        let client = self.inner.session.client().clone();
        self.execute_authed(expected_generation, move |token| {
            let client = client.clone();
            Box::pin(async move {
                client
                    .ws_ticket(token.expose_secret(), vault_id)
                    .await
            })
        })
        .await
    }

    async fn try_connect_ws(
        &self,
        start_generation: u64,
    ) -> Result<(WsClient, u64), SyncError> {
        self.check_generation_for(start_generation)?;
        let connection_generation = self.inner.session.generation();
        let info = match self.inner.session.info() {
            Some(info) => info,
            None => {
                self.mark_locked_clear();
                return Err(SyncError::SessionLocked);
            }
        };
        let ticket = self
            .fetch_ws_ticket(start_generation, info.vault_id)
            .await?;
        self.check_generation_for(start_generation)?;
        let client = self.inner.session.client().clone();
        let connect_result = client
            .connect_ws(info.vault_id, ticket.ticket())
            .await;
        drop(ticket);
        match connect_result {
            Ok(mut ws) => {
                if let Err(error) = self.check_generation_for(start_generation) {
                    close_websocket(&mut ws).await;
                    return Err(error);
                }
                Ok((ws, connection_generation))
            }
            Err(error) => {
                if error.is_session_fatal() {
                    let handled = self
                        .inner
                        .session
                        .handle_session_error(connection_generation, &error);
                    if handled {
                        self.mark_locked_clear();
                    } else {
                        let _ = self.invalidate_expected(connection_generation);
                    }
                    return Err(SyncError::Client(error));
                }
                self.check_generation_for(start_generation)?;
                Err(SyncError::Client(error))
            }
        }
    }
}

