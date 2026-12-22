use sqlx::PgPool;

use super::{array16, col, db_err, u64_col, unix_now, u64_to_i64, vault_state_from_str};
use crate::error::ServerError;
use crate::notify::{NotificationEvent, NotificationHub};

/// Low-frequency fallback sweep for the outbox publisher. Normal commits wake
/// the publisher immediately; this periodic sweep only handles events written
/// by other instances, direct database writes, or missed wakeups. It also
/// ensures pending events are retried after transient publish failures.
pub const OUTBOX_PUBLISH_FALLBACK_INTERVAL_MS: u64 = 2_000;
const OUTBOX_CLAIM_BATCH: i64 = 256;
/// Maximum claim/mark/broadcast batches per drain turn before yielding back to
/// the outer select (the publisher re-arms itself when more work may remain).
pub(crate) const OUTBOX_DRAIN_MAX_BATCHES: usize = 16;

/// Claims committed but unpublished vault revision and state events in a
/// single set-based statement, marks them published, then broadcasts locally
/// after the statement commits. Returns the number of events broadcast in this
/// batch (`0` means no pending events remained). The two
/// `FOR UPDATE ... SKIP LOCKED` claims and their `UPDATE ... RETURNING`
/// statements execute atomically in one PostgreSQL statement, so a concurrent
/// instance cannot claim the same row. If the process crashes after the claim
/// commits but before the local broadcast, that notification hint is lost
/// (clients resynchronize over HTTPS); if a subscriber is absent the event is
/// dropped without affecting business writes.
pub(crate) async fn publish_pending_events(
    pool: &PgPool,
    hub: &NotificationHub,
) -> Result<usize, ServerError> {
    let now_i64 = u64_to_i64(unix_now(), "timestamp")?;
    // `outbox` rows have no restore_epoch column, so vault_changed events use
    // the current vaults.restore_epoch. State events return their own recorded
    // e.restore_epoch so a later disaster-recovery epoch change does not
    // rewrite older unpublished state events.
    let rows = sqlx::query(
        "WITH outbox_claim AS (
             SELECT o.vault_id, o.revision
             FROM outbox o
             WHERE o.published_at IS NULL
             ORDER BY o.vault_id ASC, o.revision ASC
             LIMIT $1
             FOR UPDATE OF o SKIP LOCKED
         ),
         outbox_updated AS (
             UPDATE outbox o
             SET published_at = $2
             FROM outbox_claim c
             JOIN vaults v ON v.id = c.vault_id
             WHERE o.vault_id = c.vault_id
               AND o.revision = c.revision
               AND o.published_at IS NULL
             RETURNING o.vault_id, o.revision, v.account_id, v.restore_epoch
         ),
         state_claim AS (
             SELECT e.id, e.vault_id
             FROM vault_state_events e
             WHERE e.published_at IS NULL
             ORDER BY e.id ASC
             LIMIT $1
             FOR UPDATE OF e SKIP LOCKED
         ),
         state_updated AS (
             UPDATE vault_state_events e
             SET published_at = $2
             FROM state_claim c
             JOIN vaults v ON v.id = c.vault_id
             WHERE e.id = c.id
               AND e.published_at IS NULL
             RETURNING e.id, e.vault_id, e.state, e.latest_revision, v.account_id, e.restore_epoch
         )
         SELECT 'vault_changed'::TEXT AS kind,
                vault_id,
                NULL::TEXT AS state,
                revision AS latest_revision,
                account_id,
                restore_epoch,
                NULL::BIGINT AS event_id
         FROM outbox_updated
         UNION ALL
         SELECT 'vault_state_changed'::TEXT,
                vault_id,
                state,
                latest_revision,
                account_id,
                restore_epoch,
                id
         FROM state_updated
         ORDER BY kind ASC, vault_id ASC, latest_revision ASC, event_id ASC NULLS FIRST",
    )
    .bind(OUTBOX_CLAIM_BATCH)
    .bind(now_i64)
    .fetch_all(pool)
    .await
    .map_err(db_err)?;

    let mut revision_events = Vec::new();
    let mut state_events = Vec::new();
    for row in rows {
        let kind: String = col(&row, "kind")?;
        let vault_id = array16(&col::<Vec<u8>>(&row, "vault_id")?)?;
        let account_id = array16(&col::<Vec<u8>>(&row, "account_id")?)?;
        let restore_epoch = array16(&col::<Vec<u8>>(&row, "restore_epoch")?)?;
        let latest_revision = u64_col(&row, "latest_revision")?;
        match kind.as_str() {
            "vault_changed" => {
                revision_events.push((vault_id, latest_revision, account_id, restore_epoch));
            }
            "vault_state_changed" => {
                let state = vault_state_from_str(&col::<String>(&row, "state")?)?;
                let event_id = col::<i64>(&row, "event_id")?;
                state_events.push((
                    event_id,
                    account_id,
                    vault_id,
                    state,
                    latest_revision,
                    restore_epoch,
                ));
            }
            _ => {
                return Err(ServerError::Io(
                    "unexpected notification event kind".into(),
                ));
            }
        }
    }
    revision_events.sort_by_key(|(vault_id, revision, ..)| (*vault_id, *revision));
    state_events.sort_by_key(|(event_id, ..)| *event_id);
    let published_count = revision_events.len() + state_events.len();

    for (vault_id, revision, account_id, restore_epoch) in revision_events {
        hub.publish(NotificationEvent::vault_changed(
            account_id,
            vault_id,
            revision,
            restore_epoch,
        ));
    }
    for (_, account_id, vault_id, state, latest_revision, restore_epoch) in state_events {
        hub.publish(NotificationEvent::vault_state_changed(
            account_id,
            vault_id,
            state,
            latest_revision,
            restore_epoch,
        ));
    }
    Ok(published_count)
}
