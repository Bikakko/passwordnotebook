use pnb_protocol::api::WsTicketResponse;
use sqlx::Connection;

use super::{
    PostgresBackend, array16, authenticate_access_on, col, db_err, merge_objects,
    optional_u64_col, token_hash, u64_col, unix_now, u64_to_i64, usize_col,
};
use crate::core::{
    MAX_WS_TICKETS, MAX_WS_TICKETS_PER_ACCOUNT, WsTicketContext, hex, random_token,
};
use crate::error::ServerError;

/// 事务级 advisory lock key，仅用于串行化 `ws_tickets` 签发时的过期清理、
/// 容量检查与插入，确保多连接/多实例并发签发不会突破全局/账号严格上限；
/// 与 `MIGRATION_ADVISORY_LOCK_KEY`、`SETUP_CREATION_ADVISORY_LOCK_KEY` 不冲突。
const WS_TICKET_CAPACITY_ADVISORY_LOCK_KEY: i64 = 0x504e_4200_0003;

impl PostgresBackend {
    pub(crate) async fn issue_ws_ticket(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token).await,
            serde_json::json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self
            .issue_ws_ticket_inner(access_token, vault_id)
            .await;
        self.log_result("ws_ticket_issue", fields, result)
    }

    async fn issue_ws_ticket_inner(
        &self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        let now = unix_now();
        let now_i64 = u64_to_i64(now, "timestamp")?;
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = Connection::begin(&mut *conn).await.map_err(db_err)?;
        let auth = authenticate_access_on(&mut tx, access_token).await?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        // 先取得专用事务级 advisory lock 串行化过期清理、容量检查与插入，
        // 避免并发签发同时读到 63 张后都插入而突破严格上限。
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(WS_TICKET_CAPACITY_ADVISORY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("DELETE FROM ws_tickets WHERE expires_at <= $1")
            .bind(now_i64)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let counts_row = sqlx::query(
            "SELECT COUNT(*) AS total_count,
                    COUNT(*) FILTER (WHERE account_id = $1) AS account_count
             FROM ws_tickets",
        )
        .bind(auth.account_id.as_slice())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let total_count = usize_col(&counts_row, "total_count")?;
        let account_count = usize_col(&counts_row, "account_count")?;
        if account_count >= MAX_WS_TICKETS_PER_ACCOUNT || total_count >= MAX_WS_TICKETS {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let ticket = random_token()?;
        let expires_at = now.saturating_add(self.config.ws_ticket_ttl_seconds);
        let expires_at_i64 = u64_to_i64(expires_at, "ws ticket expiry")?;
        sqlx::query(
            "INSERT INTO ws_tickets
             (token_hash, account_id, vault_id, session_id, created_at, expires_at, consumed_at)
             VALUES ($1, $2, $3, $4, $5, $6, NULL)",
        )
        .bind(token_hash(&ticket).as_slice())
        .bind(auth.account_id.as_slice())
        .bind(vault_id.as_slice())
        .bind(auth.session_id.as_slice())
        .bind(now_i64)
        .bind(expires_at_i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(WsTicketResponse {
            ticket,
            expires_at,
        })
    }

    pub(crate) async fn consume_ws_ticket(
        &self,
        ticket: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketContext, ServerError> {
        let now = unix_now();
        let now_i64 = u64_to_i64(now, "timestamp")?;
        let hash = token_hash(ticket);
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        let mut tx = Connection::begin(&mut *conn).await.map_err(db_err)?;
        // Read ticket metadata first, then lock the bound session FOR SHARE
        // before the atomic ticket consumption update. Revocations lock/update
        // sessions before deleting tickets, so both sides follow the same
        // session -> ticket lock order and cannot deadlock.
        let ticket_row = sqlx::query(
            "SELECT account_id, vault_id, session_id, expires_at, consumed_at
             FROM ws_tickets WHERE token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(ticket_row) = ticket_row else {
            return Err(ServerError::InvalidWsTicket);
        };
        let ticket_account = array16(&col::<Vec<u8>>(&ticket_row, "account_id")?)?;
        let ticket_vault = array16(&col::<Vec<u8>>(&ticket_row, "vault_id")?)?;
        let session_id = array16(&col::<Vec<u8>>(&ticket_row, "session_id")?)?;
        let expires_at: i64 = col(&ticket_row, "expires_at")?;
        let consumed_at: Option<i64> = col(&ticket_row, "consumed_at")?;
        if consumed_at.is_some() || now_i64 >= expires_at || ticket_vault != vault_id {
            return Err(ServerError::InvalidWsTicket);
        }
        let session_row = sqlx::query(
            "SELECT s.account_id, s.expires_at, s.revoked_at, s.session_epoch, s.slot_type,
                    s.credential_generation,
                    a.session_epoch AS account_session_epoch,
                    c.credential_generation AS active_generation,
                    ks.credential_generation AS slot_credential_generation,
                    ks.key_version AS slot_key_version,
                    v.key_version AS vault_key_version
             FROM sessions s
             JOIN accounts a ON a.id = s.account_id
             JOIN vaults v ON v.account_id = a.id AND v.id = $2
             LEFT JOIN auth_credentials c
                    ON c.account_id = s.account_id AND c.slot_type = s.slot_type AND c.status = 'active'
             LEFT JOIN key_slots ks ON ks.vault_id = v.id AND ks.slot_type = s.slot_type
             WHERE s.id = $1
             FOR SHARE OF s",
        )
        .bind(session_id.as_slice())
        .bind(vault_id.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(session_row) = session_row else {
            return Err(ServerError::InvalidWsTicket);
        };
        let session_account = array16(&col::<Vec<u8>>(&session_row, "account_id")?)?;
        if session_account != ticket_account {
            return Err(ServerError::InvalidWsTicket);
        }
        let revoked_at: Option<i64> = col(&session_row, "revoked_at")?;
        let session_expires_at: i64 = col(&session_row, "expires_at")?;
        if revoked_at.is_some() || now_i64 >= session_expires_at {
            return Err(ServerError::SessionRevoked);
        }
        let session_epoch: i64 = col(&session_row, "session_epoch")?;
        let account_epoch: i64 = col(&session_row, "account_session_epoch")?;
        if session_epoch != account_epoch {
            return Err(ServerError::SessionRevoked);
        }
        let slot_type: i16 = col(&session_row, "slot_type")?;
        super::slot_from_i16(slot_type)?;
        let credential_generation = u64_col(&session_row, "credential_generation")?;
        let active_generation = optional_u64_col(&session_row, "active_generation")?
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_generation != credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let slot_credential_generation =
            optional_u64_col(&session_row, "slot_credential_generation")?;
        let slot_key_version = optional_u64_col(&session_row, "slot_key_version")?;
        let vault_key_version = u64_col(&session_row, "vault_key_version")?;
        if slot_credential_generation != Some(active_generation)
            || slot_key_version != Some(vault_key_version)
        {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let updated = sqlx::query(
            "UPDATE ws_tickets SET consumed_at = $1
             WHERE token_hash = $2 AND consumed_at IS NULL AND expires_at > $1",
        )
        .bind(now_i64)
        .bind(hash.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() != 1 {
            return Err(ServerError::InvalidWsTicket);
        }
        tx.commit().await.map_err(db_err)?;
        Ok(WsTicketContext {
            account_id: ticket_account,
            vault_id,
            session_id,
        })
    }
}
