use super::*;

impl ServerCore {
    pub(crate) fn take_pending_events(&mut self) -> Vec<NotificationEvent> {
        std::mem::take(&mut self.pending_events)
    }

    pub(crate) fn take_pending_ws_closes(&mut self) -> Vec<PendingWsClose> {
        std::mem::take(&mut self.pending_ws_closes)
    }

    pub(crate) fn queue_ws_close_session(
        &mut self,
        session_id: [u8; 16],
        reason: WsCloseReason,
    ) {
        self.pending_ws_closes.push(PendingWsClose {
            target: PendingWsCloseTarget::Session(session_id),
            reason,
        });
    }

    pub(crate) fn queue_ws_close_sessions(
        &mut self,
        session_ids: impl IntoIterator<Item = [u8; 16]>,
        reason: WsCloseReason,
    ) {
        for session_id in session_ids {
            self.queue_ws_close_session(session_id, reason);
        }
    }

    pub(crate) fn queue_ws_close_account(&mut self, account_id: [u8; 16], reason: WsCloseReason) {
        self.pending_ws_closes.push(PendingWsClose {
            target: PendingWsCloseTarget::Account(account_id),
            reason,
        });
    }

    pub(crate) fn remove_ws_tickets_for_session(&mut self, session_id: [u8; 16]) {
        self.ws_tickets
            .retain(|_, ticket| ticket.session_id != session_id);
    }

    pub(crate) fn remove_ws_tickets_for_sessions(&mut self, session_ids: &HashSet<[u8; 16]>) {
        self.ws_tickets
            .retain(|_, ticket| !session_ids.contains(&ticket.session_id));
    }

    pub fn issue_ws_ticket(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        let fields = merge_objects(
            self.session_log_fields(access_token),
            json!({ "request_vault_id": hex(&vault_id) }),
        );
        let result = self.issue_ws_ticket_inner(access_token, vault_id);
        self.log_result("ws_ticket_issue", fields, result)
    }

    fn issue_ws_ticket_inner(
        &mut self,
        access_token: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketResponse, ServerError> {
        let auth = self.authenticate_access(access_token)?;
        if auth.vault_id != vault_id {
            return Err(ServerError::VaultNotFound);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::VaultNotFound)?;
        if vault.account_id != auth.account_id {
            return Err(ServerError::VaultNotFound);
        }
        let now = unix_now();
        self.maybe_cleanup(now);
        self.ws_tickets.retain(|_, ticket| ticket.expires_at > now);
        let account_tickets = self
            .ws_tickets
            .values()
            .filter(|ticket| ticket.account_id == auth.account_id)
            .count();
        if self.ws_tickets.len() >= MAX_WS_TICKETS
            || account_tickets >= MAX_WS_TICKETS_PER_ACCOUNT
        {
            return Err(ServerError::RateLimited {
                retry_after_seconds: 60,
            });
        }
        let ticket = random_token()?;
        let expires_at = now.saturating_add(self.config.ws_ticket_ttl_seconds);
        self.ws_tickets.insert(
            token_hash(&ticket),
            WsTicket {
                account_id: auth.account_id,
                vault_id,
                session_id: auth.session_id,
                created_at: now,
                expires_at,
                consumed_at: None,
            },
        );
        Ok(WsTicketResponse {
            ticket,
            expires_at,
        })
    }

    pub fn consume_ws_ticket(
        &mut self,
        ticket: &str,
        vault_id: [u8; 16],
    ) -> Result<WsTicketContext, ServerError> {
        let now = unix_now();
        let hash = token_hash(ticket);
        let record = self
            .ws_tickets
            .get(&hash)
            .cloned()
            .ok_or(ServerError::InvalidWsTicket)?;
        if record.expires_at <= now
            || record.consumed_at.is_some()
            || record.vault_id != vault_id
        {
            return Err(ServerError::InvalidWsTicket);
        }
        let vault = self
            .vaults
            .get(&vault_id)
            .ok_or(ServerError::InvalidWsTicket)?;
        if vault.account_id != record.account_id {
            return Err(ServerError::InvalidWsTicket);
        }
        let session = self
            .sessions
            .get(&record.session_id)
            .ok_or(ServerError::InvalidWsTicket)?;
        if session.account_id != record.account_id || session.vault_id != vault_id {
            return Err(ServerError::InvalidWsTicket);
        }
        if session.revoked_at.is_some() || now >= session.expires_at {
            return Err(ServerError::SessionRevoked);
        }
        let account = self
            .accounts
            .get(&record.account_id)
            .ok_or(ServerError::InvalidWsTicket)?;
        if account.session_epoch != session.session_epoch {
            return Err(ServerError::SessionRevoked);
        }
        let active_credential = account
            .credentials
            .get(&session.slot_type.as_u8())
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if active_credential.credential_generation != session.credential_generation {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let key_slot = vault
            .key_slots
            .get(&session.slot_type.as_u8())
            .ok_or(ServerError::CredentialGenerationChanged)?;
        if key_slot.credential_generation != active_credential.credential_generation
            || key_slot.key_version != vault.key_version
        {
            return Err(ServerError::CredentialGenerationChanged);
        }
        let record = self
            .ws_tickets
            .get_mut(&hash)
            .ok_or(ServerError::InvalidWsTicket)?;
        if record.consumed_at.is_some() || record.expires_at <= now {
            return Err(ServerError::InvalidWsTicket);
        }
        record.consumed_at = Some(now);
        Ok(WsTicketContext {
            account_id: record.account_id,
            vault_id,
            session_id: record.session_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use pnb_protocol::keyslot::{KeySlot, SlotType};

    use super::super::{
        Account, Credential, ServerConfig, ServerCore, Session, Vault, VaultState, token_hash,
        unix_now,
    };
    use crate::error::ServerError;
    use crate::logging::ServerLogger;

    struct Fixture {
        core: ServerCore,
        log_dir: std::path::PathBuf,
        account_id: [u8; 16],
        vault_id: [u8; 16],
        session_id: [u8; 16],
        access_token: String,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.log_dir);
        }
    }

    fn fixture() -> Fixture {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let log_dir = std::env::temp_dir().join(format!(
            "pnb-ws-core-test-{}-{nanos}",
            std::process::id()
        ));
        let logger = ServerLogger::new(&log_dir).expect("logger");
        let mut core =
            ServerCore::with_config_and_logger(ServerConfig::default(), logger).expect("core");
        let now = unix_now();
        let account_id = [1u8; 16];
        let vault_id = [2u8; 16];
        let session_id = [3u8; 16];
        let access_token = "ws-core-test-access-token".to_owned();
        let access_token_hash = token_hash(&access_token);
        let export_key = [9u8; 32];
        let dek = [4u8; 32];
        let slot = KeySlot::seal_dek(
            &export_key,
            vault_id,
            SlotType::Master,
            1,
            1,
            1,
            &dek,
        )
        .expect("seal slot");
        let mut credentials = HashMap::new();
        credentials.insert(
            SlotType::Master.as_u8(),
            Credential {
                registration: vec![1, 2, 3],
                credential_generation: 1,
            },
        );
        let mut key_slots = HashMap::new();
        key_slots.insert(SlotType::Master.as_u8(), slot);
        core.accounts.insert(
            account_id,
            Account {
                id: account_id,
                username: "ws-core-user".into(),
                session_epoch: 1,
                credentials,
                vault_id,
            },
        );
        core.vaults.insert(
            vault_id,
            Vault {
                id: vault_id,
                account_id,
                state: VaultState::Active,
                current_revision: 0,
                min_retained_revision: 0,
                restore_epoch: [7u8; 16],
                key_version: 1,
                password_generation: 1,
                recovery_generation: 1,
                key_slots,
                records: HashMap::new(),
                record_history: HashMap::new(),
                revisions: std::collections::BTreeMap::new(),
                tombstones: std::collections::HashSet::new(),
                outbox: Vec::new(),
                idempotency: HashMap::new(),
            },
        );
        let session = Session {
            id: session_id,
            account_id,
            vault_id,
            device_id: "ws-core-device".into(),
            device_name: "WS Core Test".into(),
            family_id: [5u8; 16],
            created_at: now,
            access_token_hash,
            access_token_expires_at: now.saturating_add(300),
            refresh_token_hash: token_hash("refresh-token"),
            previous_refresh_token_hash: None,
            refresh_grace_until: 0,
            session_epoch: 1,
            slot_type: SlotType::Master,
            credential_generation: 1,
            reauth_at: None,
            last_refreshed_at: None,
            expires_at: now.saturating_add(300),
            revoked_at: None,
            revoked_reason: None,
        };
        core.sessions.insert(session_id, session);
        core.session_by_access_hash
            .insert(access_token_hash, session_id);
        Fixture {
            core,
            log_dir,
            account_id,
            vault_id,
            session_id,
            access_token,
        }
    }

    #[test]
    fn ws_ticket_consume_revalidates_session_epoch_credentials_and_key_version() {
        let mut fx = fixture();
        let first = fx
            .core
            .issue_ws_ticket(&fx.access_token, fx.vault_id)
            .expect("issue ticket");
        let context = fx
            .core
            .consume_ws_ticket(&first.ticket, fx.vault_id)
            .expect("consume ticket");
        assert_eq!(context.account_id, fx.account_id);
        assert_eq!(context.vault_id, fx.vault_id);
        assert_eq!(context.session_id, fx.session_id);
        assert_eq!(
            fx.core.consume_ws_ticket(&first.ticket, fx.vault_id),
            Err(ServerError::InvalidWsTicket)
        );

        let credential_ticket = fx
            .core
            .issue_ws_ticket(&fx.access_token, fx.vault_id)
            .expect("issue credential ticket");
        fx.core
            .sessions
            .get_mut(&fx.session_id)
            .expect("session")
            .credential_generation = 2;
        assert_eq!(
            fx.core
                .consume_ws_ticket(&credential_ticket.ticket, fx.vault_id),
            Err(ServerError::CredentialGenerationChanged)
        );
        fx.core
            .sessions
            .get_mut(&fx.session_id)
            .expect("session")
            .credential_generation = 1;

        let key_ticket = fx
            .core
            .issue_ws_ticket(&fx.access_token, fx.vault_id)
            .expect("issue key ticket");
        fx.core.vaults.get_mut(&fx.vault_id).expect("vault").key_version = 2;
        assert_eq!(
            fx.core.consume_ws_ticket(&key_ticket.ticket, fx.vault_id),
            Err(ServerError::CredentialGenerationChanged)
        );
        fx.core.vaults.get_mut(&fx.vault_id).expect("vault").key_version = 1;

        let epoch_ticket = fx
            .core
            .issue_ws_ticket(&fx.access_token, fx.vault_id)
            .expect("issue epoch ticket");
        fx.core
            .accounts
            .get_mut(&fx.account_id)
            .expect("account")
            .session_epoch = 2;
        assert_eq!(
            fx.core.consume_ws_ticket(&epoch_ticket.ticket, fx.vault_id),
            Err(ServerError::SessionRevoked)
        );
    }
}
