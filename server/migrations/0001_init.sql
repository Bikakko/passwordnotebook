-- PasswordNotebook server stage-2 PostgreSQL schema.
-- All timestamps are Unix seconds (BIGINT). Binary identifiers and ciphertext
-- are BYTEA with fixed-length CHECK constraints where applicable.
-- Applied transactionally by pnb-server's built-in migration runner.

CREATE TABLE accounts (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    username_normalized TEXT NOT NULL UNIQUE
        CHECK (char_length(username_normalized) BETWEEN 1 AND 64),
    session_epoch BIGINT NOT NULL DEFAULT 1 CHECK (session_epoch > 0),
    created_at BIGINT NOT NULL
);

CREATE TABLE opaque_key_metadata (
    oprf_key_id SMALLINT PRIMARY KEY,
    suite_id SMALLINT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'retiring', 'retired', 'lost')),
    created_at BIGINT NOT NULL,
    retired_at BIGINT,
    lost_at BIGINT
);

INSERT INTO opaque_key_metadata (oprf_key_id, suite_id, status, created_at)
VALUES (1, 1, 'active', EXTRACT(EPOCH FROM NOW())::BIGINT)
ON CONFLICT (oprf_key_id) DO NOTHING;

CREATE TABLE auth_credentials (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    opaque_registration BYTEA NOT NULL,
    credential_generation BIGINT NOT NULL CHECK (credential_generation > 0),
    suite_id SMALLINT NOT NULL,
    oprf_key_id SMALLINT NOT NULL REFERENCES opaque_key_metadata(oprf_key_id),
    ksf_m_cost_kib INTEGER NOT NULL,
    ksf_t_cost INTEGER NOT NULL,
    ksf_p_cost INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('staged', 'active', 'revoked')),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    UNIQUE (account_id, slot_type, credential_generation)
);

CREATE UNIQUE INDEX auth_credentials_one_active_idx
    ON auth_credentials (account_id, slot_type)
    WHERE status = 'active';

CREATE TABLE sessions (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    family_id BYTEA NOT NULL CHECK (octet_length(family_id) = 16),
    access_token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(access_token_hash) = 32),
    access_token_expires_at BIGINT NOT NULL,
    refresh_token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(refresh_token_hash) = 32),
    previous_refresh_token_hash BYTEA CHECK (octet_length(previous_refresh_token_hash) = 32),
    refresh_grace_until BIGINT NOT NULL DEFAULT 0,
    session_epoch BIGINT NOT NULL CHECK (session_epoch > 0),
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    credential_generation BIGINT NOT NULL CHECK (credential_generation > 0),
    reauth_at BIGINT,
    last_refreshed_at BIGINT,
    expires_at BIGINT NOT NULL,
    revoked_at BIGINT,
    revoked_reason TEXT,
    created_at BIGINT NOT NULL
);

CREATE INDEX sessions_account_idx ON sessions (account_id);
CREATE INDEX sessions_family_idx ON sessions (family_id);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);
CREATE INDEX sessions_revoked_idx
    ON sessions (revoked_at)
    WHERE revoked_at IS NOT NULL;
CREATE INDEX sessions_previous_refresh_idx
    ON sessions (previous_refresh_token_hash)
    WHERE previous_refresh_token_hash IS NOT NULL;

CREATE TABLE vaults (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL UNIQUE REFERENCES accounts(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('provisioning', 'migrating', 'active', 'restoring')),
    current_revision BIGINT NOT NULL DEFAULT 0 CHECK (current_revision >= 0),
    min_retained_revision BIGINT NOT NULL DEFAULT 0 CHECK (min_retained_revision >= 0),
    restore_epoch BYTEA NOT NULL CHECK (octet_length(restore_epoch) = 16),
    key_version BIGINT NOT NULL DEFAULT 1 CHECK (key_version > 0),
    password_generation BIGINT NOT NULL DEFAULT 1 CHECK (password_generation > 0),
    recovery_generation BIGINT NOT NULL DEFAULT 1 CHECK (recovery_generation > 0),
    created_at BIGINT NOT NULL,
    CHECK (min_retained_revision <= current_revision)
);

CREATE TABLE key_slots (
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    credential_id BYTEA NOT NULL REFERENCES auth_credentials(id),
    credential_generation BIGINT NOT NULL CHECK (credential_generation > 0),
    key_version BIGINT NOT NULL CHECK (key_version > 0),
    slot_generation BIGINT NOT NULL CHECK (slot_generation > 0),
    suite_id SMALLINT NOT NULL,
    oprf_key_id SMALLINT NOT NULL REFERENCES opaque_key_metadata(oprf_key_id),
    ksf_m_cost_kib INTEGER NOT NULL,
    ksf_t_cost INTEGER NOT NULL,
    ksf_p_cost INTEGER NOT NULL,
    hkdf_version SMALLINT NOT NULL,
    salt BYTEA NOT NULL CHECK (octet_length(salt) = 16),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    wrapped_dek BYTEA NOT NULL CHECK (octet_length(wrapped_dek) = 48),
    schema_version SMALLINT NOT NULL CHECK (schema_version = 1),
    PRIMARY KEY (vault_id, slot_type)
);

CREATE FUNCTION pnb_key_slots_consistent()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM vaults v
        JOIN auth_credentials c ON c.account_id = v.account_id
        WHERE v.id = NEW.vault_id
          AND c.id = NEW.credential_id
          AND c.slot_type = NEW.slot_type
          AND c.credential_generation = NEW.credential_generation
    ) THEN
        RAISE EXCEPTION 'key_slots credential does not belong to vault account, slot and generation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER key_slots_consistent
    BEFORE INSERT OR UPDATE ON key_slots
    FOR EACH ROW EXECUTE FUNCTION pnb_key_slots_consistent();

CREATE TABLE records (
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    record_id BYTEA NOT NULL CHECK (octet_length(record_id) = 16),
    record_kind SMALLINT NOT NULL CHECK (record_kind IN (1, 2, 3)),
    operation SMALLINT NOT NULL CHECK (operation IN (1, 2, 3)),
    mutation_id BYTEA NOT NULL CHECK (octet_length(mutation_id) = 16),
    key_version BIGINT NOT NULL CHECK (key_version > 0),
    record_version BIGINT NOT NULL CHECK (record_version > 0),
    change_revision BIGINT NOT NULL CHECK (change_revision > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL
        CHECK (octet_length(ciphertext) BETWEEN 16 AND 262144),
    server_created_at BIGINT NOT NULL,
    server_updated_at BIGINT NOT NULL,
    PRIMARY KEY (vault_id, record_id)
);

CREATE TABLE record_revisions (
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    record_id BYTEA NOT NULL CHECK (octet_length(record_id) = 16),
    record_kind SMALLINT NOT NULL CHECK (record_kind IN (1, 2, 3)),
    operation SMALLINT NOT NULL CHECK (operation IN (1, 2, 3)),
    mutation_id BYTEA NOT NULL CHECK (octet_length(mutation_id) = 16),
    key_version BIGINT NOT NULL CHECK (key_version > 0),
    record_version BIGINT NOT NULL CHECK (record_version > 0),
    change_revision BIGINT NOT NULL CHECK (change_revision > 0),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL
        CHECK (octet_length(ciphertext) BETWEEN 16 AND 262144),
    server_created_at BIGINT NOT NULL,
    UNIQUE (vault_id, change_revision, record_id),
    UNIQUE (vault_id, record_id, record_version)
);

CREATE INDEX record_revisions_snapshot_idx
    ON record_revisions (vault_id, record_id, change_revision DESC);
CREATE INDEX record_revisions_delta_idx
    ON record_revisions (vault_id, change_revision, record_id);

CREATE FUNCTION pnb_record_revisions_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'record_revisions is append-only';
    END IF;
    IF current_setting('pnb.allow_record_history_delete', true) IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'record_revisions is append-only';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER record_revisions_no_update_delete
    BEFORE UPDATE OR DELETE ON record_revisions
    FOR EACH ROW EXECUTE FUNCTION pnb_record_revisions_append_only();

CREATE TABLE record_tombstones (
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    record_id BYTEA NOT NULL CHECK (octet_length(record_id) = 16),
    last_record_version BIGINT NOT NULL CHECK (last_record_version > 0),
    purged_revision BIGINT NOT NULL CHECK (purged_revision > 0),
    created_at BIGINT NOT NULL,
    PRIMARY KEY (vault_id, record_id)
);

CREATE TABLE outbox (
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL CHECK (revision > 0),
    published_at BIGINT,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (vault_id, revision)
);

CREATE INDEX outbox_unpublished_idx
    ON outbox (vault_id, revision)
    WHERE published_at IS NULL;
CREATE INDEX outbox_published_idx
    ON outbox (published_at)
    WHERE published_at IS NOT NULL;

CREATE TABLE vault_state_events (
    id BIGSERIAL PRIMARY KEY,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('provisioning', 'migrating', 'active', 'restoring')),
    latest_revision BIGINT NOT NULL CHECK (latest_revision >= 0),
    restore_epoch BYTEA NOT NULL CHECK (octet_length(restore_epoch) = 16),
    published_at BIGINT,
    created_at BIGINT NOT NULL
);

CREATE INDEX vault_state_events_unpublished_idx
    ON vault_state_events (id)
    WHERE published_at IS NULL;
CREATE INDEX vault_state_events_published_idx
    ON vault_state_events (published_at)
    WHERE published_at IS NOT NULL;
CREATE INDEX vault_state_events_vault_idx
    ON vault_state_events (vault_id);

CREATE TABLE idempotency_keys (
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    key BYTEA NOT NULL CHECK (octet_length(key) = 16),
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    status_code SMALLINT NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    response_body BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, vault_id, key)
);

CREATE INDEX idempotency_keys_expires_idx ON idempotency_keys (expires_at);

CREATE TABLE setup_operations (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    username_normalized TEXT NOT NULL,
    mode TEXT CHECK (mode IN ('empty', 'migration')),
    setup_token_hash BYTEA NOT NULL CHECK (octet_length(setup_token_hash) = 32),
    state TEXT NOT NULL CHECK (state IN ('provisioning', 'completed', 'aborted')),
    vault_id BYTEA CHECK (octet_length(vault_id) = 16),
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT
);

CREATE INDEX setup_operations_expires_idx ON setup_operations (expires_at);
CREATE INDEX setup_operations_username_idx ON setup_operations (username_normalized);
CREATE INDEX setup_operations_vault_idx
    ON setup_operations (vault_id)
    WHERE vault_id IS NOT NULL;

CREATE TABLE staged_credentials (
    setup_operation_id TEXT NOT NULL REFERENCES setup_operations(id) ON DELETE CASCADE,
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    opaque_registration BYTEA,
    credential_generation BIGINT NOT NULL DEFAULT 1 CHECK (credential_generation > 0),
    suite_id SMALLINT NOT NULL DEFAULT 1,
    oprf_key_id SMALLINT NOT NULL DEFAULT 1,
    ksf_m_cost_kib INTEGER NOT NULL DEFAULT 65536,
    ksf_t_cost INTEGER NOT NULL DEFAULT 3,
    ksf_p_cost INTEGER NOT NULL DEFAULT 4,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (setup_operation_id, slot_type)
);

CREATE TABLE maintenance_sessions (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    session_id BYTEA CHECK (session_id IS NULL OR octet_length(session_id) = 16),
    session_epoch BIGINT NOT NULL DEFAULT 1 CHECK (session_epoch > 0),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('migration', 'import', 'credential_rotation')),
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    credential_generation BIGINT NOT NULL CHECK (credential_generation > 0),
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    reauthenticated_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT
);

CREATE INDEX maintenance_sessions_account_vault_idx
    ON maintenance_sessions (account_id, vault_id);
CREATE INDEX maintenance_sessions_expires_idx
    ON maintenance_sessions (expires_at);

CREATE TABLE credential_rotations (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    slot_type SMALLINT NOT NULL CHECK (slot_type IN (1, 2)),
    state TEXT NOT NULL CHECK (state IN ('staged', 'active', 'aborted')),
    expected_credential_generation BIGINT NOT NULL,
    expected_slot_generation BIGINT NOT NULL,
    expected_key_version BIGINT NOT NULL,
    staged_registration BYTEA,
    staged_wrapped_dek BYTEA CHECK (staged_wrapped_dek IS NULL OR octet_length(staged_wrapped_dek) = 48),
    request_hash BYTEA CHECK (request_hash IS NULL OR octet_length(request_hash) = 32),
    result BYTEA,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    consumed_at BIGINT
);

CREATE UNIQUE INDEX credential_rotations_one_staged_idx
    ON credential_rotations (vault_id, slot_type)
    WHERE state = 'staged';
CREATE INDEX credential_rotations_account_idx
    ON credential_rotations (account_id);

CREATE TABLE oprf_recovery_tickets (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    session_id BYTEA NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_by TEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT,
    created_at BIGINT NOT NULL
);

CREATE TABLE ws_tickets (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    session_id BYTEA NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT
);

CREATE INDEX ws_tickets_account_idx ON ws_tickets (account_id);
CREATE INDEX ws_tickets_vault_idx ON ws_tickets (vault_id);
CREATE INDEX ws_tickets_expires_idx ON ws_tickets (expires_at);

CREATE FUNCTION pnb_ws_tickets_consistent()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM accounts a
        JOIN vaults v ON v.id = NEW.vault_id AND v.account_id = a.id
        JOIN sessions s ON s.id = NEW.session_id AND s.account_id = a.id
        WHERE a.id = NEW.account_id
    ) THEN
        RAISE EXCEPTION 'ws ticket account, vault and session are inconsistent';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER ws_tickets_consistent
    BEFORE INSERT OR UPDATE ON ws_tickets
    FOR EACH ROW EXECUTE FUNCTION pnb_ws_tickets_consistent();

CREATE TABLE maintenance_operations (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('migration', 'import')),
    state TEXT NOT NULL CHECK (state IN ('staged', 'uploading', 'activating', 'completed', 'aborted')),
    owner_session_id BYTEA NOT NULL REFERENCES maintenance_sessions(id),
    lease_expires_at BIGINT NOT NULL,
    expected_revision BIGINT NOT NULL CHECK (expected_revision >= 0),
    final_revision BIGINT,
    revisions_written BIGINT NOT NULL DEFAULT 0 CHECK (revisions_written >= 0),
    records_written BIGINT NOT NULL DEFAULT 0 CHECK (records_written >= 0),
    staged_payload BYTEA,
    has_manifest BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE UNIQUE INDEX maintenance_operations_one_active_idx
    ON maintenance_operations (vault_id)
    WHERE state NOT IN ('completed', 'aborted');

CREATE FUNCTION pnb_maintenance_operations_consistent()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM maintenance_sessions ms
        WHERE ms.id = NEW.owner_session_id
          AND ms.account_id = NEW.account_id
          AND ms.vault_id = NEW.vault_id
    ) THEN
        RAISE EXCEPTION 'maintenance operation owner does not match account and vault';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER maintenance_operations_consistent
    BEFORE INSERT OR UPDATE ON maintenance_operations
    FOR EACH ROW EXECUTE FUNCTION pnb_maintenance_operations_consistent();

CREATE TABLE staged_records (
    operation_id BYTEA NOT NULL REFERENCES maintenance_operations(id) ON DELETE CASCADE,
    vault_id BYTEA NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    sequence BIGINT NOT NULL CHECK (sequence >= 0),
    chunk_hash BYTEA NOT NULL CHECK (octet_length(chunk_hash) = 32),
    chunk_payload BYTEA NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (operation_id, sequence)
);

CREATE INDEX staged_records_vault_idx ON staged_records (vault_id, operation_id);

CREATE TABLE staged_record_ids (
    operation_id BYTEA NOT NULL REFERENCES maintenance_operations(id) ON DELETE CASCADE,
    record_id BYTEA NOT NULL CHECK (octet_length(record_id) = 16),
    PRIMARY KEY (operation_id, record_id)
);

CREATE FUNCTION pnb_staged_records_consistent()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM maintenance_operations mo
        WHERE mo.id = NEW.operation_id AND mo.vault_id = NEW.vault_id
    ) THEN
        RAISE EXCEPTION 'staged record does not belong to operation vault';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER staged_records_consistent
    BEFORE INSERT OR UPDATE ON staged_records
    FOR EACH ROW EXECUTE FUNCTION pnb_staged_records_consistent();
