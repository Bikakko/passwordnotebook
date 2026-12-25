use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::api::*;
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, SlotType};
use pnb_protocol::random_array;
use pnb_server::{
    ServerConfig, ServerCore, ServerError, ServerLogger, StoredHttpResponse,
};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-server-stage2-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp log dir");
    dir
}

fn new_server(name: &str, config: ServerConfig) -> (ServerCore, PathBuf) {
    let log_dir = temp_log_dir(name);
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let server = ServerCore::with_config_and_logger(config, logger).expect("server setup");
    (server, log_dir)
}

fn login_session(
    server: &mut ServerCore,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> (LoginFinishResponse, Zeroizing<Vec<u8>>) {
    let (pending, request) = login_start(password).expect("login start");
    let started = server
        .login_start(username, slot_type, &request)
        .expect("server login start");
    let finished =
        login_finish(pending, password, &started.message).expect("login finish");
    let success = server
        .login_finish_with_device(
            &started.login_id,
            &finished.finalization,
            Some("device-test-1"),
            Some("Test Device"),
        )
        .expect("server login finish");
    (success, finished.export_key)
}

fn register_master(
    server: &mut ServerCore,
    username: &str,
) -> (String, String, Zeroizing<Vec<u8>>) {
    let (pending, request) = registration_start(PASSWORD).expect("registration start");
    let started = server
        .register_start(username, SlotType::Master, None, None, &request)
        .expect("master registration start");
    let setup_token = started.setup_token.clone().expect("setup token");
    let registered = registration_finish(pending, PASSWORD, &started.message)
        .expect("registration finish");
    server
        .register_finish(
            &started.setup_id,
            SlotType::Master,
            &setup_token,
            &registered.upload,
        )
        .expect("store master registration");
    (started.setup_id, setup_token, registered.export_key)
}

fn register_recovery(
    server: &mut ServerCore,
    username: &str,
    setup_id: &str,
    setup_token: &str,
) -> Zeroizing<Vec<u8>> {
    let (pending, request) = registration_start(RECOVERY).expect("recovery start");
    let started = server
        .register_start(
            username,
            SlotType::Recovery,
            Some(setup_id),
            Some(setup_token),
            &request,
        )
        .expect("recovery registration start");
    let registered = registration_finish(pending, RECOVERY, &started.message)
        .expect("recovery registration finish");
    server
        .register_finish(setup_id, SlotType::Recovery, setup_token, &registered.upload)
        .expect("store recovery registration");
    registered.export_key
}

fn make_slot(export_key: &[u8], vault_id: [u8; 16], slot_type: SlotType, dek: &[u8; 32]) -> KeySlot {
    KeySlot::seal_dek(export_key, vault_id, slot_type, 1, 1, 1, dek).expect("wrap dek")
}

fn make_record(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_kind: RecordKind,
    operation: Operation,
    record_version: u64,
    dek: &[u8; 32],
    plaintext: &[u8],
) -> EncryptedRecord {
    EncryptedRecord::seal(
        dek,
        RecordMeta {
            vault_id,
            record_id,
            record_kind,
            operation,
            mutation_id: random_array::<16>().expect("mutation id"),
            key_version: 1,
            record_version,
        },
        plaintext,
    )
    .expect("seal record")
}

fn make_entry(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_version: u64,
    dek: &[u8; 32],
    plaintext: &[u8],
) -> EncryptedRecord {
    make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        record_version,
        dek,
        plaintext,
    )
}

fn make_manifest(vault_id: [u8; 16], record_version: u64, dek: &[u8; 32]) -> EncryptedRecord {
    make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        record_version,
        dek,
        b"{\"categories\":[],\"tags\":[]}",
    )
}

struct Fixture {
    access_token: String,
    refresh_token: String,
    vault_id: [u8; 16],
    dek: [u8; 32],
}

fn setup_empty(server: &mut ServerCore, username: &str) -> Fixture {
    let (setup_id, setup_token, master_export) = register_master(server, username);
    let recovery_export = register_recovery(server, username, &setup_id, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let request = SetupFinishRequest {
        mode: SetupMode::Empty,
        vault_id,
        slots: vec![
            make_slot(&master_export, vault_id, SlotType::Master, &dek),
            make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek),
        ],
        initial_manifest: Some(make_manifest(vault_id, 1, &dek)),
    };
    server
        .setup_finish(&setup_id, &setup_token, request)
        .expect("empty setup");
    let (login, _) = login_session(server, username, PASSWORD, SlotType::Master);
    Fixture {
        access_token: login.access_token,
        refresh_token: login.refresh_token,
        vault_id,
        dek,
    }
}

fn put_request_body(request: &PutRecordRequest) -> Vec<u8> {
    serde_json::to_vec(request).expect("serialize put request")
}

fn put_single(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> Result<StoredHttpResponse, ServerError> {
    let body = put_request_body(request);
    server.put_record(
        access_token,
        vault_id,
        request.record.record_id,
        &encode_id_hex(&request.record.mutation_id),
        &body,
    )
}

fn put_single_ok(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> PutRecordResponse {
    let reply = put_single(server, access_token, vault_id, request).expect("put reply");
    assert_eq!(
        reply.status,
        200,
        "unexpected status: {}",
        String::from_utf8_lossy(&reply.body)
    );
    serde_json::from_slice(&reply.body).expect("put response")
}

fn batch_body(request: &BatchWriteRequest) -> Vec<u8> {
    serde_json::to_vec(request).expect("serialize batch request")
}

fn batch_write(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &BatchWriteRequest,
) -> Result<StoredHttpResponse, ServerError> {
    let body = batch_body(request);
    server.write_batch(
        access_token,
        vault_id,
        &encode_id_hex(&request.mutation_id),
        &body,
    )
}

#[test]
fn snapshots_deltas_batches_and_idempotency() {
    let (mut server, log_dir) = new_server("sync", ServerConfig::default());
    let fixture = setup_empty(&mut server, "Alice");
    let session = fixture.access_token.clone();
    let vault_id = fixture.vault_id;
    let dek = fixture.dek;

    let id_a = random_array::<16>().expect("id a");
    let id_b = random_array::<16>().expect("id b");
    let id_c = random_array::<16>().expect("id c");
    let entry_a = make_entry(vault_id, id_a, 1, &dek, b"a-v1");
    let entry_b = make_entry(vault_id, id_b, 1, &dek, b"b-v1");
    let entry_c = make_entry(vault_id, id_c, 1, &dek, b"c-v1");
    for record in [&entry_a, &entry_b, &entry_c] {
        let response = put_single_ok(
            &mut server,
            &session,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: record.clone(),
            },
        );
        assert!(matches!(response.vault_revision, 2..=4));
    }

    let batch_mutation = random_array::<16>().expect("batch mutation");
    let a_v2_meta = RecordMeta {
        vault_id,
        record_id: id_a,
        record_kind: RecordKind::Entry,
        operation: Operation::Upsert,
        mutation_id: batch_mutation,
        key_version: 1,
        record_version: 2,
    };
    let b_v2_meta = RecordMeta {
        vault_id,
        record_id: id_b,
        record_kind: RecordKind::Entry,
        operation: Operation::Upsert,
        mutation_id: batch_mutation,
        key_version: 1,
        record_version: 2,
    };
    let a_v2 = EncryptedRecord::seal(&dek, a_v2_meta, b"a-v2").expect("seal a v2");
    let b_v2 = EncryptedRecord::seal(&dek, b_v2_meta, b"b-v2").expect("seal b v2");
    let batch = BatchWriteRequest {
        mutation_id: batch_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: id_a,
                base_version: 1,
                record: a_v2.clone(),
            },
            BatchChange {
                record_id: id_b,
                base_version: 1,
                record: b_v2.clone(),
            },
        ],
    };
    let reply = batch_write(&mut server, &session, vault_id, &batch).expect("batch response");
    assert_eq!(reply.status, 200);
    let batch_response: BatchWriteResponse =
        serde_json::from_slice(&reply.body).expect("parse batch response");
    assert_eq!(batch_response.vault_revision, 5);
    assert_eq!(batch_response.results.len(), 2);
    assert_eq!(batch_response.results[0].record_version, 2);

    // Untranslated / failed batch due to one stale change must not partially commit.
    let failed_mutation = random_array::<16>().expect("failed mutation");
    let failed_batch = BatchWriteRequest {
        mutation_id: failed_mutation,
        base_manifest_version: 1,
        changes: vec![
            BatchChange {
                record_id: id_a,
                base_version: 1,
                record: EncryptedRecord::seal(
                    &dek,
                    RecordMeta {
                        vault_id,
                        record_id: id_a,
                        record_kind: RecordKind::Entry,
                        operation: Operation::Upsert,
                        mutation_id: failed_mutation,
                        key_version: 1,
                        record_version: 2,
                    },
                    b"a-stale-should-not-commit",
                )
                .expect("seal stale a"),
            },
            BatchChange {
                record_id: id_c,
                base_version: 0,
                record: EncryptedRecord::seal(
                    &dek,
                    RecordMeta {
                        vault_id,
                        record_id: id_c,
                        record_kind: RecordKind::Entry,
                        operation: Operation::Upsert,
                        mutation_id: failed_mutation,
                        key_version: 1,
                        record_version: 1,
                    },
                    b"c-v1-should-not-commit",
                )
                .expect("seal c candidate"),
            },
        ],
    };
    let failed_reply = batch_write(&mut server, &session, vault_id, &failed_batch)
        .expect("conflict is a cached 409 response");
    assert_eq!(failed_reply.status, 409);
    let conflict: ErrorResponse =
        serde_json::from_slice(&failed_reply.body).expect("parse conflict");
    assert_eq!(conflict.code, "version_conflict");
    assert_eq!(conflict.conflict.expect("detail").record_id, id_a);
    let current_a = server
        .get_record(&session, vault_id, id_a)
        .expect("get a");
    assert_eq!(current_a.record_version, 2);
    assert_eq!(current_a.open(&dek).expect("open a").as_slice(), b"a-v2");
    let current_c = server
        .get_record(&session, vault_id, id_c)
        .expect("get c");
    assert_eq!(current_c.record_version, 1);
    assert_eq!(current_c.open(&dek).expect("open c").as_slice(), b"c-v1");

    // Retrying the exact conflict bytes returns the cached 409.
    let retry = batch_write(&mut server, &session, vault_id, &failed_batch)
        .expect("cached conflict");
    assert_eq!(retry.status, 409);
    assert_eq!(retry.body, failed_reply.body);

    // Same idempotency key with a different body is rejected.
    let mut altered_batch = failed_batch.clone();
    altered_batch.changes[0].record = EncryptedRecord::seal(
        &dek,
        RecordMeta {
            vault_id,
            record_id: id_a,
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id: failed_mutation,
            key_version: 1,
            record_version: 2,
        },
        b"different bytes",
    )
    .expect("seal altered batch record");
    assert_eq!(
        batch_write(&mut server, &session, vault_id, &altered_batch),
        Err(ServerError::IdempotencyKeyReused)
    );

    // Pitfall check: a write rejected by validation is not cached and can be fixed.
    let validation_mutation = random_array::<16>().expect("validation mutation");
    let bad_request = PutRecordRequest {
        base_manifest_version: 1,
        base_version: 0,
        record: EncryptedRecord::seal(
            &dek,
            RecordMeta {
                vault_id,
                record_id: random_array::<16>().expect("d id"),
                record_kind: RecordKind::Entry,
                operation: Operation::Upsert,
                mutation_id: validation_mutation,
                key_version: 1,
                record_version: 2,
            },
            b"wrong base+1",
        )
        .expect("seal bad version"),
    };
    assert!(matches!(
        put_single(&mut server, &session, vault_id, &bad_request),
        Err(ServerError::InvalidRecordVersion)
    ));
    let good_request = PutRecordRequest {
        base_version: 0,
        base_manifest_version: 1,
        record: EncryptedRecord::seal(
            &dek,
            RecordMeta {
                vault_id,
                record_id: random_array::<16>().expect("d id fixed"),
                record_kind: RecordKind::Entry,
                operation: Operation::Upsert,
                mutation_id: validation_mutation,
                key_version: 1,
                record_version: 1,
            },
            b"fixed",
        )
        .expect("seal fixed"),
    };
    let fixed_reply = put_single(&mut server, &session, vault_id, &good_request)
        .expect("fixed request succeeds with same key");
    assert_eq!(fixed_reply.status, 200);

    // Now continue history from the deterministic state before the extra entry:
    // purge A at revision 6 and update B at revision 7 using base versions from rev 5.
    // Note: the fixed entry above consumed revision 6, so account for it.
    let purge = make_record(
        vault_id,
        id_a,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        3,
        &dek,
        b"{}",
    );
    let purge_response = put_single_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: purge,
        },
    );
    let purge_revision = purge_response.vault_revision;
    let b_v3 = make_entry(vault_id, id_b, 3, &dek, b"b-v3");
    let b_response = put_single_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: b_v3.clone(),
        },
    );
    let head = b_response.vault_revision;

    // Snapshot at R=3 sees only manifest + A + B at revision <= 3.
    let mut seen_r3 = Vec::new();
    let mut after_r3 = None;
    let mut first_epoch = None;
    let mut r3_pages = 0;
    loop {
        let page = server
            .snapshot(&session, vault_id, 3, after_r3, Some(1))
            .expect("snapshot r3 page");
        assert_eq!(page.snapshot_revision, 3);
        assert_eq!(page.min_retained_revision, 0);
        if let Some(epoch) = first_epoch {
            assert_eq!(page.restore_epoch, epoch);
        } else {
            first_epoch = Some(page.restore_epoch);
        }
        let next = page.next_after_record_id;
        seen_r3.extend(page.records);
        r3_pages += 1;
        if !page.has_more {
            break;
        }
        after_r3 = next;
        assert!(r3_pages < 10);
    }
    assert_eq!(seen_r3.len(), 3);
    assert!(seen_r3.iter().any(|r| r.record_id == MANIFEST_RECORD_ID));
    let a_at_3 = seen_r3
        .iter()
        .find(|r| r.record_id == id_a)
        .expect("A at R=3");
    assert_eq!(a_at_3.record_version, 1);
    assert_eq!(a_at_3.open(&dek).expect("open A at R=3").as_slice(), b"a-v1");
    let b_at_3 = seen_r3
        .iter()
        .find(|r| r.record_id == id_b)
        .expect("B at R=3");
    assert_eq!(b_at_3.record_version, 1);
    assert!(seen_r3.iter().all(|r| r.record_id != id_c));

    // Snapshot at R=5 sees the batch updates and C, but not the later changes.
    let snapshot_r5 = server
        .snapshot(&session, vault_id, 5, None, Some(10))
        .expect("snapshot r5");
    assert_eq!(snapshot_r5.records.len(), 4);
    let a_at_5 = snapshot_r5
        .records
        .iter()
        .find(|r| r.record_id == id_a)
        .expect("A at R=5");
    assert_eq!(a_at_5.record_version, 2);
    assert_eq!(a_at_5.open(&dek).expect("open A at R=5").as_slice(), b"a-v2");
    let b_at_5 = snapshot_r5
        .records
        .iter()
        .find(|r| r.record_id == id_b)
        .expect("B at R=5");
    assert_eq!(b_at_5.record_version, 2);
    let c_at_5 = snapshot_r5
        .records
        .iter()
        .find(|r| r.record_id == id_c)
        .expect("C at R=5");
    assert_eq!(c_at_5.record_version, 1);
    assert_eq!(c_at_5.open(&dek).expect("open C at R=5").as_slice(), b"c-v1");

    // Collect the complete snapshot at head and verify state at head.
    let mut all_at_head = Vec::new();
    let mut after = None;
    let mut pages = 0;
    loop {
        let page = server
            .snapshot(&session, vault_id, head, after, Some(2))
            .expect("snapshot head page");
        assert_eq!(page.snapshot_revision, head);
        assert_eq!(page.min_retained_revision, 0);
        pages += 1;
        let next = page.next_after_record_id;
        all_at_head.extend(page.records);
        if !page.has_more {
            break;
        }
        after = next;
        assert!(pages < 10);
    }
    assert_eq!(all_at_head.len(), 5);
    assert!(all_at_head.iter().any(|record| record.record_id == MANIFEST_RECORD_ID));
    let a_head = all_at_head
        .iter()
        .find(|record| record.record_id == id_a)
        .expect("A head");
    assert_eq!(a_head.record_kind, RecordKind::PurgeTombstone);
    assert_eq!(a_head.record_version, 3);
    let b_head = all_at_head
        .iter()
        .find(|record| record.record_id == id_b)
        .expect("B head");
    assert_eq!(b_head.record_version, 3);
    assert_eq!(b_head.open(&dek).expect("open b head").as_slice(), b"b-v3");
    let c_head = all_at_head
        .iter()
        .find(|record| record.record_id == id_c)
        .expect("C head");
    assert_eq!(c_head.record_version, 1);

    // Out-of-range snapshot requires a fresh snapshot.
    assert_eq!(
        server.snapshot(&session, vault_id, head + 1, None, None),
        Err(ServerError::SnapshotRequired)
    );
    assert!(matches!(
        server.snapshot(&session, vault_id, head, None, Some(0)),
        Err(ServerError::InvalidInput(_))
    ));

    // Delta pagination includes complete revisions and never splits one.
    let first_delta = server
        .delta(&session, vault_id, 2, Some(2))
        .expect("delta page 1");
    assert!(!first_delta.snapshot_required);
    assert_eq!(first_delta.latest_revision, head);
    assert_eq!(first_delta.next_cursor, 4);
    assert!(first_delta.has_more);
    assert_eq!(first_delta.records.len(), 2);
    assert_eq!(first_delta.records[0].change_revision, 3);
    assert_eq!(first_delta.records[1].change_revision, 4);

    let revision_five = server
        .delta(&session, vault_id, 4, Some(1))
        .expect("delta rev5");
    assert_eq!(revision_five.next_cursor, 5);
    assert_eq!(revision_five.records.len(), 2, "one complete batch revision");
    assert!(revision_five
        .records
        .iter()
        .all(|record| record.change_revision == 5));
    assert!(revision_five.has_more);

    let tail = server
        .delta(&session, vault_id, 5, Some(100))
        .expect("delta tail");
    assert_eq!(tail.next_cursor, head);
    assert!(!tail.has_more);
    assert_eq!(tail.records.last().expect("tail record").change_revision, head);
    assert!(tail.records.iter().any(|record| {
        record.change_revision == purge_revision
            && record.record.record_id == id_a
            && record.record.record_kind == RecordKind::PurgeTombstone
    }));

    let at_head = server
        .delta(&session, vault_id, head, None)
        .expect("delta at head");
    assert!(at_head.records.is_empty());
    assert_eq!(at_head.next_cursor, head);
    assert!(!at_head.has_more);
    assert!(!at_head.snapshot_required);

    let beyond = server
        .delta(&session, vault_id, head + 1, None)
        .expect("delta beyond head");
    assert!(beyond.snapshot_required);
    assert!(beyond.records.is_empty());

    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn refresh_rotation_logout_and_token_expiry_errors() {
    let (mut server, log_dir) = new_server("sessions", ServerConfig::default());
    let fixture = setup_empty(&mut server, "Alice");
    let original_access = fixture.access_token.clone();
    let original_refresh = fixture.refresh_token.clone();

    let refreshed = server
        .refresh(&original_refresh)
        .expect("refresh rotates tokens");
    assert_ne!(refreshed.access_token, original_access);
    assert_ne!(refreshed.refresh_token, original_refresh);
    assert!(refreshed.access_expires_at > 0);
    server
        .authenticate_access(&refreshed.access_token)
        .expect("new access token works");
    assert_eq!(
        server.authenticate_access(&original_access),
        Err(ServerError::InvalidAccessToken)
    );
    // The exact old refresh token inside the grace window can be retried.
    let grace = server
        .refresh(&original_refresh)
        .expect("grace retry accepted");
    assert_ne!(grace.refresh_token, refreshed.refresh_token);
    server
        .authenticate_access(&grace.access_token)
        .expect("grace-rotated access token works");

    server.logout(&grace.access_token).expect("logout");
    assert_eq!(
        server.authenticate_access(&grace.access_token),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server.refresh(&grace.refresh_token),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server.authenticate_access("unknown-access-token"),
        Err(ServerError::InvalidAccessToken)
    );
    assert_eq!(
        server.refresh("unknown-refresh-token"),
        Err(ServerError::InvalidRefreshToken)
    );

    // A zero grace window plus time progression turns a previous refresh token
    // into a family-wide reuse revocation.
    let config = ServerConfig {
        refresh_grace_seconds: 0,
        ..ServerConfig::default()
    };
    let (mut server2, log_dir2) = new_server("sessions-reuse", config);
    let fixture2 = setup_empty(&mut server2, "Bob");
    let rotated = server2.refresh(&fixture2.refresh_token).expect("rotate once");
    assert_eq!(
        server2.refresh(&fixture2.refresh_token),
        Err(ServerError::SessionRevoked),
        "zero grace window must not accept a same-second replay"
    );
    assert_eq!(
        server2.authenticate_access(&rotated.access_token),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server2.refresh(&rotated.refresh_token),
        Err(ServerError::SessionRevoked)
    );

    // A grace retry is accepted once and consumes the previous token.
    let config3 = ServerConfig {
        refresh_grace_seconds: 2,
        ..ServerConfig::default()
    };
    let (mut server3, log_dir3) = new_server("sessions-grace-fixed", config3);
    let fixture3 = setup_empty(&mut server3, "Eve");
    let initial = fixture3.refresh_token.clone();
    server3.refresh(&initial).expect("first rotation");
    std::thread::sleep(Duration::from_millis(300));
    let last_grace = server3.refresh(&initial).expect("first grace retry");
    assert_eq!(
        server3.refresh(&initial),
        Err(ServerError::InvalidRefreshToken),
        "grace retry must consume the previous token"
    );
    server3
        .authenticate_access(&last_grace.access_token)
        .expect("grace token works inside fixed window");

    drop(server);
    drop(server2);
    drop(server3);
    let _ = std::fs::remove_dir_all(&log_dir);
    let _ = std::fs::remove_dir_all(&log_dir2);
    let _ = std::fs::remove_dir_all(&log_dir3);
}

#[test]
fn migration_chunks_lease_takeover_activation_and_abort() {
    let config = ServerConfig {
        max_batch_records: 2,
        // 服务端 unix_now() 截断到整秒:1 秒租约实际只剩 0~1 秒,CI 稍慢就会在
        // 上传前过期。用 3 秒并配合心跳,等待接管时再留出足够余量。
        migration_lease_seconds: 3,
        ..ServerConfig::default()
    };
    let (mut server, log_dir) = new_server("migration", config);
    let (setup_id, setup_token, master_export) = register_master(&mut server, "Alice");
    let recovery_export = register_recovery(&mut server, "Alice", &setup_id, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let request = SetupFinishRequest {
        mode: SetupMode::Migration,
        vault_id,
        slots: vec![
            make_slot(&master_export, vault_id, SlotType::Master, &dek),
            make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek),
        ],
        initial_manifest: None,
    };
    let setup = server
        .setup_finish(&setup_id, &setup_token, request)
        .expect("migration setup");
    assert_eq!(setup.vault.state, VaultState::Provisioning);
    assert_eq!(setup.vault.current_revision, 0);
    let maintenance_token = setup.maintenance_token.expect("migration maintenance token");

    let (login, _) = login_session(&mut server, "Alice", PASSWORD, SlotType::Master);
    let access = login.access_token.clone();
    let summary = server.get_current_vault(&access).expect("vault summary");
    assert_eq!(summary.state, VaultState::Provisioning);
    assert_eq!(summary.vault_id, vault_id);
    let slots = server.get_key_slots(&access, vault_id).expect("key slots");
    assert_eq!(slots.slots.len(), 2);

    // Normal record writes are rejected while the vault is provisioning.
    let record_id = random_array::<16>().expect("entry id");
    let entry_1 = make_entry(vault_id, record_id, 1, &dek, b"entry-1");
    let write_rejected = put_single(
        &mut server,
        &access,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: entry_1.clone(),
        },
    );
    assert_eq!(write_rejected, Err(ServerError::VaultNotActive));

    let started = server
        .migration_start(
            &access,
            &maintenance_token,
            vault_id,
            MigrationStartRequest { kind: None },
        )
        .expect("migration start");
    assert_eq!(started.state, MaintenanceOperationState::Uploading);
    assert_eq!(started.expected_revision, 0);
    let operation_id = started.operation_id;

    // Abort and restart once to verify the provisioning state can resume.
    server
        .migration_abort(&access, &maintenance_token, vault_id, operation_id)
        .expect("abort upload");
    let summary = server.get_current_vault(&access).expect("summary after abort");
    assert_eq!(summary.state, VaultState::Provisioning);
    let restarted = server
        .migration_start(
            &access,
            &maintenance_token,
            vault_id,
            MigrationStartRequest { kind: None },
        )
        .expect("migration restart");
    let operation_id = restarted.operation_id;
    assert_ne!(operation_id, started.operation_id);

    let manifest = make_manifest(vault_id, 1, &dek);
    let entry_2_id = random_array::<16>().expect("entry 2 id");
    let entry_3_id = random_array::<16>().expect("entry 3 id");
    let entry_2 = make_entry(vault_id, entry_2_id, 1, &dek, b"entry-2");
    let entry_3 = make_entry(vault_id, entry_3_id, 1, &dek, b"entry-3");
    let chunk_0 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![entry_1.clone(), manifest.clone()],
    })
    .expect("chunk 0 json");
    let chunk_1 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![entry_2.clone()],
    })
    .expect("chunk 1 json");

    let heartbeat = server
        .migration_heartbeat(&access, &maintenance_token, vault_id, operation_id)
        .expect("migration heartbeat before upload");
    assert!(heartbeat.lease_expires_at > 0);

    let uploaded_0 = server
        .migration_upload_chunk(&access, &maintenance_token, vault_id, operation_id, 0, &chunk_0)
        .expect("upload chunk 0");
    assert_eq!(uploaded_0.sequence, 0);
    assert_eq!(uploaded_0.received_chunks, 1);
    let replay_0 = server
        .migration_upload_chunk(&access, &maintenance_token, vault_id, operation_id, 0, &chunk_0)
        .expect("idempotent chunk replay");
    assert_eq!(replay_0, uploaded_0);
    let conflicting_chunk_0 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![entry_3.clone()],
    })
    .expect("conflicting chunk json");
    assert_eq!(
        server.migration_upload_chunk(
            &access,
            &maintenance_token,
            vault_id,
            operation_id,
            0,
            &conflicting_chunk_0,
        ),
        Err(ServerError::ChunkHashMismatch)
    );
    server
        .migration_upload_chunk(&access, &maintenance_token, vault_id, operation_id, 1, &chunk_1)
        .expect("upload chunk 1");
    let duplicate_chunk = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![entry_1.clone()],
    })
    .expect("duplicate record chunk");
    assert!(matches!(
        server.migration_upload_chunk(
            &access,
            &maintenance_token,
            vault_id,
            operation_id,
            2,
            &duplicate_chunk,
        ),
        Err(ServerError::InvalidInput(_))
    ));

    let status = server
        .migration_status(&access, &maintenance_token, vault_id, operation_id)
        .expect("migration status");
    assert_eq!(status.state, MaintenanceOperationState::Uploading);
    assert_eq!(status.received_chunks.len(), 2);
    assert!(status.missing_sequences.is_empty());
    assert_eq!(status.next_sequence, 2);

    // Obtain a second maintenance session via OPAQUE reauth.
    let (reauth_pending, reauth_request) = login_start(PASSWORD).expect("reauth start");
    let reauth_started = server
        .reauth_start(
            &access,
            ReauthStartRequest {
                slot_type: SlotType::Master,
                request: reauth_request,
                purpose: MaintenancePurpose::Migration,
            },
        )
        .expect("server reauth start");
    let reauth_finished = login_finish(reauth_pending, PASSWORD, &reauth_started.message)
        .expect("reauth client finish");
    let reauth = server
        .reauth_finish(
            &access,
            ReauthFinishRequest {
                login_id: reauth_started.login_id,
                finalization: reauth_finished.finalization,
            },
        )
        .expect("server reauth finish");
    let second_maintenance = reauth.maintenance_token;

    std::thread::sleep(Duration::from_millis(3200));
    let taken = server
        .migration_takeover(&access, &second_maintenance, vault_id, operation_id)
        .expect("takeover after lease expiry");
    assert_eq!(taken.received_chunks.len(), 2);
    assert_eq!(
        server.migration_abort(&access, &maintenance_token, vault_id, operation_id),
        Err(ServerError::OperationStateConflict),
        "old owner cannot abort after takeover"
    );
    assert_eq!(
        server.migration_upload_chunk(
            &access,
            &maintenance_token,
            vault_id,
            operation_id,
            2,
            &serde_json::to_vec(&MigrationChunkRequest {
                records: vec![entry_3.clone()],
            })
            .expect("chunk 2"),
        ),
        Err(ServerError::OperationStateConflict),
        "old owner loses write access after takeover"
    );
    let chunk_2 = serde_json::to_vec(&MigrationChunkRequest {
        records: vec![entry_3.clone()],
    })
    .expect("chunk 2 json");
    server
        .migration_upload_chunk(
            &access,
            &second_maintenance,
            vault_id,
            operation_id,
            2,
            &chunk_2,
        )
        .expect("new owner uploads chunk 2");

    let activated = server
        .migration_activate(&access, &second_maintenance, vault_id, operation_id)
        .expect("activate migration");
    assert_eq!(activated.vault.state, VaultState::Active);
    assert_eq!(activated.records_written, 4);
    assert_eq!(activated.revisions_written, 3);
    assert_eq!(activated.final_revision, 3);
    assert_eq!(activated.vault.current_revision, 3);
    let idempotent = server
        .migration_activate(&access, &second_maintenance, vault_id, operation_id)
        .expect("idempotent activate");
    assert_eq!(idempotent.final_revision, activated.final_revision);
    assert_eq!(
        server.migration_abort(&access, &second_maintenance, vault_id, operation_id),
        Err(ServerError::OperationStateConflict)
    );

    // The newly active vault exposes the staged records through snapshot/delta.
    let mut records = Vec::new();
    let mut after = None;
    loop {
        let page = server
            .snapshot(&access, vault_id, activated.final_revision, after, Some(10))
            .expect("snapshot migrated vault");
        let next = page.next_after_record_id;
        records.extend(page.records);
        if !page.has_more {
            break;
        }
        after = next;
    }
    assert_eq!(records.len(), 4);
    let fetched = server
        .get_record(&access, vault_id, entry_2_id)
        .expect("get migrated entry 2");
    assert_eq!(fetched.open(&dek).expect("open entry 2").as_slice(), b"entry-2");
    let first_entry = server
        .get_record(&access, vault_id, record_id)
        .expect("get migrated entry 1");
    assert_eq!(first_entry.open(&dek).expect("open entry 1").as_slice(), b"entry-1");
    let all_ids: Vec<[u8; 16]> = records.iter().map(|r| r.record_id).collect();
    for id in [MANIFEST_RECORD_ID, record_id, entry_2_id, entry_3_id] {
        assert!(all_ids.contains(&id));
    }

    let delta = server
        .delta(&access, vault_id, 0, Some(100))
        .expect("delta migrated vault");
    assert!(!delta.snapshot_required);
    assert_eq!(delta.next_cursor, 3);
    assert_eq!(delta.records.len(), 4);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 1).count(), 1);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 2).count(), 2);
    assert_eq!(delta.records.iter().filter(|r| r.change_revision == 3).count(), 1);

    // Empty-mode setup rejects a missing initial manifest.
    let (setup_id2, setup_token2, master_export2) = register_master(&mut server, "Bob");
    let recovery_export2 = register_recovery(&mut server, "Bob", &setup_id2, &setup_token2);
    let vault_id2 = random_array::<16>().expect("vault id 2");
    let dek2 = random_array::<32>().expect("dek 2");
    let bad_empty = SetupFinishRequest {
        mode: SetupMode::Empty,
        vault_id: vault_id2,
        slots: vec![
            make_slot(&master_export2, vault_id2, SlotType::Master, &dek2),
            make_slot(&recovery_export2, vault_id2, SlotType::Recovery, &dek2),
        ],
        initial_manifest: None,
    };
    assert!(matches!(
        server.setup_finish(&setup_id2, &setup_token2, bad_empty),
        Err(ServerError::InvalidInput(_))
    ));

    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn setup_token_ttl_expires_and_status_uses_secure_lookup() {
    let config = ServerConfig {
        setup_ttl_seconds: 1,
        ..ServerConfig::default()
    };
    let (mut server, log_dir) = new_server("setup-ttl", config);
    let (pending, request) = registration_start(PASSWORD).expect("start");
    let started = server
        .register_start("Alice", SlotType::Master, None, None, &request)
        .expect("register start");
    let setup_token = started.setup_token.clone().expect("token");
    drop(pending);
    assert!(started.setup_token.is_some());
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(
        server.setup_status(&started.setup_id, &setup_token),
        Err(ServerError::RegistrationNotStarted)
    );
    assert_eq!(
        server.abort_setup(&started.setup_id, &setup_token),
        Err(ServerError::RegistrationNotStarted)
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn duplicate_vault_id_is_rejected_and_provisioning_account_can_be_deleted() {
    let (mut server, log_dir) = new_server("account-delete", ServerConfig::default());
    let (setup_id, setup_token, master_export) = register_master(&mut server, "Alice");
    let recovery_export = register_recovery(&mut server, "Alice", &setup_id, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let setup = server
        .setup_finish(
            &setup_id,
            &setup_token,
            SetupFinishRequest {
                mode: SetupMode::Migration,
                vault_id,
                slots: vec![
                    make_slot(&master_export, vault_id, SlotType::Master, &dek),
                    make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek),
                ],
                initial_manifest: None,
            },
        )
        .expect("migration setup");
    let maintenance_token = setup.maintenance_token.expect("maintenance token");
    let (login, _) = login_session(&mut server, "Alice", PASSWORD, SlotType::Master);
    let access = login.access_token.clone();

    // A reauth maintenance token is bound to the session that issued it.
    let (reauth_pending, reauth_request) = login_start(PASSWORD).expect("reauth start");
    let reauth_started = server
        .reauth_start(
            &access,
            ReauthStartRequest {
                slot_type: SlotType::Master,
                request: reauth_request,
                purpose: MaintenancePurpose::Migration,
            },
        )
        .expect("reauth start");
    let reauth_finished = login_finish(reauth_pending, PASSWORD, &reauth_started.message)
        .expect("reauth finish");
    let reauth = server
        .reauth_finish(
            &access,
            ReauthFinishRequest {
                login_id: reauth_started.login_id,
                finalization: reauth_finished.finalization,
            },
        )
        .expect("reauth finish");
    let (other_login, _) = login_session(&mut server, "Alice", PASSWORD, SlotType::Master);
    assert_eq!(
        server.migration_start(
            &other_login.access_token,
            &reauth.maintenance_token,
            vault_id,
            MigrationStartRequest {
                kind: Some(MaintenancePurpose::Migration),
            },
        ),
        Err(ServerError::InvalidMaintenanceToken)
    );

    // Another account cannot reuse the occupied vault_id.
    let (bob_setup, bob_token, bob_master) = register_master(&mut server, "Bob");
    let bob_recovery = register_recovery(&mut server, "Bob", &bob_setup, &bob_token);
    assert_eq!(
        server.setup_finish(
            &bob_setup,
            &bob_token,
            SetupFinishRequest {
                mode: SetupMode::Migration,
                vault_id,
                slots: vec![
                    make_slot(&bob_master, vault_id, SlotType::Master, &dek),
                    make_slot(&bob_recovery, vault_id, SlotType::Recovery, &dek),
                ],
                initial_manifest: None,
            },
        ),
        Err(ServerError::VaultIdTaken)
    );
    assert!(server.get_vault(&access, vault_id).is_ok());

    assert!(matches!(
        server.delete_account(
            &access,
            &maintenance_token,
            DeleteAccountRequest { confirm: false },
        ),
        Err(ServerError::InvalidInput(_))
    ));
    server
        .delete_account(
            &access,
            &maintenance_token,
            DeleteAccountRequest { confirm: true },
        )
        .expect("delete provisioning account");
    assert_eq!(
        server.authenticate_access(&access),
        Err(ServerError::InvalidAccessToken)
    );
    assert_eq!(
        server.refresh(&login.refresh_token),
        Err(ServerError::InvalidRefreshToken)
    );
    assert_eq!(
        server.get_vault(&access, vault_id),
        Err(ServerError::InvalidAccessToken)
    );

    // The username and vault_id are released.
    let (new_setup, new_token, _) = register_master(&mut server, "Alice");
    assert!(!new_setup.is_empty());
    assert!(!new_token.is_empty());

    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

fn try_login_named(
    server: &mut ServerCore,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
    device_id: &str,
    device_name: &str,
) -> Result<(LoginFinishResponse, Zeroizing<Vec<u8>>), ServerError> {
    let (pending, request) = login_start(password).expect("login start");
    let started = server.login_start(username, slot_type, &request)?;
    let finished = match login_finish(pending, password, &started.message) {
        Ok(finished) => finished,
        Err(_) => return Err(ServerError::InvalidCredentials),
    };
    let login = server.login_finish_with_device(
        &started.login_id,
        &finished.finalization,
        Some(device_id),
        Some(device_name),
    )?;
    Ok((login, finished.export_key))
}

fn reauth_for_purpose(
    server: &mut ServerCore,
    access_token: &str,
    password: &[u8],
    purpose: MaintenancePurpose,
) -> Result<ReauthFinishResponse, ServerError> {
    let (pending, request) = login_start(password).expect("reauth start");
    let started = server.reauth_start(
        access_token,
        ReauthStartRequest {
            slot_type: SlotType::Master,
            request,
            purpose,
        },
    )?;
    let finished = match login_finish(pending, password, &started.message) {
        Ok(finished) => finished,
        Err(_) => return Err(ServerError::InvalidCredentials),
    };
    server.reauth_finish(
        access_token,
        ReauthFinishRequest {
            login_id: started.login_id,
            finalization: finished.finalization,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_rotation(
    server: &mut ServerCore,
    access_token: &str,
    maintenance_token: &str,
    slot_type: SlotType,
    password: &[u8],
    vault_id: [u8; 16],
    dek: &[u8; 32],
    credential_generation: u64,
    slot_generation: u64,
    key_version: u64,
) -> RotateFinishResponse {
    let (pending, request) = registration_start(password).expect("rotation registration start");
    let started = server
        .rotate_start(access_token, maintenance_token, slot_type, &request)
        .expect("server rotate start");
    assert_eq!(
        server.rotate_status(access_token, slot_type, started.rotation_id),
        Err(ServerError::OperationStateConflict)
    );
    let registered =
        registration_finish(pending, password, &started.message).expect("rotation finish client");
    let slot = KeySlot::seal_dek(
        &registered.export_key,
        vault_id,
        slot_type,
        credential_generation,
        key_version,
        slot_generation,
        dek,
    )
    .expect("seal rotated slot");
    server
        .rotate_finish(
            access_token,
            maintenance_token,
            slot_type,
            RotateFinishRequest {
                rotation_id: started.rotation_id,
                upload: registered.upload,
                slot,
                expected_credential_generation: credential_generation - 1,
                expected_slot_generation: slot_generation - 1,
                expected_key_version: key_version,
            },
        )
        .expect("server rotate finish")
}

#[test]
fn credential_rotation_and_device_management() {
    const NEW_MASTER: &[u8] = b"rotated master password for tests";
    const NEW_RECOVERY: &[u8] = b"rotated recovery code for tests";
    let (mut server, log_dir) = new_server("rotation-devices", ServerConfig::default());
    let fixture = setup_empty(&mut server, "Alice");
    let vault_id = fixture.vault_id;
    let dek = fixture.dek;
    let initial_access = fixture.access_token.clone();
    let initial_refresh = fixture.refresh_token.clone();

    let migration_maint = reauth_for_purpose(
        &mut server,
        &initial_access,
        PASSWORD,
        MaintenancePurpose::Migration,
    )
    .expect("migration reauth")
    .maintenance_token;
    let (pending, request) = registration_start(NEW_MASTER).expect("rotation registration start");
    assert_eq!(
        server.rotate_start(
            &initial_access,
            &migration_maint,
            SlotType::Master,
            &request,
        ),
        Err(ServerError::InvalidMaintenanceToken)
    );
    drop(pending);

    let rotation_maint = reauth_for_purpose(
        &mut server,
        &initial_access,
        PASSWORD,
        MaintenancePurpose::CredentialRotation,
    )
    .expect("rotation reauth")
    .maintenance_token;
    let master_rotated = finish_rotation(
        &mut server,
        &initial_access,
        &rotation_maint,
        SlotType::Master,
        NEW_MASTER,
        vault_id,
        &dek,
        2,
        2,
        1,
    );
    assert_eq!(master_rotated.vault.password_generation, 2);
    assert_eq!(master_rotated.vault.recovery_generation, 1);
    assert_eq!(master_rotated.slot.credential_generation, 2);
    assert_eq!(master_rotated.slot.slot_generation, 2);
    assert_eq!(
        server.get_vault(&initial_access, vault_id),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server.refresh(&initial_refresh),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        try_login_named(
            &mut server,
            "Alice",
            PASSWORD,
            SlotType::Master,
            "old-master-device",
            "Old Master"
        ),
        Err(ServerError::InvalidCredentials)
    );
    let (new_master, new_master_export) = try_login_named(
        &mut server,
        "Alice",
        NEW_MASTER,
        SlotType::Master,
        "new-master-device",
        "New Master",
    )
    .expect("login with rotated master");
    assert_eq!(new_master.device_id, "new-master-device");
    assert_eq!(
        master_rotated
            .slot
            .open_dek(&new_master_export)
            .expect("open rotated slot")
            .as_slice(),
        dek
    );
    assert_eq!(
        server.rotate_status(
            &new_master.access_token,
            SlotType::Master,
            master_rotated.rotation_id
        ),
        Ok(master_rotated.clone())
    );

    let (recovery_session, _) = try_login_named(
        &mut server,
        "Alice",
        RECOVERY,
        SlotType::Recovery,
        "recovery-device",
        "Recovery Device",
    )
    .expect("recovery login");
    let recovery_maint = reauth_for_purpose(
        &mut server,
        &new_master.access_token,
        NEW_MASTER,
        MaintenancePurpose::CredentialRotation,
    )
    .expect("recovery rotation reauth")
    .maintenance_token;
    let (pending_master_login, pending_login_request) =
        login_start(NEW_MASTER).expect("pending master login");
    let pending_login_started = server
        .login_start("Alice", SlotType::Master, &pending_login_request)
        .expect("pending server login start");
    let (pending_master_reauth, pending_reauth_request) =
        login_start(NEW_MASTER).expect("pending master reauth");
    let pending_reauth_started = server
        .reauth_start(
            &new_master.access_token,
            ReauthStartRequest {
                slot_type: SlotType::Master,
                request: pending_reauth_request,
                purpose: MaintenancePurpose::CredentialRotation,
            },
        )
        .expect("pending server reauth start");
    let recovery_rotated = finish_rotation(
        &mut server,
        &new_master.access_token,
        &recovery_maint,
        SlotType::Recovery,
        NEW_RECOVERY,
        vault_id,
        &dek,
        2,
        2,
        1,
    );
    assert_eq!(recovery_rotated.vault.password_generation, 2);
    assert_eq!(recovery_rotated.vault.recovery_generation, 2);
    assert!(server.get_vault(&new_master.access_token, vault_id).is_ok());
    assert_eq!(
        server.get_vault(&recovery_session.access_token, vault_id),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        try_login_named(
            &mut server,
            "Alice",
            RECOVERY,
            SlotType::Recovery,
            "old-recovery-device",
            "Old Recovery"
        ),
        Err(ServerError::InvalidCredentials)
    );
    let (new_recovery, new_recovery_export) = try_login_named(
        &mut server,
        "Alice",
        NEW_RECOVERY,
        SlotType::Recovery,
        "new-recovery-device",
        "New Recovery",
    )
    .expect("login with rotated recovery");
    assert_eq!(
        recovery_rotated
            .slot
            .open_dek(&new_recovery_export)
            .expect("open rotated recovery slot")
            .as_slice(),
        dek
    );
    assert_eq!(
        server.rotate_finish(
            &new_master.access_token,
            &recovery_maint,
            SlotType::Recovery,
            RotateFinishRequest {
                rotation_id: recovery_rotated.rotation_id,
                upload: vec![9],
                slot: recovery_rotated.slot.clone(),
                expected_credential_generation: 1,
                expected_slot_generation: 1,
                expected_key_version: 1,
            },
        ),
        Err(ServerError::OperationStateConflict)
    );
    let pending_login_finished = login_finish(
        pending_master_login,
        NEW_MASTER,
        &pending_login_started.message,
    )
    .expect("pending master login finish");
    let pending_session = server
        .login_finish_with_device(
            &pending_login_started.login_id,
            &pending_login_finished.finalization,
            Some("pending-master-device"),
            Some("Pending Master"),
        )
        .expect("master login pending survives recovery rotation");
    let pending_reauth_finished = login_finish(
        pending_master_reauth,
        NEW_MASTER,
        &pending_reauth_started.message,
    )
    .expect("pending master reauth finish");
    server
        .reauth_finish(
            &new_master.access_token,
            ReauthFinishRequest {
                login_id: pending_reauth_started.login_id,
                finalization: pending_reauth_finished.finalization,
            },
        )
        .expect("master reauth pending survives recovery rotation");
    let slots = server
        .get_key_slots(&new_master.access_token, vault_id)
        .expect("key slots");
    let master_slot = slots
        .slots
        .iter()
        .find(|slot| slot.slot_type == SlotType::Master)
        .expect("master slot");
    let recovery_slot = slots
        .slots
        .iter()
        .find(|slot| slot.slot_type == SlotType::Recovery)
        .expect("recovery slot");
    assert_eq!(master_slot.slot_generation, 2);
    assert_eq!(recovery_slot.slot_generation, 2);
    assert_eq!(
        master_slot
            .open_dek(&new_master_export)
            .expect("master slot still opens")
            .as_slice(),
        dek
    );

    let reauth_pending = reauth_for_purpose(
        &mut server,
        &new_master.access_token,
        NEW_MASTER,
        MaintenancePurpose::CredentialRotation,
    )
    .expect("supersede reauth")
    .maintenance_token;
    let (pending_a, request_a) = registration_start(b"third master password").expect("start a");
    let started_a = server
        .rotate_start(
            &new_master.access_token,
            &reauth_pending,
            SlotType::Master,
            &request_a,
        )
        .expect("start a");
    let (pending_b, request_b) = registration_start(b"fourth master password").expect("start b");
    let started_b = server
        .rotate_start(
            &new_master.access_token,
            &reauth_pending,
            SlotType::Master,
            &request_b,
        )
        .expect("start b");
    let registered_a = registration_finish(
        pending_a,
        b"third master password",
        &started_a.message,
    )
    .expect("finish client a");
    let stale_slot = KeySlot::seal_dek(
        &registered_a.export_key,
        vault_id,
        SlotType::Master,
        3,
        1,
        3,
        &dek,
    )
    .expect("stale slot");
    assert_eq!(
        server.rotate_finish(
            &new_master.access_token,
            &reauth_pending,
            SlotType::Master,
            RotateFinishRequest {
                rotation_id: started_a.rotation_id,
                upload: registered_a.upload,
                slot: stale_slot,
                expected_credential_generation: 2,
                expected_slot_generation: 2,
                expected_key_version: 1,
            },
        ),
        Err(ServerError::OperationStateConflict)
    );
    assert_eq!(
        server.rotate_status(
            &new_master.access_token,
            SlotType::Master,
            started_a.rotation_id
        ),
        Err(ServerError::OperationStateConflict)
    );
    drop(started_b);
    drop(pending_b);

    let (second_device, _) = try_login_named(
        &mut server,
        "Alice",
        NEW_MASTER,
        SlotType::Master,
        "second-device",
        "Second Device",
    )
    .expect("second device login");
    let devices = server
        .list_devices(&new_master.access_token)
        .expect("list devices");
    assert_eq!(devices.devices.len(), 4);
    assert_eq!(
        devices
            .devices
            .iter()
            .filter(|device| device.current)
            .map(|device| device.session_id)
            .collect::<Vec<_>>(),
        vec![new_master.session_id]
    );
    assert!(devices.devices.iter().any(|device| {
        device.session_id == second_device.session_id
            && device.device_id == "second-device"
            && device.device_name == "Second Device"
    }));
    assert!(devices.devices.iter().any(|device| {
        device.session_id == new_recovery.session_id && device.slot_type == SlotType::Recovery
    }));
    assert!(devices.devices.iter().any(|device| {
        device.session_id == pending_session.session_id && device.device_id == "pending-master-device"
    }));
    server
        .delete_device(&new_master.access_token, second_device.session_id)
        .expect("delete second device");
    assert_eq!(
        server.get_vault(&second_device.access_token, vault_id),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server.refresh(&second_device.refresh_token),
        Err(ServerError::SessionRevoked)
    );
    assert_eq!(
        server.delete_device(&new_master.access_token, second_device.session_id),
        Ok(EmptyResponse {})
    );
    let devices_after = server
        .list_devices(&new_master.access_token)
        .expect("list devices after delete");
    assert!(
        !devices_after
            .devices
            .iter()
            .any(|device| device.session_id == second_device.session_id)
    );

    let bob_fixture = setup_empty(&mut server, "Bob");
    assert_eq!(
        server.delete_device(&bob_fixture.access_token, new_recovery.session_id),
        Err(ServerError::SessionNotFound)
    );

    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}
