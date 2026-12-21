use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::api::{
    ErrorResponse, PutRecordRequest, PutRecordResponse, SetupFinishRequest,
    SetupFinishResponse, SetupMode, SetupStatusResponse, encode_id_hex,
};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::{ProtocolError, random_array};
use pnb_server::{ServerCore, ServerError, ServerLogger, StoredHttpResponse};
use zeroize::Zeroizing;

const PASSWORD: &[u8] = b"correct horse battery staple";
const RECOVERY: &[u8] = b"recovery-code-for-tests-only";
const ATTACKER: &[u8] = b"attacker-controlled-recovery-secret";

fn temp_log_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "pnb-server-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp log dir");
    dir
}

fn read_logs(directory: &Path) -> String {
    let mut out = String::new();
    for entry in std::fs::read_dir(directory).expect("read temp log dir") {
        let entry = entry.expect("read log dir entry");
        if entry.path().extension().and_then(|ext| ext.to_str()) == Some("log") {
            out.push_str(&std::fs::read_to_string(entry.path()).expect("read log file"));
        }
    }
    out
}

fn login_session(
    server: &mut ServerCore,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> Result<(pnb_protocol::api::LoginFinishResponse, Zeroizing<Vec<u8>>), ServerError> {
    let (pending, request) = login_start(password).map_err(ServerError::Protocol)?;
    let started = server.login_start(username, slot_type, &request)?;
    let finished =
        login_finish(pending, password, &started.message).map_err(ServerError::Protocol)?;
    let success = server.login_finish(&started.login_id, &finished.finalization)?;
    Ok((success, finished.export_key))
}

fn login_as(
    server: &mut ServerCore,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> Result<(String, Zeroizing<Vec<u8>>), ServerError> {
    let (success, export_key) = login_session(server, username, password, slot_type)?;
    Ok((success.access_token, export_key))
}

fn register_master(
    server: &mut ServerCore,
    username: &str,
) -> (String, String, Zeroizing<Vec<u8>>) {
    let (pending, request) = registration_start(PASSWORD).expect("registration start");
    let started = server
        .register_start(username, SlotType::Master, None, None, &request)
        .expect("master registration start");
    let setup_token = started
        .setup_token
        .clone()
        .expect("initial setup token");
    let registered = registration_finish(pending, PASSWORD, &started.message)
        .expect("master registration finish");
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
    let (pending, request) = registration_start(RECOVERY).expect("recovery registration start");
    let started = server
        .register_start(
            username,
            SlotType::Recovery,
            Some(setup_id),
            Some(setup_token),
            &request,
        )
        .expect("authorized recovery registration");
    assert!(started.setup_token.is_none());
    let registered = registration_finish(pending, RECOVERY, &started.message)
        .expect("recovery registration finish");
    server
        .register_finish(setup_id, SlotType::Recovery, setup_token, &registered.upload)
        .expect("store recovery registration");
    registered.export_key
}

fn make_slot(
    export_key: &[u8],
    vault_id: [u8; 16],
    slot_type: SlotType,
    dek: &[u8; 32],
) -> KeySlot {
    KeySlot::seal_dek(export_key, vault_id, slot_type, 1, 1, 1, dek).expect("wrap dek")
}

fn slot_expectation(vault_id: [u8; 16], slot_type: SlotType) -> KeySlotExpectation {
    KeySlotExpectation {
        vault_id,
        slot_type,
        credential_generation: 1,
        key_version: 1,
        slot_generation: 1,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
fn make_record(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_kind: RecordKind,
    operation: Operation,
    mutation_id: [u8; 16],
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
            mutation_id,
            key_version: 1,
            record_version,
        },
        plaintext,
    )
    .expect("seal record")
}

fn make_manifest(vault_id: [u8; 16], dek: &[u8; 32]) -> EncryptedRecord {
    make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("mutation id"),
        1,
        dek,
        b"{\"categories\":[],\"tags\":[]}",
    )
}

fn put_record_raw(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> Result<StoredHttpResponse, ServerError> {
    let body = serde_json::to_vec(request).expect("serialize put request");
    server.put_record(
        access_token,
        vault_id,
        request.record.record_id,
        &encode_id_hex(&request.record.mutation_id),
        &body,
    )
}

fn put_record_ok(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> PutRecordResponse {
    let reply = put_record_raw(server, access_token, vault_id, request).expect("put reply");
    assert_eq!(
        reply.status,
        200,
        "unexpected status: {}",
        String::from_utf8_lossy(&reply.body)
    );
    serde_json::from_slice(&reply.body).expect("parse put response")
}

fn put_record_error(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    request: &PutRecordRequest,
) -> ErrorResponse {
    let reply = put_record_raw(server, access_token, vault_id, request).expect("put reply");
    assert_eq!(
        reply.status,
        409,
        "unexpected status: {}",
        String::from_utf8_lossy(&reply.body)
    );
    serde_json::from_slice(&reply.body).expect("parse error response")
}

struct Fixture {
    session: String,
    vault_id: [u8; 16],
    dek: [u8; 32],
    master_export: Zeroizing<Vec<u8>>,
    setup_id: String,
    setup_token: String,
}

fn setup_account(server: &mut ServerCore, username: &str) -> Fixture {
    let (setup_id, setup_token, master_export) = register_master(server, username);
    let recovery_export = register_recovery(server, username, &setup_id, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let master_slot = make_slot(&master_export, vault_id, SlotType::Master, &dek);
    let recovery_slot = make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek);
    let manifest = make_manifest(vault_id, &dek);
    let finished: SetupFinishResponse = server
        .setup_finish(
            &setup_id,
            &setup_token,
            SetupFinishRequest {
                mode: SetupMode::Empty,
                vault_id,
                slots: vec![master_slot, recovery_slot],
                initial_manifest: Some(manifest),
            },
        )
        .expect("atomic setup");
    assert_eq!(finished.vault.current_revision, 1);
    let (session, _) = login_as(server, username, PASSWORD, SlotType::Master).expect("login");
    Fixture {
        session,
        vault_id,
        dek,
        master_export,
        setup_id,
        setup_token,
    }
}

fn new_server(name: &str) -> (ServerCore, PathBuf) {
    let log_dir = temp_log_dir(name);
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let server = ServerCore::with_logger(logger).expect("server setup");
    (server, log_dir)
}

#[test]
fn register_login_unlock_and_record_roundtrip() {
    let params = ServerCore::protocol_params();
    assert_eq!(params.protocol_version, 1);
    assert_eq!(params.suite_id, 1);
    assert_eq!(params.oprf_key_id, 1);

    let (mut server, log_dir) = new_server("vertical");
    let fixture = setup_account(&mut server, "Alice");
    let session_a = fixture.session.clone();
    let vault_id = fixture.vault_id;
    let dek = fixture.dek;

    let (_, invalid_request) = registration_start(PASSWORD).expect("invalid username request");
    let invalid_username = format!("bad_username_secret\n{}", "x".repeat(80));
    assert!(matches!(
        server.register_start(&invalid_username, SlotType::Master, None, None, &invalid_request),
        Err(ServerError::InvalidInput(_))
    ));

    let record_id = random_array::<16>().expect("record id");
    let plaintext = b"{\"title\":\"GitHub\",\"username\":\"alice\",\"password\":\"secret\"}";
    let mutation_id = random_array::<16>().expect("mutation id");
    let record = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        mutation_id,
        1,
        &dek,
        plaintext,
    );
    let created = put_record_ok(
        &mut server,
        &session_a,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: record.clone(),
        },
    );
    assert_eq!(created.vault_revision, 2);
    assert_eq!(created.record_version, 1);
    assert_eq!(created.mutation_id, mutation_id);

    let fetched = server
        .get_record(&session_a, vault_id, record_id)
        .expect("get record");
    assert_eq!(fetched.open(&dek).expect("open record").as_slice(), plaintext);

    let stale_mutation = random_array::<16>().expect("stale mutation");
    let stale = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        stale_mutation,
        1,
        &dek,
        b"stale write",
    );
    let conflict = put_record_error(
        &mut server,
        &session_a,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: stale.clone(),
        },
    );
    assert_eq!(conflict.code, "version_conflict");
    let detail = conflict.conflict.expect("conflict detail");
    assert_eq!(detail.record_id, record_id);
    assert_eq!(detail.current_version, 1);
    assert_eq!(detail.current_revision, 2);

    let forged_vault_id = [0xAB; 16];
    let forged_mutation = random_array::<16>().expect("forged mutation");
    let forged = make_record(
        forged_vault_id,
        random_array::<16>().expect("forged record id"),
        RecordKind::Entry,
        Operation::Upsert,
        forged_mutation,
        1,
        &dek,
        b"forged vault",
    );
    assert!(matches!(
        put_record_raw(
            &mut server,
            &session_a,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: forged,
            },
        ),
        Err(ServerError::InvalidInput(_))
    ));

    let (success_b, export_b) =
        login_session(&mut server, "Alice", PASSWORD, SlotType::Master)
            .expect("second device login");
    assert_eq!(export_b.as_slice(), fixture.master_export.as_slice());
    let slots = server
        .get_key_slots(&success_b.access_token, vault_id)
        .expect("key slots");
    assert_eq!(slots.slots.len(), 2);
    let master_slot = slots
        .slots
        .iter()
        .find(|slot| slot.slot_type == SlotType::Master)
        .expect("master slot");
    let dek_b = master_slot
        .open_dek_checked(&export_b, &slot_expectation(vault_id, SlotType::Master))
        .expect("unwrap dek");
    assert_eq!(dek_b.as_ref(), &dek);

    let fetched_b = server
        .get_record(&success_b.access_token, vault_id, record_id)
        .expect("get record on second device");
    assert_eq!(
        fetched_b.open(&dek_b).expect("open record on second device").as_slice(),
        plaintext
    );

    let (pending, request) = login_start(b"wrong password").expect("wrong login start");
    let started = server
        .login_start("Alice", SlotType::Master, &request)
        .expect("server login start");
    let outcome = match login_finish(pending, b"wrong password", &started.message) {
        Ok(finished) => server
            .login_finish(&started.login_id, &finished.finalization)
            .map(|_| ()),
        Err(err) => Err(ServerError::Protocol(err)),
    };
    assert!(outcome.is_err(), "wrong password must fail");

    let (pending, request) = login_start(b"any password").expect("unknown login start");
    let started = server
        .login_start("nobody", SlotType::Master, &request)
        .expect("dummy login start");
    let outcome = match login_finish(pending, b"any password", &started.message) {
        Ok(finished) => server
            .login_finish(&started.login_id, &finished.finalization)
            .map(|_| ()),
        Err(err) => Err(ServerError::Protocol(err)),
    };
    assert!(outcome.is_err(), "unknown account must fail");

    assert!(matches!(
        server.login_finish("missing-login", b"bad"),
        Err(ServerError::InvalidLogin)
    ));

    let mut tampered = fetched;
    tampered.ciphertext[0] ^= 1;
    assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

    drop(server);
    let logs = read_logs(&log_dir);
    for event in [
        "server_started",
        "register_start",
        "register_finish",
        "login_start",
        "login_finish",
        "vault_setup",
        "key_slot_get",
        "record_put",
        "record_get",
        "server_stopped",
    ] {
        assert!(
            logs.contains(&format!("\"event\":\"{event}\"")),
            "missing log event {event}"
        );
    }
    assert!(logs.contains("\"error\":\"version_conflict\""));
    assert!(logs.contains("\"error\":\"invalid_login\""));
    assert!(logs.contains("\"vault_revision\":2"));
    assert!(logs.contains(&format!(
        "\"request_vault_id\":\"{}\"",
        hex_bytes(&vault_id)
    )));
    assert!(!logs.contains(&hex_bytes(&forged_vault_id)));
    assert!(logs.contains(&format!("\"vault_id\":\"{}\"", hex_bytes(&vault_id))));
    assert!(logs.contains("\"username_valid\":false"));
    assert!(!logs.contains("bad_username_secret"));
    assert!(!logs.contains("correct horse battery staple"));
    assert!(!logs.contains("wrong password"));
    assert!(!logs.contains("any password"));
    assert!(!logs.contains("secret"));
    assert!(!logs.contains(&session_a));
    assert!(!logs.contains(&success_b.access_token));
    assert!(!logs.contains(&fixture.setup_token));
    assert!(logs.contains(&fixture.setup_id));
    assert!(!logs.contains("ciphertext"));
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn recovery_and_key_slots_require_authorized_atomic_setup() {
    let (mut server, log_dir) = new_server("setup-auth");
    let (setup_id, setup_token, master_export) = register_master(&mut server, "Alice");

    let (_pending, attack_request) = registration_start(ATTACKER).expect("attack request");
    assert!(matches!(
        server.register_start("Alice", SlotType::Recovery, None, None, &attack_request),
        Err(ServerError::InvalidCredentials)
    ));
    assert!(matches!(
        server.register_start(
            "Alice",
            SlotType::Recovery,
            Some(&setup_id),
            Some("attacker-token"),
            &attack_request,
        ),
        Err(ServerError::InvalidCredentials)
    ));

    let recovery_export = register_recovery(&mut server, "Alice", &setup_id, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let master_slot = make_slot(&master_export, vault_id, SlotType::Master, &dek);
    let recovery_slot = make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek);
    let manifest = make_manifest(vault_id, &dek);
    let request = SetupFinishRequest {
        mode: SetupMode::Empty,
        vault_id,
        slots: vec![master_slot.clone(), recovery_slot.clone()],
        initial_manifest: Some(manifest.clone()),
    };

    assert_eq!(
        server.setup_finish(&setup_id, "attacker-token", request.clone()),
        Err(ServerError::InvalidCredentials)
    );

    let mut malformed = recovery_slot.clone();
    malformed.wrapped_dek.clear();
    let malformed_request = SetupFinishRequest {
        slots: vec![master_slot.clone(), malformed],
        ..request.clone()
    };
    assert!(matches!(
        server.setup_finish(&setup_id, &setup_token, malformed_request),
        Err(ServerError::Protocol(ProtocolError::InvalidKeySlot))
    ));

    let finished = server
        .setup_finish(&setup_id, &setup_token, request.clone())
        .expect("authorized atomic setup");
    assert_eq!(finished.vault.vault_id, vault_id);

    let status: SetupStatusResponse = server
        .setup_status(&setup_id, &setup_token)
        .expect("setup status");
    assert_eq!(status.setup_id, setup_id);
    assert_eq!(status.vault_id, Some(vault_id));
    assert!(status.has_master_credential && status.has_recovery_credential);
    assert_eq!(
        server.setup_status(&setup_id, "wrong-token"),
        Err(ServerError::InvalidCredentials)
    );

    let idempotent = server
        .setup_finish(&setup_id, &setup_token, request.clone())
        .expect("idempotent completed setup");
    assert_eq!(idempotent.vault, finished.vault);
    assert_eq!(
        server.abort_setup(&setup_id, &setup_token),
        Err(ServerError::SetupAlreadyCompleted)
    );

    let _ = login_as(&mut server, "Alice", PASSWORD, SlotType::Master).expect("login");

    let (_pending, attack_request) = registration_start(ATTACKER).expect("attack request");
    assert!(matches!(
        server.register_start("Alice", SlotType::Recovery, None, None, &attack_request),
        Err(ServerError::InvalidCredentials)
    ));

    let initial = server
        .register_start("Alice", SlotType::Master, None, None, &attack_request)
        .expect("register/start must not reveal existing usernames");
    server
        .abort_setup(
            &initial.setup_id,
            initial.setup_token.as_deref().expect("setup token"),
        )
        .expect("abort setup");
    server
        .abort_setup(
            &initial.setup_id,
            initial.setup_token.as_deref().expect("setup token"),
        )
        .expect("abort is idempotent after abort");

    let (recovery_session, recovery_login_export) =
        login_as(&mut server, "Alice", RECOVERY, SlotType::Recovery).expect("recovery login");
    assert_eq!(recovery_login_export.as_slice(), recovery_export.as_slice());
    let slot = server
        .get_key_slot(&recovery_session, SlotType::Recovery)
        .expect("recovery slot");
    assert_eq!(
        slot.open_dek_checked(
            &recovery_login_export,
            &slot_expectation(vault_id, SlotType::Recovery)
        )
        .unwrap()
        .as_ref(),
        &dek
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn purge_is_terminal_and_manifest_is_a_reserved_singleton() {
    let (mut server, log_dir) = new_server("record-state");
    let fixture = setup_account(&mut server, "Alice");
    let session = fixture.session;
    let vault_id = fixture.vault_id;
    let dek = fixture.dek;
    let record_id = random_array::<16>().expect("record id");

    let entry = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        random_array::<16>().expect("mutation id"),
        1,
        &dek,
        b"entry",
    );
    put_record_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: entry,
        },
    );
    let purge = make_record(
        vault_id,
        record_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        random_array::<16>().expect("mutation id"),
        2,
        &dek,
        b"{}",
    );
    let purged = put_record_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 1,
            record: purge,
        },
    );
    assert_eq!(purged.vault_revision, 3);

    let resurrect = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        random_array::<16>().expect("mutation id"),
        3,
        &dek,
        b"resurrected",
    );
    let error = put_record_error(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: resurrect,
        },
    );
    assert_eq!(error.code, "record_purged");
    let purge_again = make_record(
        vault_id,
        record_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        random_array::<16>().expect("mutation id"),
        3,
        &dek,
        b"{}",
    );
    let error = put_record_error(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 2,
            record: purge_again,
        },
    );
    assert_eq!(error.code, "record_purged");

    let missing_id = random_array::<16>().expect("missing id");
    let purge_missing = make_record(
        vault_id,
        missing_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        random_array::<16>().expect("mutation id"),
        1,
        &dek,
        b"{}",
    );
    let error = put_record_error(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: purge_missing,
        },
    );
    assert_eq!(error.code, "invalid_record_state");

    let arbitrary_manifest_id = random_array::<16>().expect("manifest id");
    let mutation_id = random_array::<16>().expect("mutation id");
    let arbitrary_manifest = EncryptedRecord {
        schema_version: 1,
        vault_id,
        record_id: arbitrary_manifest_id,
        record_kind: RecordKind::Manifest,
        operation: Operation::ManifestUpdate,
        mutation_id,
        key_version: 1,
        record_version: 1,
        nonce: [0; 12],
        ciphertext: vec![0; 16],
    };
    assert!(matches!(
        put_record_raw(
            &mut server,
            &session,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: arbitrary_manifest,
            },
        ),
        Err(ServerError::Protocol(ProtocolError::InvalidRecord))
    ));

    let entry_with_manifest_id = EncryptedRecord {
        schema_version: 1,
        vault_id,
        record_id: MANIFEST_RECORD_ID,
        record_kind: RecordKind::Entry,
        operation: Operation::Upsert,
        mutation_id: random_array::<16>().expect("mutation id"),
        key_version: 1,
        record_version: 1,
        nonce: [0; 12],
        ciphertext: vec![0; 16],
    };
    assert!(matches!(
        put_record_raw(
            &mut server,
            &session,
            vault_id,
            &PutRecordRequest {
                base_manifest_version: 1,
                base_version: 0,
                record: entry_with_manifest_id,
            },
        ),
        Err(ServerError::Protocol(ProtocolError::InvalidRecord))
    ));

    let manifest_update = make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        random_array::<16>().expect("mutation id"),
        2,
        &dek,
        b"{\"categories\":[\"work\"],\"tags\":[]}",
    );
    let updated = put_record_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 1,
            record: manifest_update,
        },
    );
    assert_eq!(updated.vault_revision, 4);

    let stale_manifest = make_record(
        vault_id,
        random_array::<16>().expect("entry id"),
        RecordKind::Entry,
        Operation::Upsert,
        random_array::<16>().expect("mutation id"),
        1,
        &dek,
        b"manifest conflict",
    );
    let error = put_record_error(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 1,
            base_version: 0,
            record: stale_manifest,
        },
    );
    assert_eq!(error.code, "manifest_conflict");

    let fresh_entry = make_record(
        vault_id,
        random_array::<16>().expect("entry id"),
        RecordKind::Entry,
        Operation::Upsert,
        random_array::<16>().expect("mutation id"),
        1,
        &dek,
        b"manifest update applied",
    );
    put_record_ok(
        &mut server,
        &session,
        vault_id,
        &PutRecordRequest {
            base_manifest_version: 2,
            base_version: 0,
            record: fresh_entry,
        },
    );
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}
