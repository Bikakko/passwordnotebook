use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::{ProtocolError, random_array};
use pnb_server::{MinimalServer, ServerError, ServerLogger};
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

fn login_as(
    server: &mut MinimalServer,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let (pending, request) = login_start(password).map_err(|err| err.to_string())?;
    let started = server
        .login_start(username, slot_type, &request)
        .map_err(|err| err.to_string())?;
    let finished = login_finish(pending, password, &started.message)
        .map_err(|err| err.to_string())?;
    let success = server
        .login_finish(&started.login_id, &finished.finalization)
        .map_err(|err| err.to_string())?;
    Ok((success.session_token, finished.export_key))
}

fn register_master(
    server: &mut MinimalServer,
    username: &str,
) -> (String, Zeroizing<Vec<u8>>) {
    let (pending, request) = registration_start(PASSWORD).expect("registration start");
    let started = server
        .register_start(username, SlotType::Master, None, &request)
        .expect("master registration start");
    let registered = registration_finish(pending, PASSWORD, &started.message)
        .expect("master registration finish");
    server
        .register_finish(
            username,
            SlotType::Master,
            &started.setup_token,
            &registered.upload,
        )
        .expect("store master registration");
    (started.setup_token, registered.export_key)
}

fn register_recovery(
    server: &mut MinimalServer,
    username: &str,
    setup_token: &str,
) -> Zeroizing<Vec<u8>> {
    let (pending, request) = registration_start(RECOVERY).expect("recovery registration start");
    let started = server
        .register_start(
            username,
            SlotType::Recovery,
            Some(setup_token),
            &request,
        )
        .expect("authorized recovery registration");
    let registered = registration_finish(pending, RECOVERY, &started.message)
        .expect("recovery registration finish");
    server
        .register_finish(username, SlotType::Recovery, setup_token, &registered.upload)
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

fn make_record(
    vault_id: [u8; 16],
    record_id: [u8; 16],
    record_kind: RecordKind,
    operation: Operation,
    record_version: u64,
    plaintext: &[u8],
    dek: &[u8; 32],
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

fn make_manifest(vault_id: [u8; 16], dek: &[u8; 32], version: u64) -> EncryptedRecord {
    make_record(
        vault_id,
        MANIFEST_RECORD_ID,
        RecordKind::Manifest,
        Operation::ManifestUpdate,
        version,
        b"{\"categories\":[],\"tags\":[]}",
        dek,
    )
}

struct Fixture {
    session: String,
    vault_id: [u8; 16],
    dek: [u8; 32],
    master_export: Zeroizing<Vec<u8>>,
    setup_token: String,
}

fn setup_account(server: &mut MinimalServer, username: &str) -> Fixture {
    let (setup_token, master_export) = register_master(server, username);
    let recovery_export = register_recovery(server, username, &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let master_slot = make_slot(&master_export, vault_id, SlotType::Master, &dek);
    let recovery_slot = make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek);
    let manifest = make_manifest(vault_id, &dek, 1);
    server
        .setup_vault(
            username,
            &setup_token,
            [master_slot, recovery_slot],
            manifest,
        )
        .expect("atomic setup");
    let (session, _) = login_as(server, username, PASSWORD, SlotType::Master).expect("login");
    Fixture {
        session,
        vault_id,
        dek,
        master_export,
        setup_token,
    }
}

#[test]
fn register_login_unlock_and_record_roundtrip() {
    let params = MinimalServer::protocol_params();
    assert_eq!(params.protocol_version, 1);
    assert_eq!(params.suite_id, 1);
    assert_eq!(params.oprf_key_id, 1);

    let log_dir = temp_log_dir("vertical");
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let mut server = MinimalServer::with_logger(logger).expect("server setup");
    let fixture = setup_account(&mut server, "Alice");
    let session_a = fixture.session.clone();
    let vault_id = fixture.vault_id;
    let dek = fixture.dek;

    let (_, invalid_request) = registration_start(PASSWORD).expect("invalid username request");
    let invalid_username = format!("bad_username_secret\n{}", "x".repeat(80));
    assert!(matches!(
        server.register_start(&invalid_username, SlotType::Master, None, &invalid_request),
        Err(ServerError::InvalidInput(_))
    ));

    let record_id = random_array::<16>().expect("record id");
    let plaintext = b"{\"title\":\"GitHub\",\"username\":\"alice\",\"password\":\"secret\"}";
    let record = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        1,
        plaintext,
        &dek,
    );
    let revision = server
        .put_record(&session_a, 0, record.clone())
        .expect("put record");
    assert_eq!(revision, 2);

    let fetched = server
        .get_record(&session_a, &record_id)
        .expect("get record");
    assert_eq!(fetched.open(&dek).expect("open record").as_slice(), plaintext);

    let stale = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        1,
        b"stale write",
        &dek,
    );
    assert_eq!(
        server.put_record(&session_a, 0, stale),
        Err(ServerError::VersionConflict { current_version: 1 })
    );

    let forged_vault_id = [0xAB; 16];
    let forged = make_record(
        forged_vault_id,
        random_array::<16>().expect("forged record id"),
        RecordKind::Entry,
        Operation::Upsert,
        1,
        b"forged vault",
        &dek,
    );
    assert!(matches!(
        server.put_record(&session_a, 0, forged),
        Err(ServerError::InvalidInput(_))
    ));

    let (session_b, export_b) = login_as(&mut server, "Alice", PASSWORD, SlotType::Master)
        .expect("second device login");
    assert_eq!(export_b.as_slice(), fixture.master_export.as_slice());
    let slot_b = server
        .get_key_slot(&session_b, SlotType::Master)
        .expect("key slot");
    let dek_b = slot_b
        .open_dek_checked(&export_b, &slot_expectation(vault_id, SlotType::Master))
        .expect("unwrap dek");
    assert_eq!(dek_b.as_ref(), &dek);

    let fetched_b = server
        .get_record(&session_b, &record_id)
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
        hex_bytes(&forged_vault_id)
    )));
    assert!(!logs.contains(&format!(
        "\"vault_id\":\"{}\"",
        hex_bytes(&forged_vault_id)
    )));
    assert!(logs.contains(&format!("\"vault_id\":\"{}\"", hex_bytes(&vault_id))));
    assert!(logs.contains("\"username_valid\":false"));
    assert!(!logs.contains("bad_username_secret"));
    assert!(!logs.contains("correct horse battery staple"));
    assert!(!logs.contains("wrong password"));
    assert!(!logs.contains("any password"));
    assert!(!logs.contains("secret"));
    assert!(!logs.contains(&session_a));
    assert!(!logs.contains(&session_b));
    assert!(!logs.contains(&fixture.setup_token));
    assert!(!logs.contains("ciphertext"));
    let _ = std::fs::remove_dir_all(&log_dir);
}

#[test]
fn recovery_and_key_slots_require_authorized_atomic_setup() {
    let log_dir = temp_log_dir("setup-auth");
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let mut server = MinimalServer::with_logger(logger).expect("server setup");
    let (setup_token, master_export) = register_master(&mut server, "Alice");

    let (_pending, attack_request) = registration_start(ATTACKER).expect("attack request");
    assert!(matches!(
        server.register_start("Alice", SlotType::Recovery, None, &attack_request),
        Err(ServerError::InvalidCredentials)
    ));

    let recovery_export = register_recovery(&mut server, "Alice", &setup_token);
    let vault_id = random_array::<16>().expect("vault id");
    let dek = random_array::<32>().expect("dek");
    let master_slot = make_slot(&master_export, vault_id, SlotType::Master, &dek);
    let recovery_slot = make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek);
    let manifest = make_manifest(vault_id, &dek, 1);

    assert_eq!(
        server.setup_vault(
            "Alice",
            "attacker-token",
            [master_slot.clone(), recovery_slot.clone()],
            manifest.clone(),
        ),
        Err(ServerError::InvalidCredentials)
    );

    let mut malformed = recovery_slot.clone();
    malformed.wrapped_dek.clear();
    assert!(matches!(
        server.setup_vault(
            "Alice",
            &setup_token,
            [master_slot.clone(), malformed],
            manifest.clone(),
        ),
        Err(ServerError::Protocol(ProtocolError::InvalidKeySlot))
    ));

    server
        .setup_vault(
            "Alice",
            &setup_token,
            [master_slot, recovery_slot],
            manifest.clone(),
        )
        .expect("authorized atomic setup");

    let (session, _) = login_as(&mut server, "Alice", PASSWORD, SlotType::Master).expect("login");
    assert_eq!(
        server.setup_vault(
            "Alice",
            &session,
            [
                make_slot(&master_export, vault_id, SlotType::Master, &dek),
                make_slot(&recovery_export, vault_id, SlotType::Recovery, &dek),
            ],
            manifest,
        ),
        Err(ServerError::RegistrationNotStarted)
    );

    let (_pending, attack_request) = registration_start(ATTACKER).expect("attack request");
    assert!(matches!(
        server.register_start("Alice", SlotType::Recovery, None, &attack_request),
        Err(ServerError::CredentialAlreadyExists)
    ));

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
    let log_dir = temp_log_dir("record-state");
    let logger = ServerLogger::new(&log_dir).expect("server logger");
    let mut server = MinimalServer::with_logger(logger).expect("server setup");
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
        1,
        b"entry",
        &dek,
    );
    server.put_record(&session, 0, entry).expect("create entry");
    let purge = make_record(
        vault_id,
        record_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        2,
        b"{}",
        &dek,
    );
    server.put_record(&session, 1, purge).expect("purge entry");

    let resurrect = make_record(
        vault_id,
        record_id,
        RecordKind::Entry,
        Operation::Upsert,
        3,
        b"resurrected",
        &dek,
    );
    assert_eq!(
        server.put_record(&session, 2, resurrect),
        Err(ServerError::RecordPurged)
    );
    let purge_again = make_record(
        vault_id,
        record_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        3,
        b"{}",
        &dek,
    );
    assert_eq!(
        server.put_record(&session, 2, purge_again),
        Err(ServerError::RecordPurged)
    );

    let missing_id = random_array::<16>().expect("missing id");
    let purge_missing = make_record(
        vault_id,
        missing_id,
        RecordKind::PurgeTombstone,
        Operation::Purge,
        1,
        b"{}",
        &dek,
    );
    assert_eq!(
        server.put_record(&session, 0, purge_missing),
        Err(ServerError::InvalidRecordState)
    );

    let mut arbitrary_manifest = make_manifest(vault_id, &dek, 2);
    arbitrary_manifest.record_id = random_array::<16>().expect("manifest id");
    assert_eq!(
        server.put_record(&session, 0, arbitrary_manifest),
        Err(ServerError::Protocol(ProtocolError::InvalidRecord))
    );

    let mut entry_with_manifest_id = make_record(
        vault_id,
        random_array::<16>().expect("entry id"),
        RecordKind::Entry,
        Operation::Upsert,
        2,
        b"not a manifest",
        &dek,
    );
    entry_with_manifest_id.record_id = MANIFEST_RECORD_ID;
    assert_eq!(
        server.put_record(&session, 1, entry_with_manifest_id),
        Err(ServerError::Protocol(ProtocolError::InvalidRecord))
    );

    let manifest_update = make_manifest(vault_id, &dek, 2);
    server
        .put_record(&session, 1, manifest_update)
        .expect("update the singleton manifest");
    drop(server);
    let _ = std::fs::remove_dir_all(&log_dir);
}
