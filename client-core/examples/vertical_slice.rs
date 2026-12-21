use std::error::Error;

use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::api::{
    PutRecordRequest, PutRecordResponse, SetupFinishRequest, SetupFinishResponse, SetupMode,
    encode_id_hex,
};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::random_array;
use pnb_server::{ServerCore, ServerLogConfig};

type LoginResult = Result<(String, zeroize::Zeroizing<Vec<u8>>), Box<dyn Error>>;

fn login(
    server: &mut ServerCore,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> LoginResult {
    let (pending, request) = login_start(password)?;
    let started = server.login_start(username, slot_type, &request)?;
    let finished = login_finish(pending, password, &started.message)?;
    let success = server.login_finish(&started.login_id, &finished.finalization)?;
    Ok((success.access_token, finished.export_key))
}

fn put_record(
    server: &mut ServerCore,
    access_token: &str,
    vault_id: [u8; 16],
    base_manifest_version: u64,
    base_version: u64,
    record: EncryptedRecord,
) -> Result<PutRecordResponse, Box<dyn Error>> {
    let request = PutRecordRequest {
        base_manifest_version,
        base_version,
        record,
    };
    let body = serde_json::to_vec(&request)?;
    let reply = server.put_record(
        access_token,
        vault_id,
        request.record.record_id,
        &encode_id_hex(&request.record.mutation_id),
        &body,
    )?;
    if reply.status != 200 {
        return Err(format!(
            "unexpected write status {}: {}",
            reply.status,
            String::from_utf8_lossy(&reply.body)
        )
        .into());
    }
    Ok(serde_json::from_slice(&reply.body)?)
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

fn main() -> Result<(), Box<dyn Error>> {
    let log_directory = ServerLogConfig::from_env().directory;
    let mut server = ServerCore::new()?;
    println!("   server log directory: {}", log_directory.display());
    let username = "alice";
    let password = b"correct horse battery staple";
    let recovery = b"example-recovery-code-not-for-production";

    println!("1. Authorized dual-credential setup");
    let (pending, request) = registration_start(password)?;
    let started = server.register_start(username, SlotType::Master, None, None, &request)?;
    let setup_id = started.setup_id.clone();
    let setup_token = started
        .setup_token
        .clone()
        .ok_or("initial setup token missing")?;
    let registered = registration_finish(pending, password, &started.message)?;
    server.register_finish(
        &setup_id,
        SlotType::Master,
        &setup_token,
        &registered.upload,
    )?;

    let (pending, request) = registration_start(recovery)?;
    let recovery_started = server.register_start(
        username,
        SlotType::Recovery,
        Some(&setup_id),
        Some(&setup_token),
        &request,
    )?;
    let recovery_registered = registration_finish(pending, recovery, &recovery_started.message)?;
    server.register_finish(
        &setup_id,
        SlotType::Recovery,
        &setup_token,
        &recovery_registered.upload,
    )?;

    let vault_id = random_array::<16>()?;
    let dek = random_array::<32>()?;
    let master_slot = KeySlot::seal_dek(
        &registered.export_key,
        vault_id,
        SlotType::Master,
        1,
        1,
        1,
        &dek,
    )?;
    let recovery_slot = KeySlot::seal_dek(
        &recovery_registered.export_key,
        vault_id,
        SlotType::Recovery,
        1,
        1,
        1,
        &dek,
    )?;
    let manifest = EncryptedRecord::seal(
        &dek,
        RecordMeta {
            vault_id,
            record_id: MANIFEST_RECORD_ID,
            record_kind: RecordKind::Manifest,
            operation: Operation::ManifestUpdate,
            mutation_id: random_array::<16>()?,
            key_version: 1,
            record_version: 1,
        },
        b"{\"categories\":[],\"tags\":[]}",
    )?;
    let setup: SetupFinishResponse = server.setup_finish(
        &setup_id,
        &setup_token,
        SetupFinishRequest {
            mode: SetupMode::Empty,
            vault_id,
            slots: vec![master_slot, recovery_slot],
            initial_manifest: Some(manifest),
        },
    )?;
    assert_eq!(setup.vault.current_revision, 1);

    println!("2. OPAQUE login and export-key/DEK unwrap");
    let (session, export_key) = login(&mut server, username, password, SlotType::Master)?;
    let slot = server.get_key_slot(&session, SlotType::Master)?;
    assert_eq!(
        slot.open_dek_checked(&export_key, &slot_expectation(vault_id, SlotType::Master))?
            .as_ref(),
        &dek
    );

    println!("3. Encrypt record, submit with CAS, fetch and decrypt");
    let record_id = random_array::<16>()?;
    let meta = RecordMeta {
        vault_id,
        record_id,
        record_kind: RecordKind::Entry,
        operation: Operation::Upsert,
        mutation_id: random_array::<16>()?,
        key_version: 1,
        record_version: 1,
    };
    let plaintext = b"{\"title\":\"GitHub\",\"password\":\"secret\"}";
    let record = EncryptedRecord::seal(&dek, meta, plaintext)?;
    let result = put_record(&mut server, &session, vault_id, 1, 0, record)?;
    let revision = result.vault_revision;
    let fetched = server.get_record(&session, vault_id, record_id)?;
    assert_eq!(fetched.open(&dek)?.as_slice(), plaintext);
    println!("   revision = {revision}, plaintext bytes = {}", plaintext.len());

    println!("4. New device login with same password and unlock");
    let (session_b, export_key_b) = login(&mut server, username, password, SlotType::Master)?;
    let slot_b = server.get_key_slot(&session_b, SlotType::Master)?;
    let dek_b = slot_b
        .open_dek_checked(&export_key_b, &slot_expectation(vault_id, SlotType::Master))?;
    assert_eq!(dek_b.as_ref(), &dek);
    let fetched_b = server.get_record(&session_b, vault_id, record_id)?;
    assert_eq!(fetched_b.open(&dek_b)?.as_slice(), plaintext);

    println!("5. Recovery credential can also unlock the same DEK");
    let (recovery_session, recovery_export) =
        login(&mut server, username, recovery, SlotType::Recovery)?;
    let recovery_slot = server.get_key_slot(&recovery_session, SlotType::Recovery)?;
    assert_eq!(
        recovery_slot
            .open_dek_checked(&recovery_export, &slot_expectation(vault_id, SlotType::Recovery))?
            .as_ref(),
        &dek
    );

    server.logout(&recovery_session)?;
    println!("vertical slice OK: authorized setup + single password login/unlock + E2EE + CAS");
    Ok(())
}
