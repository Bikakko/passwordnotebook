use std::error::Error;

use pnb_client_core::{
    login_finish, login_start, registration_finish, registration_start,
};
use pnb_protocol::envelope::{
    EncryptedRecord, MANIFEST_RECORD_ID, Operation, RecordKind, RecordMeta,
};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::random_array;
use pnb_server::{MinimalServer, ServerLogConfig};

type LoginResult = Result<(String, zeroize::Zeroizing<Vec<u8>>), Box<dyn Error>>;

fn login(
    server: &mut MinimalServer,
    username: &str,
    password: &[u8],
    slot_type: SlotType,
) -> LoginResult {
    let (pending, request) = login_start(password)?;
    let started = server.login_start(username, slot_type, &request)?;
    let finished = login_finish(pending, password, &started.message)?;
    let success = server.login_finish(&started.login_id, &finished.finalization)?;
    Ok((success.session_token, finished.export_key))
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
    let mut server = MinimalServer::new()?;
    println!("   server log directory: {}", log_directory.display());
    let username = "alice";
    let password = b"correct horse battery staple";
    let recovery = b"example-recovery-code-not-for-production";

    println!("1. Authorized dual-credential setup");
    let (pending, request) = registration_start(password)?;
    let started = server.register_start(username, SlotType::Master, None, &request)?;
    let registered = registration_finish(pending, password, &started.message)?;
    server.register_finish(
        username,
        SlotType::Master,
        &started.setup_token,
        &registered.upload,
    )?;

    let (pending, request) = registration_start(recovery)?;
    let recovery_started = server.register_start(
        username,
        SlotType::Recovery,
        Some(&started.setup_token),
        &request,
    )?;
    let recovery_registered = registration_finish(pending, recovery, &recovery_started.message)?;
    server.register_finish(
        username,
        SlotType::Recovery,
        &started.setup_token,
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
    server.setup_vault(
        username,
        &started.setup_token,
        [master_slot, recovery_slot],
        manifest,
    )?;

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
    let revision = server.put_record(&session, 0, record)?;
    let fetched = server.get_record(&session, &record_id)?;
    assert_eq!(fetched.open(&dek)?.as_slice(), plaintext);
    println!("   revision = {revision}, plaintext bytes = {}", plaintext.len());

    println!("4. New device login with same password and unlock");
    let (session_b, export_key_b) = login(&mut server, username, password, SlotType::Master)?;
    let slot_b = server.get_key_slot(&session_b, SlotType::Master)?;
    let dek_b = slot_b
        .open_dek_checked(&export_key_b, &slot_expectation(vault_id, SlotType::Master))?;
    assert_eq!(dek_b.as_ref(), &dek);
    let fetched_b = server.get_record(&session_b, &record_id)?;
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

    println!("0.0.0 vertical slice OK: authorized setup + single password login/unlock + E2EE + CAS");
    Ok(())
}
