//! Validated vault key material for online mode.
//!
//! [`VaultKeys`] owns the 32-byte data encryption key (DEK) after a client
//! has verified the server vault summary and the complete key-slot set. The
//! DEK is held in [`Zeroizing`] memory, the type is deliberately not `Clone`,
//! and its `Debug` output never exposes key bytes. Validation is centralized
//! here so later session/cache code cannot accidentally unlock a rolled-back
//! or partially returned key slot.

use std::fmt;

use pnb_protocol::ID_LEN;
use pnb_protocol::KEY_LEN;
use pnb_protocol::api::{KeySlotsResponse, VaultState, VaultSummary};
use pnb_protocol::keyslot::{KeySlot, KeySlotExpectation, SlotType};
use pnb_protocol::ProtocolError;
use zeroize::Zeroizing;

use crate::error::ClientError;

const REDACTED: &str = "<redacted>";

/// Non-secret metadata bound to one unlocked credential slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultKeyMetadata {
    vault_id: [u8; ID_LEN],
    slot_type: SlotType,
    credential_generation: u64,
    slot_generation: u64,
    master_slot_generation: u64,
    recovery_slot_generation: u64,
    key_version: u64,
    password_generation: u64,
    recovery_generation: u64,
    restore_epoch: [u8; ID_LEN],
    current_revision: u64,
    min_retained_revision: u64,
}

impl VaultKeyMetadata {
    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.vault_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.slot_type
    }

    #[must_use]
    pub fn credential_generation(&self) -> u64 {
        self.credential_generation
    }

    #[must_use]
    pub fn slot_generation(&self) -> u64 {
        self.slot_generation
    }

    /// Slot generation of either validated slot, independent of which slot
    /// was used to unlock the DEK.
    #[must_use]
    pub fn slot_generation_for(&self, slot_type: SlotType) -> u64 {
        match slot_type {
            SlotType::Master => self.master_slot_generation,
            SlotType::Recovery => self.recovery_slot_generation,
        }
    }

    #[must_use]
    pub fn key_version(&self) -> u64 {
        self.key_version
    }

    #[must_use]
    pub fn password_generation(&self) -> u64 {
        self.password_generation
    }

    #[must_use]
    pub fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    #[must_use]
    pub fn restore_epoch(&self) -> [u8; ID_LEN] {
        self.restore_epoch
    }

    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.current_revision
    }

    #[must_use]
    pub fn min_retained_revision(&self) -> u64 {
        self.min_retained_revision
    }

    /// Binding used by checked slot opening and by later cache validation.
    #[must_use]
    pub fn expected_key_slot(&self) -> KeySlotExpectation {
        KeySlotExpectation {
            vault_id: self.vault_id,
            slot_type: self.slot_type,
            credential_generation: self.credential_generation,
            key_version: self.key_version,
            slot_generation: self.slot_generation,
        }
    }

    /// Five-field expectation for either slot of the same validated vault.
    ///
    /// This lets a vault unlocked through one credential start a rotation of
    /// the other slot while still binding the request to that slot's exact
    /// credential generation, key version and slot generation.
    #[must_use]
    pub fn expectation_for_slot(&self, slot_type: SlotType) -> KeySlotExpectation {
        KeySlotExpectation {
            vault_id: self.vault_id,
            slot_type,
            credential_generation: match slot_type {
                SlotType::Master => self.password_generation,
                SlotType::Recovery => self.recovery_generation,
            },
            key_version: self.key_version,
            slot_generation: self.slot_generation_for(slot_type),
        }
    }

    /// Reconstructs the active vault summary this metadata was validated
    /// against.
    #[must_use]
    pub fn vault_summary(&self) -> VaultSummary {
        VaultSummary {
            vault_id: self.vault_id,
            state: VaultState::Active,
            current_revision: self.current_revision,
            min_retained_revision: self.min_retained_revision,
            restore_epoch: self.restore_epoch,
            key_version: self.key_version,
            password_generation: self.password_generation,
            recovery_generation: self.recovery_generation,
        }
    }

    /// Turns validated metadata plus a locally cached DEK into unlock state.
    /// Callers must obtain `metadata` from [`VaultKeys::validate_cached`].
    #[must_use]
    pub fn into_vault_keys(self, dek: Zeroizing<[u8; KEY_LEN]>) -> VaultKeys {
        VaultKeys { metadata: self, dek }
    }
}

/// Verified DEK and the non-secret slot metadata bound to it.
pub struct VaultKeys {
    metadata: VaultKeyMetadata,
    dek: Zeroizing<[u8; KEY_LEN]>,
}

impl VaultKeys {
    /// Unlocks the selected slot after validating that the server returned
    /// an active vault summary and exactly one consistent master/recovery
    /// slot pair.
    ///
    /// The expectation passed to `KeySlot::open_dek_checked` is derived from
    /// the validated summary and the selected slot's own generation, so the
    /// DEK is never opened with unchecked metadata.
    pub fn unlock(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        export_key: &[u8],
    ) -> Result<Self, ClientError> {
        Self::unlock_inner(summary, key_slots, slot_type, export_key, None)
    }

    /// Same as [`Self::unlock`] but also requires the server metadata to match
    /// a caller-supplied binding including `slot_generation`. This rejects a
    /// valid-looking but rolled-back slot response.
    pub fn unlock_with_expectation(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        export_key: &[u8],
        expected: &KeySlotExpectation,
    ) -> Result<Self, ClientError> {
        Self::unlock_inner(
            summary,
            key_slots,
            slot_type,
            export_key,
            Some(expected),
        )
    }

    /// Alias for [`Self::unlock_with_expectation`] matching the checked-open
    /// naming used by the protocol crate.
    pub fn unlock_checked(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        export_key: &[u8],
        expected: &KeySlotExpectation,
    ) -> Result<Self, ClientError> {
        Self::unlock_with_expectation(summary, key_slots, slot_type, export_key, expected)
    }

    fn unlock_inner(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        export_key: &[u8],
        expected: Option<&KeySlotExpectation>,
    ) -> Result<Self, ClientError> {
        let validated = validate_summary_and_slots(summary, key_slots)?;
        let slot = match slot_type {
            SlotType::Master => validated.master,
            SlotType::Recovery => validated.recovery,
        };
        let derived = expectation_for(summary, slot_type, slot);
        if let Some(expected) = expected
            && expected != &derived
        {
            return Err(invalid_key_slot());
        }
        let expectation = expected.unwrap_or(&derived);
        let dek = slot
            .open_dek_checked(export_key, expectation)
            .map_err(ClientError::Protocol)?;
        let metadata = metadata_for(summary, slot_type, &validated);
        Ok(Self { metadata, dek })
    }

    /// Validates a cached DEK binding against current server metadata without
    /// needing an OPAQUE export key (the cached DEK is supplied by DPAPI or an
    /// equivalent protected store). On success the returned metadata can be
    /// turned into [`VaultKeys`] with
    /// [`VaultKeyMetadata::into_vault_keys`].
    pub fn validate_cached(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        expected: &KeySlotExpectation,
    ) -> Result<VaultKeyMetadata, ClientError> {
        let validated = validate_summary_and_slots(summary, key_slots)?;
        let slot = match slot_type {
            SlotType::Master => validated.master,
            SlotType::Recovery => validated.recovery,
        };
        let derived = expectation_for(summary, slot_type, slot);
        if expected != &derived {
            return Err(invalid_key_slot());
        }
        Ok(metadata_for(summary, slot_type, &validated))
    }

    /// Convenience wrapper around [`Self::validate_cached`] that also wraps a
    /// cached DEK into VaultKeys.
    pub fn from_cached_dek(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        expected: &KeySlotExpectation,
        dek: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Self, ClientError> {
        let metadata = Self::validate_cached(summary, key_slots, slot_type, expected)?;
        Ok(metadata.into_vault_keys(dek))
    }

    /// Wraps a DEK supplied by the device-local vault-key file with current,
    /// validated server metadata. The caller must already have bound the
    /// local file to the vault id and key version; the server summary/slots
    /// pair is still validated here so a rolled-back or mismatched response
    /// cannot be installed.
    pub fn from_local_dek(
        summary: &VaultSummary,
        key_slots: &KeySlotsResponse,
        slot_type: SlotType,
        dek: Zeroizing<[u8; KEY_LEN]>,
    ) -> Result<Self, ClientError> {
        let validated = validate_summary_and_slots(summary, key_slots)?;
        Ok(metadata_for(summary, slot_type, &validated).into_vault_keys(dek))
    }

    #[must_use]
    pub fn metadata(&self) -> &VaultKeyMetadata {
        &self.metadata
    }

    #[must_use]
    pub fn vault_id(&self) -> [u8; ID_LEN] {
        self.metadata.vault_id
    }

    #[must_use]
    pub fn slot_type(&self) -> SlotType {
        self.metadata.slot_type
    }

    #[must_use]
    pub fn credential_generation(&self) -> u64 {
        self.metadata.credential_generation
    }

    #[must_use]
    pub fn slot_generation(&self) -> u64 {
        self.metadata.slot_generation
    }

    /// Slot generation of either validated slot, independent of which slot
    /// was used to unlock the DEK.
    #[must_use]
    pub fn slot_generation_for(&self, slot_type: SlotType) -> u64 {
        self.metadata.slot_generation_for(slot_type)
    }

    #[must_use]
    pub fn key_version(&self) -> u64 {
        self.metadata.key_version
    }

    #[must_use]
    pub fn password_generation(&self) -> u64 {
        self.metadata.password_generation
    }

    #[must_use]
    pub fn recovery_generation(&self) -> u64 {
        self.metadata.recovery_generation
    }

    #[must_use]
    pub fn restore_epoch(&self) -> [u8; ID_LEN] {
        self.metadata.restore_epoch
    }

    #[must_use]
    pub fn current_revision(&self) -> u64 {
        self.metadata.current_revision
    }

    #[must_use]
    pub fn min_retained_revision(&self) -> u64 {
        self.metadata.min_retained_revision
    }

    #[must_use]
    pub fn expected_key_slot(&self) -> KeySlotExpectation {
        self.metadata.expected_key_slot()
    }

    /// Five-field expectation for either slot of the same validated vault.
    #[must_use]
    pub fn expectation_for_slot(&self, slot_type: SlotType) -> KeySlotExpectation {
        self.metadata.expectation_for_slot(slot_type)
    }

    #[must_use]
    pub fn vault_summary(&self) -> VaultSummary {
        self.metadata.vault_summary()
    }

    /// Copies the DEK into a fresh zeroizing buffer for a caller that needs to
    /// hand it to encryption/decryption or a protected local cache. Debug
    /// output of neither [`VaultKeys`] nor the returned value reveals the key.
    #[must_use]
    pub fn copy_dek(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(*self.dek)
    }

    /// Applies the metadata of a recovery-slot rotation to keys that were
    /// unlocked with the master slot, retaining the same DEK.
    ///
    /// The master generation, master slot generation, key version and vault
    /// identifier must be unchanged; the recovery generation and recovery slot
    /// generation must advance by exactly one and the rotated slot must match
    /// the returned summary. This is the only rotation that preserves the
    /// current session.
    pub(crate) fn apply_recovery_rotation(
        &mut self,
        summary: &VaultSummary,
        rotated_slot: &KeySlot,
    ) -> Result<(), ClientError> {
        rotated_slot.validate().map_err(ClientError::Protocol)?;
        if summary.state != VaultState::Active {
            return Err(ClientError::InvalidResponse("vault is not active"));
        }
        if self.metadata.slot_type != SlotType::Master
            || summary.vault_id != self.metadata.vault_id
            || rotated_slot.vault_id != self.metadata.vault_id
            || summary.key_version != self.metadata.key_version
            || rotated_slot.key_version != self.metadata.key_version
            || rotated_slot.slot_type != SlotType::Recovery
        {
            return Err(invalid_key_slot());
        }
        if summary.password_generation != self.metadata.password_generation {
            return Err(invalid_key_slot());
        }
        let expected_recovery_generation = self
            .metadata
            .recovery_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;
        if summary.recovery_generation != expected_recovery_generation
            || rotated_slot.credential_generation != expected_recovery_generation
        {
            return Err(invalid_key_slot());
        }
        let expected_recovery_slot_generation = self
            .metadata
            .recovery_slot_generation
            .checked_add(1)
            .ok_or_else(invalid_key_slot)?;
        if rotated_slot.slot_generation != expected_recovery_slot_generation {
            return Err(invalid_key_slot());
        }

        self.metadata.recovery_generation = summary.recovery_generation;
        self.metadata.recovery_slot_generation = rotated_slot.slot_generation;
        self.metadata.restore_epoch = summary.restore_epoch;
        self.metadata.current_revision = summary.current_revision;
        self.metadata.min_retained_revision = summary.min_retained_revision;
        Ok(())
    }
}

impl fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeys")
            .field("vault_id", &self.metadata.vault_id)
            .field("slot_type", &self.metadata.slot_type)
            .field("credential_generation", &self.metadata.credential_generation)
            .field("slot_generation", &self.metadata.slot_generation)
            .field(
                "master_slot_generation",
                &self.metadata.master_slot_generation,
            )
            .field(
                "recovery_slot_generation",
                &self.metadata.recovery_slot_generation,
            )
            .field("key_version", &self.metadata.key_version)
            .field("password_generation", &self.metadata.password_generation)
            .field("recovery_generation", &self.metadata.recovery_generation)
            .field("restore_epoch", &self.metadata.restore_epoch)
            .field("dek", &REDACTED)
            .finish()
    }
}

struct ValidatedSlots<'a> {
    master: &'a KeySlot,
    recovery: &'a KeySlot,
}

fn validate_summary_and_slots<'a>(
    summary: &VaultSummary,
    key_slots: &'a KeySlotsResponse,
) -> Result<ValidatedSlots<'a>, ClientError> {
    if summary.state != VaultState::Active {
        return Err(ClientError::InvalidResponse("vault is not active"));
    }
    if summary.vault_id != key_slots.vault_id {
        return Err(invalid_key_slot());
    }
    if summary.key_version == 0
        || key_slots.key_version == 0
        || summary.key_version != key_slots.key_version
    {
        return Err(invalid_key_slot());
    }
    if summary.password_generation == 0 || summary.recovery_generation == 0 {
        return Err(invalid_key_slot());
    }
    if key_slots.slots.len() != 2 {
        return Err(invalid_key_slot());
    }

    let mut master = None;
    let mut recovery = None;
    for slot in &key_slots.slots {
        slot.validate().map_err(ClientError::Protocol)?;
        if slot.vault_id != summary.vault_id || slot.key_version != summary.key_version {
            return Err(invalid_key_slot());
        }
        match slot.slot_type {
            SlotType::Master => {
                if master.is_some() || slot.credential_generation != summary.password_generation {
                    return Err(invalid_key_slot());
                }
                master = Some(slot);
            }
            SlotType::Recovery => {
                if recovery.is_some() || slot.credential_generation != summary.recovery_generation {
                    return Err(invalid_key_slot());
                }
                recovery = Some(slot);
            }
        }
    }

    match (master, recovery) {
        (Some(master), Some(recovery)) => Ok(ValidatedSlots { master, recovery }),
        _ => Err(invalid_key_slot()),
    }
}

fn expectation_for(
    summary: &VaultSummary,
    slot_type: SlotType,
    slot: &KeySlot,
) -> KeySlotExpectation {
    KeySlotExpectation {
        vault_id: summary.vault_id,
        slot_type,
        credential_generation: slot.credential_generation,
        key_version: summary.key_version,
        slot_generation: slot.slot_generation,
    }
}

fn metadata_for(
    summary: &VaultSummary,
    slot_type: SlotType,
    slots: &ValidatedSlots<'_>,
) -> VaultKeyMetadata {
    let slot = match slot_type {
        SlotType::Master => slots.master,
        SlotType::Recovery => slots.recovery,
    };
    VaultKeyMetadata {
        vault_id: summary.vault_id,
        slot_type,
        credential_generation: slot.credential_generation,
        slot_generation: slot.slot_generation,
        master_slot_generation: slots.master.slot_generation,
        recovery_slot_generation: slots.recovery.slot_generation,
        key_version: summary.key_version,
        password_generation: summary.password_generation,
        recovery_generation: summary.recovery_generation,
        restore_epoch: summary.restore_epoch,
        current_revision: summary.current_revision,
        min_retained_revision: summary.min_retained_revision,
    }
}

fn invalid_key_slot() -> ClientError {
    ClientError::Protocol(ProtocolError::InvalidKeySlot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_protocol::api::KeySlotsResponse;
    use pnb_protocol::keyslot::KsfParams;
    use pnb_protocol::{KEY_LEN, ProtocolError};

    const MASTER_EXPORT: [u8; 64] = [0x51; 64];
    const RECOVERY_EXPORT: [u8; 64] = [0x52; 64];
    const DEK: [u8; KEY_LEN] = [0x42; KEY_LEN];

    fn make_slot(
        export_key: &[u8],
        vault_id: [u8; ID_LEN],
        slot_type: SlotType,
        credential_generation: u64,
        key_version: u64,
        slot_generation: u64,
    ) -> KeySlot {
        KeySlot::seal_dek(
            export_key,
            vault_id,
            slot_type,
            credential_generation,
            key_version,
            slot_generation,
            &DEK,
        )
        .expect("seal test slot")
    }

    fn make_summary(
        vault_id: [u8; ID_LEN],
        state: VaultState,
        key_version: u64,
        password_generation: u64,
        recovery_generation: u64,
    ) -> VaultSummary {
        VaultSummary {
            vault_id,
            state,
            current_revision: 3,
            min_retained_revision: 0,
            restore_epoch: [0x77; ID_LEN],
            key_version,
            password_generation,
            recovery_generation,
        }
    }

    fn valid_fixture() -> (VaultSummary, KeySlotsResponse) {
        let vault_id = [0x11; ID_LEN];
        let summary = make_summary(vault_id, VaultState::Active, 2, 3, 4);
        let key_slots = KeySlotsResponse {
            vault_id,
            key_version: 2,
            slots: vec![
                make_slot(
                    &MASTER_EXPORT,
                    vault_id,
                    SlotType::Master,
                    3,
                    2,
                    5,
                ),
                make_slot(
                    &RECOVERY_EXPORT,
                    vault_id,
                    SlotType::Recovery,
                    4,
                    2,
                    6,
                ),
            ],
        };
        (summary, key_slots)
    }

    #[test]
    fn unlock_master_and_recovery_slots() {
        let (summary, key_slots) = valid_fixture();

        let master =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &MASTER_EXPORT).unwrap();
        assert_eq!(master.vault_id(), summary.vault_id);
        assert_eq!(master.slot_type(), SlotType::Master);
        assert_eq!(master.credential_generation(), 3);
        assert_eq!(master.slot_generation(), 5);
        assert_eq!(master.key_version(), 2);
        assert_eq!(master.password_generation(), 3);
        assert_eq!(master.recovery_generation(), 4);
        assert_eq!(master.restore_epoch(), summary.restore_epoch);
        assert_eq!(master.current_revision(), summary.current_revision);
        assert_eq!(
            master.min_retained_revision(),
            summary.min_retained_revision
        );
        assert_eq!(master.vault_summary(), summary);
        assert_eq!(master.expected_key_slot().slot_type, SlotType::Master);
        assert_eq!(master.expected_key_slot().slot_generation, 5);
        assert_eq!(master.copy_dek().as_ref(), &DEK);
        assert!(format!("{master:?}").contains("<redacted>"));

        let recovery =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Recovery, &RECOVERY_EXPORT).unwrap();
        assert_eq!(recovery.slot_type(), SlotType::Recovery);
        assert_eq!(recovery.credential_generation(), 4);
        assert_eq!(recovery.slot_generation(), 6);
        assert_eq!(recovery.copy_dek().as_ref(), &DEK);
    }

    #[test]
    fn expectation_for_slot_covers_both_validated_slots() {
        let (summary, key_slots) = valid_fixture();

        let master =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &MASTER_EXPORT).unwrap();
        assert_eq!(master.slot_generation_for(SlotType::Master), 5);
        assert_eq!(master.slot_generation_for(SlotType::Recovery), 6);
        assert_eq!(
            master.expectation_for_slot(SlotType::Master),
            master.expected_key_slot()
        );
        let recovery_expectation = master.expectation_for_slot(SlotType::Recovery);
        assert_eq!(
            recovery_expectation,
            KeySlotExpectation {
                vault_id: summary.vault_id,
                slot_type: SlotType::Recovery,
                credential_generation: summary.recovery_generation,
                key_version: summary.key_version,
                slot_generation: 6,
            }
        );

        let recovery =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Recovery, &RECOVERY_EXPORT).unwrap();
        assert_eq!(
            recovery.expectation_for_slot(SlotType::Master),
            master.expected_key_slot()
        );
        assert_eq!(
            recovery.expectation_for_slot(SlotType::Recovery),
            recovery.expected_key_slot()
        );

        let cached_metadata = VaultKeys::validate_cached(
            &summary,
            &key_slots,
            SlotType::Master,
            &master.expected_key_slot(),
        )
        .unwrap();
        assert_eq!(
            cached_metadata.expectation_for_slot(SlotType::Recovery),
            recovery_expectation
        );
        assert_eq!(cached_metadata.slot_generation_for(SlotType::Master), 5);
        assert_eq!(cached_metadata.slot_generation_for(SlotType::Recovery), 6);

        let cached_keys = VaultKeys::from_cached_dek(
            &summary,
            &key_slots,
            SlotType::Recovery,
            &recovery.expected_key_slot(),
            Zeroizing::new(DEK),
        )
        .unwrap();
        assert_eq!(
            cached_keys.expectation_for_slot(SlotType::Master),
            master.expected_key_slot()
        );
    }

    #[test]
    fn wrong_export_key_is_rejected() {
        let (summary, key_slots) = valid_fixture();
        let error = VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &[0x99; 64])
            .expect_err("wrong export key must fail");
        assert!(matches!(
            error,
            ClientError::Protocol(ProtocolError::Authentication)
        ));
    }

    #[test]
    fn expected_binding_including_slot_generation_rejects_rollback() {
        let (summary, key_slots) = valid_fixture();
        let unlocked =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &MASTER_EXPORT).unwrap();
        let expected = unlocked.expected_key_slot();
        assert!(
            VaultKeys::unlock_with_expectation(
                &summary,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT,
                &expected,
            )
            .is_ok()
        );

        for rolled_back in [
            KeySlotExpectation {
                vault_id: [0x12; ID_LEN],
                ..expected
            },
            KeySlotExpectation {
                slot_type: SlotType::Recovery,
                ..expected
            },
            KeySlotExpectation {
                credential_generation: expected.credential_generation - 1,
                ..expected
            },
            KeySlotExpectation {
                key_version: expected.key_version - 1,
                ..expected
            },
            KeySlotExpectation {
                slot_generation: expected.slot_generation - 1,
                ..expected
            },
        ] {
            let error = VaultKeys::unlock_with_expectation(
                &summary,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT,
                &rolled_back,
            )
            .expect_err("mismatched expectation must fail");
            assert!(matches!(
                error,
                ClientError::Protocol(ProtocolError::InvalidKeySlot)
            ));
        }
    }

    #[test]
    fn cached_binding_validation_needs_no_export_key() {
        let (summary, key_slots) = valid_fixture();
        let expected = KeySlotExpectation {
            vault_id: summary.vault_id,
            slot_type: SlotType::Recovery,
            credential_generation: 4,
            key_version: 2,
            slot_generation: 6,
        };
        let metadata =
            VaultKeys::validate_cached(&summary, &key_slots, SlotType::Recovery, &expected)
                .unwrap();
        assert_eq!(metadata.slot_type(), SlotType::Recovery);
        let keys = metadata.into_vault_keys(Zeroizing::new(DEK));
        assert_eq!(keys.copy_dek().as_ref(), &DEK);

        let restored = VaultKeys::from_cached_dek(
            &summary,
            &key_slots,
            SlotType::Recovery,
            &expected,
            Zeroizing::new(DEK),
        )
        .unwrap();
        assert_eq!(restored.slot_generation(), 6);

        let mut rolled_back = expected;
        rolled_back.slot_generation -= 1;
        assert!(matches!(
            VaultKeys::validate_cached(
                &summary,
                &key_slots,
                SlotType::Recovery,
                &rolled_back
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));
    }

    #[test]
    fn non_active_vault_states_are_rejected() {
        for state in [
            VaultState::Provisioning,
            VaultState::Migrating,
            VaultState::Restoring,
        ] {
            let (_, key_slots) = valid_fixture();
            let mut summary = make_summary([0x11; ID_LEN], state, 2, 3, 4);
            summary.vault_id = key_slots.vault_id;
            let error = VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &MASTER_EXPORT)
                .expect_err("inactive vault must not unlock");
            assert!(matches!(error, ClientError::InvalidResponse(_)));
        }
    }

    #[test]
    fn summary_and_slot_metadata_must_agree() {
        let (summary, key_slots) = valid_fixture();

        let mut wrong_vault = key_slots.clone();
        wrong_vault.vault_id = [0x22; ID_LEN];
        assert!(matches!(
            VaultKeys::unlock(&summary, &wrong_vault, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut mismatch_summary = summary.clone();
        mismatch_summary.vault_id = [0x22; ID_LEN];
        assert!(matches!(
            VaultKeys::unlock(&mismatch_summary, &key_slots, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut zero_key_version = summary.clone();
        zero_key_version.key_version = 0;
        assert!(matches!(
            VaultKeys::unlock(
                &zero_key_version,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut mismatch_key_version = summary.clone();
        mismatch_key_version.key_version = 3;
        assert!(matches!(
            VaultKeys::unlock(
                &mismatch_key_version,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut zero_password_generation = summary.clone();
        zero_password_generation.password_generation = 0;
        assert!(matches!(
            VaultKeys::unlock(
                &zero_password_generation,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut zero_recovery_generation = summary.clone();
        zero_recovery_generation.recovery_generation = 0;
        assert!(matches!(
            VaultKeys::unlock(
                &zero_recovery_generation,
                &key_slots,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut wrong_master_generation = key_slots.clone();
        wrong_master_generation.slots[0].credential_generation = 9;
        assert!(matches!(
            VaultKeys::unlock(
                &summary,
                &wrong_master_generation,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut wrong_recovery_generation = key_slots.clone();
        wrong_recovery_generation.slots[1].credential_generation = 9;
        assert!(matches!(
            VaultKeys::unlock(
                &summary,
                &wrong_recovery_generation,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut wrong_slot_vault = key_slots.clone();
        wrong_slot_vault.slots[0].vault_id = [0x33; ID_LEN];
        assert!(matches!(
            VaultKeys::unlock(&summary, &wrong_slot_vault, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));

        let mut wrong_slot_key_version = key_slots.clone();
        wrong_slot_key_version.slots[0].key_version = 9;
        assert!(matches!(
            VaultKeys::unlock(
                &summary,
                &wrong_slot_key_version,
                SlotType::Master,
                &MASTER_EXPORT
            ),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));
    }

    #[test]
    fn slot_set_must_be_exactly_one_master_and_one_recovery() {
        let (summary, key_slots) = valid_fixture();
        let master = key_slots.slots[0].clone();
        let recovery = key_slots.slots[1].clone();

        for slots in [
            vec![master.clone()],
            vec![recovery.clone()],
            vec![master.clone(), master.clone()],
            vec![recovery.clone(), recovery.clone()],
            vec![master.clone(), recovery.clone(), recovery.clone()],
            vec![master, recovery, key_slots.slots[0].clone()],
        ] {
            let invalid = KeySlotsResponse {
                vault_id: key_slots.vault_id,
                key_version: key_slots.key_version,
                slots,
            };
            assert!(matches!(
                VaultKeys::unlock(&summary, &invalid, SlotType::Master, &MASTER_EXPORT),
                Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
            ));
        }
    }

    #[test]
    fn recovery_rotation_metadata_updates_without_changing_the_dek() {
        let (summary, key_slots) = valid_fixture();
        let mut keys =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Master, &MASTER_EXPORT).unwrap();
        let new_recovery_slot = make_slot(
            &RECOVERY_EXPORT,
            summary.vault_id,
            SlotType::Recovery,
            5,
            2,
            7,
        );
        let rotated_summary = VaultSummary {
            recovery_generation: 5,
            current_revision: 9,
            min_retained_revision: 2,
            ..summary.clone()
        };
        keys.apply_recovery_rotation(&rotated_summary, &new_recovery_slot)
            .unwrap();
        assert_eq!(keys.recovery_generation(), 5);
        assert_eq!(keys.slot_generation_for(SlotType::Recovery), 7);
        assert_eq!(keys.slot_generation_for(SlotType::Master), 5);
        assert_eq!(keys.password_generation(), 3);
        assert_eq!(keys.slot_type(), SlotType::Master);
        assert_eq!(keys.current_revision(), 9);
        assert_eq!(keys.copy_dek().as_ref(), &DEK);

        assert!(
            keys.apply_recovery_rotation(&rotated_summary, &new_recovery_slot)
                .is_err(),
            "the same rotation cannot be applied twice"
        );
        let mut wrong_summary = rotated_summary.clone();
        wrong_summary.password_generation = 4;
        assert!(
            keys.apply_recovery_rotation(&wrong_summary, &new_recovery_slot)
                .is_err()
        );
        let mut rolled_back_slot = new_recovery_slot.clone();
        rolled_back_slot.slot_generation = 6;
        assert!(
            keys.apply_recovery_rotation(&rotated_summary, &rolled_back_slot)
                .is_err()
        );
        let mut wrong_vault = rotated_summary;
        wrong_vault.vault_id = [0x99; ID_LEN];
        assert!(
            keys.apply_recovery_rotation(&wrong_vault, &new_recovery_slot)
                .is_err()
        );

        let (summary, key_slots) = valid_fixture();
        let mut recovery =
            VaultKeys::unlock(&summary, &key_slots, SlotType::Recovery, &RECOVERY_EXPORT).unwrap();
        assert!(
            recovery
                .apply_recovery_rotation(&summary, &new_recovery_slot)
                .is_err(),
            "a recovery-unlocked key ring must not be preserved by recovery rotation"
        );
    }

    #[test]
    fn malformed_slots_are_rejected_by_protocol_validation() {
        let (summary, key_slots) = valid_fixture();

        let mut invalid_suite = key_slots.clone();
        invalid_suite.slots[0].suite_id = 2;
        assert!(matches!(
            VaultKeys::unlock(&summary, &invalid_suite, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidSuite))
        ));

        let mut invalid_params = key_slots.clone();
        invalid_params.slots[0].ksf_params = KsfParams {
            t_cost: KsfParams::DEFAULT.t_cost + 1,
            ..KsfParams::DEFAULT
        };
        assert!(matches!(
            VaultKeys::unlock(&summary, &invalid_params, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidParams))
        ));

        let mut invalid_wrapped = key_slots;
        invalid_wrapped.slots[0].wrapped_dek.truncate(4);
        assert!(matches!(
            VaultKeys::unlock(&summary, &invalid_wrapped, SlotType::Master, &MASTER_EXPORT),
            Err(ClientError::Protocol(ProtocolError::InvalidKeySlot))
        ));
    }
}
