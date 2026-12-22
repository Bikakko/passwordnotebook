//! Portable in-memory synchronized vault document and staging types.
//!
//! The vault is deliberately not Clone. Entry plaintext strings and encrypted
//! record ciphertexts are zeroized when dropped, and Debug output never prints
//! entry fields or ciphertext. Delta pages are decoded into a zeroizing staging
//! container first and can only be applied after the engine validates the whole
//! page and stores its new checkpoint.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use pnb_protocol::ID_LEN;
use pnb_protocol::envelope::{EncryptedRecord, MANIFEST_RECORD_ID, RecordKind};
use zeroize::Zeroize;

use super::SyncError;
use crate::record_codec::{DecodedRecord, EntryPayload, ManifestPayload};
use crate::sync_checkpoint::MAX_SYNC_CHECKPOINT_RECORDS;

const REDACTED: &str = "<redacted>";

/// One entry in the in-memory synchronized vault. Not Clone; Debug hides the
/// payload and ciphertext.
pub struct SyncedEntry {
    payload: EntryPayload,
    record: EncryptedRecord,
}

impl SyncedEntry {
    #[must_use]
    pub fn payload(&self) -> &EntryPayload {
        &self.payload
    }

    #[must_use]
    pub fn record(&self) -> &EncryptedRecord {
        &self.record
    }

    #[must_use]
    pub fn record_version(&self) -> u64 {
        self.record.record_version
    }
}

impl fmt::Debug for SyncedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedEntry")
            .field("record_id", &self.record.record_id)
            .field("record_version", &self.record.record_version)
            .field("payload", &REDACTED)
            .field("ciphertext", &REDACTED)
            .finish()
    }
}

impl Drop for SyncedEntry {
    fn drop(&mut self) {
        self.record.ciphertext.zeroize();
        zeroize_entry_payload(&mut self.payload);
    }
}

/// One permanent purge tombstone kept in memory until the next full rebuild or
/// lock. Not Clone; Debug hides the ciphertext.
pub struct SyncedTombstone {
    record: EncryptedRecord,
}

impl SyncedTombstone {
    #[must_use]
    pub fn record(&self) -> &EncryptedRecord {
        &self.record
    }

    #[must_use]
    pub fn record_version(&self) -> u64 {
        self.record.record_version
    }
}

impl fmt::Debug for SyncedTombstone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedTombstone")
            .field("record_id", &self.record.record_id)
            .field("record_version", &self.record.record_version)
            .field("ciphertext", &REDACTED)
            .finish()
    }
}

impl Drop for SyncedTombstone {
    fn drop(&mut self) {
        self.record.ciphertext.zeroize();
    }
}

struct SyncedManifest {
    payload: ManifestPayload,
    record: EncryptedRecord,
}

impl Drop for SyncedManifest {
    fn drop(&mut self) {
        self.record.ciphertext.zeroize();
        zeroize_manifest_payload(&mut self.payload);
    }
}

impl fmt::Debug for SyncedManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedManifest")
            .field("record_version", &self.record.record_version)
            .field("payload", &REDACTED)
            .field("ciphertext", &REDACTED)
            .finish()
    }
}

/// Complete in-memory synced vault document with its current revision cursor,
/// restore epoch and retention floor.
///
/// The vault is not Clone. Secrets are zeroized on drop and Debug only shows
/// non-secret metadata counts and cursor values.
pub struct SyncedVault {
    manifest: Option<SyncedManifest>,
    entries: HashMap<[u8; ID_LEN], SyncedEntry>,
    tombstones: HashMap<[u8; ID_LEN], SyncedTombstone>,
    applied_revision: u64,
    restore_epoch: [u8; ID_LEN],
    min_retained_revision: u64,
}

impl SyncedVault {
    pub(super) fn new(
        applied_revision: u64,
        restore_epoch: [u8; ID_LEN],
        min_retained_revision: u64,
    ) -> Self {
        Self {
            manifest: None,
            entries: HashMap::new(),
            tombstones: HashMap::new(),
            applied_revision,
            restore_epoch,
            min_retained_revision,
        }
    }

    #[must_use]
    pub fn applied_revision(&self) -> u64 {
        self.applied_revision
    }

    #[must_use]
    pub fn restore_epoch(&self) -> [u8; ID_LEN] {
        self.restore_epoch
    }

    #[must_use]
    pub fn min_retained_revision(&self) -> u64 {
        self.min_retained_revision
    }

    #[must_use]
    pub fn manifest_payload(&self) -> Option<&ManifestPayload> {
        self.manifest.as_ref().map(|manifest| &manifest.payload)
    }

    #[must_use]
    pub fn manifest_record(&self) -> Option<&EncryptedRecord> {
        self.manifest.as_ref().map(|manifest| &manifest.record)
    }

    #[must_use]
    pub fn manifest_version(&self) -> Option<u64> {
        self.manifest
            .as_ref()
            .map(|manifest| manifest.record.record_version)
    }

    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    #[must_use]
    pub fn entry(&self, record_id: &[u8; ID_LEN]) -> Option<&SyncedEntry> {
        self.entries.get(record_id)
    }

    #[must_use]
    pub fn tombstone(&self, record_id: &[u8; ID_LEN]) -> Option<&SyncedTombstone> {
        self.tombstones.get(record_id)
    }

    #[must_use]
    pub fn is_tombstoned(&self, record_id: &[u8; ID_LEN]) -> bool {
        self.tombstones.contains_key(record_id)
    }

    /// Read-only iteration over live entries.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8; ID_LEN], &SyncedEntry)> {
        self.entries.iter()
    }

    /// Read-only iteration over permanent tombstones.
    pub fn tombstones(&self) -> impl Iterator<Item = (&[u8; ID_LEN], &SyncedTombstone)> {
        self.tombstones.iter()
    }

    /// Returns the current encrypted record for any record identifier during
    /// full-snapshot same-version comparison.
    #[must_use]
    pub fn record(&self, record_id: [u8; ID_LEN]) -> Option<&EncryptedRecord> {
        if record_id == MANIFEST_RECORD_ID {
            return self.manifest_record();
        }
        if let Some(entry) = self.entries.get(&record_id) {
            return Some(entry.record());
        }
        self.tombstones.get(&record_id).map(SyncedTombstone::record)
    }

    #[must_use]
    pub fn record_version(&self, record_id: [u8; ID_LEN]) -> Option<u64> {
        self.record(record_id).map(|record| record.record_version)
    }

    /// Builds the sorted record version map used by the checkpoint.
    #[must_use]
    pub fn record_versions(&self) -> BTreeMap<[u8; ID_LEN], u64> {
        let mut versions = BTreeMap::new();
        if let Some(manifest) = &self.manifest {
            versions.insert(MANIFEST_RECORD_ID, manifest.record.record_version);
        }
        for (record_id, entry) in &self.entries {
            versions.insert(*record_id, entry.record_version());
        }
        for (record_id, tombstone) in &self.tombstones {
            versions.insert(*record_id, tombstone.record_version());
        }
        versions
    }

    pub(super) fn live_state(
        &self,
        record_id: [u8; ID_LEN],
    ) -> Option<(RecordKind, u64, &EncryptedRecord)> {
        if record_id == MANIFEST_RECORD_ID {
            let manifest = self.manifest.as_ref()?;
            return Some((
                RecordKind::Manifest,
                manifest.record.record_version,
                &manifest.record,
            ));
        }
        if let Some(entry) = self.entries.get(&record_id) {
            return Some((
                RecordKind::Entry,
                entry.record.record_version,
                entry.record(),
            ));
        }
        self.tombstones.get(&record_id).map(|tombstone| {
            (
                RecordKind::PurgeTombstone,
                tombstone.record.record_version,
                tombstone.record(),
            )
        })
    }

    pub(super) fn stage_snapshot_record(
        &mut self,
        record: EncryptedRecord,
        decoded: DecodedRecord,
    ) -> Result<(), SyncError> {
        match decoded {
            DecodedRecord::Manifest(payload) => {
                if record.record_kind != RecordKind::Manifest
                    || record.record_id != MANIFEST_RECORD_ID
                {
                    return Err(SyncError::InvalidData(
                        "manifest record has an invalid identifier or kind",
                    ));
                }
                if self.manifest.is_some() {
                    return Err(SyncError::InvalidData(
                        "snapshot contains more than one manifest",
                    ));
                }
                self.manifest = Some(SyncedManifest { payload, record });
            }
            DecodedRecord::Entry(payload) => {
                let record_id = record.record_id;
                if record.record_kind != RecordKind::Entry || record_id == MANIFEST_RECORD_ID {
                    return Err(SyncError::InvalidData(
                        "entry record has an invalid identifier or kind",
                    ));
                }
                if self.entries.contains_key(&record_id) || self.tombstones.contains_key(&record_id)
                {
                    return Err(SyncError::InvalidData(
                        "snapshot contains duplicate record identifiers",
                    ));
                }
                self.entries
                    .insert(record_id, SyncedEntry { payload, record });
            }
            DecodedRecord::PurgeTombstone(_payload) => {
                let record_id = record.record_id;
                if record.record_kind != RecordKind::PurgeTombstone
                    || record_id == MANIFEST_RECORD_ID
                {
                    return Err(SyncError::InvalidData(
                        "tombstone record has an invalid identifier or kind",
                    ));
                }
                if self.entries.contains_key(&record_id) || self.tombstones.contains_key(&record_id)
                {
                    return Err(SyncError::InvalidData(
                        "snapshot contains duplicate record identifiers",
                    ));
                }
                self.tombstones
                    .insert(record_id, SyncedTombstone { record });
            }
        }
        if self.total_records() > MAX_SYNC_CHECKPOINT_RECORDS {
            return Err(SyncError::InvalidData(
                "snapshot exceeds the maximum record count",
            ));
        }
        Ok(())
    }

    pub(super) fn finish_snapshot(&self) -> Result<(), SyncError> {
        if self.manifest.is_none() {
            return Err(SyncError::InvalidData(
                "snapshot does not contain a manifest",
            ));
        }
        Ok(())
    }

    fn total_records(&self) -> usize {
        self.entries
            .len()
            .saturating_add(self.tombstones.len())
            .saturating_add(usize::from(self.manifest.is_some()))
    }

    fn apply_manifest_delta(&mut self, payload: ManifestPayload, record: EncryptedRecord) {
        self.manifest = Some(SyncedManifest { payload, record });
    }

    fn apply_entry_delta(&mut self, payload: EntryPayload, record: EncryptedRecord) {
        let record_id = record.record_id;
        self.tombstones.remove(&record_id);
        self.entries
            .insert(record_id, SyncedEntry { payload, record });
    }

    fn apply_tombstone_delta(&mut self, record: EncryptedRecord) {
        let record_id = record.record_id;
        self.entries.remove(&record_id);
        self.tombstones
            .insert(record_id, SyncedTombstone { record });
    }

    pub(super) fn apply_staged_delta_page(
        &mut self,
        page: StagedDeltaPage,
        applied_revision: u64,
    ) {
        page.apply_into(self, applied_revision);
    }
}

impl fmt::Debug for SyncedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncedVault")
            .field("applied_revision", &self.applied_revision)
            .field("restore_epoch", &self.restore_epoch)
            .field("min_retained_revision", &self.min_retained_revision)
            .field("manifest_version", &self.manifest_version())
            .field("entry_count", &self.entries.len())
            .field("tombstone_count", &self.tombstones.len())
            .finish()
    }
}

impl Drop for SyncedVault {
    fn drop(&mut self) {
        self.manifest = None;
        self.entries.clear();
        self.tombstones.clear();
    }
}

struct StagedChangeSlot {
    record: Option<EncryptedRecord>,
    decoded: Option<DecodedRecord>,
}

impl StagedChangeSlot {
    fn record(&self) -> &EncryptedRecord {
        self.record
            .as_ref()
            .expect("staged record must be present during validation")
    }

    fn take(&mut self) -> (EncryptedRecord, DecodedRecord) {
        (
            self.record
                .take()
                .expect("staged record must be present when applying"),
            self.decoded
                .take()
                .expect("staged decoded payload must be present when applying"),
        )
    }
}

impl Drop for StagedChangeSlot {
    fn drop(&mut self) {
        if let Some(record) = &mut self.record {
            record.ciphertext.zeroize();
        }
        if let Some(decoded) = &mut self.decoded {
            zeroize_decoded_record(decoded);
        }
    }
}

struct OverlayEntry {
    version: u64,
    change_index: usize,
}

/// Decoded, zeroizing staging container for one delta page.
///
/// The whole page is validated and its checkpoint stored before
/// StagedDeltaPage::apply_into mutates the live vault. Any unused or rejected
/// record is zeroized on drop.
pub(super) struct StagedDeltaPage {
    changes: Vec<StagedChangeSlot>,
    overlay: HashMap<[u8; ID_LEN], OverlayEntry>,
    deduplicated: usize,
    applied: usize,
}

impl StagedDeltaPage {
    pub(super) fn new() -> Self {
        Self {
            changes: Vec::new(),
            overlay: HashMap::new(),
            deduplicated: 0,
            applied: 0,
        }
    }

    pub(super) fn push(&mut self, record: EncryptedRecord, decoded: DecodedRecord) {
        self.changes.push(StagedChangeSlot {
            record: Some(record),
            decoded: Some(decoded),
        });
    }

    pub(super) fn record(&self, index: usize) -> &EncryptedRecord {
        self.changes[index].record()
    }

    pub(super) fn deduplicated_count(&self) -> usize {
        self.deduplicated
    }

    pub(super) fn applied_count(&self) -> usize {
        self.applied
    }

    pub(super) fn final_versions(&self) -> Vec<([u8; ID_LEN], u64)> {
        self.overlay
            .iter()
            .map(|(record_id, entry)| (*record_id, entry.version))
            .collect()
    }

    fn apply_into(mut self, vault: &mut SyncedVault, applied_revision: u64) {
        let overlay = std::mem::take(&mut self.overlay);
        for entry in overlay.values() {
            let (record, decoded) = self.changes[entry.change_index].take();
            match decoded {
                DecodedRecord::Manifest(payload) => vault.apply_manifest_delta(payload, record),
                DecodedRecord::Entry(payload) => vault.apply_entry_delta(payload, record),
                DecodedRecord::PurgeTombstone(_) => vault.apply_tombstone_delta(record),
            }
        }
        vault.applied_revision = applied_revision;
    }
}

impl SyncedVault {
    /// Validates and stages all records of a delta page against the current
    /// vault state in page order, producing an overlay of final record states.
    ///
    /// Version rules:
    /// - existing entries/manifest advance by exactly one version;
    /// - new entries start at version 1;
    /// - purge tombstones only apply to existing entries at version + 1;
    /// - identical same-version records are deduplicated without state change;
    /// - same-version differences, regressions, jumps and writes after a
    ///   tombstone are rejected.
    pub(super) fn validate_delta_page(
        &self,
        page: &mut StagedDeltaPage,
    ) -> Result<(), SyncError> {
        page.overlay.clear();
        page.deduplicated = 0;
        page.applied = 0;
        for index in 0..page.changes.len() {
            enum Existing<'a> {
                Live(&'a EncryptedRecord),
                Staged(&'a EncryptedRecord),
            }
            impl Existing<'_> {
                fn record(&self) -> &EncryptedRecord {
                    match self {
                        Self::Live(record) | Self::Staged(record) => record,
                    }
                }
            }

            let (record_id, incoming_version, incoming_kind, existing) = {
                let record = page.changes[index].record();
                let record_id = record.record_id;
                let incoming_version = record.record_version;
                let incoming_kind = record.record_kind;
                let existing = if record_id == MANIFEST_RECORD_ID
                    && incoming_kind != RecordKind::Manifest
                {
                    return Err(SyncError::InvalidData(
                        "non-manifest record uses the manifest identifier",
                    ));
                } else if let Some(overlay) = page.overlay.get(&record_id) {
                    Some(Existing::Staged(
                        page.changes[overlay.change_index].record(),
                    ))
                } else if let Some((_, _, current)) = self.live_state(record_id) {
                    Some(Existing::Live(current))
                } else {
                    None
                };
                (record_id, incoming_version, incoming_kind, existing)
            };

            let mut dedupe = false;
            let mut stage = false;
            match incoming_kind {
                RecordKind::Manifest => {
                    if record_id != MANIFEST_RECORD_ID {
                        return Err(SyncError::InvalidData(
                            "manifest record must use the fixed manifest identifier",
                        ));
                    }
                    let Some(existing) = existing else {
                        return Err(SyncError::InvalidData(
                            "delta manifest requires an existing manifest",
                        ));
                    };
                    let current = existing.record();
                    if current.record_kind != RecordKind::Manifest {
                        return Err(SyncError::InvalidData(
                            "manifest record collides with a non-manifest record",
                        ));
                    }
                    let current_version = current.record_version;
                    if incoming_version < current_version {
                        return Err(SyncError::InvalidData(
                            "manifest record version regressed",
                        ));
                    }
                    if incoming_version == current_version {
                        if page.record(index) == current {
                            dedupe = true;
                        } else {
                            return Err(SyncError::InvalidData(
                                "same manifest version with different record",
                            ));
                        }
                    } else {
                        let next = current_version.checked_add(1).ok_or(
                            SyncError::InvalidData("manifest record version overflow"),
                        )?;
                        if incoming_version != next {
                            return Err(SyncError::InvalidData(
                                "manifest record version must increase by one",
                            ));
                        }
                        stage = true;
                    }
                }
                RecordKind::Entry => {
                    match existing {
                        Some(existing) => {
                            let current = existing.record();
                            match current.record_kind {
                                RecordKind::PurgeTombstone => {
                                    if incoming_version == current.record_version
                                        && page.record(index) == current
                                    {
                                        dedupe = true;
                                    } else {
                                        return Err(SyncError::InvalidData(
                                            "record write after tombstone is rejected",
                                        ));
                                    }
                                }
                                RecordKind::Entry => {
                                    let current_version = current.record_version;
                                    if incoming_version < current_version {
                                        return Err(SyncError::InvalidData(
                                            "entry record version regressed",
                                        ));
                                    }
                                    if incoming_version == current_version {
                                        if page.record(index) == current {
                                            dedupe = true;
                                        } else {
                                            return Err(SyncError::InvalidData(
                                                "same entry version with different record",
                                            ));
                                        }
                                    } else {
                                        let next = current_version.checked_add(1).ok_or(
                                            SyncError::InvalidData(
                                                "entry record version overflow",
                                            ),
                                        )?;
                                        if incoming_version != next {
                                            return Err(SyncError::InvalidData(
                                                "entry record version must increase by one",
                                            ));
                                        }
                                        stage = true;
                                    }
                                }
                                RecordKind::Manifest => {
                                    return Err(SyncError::InvalidData(
                                        "entry record collides with the manifest",
                                    ));
                                }
                            }
                        }
                        None => {
                            if incoming_version != 1 {
                                return Err(SyncError::InvalidData(
                                    "new entry must start at record version 1",
                                ));
                            }
                            stage = true;
                        }
                    }
                }
                RecordKind::PurgeTombstone => match existing {
                    Some(existing) => {
                        let current = existing.record();
                        match current.record_kind {
                            RecordKind::PurgeTombstone => {
                                if incoming_version == current.record_version
                                    && page.record(index) == current
                                {
                                    dedupe = true;
                                } else {
                                    return Err(SyncError::InvalidData(
                                        "record write after tombstone is rejected",
                                    ));
                                }
                            }
                            RecordKind::Entry => {
                                let current_version = current.record_version;
                                if incoming_version < current_version {
                                    return Err(SyncError::InvalidData(
                                        "tombstone record version regressed",
                                    ));
                                }
                                if incoming_version == current_version {
                                    return Err(SyncError::InvalidData(
                                        "same version with different tombstone record",
                                    ));
                                }
                                let next = current_version.checked_add(1).ok_or(
                                    SyncError::InvalidData(
                                        "tombstone record version overflow",
                                    ),
                                )?;
                                if incoming_version != next {
                                    return Err(SyncError::InvalidData(
                                        "tombstone record version must increase by one",
                                    ));
                                }
                                stage = true;
                            }
                            RecordKind::Manifest => {
                                return Err(SyncError::InvalidData(
                                    "tombstone record collides with the manifest",
                                ));
                            }
                        }
                    }
                    None => {
                        return Err(SyncError::InvalidData(
                            "purge tombstone requires an existing entry",
                        ));
                    }
                },
            }
            if dedupe {
                page.deduplicated = page.deduplicated.saturating_add(1);
            } else if stage {
                page.overlay.insert(
                    record_id,
                    OverlayEntry {
                        version: incoming_version,
                        change_index: index,
                    },
                );
                page.applied = page.applied.saturating_add(1);
            }
        }
        Ok(())
    }
}

pub(super) fn zeroize_entry_payload(payload: &mut EntryPayload) {
    payload.id.zeroize();
    payload.title.zeroize();
    payload.username.zeroize();
    payload.password.zeroize();
    payload.url.zeroize();
    payload.api_key.zeroize();
    payload.api_endpoint.zeroize();
    payload.notes.zeroize();
    payload.category.zeroize();
    for tag in &mut payload.tags {
        tag.zeroize();
    }
    payload.tags.clear();
}

fn zeroize_manifest_payload(payload: &mut ManifestPayload) {
    for category in &mut payload.categories {
        category.zeroize();
    }
    payload.categories.clear();
    for tag in &mut payload.tags {
        tag.zeroize();
    }
    payload.tags.clear();
}

fn zeroize_decoded_record(decoded: &mut DecodedRecord) {
    match decoded {
        DecodedRecord::Entry(payload) => zeroize_entry_payload(payload),
        DecodedRecord::Manifest(payload) => zeroize_manifest_payload(payload),
        DecodedRecord::PurgeTombstone(_) => {}
    }
}
