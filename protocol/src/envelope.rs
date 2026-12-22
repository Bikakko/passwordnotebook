//! Encrypted record envelope and canonical record AAD.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AAD_DOMAIN, CanonicalEncoder, ID_LEN, KEY_LEN, MAX_RECORD_CIPHERTEXT_BYTES,
    MAX_RECORD_PLAINTEXT_BYTES, NONCE_LEN, ProtocolError, SCHEMA_VERSION, TAG_LEN, aes_open,
    aes_seal, random_array,
};

pub const MANIFEST_RECORD_ID: [u8; ID_LEN] = [0; ID_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Entry,
    Manifest,
    PurgeTombstone,
}

impl RecordKind {
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Entry => 1,
            Self::Manifest => 2,
            Self::PurgeTombstone => 3,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Entry),
            2 => Ok(Self::Manifest),
            3 => Ok(Self::PurgeTombstone),
            _ => Err(ProtocolError::InvalidRecord),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Upsert,
    Purge,
    ManifestUpdate,
}

impl Operation {
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Upsert => 1,
            Self::Purge => 2,
            Self::ManifestUpdate => 3,
        }
    }

    pub fn from_u8(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Upsert),
            2 => Ok(Self::Purge),
            3 => Ok(Self::ManifestUpdate),
            _ => Err(ProtocolError::InvalidRecord),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordMeta {
    pub vault_id: [u8; ID_LEN],
    pub record_id: [u8; ID_LEN],
    pub record_kind: RecordKind,
    pub operation: Operation,
    pub mutation_id: [u8; ID_LEN],
    pub key_version: u64,
    pub record_version: u64,
}

impl RecordMeta {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_record_fields(
            &self.record_id,
            self.record_kind,
            self.operation,
            self.key_version,
            self.record_version,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedRecord {
    pub schema_version: u16,
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; ID_LEN],
    #[serde(with = "crate::base64_serde::array16")]
    pub record_id: [u8; ID_LEN],
    pub record_kind: RecordKind,
    pub operation: Operation,
    #[serde(with = "crate::base64_serde::array16")]
    pub mutation_id: [u8; ID_LEN],
    pub key_version: u64,
    pub record_version: u64,
    #[serde(with = "crate::base64_serde::array12")]
    pub nonce: [u8; NONCE_LEN],
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub ciphertext: Vec<u8>,
}

impl Drop for EncryptedRecord {
    fn drop(&mut self) {
        self.ciphertext.zeroize();
    }
}

impl EncryptedRecord {
    pub fn seal(
        dek: &[u8; KEY_LEN],
        meta: RecordMeta,
        plaintext: &[u8],
    ) -> Result<Self, ProtocolError> {
        meta.validate()?;
        if plaintext.len() > MAX_RECORD_PLAINTEXT_BYTES {
            return Err(ProtocolError::RecordTooLarge);
        }

        let nonce = random_array::<NONCE_LEN>()?;
        let mut record = Self {
            schema_version: SCHEMA_VERSION,
            vault_id: meta.vault_id,
            record_id: meta.record_id,
            record_kind: meta.record_kind,
            operation: meta.operation,
            mutation_id: meta.mutation_id,
            key_version: meta.key_version,
            record_version: meta.record_version,
            nonce,
            ciphertext: Vec::new(),
        };
        let aad = record.record_aad();
        record.ciphertext = aes_seal(dek, &nonce, plaintext, &aad)?;
        if record.ciphertext.len() > MAX_RECORD_CIPHERTEXT_BYTES {
            return Err(ProtocolError::RecordTooLarge);
        }
        Ok(record)
    }

    pub fn validate_envelope(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::InvalidVersion);
        }
        validate_record_fields(
            &self.record_id,
            self.record_kind,
            self.operation,
            self.key_version,
            self.record_version,
        )?;
        if self.ciphertext.len() < TAG_LEN {
            return Err(ProtocolError::InvalidRecord);
        }
        if self.ciphertext.len() > MAX_RECORD_CIPHERTEXT_BYTES {
            return Err(ProtocolError::RecordTooLarge);
        }
        Ok(())
    }

    pub fn open(&self, dek: &[u8; KEY_LEN]) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        self.validate_envelope()?;
        let aad = self.record_aad();
        let plaintext = aes_open(dek, &self.nonce, &self.ciphertext, &aad)?;
        if plaintext.len() > MAX_RECORD_PLAINTEXT_BYTES {
            return Err(ProtocolError::RecordTooLarge);
        }
        Ok(plaintext)
    }

    #[must_use]
    pub fn record_aad(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.push_bytes(AAD_DOMAIN);
        encoder.push_u16(self.schema_version);
        encoder.push_bytes(&self.vault_id);
        encoder.push_bytes(&self.record_id);
        encoder.push_u8(self.record_kind.as_u8());
        encoder.push_u8(self.operation.as_u8());
        encoder.push_bytes(&self.mutation_id);
        encoder.push_u64(self.key_version);
        encoder.push_u64(self.record_version);
        encoder.finish()
    }
}

fn validate_record_fields(
    record_id: &[u8; ID_LEN],
    record_kind: RecordKind,
    operation: Operation,
    key_version: u64,
    record_version: u64,
) -> Result<(), ProtocolError> {
    let valid_pair = matches!(
        (record_kind, operation),
        (RecordKind::Entry, Operation::Upsert)
            | (RecordKind::Manifest, Operation::ManifestUpdate)
            | (RecordKind::PurgeTombstone, Operation::Purge)
    );
    if !valid_pair || key_version == 0 || record_version == 0 {
        return Err(ProtocolError::InvalidRecord);
    }
    let is_manifest_id = *record_id == MANIFEST_RECORD_ID;
    match record_kind {
        RecordKind::Manifest if !is_manifest_id => Err(ProtocolError::InvalidRecord),
        RecordKind::Entry | RecordKind::PurgeTombstone if is_manifest_id => {
            Err(ProtocolError::InvalidRecord)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> RecordMeta {
        RecordMeta {
            vault_id: [1; ID_LEN],
            record_id: [2; ID_LEN],
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id: [3; ID_LEN],
            key_version: 1,
            record_version: 1,
        }
    }

    #[test]
    fn record_roundtrip_and_enum_roundtrip() {
        let dek = [0x11; KEY_LEN];
        let plaintext = b"{\"title\":\"example\",\"password\":\"secret\"}";
        let record = EncryptedRecord::seal(&dek, sample_meta(), plaintext).unwrap();
        assert_eq!(record.schema_version, SCHEMA_VERSION);
        assert_eq!(record.ciphertext.len(), plaintext.len() + TAG_LEN);
        assert_eq!(record.open(&dek).unwrap().as_slice(), plaintext);

        for value in [1, 2, 3] {
            assert_eq!(RecordKind::from_u8(value).unwrap().as_u8(), value);
            assert_eq!(Operation::from_u8(value).unwrap().as_u8(), value);
        }
        assert!(RecordKind::from_u8(0).is_err());
        assert!(Operation::from_u8(4).is_err());
    }

    #[test]
    fn tampering_any_aad_bound_field_fails() {
        let dek = [0x22; KEY_LEN];
        let plaintext = b"entry";
        let record = EncryptedRecord::seal(&dek, sample_meta(), plaintext).unwrap();

        let mut tampered = record.clone();
        tampered.vault_id[0] ^= 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.record_id[0] ^= 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.record_id = MANIFEST_RECORD_ID;
        tampered.record_kind = RecordKind::Manifest;
        tampered.operation = Operation::ManifestUpdate;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.record_kind = RecordKind::PurgeTombstone;
        tampered.operation = Operation::Purge;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.mutation_id[0] ^= 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.key_version += 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.record_version += 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record.clone();
        tampered.nonce[0] ^= 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));

        let mut tampered = record;
        tampered.ciphertext[0] ^= 1;
        assert_eq!(tampered.open(&dek), Err(ProtocolError::Authentication));
    }

    #[test]
    fn wrong_key_bad_version_and_size_limits() {
        let dek = [0x33; KEY_LEN];
        let record = EncryptedRecord::seal(&dek, sample_meta(), b"payload").unwrap();
        assert_eq!(
            record.open(&[0x44; KEY_LEN]),
            Err(ProtocolError::Authentication)
        );

        let mut bad_version = record;
        bad_version.schema_version += 1;
        assert_eq!(
            bad_version.open(&dek),
            Err(ProtocolError::InvalidVersion)
        );

        let max_plaintext = vec![0u8; MAX_RECORD_PLAINTEXT_BYTES];
        let max_record = EncryptedRecord::seal(&dek, sample_meta(), &max_plaintext).unwrap();
        assert!(max_record.ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES);
        assert_eq!(max_record.open(&dek).unwrap().len(), max_plaintext.len());

        let too_large = vec![0u8; MAX_RECORD_PLAINTEXT_BYTES + 1];
        assert_eq!(
            EncryptedRecord::seal(&dek, sample_meta(), &too_large),
            Err(ProtocolError::RecordTooLarge)
        );

        let mut forged = EncryptedRecord {
            schema_version: SCHEMA_VERSION,
            vault_id: [1; ID_LEN],
            record_id: [2; ID_LEN],
            record_kind: RecordKind::Entry,
            operation: Operation::Upsert,
            mutation_id: [3; ID_LEN],
            key_version: 1,
            record_version: 1,
            nonce: [9; NONCE_LEN],
            ciphertext: Vec::new(),
        };
        let aad = forged.record_aad();
        forged.ciphertext = crate::aes_seal(&dek, &forged.nonce, &too_large, &aad).unwrap();
        assert!(forged.ciphertext.len() <= MAX_RECORD_CIPHERTEXT_BYTES);
        assert!(forged.validate_envelope().is_ok());
        assert_eq!(forged.open(&dek), Err(ProtocolError::RecordTooLarge));
    }

    #[test]
    fn record_json_uses_base64_binary_fields() {
        let dek = [0x45; KEY_LEN];
        let record = EncryptedRecord::seal(&dek, sample_meta(), b"json").unwrap();
        let value = serde_json::to_value(&record).unwrap();
        for field in ["vault_id", "record_id", "mutation_id", "nonce", "ciphertext"] {
            assert!(value[field].is_string(), "{field} must be base64 string");
        }
        assert_eq!(
            serde_json::from_value::<EncryptedRecord>(value.clone()).unwrap(),
            record
        );

        let mut invalid = value.clone();
        invalid["ciphertext"] = serde_json::Value::String("not base64!".into());
        assert!(serde_json::from_value::<EncryptedRecord>(invalid).is_err());

        let mut wrong_len = value;
        wrong_len["vault_id"] = serde_json::Value::String("AAAA".into());
        assert!(serde_json::from_value::<EncryptedRecord>(wrong_len).is_err());
    }

    #[test]
    fn invalid_record_metadata_is_rejected_by_seal_and_validate() {
        let dek = [0x44; KEY_LEN];

        let invalid_metas = [
            RecordMeta {
                key_version: 0,
                ..sample_meta()
            },
            RecordMeta {
                record_version: 0,
                ..sample_meta()
            },
            RecordMeta {
                record_id: MANIFEST_RECORD_ID,
                ..sample_meta()
            },
            RecordMeta {
                record_kind: RecordKind::Manifest,
                operation: Operation::ManifestUpdate,
                ..sample_meta()
            },
            RecordMeta {
                record_kind: RecordKind::Manifest,
                operation: Operation::Upsert,
                record_id: MANIFEST_RECORD_ID,
                ..sample_meta()
            },
            RecordMeta {
                record_kind: RecordKind::PurgeTombstone,
                operation: Operation::Upsert,
                ..sample_meta()
            },
        ];
        for meta in invalid_metas {
            assert_eq!(meta.validate(), Err(ProtocolError::InvalidRecord));
            assert_eq!(
                EncryptedRecord::seal(&dek, meta, b"payload"),
                Err(ProtocolError::InvalidRecord)
            );
        }

        let manifest = EncryptedRecord::seal(
            &dek,
            RecordMeta {
                record_id: MANIFEST_RECORD_ID,
                record_kind: RecordKind::Manifest,
                operation: Operation::ManifestUpdate,
                ..sample_meta()
            },
            b"manifest",
        )
        .expect("manifest record");
        assert!(manifest.validate_envelope().is_ok());

        let mut tampered = manifest;
        tampered.key_version = 0;
        assert_eq!(
            tampered.validate_envelope(),
            Err(ProtocolError::InvalidRecord)
        );
        assert_eq!(tampered.open(&dek), Err(ProtocolError::InvalidRecord));

        let mut tampered = EncryptedRecord::seal(&dek, sample_meta(), b"entry")
            .expect("entry record");
        tampered.record_id = MANIFEST_RECORD_ID;
        assert_eq!(
            tampered.validate_envelope(),
            Err(ProtocolError::InvalidRecord)
        );
    }
}
