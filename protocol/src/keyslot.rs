//! Key slot metadata, AAD, HKDF KEK derivation and DEK wrapping.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    AAD_DOMAIN, CanonicalEncoder, KEY_LEN, NONCE_LEN, OPRF_KEY_ID, ProtocolError, SALT_LEN,
    SCHEMA_VERSION, SUITE_ID, TAG_LEN, aes_open, aes_seal, random_array,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotType {
    Master,
    Recovery,
}

impl SlotType {
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Master => 1,
            Self::Recovery => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KsfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KsfParams {
    pub const DEFAULT: Self = Self {
        m_cost_kib: crate::KSF_M_COST_KIB,
        t_cost: crate::KSF_T_COST,
        p_cost: crate::KSF_P_COST,
    };

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !(8..=262_144).contains(&self.m_cost_kib)
            || !(1..=12).contains(&self.t_cost)
            || !(1..=8).contains(&self.p_cost)
            || self.m_cost_kib < self.p_cost * 8
        {
            return Err(ProtocolError::InvalidParams);
        }
        Ok(())
    }
}

impl Default for KsfParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HkdfParams {
    pub version: u16,
}

impl HkdfParams {
    pub const V1: Self = Self { version: 1 };

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != Self::V1.version {
            return Err(ProtocolError::InvalidParams);
        }
        Ok(())
    }
}

impl Default for HkdfParams {
    fn default() -> Self {
        Self::V1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySlotExpectation {
    pub vault_id: [u8; 16],
    pub slot_type: SlotType,
    pub credential_generation: u64,
    pub key_version: u64,
    pub slot_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySlot {
    pub schema_version: u16,
    pub suite_id: u16,
    pub oprf_key_id: u16,
    #[serde(with = "crate::base64_serde::array16")]
    pub vault_id: [u8; 16],
    pub slot_type: SlotType,
    pub credential_generation: u64,
    pub key_version: u64,
    pub slot_generation: u64,
    pub ksf_params: KsfParams,
    pub hkdf_params: HkdfParams,
    #[serde(with = "crate::base64_serde::array16")]
    pub salt: [u8; SALT_LEN],
    #[serde(with = "crate::base64_serde::array12")]
    pub nonce: [u8; NONCE_LEN],
    #[serde(with = "crate::base64_serde::vec_u8")]
    pub wrapped_dek: Vec<u8>,
}

impl KeySlot {
    pub fn seal_dek(
        export_key: &[u8],
        vault_id: [u8; 16],
        slot_type: SlotType,
        credential_generation: u64,
        key_version: u64,
        slot_generation: u64,
        dek: &[u8; KEY_LEN],
    ) -> Result<Self, ProtocolError> {
        let mut slot = Self {
            schema_version: SCHEMA_VERSION,
            suite_id: SUITE_ID,
            oprf_key_id: OPRF_KEY_ID,
            vault_id,
            slot_type,
            credential_generation,
            key_version,
            slot_generation,
            ksf_params: KsfParams::default(),
            hkdf_params: HkdfParams::default(),
            salt: random_array::<SALT_LEN>()?,
            nonce: random_array::<NONCE_LEN>()?,
            wrapped_dek: Vec::new(),
        };
        slot.validate_metadata()?;
        let kek = slot.derive_kek(export_key)?;
        slot.wrapped_dek = aes_seal(&kek, &slot.nonce, dek, &slot.slot_aad())?;
        if slot.wrapped_dek.len() != KEY_LEN + TAG_LEN {
            return Err(ProtocolError::InvalidKeySlot);
        }
        Ok(slot)
    }

    pub fn open_dek(&self, export_key: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, ProtocolError> {
        self.validate()?;
        let kek = self.derive_kek(export_key)?;
        let plaintext = aes_open(&kek, &self.nonce, &self.wrapped_dek, &self.slot_aad())?;
        if plaintext.len() != KEY_LEN {
            return Err(ProtocolError::InvalidKeySlot);
        }
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        dek.copy_from_slice(&plaintext);
        Ok(dek)
    }

    pub fn open_dek_checked(
        &self,
        export_key: &[u8],
        expected: &KeySlotExpectation,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, ProtocolError> {
        if self.vault_id != expected.vault_id
            || self.slot_type != expected.slot_type
            || self.credential_generation != expected.credential_generation
            || self.key_version != expected.key_version
            || self.slot_generation != expected.slot_generation
        {
            return Err(ProtocolError::InvalidKeySlot);
        }
        self.open_dek(export_key)
    }

    #[must_use]
    pub fn expectation(&self) -> KeySlotExpectation {
        KeySlotExpectation {
            vault_id: self.vault_id,
            slot_type: self.slot_type,
            credential_generation: self.credential_generation,
            key_version: self.key_version,
            slot_generation: self.slot_generation,
        }
    }

    pub fn validate_metadata(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::InvalidVersion);
        }
        if self.suite_id != SUITE_ID || self.oprf_key_id != OPRF_KEY_ID {
            return Err(ProtocolError::InvalidSuite);
        }
        self.ksf_params.validate()?;
        self.hkdf_params.validate()?;
        if self.ksf_params != KsfParams::DEFAULT || self.hkdf_params != HkdfParams::V1 {
            return Err(ProtocolError::InvalidParams);
        }
        if self.credential_generation == 0 || self.key_version == 0 || self.slot_generation == 0 {
            return Err(ProtocolError::InvalidKeySlot);
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.validate_metadata()?;
        if self.wrapped_dek.len() != KEY_LEN + TAG_LEN {
            return Err(ProtocolError::InvalidKeySlot);
        }
        Ok(())
    }

    fn derive_kek(&self, export_key: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, ProtocolError> {
        let hkdf = Hkdf::<Sha256>::new(Some(&self.salt), export_key);
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        hkdf.expand(&self.kek_info(), &mut kek[..])
            .map_err(|_| ProtocolError::InvalidKeySlot)?;
        Ok(kek)
    }

    #[must_use]
    pub fn slot_aad(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.push_bytes(AAD_DOMAIN);
        encoder.push_bytes(b"key-slot");
        self.encode_metadata(&mut encoder);
        encoder.push_bytes(&self.salt);
        encoder.push_bytes(&self.nonce);
        encoder.finish()
    }

    fn kek_info(&self) -> Vec<u8> {
        let mut encoder = CanonicalEncoder::new();
        encoder.push_bytes(AAD_DOMAIN);
        encoder.push_bytes(b"key-slot-kek");
        self.encode_metadata(&mut encoder);
        encoder.finish()
    }

    fn encode_metadata(&self, encoder: &mut CanonicalEncoder) {
        encoder.push_u16(self.schema_version);
        encoder.push_u16(self.suite_id);
        encoder.push_u16(self.oprf_key_id);
        encoder.push_bytes(&self.vault_id);
        encoder.push_u8(self.slot_type.as_u8());
        encoder.push_u64(self.credential_generation);
        encoder.push_u64(self.key_version);
        encoder.push_u64(self.slot_generation);
        encoder.push_u32(self.ksf_params.m_cost_kib);
        encoder.push_u32(self.ksf_params.t_cost);
        encoder.push_u32(self.ksf_params.p_cost);
        encoder.push_u16(self.hkdf_params.version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HkdfParams, KsfParams};

    fn seal_sample() -> (KeySlot, [u8; KEY_LEN]) {
        let export_key = [0x55; 64];
        let dek = [0x66; KEY_LEN];
        let slot = KeySlot::seal_dek(
            &export_key,
            [7; 16],
            SlotType::Master,
            1,
            1,
            1,
            &dek,
        )
        .unwrap();
        (slot, dek)
    }

    #[test]
    fn key_slot_roundtrip_and_wrong_export_key() {
        let (slot, dek) = seal_sample();
        let export_key = [0x55; 64];
        let expected = slot.expectation();
        assert_eq!(
            slot.open_dek_checked(&export_key, &expected).unwrap().as_ref(),
            &dek
        );
        assert_eq!(
            slot.open_dek_checked(&[0x56; 64], &expected),
            Err(ProtocolError::Authentication)
        );
        assert_eq!(slot.wrapped_dek.len(), KEY_LEN + TAG_LEN);
    }

    #[test]
    fn checked_open_rejects_rolled_back_or_wrong_metadata() {
        let export_key = [0x55; 64];
        let dek = [0x66; KEY_LEN];
        let vault_id = [7; 16];
        let old = KeySlot::seal_dek(
            &export_key,
            vault_id,
            SlotType::Master,
            1,
            1,
            1,
            &dek,
        )
        .unwrap();
        let current = KeySlot::seal_dek(
            &export_key,
            vault_id,
            SlotType::Master,
            2,
            2,
            2,
            &dek,
        )
        .unwrap();
        let expected = current.expectation();

        assert!(old.open_dek(&export_key).is_ok(), "raw open has no expectation");
        assert_eq!(
            old.open_dek_checked(&export_key, &expected),
            Err(ProtocolError::InvalidKeySlot)
        );
        assert_eq!(
            old.open_dek_checked(
                &export_key,
                &KeySlotExpectation {
                    credential_generation: 1,
                    key_version: 1,
                    slot_generation: 1,
                    ..expected
                }
            )
            .unwrap()
            .as_ref(),
            &dek
        );

        for wrong in [
            KeySlotExpectation {
                vault_id: [8; 16],
                ..expected
            },
            KeySlotExpectation {
                slot_type: SlotType::Recovery,
                ..expected
            },
            KeySlotExpectation {
                credential_generation: 1,
                ..expected
            },
            KeySlotExpectation {
                key_version: 1,
                ..expected
            },
            KeySlotExpectation {
                slot_generation: 1,
                ..expected
            },
        ] {
            assert_eq!(
                current.open_dek_checked(&export_key, &wrong),
                Err(ProtocolError::InvalidKeySlot)
            );
        }
    }

    #[test]
    fn sealing_twice_uses_fresh_salt_and_nonce() {
        let export_key = [0x55; 64];
        let dek = [0x66; KEY_LEN];
        let a = KeySlot::seal_dek(&export_key, [7; 16], SlotType::Master, 1, 1, 1, &dek).unwrap();
        let b = KeySlot::seal_dek(&export_key, [7; 16], SlotType::Master, 1, 1, 1, &dek).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.wrapped_dek, b.wrapped_dek);
    }

    #[test]
    fn tampering_aad_metadata_or_ciphertext_fails() {
        let (slot, _) = seal_sample();
        let export_key = [0x55; 64];

        let mut tampered = slot.clone();
        tampered.vault_id[0] ^= 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.slot_type = SlotType::Recovery;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.credential_generation += 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.key_version += 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.slot_generation += 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.salt[0] ^= 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.nonce[0] ^= 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.wrapped_dek[0] ^= 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::Authentication)
        );

        let mut tampered = slot.clone();
        tampered.suite_id = 2;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::InvalidSuite)
        );

        let mut tampered = slot.clone();
        tampered.oprf_key_id = 2;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::InvalidSuite)
        );

        let mut tampered = slot;
        tampered.ksf_params.t_cost += 1;
        assert_eq!(
            tampered.open_dek(&export_key),
            Err(ProtocolError::InvalidParams)
        );
    }

    #[test]
    fn key_slot_json_uses_base64_binary_fields() {
        let (slot, _) = seal_sample();
        let value = serde_json::to_value(&slot).unwrap();
        for field in ["vault_id", "salt", "nonce", "wrapped_dek"] {
            assert!(value[field].is_string(), "{field} must be base64 string");
        }
        assert_eq!(
            serde_json::from_value::<KeySlot>(value.clone()).unwrap(),
            slot
        );
        let mut wrong_len = value;
        wrong_len["salt"] = serde_json::Value::String("AAAA".into());
        assert!(serde_json::from_value::<KeySlot>(wrong_len).is_err());
    }

    #[test]
    fn invalid_ksf_and_hkdf_params_are_rejected() {
        assert!(KsfParams::default().validate().is_ok());
        assert!(KsfParams { m_cost_kib: 7, ..KsfParams::default() }.validate().is_err());
        assert!(KsfParams { t_cost: 13, ..KsfParams::default() }.validate().is_err());
        assert!(KsfParams { p_cost: 9, ..KsfParams::default() }.validate().is_err());
        assert!(HkdfParams::V1.validate().is_ok());
        assert!(HkdfParams { version: 2 }.validate().is_err());
    }
}
