//! Fixed OPAQUE cipher suite, Argon2id KSF and public protocol parameters.

use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::errors::InternalError;
use opaque_ke::hybrid_array::{Array, ArraySize};
use opaque_ke::ksf::Ksf;

use crate::ProtocolParams;

pub const CLIENT_IDENTIFIER: &[u8] = b"pnb-client/0.0.0";
pub const SERVER_IDENTIFIER: &[u8] = b"pnb-server/0.0.0";
pub const CREDENTIAL_IDENTIFIER_PREFIX: &[u8] = b"pnb-cred/0.0.0:";

#[derive(Clone, Copy, Debug, Default)]
pub struct PnbKsf;

impl Ksf for PnbKsf {
    fn hash<L: ArraySize>(&self, input: Array<u8, L>) -> Result<Array<u8, L>, InternalError> {
        let params = Params::new(
            crate::KSF_M_COST_KIB,
            crate::KSF_T_COST,
            crate::KSF_P_COST,
            Some(input.len()),
        )
        .map_err(|_| InternalError::KsfError)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut output = Array::default();
        argon
            .hash_password_into(
                &input,
                &[0u8; argon2::RECOMMENDED_SALT_LEN],
                &mut output,
            )
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

pub struct PnbOpaqueSuite;

impl CipherSuite for PnbOpaqueSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = PnbKsf;
}

#[must_use]
pub fn identifiers() -> opaque_ke::Identifiers<'static> {
    opaque_ke::Identifiers {
        client: Some(CLIENT_IDENTIFIER),
        server: Some(SERVER_IDENTIFIER),
    }
}

#[must_use]
pub fn protocol_params() -> ProtocolParams {
    ProtocolParams::v0_0_0()
}

#[cfg(test)]
mod tests {
    use super::*;
    use opaque_ke::hybrid_array::{Array, typenum::U32};
    use opaque_ke::ksf::Ksf;

    #[test]
    fn pnb_ksf_known_answer() {
        let mut input = Array::<u8, U32>::default();
        for (index, byte) in input.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let output = PnbKsf.hash(input).expect("ksf hash");
        let hex: String = output.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "a9355e05c909f5f212d23131e6ffe257af1fd548a3909cd20c0f3885ae03b8c9");
    }
}
