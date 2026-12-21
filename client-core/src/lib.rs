//! Minimal 0.0.0 client-side OPAQUE flow for validating single-password
//! registration and login. No UI, network transport or persistence here.

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use pnb_protocol::api::PublicProtocolParams;
use pnb_protocol::opaque::{PnbKsf, PnbOpaqueSuite, identifiers};
use pnb_protocol::{ProtocolError, ProtocolParams};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

pub struct RegistrationPending {
    state: ClientRegistration<PnbOpaqueSuite>,
}

pub struct RegistrationFinished {
    pub upload: Vec<u8>,
    pub export_key: Zeroizing<Vec<u8>>,
}

pub struct LoginPending {
    state: ClientLogin<PnbOpaqueSuite>,
}

pub struct LoginFinished {
    pub finalization: Vec<u8>,
    pub export_key: Zeroizing<Vec<u8>>,
}

pub fn registration_start(
    password: &[u8],
) -> Result<(RegistrationPending, Vec<u8>), ProtocolError> {
    let mut rng = rng();
    let started = ClientRegistration::<PnbOpaqueSuite>::start(&mut rng, password)
        .map_err(|err| opaque_error(&err))?;
    Ok((
        RegistrationPending {
            state: started.state,
        },
        started.message.serialize().to_vec(),
    ))
}

pub fn registration_finish(
    pending: RegistrationPending,
    password: &[u8],
    server_response_bytes: &[u8],
) -> Result<RegistrationFinished, ProtocolError> {
    let response = RegistrationResponse::deserialize(server_response_bytes)
        .map_err(|err| opaque_error(&err))?;
    let ksf = PnbKsf;
    let params = ClientRegistrationFinishParameters::new(identifiers(), Some(&ksf));
    let mut rng = rng();
    let finished = pending
        .state
        .finish(&mut rng, password, response, params)
        .map_err(|err| opaque_error(&err))?;
    Ok(RegistrationFinished {
        upload: finished.message.serialize().to_vec(),
        export_key: Zeroizing::new(finished.export_key.to_vec()),
    })
}

pub fn login_start(password: &[u8]) -> Result<(LoginPending, Vec<u8>), ProtocolError> {
    let mut rng = rng();
    let started = ClientLogin::<PnbOpaqueSuite>::start(&mut rng, password)
        .map_err(|err| opaque_error(&err))?;
    Ok((
        LoginPending {
            state: started.state,
        },
        started.message.serialize().to_vec(),
    ))
}

pub fn login_finish(
    pending: LoginPending,
    password: &[u8],
    server_response_bytes: &[u8],
) -> Result<LoginFinished, ProtocolError> {
    let response =
        CredentialResponse::deserialize(server_response_bytes).map_err(|err| opaque_error(&err))?;
    let ksf = PnbKsf;
    let params = ClientLoginFinishParameters::new(None, identifiers(), Some(&ksf));
    let mut rng = rng();
    let finished = pending
        .state
        .finish(&mut rng, password, response, params)
        .map_err(|err| opaque_error(&err))?;
    Ok(LoginFinished {
        finalization: finished.message.serialize().to_vec(),
        export_key: Zeroizing::new(finished.export_key.to_vec()),
    })
}

/// Validates the public protocol parameters against this client's fixed baseline.
pub fn validate_public_protocol_params(
    response: &PublicProtocolParams,
) -> Result<(), ProtocolError> {
    if response.params != ProtocolParams::v0_0_0() {
        return Err(ProtocolError::InvalidParams);
    }
    let client = parse_version(env!("CARGO_PKG_VERSION")).ok_or(ProtocolError::InvalidParams)?;
    let minimum =
        parse_version(&response.min_client_version).ok_or(ProtocolError::InvalidParams)?;
    if client < minimum {
        return Err(ProtocolError::InvalidVersion);
    }
    Ok(())
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let mut parts = value.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn opaque_error<E: std::fmt::Debug>(err: &E) -> ProtocolError {
    ProtocolError::Opaque(format!("{err:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_protocol_params_must_match_baseline() {
        let valid = PublicProtocolParams {
            params: ProtocolParams::v0_0_0(),
            min_client_version: env!("CARGO_PKG_VERSION").into(),
        };
        assert!(validate_public_protocol_params(&valid).is_ok());

        let newer_client = PublicProtocolParams {
            min_client_version: "99.0.0".into(),
            ..valid.clone()
        };
        assert_eq!(
            validate_public_protocol_params(&newer_client),
            Err(ProtocolError::InvalidVersion)
        );

        let mut downgraded = valid.clone();
        downgraded.params.suite_id = 2;
        assert_eq!(
            validate_public_protocol_params(&downgraded),
            Err(ProtocolError::InvalidParams)
        );

        let malformed = PublicProtocolParams {
            min_client_version: "not-a-version".into(),
            ..valid
        };
        assert_eq!(
            validate_public_protocol_params(&malformed),
            Err(ProtocolError::InvalidParams)
        );
    }
}
