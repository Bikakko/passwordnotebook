//! Minimal 0.0.0 client-side OPAQUE flow for validating single-password
//! registration and login. No UI, network transport or persistence here.

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use pnb_protocol::opaque::{PnbKsf, PnbOpaqueSuite, identifiers};
use pnb_protocol::ProtocolError;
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

fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

fn opaque_error<E: std::fmt::Debug>(err: &E) -> ProtocolError {
    ProtocolError::Opaque(format!("{err:?}"))
}
