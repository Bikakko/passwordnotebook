//! RFC 9807 Appendix C ristretto255-SHA512 test vectors (Identity KSF).

use opaque_ke::ksf::Identity;
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest, Identifiers,
    RegistrationRequest, RegistrationResponse, RegistrationUpload, Ristretto255, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::{TryCryptoRng, TryRng};
use serde_json::Value;

struct RfcSuite;

impl CipherSuite for RfcSuite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = Identity;
}

struct CycleRng {
    data: Vec<u8>,
}

impl CycleRng {
    fn new(data: Vec<u8>) -> Self {
        Self { data }
    }
}

fn rotate_left(data: &mut [u8], steps: usize) {
    if data.is_empty() {
        return;
    }
    let steps = steps % data.len();
    data[..steps].reverse();
    data[steps..].reverse();
    data.reverse();
}

impl TryRng for CycleRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!("opaque-ke only uses fill_bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!("opaque-ke only uses fill_bytes")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let len = self.data.len().min(dest.len());
        dest[..len].copy_from_slice(&self.data[..len]);
        rotate_left(&mut self.data, len);
        Ok(())
    }
}

impl TryCryptoRng for CycleRng {}

fn hex_decode(encoded: &str) -> Vec<u8> {
    assert!(encoded.len().is_multiple_of(2), "odd hex length");
    (0..encoded.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).expect("hex byte"))
        .collect()
}

fn bytes(value: &Value, field: &str) -> Vec<u8> {
    let encoded = value[field].as_str().unwrap_or_else(|| panic!("missing {field}"));
    hex_decode(encoded)
}

fn optional_bytes(value: &Value, field: &str) -> Option<Vec<u8>> {
    value[field].as_str().map(hex_decode)
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/rfc9807_ristretto255.json"))
        .expect("parse RFC 9807 fixture")
}

fn run_real_vector(vector: &Value) {
    let context = bytes(vector, "context");
    let client_identity = optional_bytes(vector, "client_identity");
    let server_identity = optional_bytes(vector, "server_identity");
    let identifiers = Identifiers {
        client: client_identity.as_deref(),
        server: server_identity.as_deref(),
    };
    let password = bytes(vector, "password");
    let credential_identifier = bytes(vector, "credential_identifier");

    let server_setup = ServerSetup::<RfcSuite>::deserialize(
        &[
            bytes(vector, "oprf_seed"),
            bytes(vector, "server_private_key"),
            bytes(vector, "client_public_key"),
        ]
        .concat(),
    )
    .expect("server setup from RFC vector");
    assert_eq!(
        server_setup.keypair().public().serialize().to_vec(),
        bytes(vector, "server_public_key")
    );

    let registration_request = bytes(vector, "registration_request");
    let mut registration_rng = CycleRng::new(bytes(vector, "blind_registration"));
    let client_registration =
        ClientRegistration::<RfcSuite>::start(&mut registration_rng, &password)
            .expect("client registration start");
    assert_eq!(
        client_registration.message.serialize().to_vec(),
        registration_request
    );

    let server_registration = ServerRegistration::<RfcSuite>::start(
        &server_setup,
        RegistrationRequest::deserialize(&registration_request).expect("registration request"),
        &credential_identifier,
    )
    .expect("server registration start");
    let registration_response = bytes(vector, "registration_response");
    assert_eq!(
        server_registration.message.serialize().to_vec(),
        registration_response
    );

    let mut finish_rng = CycleRng::new(bytes(vector, "envelope_nonce"));
    let finished_registration = client_registration
        .state
        .finish(
            &mut finish_rng,
            &password,
            RegistrationResponse::deserialize(&registration_response)
                .expect("registration response"),
            ClientRegistrationFinishParameters::new(identifiers, None),
        )
        .expect("client registration finish");
    assert_eq!(
        finished_registration.message.serialize().to_vec(),
        bytes(vector, "registration_upload")
    );
    assert_eq!(
        finished_registration.export_key.to_vec(),
        bytes(vector, "export_key")
    );

    let ke1 = bytes(vector, "KE1");
    let mut login_rng = CycleRng::new(
        [
            bytes(vector, "blind_login"),
            bytes(vector, "client_keyshare_seed"),
            bytes(vector, "client_nonce"),
        ]
        .concat(),
    );
    let client_login = ClientLogin::<RfcSuite>::start(&mut login_rng, &password)
        .expect("client login start");
    assert_eq!(client_login.message.serialize().to_vec(), ke1);

    let record = ServerRegistration::<RfcSuite>::finish(
        RegistrationUpload::deserialize(&bytes(vector, "registration_upload"))
            .expect("registration upload"),
    );
    let mut server_login_rng = CycleRng::new(
        [
            vec![0u8; 64],
            bytes(vector, "masking_nonce"),
            bytes(vector, "server_keyshare_seed"),
            bytes(vector, "server_nonce"),
        ]
        .concat(),
    );
    let server_login = ServerLogin::<RfcSuite>::start(
        &mut server_login_rng,
        &server_setup,
        Some(record),
        CredentialRequest::deserialize(&ke1).expect("credential request"),
        &credential_identifier,
        ServerLoginParameters {
            context: Some(&context),
            identifiers,
        },
    )
    .expect("server login start");
    let ke2 = bytes(vector, "KE2");
    assert_eq!(server_login.message.serialize().to_vec(), ke2);

    let mut finish_rng = UnwrapErr(SysRng);
    let finished_login = client_login
        .state
        .finish(
            &mut finish_rng,
            &password,
            opaque_ke::CredentialResponse::deserialize(&ke2).expect("credential response"),
            ClientLoginFinishParameters::new(Some(&context), identifiers, None),
        )
        .expect("client login finish");
    assert_eq!(
        finished_login.message.serialize().to_vec(),
        bytes(vector, "KE3")
    );
    assert_eq!(
        finished_login.export_key.to_vec(),
        bytes(vector, "export_key")
    );
    assert_eq!(
        finished_login.session_key.to_vec(),
        bytes(vector, "session_key")
    );

    let finished_server_login = server_login
        .state
        .finish(
            CredentialFinalization::deserialize(&bytes(vector, "KE3"))
                .expect("credential finalization"),
            ServerLoginParameters {
                context: Some(&context),
                identifiers,
            },
        )
        .expect("server login finish");
    assert_eq!(
        finished_server_login.session_key.to_vec(),
        bytes(vector, "session_key")
    );
}

fn run_fake_vector(vector: &Value) {
    let context = bytes(vector, "context");
    let client_identity = optional_bytes(vector, "client_identity");
    let server_identity = optional_bytes(vector, "server_identity");
    let identifiers = Identifiers {
        client: client_identity.as_deref(),
        server: server_identity.as_deref(),
    };
    let server_setup = ServerSetup::<RfcSuite>::deserialize(
        &[
            bytes(vector, "oprf_seed"),
            bytes(vector, "server_private_key"),
            bytes(vector, "client_public_key"),
        ]
        .concat(),
    )
    .expect("server setup from fake vector");
    let ke1 = bytes(vector, "KE1");
    let credential_identifier = bytes(vector, "credential_identifier");
    let mut rng = CycleRng::new(
        [
            bytes(vector, "masking_key"),
            bytes(vector, "masking_nonce"),
            bytes(vector, "server_keyshare_seed"),
            bytes(vector, "server_nonce"),
        ]
        .concat(),
    );
    let server_login = ServerLogin::<RfcSuite>::start(
        &mut rng,
        &server_setup,
        None,
        CredentialRequest::deserialize(&ke1).expect("fake credential request"),
        &credential_identifier,
        ServerLoginParameters {
            context: Some(&context),
            identifiers,
        },
    )
    .expect("fake server login start");
    assert_eq!(
        server_login.message.serialize().to_vec(),
        bytes(vector, "KE2")
    );
}

#[test]
fn rfc9807_ristretto255_real_vectors() {
    let fixture = fixture();
    let real = fixture["real"].as_array().expect("real vectors");
    assert_eq!(real.len(), 2);
    for vector in real {
        run_real_vector(vector);
    }
}

#[test]
fn rfc9807_ristretto255_fake_vector() {
    let fixture = fixture();
    let fake = fixture["fake"].as_array().expect("fake vectors");
    assert_eq!(fake.len(), 1);
    for vector in fake {
        run_fake_vector(vector);
    }
}
