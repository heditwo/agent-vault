//! Passkeys for paired devices (Windows Hello or a security key): each approval then needs a
//! signature, not only the device's key. A ceremony is one challenge and its answer.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use agent_vault_protocol::{ORIGIN, RP_ID};
use iroh::EndpointId;
use serde_json::Value;
use webauthn_rs::prelude::*;

use crate::files;

const CEREMONY_LIFETIME: Duration = Duration::from_secs(300);
/// A person starts one ceremony at a time. The limit stops a paired device from filling the
/// broker's memory with entries that the person never finishes.
const MAX_CEREMONIES: usize = 32;
const TOO_MANY_CEREMONIES: &str = "Too many ceremonies are open. Try again in some minutes.";
/// All passkeys belong to one WebAuthn user: the owner of the vault.
const OWNER: u128 = 0x6167_656e_742d_7661_756c_742d_6f77_6e65;

struct Ceremony<State> {
    state: State,
    device: EndpointId,
    /// The device name for a registration, the request ID for an approval.
    subject: String,
    started: Instant,
}

struct Ceremonies<State>(Mutex<HashMap<String, Ceremony<State>>>);

impl<State> Default for Ceremonies<State> {
    fn default() -> Self {
        Ceremonies(Mutex::default())
    }
}

impl<State> Ceremonies<State> {
    fn start(&self, state: State, device: EndpointId, subject: String) -> Result<String, String> {
        let id = files::random_id();
        let mut open = self.0.lock().unwrap();
        open.retain(|_, ceremony| ceremony.started.elapsed() < CEREMONY_LIFETIME);
        if open.len() >= MAX_CEREMONIES {
            return Err(TOO_MANY_CEREMONIES.into());
        }
        open.insert(id.clone(), Ceremony { state, device, subject, started: Instant::now() });
        Ok(id)
    }

    /// Ends the ceremony. Only the device that started it can finish it, and only in time.
    fn finish(&self, id: &str, device: EndpointId) -> Result<Ceremony<State>, &'static str> {
        let ceremony =
            self.0.lock().unwrap().remove(id).filter(|ceremony| ceremony.started.elapsed() < CEREMONY_LIFETIME);
        match ceremony {
            None => Err("This took too long. Start again."),
            Some(ceremony) if ceremony.device != device => Err("This must finish on the device that started it."),
            Some(ceremony) => Ok(ceremony),
        }
    }
}

/// A challenge for the device: `ceremony` names it, `options` goes to the WebAuthn API.
pub struct Challenge {
    pub ceremony: String,
    pub options: Value,
}

pub struct Passkeys {
    webauthn: Webauthn,
    registrations: Ceremonies<PasskeyRegistration>,
    approvals: Ceremonies<PasskeyAuthentication>,
}

impl Passkeys {
    pub fn new() -> Result<Self, String> {
        let origin = Url::parse(ORIGIN).map_err(|e| e.to_string())?;
        let webauthn = WebauthnBuilder::new(RP_ID, &origin)
            .and_then(|builder| builder.rp_name("agent-vault").build())
            .map_err(|e| e.to_string())?;
        Ok(Passkeys { webauthn, registrations: Ceremonies::default(), approvals: Ceremonies::default() })
    }

    pub fn start_registration(
        &self,
        device: EndpointId,
        name: String,
        existing: Vec<CredentialID>,
    ) -> Result<Challenge, String> {
        let (options, state) = self
            .webauthn
            .start_passkey_registration(Uuid::from_u128(OWNER), "agent-vault", "agent-vault approvals", Some(existing))
            .map_err(|e| e.to_string())?;
        let options = serde_json::to_value(options).map_err(|e| e.to_string())?;
        Ok(Challenge { ceremony: self.registrations.start(state, device, name)?, options })
    }

    /// Returns the device name from the start of the registration and the new passkey.
    pub fn finish_registration(
        &self,
        ceremony: &str,
        device: EndpointId,
        credential: Value,
    ) -> Result<(String, Passkey), String> {
        let ceremony = self.registrations.finish(ceremony, device)?;
        let credential: RegisterPublicKeyCredential =
            serde_json::from_value(credential).map_err(|_| "The passkey answer is not valid.")?;
        let passkey = self
            .webauthn
            .finish_passkey_registration(&credential, &ceremony.state)
            .map_err(|e| format!("The passkey was not accepted: {e}"))?;
        Ok((ceremony.subject, passkey))
    }

    pub fn start_approval(&self, device: EndpointId, passkey: &Passkey, request: String) -> Result<Challenge, String> {
        let (options, state) =
            self.webauthn.start_passkey_authentication(std::slice::from_ref(passkey)).map_err(|e| e.to_string())?;
        let options = serde_json::to_value(options).map_err(|e| e.to_string())?;
        Ok(Challenge { ceremony: self.approvals.start(state, device, request)?, options })
    }

    /// Returns the ID of the request that the signature approves.
    pub fn finish_approval(
        &self,
        ceremony: &str,
        device: EndpointId,
        credential: Value,
    ) -> Result<(String, AuthenticationResult), ApprovalError> {
        let ceremony = self.approvals.finish(ceremony, device).map_err(ApprovalError::Refused)?;
        let request = ceremony.subject;
        let credential: PublicKeyCredential = serde_json::from_value(credential)
            .map_err(|_| ApprovalError::Refused("The passkey answer is not valid."))?;
        match self.webauthn.finish_passkey_authentication(&credential, &ceremony.state) {
            Ok(result) => Ok((request, result)),
            Err(e) => Err(ApprovalError::WrongSignature { request, detail: e.to_string() }),
        }
    }
}

pub enum ApprovalError {
    /// The ceremony or the answer is not usable. The text is for the device.
    Refused(&'static str),
    /// The passkey did not sign the challenge for this request.
    WrongSignature { request: String, detail: String },
}
