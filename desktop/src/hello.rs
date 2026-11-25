//! Windows Hello through the system WebAuthn API (`webauthn.dll`). The broker sends standard
//! WebAuthn options and checks the signatures, so this only fills in the client side.

#[cfg(not(windows))]
use serde_json::Value;

#[cfg(windows)]
pub use windows_hello::{approve, register};

#[cfg(not(windows))]
pub fn register(_options: &Value, _origin: &str) -> Result<Value, String> {
    Err("Pairing needs Windows Hello, so it works only on Windows for now.".into())
}

#[cfg(not(windows))]
pub fn approve(_options: &Value, _origin: &str) -> Result<Value, String> {
    Err("Approving needs Windows Hello, so it works only on Windows for now.".into())
}

#[cfg(windows)]
mod windows_hello {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use serde_json::{Value, json};
    use windows::{
        Win32::{Networking::WindowsWebServices::*, UI::WindowsAndMessaging::GetForegroundWindow},
        core::{HSTRING, PCWSTR},
    };

    const NTE_USER_CANCELLED: i32 = 0x8009_0036_u32 as i32;

    fn decode(value: &Value) -> Result<Vec<u8>, String> {
        let text = value.as_str().ok_or("The broker sent incomplete passkey options.")?;
        B64.decode(text.trim_end_matches('=')).map_err(|e| e.to_string())
    }

    fn client_data(kind: &str, challenge: &Value, origin: &str) -> Result<Vec<u8>, String> {
        let challenge = B64.encode(decode(challenge)?);
        Ok(json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false })
            .to_string()
            .into_bytes())
    }

    fn credentials(list: &Value, ids: &mut Vec<Vec<u8>>) -> Result<Vec<WEBAUTHN_CREDENTIAL>, String> {
        for item in list.as_array().into_iter().flatten() {
            ids.push(decode(&item["id"])?);
        }
        Ok(ids
            .iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
            .collect())
    }

    fn failure(error: windows::core::Error) -> String {
        if error.code().0 == NTE_USER_CANCELLED {
            "Windows Hello was cancelled.".into()
        } else {
            format!("Windows Hello: {}", error.message())
        }
    }

    unsafe fn bytes(pointer: *const u8, length: u32) -> Vec<u8> {
        if pointer.is_null() || length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(pointer, length as usize) }.to_vec()
        }
    }

    pub fn register(options: &Value, origin: &str) -> Result<Value, String> {
        let pk = &options["publicKey"];
        let rp_id = HSTRING::from(pk["rp"]["id"].as_str().ok_or("Missing rp.id")?);
        let rp_name = HSTRING::from(pk["rp"]["name"].as_str().unwrap_or("agent-vault"));
        let mut user_id = decode(&pk["user"]["id"])?;
        let user_name = HSTRING::from(pk["user"]["name"].as_str().unwrap_or("agent-vault"));
        let user_display = HSTRING::from(pk["user"]["displayName"].as_str().unwrap_or("agent-vault"));
        let mut data = client_data("webauthn.create", &pk["challenge"], origin)?;

        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: PCWSTR(rp_id.as_ptr()),
            pwszName: PCWSTR(rp_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: user_id.len() as u32,
            pbId: user_id.as_mut_ptr(),
            pwszName: PCWSTR(user_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
            pwszDisplayName: PCWSTR(user_display.as_ptr()),
        };
        let mut algorithms: Vec<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> = pk["pubKeyCredParams"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|param| param["alg"].as_i64())
            .map(|alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: alg as i32,
            })
            .collect();
        if algorithms.is_empty() {
            algorithms.push(WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
            });
        }
        let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: algorithms.len() as u32,
            pCredentialParameters: algorithms.as_mut_ptr(),
        };
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: data.len() as u32,
            pbClientDataJSON: data.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut exclude_ids = Vec::new();
        let mut exclude = credentials(&pk["excludeCredentials"], &mut exclude_ids)?;
        let selection = &pk["authenticatorSelection"];
        let resident = selection["requireResidentKey"].as_bool().unwrap_or(false)
            || selection["residentKey"].as_str() == Some("required");
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_1,
            dwTimeoutMilliseconds: pk["timeout"].as_u64().unwrap_or(120_000) as u32,
            CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: exclude.len() as u32, pCredentials: exclude.as_mut_ptr() },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
            bRequireResidentKey: resident.into(),
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            ..Default::default()
        };

        let hwnd = unsafe { GetForegroundWindow() };
        let attestation =
            unsafe { WebAuthNAuthenticatorMakeCredential(hwnd, &rp, &user, &params, &client, Some(&options)) }
                .map_err(failure)?;
        let (object, id) = unsafe {
            let a = &*attestation;
            let result = (bytes(a.pbAttestationObject, a.cbAttestationObject), bytes(a.pbCredentialId, a.cbCredentialId));
            WebAuthNFreeCredentialAttestation(Some(attestation));
            result
        };
        if object.is_empty() || id.is_empty() {
            return Err("Windows Hello returned no passkey.".into());
        }
        Ok(json!({
            "id": B64.encode(&id),
            "rawId": B64.encode(&id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": B64.encode(&object),
                "clientDataJSON": B64.encode(&data),
                "transports": ["internal"],
            },
        }))
    }

    pub fn approve(options: &Value, origin: &str) -> Result<Value, String> {
        let pk = &options["publicKey"];
        let rp_id = HSTRING::from(pk["rpId"].as_str().ok_or("Missing rpId")?);
        let mut data = client_data("webauthn.get", &pk["challenge"], origin)?;
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: data.len() as u32,
            pbClientDataJSON: data.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut allow_ids = Vec::new();
        let mut allow = credentials(&pk["allowCredentials"], &mut allow_ids)?;
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_1,
            dwTimeoutMilliseconds: pk["timeout"].as_u64().unwrap_or(120_000) as u32,
            CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: allow.len() as u32, pCredentials: allow.as_mut_ptr() },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            ..Default::default()
        };

        let hwnd = unsafe { GetForegroundWindow() };
        let assertion = unsafe { WebAuthNAuthenticatorGetAssertion(hwnd, &rp_id, &client, Some(&options)) }.map_err(failure)?;
        let (authenticator_data, signature, id, user) = unsafe {
            let a = &*assertion;
            let result = (
                bytes(a.pbAuthenticatorData, a.cbAuthenticatorData),
                bytes(a.pbSignature, a.cbSignature),
                bytes(a.Credential.pbId, a.Credential.cbId),
                bytes(a.pbUserId, a.cbUserId),
            );
            WebAuthNFreeAssertion(assertion);
            result
        };
        Ok(json!({
            "id": B64.encode(&id),
            "rawId": B64.encode(&id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": B64.encode(&authenticator_data),
                "clientDataJSON": B64.encode(&data),
                "signature": B64.encode(&signature),
                "userHandle": if user.is_empty() { Value::Null } else { B64.encode(&user).into() },
            },
        }))
    }
}
