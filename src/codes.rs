//! One-time codes for a TOTP key that the agent has, for example while it turns on two-step
//! login at a site, or moves the keys of an export from Google Authenticator to the vault. The
//! key does not come from the vault, so the code needs no approval.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{reply::Reply, vault};

#[derive(Deserialize)]
pub struct CodeRequest {
    pub secret: Option<String>,
}

const USAGE: &str =
    "Send 'secret': an otpauth://totp/ URL, an otpauth-migration:// URL, a steam:// URL, or a base32 key.";

pub fn generate(request: CodeRequest) -> Result<Reply, Reply> {
    let secret = request.secret.as_deref().map(str::trim).filter(|secret| !secret.is_empty());
    let Some(secret) = secret else {
        return Err(Reply::bad_request(USAGE));
    };
    if secret.starts_with("otpauth-migration:") {
        return migration(secret).map(Reply::ok).map_err(|e| Reply::bad_request(&e));
    }
    let (code, expires_in) = current(secret).map_err(|e| Reply::bad_request(&e))?;
    Ok(Reply::ok(json!({ "code": code, "expires_in": expires_in })))
}

/// The code now and the seconds until the next one.
fn current(secret: &str) -> Result<(String, u64), String> {
    let totp = vault::totp(secret)?;
    let clock = |_| "The system clock is wrong.".to_owned();
    Ok((totp.generate_current().map_err(clock)?, totp.ttl().map_err(clock)?))
}

/// The accounts of a Google Authenticator export, each with an `otpauth://totp/` URL that
/// Bitwarden can save, and its code now. HOTP accounts are skipped: Bitwarden cannot use them.
fn migration(text: &str) -> Result<Value, String> {
    let url = url::Url::parse(text).map_err(|_| "The otpauth-migration URL is not valid.")?;
    let data = url
        .query_pairs()
        .find(|(name, _)| name == "data")
        .map(|(_, data)| data.replace(' ', "+"))
        .ok_or("The otpauth-migration URL has no data.")?;
    let payload = rbw::base64::decode(data).map_err(|_| "The data of the otpauth-migration URL is not base64.")?;

    let mut accounts = Vec::new();
    let mut skipped = Vec::new();
    for (field, value) in Proto::new(&payload).fields()? {
        if let (1, Field::Bytes(parameters)) = (field, value) {
            let account = Account::read(parameters)?;
            if account.time_based {
                accounts.push(account.json()?);
            } else {
                skipped.push(
                    json!({ "issuer": account.issuer, "account": account.name, "why": "HOTP is not supported." }),
                );
            }
        }
    }
    Ok(json!({ "accounts": accounts, "skipped": skipped }))
}

struct Account {
    secret: Vec<u8>,
    name: String,
    issuer: String,
    algorithm: &'static str,
    digits: u8,
    time_based: bool,
}

impl Account {
    /// `OtpParameters` in Google Authenticator's `MigrationPayload`.
    fn read(bytes: &[u8]) -> Result<Account, String> {
        let mut account = Account {
            secret: Vec::new(),
            name: String::new(),
            issuer: String::new(),
            algorithm: "SHA1",
            digits: 6,
            time_based: true,
        };
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| "An account name is not text.");
        for (field, value) in Proto::new(bytes).fields()? {
            match (field, value) {
                (1, Field::Bytes(secret)) => account.secret = secret.to_vec(),
                (2, Field::Bytes(name)) => account.name = text(name)?,
                (3, Field::Bytes(issuer)) => account.issuer = text(issuer)?,
                (4, Field::Number(algorithm)) => {
                    account.algorithm = match algorithm {
                        0 | 1 => "SHA1",
                        2 => "SHA256",
                        3 => "SHA512",
                        _ => return Err("An account uses an algorithm that is not supported.".into()),
                    }
                }
                (5, Field::Number(digits)) => account.digits = if digits == 2 { 8 } else { 6 },
                (6, Field::Number(kind)) => account.time_based = kind != 1,
                _ => {}
            }
        }
        if account.secret.is_empty() {
            return Err("An account in the export has no key.".into());
        }
        Ok(account)
    }

    fn json(&self) -> Result<Value, String> {
        // Google Authenticator saves the label as "issuer:name", or the name only.
        let name = match self.name.split_once(':') {
            Some((issuer, name)) if issuer == self.issuer => name.trim(),
            _ => self.name.as_str(),
        };
        let label = if self.issuer.is_empty() { name.to_owned() } else { format!("{}:{name}", self.issuer) };
        let mut url = url::Url::parse("otpauth://totp/").expect("a valid URL");
        url.path_segments_mut().expect("a URL with a path").pop_if_empty().push(&label);
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("secret", &base32(&self.secret));
            if !self.issuer.is_empty() {
                query.append_pair("issuer", &self.issuer);
            }
            if self.algorithm != "SHA1" {
                query.append_pair("algorithm", self.algorithm);
            }
            if self.digits != 6 {
                query.append_pair("digits", &self.digits.to_string());
            }
        }
        let secret = url.to_string();
        let (code, expires_in) = current(&secret)?;
        Ok(json!({ "issuer": self.issuer, "account": name, "secret": secret, "code": code, "expires_in": expires_in }))
    }
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = String::new();
    for chunk in bytes.chunks(5) {
        let mut block = [0u8; 5];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = block.iter().fold(0u64, |bits, byte| (bits << 8) | u64::from(*byte));
        for i in 0..(chunk.len() * 8).div_ceil(5) {
            text.push(ALPHABET[((bits >> (35 - i * 5)) & 31) as usize] as char);
        }
    }
    text
}

enum Field<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

/// Reads the fields of a protocol buffer message: only the wire types that the export uses.
struct Proto<'a> {
    bytes: &'a [u8],
}

impl<'a> Proto<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Proto { bytes }
    }

    fn varint(&mut self) -> Result<u64, String> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = self.bytes.split_first().ok_or("The export data is cut off.")?;
            self.bytes = rest;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("The export data is not valid.".into())
    }

    fn fields(mut self) -> Result<Vec<(u64, Field<'a>)>, String> {
        let mut fields = Vec::new();
        while !self.bytes.is_empty() {
            let key = self.varint()?;
            let value = match key & 7 {
                0 => Field::Number(self.varint()?),
                2 => {
                    let length = usize::try_from(self.varint()?).map_err(|_| "The export data is not valid.")?;
                    if length > self.bytes.len() {
                        return Err("The export data is cut off.".into());
                    }
                    let (bytes, rest) = self.bytes.split_at(length);
                    self.bytes = rest;
                    Field::Bytes(bytes)
                }
                _ => return Err("The export data is not valid.".into()),
            };
            fields.push((key >> 3, value));
        }
        Ok(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payload with two accounts: "Mail:hedi" (TOTP, key "Hello!\xde\xad\xbe\xef") and "Old"
    /// (HOTP).
    fn export() -> String {
        let account = |secret: &[u8], name: &str, issuer: &str, kind: u8| {
            let mut bytes = vec![0x0a, secret.len() as u8];
            bytes.extend(secret);
            bytes.extend([0x12, name.len() as u8]);
            bytes.extend(name.as_bytes());
            bytes.extend([0x1a, issuer.len() as u8]);
            bytes.extend(issuer.as_bytes());
            bytes.extend([0x20, 1, 0x28, 1, 0x30, kind]);
            bytes
        };
        let mut payload = Vec::new();
        for parameters in [account(b"Hello!\xde\xad\xbe\xef", "Mail:hedi", "Mail", 2), account(b"x", "Old", "", 1)] {
            payload.extend([0x0a, parameters.len() as u8]);
            payload.extend(parameters);
        }
        payload.extend([0x10, 1]);
        let data: String = url::form_urlencoded::byte_serialize(rbw::base64::encode(payload).as_bytes()).collect();
        format!("otpauth-migration://offline?data={data}")
    }

    #[test]
    fn base32_matches_the_rfc_examples() {
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"Hello!\xde\xad\xbe\xef"), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn an_export_from_google_authenticator_gives_one_url_for_each_account() {
        let result = migration(&export()).unwrap();
        let accounts = result["accounts"].as_array().unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["issuer"], "Mail");
        assert_eq!(accounts[0]["account"], "hedi");
        assert_eq!(accounts[0]["secret"], "otpauth://totp/Mail:hedi?secret=JBSWY3DPEHPK3PXP&issuer=Mail");
        assert_eq!(accounts[0]["code"], vault::totp("JBSWY3DPEHPK3PXP").unwrap().generate_current().unwrap());
        assert_eq!(result["skipped"], json!([{ "issuer": "", "account": "Old", "why": "HOTP is not supported." }]));
    }

    #[test]
    fn a_bad_key_or_export_says_why() {
        for bad in ["", "not base32!", "otpauth-migration://offline", "otpauth-migration://offline?data=AQID"] {
            assert!(generate(CodeRequest { secret: Some(bad.into()) }).is_err(), "{bad}");
        }
        let reply = generate(CodeRequest { secret: Some("JBSWY3DPEHPK3PXP".into()) }).ok().unwrap();
        assert_eq!(reply.body["code"].as_str().unwrap().len(), 6);
        assert!((1..=30).contains(&reply.body["expires_in"].as_u64().unwrap()));
    }
}
