//! Vault items: the keys that open them, and an item decrypted for one request.

use std::{borrow::Cow, collections::HashMap};

use rbw::{
    cipherstring::CipherString,
    db::EntryData,
    locked::{Keys, PrivateKey},
};

use super::Kind;

/// rbw copies a ciphertext into its locked memory of 4096 bytes before it checks the MAC, and it
/// panics when the ciphertext does not fit. The keys are much shorter than this.
const MAX_LOCKED_CIPHER_TEXT: usize = 5000;

/// Reads an encrypted value from the server. rbw subtracts `b'0'` from the type byte, so a type
/// that is not a digit must not reach it.
fn cipher(text: &str) -> rbw::error::Result<CipherString> {
    if !text.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(rbw::error::Error::InvalidCipherString { reason: "the type is not a digit".into() });
    }
    // rbw checks the MAC of a type 2 value only when the third part is there. Without it, a
    // program that can write `vault-cache.json` could change the first blocks of a known text.
    if text.starts_with("2.") && text.split('|').count() != 3 {
        return Err(rbw::error::Error::InvalidCipherString { reason: "a symmetric value has no MAC".into() });
    }
    CipherString::new(text)
}

/// rbw's `Keys` takes the encryption key and the MAC key from the first 64 bytes, and panics when
/// the decrypted key is shorter. An organization key is encrypted with the account's public key,
/// so the server can send a short one.
fn keys(key: rbw::locked::Vec) -> rbw::error::Result<Keys> {
    if key.data().len() < 64 {
        return Err(rbw::error::Error::InvalidCipherString { reason: "the key is too short".into() });
    }
    Ok(Keys::new(key))
}

/// For a value that rbw decrypts into its locked memory.
fn locked_cipher(text: &str) -> rbw::error::Result<CipherString> {
    if text.len() > MAX_LOCKED_CIPHER_TEXT {
        return Err(rbw::error::Error::InvalidCipherString { reason: "the key is too long".into() });
    }
    cipher(text)
}

/// The keys of an unlocked vault: the account's vault key, its private key, and one key per
/// organization.
#[derive(Clone)]
pub struct Unlocked {
    pub vault: Keys,
    private: PrivateKey,
    orgs: HashMap<String, Keys>,
}

impl Unlocked {
    /// Opens the vault key with the key from the master password, and the other keys with it.
    pub fn open(
        master: &Keys,
        protected_key: &str,
        protected_private_key: &str,
        org_keys: &HashMap<String, String>,
    ) -> rbw::error::Result<Unlocked> {
        let vault = match locked_cipher(protected_key)?.decrypt_locked_symmetric(master) {
            Ok(vault) => keys(vault)?,
            Err(rbw::error::Error::InvalidMac) => {
                return Err(rbw::error::Error::IncorrectPassword { message: "wrong master password".into() });
            }
            Err(e) => return Err(e),
        };
        let private = PrivateKey::new(locked_cipher(protected_private_key)?.decrypt_locked_symmetric(&vault)?);
        let mut unlocked = Unlocked { vault, private, orgs: HashMap::new() };
        unlocked.add_organizations(org_keys)?;
        Ok(unlocked)
    }

    /// Opens the keys of organizations that the account joined since the unlock.
    pub fn add_organizations(&mut self, org_keys: &HashMap<String, String>) -> rbw::error::Result<()> {
        for (org, key) in org_keys {
            if !self.orgs.contains_key(org) {
                let key = locked_cipher(key)?.decrypt_locked_asymmetric(&self.private)?;
                self.orgs.insert(org.clone(), keys(key)?);
            }
        }
        Ok(())
    }

    pub fn lacks_organizations(&self, org_keys: &HashMap<String, String>) -> bool {
        org_keys.keys().any(|org| !self.orgs.contains_key(org))
    }

    /// The key that opens the values of one item. An item can have a key of its own, which is
    /// encrypted with the vault key or with the key of its organization.
    pub fn item_key(&self, org_id: Option<&str>, item_key: Option<&str>) -> Result<Cow<'_, Keys>, String> {
        let base = match org_id {
            Some(org) => self.orgs.get(org).ok_or("The vault has no key for the item's organization.")?,
            None => &self.vault,
        };
        match item_key {
            None => Ok(Cow::Borrowed(base)),
            Some(key) => {
                let key = locked_cipher(key)
                    .and_then(|key| key.decrypt_locked_symmetric(base))
                    .and_then(keys)
                    .map_err(|e| format!("The item's own key does not decrypt: {e}"))?;
                Ok(Cow::Owned(key))
            }
        }
    }

    pub fn key_of(&self, entry: &rbw::db::Entry) -> Result<Cow<'_, Keys>, String> {
        self.item_key(entry.org_id.as_deref(), entry.key.as_deref())
    }
}

pub fn decrypt(key: &Keys, text: &str) -> Result<String, String> {
    let bytes = cipher(text)
        .and_then(|text| text.decrypt_symmetric(key, None))
        .map_err(|e| format!("A value does not decrypt: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "A value is not text.".into())
}

pub fn decrypt_optional(key: &Keys, text: Option<&str>) -> Result<Option<String>, String> {
    text.map(|text| decrypt(key, text)).transpose()
}

pub fn encrypt(key: &Keys, text: &str) -> Result<String, String> {
    CipherString::encrypt_symmetric(key, text.as_bytes())
        .map(|encrypted| encrypted.to_string())
        .map_err(|e| format!("A value does not encrypt: {e}"))
}

pub fn kind_of(data: &EntryData) -> Option<Kind> {
    match data {
        EntryData::Login { .. } => Some(Kind::Login),
        EntryData::Card { .. } => Some(Kind::Card),
        EntryData::Identity { .. } => Some(Kind::Identity),
        EntryData::SecureNote | EntryData::SshKey { .. } => None,
    }
}

/// The encrypted values of an item, by the names that the broker uses.
fn encrypted_fields(data: &EntryData) -> Vec<(&'static str, Option<&str>)> {
    match data {
        EntryData::Login { username, password, totp, .. } => {
            vec![("username", username.as_deref()), ("password", password.as_deref()), ("totp", totp.as_deref())]
        }
        EntryData::Card { cardholder_name, number, brand, exp_month, exp_year, code } => vec![
            ("cardholder_name", cardholder_name.as_deref()),
            ("brand", brand.as_deref()),
            ("number", number.as_deref()),
            ("exp_month", exp_month.as_deref()),
            ("exp_year", exp_year.as_deref()),
            ("code", code.as_deref()),
        ],
        EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
        } => vec![
            ("title", title.as_deref()),
            ("first_name", first_name.as_deref()),
            ("middle_name", middle_name.as_deref()),
            ("last_name", last_name.as_deref()),
            ("email", email.as_deref()),
            ("phone", phone.as_deref()),
            ("address1", address1.as_deref()),
            ("address2", address2.as_deref()),
            ("address3", address3.as_deref()),
            ("city", city.as_deref()),
            ("state", state.as_deref()),
            ("postal_code", postal_code.as_deref()),
            ("country", country.as_deref()),
            ("username", username.as_deref()),
            ("ssn", ssn.as_deref()),
            ("passport_number", passport_number.as_deref()),
            ("license_number", license_number.as_deref()),
        ],
        EntryData::SecureNote | EntryData::SshKey { .. } => Vec::new(),
    }
}

/// One vault item, decrypted for one request and dropped after it.
pub struct Entry {
    id: String,
    name: String,
    notes: Option<String>,
    fields: Vec<(&'static str, Option<String>)>,
    needs_master_password: bool,
}

impl Entry {
    pub fn open(keys: &Unlocked, entry: &rbw::db::Entry) -> Result<Entry, String> {
        let key = keys.key_of(entry)?;
        let fields = encrypted_fields(&entry.data)
            .into_iter()
            .map(|(name, value)| Ok((name, decrypt_optional(&key, value)?)))
            .collect::<Result<_, String>>()?;
        Ok(Entry {
            id: entry.id.clone(),
            name: decrypt(&key, &entry.name)?,
            notes: decrypt_optional(&key, entry.notes.as_deref())?,
            fields,
            needs_master_password: entry.master_password_reprompt(),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The item has "master password re-prompt" on. See `NEEDS_MASTER_PASSWORD`.
    pub fn needs_master_password(&self) -> bool {
        self.needs_master_password
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.fields.iter().find(|(name, _)| *name == key).and_then(|(_, value)| value.as_deref())
    }

    /// A field that has a value, or `None` when it is missing or empty.
    pub fn field(&self, key: &str) -> Option<&str> {
        self.value(key).filter(|value| !value.is_empty())
    }

    pub fn password(&self) -> Option<&str> {
        self.value("password")
    }

    pub fn username(&self) -> Option<&str> {
        self.value("username")
    }

    pub fn notes(&self) -> Option<&str> {
        self.notes.as_deref()
    }

    pub fn has_one_time_code(&self) -> bool {
        self.field("totp").is_some()
    }

    /// The saved TOTP key, as Bitwarden has it.
    pub fn one_time_key(&self) -> Option<&str> {
        self.value("totp")
    }
}

/// The current one-time code for a TOTP secret.
pub fn one_time_code(secret: &str) -> Result<String, String> {
    totp(secret)?.generate_current().map_err(|_| "The system clock is wrong.".into())
}

/// A TOTP secret, read as rbw reads it: an `otpauth://totp/` URL, a `steam://` URL, or a bare
/// base32 secret. totp-rs divides by the period and computes 10 to the power of the digits in a
/// `u32`, so only values that cannot panic get through.
pub fn totp(secret: &str) -> Result<totp_rs::TOTP, String> {
    use totp_rs::{Algorithm, TOTP};

    const STEP: u64 = 30;
    const MAX_STEP: u64 = 3600;
    const MAX_DIGITS: u64 = 9;
    let decode = |secret: &str| {
        let secret: String = secret.chars().filter(|c| *c != ' ' && *c != '=').collect();
        let bytes = totp_rs::Secret::Encoded(secret.to_ascii_uppercase())
            .to_bytes()
            .map_err(|_| "The one-time code secret is not valid base32.".to_owned())?;
        if bytes.is_empty() {
            return Err("The one-time code secret is empty.".to_owned());
        }
        Ok(bytes)
    };
    let totp = match url::Url::parse(secret.trim()) {
        Ok(url) if url.scheme() == "otpauth" => {
            if url.host_str() != Some("totp") {
                return Err("Only time-based one-time codes (otpauth://totp/) are supported.".into());
            }
            let query: HashMap<_, _> = url.query_pairs().collect();
            let secret = decode(query.get("secret").ok_or("The otpauth URL has no secret.")?)?;
            let algorithm = match query.get("algorithm").map(|a| a.to_ascii_uppercase()).as_deref() {
                None | Some("SHA1") => Algorithm::SHA1,
                Some("SHA256") => Algorithm::SHA256,
                Some("SHA512") => Algorithm::SHA512,
                Some(_) => return Err("The otpauth URL has an unknown algorithm.".into()),
            };
            let number = |name: &str, default: u64| {
                query.get(name).map_or(Ok(default), |value| {
                    value.parse().map_err(|_| format!("'{name}' in the otpauth URL is not a number."))
                })
            };
            let digits = number("digits", 6)?;
            if !(1..=MAX_DIGITS).contains(&digits) {
                return Err(format!("'digits' in the otpauth URL must be from 1 to {MAX_DIGITS}."));
            }
            let period = number("period", STEP)?;
            if !(1..=MAX_STEP).contains(&period) {
                return Err(format!("'period' in the otpauth URL must be from 1 to {MAX_STEP} seconds."));
            }
            TOTP::new_unchecked(algorithm, digits as usize, 1, period, secret)
        }
        Ok(url) if url.scheme() == "steam" => TOTP::new_steam(decode(url.host_str().unwrap_or_default())?),
        Ok(_) => return Err("A one-time code URL must start with otpauth:// or steam://.".into()),
        Err(_) => TOTP::new_unchecked(Algorithm::SHA1, 6, 1, STEP, decode(secret)?),
    };
    Ok(totp)
}
