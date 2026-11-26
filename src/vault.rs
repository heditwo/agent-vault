//! The Bitwarden vault, through the `rbw` command. The broker holds no vault keys: `rbw-agent`
//! does, and this module is the only place that starts `rbw`.

use std::{process::Stdio, time::Duration};

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::{io::AsyncWriteExt as _, process::Command};

use crate::{log, reply::Reply, site::Site};

const TIMEOUT: Duration = Duration::from_secs(30);
/// `rbw` reads an argument that starts with `-` as an option. Every value that comes from an
/// agent or from the vault goes after this separator, so it is always read as a value.
const END_OF_OPTIONS: &str = "--";

#[derive(Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Login,
    Card,
    Identity,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Login => "login",
            Kind::Card => "card",
            Kind::Identity => "identity",
        }
    }

    fn rbw_type(self) -> &'static str {
        match self {
            Kind::Login => "Login",
            Kind::Card => "Card",
            Kind::Identity => "Identity",
        }
    }

    /// The only fields an agent gets. An identity has more (SSN, passport and license numbers),
    /// and those never leave the broker.
    fn released_fields(self) -> &'static [&'static str] {
        match self {
            Kind::Login => &["username", "password"],
            Kind::Card => &["cardholder_name", "brand", "number", "exp_month", "exp_year", "code"],
            Kind::Identity => &[
                "title",
                "first_name",
                "middle_name",
                "last_name",
                "email",
                "phone",
                "address1",
                "address2",
                "address3",
                "city",
                "state",
                "postal_code",
                "country",
                "username",
            ],
        }
    }
}

/// One vault item, as `rbw get --raw` prints it.
pub struct Entry(Value);

impl Entry {
    pub fn id(&self) -> &str {
        self.0["id"].as_str().unwrap_or_default()
    }

    pub fn name(&self) -> &str {
        self.0["name"].as_str().unwrap_or("?")
    }

    /// A field that has a value, or `None` when it is missing or empty.
    pub fn field(&self, key: &str) -> Option<&str> {
        self.0["data"][key].as_str().filter(|value| !value.is_empty())
    }

    pub fn password(&self) -> Option<&str> {
        self.0["data"]["password"].as_str()
    }

    pub fn username(&self) -> Option<&str> {
        self.0["data"]["username"].as_str()
    }

    pub fn notes(&self) -> Option<&str> {
        self.0["notes"].as_str()
    }

    pub fn has_one_time_code(&self) -> bool {
        self.field("totp").is_some()
    }

    fn websites(&self) -> impl Iterator<Item = &str> {
        self.0["data"]["uris"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|uri| uri.get("uri").and_then(Value::as_str).or(uri.as_str()))
    }

    pub fn released(&self, kind: Kind) -> Value {
        let mut released = Map::new();
        released.insert("name".into(), self.0["name"].clone());
        for field in kind.released_fields() {
            released.insert((*field).into(), self.0["data"][*field].clone());
        }
        Value::Object(released)
    }
}

pub enum LookupError {
    NoLogin,
    SeveralLogins,
    WebsiteMismatch,
    NoneNamed { kind: Kind, available: Vec<Value> },
    SeveralNamed { kind: Kind, available: Vec<Value> },
    Unreadable(&'static str),
}

impl From<LookupError> for Reply {
    fn from(error: LookupError) -> Reply {
        match error {
            LookupError::NoLogin => Reply::error(StatusCode::NOT_FOUND, "No entry matches this site."),
            LookupError::SeveralLogins => Reply::error(
                StatusCode::CONFLICT,
                "Several entries match this site. Send the 'user' field to select one.",
            ),
            LookupError::WebsiteMismatch => {
                Reply::error(StatusCode::NOT_FOUND, "No entry has a website that matches this site.")
            }
            LookupError::NoneNamed { kind, available } => Reply::new(
                StatusCode::NOT_FOUND,
                json!({ "error": format!("No {} item has this name.", kind.as_str()), "available": available }),
            ),
            LookupError::SeveralNamed { kind, available } => Reply::new(
                StatusCode::CONFLICT,
                json!({ "error": format!("Several {} items match. Send 'name' with one of these.", kind.as_str()), "available": available }),
            ),
            LookupError::Unreadable(message) => Reply::error(StatusCode::BAD_GATEWAY, message),
        }
    }
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Output {
    fn json(&self) -> Option<Value> {
        self.ok.then(|| serde_json::from_str(&self.stdout).ok()).flatten()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VaultState {
    /// No Bitwarden account is set up.
    LoggedOut,
    /// The account is set up, and the keys are not in memory.
    Locked,
    Unlocked,
}

impl VaultState {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultState::LoggedOut => "logged_out",
            VaultState::Locked => "locked",
            VaultState::Unlocked => "unlocked",
        }
    }
}

pub enum UnlockError {
    NotLoggedIn,
    WrongPassword,
    /// Too many wrong passwords. All ways to unlock share this limit.
    TooManyAttempts {
        retry_in: Duration,
    },
    Failed(String),
}

impl UnlockError {
    /// The text for the person who typed the password.
    pub fn message(&self) -> String {
        match self {
            UnlockError::NotLoggedIn => {
                "No Bitwarden account is set up. Run 'agent-vault login' on the vault machine.".into()
            }
            UnlockError::WrongPassword => "The master password is wrong.".into(),
            UnlockError::TooManyAttempts { retry_in } => {
                format!("Too many wrong passwords. Try again in {} seconds.", retry_in.as_secs().max(1))
            }
            UnlockError::Failed(reason) => format!("The vault did not unlock: {reason}"),
        }
    }
}

pub struct Vault {
    program: String,
}

impl Vault {
    pub fn new(program: String) -> Self {
        Vault { program }
    }

    async fn run(&self, args: &[&str], input: Option<&str>) -> Output {
        let run = async {
            let mut child = Command::new(&self.program)
                .args(args)
                .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
                stdin.write_all(input.as_bytes()).await?;
            }
            child.wait_with_output().await
        };
        match tokio::time::timeout(TIMEOUT, run).await {
            Ok(Ok(output)) => Output {
                ok: output.status.success(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            },
            _ => Output { ok: false, stdout: String::new(), stderr: "rbw did not run".into() },
        }
    }

    pub async fn is_unlocked(&self) -> bool {
        self.run(&["unlocked"], None).await.ok
    }

    pub async fn state(&self) -> VaultState {
        if self.is_unlocked().await { VaultState::Unlocked } else { VaultState::Locked }
    }

    /// Puts the keys in memory. The `rbw` command cannot take a password from the broker, so
    /// this works only when the broker is the vault.
    pub async fn unlock(&self, _master_password: &str) -> Result<(), UnlockError> {
        Err(UnlockError::Failed("this broker cannot unlock the vault".into()))
    }

    /// Removes the keys from memory.
    pub async fn lock(&self) {
        self.run(&["lock"], None).await;
    }

    pub async fn sync(&self) {
        let synced = self.run(&["sync"], None).await;
        if !synced.ok {
            log::event(json!({ "event": "sync_failed", "error": synced.stderr }));
        }
    }

    /// The login that `rbw` finds for the site, and only if one of its saved websites covers
    /// the site: `rbw` can also match by item name, which says nothing about where the
    /// password belongs.
    pub async fn find_login(&self, site: &Site, user: Option<&str>) -> Result<Entry, LookupError> {
        let mut args = vec!["get", "--raw", END_OF_OPTIONS, site.url.as_str()];
        args.extend(user);
        let output = self.run(&args, None).await;
        if !output.ok {
            return Err(if output.stderr.to_lowercase().contains("multiple entries") {
                LookupError::SeveralLogins
            } else {
                LookupError::NoLogin
            });
        }
        let entry = Entry(
            serde_json::from_str(&output.stdout)
                .map_err(|_| LookupError::Unreadable("rbw returned an entry that is not valid JSON."))?,
        );
        if !entry.websites().any(|saved| site.is_covered_by(saved)) {
            return Err(LookupError::WebsiteMismatch);
        }
        Ok(entry)
    }

    /// A card or an identity by name. Without a name, the only item of that kind.
    pub async fn find_named(&self, kind: Kind, name: Option<&str>) -> Result<Entry, LookupError> {
        let items: Vec<Value> = self
            .run(&["list", "--raw"], None)
            .await
            .json()
            .and_then(|listed| serde_json::from_value(listed).ok())
            .ok_or(LookupError::Unreadable("rbw could not list the vault."))?;
        let of_kind: Vec<&Value> = items.iter().filter(|item| item["type"].as_str() == Some(kind.rbw_type())).collect();
        let wanted = name.map(str::to_lowercase);
        let matches: Vec<&Value> = of_kind
            .iter()
            .copied()
            .filter(|item| {
                wanted.as_deref().is_none_or(|wanted| item["name"].as_str().is_some_and(|n| n.to_lowercase() == wanted))
            })
            .collect();
        let available = || of_kind.iter().map(|item| item["name"].clone()).collect();
        let id = match matches.as_slice() {
            [only] => only["id"].as_str().unwrap_or_default(),
            [] => {
                return Err(LookupError::NoneNamed { kind, available: available() });
            }
            _ => {
                return Err(LookupError::SeveralNamed { kind, available: available() });
            }
        };

        let entry = self.get(id).await.ok_or(LookupError::Unreadable("rbw could not read the item."))?;
        let shape_key = if kind == Kind::Card { "number" } else { "first_name" };
        if entry.id() != id || entry.0["data"].get(shape_key).is_none() {
            return Err(LookupError::Unreadable("rbw returned a different item than the one requested."));
        }
        Ok(entry)
    }

    pub async fn get(&self, id: &str) -> Option<Entry> {
        self.run(&["get", "--raw", END_OF_OPTIONS, id], None).await.json().map(Entry)
    }

    pub async fn one_time_code(&self, id: &str) -> Option<String> {
        let code = self.run(&["code", END_OF_OPTIONS, id], None).await;
        code.ok.then(|| code.stdout.trim().to_owned())
    }

    pub async fn generate_password(&self, length: u32, symbols: bool) -> Option<String> {
        let length = length.to_string();
        let mut args = vec!["generate", length.as_str()];
        if !symbols {
            args.push("--no-symbols");
        }
        let output = self.run(&args, None).await;
        let password = output.stdout.trim_end_matches('\n');
        (output.ok && !password.is_empty() && !password.contains('\n')).then(|| password.to_owned())
    }

    /// Saves a new password for an item. `rbw edit` reads the password from the first line and
    /// the notes from the rest, so the notes go back as they were.
    pub async fn set_password(&self, id: &str, password: &str, notes: Option<&str>) -> Result<(), String> {
        let mut input = format!("{password}\n");
        if let Some(notes) = notes {
            input.push_str(&format!("\n{notes}\n"));
        }
        let edited = self.run(&["edit", END_OF_OPTIONS, id], Some(&input)).await;
        if !edited.ok {
            return Err(format!("rbw edit failed: {}", edited.stderr));
        }
        Ok(())
    }

    pub async fn add_login(&self, name: &str, user: &str, website: &str, password: &str) -> Result<(), String> {
        let added =
            self.run(&["add", "--uri", website, END_OF_OPTIONS, name, user], Some(&format!("{password}\n"))).await;
        if !added.ok {
            return Err(format!("rbw add failed: {}", added.stderr));
        }
        Ok(())
    }
}
