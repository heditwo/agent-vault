//! A real Vaultwarden server for the tests, and test accounts on it. The accounts are made and
//! filled over the server's HTTP API, as the Bitwarden web vault does.

use std::{
    collections::HashMap,
    io::Read as _,
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::Duration,
};

use rbw::{cipherstring::CipherString, db::EntryData, identity::Identity, locked};
use serde_json::{Value, json};

/// The lowest PBKDF2 iteration count that Vaultwarden accepts. A low count keeps the tests fast.
pub const ITERATIONS: u32 = 100_000;

/// How the master password becomes the master key.
#[derive(Clone, Copy)]
pub enum Kdf {
    Pbkdf2,
    /// The lowest values that Vaultwarden accepts: "Argon2 KDF iterations must be at least 1",
    /// "Argon2 memory must be between 15 MB and 1024 MB", "Argon2 parallelism must be between 1
    /// and 16".
    Argon2id,
}

impl Kdf {
    fn settings(self) -> (rbw::api::KdfType, u32, Option<u32>, Option<u32>) {
        match self {
            Kdf::Pbkdf2 => (rbw::api::KdfType::Pbkdf2, ITERATIONS, None, None),
            Kdf::Argon2id => (rbw::api::KdfType::Argon2id, 1, Some(15), Some(1)),
        }
    }
}

fn server_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("VAULTWARDEN_BIN") {
        return PathBuf::from(path);
    }
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .map(|dir| dir.join("vaultwarden"))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "These tests need a Vaultwarden server binary. Install vaultwarden (for example \
                 'pacman -S vaultwarden' or the binary from the vaultwarden/server Docker image), then \
                 put it in PATH or set VAULTWARDEN_BIN=/path/to/vaultwarden."
            )
        })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A Vaultwarden process. It stops when the `Server` drops, and also when the test process
/// ends: the thread that starts it lives until then, and the kernel stops the server when that
/// thread ends.
pub struct Server {
    pub url: String,
    stop: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// One server for all the tests in this test binary.
    pub fn shared() -> &'static Server {
        static SHARED: OnceLock<Server> = OnceLock::new();
        SHARED.get_or_init(Server::start)
    }

    pub fn start() -> Server {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let binary = server_binary();
        let data = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "vaultwarden-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for _ in 0..10 {
            let _ = std::fs::remove_dir_all(&data);
            std::fs::create_dir_all(&data).unwrap();
            let port = free_port();
            let (started, ready) = mpsc::channel();
            let (stop, stopped) = mpsc::channel::<()>();
            let (binary, folder) = (binary.clone(), data.clone());
            let thread = std::thread::spawn(move || {
                let log = std::fs::File::create(folder.join("vaultwarden.log")).unwrap();
                let mut command = Command::new(&binary);
                command
                    .env_clear()
                    .env("DATA_FOLDER", &folder)
                    .env("ROCKET_ADDRESS", "127.0.0.1")
                    .env("ROCKET_PORT", port.to_string())
                    .env("WEB_VAULT_ENABLED", "false")
                    .env("SIGNUPS_ALLOWED", "true")
                    .env("LOG_LEVEL", "warn")
                    .env("LOGIN_RATELIMIT_MAX_BURST", "10000")
                    .env("LOGIN_RATELIMIT_SECONDS", "1")
                    .env("DISABLE_ICON_DOWNLOAD", "true")
                    .stdin(Stdio::null())
                    .stdout(log.try_clone().unwrap())
                    .stderr(log);
                // SAFETY: prctl is safe to call between fork and exec.
                unsafe {
                    use std::os::unix::process::CommandExt as _;
                    command.pre_exec(|| {
                        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                        Ok(())
                    });
                }
                let mut child = command.spawn().unwrap_or_else(|e| panic!("cannot start {}: {e}", binary.display()));
                let _ = started.send(child.id());
                let _ = stopped.recv();
                let _ = child.kill();
                let _ = child.wait();
            });
            ready.recv().expect("the server process starts");
            for _ in 0..200 {
                if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return Server { url: format!("http://127.0.0.1:{port}"), stop: Some(stop), thread: Some(thread) };
                }
                if thread.is_finished() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            drop(stop);
            let _ = thread.join();
        }
        panic!(
            "Vaultwarden did not start: {}",
            std::fs::read_to_string(data.join("vaultwarden.log")).unwrap_or_default()
        );
    }

    pub fn stop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn random_bytes(count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut bytes).unwrap();
    bytes
}

fn keys_of(bytes: &[u8]) -> locked::Keys {
    let mut locked = locked::Vec::new();
    locked.extend(bytes.iter().copied());
    locked::Keys::new(locked)
}

pub fn encrypt(keys: &locked::Keys, text: &str) -> String {
    CipherString::encrypt_symmetric(keys, text.as_bytes()).unwrap().to_string()
}

fn decrypt(keys: &locked::Keys, text: &Option<String>) -> Value {
    text.as_ref()
        .map(|text| String::from_utf8(CipherString::new(text).unwrap().decrypt_symmetric(keys, None).unwrap()).unwrap())
        .into()
}

/// One RSA key for all accounts of a test process: making one takes long.
fn rsa_key() -> &'static rsa::RsaPrivateKey {
    static KEY: OnceLock<rsa::RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap())
}

/// A Bitwarden account on the server, with the keys that its owner's apps have.
#[derive(Clone)]
pub struct Account {
    pub server: String,
    pub email: String,
    pub password: String,
    pub vault_key: Vec<u8>,
    password_hash: String,
    keys: locked::Keys,
    org_keys: HashMap<String, locked::Keys>,
    token: String,
    http: reqwest::Client,
}

impl Account {
    pub async fn register(server: &str) -> Account {
        Self::register_with(server, Kdf::Pbkdf2).await
    }

    pub async fn register_with(server: &str, kdf: Kdf) -> Account {
        use rsa::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};

        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let email = format!("person-{}-{}@example.com", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let password = format!("master password {}", rbw::base64::encode(random_bytes(9)));
        let locked_password = {
            let mut bytes = locked::Vec::new();
            bytes.extend(password.bytes());
            locked::Password::new(bytes)
        };
        let (kdf_type, iterations, memory, parallelism) = kdf.settings();
        let identity = {
            let (email, password) = (email.clone(), locked_password.clone());
            tokio::task::spawn_blocking(move || {
                Identity::new(&email, &password, kdf_type, iterations, memory, parallelism).unwrap()
            })
            .await
            .unwrap()
        };
        let vault_key = random_bytes(64);
        let keys = keys_of(&vault_key);
        let private_key = tokio::task::spawn_blocking(rsa_key).await.unwrap();
        let private_der = private_key.to_pkcs8_der().unwrap();
        let public_der = rsa::RsaPublicKey::from(private_key).to_public_key_der().unwrap();
        let body = json!({
            "email": email,
            "name": "Test Person",
            "masterPasswordHash": rbw::base64::encode(identity.master_password_hash.hash()),
            "key": CipherString::encrypt_symmetric(&identity.keys, &vault_key).unwrap().to_string(),
            "kdf": kdf_type as u8,
            "kdfIterations": iterations,
            "kdfMemory": memory,
            "kdfParallelism": parallelism,
            "keys": {
                "encryptedPrivateKey": CipherString::encrypt_symmetric(&keys, private_der.as_bytes()).unwrap().to_string(),
                "publicKey": rbw::base64::encode(public_der.as_bytes()),
            },
        });
        let http = reqwest::Client::new();
        let response = http.post(format!("{server}/identity/accounts/register")).json(&body).send().await.unwrap();
        let status = response.status();
        assert!(status.is_success(), "the server registers the account: {status} {}", response.text().await.unwrap());

        let client = rbw::api::Client::new(&format!("{server}/api"), &format!("{server}/identity"), server, None);
        let device = uuid::Uuid::new_v4().to_string();
        let (token, _, _) =
            client.login(&email, None, &device, &identity.master_password_hash, None, None).await.expect("login");
        let password_hash = rbw::base64::encode(identity.master_password_hash.hash());
        Account {
            server: server.to_owned(),
            email,
            password,
            vault_key,
            password_hash,
            keys,
            org_keys: HashMap::new(),
            token,
            http,
        }
    }

    async fn request(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Value {
        let mut request = self.http.request(method, format!("{}/api{path}", self.server)).bearer_auth(&self.token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }

    /// Saves an item as a Bitwarden app does, and returns its ID.
    pub async fn add_item(&self, item: Value) -> String {
        let saved = self.request(reqwest::Method::POST, "/ciphers", Some(&item)).await;
        saved["id"].as_str().unwrap().to_owned()
    }

    pub async fn add_login(&self, name: &str, user: &str, password: &str, website: &str) -> String {
        self.add_item(self.login_item(&self.keys, name, user, password, website)).await
    }

    fn login_item(&self, keys: &locked::Keys, name: &str, user: &str, password: &str, website: &str) -> Value {
        json!({ "type": 1, "name": encrypt(keys, name), "notes": null, "login": {
            "username": encrypt(keys, user), "password": encrypt(keys, password), "totp": null,
            "uris": [{ "uri": encrypt(keys, website), "match": null }] } })
    }

    /// The items of `sample_vault` in the broker's old tests: three logins, a card, an identity.
    pub async fn seed(&self) {
        let enc = |text: &str| encrypt(&self.keys, text);
        self.add_login("GitHub", "hedi", "github-password", "https://github.com").await;
        let mut mail = self.login_item(&self.keys, "Mail", "hedi", "mail-password", "https://mail.example");
        mail["login"]["totp"] = enc(super::MAIL_TOTP).into();
        self.add_item(mail).await;
        self.add_login("Bank", "hedi@example.com", "bank-password", "https://mybank.com").await;
        self.add_item(json!({ "type": 3, "name": enc("Visa"), "card": {
            "cardholderName": enc("Hedi"), "brand": enc("Visa"), "number": enc("4111 1111 1111 4242"),
            "expMonth": enc("12"), "expYear": enc("2030"), "code": enc("123") } }))
            .await;
        self.add_item(json!({ "type": 4, "name": enc("Me"), "identity": {
            "title": enc("Mr"), "firstName": enc("Hedi"), "middleName": null, "lastName": enc("Test"),
            "email": enc("hedi@example.com"), "phone": enc("555"), "address1": enc("1 Main St"),
            "address2": null, "address3": null, "city": enc("Town"), "state": enc("CA"),
            "postalCode": enc("90000"), "country": enc("US"), "username": enc("hedi"),
            "ssn": enc("000-00-0000"), "passportNumber": enc("P123"), "licenseNumber": enc("L123") } }))
            .await;
    }

    /// Items with "master password re-prompt" on: a login with a one-time code for
    /// `safe.example`, the card "Amex", and the identity "Private".
    pub async fn add_reprompt_items(&self) {
        let enc = |text: &str| encrypt(&self.keys, text);
        let mut login = self.login_item(&self.keys, "Safe", "hedi", "safe-password", "https://safe.example");
        login["login"]["totp"] = enc(super::MAIL_TOTP).into();
        login["reprompt"] = 1.into();
        self.add_item(login).await;
        self.add_item(json!({ "type": 3, "name": enc("Amex"), "reprompt": 1, "card": {
            "cardholderName": enc("Hedi"), "brand": enc("Amex"), "number": enc("3782 822463 10005"),
            "expMonth": enc("1"), "expYear": enc("2031"), "code": enc("9876") } }))
            .await;
        self.add_item(json!({ "type": 4, "name": enc("Private"), "reprompt": 1, "identity": {
            "firstName": enc("Hidden"), "lastName": enc("Person"), "email": enc("hidden@example.com") } }))
            .await;
    }

    /// Saves a login with a key of its own, as recent Bitwarden apps do.
    pub async fn add_login_with_own_key(&self, name: &str, user: &str, password: &str, website: &str) -> String {
        let item_key = random_bytes(64);
        let own = keys_of(&item_key);
        let mut item = self.login_item(&own, name, user, password, website);
        item["key"] = CipherString::encrypt_symmetric(&self.keys, &item_key).unwrap().to_string().into();
        self.add_item(item).await
    }

    /// Makes an organization and saves a login in it, encrypted with the organization's key.
    pub async fn add_organization_login(&mut self, name: &str, user: &str, password: &str, website: &str) -> String {
        let org_key = random_bytes(64);
        let public = rsa::RsaPublicKey::from(rsa_key());
        let shared = public.encrypt(&mut rsa::rand_core::OsRng, rsa::Oaep::new::<sha1::Sha1>(), &org_key).unwrap();
        let org_keys = keys_of(&org_key);
        let organization = self
            .request(
                reqwest::Method::POST,
                "/organizations",
                Some(&json!({ "name": "Family", "billingEmail": self.email, "planType": 0,
                    "collectionName": encrypt(&org_keys, "Shared"),
                    "key": format!("4.{}", rbw::base64::encode(shared)) })),
            )
            .await;
        let org_id = organization["id"].as_str().unwrap().to_owned();
        let collections =
            self.request(reqwest::Method::GET, &format!("/organizations/{org_id}/collections"), None).await;
        let collection = collections["data"][0]["id"].clone();
        let mut item = self.login_item(&org_keys, name, user, password, website);
        item["organizationId"] = org_id.clone().into();
        let saved = self
            .request(
                reqwest::Method::POST,
                "/ciphers/create",
                Some(&json!({ "cipher": item, "collectionIds": [collection] })),
            )
            .await;
        self.org_keys.insert(org_id, org_keys);
        saved["id"].as_str().unwrap().to_owned()
    }

    /// Turns on two-step login with an authenticator app that has this base32 secret.
    pub async fn enable_authenticator(&self, secret: &str) {
        let totp = totp_rs::TOTP::new_unchecked(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            totp_rs::Secret::Encoded(secret.into()).to_bytes().unwrap(),
        );
        // The code of the last period: the server does not take a code again, so the code of
        // this period stays free for the login.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let body = json!({ "key": secret, "token": totp.generate(now - 30), "masterPasswordHash": self.password_hash });
        self.request(reqwest::Method::POST, "/two-factor/authenticator", Some(&body)).await;
    }

    /// Changes a login's password on the server, as the person does in another Bitwarden app.
    pub async fn change_password(&self, id: &str, password: &str) {
        let mut item = self.request(reqwest::Method::GET, &format!("/ciphers/{id}"), None).await;
        item["login"]["password"] = encrypt(&self.keys, password).into();
        self.request(reqwest::Method::PUT, &format!("/ciphers/{id}"), Some(&item)).await;
    }

    pub async fn set_totp(&self, id: &str, totp: &str) {
        let mut item = self.request(reqwest::Method::GET, &format!("/ciphers/{id}"), None).await;
        item["login"]["totp"] = encrypt(&self.keys, totp).into();
        self.request(reqwest::Method::PUT, &format!("/ciphers/{id}"), Some(&item)).await;
    }

    pub async fn set_notes(&self, id: &str, notes: &str) {
        let mut item = self.request(reqwest::Method::GET, &format!("/ciphers/{id}"), None).await;
        item["notes"] = encrypt(&self.keys, notes).into();
        self.request(reqwest::Method::PUT, &format!("/ciphers/{id}"), Some(&item)).await;
    }

    /// All items on the server, decrypted, from a new sync. Each has `id`, `name`, `type`,
    /// `notes`, `data` and `history`.
    pub async fn items(&self) -> Vec<Value> {
        let client =
            rbw::api::Client::new(&format!("{}/api", self.server), &format!("{}/identity", self.server), "", None);
        let (_, _, _, entries) = client.sync(&self.token).await.expect("sync");
        entries
            .iter()
            .map(|entry| {
                let base = entry.org_id.as_ref().map_or(&self.keys, |org| &self.org_keys[org]);
                let own = entry.key.as_ref().map(|key| {
                    locked::Keys::new(CipherString::new(key).unwrap().decrypt_locked_symmetric(base).unwrap())
                });
                let keys = own.as_ref().unwrap_or(base);
                let d = |text: &Option<String>| decrypt(keys, text);
                let (kind, data) = match &entry.data {
                    EntryData::Login { username, password, totp, uris } => (
                        "Login",
                        json!({ "username": d(username), "password": d(password), "totp": d(totp),
                            "uris": uris.iter().map(|uri| json!({ "uri": d(&Some(uri.uri.clone())),
                                "match_type": uri.match_type.map(|m| m as u8) })).collect::<Vec<_>>() }),
                    ),
                    EntryData::Card { number, .. } => ("Card", json!({ "number": d(number) })),
                    EntryData::Identity { first_name, .. } => ("Identity", json!({ "first_name": d(first_name) })),
                    _ => ("Other", json!({})),
                };
                let history: Vec<Value> = entry.history.iter().map(|old| d(&Some(old.password.clone()))).collect();
                json!({ "id": entry.id, "name": d(&Some(entry.name.clone())), "type": kind,
                    "notes": d(&entry.notes), "data": data, "history": history })
            })
            .collect()
    }

    pub async fn item(&self, name: &str) -> Value {
        let items = self.items().await;
        let mut found = items.into_iter().filter(|item| item["name"] == name);
        let item = found.next().unwrap_or_else(|| panic!("the server has an item {name:?}"));
        assert!(found.next().is_none(), "the server has one item {name:?}");
        item
    }
}
