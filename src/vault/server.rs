//! The Bitwarden server. Login, sync and new items go through rbw's API client. A password
//! change is a direct request: rbw's `edit` sends a fixed list of fields, so it drops an item's
//! own key, its passkeys and other fields that it does not know.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{Map, Value};
use url::Url;

pub const DEFAULT_SERVER: &str = "https://vault.bitwarden.com";
const TIMEOUT: Duration = Duration::from_secs(30);
/// The values that rbw 1.15.0 sends (`src/api.rs`, `reqwest_client` and `sync`), so that the
/// requests that the broker makes itself and the requests that rbw makes look like one client
/// to the server. rbw keeps them private. rbw sends its own version on most requests and
/// `2024.12.0` on `/sync`, because with an older version Vaultwarden leaves out some items.
/// The broker's own requests read and write whole items, as `/sync` does, so they send the
/// version of `/sync`.
const CLIENT_NAME: &str = "cli";
const CLIENT_VERSION: &str = "2024.12.0";
const DEVICE_TYPE: &str = "8";
/// The name that rbw gives, so the device list of the account shows one kind of client.
const DEVICE_NAME: &str = "rbw";
pub const RBW_VERSION: &str = "1.15.0";

/// Reads a server URL as the person types it. Plain `http` is accepted only for this machine:
/// to any other host it would send the login without encryption.
pub fn normalize(raw: &str) -> Result<String, String> {
    let raw = raw.trim().trim_end_matches('/');
    let url = Url::parse(raw).map_err(|_| format!("'{raw}' is not a URL. Use https://your.server."))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err("The server URL must start with https://.".into()),
    }
    if url.host_str().is_none() || url.query().is_some() || url.fragment().is_some() {
        return Err(format!("'{raw}' is not a server URL. Use https://your.server."));
    }
    Ok(raw.to_owned())
}

/// The addresses of one server. Bitwarden's own cloud has a host for each part; a self-hosted
/// server has paths.
#[derive(Clone)]
pub struct Server {
    api: String,
    identity: String,
    ui: String,
}

impl Server {
    pub fn new(server: &str) -> Self {
        let cloud = |region: &str| Server {
            api: format!("https://api.bitwarden.{region}"),
            identity: format!("https://identity.bitwarden.{region}"),
            ui: format!("https://vault.bitwarden.{region}"),
        };
        let host = Url::parse(server).ok().and_then(|url| url.host_str().map(str::to_owned));
        match host.as_deref() {
            Some("vault.bitwarden.com" | "bitwarden.com") => cloud("com"),
            Some("vault.bitwarden.eu" | "bitwarden.eu") => cloud("eu"),
            _ => Server { api: format!("{server}/api"), identity: format!("{server}/identity"), ui: server.to_owned() },
        }
    }

    /// A new access token for the refresh token. `Unauthorized` means that the server refused
    /// the refresh token: it expired, or the person removed this device's login.
    pub async fn refresh(&self, http: &reqwest::Client, refresh_token: &str) -> Result<String, RequestError> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", CLIENT_NAME)
            .append_pair("refresh_token", refresh_token)
            .finish();
        let response = headers(http.post(format!("{}/connect/token", self.identity)))
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(|e| RequestError::Failed(format!("The server did not answer: {e}")))?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => return Err(RequestError::Unauthorized),
            status => return Err(RequestError::Failed(format!("The server did not renew the login ({status})."))),
        }
        let answer: Value = response
            .json()
            .await
            .map_err(|_| RequestError::Failed("The server sent a login that is not JSON.".into()))?;
        answer["access_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| RequestError::Failed("The server sent no access token.".into()))
    }

    /// Logs in with the hash of the master password. This is the broker's own request, not
    /// rbw's: rbw does not know the code that Bitwarden's cloud sends by email to check a new
    /// device, and it gives no text for an answer that it does not know.
    pub async fn login(&self, http: &reqwest::Client, login: &Login<'_>) -> Result<Tokens, LoginRefusal> {
        // In a block: the form writer cannot stay alive while the request waits.
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "password")
                .append_pair("scope", "api offline_access")
                .append_pair("client_id", CLIENT_NAME)
                .append_pair("deviceType", DEVICE_TYPE)
                .append_pair("deviceIdentifier", login.device_id)
                .append_pair("deviceName", DEVICE_NAME)
                .append_pair("username", login.email)
                .append_pair("password", &rbw::base64::encode(login.password_hash));
            if let Some((provider, code)) = login.two_factor {
                form.append_pair("twoFactorProvider", &provider.to_string()).append_pair("twoFactorToken", code);
            }
            if let Some(code) = login.new_device_code {
                form.append_pair("newDeviceOtp", code);
            }
            form.finish()
        };
        let response = headers(http.post(format!("{}/connect/token", self.identity)))
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("auth-email", rbw::base64::encode_url_safe_no_pad(login.email))
            .body(body)
            .send()
            .await
            .map_err(|e| LoginRefusal::Other(format!("The server did not answer: {e}")))?;
        let status = response.status();
        let answer: Value = response
            .json()
            .await
            .map_err(|_| LoginRefusal::Other(format!("The server answered HTTP {} without JSON.", status.as_u16())))?;
        if status == StatusCode::OK {
            let text = |name: &str| answer[name].as_str().map(str::to_owned);
            return match (text("access_token"), text("refresh_token"), text("Key").or(text("key"))) {
                (Some(access_token), Some(refresh_token), Some(protected_key)) => {
                    Ok(Tokens { access_token, refresh_token, protected_key })
                }
                _ => Err(LoginRefusal::Other("The server sent a login without its tokens or its key.".into())),
            };
        }
        Err(refusal(&answer, status.as_u16()))
    }

    pub fn client(&self) -> rbw::api::Client {
        rbw::api::Client::new(&self.api, &self.identity, &self.ui, None)
    }

    fn cipher_url(&self, id: &str) -> Result<Url, RequestError> {
        let mut url = Url::parse(&self.api).map_err(|_| RequestError::Failed("The server URL is not valid.".into()))?;
        url.path_segments_mut()
            .map_err(|_| RequestError::Failed("The server URL is not valid.".into()))?
            .extend(["ciphers", id]);
        Ok(url)
    }

    pub async fn get_cipher(&self, http: &reqwest::Client, token: &str, id: &str) -> Result<Value, RequestError> {
        let response = send(http.get(self.cipher_url(id)?), token).await?;
        response.json().await.map_err(|_| RequestError::Failed("The server sent an item that is not JSON.".into()))
    }

    pub async fn put_cipher(
        &self,
        http: &reqwest::Client,
        token: &str,
        id: &str,
        cipher: &Value,
    ) -> Result<(), RequestError> {
        send(http.put(self.cipher_url(id)?).json(cipher), token).await.map(drop)
    }
}

pub enum RequestError {
    /// The access token expired.
    Unauthorized,
    Failed(String),
}

/// The HTTP client for the broker's own requests, with the user agent of rbw's client.
pub struct Login<'a> {
    pub email: &'a str,
    pub device_id: &'a str,
    pub password_hash: &'a [u8],
    /// The provider number and the code of a two-step login.
    pub two_factor: Option<(u32, &'a str)>,
    /// The code that the server sent by email to check a new device.
    pub new_device_code: Option<&'a str>,
}

pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    /// The vault key, encrypted with a key that the master password gives.
    pub protected_key: String,
}

pub enum LoginRefusal {
    /// The text is the server's.
    WrongPassword(String),
    /// The numbers of the two-step login providers that the account has, and the token that
    /// asks the server to send the code by email.
    TwoFactor {
        providers: Vec<u32>,
        email_token: Option<String>,
    },
    /// The server does not know this device and sent a code by email.
    NewDeviceCode,
    WrongNewDeviceCode,
    /// The server wants the device registered with the person's API key.
    Registration,
    /// A refusal that the broker does not know, in the server's words.
    Other(String),
}

/// Reads a refused login. The servers use these texts to steer their clients: Bitwarden's
/// server source says so, and that they must not change.
fn refusal(answer: &Value, status: u16) -> LoginRefusal {
    let text = |name: &str| answer[name].as_str().unwrap_or_default();
    let message =
        answer["ErrorModel"]["Message"].as_str().or(answer["errorModel"]["message"].as_str()).unwrap_or_default();
    let providers = answer["TwoFactorProviders"].as_array().or(answer["twoFactorProviders"].as_array());
    match (text("error"), text("error_description")) {
        ("invalid_grant", "invalid_username_or_password") => LoginRefusal::WrongPassword(message.to_owned()),
        ("invalid_grant", "Captcha required.") => LoginRefusal::Registration,
        ("device_error", "New device verification required") => LoginRefusal::NewDeviceCode,
        ("device_error", "Invalid New Device OTP") => LoginRefusal::WrongNewDeviceCode,
        (_, _) if providers.is_some() => LoginRefusal::TwoFactor {
            // The servers send the numbers as numbers or as text.
            providers: providers
                .into_iter()
                .flatten()
                .filter_map(|provider| provider.as_u64().or_else(|| provider.as_str()?.parse().ok()))
                .map(|provider| provider as u32)
                .collect(),
            email_token: answer["SsoEmail2faSessionToken"]
                .as_str()
                .or(answer["ssoEmail2faSessionToken"].as_str())
                .map(str::to_owned),
        },
        // Vaultwarden sends no error name for a wrong password or a wrong code.
        ("", "") if message.starts_with("Username or password is incorrect") => {
            LoginRefusal::WrongPassword(message.to_owned())
        }
        _ => LoginRefusal::Other(match refusal_text(answer) {
            Some(said) => format!("The server refused the login (HTTP {status}). It said: {said}"),
            None => format!("The server refused the login (HTTP {status}), and gave no reason."),
        }),
    }
}

/// The parts of a refused login that say why, in the server's words. Only these parts: the
/// answer can also hold tokens for a two-step login.
fn refusal_text(answer: &Value) -> Option<String> {
    let parts: Vec<&str> = [
        answer["error"].as_str(),
        answer["error_description"].as_str(),
        answer["ErrorModel"]["Message"].as_str().or(answer["errorModel"]["message"].as_str()),
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.is_empty())
    .collect();
    let text: String = parts.join(" / ").chars().filter(|c| !c.is_control()).take(300).collect();
    (!text.is_empty()).then_some(text)
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder().user_agent(format!("rbw/{RBW_VERSION}")).build().expect("HTTP client")
}

fn headers(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    request
        .header("Bitwarden-Client-Name", CLIENT_NAME)
        .header("Bitwarden-Client-Version", CLIENT_VERSION)
        .header("Device-Type", DEVICE_TYPE)
        .timeout(TIMEOUT)
}

async fn send(request: reqwest::RequestBuilder, token: &str) -> Result<reqwest::Response, RequestError> {
    let response = headers(request.bearer_auth(token))
        .send()
        .await
        .map_err(|e| RequestError::Failed(format!("The server did not answer: {e}")))?;
    match response.status() {
        StatusCode::OK => Ok(response),
        StatusCode::UNAUTHORIZED => Err(RequestError::Unauthorized),
        status => {
            let body: Value = response.json().await.unwrap_or_default();
            let message = body["message"].as_str().or(body["errorModel"]["message"].as_str()).unwrap_or("no reason");
            Err(RequestError::Failed(format!("The server refused the change ({status}): {message}")))
        }
    }
}

/// The fields of an item that the servers accept in a change. The other fields of a read item
/// (attachments, permissions, dates) have other formats or are the server's own, and the
/// servers keep them when a change does not send them.
const EDITABLE: &[&str] = &[
    "type",
    "folderId",
    "organizationId",
    "key",
    "name",
    "notes",
    "fields",
    "login",
    "card",
    "identity",
    "secureNote",
    "sshKey",
    "favorite",
    "reprompt",
    "passwordHistory",
];

/// The change request for a read item: all of its fields as they are, and the revision date
/// that the item had, so that the server refuses the change if the item changed since.
pub fn edit_request(cipher: &Value) -> Value {
    let mut request: Map<String, Value> =
        EDITABLE.iter().filter_map(|field| Some(((*field).to_owned(), cipher.get(*field)?.clone()))).collect();
    request.insert("lastKnownRevisionDate".into(), cipher["revisionDate"].clone());
    Value::Object(request)
}

#[cfg(test)]
mod tests {
    use super::{RBW_VERSION, Server, normalize};

    #[test]
    fn the_copied_rbw_version_is_the_version_that_the_broker_uses() {
        let manifest = include_str!("../../Cargo.toml");
        assert!(manifest.contains(&format!("rbw = {{ version = \"={RBW_VERSION}\"")), "update RBW_VERSION");
    }

    #[test]
    fn a_server_url_needs_https_except_on_this_machine() {
        assert_eq!(normalize(" https://vault.example/ ").as_deref(), Ok("https://vault.example"));
        assert_eq!(normalize("http://127.0.0.1:8000").as_deref(), Ok("http://127.0.0.1:8000"));
        assert_eq!(normalize("https://example.com/vault").as_deref(), Ok("https://example.com/vault"));
        for bad in ["http://vault.example", "vault.example", "ftp://vault.example", "https://x.example/?a=b"] {
            assert!(normalize(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bitwarden_cloud_has_a_host_for_each_part() {
        let cloud = Server::new("https://vault.bitwarden.com");
        assert_eq!(
            (cloud.api.as_str(), cloud.identity.as_str()),
            ("https://api.bitwarden.com", "https://identity.bitwarden.com")
        );
        let eu = Server::new("https://vault.bitwarden.eu");
        assert_eq!(eu.api, "https://api.bitwarden.eu");
        let own = Server::new("https://vault.example/bw");
        assert_eq!(
            (own.api.as_str(), own.identity.as_str()),
            ("https://vault.example/bw/api", "https://vault.example/bw/identity")
        );
    }
}
