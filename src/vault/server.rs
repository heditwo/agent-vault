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

    /// Asks the server why this device cannot log in, and returns its words. The request has no
    /// password: a login with an empty password fails for the same device reasons, and the
    /// answer to it holds no secret.
    pub async fn why_no_device_login(&self, http: &reqwest::Client, email: &str, device_id: &str) -> Option<String> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "password")
            .append_pair("scope", "api offline_access")
            .append_pair("client_id", CLIENT_NAME)
            .append_pair("deviceType", DEVICE_TYPE)
            .append_pair("deviceIdentifier", device_id)
            .append_pair("deviceName", "rbw")
            .append_pair("username", email)
            .append_pair("password", "")
            .finish();
        let response = headers(http.post(format!("{}/connect/token", self.identity)))
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .ok()?;
        let answer: Value = response.json().await.ok()?;
        refusal_text(&answer)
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
