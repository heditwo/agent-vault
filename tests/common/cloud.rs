//! Bitwarden's own cloud, for the things in which it differs from a server of your own: it lets
//! a device that it does not know log in only after a check. This stands in front of a real
//! Vaultwarden server and passes every other request on to it. The answers are those of
//! Bitwarden's server source (`DeviceValidator.cs`).

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde_json::json;

pub const CLIENT_ID: &str = "user.0f8fad5b-d9cb-469f-a165-70867728950e";
pub const CLIENT_SECRET: &str = "api-key-secret-5QmVN1cXkP2wA7dR";
/// The code that the cloud "sends by email" to check a new device.
pub const EMAIL_CODE: &str = "481516";

/// How the cloud refuses a device that it does not know.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The answer that rbw reads as "register this device".
    RegisterFirst,
    /// New device verification: the cloud sends a code by email, and the login must come again
    /// with that code. This is what bitwarden.com does for an account without two-step login.
    EmailCode,
    /// An answer that no client code knows.
    Unknown,
}

pub struct Cloud {
    pub url: String,
    behind: String,
    refusal: Refusal,
    http: reqwest::Client,
    /// The devices that sent the right API key.
    pub registered: Mutex<HashSet<String>>,
    /// The device ID of each login and registration, in order.
    pub devices_seen: Mutex<Vec<String>>,
    /// How many codes the cloud sent by email.
    pub emails_sent: Mutex<usize>,
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

fn refuse(body: serde_json::Value) -> Response {
    (StatusCode::BAD_REQUEST, axum::Json(body)).into_response()
}

async fn handle(
    State(cloud): State<Arc<Cloud>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if uri.path() == "/identity/connect/token" {
        let fields = form(&body);
        let field = |name: &str| fields.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
        let device = field("deviceIdentifier").unwrap_or_default();
        match field("grant_type").as_deref() {
            Some("client_credentials") => {
                cloud.devices_seen.lock().unwrap().push(device.clone());
                if field("client_id").as_deref() != Some(CLIENT_ID)
                    || field("client_secret").as_deref() != Some(CLIENT_SECRET)
                {
                    return refuse(json!({ "error": "invalid_client" }));
                }
                cloud.registered.lock().unwrap().insert(device);
                return axum::Json(json!({ "access_token": "not-used", "token_type": "Bearer" })).into_response();
            }
            Some("password") => {
                cloud.devices_seen.lock().unwrap().push(device.clone());
                if cloud.refusal == Refusal::EmailCode && !cloud.registered.lock().unwrap().contains(&device) {
                    // The cloud checks the password first: a wrong one never gets a code.
                    let probe = cloud
                        .http
                        .post(format!("{}/identity/connect/token", cloud.behind))
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(body.clone())
                        .send()
                        .await
                        .expect("the server behind the cloud answers");
                    if !probe.status().is_success() {
                        return refuse(json!({
                            "error": "invalid_grant",
                            "error_description": "invalid_username_or_password",
                            "ErrorModel": { "Message": "Username or password is incorrect. Try again." },
                        }));
                    }
                    match field("newDeviceOtp").as_deref() {
                        Some(EMAIL_CODE) => {
                            cloud.registered.lock().unwrap().insert(device.clone());
                        }
                        Some(_) => {
                            return refuse(json!({
                                "error": "device_error",
                                "error_description": "Invalid New Device OTP",
                                "ErrorModel": { "Message": "invalid new device otp" },
                            }));
                        }
                        None => {
                            *cloud.emails_sent.lock().unwrap() += 1;
                            return refuse(json!({
                                "error": "device_error",
                                "error_description": "New device verification required",
                                "ErrorModel": { "Message": "new device verification required" },
                            }));
                        }
                    }
                }
                if !cloud.registered.lock().unwrap().contains(&device) {
                    return refuse(match cloud.refusal {
                        Refusal::RegisterFirst => {
                            json!({ "error": "invalid_grant", "error_description": "Captcha required." })
                        }
                        Refusal::EmailCode => unreachable!("the email code is checked above"),
                        Refusal::Unknown => json!({
                            "error": "policy_error",
                            "error_description": "This organization needs single sign-on",
                            "ErrorModel": { "Message": "Log in with single sign-on." },
                        }),
                    });
                }
            }
            _ => {}
        }
    }
    let url = format!("{}{}", cloud.behind, uri.path_and_query().map_or(uri.path(), |path| path.as_str()));
    let mut request = cloud.http.request(method, url).body(body);
    for (name, value) in &headers {
        if name != "host" && name != "content-length" {
            request = request.header(name, value);
        }
    }
    let answer = request.send().await.expect("the server behind the cloud answers");
    let status = answer.status();
    let content_type = answer.headers().get("content-type").cloned();
    let mut response = (status, answer.bytes().await.unwrap()).into_response();
    if let Some(content_type) = content_type {
        response.headers_mut().insert("content-type", content_type);
    }
    response
}

/// Starts the cloud in front of the server at `behind`.
pub async fn start(behind: &str, refusal: Refusal) -> Arc<Cloud> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cloud = Arc::new(Cloud {
        url: format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port()),
        behind: behind.to_owned(),
        refusal,
        http: reqwest::Client::new(),
        registered: Mutex::default(),
        devices_seen: Mutex::default(),
        emails_sent: Mutex::default(),
    });
    let router = Router::new().fallback(handle).with_state(cloud.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    cloud
}
