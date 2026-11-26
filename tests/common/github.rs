//! GitHub's releases API for a private repository, as the broker sees it: every call needs the
//! token, and an asset download goes through a redirect to storage on another host, which
//! refuses a request that still carries the token.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    extract::{Path as UrlPath, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::json;

/// The token that the fake GitHub accepts.
pub const GITHUB_TOKEN: &str = "github_pat_11TESTTOKEN0123456789_abcdefghijklmnopqrstuvwxyz";
const REPO: &str = "heditwo/agent-vault";

pub struct Release {
    pub tag: String,
    pub build: Vec<u8>,
    /// The text of `agent-vault.exe.sha256`.
    pub hash_file: String,
    /// The size that the release gives for the build.
    pub size: u64,
}

pub struct FakeGitHub {
    pub latest: Mutex<Option<Release>>,
    /// Calls to the API, with or without the right token.
    pub api_calls: AtomicUsize,
    /// Assets that storage sent.
    pub downloads: AtomicUsize,
    pub token_reached_storage: AtomicBool,
    pub api: String,
    storage: String,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

impl FakeGitHub {
    /// Publishes a release of `commit` as CI does, and makes it the newest.
    pub fn publish(&self, commit: &str, build: &[u8]) {
        self.publish_with_hash(commit, build, &format!("{}  agent-vault.exe\n", sha256_hex(build)));
    }

    pub fn publish_with_hash(&self, commit: &str, build: &[u8], hash_file: &str) {
        *self.latest.lock().unwrap() = Some(Release {
            tag: format!("desktop-v0.4.0-{commit}"),
            build: build.to_vec(),
            hash_file: hash_file.to_owned(),
            size: build.len() as u64,
        });
    }

    pub fn downloads(&self) -> usize {
        self.downloads.load(Ordering::Relaxed)
    }
}

fn refusal(github: &FakeGitHub, headers: &HeaderMap, owner: &str, repo: &str) -> Option<Response> {
    github.api_calls.fetch_add(1, Ordering::Relaxed);
    let expected = format!("Bearer {GITHUB_TOKEN}");
    if headers.get(header::AUTHORIZATION).is_none_or(|value| value.as_bytes() != expected.as_bytes()) {
        return Some((StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))).into_response());
    }
    (format!("{owner}/{repo}") != REPO).then(|| StatusCode::NOT_FOUND.into_response())
}

async fn latest_release(
    State(github): State<Arc<FakeGitHub>>,
    UrlPath((owner, repo)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Some(refusal) = refusal(&github, &headers, &owner, &repo) {
        return refusal;
    }
    let latest = github.latest.lock().unwrap();
    let Some(release) = latest.as_ref() else {
        return (StatusCode::NOT_FOUND, Json(json!({ "message": "Not Found" }))).into_response();
    };
    let asset = |id: u32, name: &str, size: u64| json!({ "id": id, "name": name, "size": size, "url": format!("{}/repos/{REPO}/releases/assets/{id}", github.api) });
    let assets =
        [asset(1, "agent-vault.exe", release.size), asset(2, "agent-vault.exe.sha256", release.hash_file.len() as u64)];
    Json(json!({ "tag_name": release.tag, "target_commitish": "main", "assets": assets })).into_response()
}

async fn list_releases(
    State(github): State<Arc<FakeGitHub>>,
    UrlPath((owner, repo)): UrlPath<(String, String)>,
    headers: HeaderMap,
) -> Response {
    refusal(&github, &headers, &owner, &repo).unwrap_or_else(|| Json(json!([])).into_response())
}

async fn release_asset(
    State(github): State<Arc<FakeGitHub>>,
    UrlPath((owner, repo, id)): UrlPath<(String, String, u32)>,
    headers: HeaderMap,
) -> Response {
    if let Some(refusal) = refusal(&github, &headers, &owner, &repo) {
        return refusal;
    }
    // Without this header GitHub answers with the asset's JSON, not its bytes.
    if headers.get(header::ACCEPT).is_none_or(|accept| accept != "application/octet-stream") {
        return Json(json!({ "id": id })).into_response();
    }
    (StatusCode::FOUND, [(header::LOCATION, format!("{}/storage/{id}?signature=x", github.storage))]).into_response()
}

async fn storage(State(github): State<Arc<FakeGitHub>>, UrlPath(id): UrlPath<u32>, headers: HeaderMap) -> Response {
    if headers.contains_key(header::AUTHORIZATION) {
        github.token_reached_storage.store(true, Ordering::Relaxed);
        return (StatusCode::BAD_REQUEST, "Only one auth mechanism allowed").into_response();
    }
    let latest = github.latest.lock().unwrap();
    let Some(release) = latest.as_ref() else { return StatusCode::NOT_FOUND.into_response() };
    github.downloads.fetch_add(1, Ordering::Relaxed);
    match id {
        1 => release.build.clone().into_response(),
        _ => release.hash_file.clone().into_response(),
    }
}

pub async fn start() -> Arc<FakeGitHub> {
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let github = Arc::new(FakeGitHub {
        latest: Mutex::default(),
        api_calls: AtomicUsize::new(0),
        downloads: AtomicUsize::new(0),
        token_reached_storage: AtomicBool::new(false),
        api: format!("http://127.0.0.1:{}", api_listener.local_addr().unwrap().port()),
        storage: format!("http://127.0.0.1:{}", storage_listener.local_addr().unwrap().port()),
    });
    let api = Router::new()
        .route("/repos/{owner}/{repo}/releases/latest", get(latest_release))
        .route("/repos/{owner}/{repo}/releases", get(list_releases))
        .route("/repos/{owner}/{repo}/releases/assets/{id}", get(release_asset))
        .with_state(github.clone());
    let storage = Router::new().route("/storage/{id}", get(storage)).with_state(github.clone());
    tokio::spawn(async move { axum::serve(api_listener, api).await.unwrap() });
    tokio::spawn(async move { axum::serve(storage_listener, storage).await.unwrap() });
    github
}
