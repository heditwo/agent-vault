//! The desktop builds on GitHub releases. CI publishes one release for each build of the app,
//! with the commit time and the commit at the end of its tag
//! (`desktop-v0.3.0-<Unix seconds>-<commit>`), and the assets `agent-vault.exe` and
//! `agent-vault.exe.sha256`. The repository is private, so the broker
//! reads it with the person's token and serves the newest build to the paired apps (see
//! `devices::updates`). The apps need no token.
//!
//! What the broker trusts: the release holds what CI built from `main`, and the broker serves
//! it when it matches the release's own `.sha256`. No person approves a new build. The broker
//! replaces the served build only with a later commit time, so a release that is marked as the
//! newest by mistake cannot put an older build on the paired apps.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use reqwest::{StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::{app::App, devices::updates, log};

/// A build is approximately 16 MB. The limit leaves room for growth, and stops a download that
/// does not end.
const MAX_BUILD_BYTES: u64 = 200 * 1024 * 1024;
const MAX_HASH_BYTES: u64 = 1024;
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Longer than the client's own limit, which fits small API answers.
const DOWNLOAD_TIME: Duration = Duration::from_secs(600);
const BUILD: &str = "agent-vault.exe";
const HASH: &str = "agent-vault.exe.sha256";
const API_VERSION: &str = "2022-11-28";

pub enum Checked {
    NoToken,
    UpToDate {
        commit: String,
        release: String,
    },
    Fetched {
        commit: String,
        release: String,
    },
    /// The newest release is not later than the served build, which stays.
    Older {
        commit: String,
        release: String,
    },
}

pub struct GitHub {
    http: reqwest::Client,
    api: String,
    repo: String,
    token_file: PathBuf,
    /// One check at a time: the timer and `agent-vault desktop-update` can start one together.
    busy: tokio::sync::Mutex<()>,
}

fn read_token(file: &Path) -> Option<String> {
    std::fs::read_to_string(file).ok().map(|token| token.trim().to_owned()).filter(|token| !token.is_empty())
}

/// Only desktop builds may reach paired PCs, even if a broker release is marked as latest.
fn time_and_commit(tag: &str) -> Option<(u64, &str)> {
    let mut parts = tag.strip_prefix("desktop-v")?.rsplitn(3, '-');
    let (commit, time) = (parts.next()?, parts.next()?);
    if parts.next()?.is_empty() {
        return None;
    }
    let is_commit = commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let time = time.bytes().all(|b| b.is_ascii_digit()).then(|| time.parse().ok()).flatten()?;
    is_commit.then_some((time, commit))
}

/// The first word of a `sha256sum` line, as lowercase hexadecimal.
fn expected_hash(text: &str) -> Option<String> {
    let hash = text.split_whitespace().next()?.to_ascii_lowercase();
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn request(http: &reqwest::Client, url: &str, token: &str, accept: &str) -> reqwest::RequestBuilder {
    http.get(url).bearer_auth(token).header(header::ACCEPT, accept).header("X-GitHub-Api-Version", API_VERSION)
}

/// What the person must select on GitHub. Releases and their assets need Contents: Read-only.
pub fn token_hint(repo: &str) -> String {
    format!(
        "Make a fine-grained token at https://github.com/settings/personal-access-tokens/new\n  Repository access: only {repo}\n  Permissions: Contents: Read-only (Metadata: Read-only is added by itself)"
    )
}

/// Checks that GitHub shows the releases of `repo` to this token. A private repository answers
/// 404 to a token without access, so 404 is a refusal too.
pub async fn check_token(http: &reqwest::Client, api: &str, repo: &str, token: &str) -> Result<(), String> {
    let url = format!("{api}/repos/{repo}/releases?per_page=1");
    let response = request(http, &url, token, "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Cannot reach GitHub: {}", e.without_url()))?;
    match response.status() {
        StatusCode::OK => Ok(()),
        status => Err(format!(
            "GitHub refused the token for the releases of {repo} (HTTP {}). Check the repository access and the permission.\n{}",
            status.as_u16(),
            token_hint(repo)
        )),
    }
}

impl GitHub {
    pub fn new(http: reqwest::Client, api: String, repo: String, token_file: PathBuf) -> Self {
        GitHub { http, api, repo, token_file, busy: tokio::sync::Mutex::new(()) }
    }

    /// Reads the file each time, so a token that `agent-vault github-token` saved works at the
    /// next check without a restart.
    pub fn has_token(&self) -> bool {
        read_token(&self.token_file).is_some()
    }

    async fn get(&self, url: &str, token: &str, accept: &str) -> Result<reqwest::Response, String> {
        let response = request(&self.http, url, token, accept)
            .timeout(DOWNLOAD_TIME)
            .send()
            .await
            .map_err(|e| format!("GitHub: {}", e.without_url()))?;
        match response.status() {
            StatusCode::OK => Ok(response),
            status => Err(format!("GitHub answered HTTP {} for {url}", status.as_u16())),
        }
    }

    /// Downloads one asset of the release. GitHub sends a redirect to its storage, and the
    /// client removes the token before it follows a redirect to another host.
    async fn download(&self, asset: &Value, token: &str, limit: u64) -> Result<Vec<u8>, String> {
        let name = asset["name"].as_str().unwrap_or_default();
        let size = asset["size"].as_u64().unwrap_or(u64::MAX);
        if size > limit {
            return Err(format!("{name} is {size} bytes, more than the limit of {limit}"));
        }
        // The token goes only to the API that the broker was given.
        let url = asset["url"].as_str().filter(|url| url.starts_with(&format!("{}/", self.api)));
        let url = url.ok_or_else(|| format!("{name} has no download address on {}", self.api))?;
        let mut response = self.get(url, token, "application/octet-stream").await?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| format!("GitHub: {}", e.without_url()))? {
            bytes.extend_from_slice(&chunk);
            if bytes.len() as u64 > limit {
                return Err(format!("{name} is more than the limit of {limit} bytes"));
            }
        }
        Ok(bytes)
    }

    /// Gets the newest release, and stores its build when its commit time is later than the
    /// served build's. A served build without a time is older than each release. The served
    /// build changes only after the hash check, so a failure keeps the earlier one.
    pub async fn check(&self, data_dir: &Path) -> Result<Checked, String> {
        let _busy = self.busy.lock().await;
        let Some(token) = read_token(&self.token_file) else {
            return Ok(Checked::NoToken);
        };
        let url = format!("{}/repos/{}/releases/latest", self.api, self.repo);
        let release: Value = self
            .get(&url, &token, "application/vnd.github+json")
            .await?
            .json()
            .await
            .map_err(|e| format!("GitHub: {}", e.without_url()))?;
        let tag = release["tag_name"].as_str().unwrap_or_default().to_owned();
        let (time, commit) = time_and_commit(&tag).ok_or_else(|| {
            format!("The newest release '{tag}' has no valid desktop tag (desktop-v<version>-<time>-<commit>). The broker keeps the served build.")
        })?;
        match updates::time(data_dir) {
            Some(_) if updates::commit(data_dir).as_deref() == Some(commit) => {
                return Ok(Checked::UpToDate { commit: commit.to_owned(), release: tag });
            }
            Some(served) if time <= served => {
                return Ok(Checked::Older { commit: commit.to_owned(), release: tag });
            }
            _ => {}
        }
        let assets = release["assets"].as_array().cloned().unwrap_or_default();
        let asset = |name: &str| {
            assets
                .iter()
                .find(|asset| asset["name"] == name)
                .ok_or_else(|| format!("The release '{tag}' has no {name}"))
        };
        let (build_asset, hash_asset) = (asset(BUILD)?, asset(HASH)?);
        let hash_text = self.download(hash_asset, &token, MAX_HASH_BYTES).await?;
        let expected = expected_hash(&String::from_utf8_lossy(&hash_text))
            .ok_or_else(|| format!("The {HASH} of '{tag}' holds no SHA-256"))?;
        let build = self.download(build_asset, &token, MAX_BUILD_BYTES).await?;
        let actual = hex(&Sha256::digest(&build));
        if actual != expected {
            return Err(format!("The {BUILD} of '{tag}' has SHA-256 {actual}, but its {HASH} says {expected}"));
        }
        updates::store(data_dir, commit, time, &actual, &build).map_err(|e| format!("Cannot store the build: {e}"))?;
        Ok(Checked::Fetched { commit: commit.to_owned(), release: tag })
    }
}

/// Logs one line for a new build or a failure, and tells the paired apps about a new build.
pub async fn check_and_log(app: &App) -> Result<Checked, String> {
    let checked = app.github.check(&app.config.data_dir).await;
    match &checked {
        Ok(Checked::Fetched { commit, release }) => {
            log::event(json!({ "event": "desktop_update", "commit": commit, "release": release }));
            app.devices.announce();
        }
        Ok(Checked::Older { commit, release }) => log::event(json!({
            "event": "desktop_update_refused",
            "commit": commit,
            "release": release,
            "error": "The newest release is not later than the served build.",
        })),
        Err(error) => log::event(json!({ "event": "desktop_update_failed", "error": error })),
        Ok(Checked::NoToken | Checked::UpToDate { .. }) => {}
    }
    checked
}

/// Checks at start and then every 6 hours. Without a token it does nothing: the broker logged
/// that at start.
pub async fn check_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(CHECK_EVERY);
    loop {
        tick.tick().await;
        let _ = check_and_log(&app).await;
    }
}

#[cfg(test)]
mod tests {
    use super::time_and_commit;

    #[test]
    fn only_desktop_releases_reach_paired_pcs() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let suffix = format!("v1.2.3-1234-{sha}");
        assert_eq!(time_and_commit(&format!("desktop-{suffix}")), Some((1234, sha)));
        for other in ["broker", "macos", "linux", "windows"] {
            assert_eq!(time_and_commit(&format!("{other}-{suffix}")), None);
        }
    }
}
