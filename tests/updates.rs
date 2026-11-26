//! New desktop builds: the broker gets them from the GitHub releases of a private repository
//! with the person's token, and serves them to the paired apps over iroh. These tests run the
//! real broker against a fake GitHub API and speak the real protocol to it.

mod common;

use std::{os::unix::fs::PermissionsExt as _, path::Path, sync::atomic::Ordering};

use agent_vault_protocol::Request;
use common::{
    Broker, Options,
    github::{GITHUB_TOKEN, sha256_hex},
};
use serde_json::{Value, json};

const FIRST: &str = "1111111111111111111111111111111111111111";
const SECOND: &str = "2222222222222222222222222222222222222222";

fn build(seed: u8) -> Vec<u8> {
    (0..2_000_000u32).map(|i| (i % 251) as u8 ^ seed).collect()
}

async fn with_token() -> Broker {
    let broker = Broker::start().await;
    let saved = broker.save_github_token(GITHUB_TOKEN).await;
    assert!(saved.success, "{}", saved.stderr);
    broker
}

async fn desktop_update(broker: &Broker) -> common::Run {
    broker.run(&["desktop-update"], "").await
}

/// Every file under `dir` that holds `secret`.
fn files_with(dir: &Path, secret: &str) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_with(&path, secret));
        } else if std::fs::read(&path).is_ok_and(|bytes| bytes.windows(secret.len()).any(|w| w == secret.as_bytes())) {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_gets_exactly_the_build_of_the_newest_release() {
    let broker = with_token().await;
    let first = build(1);
    broker.github.publish(FIRST, &first);
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let fetched = desktop_update(&broker).await;

    assert!(fetched.success && fetched.stdout.contains("Fetched the desktop build 1111111"), "{}", fetched.stderr);
    let info = desktop.call(Request::UpdateInfo).await.unwrap();
    assert_eq!(info["update"], json!({ "commit": FIRST, "sha256": sha256_hex(&first), "size": first.len() }));
    assert_eq!(desktop.call(Request::Pending { since: 0, wait: 0 }).await.unwrap()["update"], FIRST);
    assert!(desktop.download_build().await.unwrap() == first, "the app gets the bytes of the release");
    assert_eq!(broker.events("desktop_update")[0]["release"], format!("desktop-v0.4.0-{FIRST}"));
    assert!(!broker.github.token_reached_storage.load(Ordering::Relaxed), "the token went past the redirect");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_that_does_not_match_its_hash_is_not_served_and_the_earlier_build_stays() {
    let broker = with_token().await;
    let first = build(1);
    broker.github.publish(FIRST, &first);
    assert!(desktop_update(&broker).await.success);
    let other_hash = format!("{}  agent-vault.exe\n", sha256_hex(b"another build"));
    broker.github.publish_with_hash(SECOND, &build(2), &other_hash);

    let refused = desktop_update(&broker).await;

    assert!(!refused.success && refused.stderr.contains("SHA-256"), "{}", refused.stderr);
    assert_eq!(broker.events("desktop_update_failed").len(), 1, "one log line for the failure");
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    assert_eq!(desktop.call(Request::UpdateInfo).await.unwrap()["update"]["commit"], FIRST);
    assert!(desktop.download_build().await.unwrap() == first, "the earlier build is still served");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_larger_than_the_limit_is_not_downloaded() {
    let broker = with_token().await;
    broker.github.publish(FIRST, &build(1));
    broker.github.latest.lock().unwrap().as_mut().unwrap().size = 300 * 1024 * 1024;

    let refused = desktop_update(&broker).await;

    assert!(!refused.success && refused.stderr.contains("limit"), "{}", refused.stderr);
    assert_eq!(broker.github.downloads(), 1, "only the hash file was downloaded");
    assert!(!broker.dir.join("desktop").join("version.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_build_that_is_served_is_not_downloaded_again_and_a_new_one_comes_at_start() {
    let mut broker = with_token().await;
    broker.github.publish(FIRST, &build(1));
    assert!(desktop_update(&broker).await.success);
    assert_eq!(broker.github.downloads(), 2, "the build and its hash");

    let again = desktop_update(&broker).await;

    assert!(again.success && again.stdout.contains("up to date: 1111111"), "{}", again.stdout);
    assert_eq!(broker.github.downloads(), 2, "nothing was downloaded again");

    broker.github.publish(SECOND, &build(2));
    broker.restart().await;
    let fetched = broker.wait_for_events("desktop_update", 2).await;
    assert_eq!(fetched[1]["commit"], SECOND, "the broker checks at start");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_token_the_broker_starts_serves_nothing_new_and_says_what_to_do() {
    let broker = Broker::start_with_options(Options { default_paths: true, ..Options::default() }).await;
    broker.github.publish(FIRST, &build(1));

    assert_eq!(broker.events("no_github_token").len(), 1);
    let status = broker.run(&["status"], "").await;
    assert!(status.stdout.contains("Run 'agent-vault github-token'"), "{}", status.stdout);
    let refused = desktop_update(&broker).await;
    assert!(!refused.success && refused.stderr.contains("agent-vault github-token"), "{}", refused.stderr);
    assert_eq!(broker.github.api_calls.load(Ordering::Relaxed), 0, "the broker asked GitHub without a token");
    assert!(!broker.dir.join("desktop").exists());
    assert_eq!(broker.health().await["state"], "unlocked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_token_is_refused_and_nothing_is_saved() {
    let broker = Broker::start().await;

    let refused = broker.save_github_token("github_pat_not_the_right_one").await;

    assert!(!refused.success && refused.stderr.contains("HTTP 401"), "{}", refused.stderr);
    assert!(refused.stderr.contains("Contents: Read-only"), "the person is told what to select: {}", refused.stderr);
    assert!(!broker.github_token_file.exists());
    assert!(!broker.save_github_token("two words").await.success);
    assert!(!broker.github_token_file.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_github_token_is_only_in_its_own_private_file() {
    let options = Options { default_paths: true, ..Options::default() };
    let mut broker = Broker::start_with_options(options).await;
    let saved = broker.save_github_token(GITHUB_TOKEN).await;
    assert!(saved.success, "{}", saved.stderr);
    broker.github.publish(FIRST, &build(1));
    let fetched = desktop_update(&broker).await;
    broker.github.publish_with_hash(SECOND, &build(2), "not a hash\n");
    let failed = desktop_update(&broker).await;
    broker.restart().await;
    broker.wait_for_events("desktop_update_failed", 2).await;
    let status = broker.run(&["status"], "").await;

    assert!(fetched.success && !failed.success);
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&broker.github_token_file), 0o600);
    assert_eq!(files_with(&broker.root, GITHUB_TOKEN), vec![broker.github_token_file.clone()]);
    for run in [saved, fetched, failed, status] {
        assert!(!run.stdout.contains(GITHUB_TOKEN) && !run.stderr.contains(GITHUB_TOKEN), "a command showed the token");
    }
    let lines: Vec<Value> =
        broker.read("broker.log").lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
    assert!(lines.iter().any(|line| line["event"] == "desktop_update"), "the log has the fetch");
}
