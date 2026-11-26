//! Paired desktops: who may see and answer requests over iroh. These tests run the real broker
//! and speak the real protocol to it.

mod common;

use agent_vault_protocol::Request;
use common::{Broker, Phone};
use serde_json::{Value, json};

const STRANGER_PASSWORD: &str = "stranger-master-password-6c1e";
const MASTER_PASSWORD: &str = "desktop-master-password-93ab";

fn github() -> Value {
    json!({ "url": "https://github.com/login", "reason": "Sign in" })
}

/// Starts a request that stays open on the phone, so a desktop can answer it.
async fn open_request(broker: &Broker) -> tokio::task::JoinHandle<(u16, Value)> {
    broker.hark.set_phone(Phone::Waits);
    let (url, body) = (broker.url("/secret"), github());
    let agent = tokio::spawn(async move {
        let response = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    });
    broker.hark.wait_for_prompts(1).await;
    agent
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_is_not_paired_gets_nothing() {
    let broker = Broker::start().await;
    let agent = open_request(&broker).await;
    let stranger = broker.desktop().await;

    let refusals = [
        stranger.vault_state().await,
        stranger.unlock_vault(STRANGER_PASSWORD).await,
        stranger.call(Request::VaultLock).await,
        stranger.call(Request::Pending { since: 0, wait: 0 }).await,
        stranger.call(Request::History { limit: 10 }).await,
        stranger.call(Request::UpdateInfo).await,
        stranger.call(Request::Approve { id: "anything".into() }).await,
        stranger.call(Request::Deny { id: "anything".into() }).await,
        stranger.call(Request::ApproveStart { id: "anything".into() }).await,
        stranger.call(Request::ApproveFinish { ceremony: "anything".into(), credential: json!({}) }).await,
    ];
    for refusal in refusals {
        assert!(refusal.is_err_and(|error| error.contains("not paired")), "an unpaired device must be refused");
    }
    let log = broker.read("broker.log");
    assert!(!log.contains(STRANGER_PASSWORD), "the broker logged a password");
    assert!(log_events(&broker, "vault_unlock").is_empty(), "the password of an unpaired device reached the vault");
    assert!(log_events(&broker, "vault_lock").is_empty());
    assert!(!broker.rbw_calls().iter().any(|call| call == "lock"), "an unpaired device locked the vault");
    assert!(stranger.pair("a-token-that-nobody-issued-0123456789").await.is_err(), "no ticket, no pairing");
    assert!(stranger.pair("").await.is_err());

    broker.hark.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_approves_and_the_phone_prompt_closes() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    let paired = desktop.pair(&broker.add_ticket("Windows PC")).await.expect("the ticket pairs the device");
    assert_eq!(paired["name"], "Windows PC");
    assert!(!broker.dir.join("device-enroll").exists(), "the ticket is used up");

    let agent = open_request(&broker).await;
    let item = desktop.next_request().await;
    assert_eq!(item.title, "Agent wants a password");
    assert_eq!(item.prompt, "github.com: GitHub (hedi). Reason: Sign in");

    desktop.call(Request::Approve { id: item.id.clone() }).await.expect("the approval is accepted");

    let (status, body) = agent.await.unwrap();
    assert_eq!((status, &body["password"]), (200, &json!("github-password")));
    assert_eq!(broker.hark.last_prompt().status, "cancelled", "the phone no longer shows the prompt");
    let history = broker.history();
    assert_eq!((&history[0]["status"], &history[0]["by"]), (&json!("approved"), &json!("Windows PC")));
    assert!(desktop.call(Request::Approve { id: item.id }).await.is_err(), "a request is answered one time");
    let shown = desktop.call(Request::History { limit: 10 }).await.unwrap();
    assert_eq!(shown["entries"][0]["by"], "Windows PC");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_pairs_one_device_only() {
    let broker = Broker::start().await;
    let token = broker.add_ticket("Windows PC");
    let (first, second) = (broker.desktop().await, broker.desktop().await);

    let (first_result, second_result) = tokio::join!(first.pair(&token), second.pair(&token));

    assert_eq!(
        [first_result.is_ok(), second_result.is_ok()].iter().filter(|paired| **paired).count(),
        1,
        "two devices used the same ticket at the same time"
    );
    let devices: Value = serde_json::from_str(&broker.read("devices.json")).unwrap();
    assert_eq!(devices.as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_loses_access_at_once() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    let agent = open_request(&broker).await;
    let item = desktop.next_request().await;

    // What `agent-vault device remove` does.
    std::fs::write(broker.dir.join("devices.json"), "[]").unwrap();

    assert!(desktop.call(Request::Approve { id: item.id }).await.is_err_and(|error| error.contains("not paired")));
    assert!(desktop.open_requests().await.is_err());
    broker.hark.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_can_deny() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("")).await.unwrap();
    let agent = open_request(&broker).await;
    let item = desktop.next_request().await;

    desktop.call(Request::Deny { id: item.id }).await.unwrap();

    let (status, body) = agent.await.unwrap();
    assert_eq!((status, &body["status"]), (403, &json!("denied")));
    assert_eq!(broker.history()[0]["by"], "TEST-PC", "without a name on the ticket, the device's name is used");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_paired_device_downloads_the_served_build() {
    let broker = Broker::start().await;
    let build: Vec<u8> = (0..15_500_000u32).map(|i| (i % 251) as u8).collect();
    broker.serve_build("0123456789abcdef0123456789abcdef01234567", &build);
    let (desktop, stranger) = (broker.desktop().await, broker.desktop().await);
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let refused = stranger.download_build().await.unwrap();
    assert!(refused.len() < 200 && String::from_utf8_lossy(&refused).contains("not paired"));

    let info = desktop.call(Request::UpdateInfo).await.unwrap();
    assert_eq!(info["update"]["commit"], "0123456789abcdef0123456789abcdef01234567");
    let downloaded = desktop.download_build().await;
    assert!(downloaded.unwrap() == build, "the app gets the bytes that the deploy stored");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_is_removed_during_a_long_poll_gets_no_list() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    let version = desktop.call(Request::Pending { since: 0, wait: 0 }).await.unwrap()["version"].as_u64().unwrap();

    let poll = desktop.call(Request::Pending { since: version, wait: 8 });
    tokio::pin!(poll);
    let early = tokio::time::timeout(std::time::Duration::from_millis(300), &mut poll).await;
    assert!(early.is_err(), "the long poll waits while nothing changes");

    std::fs::write(broker.dir.join("devices.json"), "[]").unwrap();
    // A new request ends the wait.
    let agent = open_request(&broker).await;
    let polled = poll.await;

    assert!(polled.is_err_and(|error| error.contains("not paired")), "the removed device got the open requests");
    broker.hark.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
}

/// The log lines of one event.
fn log_events(broker: &Broker, event: &str) -> Vec<Value> {
    broker
        .read("broker.log")
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["event"] == event)
        .collect()
}

/// The files in the broker's data directory that hold `secret`.
fn files_with(dir: &std::path::Path, secret: &str) -> Vec<std::path::PathBuf> {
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
async fn a_paired_device_sees_the_state_of_the_vault() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let unlocked = desktop.vault_state().await.unwrap();
    broker.lock_vault();
    let locked = desktop.vault_state().await.unwrap();

    // TODO(real vault): also expect "logged_out" when no Bitwarden account is set up.
    assert_eq!((unlocked, locked), (json!("unlocked"), json!("locked")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_sends_the_master_password_to_the_vault_and_nowhere_else() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    broker.lock_vault();

    let unlocked = desktop.unlock_vault(MASTER_PASSWORD).await;

    // TODO(real vault): today the vault cannot unlock, and this is its failure text, passed
    // through unchanged. With the real vault, expect `Ok`, then "unlocked" in the next
    // `Pending`, and the result "unlocked" in the log line below.
    assert_eq!(unlocked, Err("The vault did not unlock: this broker cannot unlock the vault".to_owned()));
    let attempts = log_events(&broker, "vault_unlock");
    assert_eq!(attempts.len(), 1);
    assert_eq!((&attempts[0]["device"], &attempts[0]["result"]), (&json!("Windows PC"), &json!("failed")));
    assert!(!broker.read("broker.log").contains(MASTER_PASSWORD), "the broker logged the password");
    assert!(!broker.read("history.jsonl").contains(MASTER_PASSWORD), "the history holds the password");
    assert_eq!(files_with(&broker.dir, MASTER_PASSWORD), Vec::<std::path::PathBuf>::new(), "a file holds the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_locks_the_vault() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let locked = desktop.call(Request::VaultLock).await;

    assert_eq!(locked.unwrap()["ok"], true);
    assert!(broker.rbw_calls().iter().any(|call| call == "lock"), "the broker did not lock the vault");
    assert_eq!(log_events(&broker, "vault_lock")[0]["device"], "Windows PC");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_ends_the_long_poll_of_the_paired_devices() {
    let broker = Broker::start().await;
    let (desktop, other) = (broker.desktop().await, broker.desktop().await);
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    other.pair(&broker.add_ticket("Laptop")).await.unwrap();
    let version = other.call(Request::Pending { since: 0, wait: 0 }).await.unwrap()["version"].as_u64().unwrap();
    let poll = other.call(Request::Pending { since: version, wait: 8 });
    tokio::pin!(poll);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), &mut poll).await.is_err());

    // The stand-in for rbw does not change its state on `rbw lock`.
    broker.lock_vault();
    desktop.call(Request::VaultLock).await.unwrap();
    let polled = tokio::time::timeout(std::time::Duration::from_secs(2), poll).await;

    let answer = polled.expect("the lock ended the wait at once").unwrap();
    assert_eq!(answer["vault"], "locked");
}
