//! Paired desktops: who may see and answer requests over iroh. These tests run the real broker
//! and speak the real protocol to it.

mod common;

use agent_vault_protocol::Request;
use common::{Broker, Phone};
use serde_json::{Value, json};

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
