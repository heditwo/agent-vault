//! Paired desktops: who may see and answer requests over iroh. These tests run the real broker
//! and speak the real protocol to it.

mod common;

use agent_vault_protocol::Request;
use common::{Broker, Options, Phone};
use serde_json::{Value, json};

const STRANGER_PASSWORD: &str = "stranger-master-password-6c1e";
const WRONG_PASSWORD: &str = "not-the-master-password-93ab";

fn github() -> Value {
    json!({ "url": "https://github.com/login", "reason": "Sign in" })
}

/// Starts a request that stays open on the phone, so a desktop can answer it.
async fn open_request(broker: &Broker) -> tokio::task::JoinHandle<(u16, Value)> {
    broker.phone.set_phone(Phone::Waits);
    let (url, body) = (broker.url("/secret"), github());
    let agent = tokio::spawn(async move {
        let response = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    });
    broker.phone.wait_for_prompts(1).await;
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
    assert!(broker.events("vault_unlock").is_empty(), "the password of an unpaired device reached the vault");
    assert!(broker.events("vault_lock").is_empty());
    assert_eq!(broker.health().await["state"], "unlocked", "an unpaired device locked the vault");
    assert!(stranger.pair("a-token-that-nobody-issued-0123456789").await.is_err(), "no ticket, no pairing");
    assert!(stranger.pair("").await.is_err());

    broker.phone.answer("denied");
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
    broker.phone.wait_for_closed().await;
    let history = broker.history();
    assert_eq!((&history[0]["status"], &history[0]["by"]), (&json!("approved"), &json!("Windows PC")));
    assert!(desktop.call(Request::Approve { id: item.id }).await.is_err(), "a request is answered one time");
    let shown = desktop.call(Request::History { limit: 10 }).await.unwrap();
    assert_eq!(shown["entries"][0]["by"], "Windows PC");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_pairs_one_device_only() {
    let broker = Broker::start_with_options(Options { phone: false, ..Options::default() }).await;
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

    let removed = broker.run(&["device", "remove", "Windows PC"], "").await;
    assert!(removed.success, "{}", removed.stderr);

    assert!(desktop.call(Request::Approve { id: item.id }).await.is_err_and(|error| error.contains("not paired")));
    assert!(desktop.open_requests().await.is_err());
    broker.phone.answer("denied");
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
    assert!(downloaded.unwrap() == build, "the app gets the bytes that the broker stored");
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

    let devices: Vec<Value> = serde_json::from_str(&broker.read("devices.json")).unwrap();
    let others: Vec<&Value> = devices.iter().filter(|device| device["name"] != "Windows PC").collect();
    std::fs::write(broker.dir.join("devices.json"), serde_json::to_string(&others).unwrap()).unwrap();
    // A new request ends the wait.
    let agent = open_request(&broker).await;
    let polled = poll.await;

    assert!(polled.is_err_and(|error| error.contains("not paired")), "the removed device got the open requests");
    broker.phone.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
}

/// The log lines of one event.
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
    broker.lock().await;
    let locked = desktop.vault_state().await.unwrap();

    assert_eq!((unlocked, locked), (json!("unlocked"), json!("locked")));

    let no_account = Broker::start_logged_out().await;
    let desktop = no_account.desktop().await;
    desktop.pair(&no_account.add_ticket("Windows PC")).await.unwrap();
    assert_eq!(desktop.vault_state().await.unwrap(), "logged_out");
    let refused = desktop.unlock_vault(WRONG_PASSWORD).await;
    assert!(refused.is_err_and(|error| error.contains("No Bitwarden account")), "there is no vault to unlock");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_unlocks_the_vault_with_the_master_password() {
    let broker = Broker::start_locked().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    let master_password = broker.account.password.clone();
    let (status, _) = broker.post("/secret", github()).await;
    assert_eq!(status, 503, "a locked vault gives nothing");

    let unlocked = desktop.unlock_vault(&master_password).await;

    assert!(unlocked.is_ok(), "the right master password unlocks: {unlocked:?}");
    assert_eq!(desktop.vault_state().await.unwrap(), "unlocked");
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "agents get passwords again");
    let attempts = broker.events("vault_unlock");
    assert_eq!(attempts.len(), 1);
    assert_eq!((&attempts[0]["device"], &attempts[0]["result"]), (&json!("Windows PC"), &json!("unlocked")));
    assert!(!broker.read("broker.log").contains(&master_password), "the broker logged the password");
    assert!(!broker.read("history.jsonl").contains(&master_password), "the history holds the password");
    assert_eq!(
        files_with(&broker.dir, &master_password),
        Vec::<std::path::PathBuf>::new(),
        "a file holds the password"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_master_password_from_a_device_does_not_unlock() {
    let broker = Broker::start_locked().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let refused = desktop.unlock_vault(WRONG_PASSWORD).await;

    assert_eq!(refused, Err("The master password is wrong.".to_owned()));
    assert_eq!(desktop.vault_state().await.unwrap(), "locked");
    assert_eq!(broker.events("vault_unlock")[0]["result"], "wrong_password");
    assert_eq!(files_with(&broker.dir, WRONG_PASSWORD), Vec::<std::path::PathBuf>::new(), "a file holds the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_shares_the_limit_on_wrong_passwords_with_the_terminal() {
    let broker = Broker::start_locked().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();
    let master_password = broker.account.password.clone();

    // Three wrong passwords from the terminal and two from the device: five in total.
    for _ in 0..3 {
        assert!(!broker.unlock_with(WRONG_PASSWORD).await.success);
    }
    for _ in 0..2 {
        assert_eq!(desktop.unlock_vault(WRONG_PASSWORD).await, Err("The master password is wrong.".to_owned()));
    }
    let limited = desktop.unlock_vault(&master_password).await;

    let message = limited.expect_err("the sixth attempt must wait, also with the right password");
    assert!(message.starts_with("Too many wrong passwords. Try again in "), "{message}");
    assert_eq!(desktop.vault_state().await.unwrap(), "locked");
    assert_eq!(broker.events("vault_unlock").last().unwrap()["result"], "too_many_attempts");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_paired_device_locks_the_vault() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let locked = desktop.call(Request::VaultLock).await;

    assert_eq!(locked.unwrap()["ok"], true);
    assert_eq!(broker.health().await["state"], "locked");
    let (status, _) = broker.post("/secret", github()).await;
    assert_eq!(status, 503, "a request after the lock gets nothing");
    assert_eq!(broker.events("vault_lock")[0]["device"], "Windows PC");
}

/// Waits in a long poll as a second device, runs `change`, and returns what the poll answers.
async fn poll_during(broker: &Broker, change: impl AsyncFnOnce()) -> Value {
    let waiting = broker.desktop().await;
    waiting.pair(&broker.add_ticket("Laptop")).await.unwrap();
    let version = waiting.call(Request::Pending { since: 0, wait: 0 }).await.unwrap()["version"].as_u64().unwrap();
    let poll = waiting.call(Request::Pending { since: version, wait: 8 });
    tokio::pin!(poll);
    assert!(tokio::time::timeout(std::time::Duration::from_millis(300), &mut poll).await.is_err(), "the poll waits");

    change().await;

    tokio::time::timeout(std::time::Duration::from_secs(2), poll)
        .await
        .expect("the change ended the wait at once")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_from_a_device_reaches_the_other_devices_at_once() {
    let broker = Broker::start().await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let answer = poll_during(&broker, async || drop(desktop.call(Request::VaultLock).await.unwrap())).await;

    assert_eq!(answer["vault"], "locked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_and_an_unlock_from_the_terminal_reach_the_devices_at_once() {
    let broker = Broker::start().await;

    let answer = poll_during(&broker, async || broker.lock().await).await;
    assert_eq!(answer["vault"], "locked");

    let answer = poll_during(&broker, async || broker.unlock().await).await;
    assert_eq!(answer["vault"], "unlocked");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_from_device_add_pairs_a_desktop_and_the_person_sees_each_paired_device() {
    let mut broker = Broker::start_with_options(Options { phone: false, ..Options::default() }).await;
    let added =
        broker.run(&["device", "add", "Laptop", "--password-stdin"], &format!("{}\n", broker.account.password)).await;
    assert!(added.success, "{}", added.stderr);
    let ticket = added.stdout.split_whitespace().find(|word| word.starts_with("av1.")).expect("a ticket");
    let endpoint = broker.endpoint()["endpoint"].as_str().unwrap().to_owned();
    let token = ticket.strip_prefix(&format!("av1.{endpoint}.")).expect("the ticket names this broker");

    let desktop = broker.desktop().await;
    assert_eq!(desktop.pair(token).await.expect("the ticket pairs")["name"], "Laptop");
    assert!(desktop.pair(token).await.is_err(), "a ticket pairs one device");

    let list = broker.run(&["device", "list"], "").await;
    assert!(list.success && list.stdout.contains("Laptop") && list.stdout.contains("click"), "{}", list.stdout);
    let status = broker.run(&["status"], "").await;
    assert!(status.stdout.contains("Paired devices (1): Laptop."), "{}", status.stdout);
    broker.restart().await;
    let started = broker.events("paired_devices");
    assert_eq!(started.last().unwrap()["names"], json!(["Laptop"]), "the log names the paired devices at start");

    let missing = broker.run(&["device", "remove", "Desktop"], "").await;
    assert!(!missing.success && missing.stderr.contains("No device has the name"), "{}", missing.stderr);
    assert!(broker.run(&["device", "remove", "Laptop"], "").await.success);
    assert!(broker.run(&["device", "list"], "").await.stdout.contains("No devices."));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_desktop_alone_approves() {
    let broker = Broker::start_with_options(Options { phone: false, ..Options::default() }).await;
    let desktop = broker.desktop().await;
    desktop.pair(&broker.add_ticket("Windows PC")).await.unwrap();

    let agent = {
        let (url, body) = (broker.url("/secret"), github());
        tokio::spawn(async move {
            let response = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
            (response.status().as_u16(), response.json::<Value>().await.unwrap())
        })
    };
    let item = desktop.next_request().await;
    desktop.call(Request::Approve { id: item.id }).await.expect("the approval is accepted");

    let (status, body) = agent.await.unwrap();
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "{body}");
    assert!(broker.phone.pushes.lock().unwrap().is_empty(), "no phone, no push");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_gets_each_request_as_one_push_that_only_it_can_read() {
    use common::phone::{open, public_key};
    let broker = Broker::start_with_options(Options { phone: false, ..Options::default() }).await;
    let phone = broker.desktop().await;
    phone.pair(&broker.add_ticket("iPhone")).await.unwrap();
    let secret = [9u8; 32];
    let push = agent_vault_protocol::PushRegistration {
        environment: "sandbox".into(),
        public_key: rbw::base64::encode(public_key(secret)),
        token: Some("ab".repeat(32)),
        start_token: Some("cd".repeat(32)),
    };
    let mut bad = push.clone();
    bad.public_key = "short".into();
    assert!(phone.call(Request::RegisterPush { push: bad }).await.is_err());
    phone.call(Request::RegisterPush { push }).await.expect("the phone registers");

    let agent = {
        let (url, body) = (broker.url("/secret"), github());
        tokio::spawn(async move {
            let response = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
            response.status().as_u16()
        })
    };
    let pushes = broker.phone.wait_for_pushes(1).await;
    assert_eq!(pushes.len(), 1, "a Live Activity and no notification that repeats it: {pushes:?}");
    let start = &pushes[0];
    assert_eq!((&start["token"], &start["event"]), (&json!("cd".repeat(32)), &json!("start")));
    let text = start.to_string();
    assert!(!text.contains("github.com") && !text.contains("Sign in"), "the relay sees no request details");
    let message = open(secret, start["data"].as_str().unwrap());
    assert_eq!((&message["parts"]["host"], &message["status"]), (&json!("github.com"), &json!("open")));
    let id = message["id"].as_str().unwrap().to_owned();

    phone.call(Request::RegisterActivity { id: id.clone(), token: "ef".repeat(32) }).await.unwrap();
    phone.call(Request::Deny { id }).await.unwrap();
    assert_eq!(agent.await.unwrap(), 403);
    let pushes = broker.phone.wait_for_pushes(2).await;
    let end = pushes.iter().find(|p| p["event"] == "end").expect("the Live Activity ends");
    assert_eq!(end["token"], "ef".repeat(32));
    let message = open(secret, end["data"].as_str().unwrap());
    assert_eq!((&message["status"], &message["by"]), (&json!("denied"), &json!("iPhone")));
}
