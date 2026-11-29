//! The desktop app against a real broker. These tests run the connection code of the app itself
//! (`agent-vault-client`, which the app's window, corner card and tray drive) with the app's
//! files in a test directory. What they read is the snapshot that the window draws.
//!
//! Not covered here: the drawing, the tray, the notifications and the installer on Windows.

mod common;

use std::time::Duration;

use agent_vault_client::{Busy, Command, Link, Vault};
use agent_vault_protocol::Password;
use common::{Broker, Phone, github::GITHUB_TOKEN, start_app};
use serde_json::{Value, json};

const BUILD: &str = "1111111111111111111111111111111111111111";
const NEWER_BUILD: &str = "2222222222222222222222222222222222222222";

/// Starts a request that stays open on the phone, so the app can answer it.
async fn open_request(broker: &Broker, body: Value) -> tokio::task::JoinHandle<(u16, Value)> {
    broker.phone.set_phone(Phone::Waits);
    let url = broker.url("/secret");
    let before = broker.phone.prompts().len();
    let agent = tokio::spawn(async move {
        let response = reqwest::Client::new().post(url).json(&body).send().await.unwrap();
        (response.status().as_u16(), response.json().await.unwrap())
    });
    broker.phone.wait_for_prompts(before + 1).await;
    agent
}

fn github() -> Value {
    json!({ "url": "https://github.com/login", "reason": "Sign in to check Actions" })
}

/// A new app, paired with the broker as the person does it: the ticket goes in the field.
async fn paired_app(broker: &Broker) -> common::App {
    let app = broker.app(BUILD);
    app.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    app.send(Command::Pair(broker.ticket_text("Windows PC")));
    app.wait_for("the connection", |s| s.link == Link::Connected && s.vault != Vault::Unknown).await;
    app
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_pairs_with_a_ticket_and_shows_the_state_of_the_vault() {
    let broker = Broker::start().await;
    let app = broker.app(BUILD);
    let first = app.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    assert!(first.notice.is_none() && first.pair_error.is_none(), "a new app shows no message: {first:?}");
    assert!(!app.has_saved_broker());

    app.send(Command::Pair(broker.ticket_text("Windows PC")));

    let paired = app.wait_for("the unlocked vault", |s| s.vault == Vault::Unlocked).await;
    assert_eq!(paired.link, Link::Connected);
    assert_eq!(paired.busy, None, "the Pair button is ready again");
    assert_eq!(paired.notice.map(|notice| (notice.text, notice.error)), Some(("Paired with the vault.".into(), false)));
    assert!(app.has_saved_broker(), "the app finds its broker again at the next start");
    assert_eq!(
        broker.run(&["status"], "").await.stdout.lines().last().unwrap(),
        "Paired devices (2): phone, Windows PC."
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ticket_that_the_broker_refuses_shows_its_reason_on_the_pairing_card() {
    let broker = Broker::start().await;
    let app = broker.app(BUILD);
    app.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    let endpoint = broker.endpoint()["endpoint"].as_str().unwrap().to_owned();

    app.send(Command::Pair(format!("av1.{endpoint}.a-token-that-nobody-issued-0123456789")));
    let refused = app.wait_for("the refusal", |s| s.pair_error.is_some()).await;

    assert_eq!(
        refused.pair_error.as_deref(),
        Some("This ticket is not valid or expired. Run 'agent-vault device add' again.")
    );
    assert_eq!((refused.link, refused.busy), (Link::NotPaired, None), "the person can try again at once");
    assert!(!app.has_saved_broker(), "a refused ticket saves nothing");

    app.send(Command::Pair("not a ticket".into()));
    let not_a_ticket =
        app.wait_for("the second refusal", |s| s.pair_error.as_deref().is_some_and(|e| e.contains("av1."))).await;
    assert_eq!(not_a_ticket.pair_error.as_deref(), Some("This is not an agent-vault ticket (av1.…)."));

    app.send(Command::Pair(broker.ticket_text("Windows PC")));
    let paired = app.wait_for("the connection", |s| s.link == Link::Connected).await;
    assert_eq!(paired.pair_error, None, "the old refusal is gone after a good ticket");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_shows_each_part_of_a_request_and_its_approval_releases_the_password() {
    let broker = Broker::start().await;
    let app = paired_app(&broker).await;
    let agent = open_request(&broker, github()).await;

    let shown = app.wait_for("the request", |s| !s.items.is_empty()).await;
    let item = &shown.items[0];
    let parts = item.parts.clone().expect("the broker sends the parts of the prompt");
    assert_eq!(
        (parts.kind.as_str(), parts.host.as_str(), parts.item.as_str(), parts.reason.as_str(), parts.caller.as_str()),
        ("password", "github.com", "GitHub (hedi)", "Sign in to check Actions", "")
    );
    assert_eq!(
        item.prompt, "github.com: GitHub (hedi). Reason: Sign in to check Actions",
        "the phone's line is the same"
    );

    app.send(Command::Approve(item.id.clone()));

    let (status, body) = agent.await.unwrap();
    assert_eq!((status, &body["password"]), (200, &json!("github-password")));
    let after = app.wait_for("an empty list", |s| s.items.is_empty() && s.busy.is_none()).await;
    assert_eq!(after.notice, None, "an approval that worked shows no message");
    let history = broker.history();
    assert_eq!((&history[0]["status"], &history[0]["by"]), (&json!("approved"), &json!("Windows PC")));
    assert_eq!(history[0]["parts"]["host"], "github.com", "the history keeps the parts for the History page");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_card_and_a_new_login_name_their_kind_in_the_parts() {
    let broker = Broker::start().await;
    let app = paired_app(&broker).await;

    let card = open_request(
        &broker,
        json!({ "type": "card", "url": "https://shop.example/pay", "reason": "Pay for order 1" }),
    )
    .await;
    let shown = app.wait_for("the card request", |s| !s.items.is_empty()).await;
    let parts = shown.items[0].parts.clone().unwrap();
    assert_eq!((parts.kind.as_str(), parts.item.as_str()), ("card", "Visa (Visa •••• 4242)"));
    assert!(!format!("{:?}", shown.items).contains("4111"), "the app never gets the card number");
    app.send(Command::Deny(shown.items[0].id.clone()));
    assert_eq!(card.await.unwrap().0, 403);
    app.wait_for("an empty list", |s| s.items.is_empty()).await;

    broker.phone.set_phone(Phone::Waits);
    let url = broker.url("/create");
    let create = tokio::spawn(async move {
        let body = json!({ "url": "https://new.example/signup", "user": "me@new.example", "reason": "Sign up" });
        reqwest::Client::new().post(url).json(&body).send().await.unwrap().status().as_u16()
    });
    let shown = app.wait_for("the new login request", |s| !s.items.is_empty()).await;
    let parts = shown.items[0].parts.clone().unwrap();
    assert_eq!((parts.kind.as_str(), parts.host.as_str()), ("create", "new.example"));
    assert!(parts.item.ends_with("(me@new.example)"), "{}", parts.item);
    app.send(Command::Deny(shown.items[0].id.clone()));
    assert_eq!(create.await.unwrap(), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_that_the_phone_answered_first_shows_why_the_click_did_nothing() {
    let broker = Broker::start().await;
    let app = paired_app(&broker).await;
    let agent = open_request(&broker, github()).await;
    let id = app.wait_for("the request", |s| !s.items.is_empty()).await.items[0].id.clone();

    broker.phone.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
    app.send(Command::Approve(id));

    let late = app.wait_for("the reason", |s| s.notice.as_ref().is_some_and(|notice| notice.error)).await;
    let notice = late.notice.unwrap();
    assert_eq!((notice.text.as_str(), notice.error), ("This request was already answered or expired.", true));
    assert_eq!(late.busy, None, "the buttons are ready again after a failure");

    app.send(Command::DismissNotice);
    app.wait_for("no message", |s| s.notice.is_none()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_unlocks_and_locks_the_vault_and_shows_a_wrong_password_on_the_unlock_card() {
    let broker = Broker::start_locked().await;
    let app = paired_app(&broker).await;
    assert_eq!(app.snapshot().vault, Vault::Locked);

    app.send(Command::UnlockVault(Password::new("not-the-master-password".into())));
    let wrong = app.wait_for("the refusal", |s| s.unlock_error.is_some()).await;
    assert_eq!(wrong.unlock_error.as_deref(), Some("The master password is wrong."));
    assert_eq!((wrong.vault, wrong.busy, wrong.notice), (Vault::Locked, None, None), "the message is on the card only");

    app.send(Command::UnlockVault(Password::new(broker.account.password.clone())));
    let unlocked = app.wait_for("the unlocked vault", |s| s.vault == Vault::Unlocked).await;
    assert_eq!(unlocked.unlock_error, None);
    assert_eq!(broker.health().await["state"], "unlocked");

    app.send(Command::LockVault);
    app.wait_for("the locked vault", |s| s.vault == Vault::Locked && s.busy.is_none()).await;
    assert_eq!(broker.health().await["state"], "locked");
}

#[tokio::test(flavor = "multi_thread")]
async fn forget_this_vault_removes_the_pairing_on_both_sides() {
    let broker = Broker::start().await;
    let app = paired_app(&broker).await;
    let other = broker.desktop().await;
    other.pair(&broker.add_ticket("Laptop")).await.unwrap();

    app.send(Command::Unpair);

    let forgotten = app.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    assert_eq!(forgotten.notice, None, "the broker removed the PC, so there is nothing more to do");
    assert_eq!((forgotten.busy, forgotten.vault), (None, Vault::Unknown));
    assert!(!app.has_saved_broker());
    assert_eq!(
        broker.run(&["status"], "").await.stdout.lines().last().unwrap(),
        "Paired devices (2): phone, Laptop.",
        "only the PC that asked is removed"
    );
    assert!(other.open_requests().await.is_ok(), "the other device is still paired");

    // The poll of the old connection ends now. Its error must not put the app back to "Offline".
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(app.snapshot().link, Link::NotPaired);

    app.send(Command::Pair(broker.ticket_text("Windows PC")));
    app.wait_for("the new pairing", |s| s.link == Link::Connected && s.vault == Vault::Unlocked).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pc_that_the_person_removed_on_the_vault_machine_goes_back_to_the_pairing_card() {
    let broker = Broker::start().await;
    let app = paired_app(&broker).await;
    let agent = open_request(&broker, github()).await;
    app.wait_for("the request", |s| !s.items.is_empty()).await;

    let removed = broker.run(&["device", "remove", "Windows PC"], "").await;
    assert!(removed.success, "{}", removed.stderr);

    let shown = app.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    assert!(shown.items.is_empty(), "a removed PC shows no request");
    assert_eq!(shown.notice.map(|notice| notice.text), Some("This PC was removed from the vault.".into()));
    assert!(!app.has_saved_broker(), "the app does not try the old pairing for ever");
    broker.phone.answer("denied");
    assert_eq!(agent.await.unwrap().0, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_whose_vault_is_gone_is_not_stuck() {
    let broker = Broker::start().await;
    // The files of an app that was paired with a broker that no longer exists: a real key that
    // no broker has, at an address where nothing listens.
    let dir = broker.root.join("stale-app");
    std::fs::create_dir_all(&dir).unwrap();
    let gone = iroh::SecretKey::generate().public();
    std::fs::write(dir.join("config.json"), json!({ "broker": gone }).to_string()).unwrap();
    let nobody = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let app = start_app(dir, BUILD, nobody);

    // The app reads the pairing and tries to connect. A try takes 20 seconds, so after one
    // second it is in the middle of it. An app that did not read the pairing shows the pairing
    // card here, and then this test would prove nothing.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(app.snapshot().link, Link::Connecting, "the app tries its saved vault");
    assert!(app.has_saved_broker());

    app.send(Command::Unpair);
    let forgotten = app.wait_for_within(4, "the pairing card", |s| s.link == Link::NotPaired).await;

    assert!(!app.has_saved_broker());
    let notice = forgotten.notice.expect("the old vault could not be told").text;
    assert!(notice.contains("agent-vault device remove"), "{notice}");
}

/// Publishes a build as a GitHub release and has the broker fetch it, as the broker does each
/// hour: the broker then serves it with its real checksum.
async fn serve(broker: &Broker, commit: &str, build: &[u8]) {
    let saved = broker.save_github_token(GITHUB_TOKEN).await;
    assert!(saved.success, "{}", saved.stderr);
    broker.github.publish(commit, build);
    let fetched = broker.run(&["desktop-update"], "").await;
    assert!(fetched.success, "{}", fetched.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_installs_the_build_that_the_broker_serves() {
    let broker = Broker::start().await;
    let build: Vec<u8> = (0..300_000u32).map(|i| (i % 249) as u8).collect();
    serve(&broker, NEWER_BUILD, &build).await;
    let app = paired_app(&broker).await;

    let ready = app.wait_for("the update", |s| s.update.is_some()).await;
    assert_eq!(ready.update.as_deref(), Some("2222222"), "the app names the build by its short commit");
    assert!(app.installed.lock().unwrap().is_empty(), "automatic updates are off, so nothing installs");

    app.send(Command::InstallUpdate);
    let installing = app.wait_for("the install", |s| s.busy == Some(Busy::Update)).await;
    assert_eq!(installing.notice, None);
    for _ in 0..200 {
        if !app.installed.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(app.installed.lock().unwrap().as_slice() == [build], "the installer gets the bytes of the build");

    // An app that already runs the served build has nothing to install.
    let current = broker.app(NEWER_BUILD);
    current.wait_for("the pairing card", |s| s.link == Link::NotPaired).await;
    current.send(Command::Pair(broker.ticket_text("Laptop")));
    current.wait_for("the connection", |s| s.vault == Vault::Unlocked).await;
    current.send(Command::CheckUpdate);
    let checked =
        current.wait_for("the answer", |s| s.notice.as_ref().is_some_and(|n| n.text.contains("up to date"))).await;
    assert_eq!(checked.notice.unwrap().text, "Agent Vault is up to date.");
    assert_eq!(checked.update, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_that_does_not_match_its_checksum_is_not_installed() {
    let broker = Broker::start().await;
    serve(&broker, NEWER_BUILD, b"the build that the broker checked").await;
    let app = paired_app(&broker).await;
    app.wait_for("the update", |s| s.update.is_some()).await;
    // The served bytes change after the broker stored their checksum.
    let served = broker.dir.join("desktop/agent-vault.exe");
    assert!(served.exists(), "the broker stores the build here");
    std::fs::write(served, b"other bytes, put there later").unwrap();

    app.send(Command::InstallUpdate);

    let failed = app.wait_for("the failure", |s| s.notice.as_ref().is_some_and(|notice| notice.error)).await;
    assert_eq!(failed.notice.unwrap().text, "The update did not install. The download does not match its checksum.");
    assert_eq!(failed.busy, None);
    assert!(app.installed.lock().unwrap().is_empty(), "the installer got bytes that were not checked");
}
