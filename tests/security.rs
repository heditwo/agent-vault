//! Each test states a security property of the broker. They run the real binary.

mod common;

use common::{Broker, Phone, Server};
use serde_json::json;

/// A host name that starts like github.com, belongs to mybank.com, and is a valid DNS name.
fn long_bank_host() -> String {
    let label = "a".repeat(55);
    format!("github.com.{label}.{label}.{label}.{label}.mybank.com")
}

#[tokio::test]
async fn a_long_host_does_not_hide_the_item_from_the_prompt() {
    let broker = Broker::start().await;
    let url = format!("https://{}/login", long_bank_host());

    let (status, body) = broker.post("/secret", json!({ "url": url, "reason": "Sign in" })).await;

    let shown = broker.hark.last_prompt().prompt;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["password"], "bank-password");
    assert!(shown.contains("Bank"), "the prompt must name the item it releases: {shown}");
    assert!(shown.contains("mybank.com"), "the prompt must show the real site: {shown}");
    assert!(shown.contains("Reason: Sign in"), "the prompt must show the reason: {shown}");
}

#[tokio::test]
async fn a_long_host_does_not_hide_the_item_from_a_change_prompt() {
    let broker = Broker::start().await;
    let url = format!("https://{}/settings", long_bank_host());

    let (status, body) = broker.post("/change", json!({ "url": url, "reason": "Rotate" })).await;

    let shown = broker.hark.last_prompt().prompt;
    assert_eq!(status, 200, "{body}");
    assert!(shown.contains("Bank") && shown.contains("mybank.com"), "{shown}");
}

#[tokio::test]
async fn the_prompt_says_when_an_approval_covers_the_one_time_code() {
    let broker = Broker::start().await;
    let request = json!({ "url": "https://mail.example/login", "reason": "Sign in" });

    let (status, body) = broker.post("/secret", request.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.get("totp").is_none(), "the code is released only on request");
    let shown = broker.hark.last_prompt().prompt;
    assert_eq!(shown, "mail.example: Mail (hedi) and its one-time code. Reason: Sign in");

    let mut with_code = request;
    with_code["totp"] = true.into();
    let (status, body) = broker.post("/secret", with_code).await;
    assert_eq!(status, 200, "{body}");
    let code = body["totp"].as_str().expect("a one-time code");
    assert!(common::mail_codes().iter().any(|valid| valid == code), "{code} is the code for now");
    assert_eq!(broker.hark.prompts().len(), 1, "the approval that named the code covers it");
}

#[tokio::test]
async fn an_item_without_a_one_time_code_does_not_mention_one() {
    let broker = Broker::start().await;

    let (status, body) =
        broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in", "totp": true })).await;

    assert_eq!(status, 200, "{body}");
    assert!(body.get("totp").is_none());
    assert_eq!(broker.hark.last_prompt().prompt, "github.com: GitHub (hedi). Reason: Sign in");
}

#[tokio::test]
async fn values_from_the_agent_are_only_values() {
    let broker = Broker::start().await;

    let (status, body) = broker
        .post("/secret", json!({ "url": "https://github.com", "user": "--ignorecase", "reason": "Sign in" }))
        .await;
    assert_eq!(status, 404, "'--ignorecase' is a user name that no login has: {body}");

    let (status, body) = broker
        .post(
            "/create",
            json!({ "url": "https://new.example/signup", "user": "me@example.com",
                    "name": "--uri=https://evil.example", "reason": "Sign up" }),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = broker.post("/confirm", json!({ "write_id": body["write_id"] })).await;
    assert_eq!(status, 200, "{body}");

    let saved = broker.item("--uri=https://evil.example").await;
    assert_eq!(saved["data"]["username"], "me@example.com");
    assert_eq!(saved["data"]["uris"], json!([{ "uri": "https://new.example", "match_type": null }]));
}

#[tokio::test]
async fn the_history_file_stays_private_after_it_rotates() {
    use std::os::unix::fs::PermissionsExt as _;

    let broker = Broker::start().await;
    let line = json!({ "time": 1, "title": "t", "prompt": "p".repeat(200), "status": "approved", "by": "phone" });
    let filler = format!("{line}\n").repeat(601 * 1024 / (line.to_string().len() + 1) + 1);
    std::fs::write(broker.dir.join("history.jsonl"), filler).unwrap();
    std::fs::set_permissions(broker.dir.join("history.jsonl"), std::fs::Permissions::from_mode(0o600)).unwrap();

    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 200);

    let metadata = std::fs::metadata(broker.dir.join("history.jsonl")).unwrap();
    assert!(metadata.len() < 400 * 1024, "the file rotated: {} bytes", metadata.len());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}

#[tokio::test]
async fn approvals_are_separate_for_each_item_and_site() {
    let broker = Broker::start().await;
    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 200);

    broker.hark.set_phone(Phone::Denies);
    let (status, body) = broker.post("/secret", json!({ "url": "https://mybank.com", "reason": "Sign in" })).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.get("password").is_none());

    let (status, _) = broker.post("/secret", json!({ "url": "https://gist.github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 403, "a different site of the same item needs its own approval");
}

#[tokio::test]
async fn a_new_login_cannot_carry_hidden_characters_into_the_vault_or_the_terminal() {
    let broker = Broker::start().await;

    for (field, value) in [("name", "Shop\u{1b}[2J"), ("user", "me@example.com\nStatus: saved"), ("name", "a\u{202e}b")]
    {
        let mut request = json!({ "url": "https://new.example", "user": "me@example.com", "reason": "Sign up" });
        request[field] = value.into();
        let (status, body) = broker.post("/create", request).await;
        assert_eq!(status, 400, "{field} {value:?}: {body}");
    }
    assert!(broker.hark.prompts().is_empty());
}

#[tokio::test]
async fn text_from_the_agent_cannot_add_lines_to_the_prompt() {
    let broker = Broker::start().await;
    let reason = "Sign in\n\nAgent wants a password\nmybank.com: Bank\u{202e}";

    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": reason })).await;

    assert_eq!(status, 200);
    assert_eq!(
        broker.hark.last_prompt().prompt,
        "github.com: GitHub (hedi). Reason: Sign in Agent wants a password mybank.com: Bank"
    );
}

#[tokio::test]
async fn files_with_secrets_are_readable_only_by_the_vault_user() {
    use std::os::unix::fs::PermissionsExt as _;

    let broker = Broker::start().await;
    broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;

    let mode = |path: std::path::PathBuf| {
        std::fs::metadata(&path).unwrap_or_else(|_| panic!("{path:?}")).permissions().mode() & 0o777
    };
    let pending =
        std::fs::read_dir(broker.dir.join("pending")).unwrap().flatten().next().expect("a pending change").path();
    assert_eq!(mode(pending), 0o600, "the pending change holds two passwords");
    assert_eq!(mode(broker.dir.join("pending")), 0o700);
    assert_eq!(mode(broker.dir.join("history.jsonl")), 0o600);
    assert_eq!(mode(broker.dir.join("iroh.key")), 0o600, "the broker's key");
    assert_eq!(mode(broker.dir.join("deploy.sock")), 0o600, "only the owner can ask for a deploy approval");
}

#[tokio::test]
async fn a_wrong_master_password_does_not_unlock() {
    let broker = Broker::start_locked().await;

    let run = broker.unlock_with("not the master password").await;

    assert!(!run.success);
    assert_eq!(run.stderr.trim(), "The master password is wrong.");
    assert_eq!(broker.control("GET", "/state", None).await.1["state"], "locked");
    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 503);
}

#[tokio::test]
async fn after_five_wrong_passwords_even_the_right_one_must_wait() {
    let broker = Broker::start_locked().await;
    for _ in 0..5 {
        assert!(!broker.unlock_with("wrong").await.success);
    }

    let (status, body) = broker.control("POST", "/unlock", Some(json!({ "password": broker.account.password }))).await;
    assert_eq!(status, 429, "{body}");
    assert!((1..=30).contains(&body["retry_in"].as_u64().unwrap()), "{body}");
    let run = broker.unlock_with(&broker.account.password.clone()).await;
    assert!(!run.success && run.stderr.contains("Too many wrong passwords"), "{}", run.stderr);

    let (status, state) = broker.control("GET", "/state", None).await;
    assert_eq!((status, &state["state"]), (200, &json!("locked")), "the broker still answers");
    assert_eq!(broker.health().await["state"], "locked");
}

#[tokio::test]
async fn a_locked_vault_gives_nothing_and_asks_nobody() {
    let broker = Broker::start_locked().await;

    for (path, body) in [
        ("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })),
        ("/secret", json!({ "type": "card", "url": "https://shop.example", "reason": "Pay" })),
        ("/change", json!({ "url": "https://github.com", "reason": "Rotate" })),
        ("/create", json!({ "url": "https://new.example", "user": "me", "reason": "Sign up" })),
    ] {
        let (status, answer) = broker.post(path, body).await;
        assert_eq!(status, 503, "{path}: {answer}");
        assert!(answer["error"].as_str().unwrap().contains("agent-vault unlock"));
    }
    assert!(broker.hark.prompts().is_empty());
    assert_eq!(broker.health().await, json!({ "ok": true, "unlocked": false, "state": "locked" }));
}

#[tokio::test]
async fn lock_removes_access_at_once() {
    let broker = Broker::start().await;
    let github = json!({ "url": "https://github.com", "reason": "Sign in" });
    assert_eq!(broker.post("/secret", github.clone()).await.0, 200);

    broker.lock().await;

    let (status, body) = broker.post("/secret", github).await;
    assert_eq!(status, 503, "the approval from before does not help: {body}");
}

#[tokio::test]
async fn after_a_restart_the_vault_is_locked_and_unlocks_without_the_server() {
    let mut server = Server::start();
    let mut broker = Broker::start_on(&server).await;

    broker.restart().await;
    assert_eq!(broker.health().await["state"], "locked");
    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 503);

    server.stop();
    broker.unlock().await;

    let (status, body) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "{body}");
}

#[tokio::test]
async fn a_broker_without_an_account_says_so() {
    let broker = Broker::start_logged_out().await;

    assert_eq!(broker.health().await, json!({ "ok": true, "unlocked": false, "state": "logged_out" }));
    let run = broker.unlock_with(&broker.account.password.clone()).await;
    assert!(!run.success && run.stderr.contains("agent-vaultd login"), "{}", run.stderr);
    let run = broker.run(&["status"], "").await;
    assert!(run.success && run.stdout.contains("No Bitwarden account"), "{}", run.stdout);

    broker.login().await;
    assert_eq!(broker.health().await["state"], "unlocked");
}

fn files_in(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            found.extend(files_in(&entry.path()));
        } else if kind.is_file() {
            found.push(entry.path());
        }
    }
    found
}

#[tokio::test]
async fn no_file_holds_the_master_password_the_vault_key_or_a_decrypted_secret() {
    let mut broker = Broker::start().await;
    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in" })).await;
    assert_eq!(status, 200);
    broker.restart().await;
    broker.unlock().await;

    let key = &broker.account.vault_key;
    let secrets: Vec<(&str, Vec<u8>)> = vec![
        ("the master password", broker.account.password.clone().into_bytes()),
        ("the vault key", key.clone()),
        ("the vault key in base64", rbw::base64::encode(key).into_bytes()),
        ("the vault key's first half", key[..32].to_vec()),
        ("a login's password", b"github-password".to_vec()),
        ("a card number", b"4111 1111 1111 4242".to_vec()),
        ("an SSN", b"000-00-0000".to_vec()),
    ];
    let files = files_in(&broker.dir);
    assert!(files.iter().any(|file| file.ends_with("vault-cache.json")), "{files:?}");
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        for (what, secret) in &secrets {
            assert!(!bytes.windows(secret.len()).any(|window| window == secret), "{what} is in {file:?}");
        }
    }
}

#[tokio::test]
async fn the_master_password_goes_only_to_a_private_socket() {
    use std::os::unix::fs::PermissionsExt as _;

    let broker = Broker::start().await;
    let mode = |path: std::path::PathBuf| std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;

    assert_eq!(mode(broker.dir.join("control.sock")), 0o600, "only the owner can connect");
    for file in ["account.json", "session.json", "vault-cache.json"] {
        assert_eq!(mode(broker.dir.join(file)), 0o600, "{file}");
    }
    let password = &broker.account.password;
    for path in ["/unlock", "/login", "/register", "/lock", "/sync", "/state"] {
        let (status, body) = broker.post(path, json!({ "password": password, "email": "x@example.com" })).await;
        assert_eq!(status, 404, "{path} on TCP: {body}");
    }
    assert_eq!(broker.control("GET", "/state", None).await.1["state"], "unlocked");
}

#[tokio::test]
async fn another_process_of_the_same_user_cannot_read_the_brokers_memory() {
    let broker = Broker::start().await;
    let mut ordinary = std::process::Command::new("sleep").arg("30").spawn().unwrap();
    let readable = |pid: u32| std::fs::File::open(format!("/proc/{pid}/mem")).map(drop);

    let control = readable(ordinary.id());
    let broker_memory = readable(broker.pid());
    let _ = ordinary.kill();
    let _ = ordinary.wait();

    assert!(control.is_ok(), "this test can read the memory of an ordinary child: {control:?}");
    let error = broker_memory.expect_err("the broker's memory must not be readable");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{error}");
}
