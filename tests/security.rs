//! Each test states a security property of the broker. They run the real binary.

mod common;

use common::{Broker, Phone};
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
    assert_eq!((status, &body["totp"]), (200, &json!("123456")), "{body}");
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
async fn values_from_the_agent_never_become_rbw_options() {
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

    let vault = broker.vault();
    let saved = vault.as_array().unwrap().last().unwrap();
    assert_eq!(saved["name"], "--uri=https://evil.example", "the name is saved as text");
    assert_eq!(saved["data"]["username"], "me@example.com");
    assert_eq!(saved["data"]["uris"], json!([{ "uri": "https://new.example", "match_type": null }]));

    for call in broker.rbw_calls() {
        let takes_agent_values = ["get", "code", "edit", "add"].iter().any(|command| call.starts_with(command));
        assert!(!takes_agent_values || call.contains(" -- "), "rbw call without '--': {call}");
    }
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
