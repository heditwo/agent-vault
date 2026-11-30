//! What an agent and a person see from the broker today. These tests run the real binary and
//! keep that behavior fixed while the code changes.

mod common;

use common::{Broker, Kdf, Options, Phone, Server, cloud};
use serde_json::{Value, json};

fn github() -> Value {
    json!({ "url": "https://github.com/login", "reason": "Sign in to check Actions" })
}

#[tokio::test]
async fn a_login_is_released_after_approval_and_the_approval_is_reused() {
    let broker = Broker::start().await;

    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!(status, 200);
    assert_eq!(body, json!({ "name": "GitHub", "username": "hedi", "password": "github-password" }));

    let prompt = broker.phone.last_prompt();
    assert_eq!(prompt.title, "Agent wants a password");
    assert_eq!(prompt.prompt, "github.com: GitHub (hedi). Reason: Sign in to check Actions");

    let (status, _) = broker.post("/secret", github()).await;
    assert_eq!(status, 200);
    assert_eq!(broker.phone.prompts().len(), 1, "the approval lasts for the next request");

    let history = broker.history();
    assert_eq!(history.len(), 2);
    assert_eq!((&history[0]["status"], &history[0]["by"]), (&json!("approved"), &json!("phone")));
    assert_eq!(history[1]["by"], "earlier approval");
    assert!(!broker.read("history.jsonl").contains("github-password"));
    assert!(!broker.read("broker.log").contains("github-password"));
}

#[tokio::test]
async fn a_denied_request_gets_nothing() {
    let broker = Broker::start().await;
    broker.phone.set_phone(Phone::Denies);

    let (status, body) = broker.post("/secret", github()).await;

    assert_eq!(status, 403);
    assert_eq!(body, json!({ "status": "denied", "error": "The user denied this request." }));
}

#[tokio::test]
async fn a_request_waits_with_202_until_the_person_answers() {
    let broker = Broker::start_with(&[("AGENT_VAULT_WAIT_SECONDS", "1"), ("AGENT_VAULT_PROMPT_SECONDS", "30")]).await;
    broker.phone.set_phone(Phone::Waits);

    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!(status, 202);
    assert_eq!(body["status"], "pending");

    broker.phone.answer("approved");
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(broker.phone.prompts().len(), 1, "the same request joins the open prompt");
}

#[tokio::test]
async fn an_unanswered_prompt_expires() {
    let broker = Broker::start_with(&[("AGENT_VAULT_PROMPT_SECONDS", "1"), ("AGENT_VAULT_WAIT_SECONDS", "20")]).await;
    broker.phone.set_phone(Phone::Waits);

    let (status, body) = broker.post("/secret", github()).await;

    assert_eq!(status, 403);
    assert_eq!(body["status"], "expired");
    let error = body["error"].as_str().unwrap();
    assert!(error.contains("expired") && !error.contains("denied"), "an expired request is not a denial: {error}");
    assert_eq!(broker.history().last().unwrap()["status"], "expired");

    let mut mcp = broker.mcp().await;
    let result = mcp.call("get_login", json!({ "url": "https://gitlab.com", "reason": "Sign in" }), None).await;
    assert_eq!(result["status"], 404, "a site with no login gets no prompt: {result}");
    let result = mcp.call("get_login", github(), Some("ses_expiry")).await;
    assert_eq!((&result["ok"], &result["status"]), (&json!(false), &json!(403)), "{result}");
    assert!(result["error"].as_str().unwrap().contains("did not answer in time"), "{result}");
}

#[tokio::test]
async fn a_card_approval_is_for_one_use() {
    let broker = Broker::start().await;
    let request = json!({ "type": "card", "url": "https://shop.example/checkout", "reason": "Pay for order 1" });

    let (status, body) = broker.post("/secret", request.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({ "name": "Visa", "cardholder_name": "Hedi", "brand": "Visa", "number": "4111 1111 1111 4242",
                "exp_month": "12", "exp_year": "2030", "code": "123" })
    );
    let prompt = broker.phone.last_prompt();
    assert_eq!(prompt.title, "Agent wants a card (one use)");
    assert_eq!(prompt.prompt, "shop.example: card Visa (Visa •••• 4242). Reason: Pay for order 1");
    assert!(!prompt.prompt.contains("4111"));

    let (status, _) = broker.post("/secret", request).await;
    assert_eq!(status, 200);
    assert_eq!(broker.phone.prompts().len(), 2, "each use of a card needs a new approval");
}

#[tokio::test]
async fn an_identity_never_includes_id_numbers() {
    let broker = Broker::start().await;
    let request = json!({ "type": "identity", "url": "https://shop.example", "reason": "Fill the address" });

    let (status, body) = broker.post("/secret", request).await;

    assert_eq!(status, 200);
    assert_eq!(body["first_name"], "Hedi");
    assert_eq!(body["address1"], "1 Main St");
    for hidden in ["ssn", "passport_number", "license_number"] {
        assert!(body.get(hidden).is_none(), "{hidden} must not be released");
    }
    assert_eq!(broker.phone.last_prompt().prompt, "shop.example: identity Me. Reason: Fill the address");
}

#[tokio::test]
async fn requests_that_match_nothing_or_too_much_say_so() {
    let broker = Broker::start().await;

    let (status, _) = broker.post("/secret", json!({ "url": "https://unknown.example", "reason": "x" })).await;
    assert_eq!(status, 404);

    let (status, body) = broker
        .post("/secret", json!({ "type": "card", "name": "Amex", "url": "https://shop.example", "reason": "x" }))
        .await;
    assert_eq!(status, 404);
    assert_eq!(body["available"], json!(["Visa"]));

    broker.account.add_login("GitHub", "work", "work-password", "https://github.com").await;
    broker.sync().await;

    let (status, _) = broker.post("/secret", github()).await;
    assert_eq!(status, 409, "two logins match the site");
    let mut with_user = github();
    with_user["user"] = "work".into();
    let (status, body) = broker.post("/secret", with_user).await;
    assert_eq!((status, &body["username"]), (200, &json!("work")));

    assert!(broker.phone.prompts().len() == 1, "only the request that found one item asked the person");
}

#[tokio::test]
async fn bad_requests_and_a_locked_vault_are_refused_without_a_prompt() {
    let broker = Broker::start().await;

    for body in [
        json!({ "reason": "no url" }),
        json!({ "url": "https://github.com" }),
        json!({ "url": "https://github.com", "type": "note", "reason": "x" }),
    ] {
        let (status, _) = broker.post("/secret", body).await;
        assert_eq!(status, 400);
    }
    let (status, _) = broker.post("/secret", json!({ "url": "https://github.com", "reason": "x".repeat(5000) })).await;
    assert_eq!(status, 413, "a body over 4 KiB is refused");

    broker.lock().await;
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!(status, 503);
    assert!(body["error"].as_str().unwrap().contains("agent-vault unlock"));

    assert!(broker.phone.prompts().is_empty());
}

#[tokio::test]
async fn web_pages_and_foreign_hosts_are_refused() {
    let broker = Broker::start().await;

    assert_eq!(broker.post_with_headers("/secret", &[("Origin", "https://evil.example")], github()).await, 403);
    assert_eq!(broker.post_with_headers("/secret", &[("Host", "evil.example")], github()).await, 403);
    assert_eq!(broker.post_with_headers("/mcp", &[("Origin", "https://evil.example")], json!({})).await, 403);
    assert!(broker.phone.prompts().is_empty());
}

#[tokio::test]
async fn revoke_removes_the_approvals() {
    let broker = Broker::start().await;
    broker.post("/secret", github()).await;

    let (status, body) = broker.post("/revoke", json!({})).await;
    assert_eq!((status, body), (200, json!({ "ok": true })));

    broker.post("/secret", github()).await;
    assert_eq!(broker.phone.prompts().len(), 2);
}

#[tokio::test]
async fn a_password_change_is_saved_only_after_confirm() {
    let broker = Broker::start().await;

    let (status, started) =
        broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate", "length": 32 })).await;
    assert_eq!(status, 200, "{started}");
    assert_eq!(started["old_password"], "github-password");
    let new_password = started["new_password"].as_str().unwrap().to_owned();
    assert_eq!(new_password.len(), 32);
    assert_eq!((&started["name"], &started["username"]), (&json!("GitHub"), &json!("hedi")));
    assert_eq!(broker.phone.last_prompt().title, "Agent wants to CHANGE a password");
    assert_eq!(broker.phone.last_prompt().prompt, "github.com: GitHub (hedi). Reason: Rotate");

    assert_eq!(broker.item("GitHub").await["data"]["password"], "github-password", "nothing is saved yet");
    let pending = broker.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!((&pending[0]["status"], &pending[0]["op"]), (&json!("pending"), &json!("change")));
    let shown = broker.pending_show(pending[0]["id"].as_str().unwrap()).await;
    assert!(shown.success && shown.stdout.contains(&new_password), "{}", shown.stderr);

    let (status, _) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Again" })).await;
    assert_eq!(status, 409, "one open change for an item at a time");

    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!((status, body), (200, json!({ "ok": true, "saved": true })));
    assert_eq!(broker.item("GitHub").await["data"]["password"], new_password.as_str());
    assert!(broker.pending().is_empty());

    let (status, _) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 404, "a write_id works one time");
    assert!(!broker.read("broker.log").contains(&new_password));
}

#[tokio::test]
async fn a_cancelled_change_is_kept_for_the_person_and_not_saved() {
    let broker = Broker::start().await;
    let (_, started) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;

    let (status, body) = broker.post("/cancel", json!({ "write_id": started["write_id"] })).await;

    assert_eq!((status, body), (200, json!({ "ok": true, "saved": false })));
    assert_eq!(broker.item("GitHub").await["data"]["password"], "github-password");
    assert_eq!(broker.pending()[0]["status"], "cancelled");
}

#[tokio::test]
async fn a_change_is_refused_when_the_item_changed_in_the_vault() {
    let broker = Broker::start().await;
    let (_, started) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;
    let id = broker.item("GitHub").await["id"].as_str().unwrap().to_owned();
    broker.account.change_password(&id, "changed-by-the-person").await;

    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;

    assert_eq!(status, 502);
    assert_eq!(body["saved"], false);
    assert_eq!(broker.item("GitHub").await["data"]["password"], "changed-by-the-person", "nothing was saved");
    assert_eq!(broker.pending()[0]["status"], "save_failed");
    let notices = broker.phone.wait_for_notices(1).await;
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("agent-vault pending") && !notices[0].contains("github-password"));
    assert!(!broker.phone.pushes.lock().unwrap().iter().any(|push| push.to_string().contains("github.com")));
}

#[tokio::test]
async fn a_password_change_keeps_the_notes_exactly_and_the_old_password_in_the_history() {
    let broker = Broker::start().await;
    let notes = "\n# recovery codes\r\n1234 5678\r\n\n#last line ";
    let id = broker.item("GitHub").await["id"].as_str().unwrap().to_owned();
    broker.account.set_notes(&id, notes).await;
    broker.sync().await;

    let (status, started) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;
    assert_eq!(status, 200, "{started}");
    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 200, "{body}");

    let saved = broker.item("GitHub").await;
    assert_eq!(saved["data"]["password"], started["new_password"]);
    assert_eq!(saved["notes"].as_str().map(str::as_bytes), Some(notes.as_bytes()), "the notes did not change");
    assert_eq!(saved["history"][0], "github-password", "the old password is first in the history");
    assert_eq!(saved["data"]["username"], "hedi");
    assert_eq!(saved["data"]["uris"][0]["uri"], "https://github.com");
}

#[tokio::test]
async fn items_of_an_organization_and_items_with_their_own_key_are_released_and_changed() {
    let mut broker = Broker::start().await;
    broker.account.add_organization_login("Shop", "family", "shop-password", "https://shop.example").await;
    broker.account.add_login_with_own_key("Forum", "hedi", "forum-password", "https://forum.example").await;
    broker.sync().await;

    for (name, site, user, password) in [
        ("Shop", "https://shop.example", "family", "shop-password"),
        ("Forum", "https://forum.example", "hedi", "forum-password"),
    ] {
        let (status, body) = broker.post("/secret", json!({ "url": site, "reason": "Sign in" })).await;
        assert_eq!((status, &body["password"]), (200, &json!(password)), "{name}: {body}");

        let (status, started) = broker.post("/change", json!({ "url": site, "reason": "Rotate" })).await;
        assert_eq!(status, 200, "{name}: {started}");
        let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
        assert_eq!(status, 200, "{name}: {body}");
        let saved = broker.item(name).await;
        assert_eq!(saved["data"]["password"], started["new_password"], "{name}");
        assert_eq!(saved["data"]["username"], user, "{name}: the other values still decrypt");
        assert_eq!(saved["history"][0], password, "{name}");
    }
}

#[tokio::test]
async fn a_new_login_is_saved_after_confirm() {
    let broker = Broker::start().await;
    let request = json!({ "url": "https://new.example/signup?x=1", "user": "me@example.com", "reason": "Sign up", "symbols": false });

    let (status, started) = broker.post("/create", request.clone()).await;
    assert_eq!(status, 200, "{started}");
    let password = started["password"].as_str().unwrap();
    assert!(password.len() == 24 && password.chars().all(char::is_alphanumeric));
    assert_eq!(broker.phone.last_prompt().title, "Agent wants to SAVE a new login");
    assert_eq!(
        broker.phone.last_prompt().prompt,
        "new.example: new login new.example (me@example.com). Reason: Sign up"
    );

    let (status, _) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 200);
    let saved = broker.item("new.example").await;
    assert_eq!(saved["data"]["username"], "me@example.com");
    assert_eq!(saved["data"]["password"], password);
    assert_eq!(saved["data"]["uris"], json!([{ "uri": "https://new.example", "match_type": null }]));

    let (status, _) = broker.post("/create", request).await;
    assert_eq!(status, 409, "the login now exists");
    let (status, _) = broker.post("/create", json!({ "url": "https://new.example", "reason": "no user" })).await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn a_totp_key_is_saved_to_a_login_after_confirm_and_the_password_stays() {
    let broker = Broker::start().await;
    let request = json!({ "url": "https://github.com", "totp": "jbsw y3dp ehpk 3pxp", "reason": "Turn on 2FA" });

    let (status, started) = broker.post("/totp", request.clone()).await;
    assert_eq!(status, 200, "{started}");
    assert!(common::mail_codes().contains(&started["code"].as_str().unwrap().to_owned()), "{started}");
    assert!(started.get("new_password").is_none() && started.get("old_password").is_none());
    assert_eq!(broker.phone.last_prompt().title, "Agent wants to SAVE a TOTP key");
    assert_eq!(broker.phone.last_prompt().prompt, "github.com: GitHub (hedi). Reason: Turn on 2FA");
    assert_eq!(broker.item("GitHub").await["data"]["totp"], Value::Null, "nothing is saved yet");
    assert_eq!(broker.pending()[0]["op"], "totp");

    let (status, _) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;
    assert_eq!(status, 409, "one open change for an item at a time");

    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!((status, body), (200, json!({ "ok": true, "saved": true })));
    let saved = broker.item("GitHub").await;
    assert_eq!(saved["data"]["totp"], "JBSWY3DPEHPK3PXP");
    assert_eq!(saved["data"]["password"], "github-password");
    assert!(!broker.read("broker.log").contains("JBSWY3DPEHPK3PXP"));

    let (status, body) =
        broker.post("/secret", json!({ "url": "https://github.com", "reason": "Sign in", "totp": true })).await;
    assert_eq!(status, 200, "{body}");
    assert!(common::mail_codes().contains(&body["totp"].as_str().unwrap().to_owned()));

    let (status, _) = broker.post("/totp", request).await;
    assert_eq!(status, 200);
    assert_eq!(broker.phone.last_prompt().title, "Agent wants to REPLACE a TOTP key");

    for bad in [
        json!({ "url": "https://github.com", "reason": "x" }),
        json!({ "url": "https://github.com", "reason": "x", "totp": "not base32!" }),
    ] {
        let (status, _) = broker.post("/totp", bad).await;
        assert_eq!(status, 400);
    }
}

#[tokio::test]
async fn a_totp_key_is_not_saved_when_the_key_changed_in_the_vault() {
    let broker = Broker::start().await;
    let (_, started) =
        broker.post("/totp", json!({ "url": "https://mail.example", "totp": "GEZDGNBV", "reason": "New key" })).await;
    assert_eq!(broker.phone.last_prompt().title, "Agent wants to REPLACE a TOTP key");
    let id = broker.item("Mail").await["id"].as_str().unwrap().to_owned();
    broker.account.set_totp(&id, "otpauth://totp/Mail:hedi?secret=MFRGGZDF").await;

    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;

    assert_eq!((status, &body["saved"]), (502, &json!(false)), "{body}");
    assert_eq!(broker.item("Mail").await["data"]["totp"], "otpauth://totp/Mail:hedi?secret=MFRGGZDF");
    let shown = broker.pending_show(broker.pending()[0]["id"].as_str().unwrap()).await;
    assert!(shown.stdout.contains("GEZDGNBV") && shown.stdout.contains(common::MAIL_TOTP), "{}", shown.stdout);
}

#[tokio::test]
async fn a_new_login_is_saved_with_its_totp_key() {
    let broker = Broker::start().await;
    let request = json!({ "url": "https://new.example", "user": "me", "totp": common::MAIL_TOTP, "reason": "Sign up" });

    let (status, started) = broker.post("/create", request).await;
    assert_eq!(status, 200, "{started}");
    assert!(common::mail_codes().contains(&started["code"].as_str().unwrap().to_owned()));
    assert_eq!(
        broker.phone.last_prompt().prompt,
        "new.example: new login new.example (me) with a TOTP key. Reason: Sign up"
    );

    let (status, _) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 200);
    let saved = broker.item("new.example").await;
    assert_eq!((&saved["data"]["totp"], &saved["data"]["password"]), (&json!(common::MAIL_TOTP), &started["password"]));
}

#[tokio::test]
async fn a_code_for_a_key_from_the_agent_needs_no_approval_and_no_unlocked_vault() {
    let broker = Broker::start().await;
    broker.lock().await;

    let (status, body) = broker.post("/code", json!({ "secret": common::MAIL_TOTP })).await;

    assert_eq!(status, 200, "{body}");
    assert!(common::mail_codes().contains(&body["code"].as_str().unwrap().to_owned()));
    assert!(broker.phone.prompts().is_empty());
    let (status, _) = broker.post("/code", json!({ "secret": "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP" })).await;
    assert_eq!(status, 400);
}

#[tokio::test]
async fn an_unconfirmed_change_is_reported_after_a_restart() {
    let mut broker = Broker::start().await;
    let (_, started) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;
    assert_eq!(broker.pending()[0]["status"], "pending");

    broker.restart().await;

    let notices = broker.phone.wait_for_notices(1).await;
    assert_eq!(notices.len(), 1, "the person is told about the interrupted change");
    assert!(notices[0].contains("github.com") && notices[0].contains("agent-vault pending"));
    assert_eq!(broker.pending()[0]["status"], "interrupted");
    let (status, _) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 404, "a change does not survive a restart as confirmable");
    assert_eq!(broker.item("GitHub").await["data"]["password"], "github-password");

    broker.unlock().await;
    let shown = broker.pending_show(started["write_id"].as_str().unwrap()).await;
    let new_password = started["new_password"].as_str().unwrap();
    assert!(shown.success && shown.stdout.contains(new_password), "the new password is not lost: {}", shown.stderr);
    let (status, started) = broker.post("/change", json!({ "url": "https://github.com", "reason": "Rotate" })).await;
    assert_eq!(status, 200, "{started}");
    let (status, body) = broker.post("/confirm", json!({ "write_id": started["write_id"] })).await;
    assert_eq!(status, 200, "the saved login still works after the restart: {body}");
    assert_eq!(broker.item("GitHub").await["data"]["password"], started["new_password"]);
}

#[tokio::test]
async fn a_login_asks_for_the_code_of_an_authenticator_app() {
    const SECRET: &str = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TF";
    let broker = Broker::start_logged_out().await;
    broker.account.enable_authenticator(SECRET).await;
    let code = {
        let secret = totp_rs::Secret::Encoded(SECRET.into()).to_bytes().unwrap();
        totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret).generate_current().unwrap()
    };
    let account = &broker.account;
    let login = ["login", &account.server, "--email", &account.email, "--password-stdin"];

    let refused = broker.run(&login, &format!("{}\n000000\n", account.password)).await;
    assert!(!refused.success, "a wrong code does not log in");
    assert!(refused.stderr.contains("authenticator app"), "the person is asked for the code: {}", refused.stderr);
    assert_eq!(broker.health().await["state"], "logged_out");

    let run = broker.run(&login, &format!("{}\n{code}\n", account.password)).await;
    assert!(run.success, "{}", run.stderr);
    assert_eq!(broker.health().await["state"], "unlocked");
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")));
}

#[tokio::test]
async fn the_mcp_tools_use_the_same_rules_and_keep_sessions_apart() {
    let broker = Broker::start().await;
    let mut mcp = broker.mcp().await;

    assert_eq!(
        mcp.tools().await,
        [
            "cancel_write",
            "change_password",
            "confirm_write",
            "get_card",
            "get_identity",
            "get_login",
            "one_time_code",
            "revoke_approvals",
            "save_new_login",
            "save_totp",
            "status"
        ]
    );
    assert_eq!(mcp.call("status", json!({}), None).await, json!({ "ok": true, "unlocked": true, "state": "unlocked" }));

    let login = mcp.call("get_login", github(), Some("ses_aaaa1111")).await;
    assert_eq!(login, json!({ "name": "GitHub", "username": "hedi", "password": "github-password", "ok": true }));
    assert_eq!(
        broker.phone.last_prompt().prompt,
        "[session …1111] github.com: GitHub (hedi). Reason: Sign in to check Actions"
    );

    mcp.call("get_login", github(), Some("ses_aaaa1111")).await;
    assert_eq!(broker.phone.prompts().len(), 1, "the same session reuses its approval");
    mcp.call("get_login", github(), Some("ses_bbbb2222")).await;
    assert_eq!(broker.phone.prompts().len(), 2, "another session must ask again");

    let started = mcp
        .call("change_password", json!({ "url": "https://github.com", "reason": "Rotate" }), Some("ses_aaaa1111"))
        .await;
    assert_eq!(started["ok"], true, "{started}");
    let stolen = mcp.call("confirm_write", json!({ "write_id": started["write_id"] }), Some("ses_bbbb2222")).await;
    assert_eq!(
        (&stolen["ok"], &stolen["status"]),
        (&json!(false), &json!(404)),
        "only the session that started a change confirms it"
    );
    let saved = mcp.call("confirm_write", json!({ "write_id": started["write_id"] }), Some("ses_aaaa1111")).await;
    assert_eq!(saved, json!({ "ok": true, "saved": true }));

    let code = mcp.call("one_time_code", json!({ "secret": "JBSWY3DPEHPK3PXP" }), None).await;
    assert_eq!((&code["ok"], code["code"].as_str().map(str::len)), (&json!(true), Some(6)), "{code}");
    let started = mcp
        .call(
            "save_totp",
            json!({ "url": "https://github.com", "secret": "JBSWY3DPEHPK3PXP", "reason": "Turn on 2FA" }),
            Some("ses_aaaa1111"),
        )
        .await;
    assert_eq!(started["code"], code["code"], "{started}");
    let saved = mcp.call("confirm_write", json!({ "write_id": started["write_id"] }), Some("ses_aaaa1111")).await;
    assert_eq!(saved, json!({ "ok": true, "saved": true }));

    broker.phone.set_phone(Phone::Denies);
    let denied =
        mcp.call("get_card", json!({ "url": "https://shop.example", "reason": "Pay" }), Some("ses_aaaa1111")).await;
    assert_eq!((&denied["ok"], &denied["status"]), (&json!(false), &json!(403)));
    assert!(denied.get("number").is_none());
}

#[tokio::test]
async fn without_a_paired_device_a_request_is_refused_at_once_and_the_person_is_told_what_to_do() {
    let options = Options { phone: false, default_paths: true, ..Options::default() };
    let broker = Broker::start_with_options(options).await;

    let (status, body) = broker.post("/secret", github()).await;

    assert_eq!(status, 503, "nobody can approve, so the agent is told at once: {body}");
    assert!(body["error"].as_str().unwrap().contains("agent-vault device add"), "{body}");
    assert_eq!(broker.events("nobody_to_ask").len(), 1);
}

#[tokio::test]
async fn an_account_with_argon2id_logs_in_locks_and_unlocks_also_offline() {
    let mut server = Server::start();
    let broker = Broker::launch(&server.url, Options { kdf: Kdf::Argon2id, ..Options::default() }).await;
    broker.login().await;
    let session: Value = serde_json::from_str(&broker.read("session.json")).unwrap();
    assert_eq!((&session["kdf"], &session["memory"]), (&json!("1"), &json!(15)), "the server uses Argon2id: {session}");
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "{body}");

    broker.lock().await;
    let wrong = broker.unlock_with("not the master password").await;
    assert!(!wrong.success && wrong.stderr.contains("master password is wrong"), "{}", wrong.stderr);
    broker.unlock().await;
    assert_eq!(broker.health().await["state"], "unlocked");

    broker.lock().await;
    server.stop();
    broker.unlock().await;
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "{body}");
}

#[tokio::test]
async fn a_saved_login_that_the_server_refuses_says_to_log_in_again_and_reads_still_work() {
    let mut broker = Broker::start().await;
    let file = broker.dir.join("session.json");
    let mut session: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    session["refresh_token"] = "a-token-that-the-server-never-issued".into();
    std::fs::write(&file, session.to_string()).unwrap();

    broker.restart().await;
    broker.unlock().await;
    let sync = broker.run(&["sync"], "").await;
    assert!(!sync.success, "{}", sync.stdout);
    assert_eq!(sync.stderr.trim(), "The server no longer accepts the saved login. Run 'agent-vault login' again.");
    let status = broker.run(&["status"], "").await;
    assert!(status.stdout.contains("no longer accepts the saved login"), "{}", status.stdout);
    assert_eq!(broker.events("login_refused").len(), 1);

    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "the items on disk still work: {body}");

    broker.login().await;
    broker.sync().await;
    let status = broker.run(&["status"], "").await;
    assert!(!status.stdout.contains("no longer accepts"), "{}", status.stdout);
}

#[tokio::test]
async fn the_person_reads_the_history_and_removes_the_approvals_from_the_terminal() {
    let broker = Broker::start().await;
    assert!(broker.run(&["history"], "").await.stdout.contains("No history yet."));
    assert_eq!(broker.post("/secret", github()).await.0, 200);

    let history = broker.run(&["history", "5"], "").await;

    assert!(history.success, "{}", history.stderr);
    let lines: Vec<&str> = history.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", history.stdout);
    assert!(lines[0].starts_with("TIME") && lines[0].ends_with("PROMPT"), "{}", lines[0]);
    for shown in ["approved", "phone", "Agent wants a password", "github.com: GitHub (hedi). Reason: Sign in"] {
        assert!(lines[1].contains(shown), "{shown} is not in: {}", lines[1]);
    }

    let revoked = broker.run(&["revoke"], "").await;
    assert!(revoked.success, "{}", revoked.stderr);
    broker.phone.set_phone(Phone::Denies);
    assert_eq!(broker.post("/secret", github()).await.0, 403, "the earlier approval is gone");
    assert_eq!(broker.health().await["state"], "unlocked");
}

/// The lines that a person types at a first login to the cloud: the email address comes from
/// `--email`, then the master password, and the API key when the command asks for it.
fn cloud_login(broker: &Broker, cloud: &cloud::Cloud) -> ([String; 5], String) {
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"].map(str::to_owned);
    (args, format!("{}\n{}\n{}\n", broker.account.password, cloud::CLIENT_ID, cloud::CLIENT_SECRET))
}

#[tokio::test]
async fn a_first_login_to_the_cloud_registers_the_device_with_the_api_key() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::RegisterFirst).await;
    let (args, typed) = cloud_login(&broker, &cloud);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let run = broker.run(&args, &typed).await;

    assert!(run.success, "the login asks for the API key and then works: {}", run.stderr);
    assert!(run.stderr.contains("personal API key"), "the person is told what the server wants: {}", run.stderr);
    assert_eq!(broker.health().await["state"], "unlocked");
    let seen = cloud.devices_seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3, "a login, the registration, and the login again: {seen:?}");
    assert!(seen.iter().all(|device| device == &seen[0]), "each step must name the same device: {seen:?}");
    for file in ["account.json", "session.json", "vault-cache.json", "device-id", "broker.log"] {
        assert!(!broker.read(file).contains(cloud::CLIENT_SECRET), "{file} holds the API key");
    }
}

#[tokio::test]
async fn the_device_keeps_its_name_when_a_first_login_stops_half_way() {
    let mut broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::RegisterFirst).await;
    let email = broker.account.email.clone();

    // The person has no API key at hand, and stops. Later the broker starts again.
    let stopped = broker
        .run(&["login", &cloud.url, "--email", &email, "--password-stdin"], &format!("{}\n", broker.account.password))
        .await;
    assert!(!stopped.success);
    broker.restart().await;
    let registered = broker
        .run(
            &["register", &cloud.url, "--email", &email, "--password-stdin"],
            &format!("{}\n{}\n", cloud::CLIENT_ID, cloud::CLIENT_SECRET),
        )
        .await;
    assert!(registered.success, "'agent-vault register' gives the API key by itself: {}", registered.stderr);
    let run = broker
        .run(&["login", &cloud.url, "--email", &email, "--password-stdin"], &format!("{}\n", broker.account.password))
        .await;

    assert!(run.success, "the login works without a second registration: {}", run.stderr);
    let seen = cloud.devices_seen.lock().unwrap().clone();
    assert!(seen.iter().all(|device| device == &seen[0]), "the same device before and after the restart: {seen:?}");
    assert_eq!(cloud.registered.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_wrong_api_key_is_refused_and_nothing_is_saved() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::RegisterFirst).await;
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"];

    let run = broker.run(&args, &format!("{}\n{}\nnot-the-secret\n", broker.account.password, cloud::CLIENT_ID)).await;

    assert!(!run.success && run.stderr.contains("refused the API key"), "{}", run.stderr);
    assert_eq!(broker.health().await["state"], "logged_out");
    assert!(broker.read("session.json").is_empty(), "no login is saved");
}

#[tokio::test]
async fn a_refusal_that_the_broker_does_not_know_is_shown_in_the_servers_words() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::Unknown).await;
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"];

    let run = broker.run(&args, &format!("{}\n", broker.account.password)).await;

    assert!(!run.success);
    assert!(run.stderr.contains("This organization needs single sign-on"), "the person sees why: {}", run.stderr);
    assert!(run.stderr.contains("Log in with single sign-on."), "{}", run.stderr);
    assert!(!run.stderr.contains(&broker.account.password));
    assert_eq!(broker.health().await["state"], "logged_out");
}

#[tokio::test]
async fn a_new_device_logs_in_to_the_cloud_with_the_code_from_the_email() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::EmailCode).await;
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"];

    let run = broker.run(&args, &format!("{}\n{}\n", broker.account.password, cloud::EMAIL_CODE)).await;

    assert!(run.success, "the login asks for the code and then works: {}", run.stderr);
    assert!(run.stderr.contains("verification code to your email"), "the person is told to look: {}", run.stderr);
    assert_eq!(*cloud.emails_sent.lock().unwrap(), 1, "one login attempt, so one email");
    assert_eq!(broker.health().await["state"], "unlocked");
    let (status, body) = broker.post("/secret", github()).await;
    assert_eq!((status, &body["password"]), (200, &json!("github-password")), "{body}");

    // The server knows the device now: the next login needs no code.
    broker.lock().await;
    let again = broker.run(&args, &format!("{}\n", broker.account.password)).await;
    assert!(again.success, "{}", again.stderr);
    assert_eq!(*cloud.emails_sent.lock().unwrap(), 1, "no second email");
}

#[tokio::test]
async fn a_wrong_code_from_the_email_does_not_log_in() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::EmailCode).await;
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"];

    let run = broker.run(&args, &format!("{}\n000000\n", broker.account.password)).await;

    assert!(!run.success && run.stderr.contains("refused the verification code"), "{}", run.stderr);
    assert_eq!(broker.health().await["state"], "logged_out");
    assert!(broker.read("session.json").is_empty(), "no login is saved");
}

#[tokio::test]
async fn a_wrong_master_password_at_the_cloud_is_called_a_wrong_password() {
    let broker = Broker::start_logged_out().await;
    let cloud = cloud::start(&broker.account.server, cloud::Refusal::EmailCode).await;
    let args = ["login", &cloud.url, "--email", &broker.account.email, "--password-stdin"];

    let run = broker.run(&args, "not the master password\n").await;

    assert!(!run.success && run.stderr.contains("Username or password is incorrect"), "{}", run.stderr);
    assert_eq!(*cloud.emails_sent.lock().unwrap(), 0, "a wrong password gets no email");
}

#[tokio::test]
async fn a_second_broker_that_cannot_start_does_not_break_the_one_that_runs() {
    let broker = Broker::start().await;

    // The same command as the service runs, with the same settings: the port is taken.
    let second = broker.run(&[], "").await;

    assert!(!second.success, "a second broker on the same port must stop");
    assert!(second.stderr.contains("Cannot listen on 127.0.0.1"), "{}", second.stderr);
    let status = broker.run(&["status"], "").await;
    assert!(status.success, "the commands of the running broker stopped working: {}", status.stderr);
    assert!(status.stdout.contains("The vault is unlocked"), "{}", status.stdout);
    assert_eq!(broker.health().await["state"], "unlocked");
}

#[tokio::test]
async fn a_second_broker_on_another_port_does_not_take_the_files_of_the_one_that_runs() {
    let broker = Broker::start().await;
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();

    // The port is free, so only the control socket shows that a broker already uses these files.
    let second = broker.run_with(&[("AGENT_VAULT_PORT", &free)], &[], "").await;

    assert!(!second.success, "a second broker on the same files must stop: {}", second.stderr);
    assert!(second.stderr.contains("another broker uses this socket"), "{}", second.stderr);
    let status = broker.run(&["status"], "").await;
    assert!(status.success && status.stdout.contains("The vault is unlocked"), "{} {}", status.stdout, status.stderr);
}
