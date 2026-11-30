//! The iPhone app's connection to the broker: `crates/client` behind a C interface that Swift
//! calls. Commands go in as JSON, and each new state comes out as JSON to a callback.

use std::{
    ffi::{CStr, CString, c_char, c_void},
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use agent_vault_client::{Busy, Command, Link, Options, Snapshot, Vault};
use agent_vault_protocol::{Password, PushRegistration};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

/// Gets each new state as JSON. The text is valid only during the call.
pub type PublishFn = extern "C" fn(snapshot: *const c_char, context: *mut c_void);

pub struct Handle {
    commands: UnboundedSender<Command>,
}

/// Swift keeps the context alive as long as the app runs, and its callback may run on any thread.
struct Context(*mut c_void);
unsafe impl Send for Context {}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Pair { ticket: String },
    Unpair,
    Approve { id: String },
    Deny { id: String },
    LoadHistory,
    Unlock { password: String },
    Lock,
    DismissNotice,
    RegisterPush { push: PushRegistration },
    RegisterActivity { id: String, token: String },
    Reconnect,
}

fn command(text: &str) -> Option<Command> {
    Some(match serde_json::from_str(text).ok()? {
        Request::Pair { ticket } => Command::Pair(ticket.trim().to_owned()),
        Request::Unpair => Command::Unpair,
        Request::Approve { id } => Command::Approve(id),
        Request::Deny { id } => Command::Deny(id),
        Request::LoadHistory => Command::LoadHistory,
        Request::Unlock { password } => Command::UnlockVault(Password::new(password)),
        Request::Lock => Command::LockVault,
        Request::DismissNotice => Command::DismissNotice,
        Request::RegisterPush { push } => Command::RegisterPush(push),
        Request::RegisterActivity { id, token } => Command::RegisterActivity { id, token },
        Request::Reconnect => Command::Reconnect,
    })
}

fn snapshot_json(snap: &Snapshot) -> Value {
    let (link, offline) = match &snap.link {
        Link::Connecting => ("connecting", None),
        Link::NotPaired => ("not_paired", None),
        Link::Connected => ("connected", None),
        Link::Offline(why) => ("offline", Some(why.clone())),
    };
    let vault = match snap.vault {
        Vault::Unknown => "unknown",
        Vault::LoggedOut => "logged_out",
        Vault::Locked => "locked",
        Vault::Unlocked => "unlocked",
    };
    let busy = snap.busy.as_ref().map(|busy| match busy {
        Busy::Pair => json!({ "kind": "pair" }),
        Busy::Unpair => json!({ "kind": "unpair" }),
        Busy::Unlock => json!({ "kind": "unlock" }),
        Busy::Lock => json!({ "kind": "lock" }),
        Busy::Update => json!({ "kind": "update" }),
        Busy::Approve(id) => json!({ "kind": "approve", "id": id }),
        Busy::Deny(id) => json!({ "kind": "deny", "id": id }),
    });
    json!({
        "link": link,
        "offline_reason": offline,
        "vault": vault,
        "items": snap.items,
        "busy": busy,
        "notice": snap.notice.as_ref().map(|n| json!({ "text": n.text, "error": n.error })),
        "history": snap.history,
        "unlock_error": snap.unlock_error,
        "pair_error": snap.pair_error,
    })
}

fn text(pointer: *const c_char) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(pointer) }.to_str().ok().map(str::to_owned)
}

/// Starts the connection. `dir` holds the device key and the saved broker. Returns null when an
/// argument is not valid UTF-8.
///
/// # Safety
/// `dir` and `device_name` must be valid C strings. `context` must stay valid while the app runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vc_start(
    dir: *const c_char,
    device_name: *const c_char,
    publish: PublishFn,
    context: *mut c_void,
) -> *mut Handle {
    let (Some(dir), Some(device_name)) = (text(dir), text(device_name)) else {
        return std::ptr::null_mut();
    };
    let context = std::sync::Mutex::new(Context(context));
    let commands = agent_vault_client::start(Options {
        dir: PathBuf::from(dir),
        // A build named `dev` never asks the broker for updates: the App Store updates this app.
        build: "dev".into(),
        device_name,
        auto_update: Arc::new(AtomicBool::new(false)),
        install: Box::new(|_| Err("The iPhone app does not update itself.".into())),
        publish: Box::new(move |snap| {
            let Ok(json) = CString::new(snapshot_json(&snap).to_string()) else { return };
            let context = context.lock().unwrap();
            publish(json.as_ptr(), context.0);
        }),
        local_broker: None,
    });
    Box::into_raw(Box::new(Handle { commands }))
}

/// Sends one command as JSON, for example `{"op":"approve","id":"..."}`. Returns false when the
/// command is not valid.
///
/// # Safety
/// `handle` must come from `vc_start`, and `command` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vc_send(handle: *mut Handle, command_json: *const c_char) -> bool {
    let Some(handle) = (unsafe { handle.as_ref() }) else { return false };
    let Some(command) = text(command_json).as_deref().and_then(command) else { return false };
    handle.commands.send(command).is_ok()
}

#[cfg(test)]
mod tests {
    use agent_vault_client::Notice;
    use agent_vault_protocol::{Item, Parts};

    use super::*;

    #[test]
    fn each_command_reads_from_json() {
        assert!(matches!(command(r#"{"op":"approve","id":"a1"}"#), Some(Command::Approve(id)) if id == "a1"));
        assert!(matches!(command(r#"{"op":"pair","ticket":" av1.x.y\n"}"#), Some(Command::Pair(t)) if t == "av1.x.y"));
        assert!(
            matches!(command(r#"{"op":"unlock","password":"pw"}"#), Some(Command::UnlockVault(p)) if p.expose() == "pw")
        );
        for op in ["unpair", "load_history", "lock", "dismiss_notice"] {
            assert!(command(&format!(r#"{{"op":"{op}"}}"#)).is_some(), "{op}");
        }
        let push = r#"{"op":"register_push","push":{"environment":"sandbox","public_key":"k","token":"ab"}}"#;
        assert!(matches!(command(push), Some(Command::RegisterPush(p)) if p.token.as_deref() == Some("ab")));
        let activity = r#"{"op":"register_activity","id":"r1","token":"cd"}"#;
        assert!(matches!(command(activity), Some(Command::RegisterActivity { id, .. }) if id == "r1"));
        assert!(command(r#"{"op":"install_update"}"#).is_none());
        assert!(command("not json").is_none());
    }

    #[test]
    fn a_snapshot_has_what_the_screens_show() {
        let snap = Snapshot {
            link: Link::Offline("No route".into()),
            vault: Vault::Locked,
            items: vec![Item {
                id: "r1".into(),
                title: "Agent wants a password".into(),
                prompt: "github.com: GitHub (hedi). Reason: Sign in".into(),
                expires_in: 170,
                parts: Some(Parts {
                    kind: "password".into(),
                    caller: "diamondcatz …4f2a".into(),
                    host: "github.com".into(),
                    item: "GitHub (hedi)".into(),
                    reason: "Sign in".into(),
                }),
            }],
            busy: Some(Busy::Approve("r1".into())),
            notice: Some(Notice { text: "Approved.".into(), error: false }),
            ..Snapshot::default()
        };
        let json = snapshot_json(&snap);
        assert_eq!((&json["link"], &json["offline_reason"]), (&json!("offline"), &json!("No route")));
        assert_eq!(json["vault"], "locked");
        assert_eq!(json["items"][0]["parts"]["host"], "github.com");
        assert_eq!(json["busy"], json!({ "kind": "approve", "id": "r1" }));
        assert_eq!(json["notice"]["error"], false);
        assert_eq!(json["history"], Value::Null);
    }
}
