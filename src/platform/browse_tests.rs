use std::{
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::browse::{Browse, BrowseError, Tab};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const INIT_REPLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}"#;
const CALL_REPLY: &str = r#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"one"},{"type":"image"},{"type":"text","text":"two"}],"isError":true}}"#;

struct Fake {
    dir: PathBuf,
    program: PathBuf,
}

impl Fake {
    fn new(body: &str) -> Fake {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "agent-vault-browse-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("browse");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Fake { dir, program }
    }

    /// Another test can fork while this script is still open for writing. Then the first
    /// start fails with "text file busy", so the start tries again.
    async fn start(&self) -> Result<Browse, BrowseError> {
        for _ in 0..5 {
            match Browse::start(&self.program).await {
                Err(BrowseError::NotFound) => tokio::time::sleep(Duration::from_millis(50)).await,
                other => return other,
            }
        }
        Browse::start(&self.program).await
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answering(prefix: &str) -> Fake {
    Fake::new(&format!("read line\n{prefix}echo '{INIT_REPLY}'\nread line\nread line\necho '{CALL_REPLY}'\nsleep 1"))
}

#[tokio::test(flavor = "current_thread")]
async fn execute_returns_text_and_error_flag() {
    let fake = answering("");
    let mut browse = fake.start().await.unwrap();
    let output = browse.execute(&Tab::Id(3), "return 1", Duration::from_secs(2)).await.unwrap();
    assert!(output.is_error);
    assert_eq!(output.text, "one\ntwo");
    assert_eq!(format!("{output:?}"), "Output { is_error: true, text: <7 bytes> }");
}

#[tokio::test(flavor = "current_thread")]
async fn skips_noise_before_the_response() {
    let noise = r#"echo 'not json'; echo '{"jsonrpc":"2.0","method":"notifications/message","params":{}}'; echo '{"jsonrpc":"2.0","id":9,"result":{}}'; "#;
    let fake = answering(noise);
    let mut browse = fake.start().await.unwrap();
    let output = browse.execute(&Tab::Name("work-mail".into()), "return 1", Duration::from_secs(2)).await.unwrap();
    assert_eq!(output.text, "one\ntwo");
}

#[tokio::test(flavor = "current_thread")]
async fn missing_program_is_not_found() {
    let result = Browse::start(Path::new("/nonexistent/agent-vault/browse")).await;
    assert_eq!(result.err(), Some(BrowseError::NotFound));
}

#[tokio::test(flavor = "current_thread")]
async fn silent_server_times_out_and_stays_broken() {
    let fake = Fake::new(&format!("read line\necho '{INIT_REPLY}'\nread line\nread line\nsleep 5"));
    let mut browse = fake.start().await.unwrap();
    let result = browse.execute(&Tab::Id(1), "return 1", Duration::from_millis(100)).await;
    assert_eq!(result.err(), Some(BrowseError::Timeout));
    let result = browse.execute(&Tab::Id(1), "return 1", Duration::from_millis(100)).await;
    assert_eq!(result.err(), Some(BrowseError::Unavailable));
}

#[tokio::test(flavor = "current_thread")]
async fn ended_process_is_unavailable() {
    let fake = Fake::new("exit 0");
    assert_eq!(fake.start().await.err(), Some(BrowseError::Unavailable));
}

#[tokio::test(flavor = "current_thread")]
async fn long_line_is_unavailable() {
    let fake = Fake::new("read line\nhead -c 1100000 /dev/zero | tr '\\0' 'a'\necho\nsleep 1");
    assert_eq!(fake.start().await.err(), Some(BrowseError::Unavailable));
}
