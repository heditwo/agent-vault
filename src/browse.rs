//! The client for `browse`, the program that drives the person's browser. The broker starts
//! `browse mcp` and talks to it with JSON-RPC lines on stdin and stdout. The code that the
//! broker sends can hold a secret. So this module never logs the code, the text that `browse`
//! returns, or the error output of `browse`, and its errors have no text from them.

use std::{
    ffi::OsStr,
    fmt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

const START_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(test))]
const REPLY_GRACE: Duration = Duration::from_secs(5);
#[cfg(test)]
const REPLY_GRACE: Duration = Duration::from_millis(300);
/// A line longer than this means that `browse` is broken. The limit keeps it from filling memory.
const MAX_LINE_BYTES: usize = 1024 * 1024;
const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_TAB_NAME_CHARS: usize = 64;

/// A browser tab: the number that `browse` gave to it, or a name that the person gave to it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Tab {
    Id(u64),
    Name(String),
}

impl Tab {
    pub fn is_valid(&self) -> bool {
        match self {
            Tab::Id(_) => true,
            Tab::Name(name) => {
                (1..=MAX_TAB_NAME_CHARS).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            }
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Tab::Id(id) => json!(id),
            Tab::Name(name) => json!(name),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowseError {
    /// The program is missing or does not start.
    NotFound,
    /// The start failed, the process ended, a pipe closed, or `browse` broke the protocol.
    Unavailable,
    Timeout,
}

/// The result of one tool call. The text can hold a secret, so `Debug` does not show it.
pub struct Output {
    pub is_error: bool,
    pub text: String,
    /// The whole JSON-RPC result as browse sent it, for the scrub.
    pub raw: String,
}

impl fmt::Debug for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Output {{ is_error: {}, text: <{} bytes> }}", self.is_error, self.text.len())
    }
}

/// A running `browse mcp` process. After an error the connection is not in a known state, so
/// every later call fails with `Unavailable`. The caller starts a new one.
pub struct Browse {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    broken: bool,
    /// The version that browse gave at the start.
    pub version: String,
}

impl Browse {
    pub async fn start(program: &Path) -> Result<Browse, BrowseError> {
        let mut child = Command::new(program)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| BrowseError::NotFound)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(BrowseError::Unavailable);
        };
        let mut browse =
            Browse { child, stdin, stdout: BufReader::new(stdout), next_id: 1, broken: false, version: String::new() };
        match timeout(START_TIMEOUT, browse.initialize()).await {
            Ok(Ok(())) => Ok(browse),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(BrowseError::Timeout),
        }
    }

    pub async fn execute(&mut self, tab: &Tab, code: &str, timeout_after: Duration) -> Result<Output, BrowseError> {
        let timeout_ms = u64::try_from(timeout_after.as_millis()).unwrap_or(u64::MAX);
        let arguments = json!({ "tab": tab.to_json(), "code": code, "timeoutMs": timeout_ms });
        self.tool("execute", arguments, timeout_after).await
    }

    /// `execute` without a tab, for a check of browse itself.
    pub async fn execute_without_tab(&mut self, code: &str, timeout_after: Duration) -> Result<Output, BrowseError> {
        let timeout_ms = u64::try_from(timeout_after.as_millis()).unwrap_or(u64::MAX);
        self.tool("execute", json!({ "code": code, "timeoutMs": timeout_ms }), timeout_after).await
    }

    pub async fn tool(&mut self, name: &str, arguments: Value, timeout_after: Duration) -> Result<Output, BrowseError> {
        if self.broken {
            return Err(BrowseError::Unavailable);
        }
        let params = json!({ "name": name, "arguments": arguments });
        let result = match timeout(timeout_after + REPLY_GRACE, self.call("tools/call", params)).await {
            Ok(result) => result,
            Err(_) => Err(BrowseError::Timeout),
        };
        if result.is_err() {
            self.broken = true;
        }
        Ok(parse_output(&result?))
    }

    async fn initialize(&mut self) -> Result<(), BrowseError> {
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "agent-vault", "version": env!("CARGO_PKG_VERSION") },
        });
        let result = self.call("initialize", params).await?;
        self.version = result["serverInfo"]["version"].as_str().unwrap_or("unknown").chars().take(40).collect();
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, BrowseError> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })).await?;
        let mut line = Vec::new();
        loop {
            self.read_line(&mut line).await?;
            let Ok(mut message) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            if message.get("method").is_some() {
                // The server waits for an answer to its own request. No request is supported.
                if let Some(request_id) = message.get("id") {
                    let refusal = json!({
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "error": { "code": -32601, "message": "Method not found" },
                    });
                    self.send(&refusal).await?;
                }
                continue;
            }
            if message.get("id") != Some(&json!(id)) {
                continue;
            }
            if message.get("error").is_some() {
                return Err(BrowseError::Unavailable);
            }
            return Ok(message["result"].take());
        }
    }

    async fn send(&mut self, message: &Value) -> Result<(), BrowseError> {
        let mut line = serde_json::to_vec(message).map_err(|_| BrowseError::Unavailable)?;
        line.push(b'\n');
        self.stdin.write_all(&line).await.map_err(|_| BrowseError::Unavailable)?;
        self.stdin.flush().await.map_err(|_| BrowseError::Unavailable)
    }

    async fn read_line(&mut self, line: &mut Vec<u8>) -> Result<(), BrowseError> {
        line.clear();
        let limit = MAX_LINE_BYTES as u64 + 1;
        let read = (&mut self.stdout).take(limit).read_until(b'\n', line).await;
        match read {
            Ok(0) | Err(_) => Err(BrowseError::Unavailable),
            Ok(_) if line.len() > MAX_LINE_BYTES => Err(BrowseError::Unavailable),
            Ok(_) => Ok(()),
        }
    }
}

impl Drop for Browse {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn parse_output(result: &Value) -> Output {
    let text = result["content"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|item| item["type"] == "text")
                .filter_map(|item| item["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    Output { is_error: result["isError"].as_bool().unwrap_or(false), text, raw: result.to_string() }
}

/// Where the `browse` program is: the configured path; else the first executable `browse` in
/// `PATH`; else `$HOME/.local/bin/browse`. The last place is there because systemd user services
/// often have no `~/.local/bin` in `PATH`.
pub fn program(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = configured {
        return Some(path.to_path_buf());
    }
    let path = std::env::var_os("PATH");
    let in_home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/bin/browse"));
    path_programs(path.as_deref()).chain(in_home).find(|path| is_executable(path))
}

/// The `browse` in each absolute directory of `PATH`. An empty or relative entry would find a
/// `browse` in the working directory, which an agent can write.
fn path_programs(path: Option<&OsStr>) -> impl Iterator<Item = PathBuf> + '_ {
    path.into_iter().flat_map(std::env::split_paths).filter(|dir| dir.is_absolute()).map(|dir| dir.join("browse"))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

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
        Fake::new(&format!(
            "read line\n{prefix}echo '{INIT_REPLY}'\nread line\nread line\necho '{CALL_REPLY}'\nsleep 1"
        ))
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

    #[test]
    fn tab_deserializes_numbers_and_names() {
        assert_eq!(serde_json::from_str::<Tab>("12").unwrap(), Tab::Id(12));
        assert_eq!(serde_json::from_str::<Tab>("\"work-mail\"").unwrap(), Tab::Name("work-mail".into()));
        assert!(serde_json::from_str::<Tab>("-1").is_err());
    }

    #[test]
    fn tab_names_are_checked() {
        assert!(Tab::Id(0).is_valid());
        assert!(Tab::Name("work-mail".into()).is_valid());
        assert!(Tab::Name("a".repeat(64)).is_valid());
        assert!(!Tab::Name("Bad Tab".into()).is_valid());
        assert!(!Tab::Name(String::new()).is_valid());
        assert!(!Tab::Name("a".repeat(65)).is_valid());
    }

    #[test]
    fn configured_program_wins() {
        let path = Path::new("/opt/browse");
        assert_eq!(program(Some(path)), Some(path.to_path_buf()));
    }
}
