//! The subcommands of `agent-vaultd`. The `agent-vault` script forwards to them, so the text
//! for the person names `agent-vault`. `paths`, `github-token`, `history` and `logs` work without
//! a broker. The others ask the running broker on the control socket (see `control`).
//!
//! The master password and the GitHub token come from the terminal without echo, or
//! from stdin with `--password-stdin` (`--stdin` for a token). They never come from an argument or an
//! environment variable: other processes can read both (in `/proc/PID/cmdline` and
//! `/proc/PID/environ`, and in `ps`). Each copy of the master password that this process makes
//! is set to zero after use.

use std::{
    fs,
    io::{self, Write as _},
    ops::{Deref, DerefMut},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use agent_vault_protocol::{HistoryEntry, wipe};
use serde_json::{Value, json};

use crate::{
    app,
    config::Config,
    files, github,
    platform::{self, local_time, stdin_line, terminal_line},
    prompt,
    vault::{DEFAULT_SERVER, same_server},
};

const USAGE: &str = "Usage: agent-vault COMMAND

  login [SERVER-URL] [--email EMAIL]   Log in to Bitwarden and unlock the vault
  register [SERVER-URL] [--email EMAIL]  Give the server your API key, if 'login' does not ask
  unlock                               Unlock the vault
  lock                                 Lock the vault and remove all approvals
  logout [--discard]                   Forget the account and remove all paired devices
  status                               Show the vault state and the paired devices
  sync                                 Get the newest items from Bitwarden
  revoke                               Remove all approvals; the vault stays unlocked
  github-token [--stdin]               Save the GitHub token that gets the desktop builds
  desktop-update                       Get the newest desktop build from GitHub now
  logs                                 Follow the request log
  history [N]                          Show the last N finished requests (default 20)
  pending                              Show the changes that were not saved to Bitwarden
  pending show ID                      Show one of them, with its passwords
  pending clear ID|--all               Delete one of them, or all
  device add [NAME]                    Show a one-time ticket to pair the iPhone or desktop app
  device list                          List the paired devices
  device remove NAME                   Remove a paired device
  paths                                Show the files and sockets that the broker uses

agent-vaultd without a command runs the broker.
SERVER-URL is https://vault.bitwarden.com when there is no account yet.
'unlock', 'login', 'register', 'pending show' and 'device add' take --password-stdin: each value
that the command asks for is then one line on stdin. 'pending show' and 'device add'
ask for the master password again.";

const DEFAULT_HISTORY: usize = 20;

/// Larger than each request body that holds a password.
const BODY_CAPACITY: usize = 16 * 1024;

/// Login can wait for the server and for a slow key derivation.
const ANSWER_TIME: Duration = Duration::from_secs(180);

/// Runs a subcommand and returns its exit code. `None` means: no subcommand, run the broker.
pub fn run(args: &[String]) -> Option<i32> {
    let (command, rest) = args.split_first()?;
    let result = match command.as_str() {
        "login" => login(rest),
        "register" => register(rest),
        "setup" => {
            eprintln!("'agent-vault setup' is now 'agent-vault login'.");
            login(rest)
        }
        "unlock" => unlock(rest),
        "lock" => no_options(rest).and_then(|()| lock()),
        "logout" => logout(rest),
        "status" => no_options(rest).and_then(|()| status()),
        "sync" => no_options(rest).and_then(|()| sync()),
        "revoke" => no_options(rest).and_then(|()| revoke()),
        "paths" => no_options(rest).and_then(|()| paths()),
        "github-token" => github_token(rest),
        "desktop-update" => no_options(rest).and_then(|()| desktop_update()),
        "logs" => no_options(rest).and_then(|()| platform::logs().map_err(Failure::Message)),
        "history" => history(rest),
        "pending" => pending(rest),
        "device" => device(rest),
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(Failure::Usage),
    };
    Some(match result {
        Ok(()) => 0,
        Err(Failure::Usage) => {
            eprintln!("{USAGE}");
            2
        }
        Err(Failure::Message(message)) => {
            eprintln!("{message}");
            1
        }
    })
}

enum Failure {
    Usage,
    Message(String),
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure::Message(message)
    }
}

type Outcome = Result<(), Failure>;

fn no_options(rest: &[String]) -> Outcome {
    if rest.is_empty() { Ok(()) } else { Err(Failure::Usage) }
}

/// Where the values that a command asks for come from.
struct Input {
    from_stdin: bool,
}

impl Input {
    fn line(&self, prompt: &str) -> Result<String, String> {
        if self.from_stdin { stdin_line() } else { terminal_line(prompt, true) }
    }

    fn secret(&self, prompt: &str) -> Result<String, String> {
        if self.from_stdin { stdin_line() } else { terminal_line(prompt, false) }
    }
}

/// A request body that holds a secret. Each text in it is set to zero when it is dropped.
struct SecretBody(Value);

impl SecretBody {
    /// Adds a secret without a copy.
    fn with(mut self, field: &str, secret: String) -> Self {
        self.0[field] = Value::String(secret);
        self
    }
}

impl Deref for SecretBody {
    type Target = Value;

    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for SecretBody {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

impl Drop for SecretBody {
    fn drop(&mut self) {
        fn wipe_value(value: &mut Value) {
            match value {
                Value::String(text) => wipe(std::mem::take(text).into_bytes()),
                Value::Array(values) => values.iter_mut().for_each(wipe_value),
                Value::Object(fields) => fields.values_mut().for_each(wipe_value),
                _ => {}
            }
        }
        wipe_value(&mut self.0);
    }
}

/// One HTTP request on the control socket. Returns the status code and the JSON body.
fn call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let socket = Config::from_env()?.control_socket;
    call_at(&socket, method, path, body).map_err(|e| {
        format!(
            "Cannot reach the broker on {} ({e}). {} Check AGENT_VAULT_CONTROL_SOCKET.",
            socket.display(),
            platform::START_HINT
        )
    })
}

/// A request that must answer 200. Returns the body.
fn call_ok(method: &str, path: &str, body: Option<&Value>) -> Result<Value, Failure> {
    let (status, answer) = call(method, path, body)?;
    if status != 200 {
        return Err(error_of(&answer));
    }
    Ok(answer)
}

fn call_at(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> io::Result<(u16, Value)> {
    // The body can hold the master password: one buffer, large enough that it does not grow
    // and leave a copy behind, and set to zero after use.
    let mut bytes = Vec::with_capacity(BODY_CAPACITY);
    if let Some(body) = body {
        serde_json::to_writer(&mut bytes, body).map_err(io::Error::other)?;
    }
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    let answer = platform::exchange(socket, head.as_bytes(), bytes, ANSWER_TIME)?;
    let answer = String::from_utf8_lossy(&answer);
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the answer is not HTTP"))?;
    Ok((status, serde_json::from_str(body).unwrap_or(Value::Null)))
}

fn error_of(answer: &Value) -> Failure {
    Failure::Message(shown(answer["error"].as_str().unwrap_or("The broker refused the request.")))
}

fn describe(answer: &Value) -> String {
    let account = match (answer["email"].as_str(), answer["server"].as_str()) {
        (Some(email), Some(server)) => format!(" ({} on {})", shown(email), shown(server)),
        _ => String::new(),
    };
    match answer["state"].as_str() {
        Some("unlocked") => format!("The vault is unlocked{account}."),
        Some("locked") => format!("The vault is locked{account}. Run 'agent-vault unlock'."),
        _ => "No Bitwarden account is set up. Run 'agent-vault login'.".into(),
    }
}

fn password_option(rest: &[String]) -> Result<Input, Failure> {
    match rest {
        [] => Ok(Input { from_stdin: false }),
        [option] if option == "--password-stdin" => Ok(Input { from_stdin: true }),
        _ => Err(Failure::Usage),
    }
}

/// The server that a login or a registration goes to: the one on the command line, else the
/// saved one, else Bitwarden's cloud.
fn server_to_use(given: Option<&str>) -> String {
    if let Some(server) = given {
        return server.to_owned();
    }
    match call("GET", "/state", None) {
        Ok((200, answer)) => answer["server"].as_str().unwrap_or(DEFAULT_SERVER).to_owned(),
        _ => DEFAULT_SERVER.to_owned(),
    }
}

/// The line that says where the login goes, before the first prompt for a secret.
fn login_notice(server: &str) -> String {
    format!("Log in to {}.", shown(server))
}

/// The line that says where the registration goes, before the first prompt for a secret.
fn register_notice(server: &str) -> String {
    format!("Register with {}.", shown(server))
}

/// `[SERVER-URL] [--email EMAIL] [--password-stdin]`, as `login` and `register` take them.
fn server_and_email(rest: &[String]) -> Result<(Option<String>, Option<String>, bool), Failure> {
    let (mut server, mut email, mut from_stdin) = (None, None, false);
    let mut options = rest.iter();
    while let Some(option) = options.next() {
        match option.as_str() {
            "--password-stdin" => from_stdin = true,
            "--email" => email = Some(options.next().ok_or(Failure::Usage)?.clone()),
            value if !value.starts_with('-') && server.is_none() => server = Some(value.to_owned()),
            _ => return Err(Failure::Usage),
        }
    }
    Ok((server, email, from_stdin))
}

fn login(rest: &[String]) -> Outcome {
    let (server, email, from_stdin) = server_and_email(rest)?;
    let input = Input { from_stdin };
    let email = match email {
        Some(email) => email,
        None => input.line("Email address: ")?,
    };
    let server = server_to_use(server.as_deref());
    eprintln!("{}", login_notice(&server));
    let mut request =
        SecretBody(json!({ "server": server, "email": email })).with("password", input.secret("Master password: ")?);
    let mut registered = false;
    for _ in 0..4 {
        let (status, answer) = call("POST", "/login", Some(&*request))?;
        if status == 200 {
            println!("Logged in. {}", describe(&answer));
            if answer["locked_during_login"] == true {
                println!("A lock came during the login.");
            }
            return Ok(());
        }
        if let Some(method) = answer["two_factor"].as_str() {
            eprintln!("{}", shown(answer["error"].as_str().unwrap_or_default()));
            request["two_factor_method"] = method.into();
            request["two_factor_code"] = input.line("Two-step login code: ")?.into();
        } else if answer["new_device_code"] == true && request.get("new_device_code").is_none() {
            eprintln!("{}", shown(answer["error"].as_str().unwrap_or_default()));
            request["new_device_code"] = input.line("Verification code from the email: ")?.into();
        } else if answer["register"] == true && !registered {
            eprintln!("{}", shown(answer["error"].as_str().unwrap_or_default()));
            register_device(&input, &request["server"], &request["email"])?;
            registered = true;
        } else {
            return Err(error_of(&answer));
        }
    }
    Err(Failure::Message("The login did not finish. Run 'agent-vault login' again.".into()))
}

/// Asks for the personal API key and registers this broker with the server. Bitwarden's cloud
/// lets a new device log in only after this.
fn register_device(input: &Input, server: &Value, email: &Value) -> Outcome {
    let register = SecretBody(json!({
        "server": server,
        "email": email,
        "client_id": input.line("API key client_id: ")?,
    }))
    .with("client_secret", input.secret("API key client_secret: ")?);
    let (status, answer) = call("POST", "/register", Some(&*register))?;
    if status != 200 {
        return Err(error_of(&answer));
    }
    Ok(())
}

/// The API key step of a first login, as a command of its own: for when `login` fails and does
/// not ask for the key.
fn register(rest: &[String]) -> Outcome {
    let (server, email, from_stdin) = server_and_email(rest)?;
    let input = Input { from_stdin };
    let email = match email {
        Some(email) => email,
        None => input.line("Email address: ")?,
    };
    let server = server_to_use(server.as_deref());
    eprintln!("{}", register_notice(&server));
    register_device(&input, &json!(server), &json!(email))?;
    println!("The server knows this broker now. Run 'agent-vault login'.");
    Ok(())
}

fn unlock(rest: &[String]) -> Outcome {
    let input = password_option(rest)?;
    let (status, answer) = call("GET", "/state", None)?;
    if status == 200 && answer["state"] == "logged_out" {
        return Err(Failure::Message(describe(&answer)));
    }
    let request = SecretBody(json!({})).with("password", input.secret("Master password: ")?);
    let (status, answer) = call("POST", "/unlock", Some(&*request))?;
    drop(request);
    if status != 200 {
        return Err(error_of(&answer));
    }
    println!("{}", describe(&answer));
    Ok(())
}

fn lock() -> Outcome {
    let (status, answer) = call("POST", "/lock", None)?;
    if status != 200 {
        return Err(error_of(&answer));
    }
    println!("{}", describe(&answer));
    Ok(())
}

fn logout(rest: &[String]) -> Outcome {
    let discard = match rest {
        [] => false,
        [option] if option == "--discard" => true,
        _ => return Err(Failure::Usage),
    };
    let answer = call_ok("POST", "/logout", Some(&json!({ "discard": discard })))?;
    let removed = answer["removed_devices"].as_u64().unwrap_or(0) as usize;
    println!("{}", logout_message(removed, answer["server"].as_str()));
    let discarded = answer["discarded"].as_u64().unwrap_or(0);
    if discarded > 0 {
        println!("Deleted {discarded} unsaved change(s).");
    }
    Ok(())
}

/// What `agent-vault logout` tells the person it did. A login without a URL goes to the
/// default cloud, so another server is named after the command. The name is not in the command:
/// a server that comes from the network can hold a quote or `;`.
fn logout_message(removed: usize, server: Option<&str>) -> String {
    let devices = match removed {
        0 => "No device is paired.".to_owned(),
        1 => "Removed 1 paired device.".to_owned(),
        count => format!("Removed {count} paired devices."),
    };
    match server.filter(|server| !same_server(server, DEFAULT_SERVER)) {
        Some(server) => format!(
            "Logged out. {devices} Run 'agent-vault login' with the server URL to use the vault again. The server was: {}",
            shown(server)
        ),
        None => format!("Logged out. {devices} Run 'agent-vault login' to use the vault again."),
    }
}

fn status() -> Outcome {
    let answer = call_ok("GET", "/state", None)?;
    println!("{}", describe(&answer));
    if let Some(fingerprint) = answer["fingerprint"].as_str() {
        println!("Broker fingerprint: {}", shown(fingerprint));
    }
    if answer["login_refused"] == true {
        println!("The server no longer accepts the saved login. Run 'agent-vault login' again.");
    }
    if answer["github"] == false {
        println!("There is no GitHub token, so the broker gets no new desktop builds. Run 'agent-vault github-token'.");
    }
    let devices: Vec<String> =
        answer["devices"].as_array().into_iter().flatten().map(|name| shown(name.as_str().unwrap_or("?"))).collect();
    match devices.as_slice() {
        [] => println!("No device is paired."),
        names => println!("Paired devices ({}): {}.", names.len(), names.join(", ")),
    }
    Ok(())
}

fn sync() -> Outcome {
    let (status, answer) = call("POST", "/sync", None)?;
    if status != 200 {
        return Err(error_of(&answer));
    }
    println!("The items are up to date. {}", describe(&answer));
    Ok(())
}

/// A value for the terminal: control characters become `?`, so a value cannot move the cursor or
/// add a line.
fn shown(value: &str) -> String {
    value.chars().map(|c| if prompt::is_hidden(c) { '?' } else { c }).collect()
}

fn text(value: &Value) -> String {
    shown(value.as_str().unwrap_or("-"))
}

/// A value that stays exact: each hidden or control character shows as its code, so the person
/// can type the value again and the text cannot move the cursor.
fn exact(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    for c in value.chars() {
        if prompt::is_hidden(c) {
            text.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else {
            text.push(c);
        }
    }
    text
}

fn exact_text(value: &Value) -> String {
    exact(value.as_str().unwrap_or("-"))
}

/// Prints rows in columns. The first row is the heading.
fn table(rows: &[Vec<String>]) {
    let widths: Vec<usize> = (0..rows[0].len())
        .map(|column| rows.iter().map(|row| row[column].chars().count()).max().unwrap_or(0))
        .collect();
    for row in rows {
        let cells: Vec<String> = row.iter().zip(&widths).map(|(cell, width)| format!("{cell:<width$}")).collect();
        println!("{}", cells.join("  ").trim_end());
    }
}

fn paths() -> Outcome {
    let config = Config::from_env()?;
    println!("data_dir: {}", config.data_dir.display());
    println!("github_token_file: {}", config.github_token_file.display());
    println!("control_socket: {}", config.control_socket.display());
    println!("port: {}", config.port);
    Ok(())
}

/// A token file has mode 0600. A directory that the broker makes for it has mode 0700.
fn save_token(file: &Path, token: &str) -> Result<(), String> {
    if let Some(dir) = file.parent() {
        files::create_private_dir(dir).map_err(|e| format!("Cannot make {}: {e}", dir.display()))?;
    }
    files::replace_private(file, format!("{token}\n").as_bytes())
        .map_err(|e| format!("Cannot save {}: {e}", file.display()))
}

fn revoke() -> Outcome {
    call_ok("POST", "/revoke", None)?;
    println!("Removed all approvals. The vault stays unlocked.");
    Ok(())
}

fn history(rest: &[String]) -> Outcome {
    let count = match rest {
        [] => DEFAULT_HISTORY,
        [count] => count.parse().map_err(|_| Failure::Usage)?,
        _ => return Err(Failure::Usage),
    };
    let file = Config::from_env()?.data_dir.join("history.jsonl");
    let text = fs::read_to_string(file).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let entries: Vec<HistoryEntry> =
        lines[lines.len().saturating_sub(count)..].iter().filter_map(|line| serde_json::from_str(line).ok()).collect();
    if entries.is_empty() {
        println!("No history yet.");
        return Ok(());
    }
    let mut rows = vec![["TIME", "RESULT", "BY", "TITLE", "PROMPT"].map(str::to_owned).to_vec()];
    for entry in &entries {
        let by = if entry.by.is_empty() { "-" } else { &entry.by };
        rows.push(vec![
            local_time(entry.time),
            shown(&entry.status),
            shown(by),
            shown(&entry.title),
            shown(&entry.prompt),
        ]);
    }
    table(&rows);
    Ok(())
}

/// Saves the GitHub token after GitHub accepted it for the releases. Only this file holds it.
fn github_token(rest: &[String]) -> Outcome {
    let input = match rest {
        [] => Input { from_stdin: false },
        [option] if option == "--stdin" => Input { from_stdin: true },
        _ => return Err(Failure::Usage),
    };
    let config = Config::from_env()?;
    if !input.from_stdin {
        eprintln!("{}", github::token_hint(&config.github_repo));
    }
    let token = input.secret("GitHub token: ")?;
    let token = token.trim();
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Failure::Message("A GitHub token is one word.".into()));
    }
    if !token.starts_with("github_pat_") {
        eprintln!(
            "Warning: this is not a fine-grained token (github_pat_...). A classic token can have more access than the broker needs, and each program that runs as you can read it."
        );
    }
    let runtime =
        tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("Cannot start: {e}"))?;
    runtime.block_on(github::check_token(&app::http_client(), &config.github_api, &config.github_repo, token))?;
    let file = config.github_token_file;
    save_token(&file, token)?;
    println!("Saved the GitHub token. Run 'agent-vault desktop-update' to get the newest desktop build now.");
    Ok(())
}

fn desktop_update() -> Outcome {
    let answer = call_ok("POST", "/desktop-update", None)?;
    let commit: String = text(&answer["commit"]).chars().take(7).collect();
    let release = text(&answer["release"]);
    if answer["result"] == "fetched" {
        println!("Fetched the desktop build {commit} ({release}). The paired apps install it when no request is open.");
    } else if answer["result"] == "older" {
        println!(
            "The newest release {commit} ({release}) is not later than the served build. The broker keeps the served build."
        );
    } else {
        println!("The desktop build is up to date: {commit} ({release}).");
    }
    Ok(())
}

fn pending(rest: &[String]) -> Outcome {
    match rest {
        [] => pending_list(),
        [show, id] if show == "show" => pending_show(id, Input { from_stdin: false }),
        [show, id, option] if show == "show" && option == "--password-stdin" => {
            pending_show(id, Input { from_stdin: true })
        }
        [clear, all] if clear == "clear" && all == "--all" => pending_clear(json!({ "all": true })),
        [clear, id] if clear == "clear" && !id.starts_with('-') => pending_clear(json!({ "id": id })),
        _ => Err(Failure::Usage),
    }
}

fn pending_list() -> Outcome {
    let answer = call_ok("GET", "/pending", None)?;
    let changes = answer.as_array().cloned().unwrap_or_default();
    if changes.is_empty() {
        println!("Nothing is pending.");
        return Ok(());
    }
    let mut rows = vec![["ID", "STATUS", "OP", "SITE", "ITEM", "USER", "CREATED"].map(str::to_owned).to_vec()];
    for change in &changes {
        rows.push(
            ["id", "status", "op", "host", "name", "username", "created"].map(|field| text(&change[field])).to_vec(),
        );
    }
    table(&rows);
    println!();
    println!("To see the passwords and keys: agent-vault pending show <id>");
    Ok(())
}

fn pending_show(id: &str, input: Input) -> Outcome {
    let request = SecretBody(json!({ "id": id })).with("password", input.secret("Master password: ")?);
    let change = call_ok("POST", "/pending/show", Some(&*request))?;
    drop(request);
    for (label, field) in [
        ("Status", "status"),
        ("Operation", "op"),
        ("Site", "url"),
        ("Item", "name"),
        ("User", "username"),
        ("Old password", "old_password"),
        ("New password", "new_password"),
        ("Old TOTP key", "old_totp"),
        ("New TOTP key", "new_totp"),
        ("Created", "created"),
    ] {
        let value = if field == "old_password" { exact_text(&change[field]) } else { text(&change[field]) };
        println!("{:<14} {}", format!("{label}:"), value);
    }
    Ok(())
}

fn pending_clear(request: Value) -> Outcome {
    let answer = call_ok("POST", "/pending/clear", Some(&request))?;
    println!("Deleted {}.", answer["deleted"]);
    Ok(())
}

fn device(rest: &[String]) -> Outcome {
    let (command, rest) = rest.split_first().ok_or(Failure::Usage)?;
    match (command.as_str(), rest) {
        ("add", rest) => device_add(rest),
        ("list", []) => device_list(),
        ("remove", [name]) => {
            call_ok("POST", "/devices/remove", Some(&json!({ "name": name })))?;
            println!("Removed. The device can no longer see or answer requests.");
            Ok(())
        }
        _ => Err(Failure::Usage),
    }
}

fn device_add(rest: &[String]) -> Outcome {
    let (mut name, mut from_stdin) = (None, false);
    for option in rest {
        match option.as_str() {
            "--password-stdin" => from_stdin = true,
            value if !value.starts_with('-') && name.is_none() => name = Some(value.to_owned()),
            _ => return Err(Failure::Usage),
        }
    }
    let request = SecretBody(json!({ "name": name.unwrap_or_default() }))
        .with("password", Input { from_stdin }.secret("Master password: ")?);
    let answer = call_ok("POST", "/devices/add", Some(&*request))?;
    drop(request);
    let ticket = answer["ticket"].as_str().unwrap_or_default();
    println!("Paste this ticket into the agent-vault app on the new device (one device, valid for 10 minutes):");
    println!();
    println!("  {ticket}");
    println!();
    if let Some(fingerprint) = answer["fingerprint"].as_str() {
        println!("Broker fingerprint: {}", shown(fingerprint));
        println!("Before you confirm the pairing, make sure that the app shows the same fingerprint.");
        println!();
    }
    show_qr_code(ticket);
    Ok(())
}

/// Shows the ticket as a QR code when `qrencode` is installed. The ticket goes on stdin: an
/// argument would be visible to other processes.
fn show_qr_code(ticket: &str) {
    let Ok(mut qrencode) = Command::new("qrencode").args(["-t", "ANSIUTF8"]).stdin(Stdio::piped()).spawn() else {
        return;
    };
    if let Some(mut stdin) = qrencode.stdin.take() {
        let _ = stdin.write_all(ticket.as_bytes());
    }
    let _ = qrencode.wait();
}

fn device_list() -> Outcome {
    let answer = call_ok("GET", "/devices", None)?;
    let devices = answer.as_array().cloned().unwrap_or_default();
    if let Some(fingerprint) = call_ok("GET", "/state", None)?["fingerprint"].as_str() {
        println!("Broker fingerprint: {}", shown(fingerprint));
    }
    if devices.is_empty() {
        println!("No devices.");
        return Ok(());
    }
    let mut rows = vec![["NAME", "ENDPOINT", "ADDED", "APPROVES WITH"].map(str::to_owned).to_vec()];
    for device in &devices {
        let method = if device["passkey"] == true { "passkey" } else { "click" };
        rows.push(vec![text(&device["name"]), text(&device["endpoint"]), text(&device["added"]), method.to_owned()]);
    }
    table(&rows);
    Ok(())
}
