//! The subcommands of `agent-vaultd`. The `agent-vault` script forwards to them, so the text
//! for the person names `agent-vault`. `paths` and `hark-token` work without a broker. The
//! others ask the running broker on the control socket (see `control`).
//!
//! The master password and the Hark token come from the terminal without echo, or from stdin
//! with `--password-stdin` (`--stdin` for the token). They never come from an argument or an
//! environment variable: other processes can read both (in `/proc/PID/cmdline` and
//! `/proc/PID/environ`, and in `ps`).

use std::{
    io::{self, BufRead as _, Read as _, Write as _},
    os::{fd::AsRawFd as _, unix::net::UnixStream},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use serde_json::{Value, json};

use crate::{config::Config, files, prompt};

const USAGE: &str = "Usage: agent-vaultd                  Run the broker.
       agent-vault login [SERVER-URL] [--email EMAIL] [--password-stdin]
       agent-vault unlock [--password-stdin]
       agent-vault lock
       agent-vault status
       agent-vault sync
       agent-vault paths
       agent-vault hark-token [--stdin]
       agent-vault pending
       agent-vault pending show ID [--password-stdin]
       agent-vault pending clear ID|--all
       agent-vault device add [NAME] [--password-stdin]
       agent-vault device list
       agent-vault device remove NAME

SERVER-URL is https://vault.bitwarden.com when there is no account yet.
With --password-stdin, each value that the command asks for is one line on stdin.
'pending show' and 'device add' ask for the master password again.";

/// Login can wait for the server and for a slow key derivation.
const ANSWER_TIME: Duration = Duration::from_secs(180);

/// Runs a subcommand and returns its exit code. `None` means: no subcommand, run the broker.
pub fn run(args: &[String]) -> Option<i32> {
    let (command, rest) = args.split_first()?;
    let result = match command.as_str() {
        "login" => login(rest),
        "unlock" => unlock(rest),
        "lock" => no_options(rest).and_then(|()| lock()),
        "status" => no_options(rest).and_then(|()| status()),
        "sync" => no_options(rest).and_then(|()| sync()),
        "paths" => no_options(rest).and_then(|()| paths()),
        "hark-token" => hark_token(rest),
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

fn stdin_line() -> Result<String, String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| format!("Cannot read stdin: {e}"))?;
    if line.is_empty() {
        return Err("stdin ended before all values were read.".into());
    }
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// Reads one line from the terminal. Without `echo`, the terminal does not show what the person
/// types.
fn terminal_line(prompt: &str, echo: bool) -> Result<String, String> {
    let no_terminal =
        |_| "There is no terminal to type in. Use --password-stdin, or --stdin for 'hark-token'.".to_owned();
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(no_terminal)?;
    (&tty).write_all(prompt.as_bytes()).map_err(no_terminal)?;
    let fd = tty.as_raw_fd();
    // SAFETY: `termios` is plain data, and `tcgetattr` fills it for an open terminal.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    let is_terminal = unsafe { libc::tcgetattr(fd, &mut saved) } == 0;
    if !echo && is_terminal {
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ECHONL;
        // SAFETY: `quiet` is a valid `termios` from `tcgetattr`.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
    }
    let mut line = String::new();
    let read = io::BufReader::new(&tty).read_line(&mut line);
    if !echo && is_terminal {
        // SAFETY: `saved` is the terminal's own setting from `tcgetattr`.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
    }
    read.map_err(|e| format!("Cannot read the terminal: {e}"))?;
    Ok(line.trim_end_matches(['\n', '\r']).to_owned())
}

/// One HTTP request on the control socket. Returns the status code and the JSON body.
fn call(method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let socket = Config::from_env()?.control_socket;
    call_at(&socket, method, path, body).map_err(|e| {
        format!(
            "Cannot reach the broker on {} ({e}). Start agent-vaultd, or set AGENT_VAULT_CONTROL_SOCKET.",
            socket.display()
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
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(ANSWER_TIME))?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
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
    Failure::Message(answer["error"].as_str().unwrap_or("The broker refused the request.").to_owned())
}

fn describe(answer: &Value) -> String {
    let account = match (answer["email"].as_str(), answer["server"].as_str()) {
        (Some(email), Some(server)) => format!(" ({email} on {server})"),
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

fn login(rest: &[String]) -> Outcome {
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
    let input = Input { from_stdin };
    let email = match email {
        Some(email) => email,
        None => input.line("Email address: ")?,
    };
    let mut request = json!({ "server": server, "email": email, "password": input.secret("Master password: ")? });
    let mut registered = false;
    for _ in 0..4 {
        let (status, answer) = call("POST", "/login", Some(&request))?;
        if status == 200 {
            println!("Logged in. {}", describe(&answer));
            return Ok(());
        }
        if let Some(method) = answer["two_factor"].as_str() {
            eprintln!("{}", answer["error"].as_str().unwrap_or_default());
            request["two_factor_method"] = method.into();
            request["two_factor_code"] = input.line("Two-step login code: ")?.into();
        } else if answer["register"] == true && !registered {
            eprintln!("{}", answer["error"].as_str().unwrap_or_default());
            let register = json!({
                "server": request["server"],
                "email": request["email"],
                "client_id": input.line("API key client_id: ")?,
                "client_secret": input.secret("API key client_secret: ")?,
            });
            let (status, answer) = call("POST", "/register", Some(&register))?;
            if status != 200 {
                return Err(error_of(&answer));
            }
            registered = true;
        } else {
            return Err(error_of(&answer));
        }
    }
    Err(Failure::Message("The login did not finish. Run 'agent-vault login' again.".into()))
}

fn unlock(rest: &[String]) -> Outcome {
    let input = password_option(rest)?;
    let (status, answer) = call("GET", "/state", None)?;
    if status == 200 && answer["state"] == "logged_out" {
        return Err(Failure::Message(describe(&answer)));
    }
    let (status, answer) = call("POST", "/unlock", Some(&json!({ "password": input.secret("Master password: ")? })))?;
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

fn status() -> Outcome {
    let answer = call_ok("GET", "/state", None)?;
    println!("{}", describe(&answer));
    if answer["login_refused"] == true {
        println!("The server no longer accepts the saved login. Run 'agent-vault login' again.");
    }
    if answer["hark"] == false {
        println!("There is no Hark token, so the phone gets no prompts. Run 'agent-vault hark-token'.");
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
    println!("hark_token_file: {}", config.hark_token_file.display());
    println!("control_socket: {}", config.control_socket.display());
    println!("deploy_socket: {}", config.deploy_socket.display());
    println!("port: {}", config.port);
    Ok(())
}

fn hark_token(rest: &[String]) -> Outcome {
    let input = match rest {
        [] => Input { from_stdin: false },
        [option] if option == "--stdin" => Input { from_stdin: true },
        _ => return Err(Failure::Usage),
    };
    let file = Config::from_env()?.hark_token_file;
    let token = input.secret("Hark token (hark_...): ")?;
    let token = token.trim();
    if !token.starts_with("hark_") || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Failure::Message("A Hark token starts with 'hark_' and is one word.".into()));
    }
    if let Some(dir) = file.parent() {
        files::create_private_dir(dir).map_err(|e| format!("Cannot make {}: {e}", dir.display()))?;
    }
    files::replace_private(&file, format!("{token}\n").as_bytes())
        .map_err(|e| format!("Cannot save {}: {e}", file.display()))?;
    // A broker that runs takes the token at once. A restart would lock the vault.
    match call("POST", "/hark", None) {
        Ok((200, _)) => println!("Saved the Hark token. The broker uses it now."),
        _ => println!("Saved the Hark token in {}. The broker uses it at its next start.", file.display()),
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
    println!("To see the passwords: agent-vault pending show <id>");
    Ok(())
}

fn pending_show(id: &str, input: Input) -> Outcome {
    let password = input.secret("Master password: ")?;
    let change = call_ok("POST", "/pending/show", Some(&json!({ "id": id, "password": password })))?;
    for (label, field) in [
        ("Status", "status"),
        ("Operation", "op"),
        ("Site", "url"),
        ("Item", "name"),
        ("User", "username"),
        ("Old password", "old_password"),
        ("New password", "new_password"),
        ("Created", "created"),
    ] {
        println!("{:<14} {}", format!("{label}:"), text(&change[field]));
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
    let password = Input { from_stdin }.secret("Master password: ")?;
    let request = json!({ "name": name.unwrap_or_default(), "password": password });
    let answer = call_ok("POST", "/devices/add", Some(&request))?;
    let ticket = answer["ticket"].as_str().unwrap_or_default();
    println!("Paste this ticket into the agent-vault app on the new device (one device, valid for 10 minutes):");
    println!();
    println!("  {ticket}");
    println!();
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
