//! The subcommands of `agent-vaultd`: `login`, `unlock`, `lock`, `status` and `sync`. Each one
//! asks the running broker on the control socket (see `control`).
//!
//! The master password comes from the terminal without echo, or from stdin with
//! `--password-stdin`. It never comes from an argument or an environment variable: other
//! processes can read both (in `/proc/PID/cmdline` and `/proc/PID/environ`, and in `ps`).

use std::{
    io::{self, BufRead as _, Read as _, Write as _},
    os::{fd::AsRawFd as _, unix::net::UnixStream},
    path::Path,
    time::Duration,
};

use serde_json::{Value, json};

use crate::config::Config;

const USAGE: &str = "Usage: agent-vaultd                  Run the broker.
       agent-vaultd login [SERVER-URL] [--email EMAIL] [--password-stdin]
       agent-vaultd unlock [--password-stdin]
       agent-vaultd lock
       agent-vaultd status
       agent-vaultd sync

SERVER-URL is https://vault.bitwarden.com when there is no account yet.
With --password-stdin, each value that the command asks for is one line on stdin.";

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
    let no_terminal = |_| "There is no terminal to type in. Use --password-stdin.".to_owned();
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
    let socket = Config::from_env().control_socket;
    call_at(&socket, method, path, body).map_err(|e| {
        format!(
            "Cannot reach the broker on {} ({e}). Start agent-vaultd, or set AGENT_VAULT_CONTROL_SOCKET.",
            socket.display()
        )
    })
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
        Some("locked") => format!("The vault is locked{account}. Run 'agent-vaultd unlock'."),
        _ => "No Bitwarden account is set up. Run 'agent-vaultd login'.".into(),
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
    Err(Failure::Message("The login did not finish. Run 'agent-vaultd login' again.".into()))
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
    let (status, answer) = call("GET", "/state", None)?;
    if status != 200 {
        return Err(error_of(&answer));
    }
    println!("{}", describe(&answer));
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
