use super::{Paths, read_line};
use agent_vault_protocol::wipe;
use std::{
    cell::UnsafeCell,
    ffi::OsStr,
    fs,
    io::{self, Read as _, Write as _},
    mem::ManuallyDrop,
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
    time::Duration,
};
pub use tokio::net::UnixListener as Listener;
use tokio::signal::unix::{SignalKind, signal};

pub async fn stop_signal() {
    let mut terminate = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

pub fn stdin_line() -> Result<String, String> {
    // Not `io::stdin()`: its buffer would keep a copy of each line.
    // SAFETY: fd 0 stays open for the life of the process, and ManuallyDrop does not close it.
    let stdin = ManuallyDrop::new(unsafe { fs::File::from_raw_fd(0) });
    read_line(&*stdin)
        .map_err(|e| format!("Cannot read stdin: {e}"))?
        .ok_or_else(|| "stdin ended before all values were read.".into())
}

/// The terminal settings that a signal handler restores. The handler can read only data that
/// the main thread writes before it installs the handler.
struct SavedTerminal {
    fd: AtomicI32,
    active: AtomicBool,
    settings: UnsafeCell<libc::termios>,
}

// SAFETY: the handler reads this data only while `active` is true. The main thread writes the
// settings and the descriptor before it installs the handler, and clears `active` after it
// restores the terminal.
unsafe impl Sync for SavedTerminal {}

static SAVED_TERMINAL: SavedTerminal = SavedTerminal {
    fd: AtomicI32::new(-1),
    active: AtomicBool::new(false),
    // SAFETY: all zero bits are a valid `termios`: it has only integer fields.
    settings: UnsafeCell::new(unsafe { std::mem::zeroed() }),
};

const RESTORED_SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// Puts the terminal settings back, and ends the process as the signal usually does.
extern "C" fn restore_terminal_and_end(signal: libc::c_int) {
    // SAFETY: `tcsetattr`, `signal` and `raise` are async-signal-safe. The handler reads the
    // settings that `catch_signals` wrote before it installed the handler.
    unsafe {
        if SAVED_TERMINAL.active.load(Ordering::Relaxed) {
            let fd = SAVED_TERMINAL.fd.load(Ordering::Relaxed);
            libc::tcsetattr(fd, libc::TCSANOW, SAVED_TERMINAL.settings.get());
        }
        libc::signal(signal, libc::SIG_DFL);
        // The signal is blocked while its handler runs, so it stays pending until this handler
        // returns. The default action then ends the process with the usual status.
        libc::raise(signal);
    }
}

/// Installs the handlers that restore the terminal, and returns the handlers that were there.
fn catch_signals(fd: libc::c_int, saved: &libc::termios) -> [Option<libc::sigaction>; RESTORED_SIGNALS.len()] {
    // SAFETY: the handler is installed after these values are set, and the main thread does not
    // change them while the handlers are installed.
    unsafe {
        *SAVED_TERMINAL.settings.get() = *saved;
        SAVED_TERMINAL.fd.store(fd, Ordering::Relaxed);
        SAVED_TERMINAL.active.store(true, Ordering::Relaxed);
    }
    let mut old = [None; RESTORED_SIGNALS.len()];
    for (index, signal) in RESTORED_SIGNALS.iter().enumerate() {
        // SAFETY: `action` is plain data and is filled before `sigaction` reads it. `previous`
        // gets the handler that was there.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = restore_terminal_and_end as *const () as usize;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);
            let mut previous: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(*signal, &action, &mut previous) == 0 {
                old[index] = Some(previous);
            }
        }
    }
    old
}

fn restore_signals(old: &[Option<libc::sigaction>; RESTORED_SIGNALS.len()]) {
    for (signal, action) in RESTORED_SIGNALS.iter().zip(old) {
        // SAFETY: `action` is the setting that `sigaction` returned for this signal.
        if let Some(action) = action {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}

/// Reads one line from the terminal. Without `echo`, the terminal does not show what the person
/// types.
pub fn terminal_line(prompt: &str, echo: bool) -> Result<String, String> {
    let no_terminal =
        |_| "There is no terminal to type in. Use --password-stdin, or --stdin for 'github-token'.".to_owned();
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(no_terminal)?;
    let fd = tty.as_raw_fd();
    // SAFETY: `termios` is plain data, and `tcgetattr` fills it for an open terminal.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    let old = if !echo {
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(format!("Cannot read the terminal settings: {}", io::Error::last_os_error()));
        }
        let old = catch_signals(fd, &saved);
        let mut settings = saved;
        settings.c_lflag &= !libc::ECHO;
        settings.c_lflag |= libc::ECHONL;
        // SAFETY: `settings` is a valid `termios` from `tcgetattr`.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) } != 0 {
            let error = io::Error::last_os_error();
            SAVED_TERMINAL.active.store(false, Ordering::Relaxed);
            restore_signals(&old);
            return Err(format!("Cannot turn off terminal echo: {error}"));
        }
        Some(old)
    } else {
        None
    };
    let read = (&tty).write_all(prompt.as_bytes()).and_then(|()| read_line(&tty));
    if let Some(old) = old {
        // SAFETY: `saved` is the terminal's own setting from `tcgetattr`.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
        SAVED_TERMINAL.active.store(false, Ordering::Relaxed);
        restore_signals(&old);
    }
    Ok(read.map_err(|e| format!("Cannot read the terminal: {e}"))?.unwrap_or_default())
}

/// `YYYY-MM-DD HH:MM` in the local time zone.
pub fn local_time(unix_seconds: u64) -> String {
    let time = unix_seconds as libc::time_t;
    // SAFETY: `tm` is plain data, and `localtime_r` fills it from a valid time.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&time, &mut tm) }.is_null() {
        return unix_seconds.to_string();
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

const PRIVATE: u32 = 0o600;

pub fn open_private(path: &Path, append: bool) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .write(!append)
        .create_new(!append)
        .append(append)
        .create(append)
        .mode(PRIVATE)
        .open(path)?;
    // The mode above applies only to a new file. An older file keeps its mode without this.
    file.set_permissions(fs::Permissions::from_mode(PRIVATE))?;
    Ok(file)
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Also sets the mode of a directory that exists, for example one that an older install made.
pub fn make_private_dir(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Sets mode 0700 only for a directory that is the broker's own: a real directory, owned by
/// this user, with the name that both default places end in. A directory that a setting names,
/// such as `/tmp`, keeps its mode.
fn make_broker_dir_private(dir: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    // SAFETY: `geteuid` has no arguments and no side effects.
    let own = metadata.is_dir()
        && metadata.uid() == unsafe { libc::geteuid() }
        && dir.file_name() == Some(OsStr::new("agent-vault"));
    if own {
        make_private_dir(dir)?;
    }
    Ok(())
}

/// Makes the directory for the socket if it is missing, and replaces a socket that an earlier
/// run left. A socket that answers belongs to a broker that runs: that one stays.
pub fn bind(path: &Path) -> io::Result<Listener> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
        make_broker_dir_private(dir)?;
    }
    if std::os::unix::net::UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AddrInUse, "another broker uses this socket"));
    }
    let _ = fs::remove_file(path);
    let listener = Listener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub fn exchange(socket: &Path, head: &[u8], bytes: Vec<u8>, timeout: Duration) -> io::Result<Vec<u8>> {
    let written = (|| {
        let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.write_all(head)?;
        stream.write_all(&bytes)?;
        Ok::<_, io::Error>(stream)
    })();
    wipe(bytes);
    let mut answer = Vec::new();
    written?.read_to_end(&mut answer)?;
    Ok(answer)
}

/// Where the `browse` program is: the configured path; else the first executable `browse` in
/// `PATH`; else `$HOME/.local/bin/browse`. The last place is there because systemd user services
/// and launchd agents often have no `~/.local/bin` in `PATH`.
pub fn browse_program(configured: Option<&Path>) -> Option<PathBuf> {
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

pub(super) fn is_executable(path: &Path) -> bool {
    path.metadata().is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// The directories where browse keeps its state and its logs.
pub fn browse_dirs() -> Vec<PathBuf> {
    let base = |variable: &str, fallback: &str| {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(fallback)))
    };
    [base("XDG_STATE_HOME", ".local/state"), base("XDG_DATA_HOME", ".local/share")]
        .into_iter()
        .flatten()
        .map(|dir| dir.join("browse"))
        .collect()
}

const NO_HOME: &str = "Cannot find the home directory: HOME is not set. Set HOME, or set AGENT_VAULT_DATA_DIR and AGENT_VAULT_GITHUB_TOKEN_FILE.";

pub fn paths(var: impl Fn(&str) -> Option<String>) -> Result<Paths, String> {
    // The XDG rules say to ignore a relative path in these variables.
    let base = |name: &str| var(name).map(PathBuf::from).filter(|path| path.is_absolute());
    let home = || base("HOME").ok_or(NO_HOME);
    let path = |name: &str, default: &dyn Fn() -> Result<PathBuf, &'static str>| match var(name) {
        Some(value) => Ok(PathBuf::from(value)),
        None => default(),
    };
    let data_dir = path("AGENT_VAULT_DATA_DIR", &|| match base("XDG_STATE_HOME") {
        Some(state) => Ok(state.join("agent-vault")),
        None => Ok(home()?.join(".local/state/agent-vault")),
    })?;
    let runtime = |file: &str| match base("XDG_RUNTIME_DIR") {
        Some(runtime) => Ok(runtime.join("agent-vault").join(file)),
        None => Ok(data_dir.join(file)),
    };
    let config_file = |file: &str| match base("XDG_CONFIG_HOME") {
        Some(config) => Ok(config.join("agent-vault").join(file)),
        None => Ok(home()?.join(".config/agent-vault").join(file)),
    };

    let github_token_file = path("AGENT_VAULT_GITHUB_TOKEN_FILE", &|| config_file("github-token"))?;
    let control_socket = path("AGENT_VAULT_CONTROL_SOCKET", &|| runtime("control.sock"))?;
    Ok(Paths { data_dir, github_token_file, control_socket })
}

pub(super) fn follow_log(file: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    let error = std::process::Command::new("tail").arg("-F").arg(file).exec();
    Err(format!("Cannot run tail: {error}"))
}
