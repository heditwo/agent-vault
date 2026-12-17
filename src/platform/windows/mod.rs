mod console;
mod pipe;
mod security;

use std::{
    env, fs,
    io::{self, BufRead as _, Seek as _},
    os::windows::io::IntoRawHandle as _,
    path::{Path, PathBuf},
    time::Duration,
};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};

use super::{Paths, read_line};
pub use console::{stdin_line, terminal_line};
pub use pipe::{Listener, bind, exchange};
use security::{Descriptor, user_sid};
pub use security::{create_private_dir, make_private_dir, open_private, protect_memory};

pub fn start_hint() -> &'static str {
    "Start the broker task in Task Scheduler or run install.ps1 again."
}

pub fn paths(var: impl Fn(&str) -> Option<String>) -> Result<Paths, String> {
    let directory = |name: &str| {
        var(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("agent-vault"))
            .ok_or_else(|| format!("Set {name} to an absolute path."))
    };
    let data_dir = match var("AGENT_VAULT_DATA_DIR") {
        Some(path) => path.into(),
        None => directory("LOCALAPPDATA")?,
    };
    let github_token_file = match var("AGENT_VAULT_GITHUB_TOKEN_FILE") {
        Some(path) => path.into(),
        None => directory("APPDATA")?.join("github-token"),
    };
    let control_socket = match var("AGENT_VAULT_CONTROL_SOCKET") {
        Some(name)
            if name
                .strip_prefix(r"\\.\pipe\")
                .is_some_and(|tail| !tail.is_empty() && !tail.contains(['\\', '/', '\0'])) =>
        {
            PathBuf::from(name)
        }
        Some(_) => return Err(r"AGENT_VAULT_CONTROL_SOCKET must name a local pipe: \\.\pipe\NAME.".into()),
        None => PathBuf::from(format!(r"\\.\pipe\agent-vault-{}", user_sid().map_err(|e| e.to_string())?)),
    };
    Ok(Paths { data_dir, github_token_file, control_socket })
}

pub fn browse_program(configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = configured {
        return Some(path.to_owned());
    }
    let extensions =
        env::var("PATHEXT").ok().filter(|value| !value.is_empty()).unwrap_or_else(|| ".EXE;.COM;.BAT;.CMD".into());
    let names: Vec<_> = extensions
        .split(';')
        .filter(|ext| [".exe", ".com", ".cmd", ".bat"].iter().any(|e| ext.eq_ignore_ascii_case(e)))
        .map(|ext| format!("browse{ext}"))
        .collect();
    let fallback = env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join(".local/bin"));
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .chain(fallback)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|path| path.is_file())
}

pub fn browse_dirs() -> Vec<PathBuf> {
    ["LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_DATA_HOME"]
        .into_iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .chain(
            env::var_os("USERPROFILE")
                .into_iter()
                .flat_map(|home| [".local/state", ".local/share"].map(|dir| Path::new(&home).join(dir))),
        )
        .filter(|path| path.is_absolute())
        .map(|path| path.join("browse"))
        .collect()
}

pub async fn stop_signal() {
    tokio::signal::ctrl_c().await.expect("console interrupt");
}

pub fn local_time(unix_seconds: u64) -> String {
    let Ok(time) = libc::time_t::try_from(unix_seconds) else { return unix_seconds.to_string() };
    // SAFETY: the CRT fills the caller's tm from a valid pointer to time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_s(&mut tm, &time) } != 0 {
        return unix_seconds.to_string();
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
}

pub fn init_log(dir: &Path) -> io::Result<()> {
    let log = open_private(&dir.join("agent-vault.log"), true)?;
    // SAFETY: the process owns the handle for its lifetime. Only the broker redirects output.
    let handle = log.into_raw_handle();
    unsafe {
        security::check(SetStdHandle(STD_OUTPUT_HANDLE, handle))?;
        security::check(SetStdHandle(STD_ERROR_HANDLE, handle))
    }
}

pub fn logs() -> Result<(), String> {
    let dir = paths(|name| env::var(name).ok().filter(|s| !s.is_empty()))?.data_dir;
    follow(&dir.join("agent-vault.log")).map_err(|e| format!("Cannot read the broker log: {e}"))
}

fn follow(path: &Path) -> io::Result<()> {
    let mut log = io::BufReader::new(fs::File::open(path)?);
    let start = log.get_ref().metadata()?.len().saturating_sub(8192);
    log.seek(io::SeekFrom::Start(start))?;
    if start > 0 {
        log.skip_until(b'\n')?;
    }
    let mut line = String::new();
    loop {
        if log.read_line(&mut line)? == 0 {
            std::thread::sleep(Duration::from_millis(500));
        } else if line.ends_with('\n') {
            print!("{line}");
            line.clear();
        }
    }
}
