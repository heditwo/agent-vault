use std::{
    env, io,
    os::{fd::AsRawFd as _, unix::process::CommandExt as _},
    path::Path,
    process::Command,
};

fn systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
        && env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .any(|dir| super::is_executable(&dir.join("systemctl")))
}

pub fn start_hint() -> &'static str {
    if systemd() {
        "Start it with 'systemctl --user start agent-vault'."
    } else {
        "Run '~/.local/bin/agent-vaultd' in another terminal."
    }
}

/// The broker holds the vault keys and decrypted items in memory. Without this, any other
/// process of the same user could read them through /proc/PID/mem, ptrace or a core dump.
pub fn protect_memory() -> Result<(), String> {
    // SAFETY: PR_SET_DUMPABLE takes one integer argument and changes only this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(format!("prctl(PR_SET_DUMPABLE, 0) failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

pub fn init_log(dir: &Path) -> io::Result<()> {
    if !systemd() {
        let log = super::open_private(&dir.join("agent-vault.log"), true)?;
        // SAFETY: dup2 keeps the log open on stdout. Startup failures still go to the terminal.
        if unsafe { libc::dup2(log.as_raw_fd(), libc::STDOUT_FILENO) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn logs() -> Result<(), String> {
    if !systemd() {
        let dir = super::paths(|name| env::var(name).ok().filter(|s| !s.is_empty()))?.data_dir;
        return super::follow_log(&dir.join("agent-vault.log"));
    }
    let error = Command::new("journalctl").args(["--user", "-u", "agent-vault", "-f", "-o", "cat"]).exec();
    Err(format!("Cannot run journalctl: {error}"))
}
