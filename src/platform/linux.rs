use std::{os::unix::process::CommandExt as _, process::Command};

pub const START_HINT: &str = "Start it with 'systemctl --user start agent-vault'.";

/// The broker holds the vault keys and decrypted items in memory. Without this, any other
/// process of the same user could read them through /proc/PID/mem, ptrace or a core dump.
pub fn protect_memory() -> Result<(), String> {
    // SAFETY: PR_SET_DUMPABLE takes one integer argument and changes only this process.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(format!("prctl(PR_SET_DUMPABLE, 0) failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

pub fn logs() -> Result<(), String> {
    let error = Command::new("journalctl").args(["--user", "-u", "agent-vault", "-f", "-o", "cat"]).exec();
    Err(format!("Cannot run journalctl: {error}"))
}
