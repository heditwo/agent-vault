use std::{os::unix::process::CommandExt as _, process::Command};

pub const START_HINT: &str = "Log in to your Mac or run install.sh again.";

/// On macOS, a debugger of the same user could attach and read the memory, and a crash could
/// write a core dump. The hardened runtime of the signed build also refuses task_for_pid.
pub fn protect_memory() -> Result<(), String> {
    let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit reads one valid rlimit and changes only this process.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        return Err(format!("setrlimit(RLIMIT_CORE, 0) failed: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: PT_DENY_ATTACH takes no address or data and changes only this process.
    #[allow(deprecated)]
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(format!("ptrace(PT_DENY_ATTACH) failed: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

pub fn logs() -> Result<(), String> {
    let home = std::env::var_os("HOME").ok_or_else(|| "HOME is not set.".to_owned())?;
    let file = std::path::PathBuf::from(home).join("Library/Logs/agent-vault.log");
    let error = Command::new("tail").arg("-F").arg(&file).exec();
    Err(format!("Cannot run tail: {error}"))
}
