#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

use agent_vault_protocol::wipe;
use std::{io, path::PathBuf};

pub struct Paths {
    pub data_dir: PathBuf,
    pub control_socket: PathBuf,
    pub github_token_file: PathBuf,
}

/// Reads one line without a buffer of its own, one byte at a time, so that no copy stays in
/// memory after the caller wipes the line. `None` when the input ends before any byte.
fn read_line(mut input: impl io::Read) -> io::Result<Option<String>> {
    let mut line = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if input.read(&mut byte)? == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == line.capacity() {
            let mut larger = Vec::with_capacity(line.capacity() * 2);
            larger.extend_from_slice(&line);
            wipe(std::mem::replace(&mut line, larger));
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map(Some).map_err(|e| {
        let error = e.utf8_error();
        wipe(e.into_bytes());
        io::Error::new(io::ErrorKind::InvalidData, error)
    })
}

#[cfg(all(test, unix))]
mod browse_tests;
