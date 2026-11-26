//! Files that only the vault user can read. Every file the broker writes goes through here, so
//! none of them depends on the umask.

use std::{
    fs,
    io::{self, Read as _, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::Path,
};

const PRIVATE: u32 = 0o600;

fn open_private(path: &Path, options: &mut fs::OpenOptions) -> io::Result<fs::File> {
    let file = options.mode(PRIVATE).open(path)?;
    // The mode above applies only to a new file. An older file keeps its mode without this.
    file.set_permissions(fs::Permissions::from_mode(PRIVATE))?;
    Ok(file)
}

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

pub fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut file = open_private(path, fs::OpenOptions::new().write(true).create(true).truncate(true))?;
    file.write_all(contents)?;
    file.sync_all()
}

pub fn append_private(path: &Path, line: &str) -> io::Result<()> {
    let mut file = open_private(path, fs::OpenOptions::new().create(true).append(true))?;
    writeln!(file, "{line}")
}

/// Replaces the file in one step, so a reader never sees half of it.
pub fn replace_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = Path::new(&temporary);
    write_private(temporary, contents)?;
    fs::rename(temporary, path)
}

/// 24 hexadecimal characters from the kernel's random source.
pub fn random_id() -> String {
    let mut bytes = [0u8; 12];
    fs::File::open("/dev/urandom").and_then(|mut random| random.read_exact(&mut bytes)).expect("/dev/urandom");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
