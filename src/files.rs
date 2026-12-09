//! Files that only their owner can read: the user that runs the broker. Every file the broker
//! writes goes through here, so none of them depends on the umask. See `config` for what the
//! files give to other programs of the same user.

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

/// Also sets the mode of a directory that exists, for example one that an older install made.
pub fn make_private_dir(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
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
    // A program of the same user can put a symbolic link at this name, and a file that is
    // opened with `create` and not with `create_new` follows it. An earlier run can leave a
    // directory here, which `remove_file` does not remove.
    match fs::symlink_metadata(temporary) {
        Ok(metadata) if metadata.file_type().is_dir() => {
            let _ = fs::remove_dir_all(temporary);
        }
        Ok(_) => {
            let _ = fs::remove_file(temporary);
        }
        Err(_) => {}
    }
    let mut file = open_private(temporary, fs::OpenOptions::new().write(true).create_new(true))?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    // The rename is in the directory, so the directory needs the sync. A file system that
    // refuses it does not undo the new file, so a failure here is not an error. A relative
    // path of one part has "" as its parent, which is not a directory to open.
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

/// 24 hexadecimal characters from the kernel's random source.
pub fn random_id() -> String {
    let mut bytes = [0u8; 12];
    fs::File::open("/dev/urandom").and_then(|mut random| random.read_exact(&mut bytes)).expect("/dev/urandom");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
