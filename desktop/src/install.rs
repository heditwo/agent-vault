//! Installing into `%LocalAppData%\agent-vault`, uninstalling, and replacing the running
//! executable with an update from the broker.

pub const BUILD: &str = match option_env!("AGENT_VAULT_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

/// When the commit of this build was made, in Unix seconds. The app installs only a later build.
pub const BUILT: Option<u64> = match option_env!("AGENT_VAULT_COMMIT_TIME") {
    Some(time) => Some(seconds(time)),
    None => None,
};

/// `build.rs` makes sure that the value has only digits.
const fn seconds(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut value = 0u64;
    let mut i = 0;
    while i < bytes.len() {
        value = value * 10 + (bytes[i] - b'0') as u64;
        i += 1;
    }
    value
}

pub const NAME: &str = "Agent Vault";

pub fn version() -> &'static str {
    &BUILD[..BUILD.len().min(7)]
}

/// What went wrong while registering the installed app with Windows, shown in Settings.
pub static PROBLEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(windows)]
pub use windows_install::{apply_update, prepare, set_autostart, set_window_icon};

#[cfg(not(windows))]
pub fn prepare(_claim: impl FnOnce() -> bool) -> bool {
    true
}

#[cfg(not(windows))]
pub fn set_autostart(_on: bool) {}

#[cfg(not(windows))]
pub fn apply_update(_bytes: &[u8]) -> Result<(), String> {
    Err("Updates install only on Windows.".into())
}

#[cfg(windows)]
mod windows_install {
    use std::{
        env, fs,
        io::Write as _,
        os::windows::process::CommandExt as _,
        path::{Path, PathBuf},
        process::Command,
        time::Duration,
    };

    use windows::{
        Win32::{
            System::{
                Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile},
                Registry::{HKEY_CURRENT_USER, REG_DWORD, REG_SZ, RegDeleteKeyValueW, RegDeleteTreeW, RegSetKeyValueW},
                SystemInformation::GetSystemDirectoryW,
            },
            UI::{
                Shell::{IShellLinkW, ShellLink},
                WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW},
            },
        },
        core::{HSTRING, Interface, PCWSTR, w},
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const RUN: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const UNINSTALL: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\agent-vault");

    /// A folder from the environment. Without it, a path would be relative to the current
    /// folder, and an uninstall would delete there.
    fn folder(name: &str) -> Result<PathBuf, String> {
        env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| format!("The environment variable {name} is not set."))
    }

    fn install_dir() -> Result<PathBuf, String> {
        Ok(folder("LOCALAPPDATA")?.join("agent-vault"))
    }

    fn installed_exe() -> Result<PathBuf, String> {
        Ok(install_dir()?.join("agent-vault.exe"))
    }

    fn programs() -> Result<PathBuf, String> {
        Ok(folder("APPDATA")?.join("Microsoft\\Windows\\Start Menu\\Programs"))
    }

    fn shortcut() -> Result<PathBuf, String> {
        Ok(programs()?.join(format!("{}.lnk", super::NAME)))
    }

    /// The Windows system folder, for the programs that the uninstall starts: not a program of
    /// the same name in the current folder or in `PATH`.
    fn system_dir() -> Result<PathBuf, String> {
        let mut buffer = [0u16; 260];
        let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
        if length == 0 || length >= buffer.len() {
            return Err("The Windows system folder is not known.".into());
        }
        Ok(PathBuf::from(String::from_utf16_lossy(&buffer[..length])))
    }

    fn same(a: &Path, b: &Path) -> bool {
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(a), Ok(b)) => a == b,
            _ => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
        }
    }

    fn set_string(key: PCWSTR, name: PCWSTR, value: &str) {
        let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
        unsafe {
            let _ = RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key,
                name,
                REG_SZ.0,
                Some(wide.as_ptr().cast()),
                (wide.len() * 2) as u32,
            );
        }
    }

    fn set_dword(key: PCWSTR, name: PCWSTR, value: u32) {
        unsafe {
            let _ = RegSetKeyValueW(HKEY_CURRENT_USER, key, name, REG_DWORD.0, Some((&value as *const u32).cast()), 4);
        }
    }

    fn create_shortcut(exe: &Path, shortcut: &Path) -> windows::core::Result<()> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(exe.as_os_str()))?;
            link.SetIconLocation(&HSTRING::from(exe.as_os_str()), 0)?;
            link.SetDescription(w!("Approve requests from your agents"))?;
            link.cast::<IPersistFile>()?.Save(&HSTRING::from(shortcut.as_os_str()), true)
        }
    }

    /// Starts the installed copy at login, not the file in Downloads.
    pub fn set_autostart(on: bool) {
        if on {
            if let Ok(exe) = installed_exe().map_err(drop).and_then(|exe| exe.exists().then_some(exe).ok_or(())) {
                set_string(RUN, w!("agent-vault"), &format!("\"{}\"", exe.display()));
            }
        } else {
            unsafe {
                let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, w!("agent-vault"));
            }
        }
    }

    fn register(exe: &Path, install_dir: &Path) {
        let quoted = format!("\"{}\"", exe.display());
        set_string(UNINSTALL, w!("DisplayName"), super::NAME);
        set_string(UNINSTALL, w!("DisplayVersion"), &format!("{} ({})", env!("CARGO_PKG_VERSION"), super::version()));
        set_string(UNINSTALL, w!("Publisher"), super::NAME);
        set_string(UNINSTALL, w!("DisplayIcon"), &exe.display().to_string());
        set_string(UNINSTALL, w!("InstallLocation"), &install_dir.display().to_string());
        set_string(UNINSTALL, w!("UninstallString"), &format!("{quoted} --uninstall"));
        set_dword(UNINSTALL, w!("NoModify"), 1);
        set_dword(UNINSTALL, w!("NoRepair"), 1);
        let made = programs().and_then(|programs| {
            let _ = fs::remove_file(programs.join("agent-vault.lnk"));
            create_shortcut(exe, &programs.join(format!("{}.lnk", super::NAME))).map_err(|e| e.message())
        });
        if let Err(e) = made {
            let _ = super::PROBLEM.set(format!("The Start menu entry could not be made: {e}"));
        }
    }

    fn uninstall() {
        if let Err(e) = remove() {
            let text = HSTRING::from(format!("Agent Vault was not removed. {e}"));
            unsafe {
                MessageBoxW(None, &text, &HSTRING::from(super::NAME), MB_OK | MB_ICONERROR);
            }
        }
    }

    fn remove() -> Result<(), String> {
        let install_dir = install_dir()?;
        let settings = folder("APPDATA")?.join("agent-vault");
        let system = system_dir()?;
        // The device key goes first: it approves requests until the broker forgets this PC.
        // Then the broker is told, if it answers in a few seconds.
        // An older version kept them with the settings.
        agent_vault_client::forget_device(&crate::net::key_dir(), Duration::from_secs(5));
        agent_vault_client::forget_device(&settings, Duration::from_secs(5));
        unsafe {
            let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, w!("agent-vault"));
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, UNINSTALL);
        }
        let _ = fs::remove_file(shortcut()?);
        let _ = fs::remove_file(programs()?.join("agent-vault.lnk"));
        // Both directories can hold broker files. Remove only the desktop files after exit.
        let script = format!(
            concat!(
                r#"""{taskkill}" /f /im agent-vault.exe >nul 2>&1 & "{ping}" -n 3 127.0.0.1 >nul"#,
                r#" & del /q "%AV_LOCAL%\agent-vault.exe" "%AV_LOCAL%\agent-vault.exe.old" "%AV_LOCAL%\agent-vault.exe.new""#,
                r#" & del /q "%AV_SETTINGS%\settings.json" "%AV_SETTINGS%\settings.json.tmp" "%AV_SETTINGS%\icon.png""#,
                r#" & rmdir "%AV_LOCAL%" & rmdir "%AV_SETTINGS%"""#,
            ),
            taskkill = system.join("taskkill.exe").display(),
            ping = system.join("PING.EXE").display(),
        );
        Command::new(system.join("cmd.exe"))
            .env("AV_LOCAL", install_dir)
            .env("AV_SETTINGS", settings)
            .raw_arg("/d /v:off /s /c")
            .raw_arg(script)
            .current_dir(&system)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("cmd.exe did not start: {e}"))
    }

    /// Runs first in `main`. False means this process is done (it installed and started the
    /// installed copy, or it uninstalled). `claim` takes the single-instance lock.
    pub fn prepare(claim: impl FnOnce() -> bool) -> bool {
        if env::args().any(|a| a == "--uninstall") {
            uninstall();
            return false;
        }
        let Ok(exe) = env::current_exe() else { return true };
        let _ = fs::remove_file(exe.with_extension("exe.old"));
        let (install_dir, target) = match install_dir().and_then(|dir| Ok((dir, installed_exe()?))) {
            Ok(paths) => paths,
            Err(e) => {
                let _ = super::PROBLEM.set(format!("Agent Vault is not installed. {e}"));
                return true;
            }
        };
        if same(&exe, &target) {
            register(&exe, &install_dir);
            return true;
        }
        if !claim() {
            return false;
        }
        let installed = fs::create_dir_all(&install_dir).and_then(|_| {
            if target.exists() {
                let _ = fs::remove_file(target.with_extension("exe.old"));
                fs::rename(&target, target.with_extension("exe.old"))?;
            }
            fs::copy(&exe, &target).map(|_| ())
        });
        match installed {
            Ok(()) => {
                register(&target, &install_dir);
                let _ = Command::new(&target).arg("--after-update").spawn();
                false
            }
            Err(_) => true,
        }
    }

    pub fn set_window_icon(hwnd: isize) {
        use windows::Win32::{
            Foundation::{HWND, LPARAM, WPARAM},
            System::LibraryLoader::GetModuleHandleW,
            UI::WindowsAndMessaging::{
                ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SendMessageW, WM_SETICON,
            },
        };
        let hwnd = HWND(hwnd as *mut _);
        unsafe {
            let Ok(module) = GetModuleHandleW(None) else { return };
            for (kind, size) in [(ICON_BIG, 32), (ICON_SMALL, 16)] {
                if let Ok(icon) =
                    LoadImageW(Some(module.into()), PCWSTR(1 as _), IMAGE_ICON, size, size, LR_DEFAULTCOLOR)
                {
                    SendMessageW(hwnd, WM_SETICON, Some(WPARAM(kind as usize)), Some(LPARAM(icon.0 as isize)));
                }
            }
        }
    }

    /// Puts `bytes` in place of the running executable and starts it. The caller then exits.
    pub fn apply_update(bytes: &[u8]) -> Result<(), String> {
        let exe = env::current_exe().map_err(|e| e.to_string())?;
        let new = exe.with_extension("exe.new");
        let old = exe.with_extension("exe.old");
        // On disk before the rename: after a power loss, the app must be the old build or the
        // new one, not an empty file.
        fs::File::create(&new)
            .and_then(|mut file| {
                file.write_all(bytes)?;
                file.sync_all()
            })
            .map_err(|e| format!("Cannot write the update: {e}"))?;
        let _ = fs::remove_file(&old);
        fs::rename(&exe, &old).map_err(|e| format!("Cannot replace the app: {e}"))?;
        if let Err(e) = fs::rename(&new, &exe) {
            let _ = fs::rename(&old, &exe);
            return Err(format!("Cannot replace the app: {e}"));
        }
        Command::new(&exe).arg("--after-update").spawn().map_err(|e| format!("Cannot start the update: {e}"))?;
        Ok(())
    }
}
