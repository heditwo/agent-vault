//! Installing into `%LocalAppData%\agent-vault`, uninstalling, and replacing the running
//! executable with an update from the broker.

pub const BUILD: &str = match option_env!("AGENT_VAULT_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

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
        os::windows::process::CommandExt as _,
        path::{Path, PathBuf},
        process::Command,
    };

    use windows::{
        Win32::{
            System::{
                Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile},
                Registry::{HKEY_CURRENT_USER, REG_DWORD, REG_SZ, RegDeleteKeyValueW, RegDeleteTreeW, RegSetKeyValueW},
            },
            UI::Shell::{IShellLinkW, ShellLink},
        },
        core::{HSTRING, Interface, PCWSTR, w},
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const RUN: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const UNINSTALL: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\agent-vault");

    fn install_dir() -> PathBuf {
        PathBuf::from(env::var_os("LOCALAPPDATA").unwrap_or_default()).join("agent-vault")
    }

    fn installed_exe() -> PathBuf {
        install_dir().join("agent-vault.exe")
    }

    fn programs() -> PathBuf {
        PathBuf::from(env::var_os("APPDATA").unwrap_or_default()).join("Microsoft\\Windows\\Start Menu\\Programs")
    }

    fn shortcut() -> PathBuf {
        programs().join(format!("{}.lnk", super::NAME))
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

    fn create_shortcut(exe: &Path) -> windows::core::Result<()> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            link.SetPath(&HSTRING::from(exe.as_os_str()))?;
            link.SetIconLocation(&HSTRING::from(exe.as_os_str()), 0)?;
            link.SetDescription(w!("Approve requests from your agents"))?;
            link.cast::<IPersistFile>()?.Save(&HSTRING::from(shortcut().as_os_str()), true)
        }
    }

    pub fn set_autostart(on: bool) {
        if on {
            if let Ok(exe) = env::current_exe() {
                set_string(RUN, w!("agent-vault"), &format!("\"{}\"", exe.display()));
            }
        } else {
            unsafe {
                let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, w!("agent-vault"));
            }
        }
    }

    fn register(exe: &Path) {
        let quoted = format!("\"{}\"", exe.display());
        set_string(UNINSTALL, w!("DisplayName"), super::NAME);
        set_string(UNINSTALL, w!("DisplayVersion"), &format!("{} ({})", env!("CARGO_PKG_VERSION"), super::version()));
        set_string(UNINSTALL, w!("Publisher"), super::NAME);
        set_string(UNINSTALL, w!("DisplayIcon"), &exe.display().to_string());
        set_string(UNINSTALL, w!("InstallLocation"), &install_dir().display().to_string());
        set_string(UNINSTALL, w!("UninstallString"), &format!("{quoted} --uninstall"));
        set_dword(UNINSTALL, w!("NoModify"), 1);
        set_dword(UNINSTALL, w!("NoRepair"), 1);
        let _ = fs::remove_file(programs().join("agent-vault.lnk"));
        if let Err(e) = create_shortcut(exe) {
            let _ = super::PROBLEM.set(format!("The Start menu entry could not be made: {}", e.message()));
        }
    }

    fn uninstall() {
        unsafe {
            let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, w!("agent-vault"));
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, UNINSTALL);
        }
        let _ = fs::remove_file(shortcut());
        let _ = fs::remove_file(programs().join("agent-vault.lnk"));
        let settings = PathBuf::from(env::var_os("APPDATA").unwrap_or_default()).join("agent-vault");
        let script = format!(
            "taskkill /f /im agent-vault.exe >nul 2>&1 & ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{}\" & rmdir /s /q \"{}\"",
            install_dir().display(),
            settings.display()
        );
        let _ = Command::new("cmd").args(["/c", &script]).creation_flags(CREATE_NO_WINDOW).spawn();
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
        let target = installed_exe();
        if same(&exe, &target) {
            register(&exe);
            return true;
        }
        if !claim() {
            return false;
        }
        let installed = fs::create_dir_all(install_dir()).and_then(|_| {
            if target.exists() {
                let _ = fs::remove_file(target.with_extension("exe.old"));
                fs::rename(&target, target.with_extension("exe.old"))?;
            }
            fs::copy(&exe, &target).map(|_| ())
        });
        match installed {
            Ok(()) => {
                register(&target);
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
        fs::write(&new, bytes).map_err(|e| format!("Cannot write the update: {e}"))?;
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
