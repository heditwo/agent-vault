//! Installing into `%LocalAppData%\agent-vault`, uninstalling, and replacing the running
//! executable with an update from the broker.

pub const BUILD: &str = match option_env!("AGENT_VAULT_COMMIT") {
    Some(commit) => commit,
    None => "dev",
};

pub fn version() -> &'static str {
    &BUILD[..BUILD.len().min(7)]
}

#[cfg(windows)]
pub use windows_install::{apply_update, prepare, set_autostart};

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

    fn shortcut() -> PathBuf {
        PathBuf::from(env::var_os("APPDATA").unwrap_or_default())
            .join("Microsoft\\Windows\\Start Menu\\Programs\\agent-vault.lnk")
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
            let _ = RegSetKeyValueW(HKEY_CURRENT_USER, key, name, REG_SZ.0, Some(wide.as_ptr().cast()), (wide.len() * 2) as u32);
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
            link.SetDescription(w!("agent-vault: approve agent requests"))?;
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
        set_string(UNINSTALL, w!("DisplayName"), "agent-vault");
        set_string(UNINSTALL, w!("DisplayVersion"), super::version());
        set_string(UNINSTALL, w!("Publisher"), "agent-vault");
        set_string(UNINSTALL, w!("DisplayIcon"), &exe.display().to_string());
        set_string(UNINSTALL, w!("InstallLocation"), &install_dir().display().to_string());
        set_string(UNINSTALL, w!("UninstallString"), &format!("{quoted} --uninstall"));
        set_dword(UNINSTALL, w!("NoModify"), 1);
        set_dword(UNINSTALL, w!("NoRepair"), 1);
        let _ = create_shortcut(exe);
    }

    fn uninstall() {
        unsafe {
            let _ = RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, w!("agent-vault"));
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, UNINSTALL);
        }
        let _ = fs::remove_file(shortcut());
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
