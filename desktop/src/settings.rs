use std::{fs, io::Write, time::Duration};

use serde::{Deserialize, Serialize};

pub const HOTKEY: &str = "ctrl+alt+v";
pub const HOTKEY_LABEL: &str = "Ctrl+Alt+V";

/// How often the app tries to read the settings file, and the wait between the tries. Another
/// program, such as a virus scanner or a sync tool, can hold the file open for a moment.
const READ_TRIES: usize = 5;
const READ_WAIT: Duration = Duration::from_millis(40);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub always_on_top: bool,
    pub corner_card: bool,
    pub notifications: bool,
    pub hotkey: bool,
    pub start_with_windows: bool,
    pub auto_update: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            always_on_top: false,
            corner_card: true,
            notifications: false,
            hotkey: true,
            start_with_windows: true,
            auto_update: true,
        }
    }
}

impl Settings {
    /// The corner card and the Windows notification show the same request in the same place,
    /// so only one of them is on.
    pub fn load() -> Self {
        let path = crate::net::dir().join("settings.json");
        let mut settings = Settings::read_settings(|| fs::read_to_string(&path));
        if settings.corner_card && settings.notifications {
            settings.notifications = false;
        }
        settings
    }

    /// Reads the settings file. A file that the system cannot read for a moment, such as one
    /// that another program holds open, keeps the person's values: the read is tried again a
    /// few times over a short time. A file that cannot be read at all, or that is damaged,
    /// gives the cautious values. A missing file gives the defaults.
    fn read_settings(read: impl Fn() -> std::io::Result<String>) -> Self {
        let mut tries = 1;
        loop {
            match read() {
                Ok(text) => return Settings::parse(&text),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Settings::default(),
                Err(_) if tries < READ_TRIES => {
                    tries += 1;
                    std::thread::sleep(READ_WAIT);
                }
                Err(_) => return Settings::cautious(),
            }
        }
    }

    /// The defaults for a file that the app cannot read or parse. Updates and autostart stay
    /// off: a damaged file must not turn them on again.
    fn cautious() -> Self {
        Settings { auto_update: false, start_with_windows: false, ..Settings::default() }
    }

    fn parse(text: &str) -> Self {
        serde_json::from_str(text).unwrap_or_else(|_| Settings::cautious())
    }

    pub fn save(&self) {
        let dir = crate::net::dir();
        let _ = fs::create_dir_all(&dir);
        let text = serde_json::to_string_pretty(self).unwrap_or_default();
        let temp = dir.join("settings.json.tmp");
        // A write that is cut must not leave a damaged settings file: the next start would then
        // turn automatic updates and autostart back on.
        let _ = (|| -> std::io::Result<()> {
            {
                let mut file = fs::File::create(&temp)?;
                file.write_all(text.as_bytes())?;
                file.sync_all()?;
            }
            fs::rename(&temp, dir.join("settings.json"))
        })();
    }
}
