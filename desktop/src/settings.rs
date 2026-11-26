use std::fs;

use serde::{Deserialize, Serialize};

pub const HOTKEY: &str = "ctrl+alt+v";
pub const HOTKEY_LABEL: &str = "Ctrl+Alt+V";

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
        let mut settings: Settings = fs::read_to_string(crate::net::dir().join("settings.json"))
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        if settings.corner_card && settings.notifications {
            settings.notifications = false;
        }
        settings
    }

    pub fn save(&self) {
        let _ = fs::create_dir_all(crate::net::dir());
        let _ =
            fs::write(crate::net::dir().join("settings.json"), serde_json::to_string_pretty(self).unwrap_or_default());
    }
}
