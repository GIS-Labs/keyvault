//! Application settings (not stored in the database): clipboard clearing, idle auto-lock and
//! the password generator's defaults. Saved as TOML in `%APPDATA%\keyvault\settings.toml`.
//! Nothing secret is stored here.

use std::path::{Path, PathBuf};

use keyvault_core::PasswordOptions;
use serde::{Deserialize, Serialize};

pub const CLIPBOARD_SECONDS: std::ops::RangeInclusive<u32> = 5..=600;
pub const AUTO_LOCK_MINUTES: std::ops::RangeInclusive<u32> = 1..=240;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Values copied from an entry are cleared from the clipboard after this many seconds.
    pub clipboard_clear_seconds: u32,
    /// The database locks after this many minutes without keyboard or mouse input in the
    /// keyvault window.
    pub auto_lock_minutes: u32,
    pub generator: GeneratorSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            clipboard_clear_seconds: 10,
            auto_lock_minutes: 5,
            generator: GeneratorSettings::default(),
        }
    }
}

/// Defaults of the password generator dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneratorSettings {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for GeneratorSettings {
    fn default() -> Self {
        Self::from_options(&PasswordOptions::default())
    }
}

impl GeneratorSettings {
    pub fn options(&self) -> PasswordOptions {
        PasswordOptions {
            length: self.length as usize,
            lowercase: self.lowercase,
            uppercase: self.uppercase,
            digits: self.digits,
            symbols: self.symbols,
            exclude_ambiguous: self.exclude_ambiguous,
        }
    }

    pub fn from_options(o: &PasswordOptions) -> Self {
        Self {
            length: o.length as u32,
            lowercase: o.lowercase,
            uppercase: o.uppercase,
            digits: o.digits,
            symbols: o.symbols,
            exclude_ambiguous: o.exclude_ambiguous,
        }
    }
}

impl Settings {
    /// `%APPDATA%\keyvault\settings.toml` (`None` when APPDATA is not set).
    pub fn default_path() -> Option<PathBuf> {
        let base = std::env::var_os("APPDATA").filter(|v| !v.is_empty())?;
        Some(PathBuf::from(base).join("keyvault").join("settings.toml"))
    }

    /// Read the settings. A missing file gives the defaults; an unreadable or broken one gives
    /// the defaults plus a message for the user. Out-of-range values are brought into range.
    pub fn load(path: &Path) -> (Settings, Option<String>) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (Settings::default(), None)
            }
            Err(e) => {
                return (
                    Settings::default(),
                    Some(format!("没能读取设置文件，已使用默认设置：{e}")),
                )
            }
        };
        match toml::from_str::<Settings>(&text) {
            Ok(s) => (s.clamped(), None),
            Err(e) => (
                Settings::default(),
                Some(format!("设置文件格式不对，已使用默认设置：{e}")),
            ),
        }
    }

    fn clamped(mut self) -> Self {
        let clamp = |v: u32, r: &std::ops::RangeInclusive<u32>| v.clamp(*r.start(), *r.end());
        self.clipboard_clear_seconds = clamp(self.clipboard_clear_seconds, &CLIPBOARD_SECONDS);
        self.auto_lock_minutes = clamp(self.auto_lock_minutes, &AUTO_LOCK_MINUTES);
        let g = &mut self.generator;
        g.length = g.length.clamp(
            keyvault_core::generator::MIN_LENGTH as u32,
            keyvault_core::generator::MAX_LENGTH as u32,
        );
        if !(g.lowercase || g.uppercase || g.digits || g.symbols) {
            *g = GeneratorSettings::default();
        }
        self
    }

    /// Why these settings cannot be saved, if they cannot (message for the user).
    pub fn validate(&self) -> Result<(), String> {
        if !CLIPBOARD_SECONDS.contains(&self.clipboard_clear_seconds) {
            return Err(format!(
                "剪贴板清空时间要在 {} 到 {} 秒之间",
                CLIPBOARD_SECONDS.start(),
                CLIPBOARD_SECONDS.end()
            ));
        }
        if !AUTO_LOCK_MINUTES.contains(&self.auto_lock_minutes) {
            return Err(format!(
                "自动锁定时间要在 {} 到 {} 分钟之间",
                AUTO_LOCK_MINUTES.start(),
                AUTO_LOCK_MINUTES.end()
            ));
        }
        let o = self.generator.options();
        keyvault_core::generator::generate_password(&o)
            .map(|_| ())
            .map_err(|e| format!("密码生成器：{e}"))
    }

    /// Validate and write the file (temporary file, then rename).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let write = || -> std::io::Result<()> {
            std::fs::create_dir_all(dir)?;
            let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
            std::io::Write::write_all(&mut tmp, text.as_bytes())?;
            tmp.persist(path).map_err(|e| e.error)?;
            Ok(())
        };
        write().map_err(|e| format!("没能保存设置：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_agreed_values() {
        let s = Settings::default();
        assert_eq!(s.clipboard_clear_seconds, 10);
        assert_eq!(s.auto_lock_minutes, 5);
        assert_eq!(s.generator.options(), PasswordOptions::default());
        assert!(s.validate().is_ok());
    }

    #[test]
    fn missing_file_gives_defaults_and_save_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("子目录").join("settings.toml");
        assert_eq!(Settings::load(&path), (Settings::default(), None));

        let mut s = Settings {
            clipboard_clear_seconds: 30,
            auto_lock_minutes: 15,
            ..Settings::default()
        };
        s.generator.length = 32;
        s.generator.symbols = false;
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), (s, None));
    }

    #[test]
    fn invalid_values_are_refused_on_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        let s = Settings {
            clipboard_clear_seconds: 1,
            ..Settings::default()
        };
        assert!(s.save(&path).unwrap_err().contains("剪贴板"));
        let s = Settings {
            auto_lock_minutes: 0,
            ..Settings::default()
        };
        assert!(s.save(&path).unwrap_err().contains("自动锁定"));
        let mut s = Settings::default();
        s.generator.lowercase = false;
        s.generator.uppercase = false;
        s.generator.digits = false;
        s.generator.symbols = false;
        assert!(s.save(&path).unwrap_err().contains("至少选择一种字符"));
        assert!(!path.exists());
    }

    #[test]
    fn hand_edited_files_are_clamped_or_fall_back_to_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.toml");
        std::fs::write(
            &path,
            "clipboard_clear_seconds = 0\nauto_lock_minutes = 9999\n[generator]\nlength = 2\n",
        )
        .unwrap();
        let (s, warn) = Settings::load(&path);
        assert_eq!(warn, None);
        assert_eq!(s.clipboard_clear_seconds, 5);
        assert_eq!(s.auto_lock_minutes, 240);
        assert_eq!(s.generator.length, 4);
        assert!(s.generator.symbols, "missing keys keep their defaults");

        std::fs::write(&path, "这不是 TOML").unwrap();
        let (s, warn) = Settings::load(&path);
        assert_eq!(s, Settings::default());
        assert!(warn.unwrap().contains("格式不对"));
    }
}
