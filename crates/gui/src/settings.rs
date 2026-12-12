//! GUI settings kept between runs: for now only the interface language.
//!
//! Stored as `key=value` lines in `%APPDATA%\AXCrypt\settings.ini` on
//! Windows, `$XDG_CONFIG_HOME/axcrypt/settings.ini` (or
//! `~/.config/axcrypt/settings.ini`) elsewhere.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use axcrypt_i18n::{self as i18n, Lang};

/// Language preference chosen in the settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LangPref {
    /// Follow the system language.
    #[default]
    Auto,
    Fixed(Lang),
}

impl LangPref {
    /// The language to use for this preference.
    pub fn resolve(self) -> Lang {
        match self {
            LangPref::Auto => i18n::system_lang(),
            LangPref::Fixed(lang) => lang,
        }
    }

    fn code(self) -> &'static str {
        match self {
            LangPref::Auto => "auto",
            LangPref::Fixed(lang) => lang.code(),
        }
    }

    fn parse(value: &str) -> LangPref {
        Lang::parse(value).map_or(LangPref::Auto, LangPref::Fixed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    pub lang: LangPref,
}

impl Settings {
    /// Loads the settings, falling back to the defaults when the file is
    /// missing or unreadable.
    pub fn load() -> Settings {
        settings_path()
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|text| Settings::parse(&text))
            .unwrap_or_default()
    }

    pub fn save(&self) -> io::Result<()> {
        let path = settings_path()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no config folder"))?;
        self.save_to(&path)
    }

    fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(path, self.serialize())
    }

    fn parse(text: &str) -> Settings {
        let mut s = Settings::default();
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "language" {
                    s.lang = LangPref::parse(value);
                }
            }
        }
        s
    }

    fn serialize(&self) -> String {
        format!("language={}\n", self.lang.code())
    }
}

fn settings_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let dir = std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("AXCrypt"));
    #[cfg(not(windows))]
    let dir = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|d| d.join("axcrypt"));
    dir.map(|d| d.join("settings.ini"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_serialize_round_trip() {
        for lang in [
            LangPref::Auto,
            LangPref::Fixed(Lang::En),
            LangPref::Fixed(Lang::It),
        ] {
            let s = Settings { lang };
            assert_eq!(Settings::parse(&s.serialize()), s);
        }
    }

    #[test]
    fn unknown_or_missing_values_fall_back_to_auto() {
        assert_eq!(Settings::parse("").lang, LangPref::Auto);
        assert_eq!(Settings::parse("language=fr").lang, LangPref::Auto);
        assert_eq!(Settings::parse("other=1").lang, LangPref::Auto);
        assert_eq!(
            Settings::parse("# comment\r\nlanguage = it\r\n").lang,
            LangPref::Fixed(Lang::It)
        );
    }

    #[test]
    fn save_creates_the_folder() {
        let dir = std::env::temp_dir().join(format!("axgui-settings-{}", std::process::id()));
        let path = dir.join("sub").join("settings.ini");
        let s = Settings {
            lang: LangPref::Fixed(Lang::It),
        };
        s.save_to(&path).unwrap();
        assert_eq!(Settings::parse(&fs::read_to_string(&path).unwrap()), s);
        fs::remove_dir_all(&dir).unwrap();
    }
}
