//! User interface translations shared by the CLI and the GUI.
//!
//! English is the default language and Italian is the second one. Every
//! message is a [`Msg`] key with both translations side by side in the
//! table below. Placeholders are positional (`{0}`, `{1}`, ...) and are
//! filled by [`tf`]. The active language is process-wide: pick it once at
//! startup with [`system_lang`] or an explicit choice, then call [`set_lang`].

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

use axcrypt_core::AxError;

mod messages;

pub use messages::Msg;

/// A supported interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    It,
}

impl Lang {
    /// Every supported language, default first.
    pub const ALL: [Lang; 2] = [Lang::En, Lang::It];

    /// Short code used on the command line and in settings (`en`, `it`).
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::It => "it",
        }
    }

    /// Name of the language in the language itself.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::It => "Italiano",
        }
    }

    /// Parses a short code (`en`, `it`), ignoring case and surrounding spaces.
    pub fn parse(code: &str) -> Option<Lang> {
        let code = code.trim();
        Lang::ALL
            .into_iter()
            .find(|l| l.code().eq_ignore_ascii_case(code))
    }

    /// Maps a system locale (`it-IT`, `it_CH.UTF-8`, `en-US`, ...) to a
    /// language: Italian for any Italian locale, English otherwise.
    pub fn from_locale(locale: &str) -> Lang {
        let primary = locale
            .split(['-', '_', '.', '@'])
            .next()
            .unwrap_or_default();
        if primary.eq_ignore_ascii_case("it") {
            Lang::It
        } else {
            Lang::En
        }
    }
}

/// Language of the operating system, English when it cannot be read.
pub fn system_lang() -> Lang {
    sys_locale::get_locale()
        .map(|l| Lang::from_locale(&l))
        .unwrap_or(Lang::En)
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Sets the active language for the whole process.
pub fn set_lang(lang: Lang) {
    let v = match lang {
        Lang::En => 0,
        Lang::It => 1,
    };
    CURRENT.store(v, Ordering::Relaxed);
}

/// The active language (English until [`set_lang`] is called).
pub fn lang() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::It,
        _ => Lang::En,
    }
}

/// Text of `msg` in the active language.
pub fn t(msg: Msg) -> &'static str {
    msg.text(lang())
}

/// Text of `msg` in the active language with `{0}`, `{1}`, ... replaced by
/// `args`.
pub fn tf(msg: Msg, args: &[&dyn Display]) -> String {
    fill(t(msg), args)
}

/// Replaces `{n}` placeholders in `template` with `args[n]`. A placeholder
/// without a matching argument is left as it is.
pub fn fill(template: &str, args: &[&dyn Display]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let arg = after.find('}').and_then(|end| {
            let idx: usize = after[..end].parse().ok()?;
            Some((args.get(idx)?, end))
        });
        match arg {
            Some((value, end)) => {
                out.push_str(&value.to_string());
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Message for a core error in the active language. Technical details
/// carried by the error (offsets, field names, library messages) stay as
/// they are.
pub fn error_text(e: &AxError) -> String {
    match e {
        AxError::Io(err) => tf(Msg::ErrIo, &[err]),
        AxError::Decode(d) => tf(Msg::ErrDecode, &[d]),
        AxError::FormatLimit(d) => tf(Msg::ErrFormatLimit, &[d]),
        AxError::BadMagic => t(Msg::ErrBadMagic).into(),
        AxError::UnsupportedAlgo(f) => tf(Msg::ErrUnsupportedAlgo, &[f]),
        AxError::Kdf(d) => tf(Msg::ErrKdf, &[d]),
        AxError::Decrypt => t(Msg::ErrDecrypt).into(),
        AxError::Encrypt => t(Msg::ErrEncrypt).into(),
        AxError::NoMatchingSlot => t(Msg::ErrNoMatchingSlot).into(),
        AxError::SlotsTampered => t(Msg::ErrSlotsTampered).into(),
        AxError::SlotFull => t(Msg::ErrSlotFull).into(),
        AxError::LastSlot => t(Msg::ErrLastSlot).into(),
        AxError::BadSignature => t(Msg::ErrBadSignature).into(),
        AxError::UntrustedSigner => t(Msg::ErrUntrustedSigner).into(),
        AxError::Corrupt(d) => tf(Msg::ErrCorrupt, &[d]),
        AxError::IntegrityFailed(p) => tf(Msg::ErrIntegrity, &[p]),
        AxError::BadIdentity => t(Msg::ErrBadIdentity).into(),
        AxError::RecoveryBadMagic => t(Msg::ErrRecoveryBadMagic).into(),
        AxError::RecoveryMismatch => t(Msg::ErrRecoveryMismatch).into(),
        AxError::RecoveryTooDamaged { corrupt, parity } => {
            tf(Msg::ErrRecoveryTooDamaged, &[corrupt, parity])
        }
        AxError::RecoveryParams(d) => tf(Msg::ErrRecoveryParams, &[d]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sorted placeholder indices found in a template.
    fn placeholders(s: &str) -> Vec<usize> {
        let mut out = Vec::new();
        let mut rest = s;
        while let Some(start) = rest.find('{') {
            let after = &rest[start + 1..];
            if let Some(end) = after.find('}') {
                if let Ok(n) = after[..end].parse() {
                    out.push(n);
                }
            }
            rest = after;
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    #[test]
    fn every_key_has_english_and_italian_text() {
        assert!(!Msg::ALL.is_empty());
        for &msg in Msg::ALL {
            for lang in Lang::ALL {
                let text = msg.text(lang);
                assert!(!text.trim().is_empty(), "{msg:?} has no {lang:?} text");
            }
        }
    }

    #[test]
    fn translations_use_the_same_placeholders() {
        for &msg in Msg::ALL {
            let en = placeholders(msg.text(Lang::En));
            let it = placeholders(msg.text(Lang::It));
            assert_eq!(en, it, "{msg:?}: placeholders differ");
            // Placeholders are numbered 0, 1, 2, ... without gaps.
            assert!(
                en.iter().enumerate().all(|(i, &n)| i == n),
                "{msg:?}: placeholders are not contiguous"
            );
        }
    }

    #[test]
    fn every_core_error_has_a_message() {
        let samples = [
            AxError::Io(std::io::Error::other("x")),
            AxError::Decode("x"),
            AxError::FormatLimit("x"),
            AxError::BadMagic,
            AxError::UnsupportedAlgo("x"),
            AxError::Kdf("x".into()),
            AxError::Decrypt,
            AxError::Encrypt,
            AxError::NoMatchingSlot,
            AxError::SlotsTampered,
            AxError::SlotFull,
            AxError::LastSlot,
            AxError::BadSignature,
            AxError::UntrustedSigner,
            AxError::Corrupt("x"),
            AxError::IntegrityFailed("x".into()),
            AxError::BadIdentity,
            AxError::RecoveryBadMagic,
            AxError::RecoveryMismatch,
            AxError::RecoveryTooDamaged {
                corrupt: 1,
                parity: 2,
            },
            AxError::RecoveryParams("x".into()),
        ];
        for e in &samples {
            let text = error_text(e);
            assert!(!text.is_empty() && !text.contains('{'), "{e:?}: {text}");
        }
    }

    #[test]
    fn fill_replaces_placeholders() {
        assert_eq!(fill("{0} of {1}", &[&3, &"ten"]), "3 of ten");
        assert_eq!(fill("{1}{0}{1}", &[&"a", &"b"]), "bab");
        assert_eq!(fill("{2} {x} {", &[&1]), "{2} {x} {");
        assert_eq!(fill("no args", &[]), "no args");
        assert_eq!(fill("àè {0} €", &[&"ù"]), "àè ù €");
    }

    #[test]
    fn locale_detection() {
        for it in ["it", "it-IT", "it_CH.UTF-8", "IT-it", "it@euro"] {
            assert_eq!(Lang::from_locale(it), Lang::It, "{it}");
        }
        for en in ["en-US", "en_GB.UTF-8", "de-DE", "C", "", "ita"] {
            assert_eq!(Lang::from_locale(en), Lang::En, "{en}");
        }
    }

    #[test]
    fn parse_codes() {
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse(" IT "), Some(Lang::It));
        assert_eq!(Lang::parse("fr"), None);
        for l in Lang::ALL {
            assert_eq!(Lang::parse(l.code()), Some(l));
        }
    }

    #[test]
    fn set_and_read_language() {
        set_lang(Lang::It);
        assert_eq!(t(Msg::StatusReady), "Pronto.");
        set_lang(Lang::En);
        assert_eq!(t(Msg::StatusReady), "Ready.");
        assert_eq!(lang(), Lang::En);
    }
}
