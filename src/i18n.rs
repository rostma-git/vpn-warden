//! Interface languages.
//!
//! Every user-visible string is written in the code in English (the source language) and is
//! looked up by that text: `tr("Connected")`. English returns the text itself; a string a
//! translation lacks also falls back to English, so a forgotten translation is never broken.
//!
//! Translations are plain gettext `.po` files, one per language, in the `lang` folder next to
//! the program (`C:\Program Files\VPN Warden\lang\uk.po`): the msgid is the English text, the
//! msgstr its translation. The file name is the language code; the header line
//! `Language-Name: Українська` is the name shown in the language picker. To add a language, put
//! a `.po` file into that folder: no rebuild is needed, it appears in the picker at the next
//! start. A file named like an embedded language (`ru.po`, `uk.po`) replaces the embedded one,
//! so wording can be corrected the same way. Russian and Ukrainian are also embedded in the
//! programs, so they work even when the `lang` folder is missing.
//!
//! Which language is used:
//!   1. the user's own choice: `%APPDATA%\VpnWarden\user.ini`, `[ui] language=<code>`
//!   2. the machine default an administrator may set: `%ProgramData%\VpnWarden\ui.ini`,
//!      `[ui] language=<code>` (`vpnd lang ru`, or `UILANG=ru` for the MSI); absent by default
//!   3. the Windows interface language when a translation for it exists, else English.
//!
//! The same user.ini keeps the per-user look: `theme=system|light|dark`, `animation=on|off`.
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

/// A language code ("en", "ru", "uk", "de"…): the name of its `.po` file without the extension.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Lang(String);

/// One entry of the language picker.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LangInfo {
    pub code: String,
    pub name: String,
}

impl Lang {
    pub fn en() -> Lang {
        Lang("en".into())
    }

    pub fn code(&self) -> &str {
        &self.0
    }

    /// The language for a code typed by a person or found in an ini file, if it exists.
    pub fn parse(s: &str) -> Option<Lang> {
        let mut c = s.trim().to_ascii_lowercase().replace('_', "-");
        if c == "ua" {
            c = "uk".into();
        }
        available().iter().find(|l| l.code == c).map(|l| Lang(l.code.clone()))
    }
}

type Catalog = HashMap<String, String>;

/// Languages shipped inside the programs.
const EMBEDDED: &[(&str, &str)] = &[("ru", include_str!("../lang/ru.po")), ("uk", include_str!("../lang/uk.po"))];

struct Current {
    code: String,
    map: Catalog,
}

static CURRENT: RwLock<Option<Current>> = RwLock::new(None);

/// The folder of the translation files: `lang` next to the running program.
pub fn lang_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("lang")))
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix('"').unwrap_or(s);
    let s = s.strip_suffix('"').unwrap_or(s);
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Parse a `.po` file: the catalog (msgid → msgstr, untranslated entries left out) and the
/// `Language-Name` of its header. Entries with a msgctxt, plurals and fuzzy flags are not used.
pub fn parse_po(text: &str) -> (Catalog, Option<String>) {
    #[derive(PartialEq)]
    enum Cur {
        None,
        Id,
        Str,
        Ctx,
    }
    let mut map = Catalog::new();
    let mut name = None;
    let (mut id, mut st, mut ctx): (Option<String>, Option<String>, bool) = (None, None, false);
    let mut cur = Cur::None;
    let mut flush = |id: &mut Option<String>, st: &mut Option<String>, ctx: &mut bool| {
        if let (Some(i), Some(s)) = (id.take(), st.take()) {
            if i.is_empty() {
                for line in s.lines() {
                    if let Some(v) = line.strip_prefix("Language-Name:") {
                        let v = v.trim();
                        if !v.is_empty() {
                            name = Some(v.to_string());
                        }
                    }
                }
            } else if !*ctx && !s.is_empty() {
                map.insert(i, s);
            }
        }
        *id = None;
        *st = None;
        *ctx = false;
    };
    for raw in text.lines() {
        let l = raw.trim().trim_start_matches('\u{feff}');
        if l.is_empty() {
            flush(&mut id, &mut st, &mut ctx);
            cur = Cur::None;
        } else if l.starts_with('#') {
            continue;
        } else if let Some(r) = l.strip_prefix("msgctxt") {
            if id.is_some() && st.is_some() {
                flush(&mut id, &mut st, &mut ctx);
            }
            ctx = true;
            let _ = r;
            cur = Cur::Ctx;
        } else if let Some(r) = l.strip_prefix("msgid") {
            if id.is_some() && st.is_some() {
                flush(&mut id, &mut st, &mut ctx);
            }
            id = Some(unquote(r));
            st = None;
            cur = Cur::Id;
        } else if let Some(r) = l.strip_prefix("msgstr") {
            st = Some(unquote(r));
            cur = Cur::Str;
        } else if l.starts_with('"') {
            let piece = unquote(l);
            match cur {
                Cur::Id => {
                    if let Some(i) = id.as_mut() {
                        i.push_str(&piece)
                    }
                }
                Cur::Str => {
                    if let Some(s) = st.as_mut() {
                        s.push_str(&piece)
                    }
                }
                _ => {}
            }
        }
    }
    flush(&mut id, &mut st, &mut ctx);
    (map, name)
}

fn file_catalog(code: &str) -> Option<(Catalog, Option<String>)> {
    let p = lang_dir()?.join(format!("{code}.po"));
    let text = std::fs::read_to_string(p).ok()?;
    Some(parse_po(&text))
}

fn embedded_catalog(code: &str) -> Option<(Catalog, Option<String>)> {
    EMBEDDED.iter().find(|(c, _)| *c == code).map(|(_, t)| parse_po(t))
}

/// All languages: English, the embedded ones and every `*.po` in the `lang` folder.
pub fn available() -> Vec<LangInfo> {
    let mut found: Vec<LangInfo> = Vec::new();
    for (code, text) in EMBEDDED {
        let name = parse_po(text).1.unwrap_or_else(|| code.to_uppercase());
        found.push(LangInfo { code: (*code).into(), name });
    }
    if let Some(dir) = lang_dir() {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.filter_map(|e| e.ok()) {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("po")) != Some(true) {
                    continue;
                }
                let Some(code) = p.file_stem().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()) else { continue };
                if code == "en" || code.is_empty() {
                    continue;
                }
                let name = std::fs::read_to_string(&p).ok().and_then(|t| parse_po(&t).1).unwrap_or_else(|| code.to_uppercase());
                match found.iter_mut().find(|l| l.code == code) {
                    Some(l) => l.name = name, // a file replaces the embedded language of the same code
                    None => found.push(LangInfo { code, name }),
                }
            }
        }
    }
    found.sort_by(|a, b| a.code.cmp(&b.code));
    let mut all = vec![LangInfo { code: "en".into(), name: "English".into() }];
    all.extend(found);
    all
}

fn load(code: &str) -> Option<Catalog> {
    if code == "en" {
        return Some(Catalog::new());
    }
    // a file in the lang folder wins over the embedded text of the same language
    let mut map = embedded_catalog(code).map(|c| c.0);
    if let Some((fm, _)) = file_catalog(code) {
        match map.as_mut() {
            Some(m) => m.extend(fm),
            None => map = Some(fm),
        }
    }
    map
}

/// Make `lang` the language of this program. False if it cannot be loaded (English is kept).
pub fn set(lang: &Lang) -> bool {
    match load(lang.code()) {
        Some(map) => {
            *CURRENT.write().unwrap() = Some(Current { code: lang.code().to_string(), map });
            true
        }
        None => false,
    }
}

pub fn current() -> Lang {
    match CURRENT.read().unwrap().as_ref() {
        Some(c) => Lang(c.code.clone()),
        None => Lang::en(),
    }
}

/// The text in the current language; the English original when there is no translation.
pub fn tr(en: &str) -> Cow<'_, str> {
    if let Some(c) = CURRENT.read().unwrap().as_ref() {
        if let Some(s) = c.map.get(en) {
            return Cow::Owned(s.clone());
        }
    }
    Cow::Borrowed(en)
}

/// Owned form of `tr`, for call sites that need a `String` or `&String`.
pub fn t(en: &str) -> String {
    tr(en).into_owned()
}

/// The text in a given language (for tests and tools).
pub fn tr_in(code: &str, en: &str) -> String {
    load(code).and_then(|m| m.get(en).cloned()).unwrap_or_else(|| en.to_string())
}

/// Fill `{}` (in order) and `{1}`, `{2}`… (by position) with `args`. Translations may need
/// another word order than the English original, hence the numbered form.
pub fn fill(template: &str, args: &[String]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next = 0usize;
    let mut it = template.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if c == '{' {
            if let Some(end) = template[i..].find('}') {
                let inner = &template[i + 1..i + end];
                let idx = if inner.is_empty() {
                    let n = next;
                    next += 1;
                    Some(n)
                } else {
                    inner.parse::<usize>().ok().and_then(|n| n.checked_sub(1))
                };
                if let Some(n) = idx {
                    if let Some(a) = args.get(n) {
                        out.push_str(a);
                    }
                    // skip to after '}'
                    while let Some(&(j, _)) = it.peek() {
                        if j < i + end + 1 {
                            it.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

/// `trf!("Подключено: {}", name)`: translate the template, then fill the placeholders.
#[macro_export]
macro_rules! trf {
    ($tpl:expr $(, $arg:expr)* $(,)?) => {
        $crate::i18n::fill(&$crate::i18n::tr($tpl), &[$(($arg).to_string()),*])
    };
}

// ------------------------------------------------------------------ ini files

pub fn machine_ini() -> PathBuf {
    crate::paths::data_dir().join("ui.ini")
}

/// `%APPDATA%\VpnWarden`: everything that belongs to one user (look, language). Machine-wide
/// settings live in `%ProgramData%\VpnWarden` (paths::data_dir).
pub fn user_dir() -> Option<PathBuf> {
    let appdata = PathBuf::from(std::env::var_os("APPDATA")?);
    Some(appdata.join(crate::paths::APP_DIR))
}

/// `%APPDATA%\VpnWarden\user.ini` (under the user's profile).
pub fn user_ini() -> Option<PathBuf> {
    user_dir().map(|d| d.join("user.ini"))
}

/// Comment line `vpnd lang` puts on top of ui.ini: a language chosen on purpose.
pub const ADMIN_MARK: &str = "; set by an administrator (vpnd lang / MSI UILANG)";

/// Set the machine default language, marking the file as chosen on purpose.
pub fn write_machine_lang(code: &str) -> std::io::Result<()> {
    let p = machine_ini();
    ini_set(&p, "language", code)?;
    let text = std::fs::read_to_string(&p)?;
    if !text.contains(ADMIN_MARK) {
        std::fs::write(&p, format!("{}\r\n{}", ADMIN_MARK, text))?;
    }
    Ok(())
}

/// Version 0.1.18 wrote a `ui.ini` with just `language=uk` at the first start of the service, so a
/// machine whose Windows is Russian or English was stuck on Ukrainian. That file is exactly two
/// lines (a language chosen on purpose carries ADMIN_MARK) and is removed so the Windows
/// language applies again.
pub fn is_stale_machine_ini(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(|l| l.trim().trim_start_matches('\u{feff}')).filter(|l| !l.is_empty()).collect();
    lines == ["[ui]", "language=uk"]
}

pub fn remove_stale_machine_ini() -> bool {
    let p = machine_ini();
    match std::fs::read_to_string(&p) {
        Ok(text) if is_stale_machine_ini(&text) => std::fs::remove_file(&p).is_ok(),
        _ => false,
    }
}

/// Value of `key` in the `[ui]` section of an ini file.
pub fn ini_get(path: &Path, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    ini_get_text(&text, key)
}

fn ini_get_text(text: &str, key: &str) -> Option<String> {
    let mut in_ui = false;
    for line in text.lines() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.starts_with('[') {
            in_ui = l.eq_ignore_ascii_case("[ui]");
        } else if in_ui && !l.starts_with(';') && !l.starts_with('#') {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

/// Set `key` in the `[ui]` section, keeping everything else of the file as it is.
pub fn ini_set(path: &Path, key: &str, value: &str) -> std::io::Result<()> {
    let old = std::fs::read_to_string(path).unwrap_or_default();
    let new = ini_set_text(&old, key, value);
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(path, new)
}

fn ini_set_text(old: &str, key: &str, value: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let (mut in_ui, mut seen_ui, mut done) = (false, false, false);
    let mut insert_at: Option<usize> = None;
    for line in old.lines() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.starts_with('[') {
            if in_ui && !done && insert_at.is_none() {
                insert_at = Some(out.len());
            }
            in_ui = l.eq_ignore_ascii_case("[ui]");
            seen_ui |= in_ui;
        } else if in_ui && !l.starts_with(';') && !l.starts_with('#') {
            if let Some((k, _)) = l.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    out.push(format!("{}={}", key, value));
                    done = true;
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }
    if !done {
        if !seen_ui {
            if !out.is_empty() && !out.last().map_or(true, |l| l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[ui]".to_string());
            out.push(format!("{}={}", key, value));
        } else {
            let at = insert_at.unwrap_or(out.len());
            out.insert(at, format!("{}={}", key, value));
        }
    }
    let mut s = out.join("\r\n");
    s.push_str("\r\n");
    s
}

/// The language for a Windows locale name ("uk-UA", "de-DE", "en-US"): an exact match of a
/// translation file, then its primary part ("uk", "de"), else English.
pub fn pick_lang(locale: &str, avail: &[LangInfo]) -> Lang {
    let l = locale.trim().to_ascii_lowercase().replace('_', "-");
    let primary = l.split('-').next().unwrap_or("").to_string();
    for want in [l.as_str(), primary.as_str()] {
        if let Some(f) = avail.iter().find(|a| a.code == want) {
            return Lang(f.code.clone());
        }
    }
    Lang::en()
}

/// The Windows interface language of the current user (the system one for the service),
/// as far as a translation for it exists.
pub fn system_lang(for_user: bool) -> Lang {
    use windows_sys::Win32::Globalization::{GetSystemDefaultUILanguage, GetUserDefaultUILanguage, LCIDToLocaleName};
    let mut buf = [0u16; 86];
    let n = unsafe {
        let id = if for_user { GetUserDefaultUILanguage() } else { GetSystemDefaultUILanguage() };
        LCIDToLocaleName(id as u32, buf.as_mut_ptr(), buf.len() as i32, 0)
    };
    let name = if n > 1 { String::from_utf16_lossy(&buf[..(n as usize - 1)]) } else { String::new() };
    pick_lang(&name, &available())
}

/// The machine default set by an administrator (`ui.ini`), if any.
pub fn machine_lang() -> Option<Lang> {
    ini_get(&machine_ini(), "language").and_then(|s| Lang::parse(&s))
}

/// The user's own choice, if any.
pub fn user_lang() -> Option<Lang> {
    user_ini().and_then(|p| ini_get(&p, "language")).and_then(|s| Lang::parse(&s))
}

/// The language a program of this user shows: own choice, else the machine default, else the
/// Windows interface language of the user.
pub fn resolve() -> Lang {
    user_lang().or_else(machine_lang).unwrap_or_else(|| system_lang(true))
}

/// For GUI and console: pick the language from the ini files (or `override_` from the command line).
pub fn init_client(override_: Option<Lang>) -> Lang {
    let l = override_.unwrap_or_else(resolve);
    set(&l);
    l
}

/// The language of the service's own texts: the machine default if an administrator set one,
/// else the Windows system language.
pub fn service_lang() -> Lang {
    machine_lang().unwrap_or_else(|| system_lang(false))
}

pub fn init_service() -> Lang {
    if remove_stale_machine_ini() {
        tracing::info!("removed the ui.ini written by version 0.1.18 (language=uk): the Windows language applies");
    }
    let l = service_lang();
    set(&l);
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placeholders(s: &str) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        let mut rest = s;
        while let Some(i) = rest.find('{') {
            if let Some(j) = rest[i..].find('}') {
                v.push(rest[i..i + j + 1].to_string());
                rest = &rest[i + j + 1..];
            } else {
                break;
            }
        }
        v.sort();
        v
    }

    fn embedded(code: &str) -> Catalog {
        embedded_catalog(code).unwrap().0
    }

    #[test]
    fn po_parser_handles_continuations_escapes_and_the_header() {
        let po = "# comment\r\nmsgid \"\"\r\nmsgstr \"\"\r\n\"Language: xx\\n\"\r\n\"Language-Name: Xxish\\n\"\r\n\r\n\
                  msgid \"Hello \\\"you\\\"\\n\"\r\nmsgstr \"A \"\r\n\"B\\n\"\r\n\r\n\
                  msgctxt \"menu\"\r\nmsgid \"Cut\"\r\nmsgstr \"X\"\r\n\r\nmsgid \"Open\"\r\nmsgstr \"\"\r\n";
        let (m, name) = parse_po(po);
        assert_eq!(name.as_deref(), Some("Xxish"));
        assert_eq!(m.get("Hello \"you\"\n").map(|s| s.as_str()), Some("A B\n"));
        assert!(!m.contains_key("Cut"), "entries with a context are not used");
        assert!(!m.contains_key("Open"), "empty translations fall back to English");
    }

    #[test]
    fn the_embedded_translations_are_complete_and_consistent() {
        let (ru, uk) = (embedded("ru"), embedded("uk"));
        assert!(ru.len() > 200, "ru has only {} entries", ru.len());
        let mut a: Vec<&String> = ru.keys().collect();
        let mut b: Vec<&String> = uk.keys().collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "ru.po and uk.po must translate the same English texts");
        for (en, uk_s) in &uk {
            let ru_s = &ru[en];
            assert_eq!(placeholders(en).len(), placeholders(uk_s).len(), "placeholders differ (uk): {en}");
            assert_eq!(placeholders(en).len(), placeholders(ru_s).len(), "placeholders differ (ru): {en}");
            // a Ukrainian text must not carry Russian-only letters
            assert!(!uk_s.chars().any(|c| matches!(c, 'ы' | 'э' | 'ъ' | 'ё')), "Russian letters in uk: {uk_s}");
        }
        assert_eq!(parse_po(EMBEDDED[0].1).1.as_deref(), Some("Русский"));
        assert_eq!(parse_po(EMBEDDED[1].1).1.as_deref(), Some("Українська"));
    }

    #[test]
    fn fill_handles_plain_and_numbered_placeholders() {
        let a = vec!["A".to_string(), "B".to_string()];
        assert_eq!(fill("x {} y {}", &a), "x A y B");
        assert_eq!(fill("x {2} y {1}", &a), "x B y A");
        assert_eq!(fill("«{}»: {}", &["п".to_string(), "e".to_string()]), "«п»: e");
        assert_eq!(fill("no args", &a), "no args");
    }

    #[test]
    fn languages_parse_fall_back_and_are_listed() {
        assert_eq!(Lang::parse("UA").unwrap().code(), "uk");
        assert_eq!(Lang::parse(" en ").unwrap().code(), "en");
        assert!(Lang::parse("xx").is_none());
        let names: Vec<String> = available().into_iter().map(|l| l.name).collect();
        assert!(names.contains(&"English".to_string()) && names.contains(&"Українська".to_string()));
        assert_eq!(tr_in("uk", "a text nobody translated"), "a text nobody translated");
        assert_eq!(tr_in("uk", "Save"), "Зберегти");
        assert_eq!(tr_in("en", "Save"), "Save");
    }

    #[test]
    fn the_windows_locale_picks_a_translation_or_english() {
        let avail = vec![
            LangInfo { code: "en".into(), name: "English".into() },
            LangInfo { code: "ru".into(), name: "Русский".into() },
            LangInfo { code: "uk".into(), name: "Українська".into() },
            LangInfo { code: "pt-br".into(), name: "Português".into() },
        ];
        assert_eq!(pick_lang("uk-UA", &avail).code(), "uk");
        assert_eq!(pick_lang("ru-RU", &avail).code(), "ru");
        assert_eq!(pick_lang("en-US", &avail).code(), "en");
        assert_eq!(pick_lang("pt-BR", &avail).code(), "pt-br");
        assert_eq!(pick_lang("de-DE", &avail).code(), "en", "no German file: English");
        assert_eq!(pick_lang("", &avail).code(), "en");
    }

    #[test]
    fn only_the_ini_of_version_0_1_18_counts_as_stale() {
        assert!(is_stale_machine_ini("[ui]\r\nlanguage=uk\r\n"));
        assert!(is_stale_machine_ini("\u{feff}[ui]\nlanguage=uk"));
        assert!(!is_stale_machine_ini(&format!("{}\r\n[ui]\r\nlanguage=uk\r\n", ADMIN_MARK)), "chosen on purpose");
        assert!(!is_stale_machine_ini("[ui]\r\nlanguage=ru\r\n"));
        assert!(!is_stale_machine_ini("[ui]\r\nlanguage=uk\r\ntheme=dark\r\n"));
        assert!(!is_stale_machine_ini(""));
    }

    #[test]
    fn ini_round_trip_keeps_the_rest() {
        let t = ini_set_text("; note\r\n[other]\r\na=1\r\n[ui]\r\ntheme=dark\r\n", "language", "uk");
        assert_eq!(ini_get_text(&t, "language").as_deref(), Some("uk"));
        assert_eq!(ini_get_text(&t, "theme").as_deref(), Some("dark"));
        let t2 = ini_set_text(&t, "language", "en");
        assert_eq!(ini_get_text(&t2, "language").as_deref(), Some("en"));
        assert!(t2.contains("[other]") && t2.contains("a=1") && t2.contains("; note"));
        assert_eq!(t2.matches("language=").count(), 1);
        let fresh = ini_set_text("", "language", "uk");
        assert_eq!(fresh, "[ui]\r\nlanguage=uk\r\n");
    }

    /// Every text passed to `t(…)`, `trf!(…)`, `tr(…)` or the Slint `Tr.t(…)` must have an entry in
    /// the translations, or it would silently stay English. Keys are English now.
    #[test]
    fn every_translated_literal_in_the_sources_is_in_the_translations() {
        let sources: [(&str, &str); 7] = [
            ("vpntui/ui.rs", include_str!("bin/vpntui/ui.rs")),
            ("vpntui/app.rs", include_str!("bin/vpntui/app.rs")),
            ("proto.rs", include_str!("proto.rs")),
            ("engine.rs", include_str!("engine.rs")),
            ("client.rs", include_str!("client.rs")),
            ("gui/main.rs", include_str!("../gui/src/main.rs")),
            ("gui/main.slint", include_str!("../gui/ui/main.slint")),
        ];
        let rowview = include_str!("../gui/ui/rowview.slint");
        let ru = embedded("ru");
        let mut missing = Vec::new();
        let mut scanned = 0;
        for (name, src) in sources.iter().copied().chain(std::iter::once(("gui/rowview.slint", rowview))) {
            let b = src.as_bytes();
            let mut i = 0;
            while i < b.len() {
                let rest = &src[i..];
                let head = ["Tr.t1(", "Tr.t(", "trf!(", "tr(", "t("].iter().find(|h| {
                    rest.starts_with(**h)
                        && (h.starts_with("Tr.") || h.starts_with("trf") || i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'!' || b[i - 1] == b'.'))
                });
                if let Some(h) = head {
                    let mut j = i + h.len();
                    while j < b.len() && (b[j] == b' ' || b[j] == b'\n' || b[j] == b'\r') {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b'"' {
                        let chars: Vec<char> = src[j + 1..].chars().collect();
                        let (mut lit, mut ci) = (String::new(), 0);
                        while ci < chars.len() && chars[ci] != '"' {
                            if chars[ci] == '\\' && ci + 1 < chars.len() {
                                match chars[ci + 1] {
                                    'n' => lit.push('\n'),
                                    '"' => lit.push('"'),
                                    '\\' => lit.push('\\'),
                                    c => {
                                        lit.push('\\');
                                        lit.push(c)
                                    }
                                }
                                ci += 2;
                            } else {
                                lit.push(chars[ci]);
                                ci += 1;
                            }
                        }
                        let consumed: usize = chars[..ci].iter().map(|c| c.len_utf8()).sum();
                        if lit.chars().any(|c| c.is_alphabetic()) {
                            scanned += 1;
                            if !ru.contains_key(&lit) {
                                missing.push(format!("{name}: {lit}"));
                            }
                        }
                        i = j + 1 + consumed;
                        continue;
                    }
                }
                i += rest.chars().next().map_or(1, |c| c.len_utf8());
            }
        }
        assert!(scanned > 150, "the scanner found only {scanned} texts: it is broken");
        assert!(missing.is_empty(), "not in lang/*.po:\n{}", missing.join("\n"));
    }
}
