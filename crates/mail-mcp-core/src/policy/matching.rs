//! Сравнение значений условий с полями письма: адреса и домены, папки и метки Gmail, слова
//! темы и текста, регулярные выражения для темы.
//!
//! Значения условия разбираются в [`Compiled`] один раз; одни и те же разобранные значения
//! используют и решение о письме, и проверка расширения политики, поэтому «совпадает» в
//! обоих местах значит одно и то же.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use regex::{Regex, RegexBuilder};
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;

use super::check::MAX_VALUE_CHARS;
use super::{Condition, Field};

/// Значение условия по адресу (отправитель, получатель).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum AddressPattern {
    /// Точный адрес в нижнем регистре.
    Exact(String),
    /// Домен в нижнем регистре, без `@` и точки в конце; совпадает и с поддоменами.
    Domain(String),
}

impl AddressPattern {
    /// Разбор значения: `user@example.com` — точный адрес, `@example.com` или
    /// `example.com` — домен. `None` — значение не годится (пустое, `a@`, `a@b@c`,
    /// пробелы внутри); такое значение ни с чем не совпадает.
    pub(super) fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_lowercase();
        if value.is_empty() {
            return None;
        }
        if let Some(domain) = value.strip_prefix('@') {
            return normalize_domain(domain).map(Self::Domain);
        }
        match value.split_once('@') {
            Some((local, domain)) => {
                if local.is_empty() || local.chars().any(char::is_whitespace) {
                    return None;
                }
                Some(Self::Exact(format!(
                    "{local}@{}",
                    normalize_domain(domain)?
                )))
            }
            None => normalize_domain(&value).map(Self::Domain),
        }
    }

    /// Совпадает ли адрес письма (отображаемое имя уже отделено разбором заголовка).
    pub(super) fn matches(&self, address: &str) -> bool {
        let Some((local, domain)) = canonical_address(address) else {
            return false;
        };
        match self {
            Self::Exact(exact) => exact
                .rsplit_once('@')
                .is_some_and(|(l, d)| l == local && d == domain),
            Self::Domain(parent) => domain_under(&domain, parent),
        }
    }

    /// Любой адрес, подходящий под `other`, подходит и под `self`.
    pub(super) fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Exact(_), Self::Domain(_)) => false,
            (Self::Domain(d), Self::Exact(b)) => b
                .rsplit_once('@')
                .is_some_and(|(_, domain)| domain_under(domain, d)),
            (Self::Domain(d), Self::Domain(e)) => domain_under(e, d),
        }
    }
}

/// Домен без точки в конце; `None`, если пустой или с недопустимыми символами.
fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty()
        || domain.starts_with('.')
        || domain.contains('@')
        || domain.contains("..")
        || domain.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(domain.to_lowercase())
}

/// Адрес письма для сравнения: без пробелов и угловых скобок по краям, в нижнем регистре,
/// разделённый на локальную часть и домен (по последнему `@`). `None` — не адрес.
fn canonical_address(address: &str) -> Option<(String, String)> {
    let address = address
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_lowercase();
    let (local, domain) = address.rsplit_once('@')?;
    if local.is_empty() {
        return None;
    }
    Some((local.to_string(), normalize_domain(domain)?))
}

/// `domain` равен `parent` или его поддомен: `a.example.com` под `example.com`, а
/// `badexample.com` — нет.
fn domain_under(domain: &str, parent: &str) -> bool {
    domain == parent
        || domain
            .strip_suffix(parent)
            .is_some_and(|head| head.ends_with('.') && head.len() > 1)
}

/// Значение условия по папке: имя без пробелов по краям; `INBOX` — в каноническом виде.
pub(super) fn folder_key(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else if value.eq_ignore_ascii_case("INBOX") {
        Some("INBOX".to_string())
    } else {
        Some(value.to_string())
    }
}

/// Совпадает ли папка (или метка) `name` со значением `value` (уже из [`folder_key`]).
///
/// `INBOX` сравнивается без учёта регистра (RFC 3501), остальные имена — точно. С
/// `subfolders` подходят и вложенные: `<value><разделитель><что-то>`. Если разделитель
/// ящика неизвестен, пробуются `/` и `.`.
pub(super) fn folder_matches(
    name: &str,
    value: &str,
    subfolders: bool,
    delimiter: Option<&str>,
) -> bool {
    let inbox = value == "INBOX";
    let Some(rest) = strip_folder_prefix(name, value, inbox) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if !subfolders {
        return false;
    }
    let delimiters: &[&str] = match delimiter {
        Some(d) if !d.is_empty() => &[d],
        _ => &["/", "."],
    };
    delimiters
        .iter()
        .any(|d| rest.strip_prefix(d).is_some_and(|child| !child.is_empty()))
}

fn strip_folder_prefix<'a>(name: &'a str, value: &str, ignore_case: bool) -> Option<&'a str> {
    if ignore_case {
        let head = name.get(..value.len())?;
        head.eq_ignore_ascii_case(value)
            .then(|| name.get(value.len()..))
            .flatten()
    } else {
        name.strip_prefix(value)
    }
}

/// Имя метки Gmail как имя папки: системная `\Inbox` — это `INBOX`.
pub(super) fn label_as_folder(label: &str) -> &str {
    let trimmed = label.trim();
    match trimmed.strip_prefix('\\') {
        Some(rest) if rest.trim_start_matches('\\').eq_ignore_ascii_case("inbox") => "INBOX",
        _ => label,
    }
}

/// Нормализация текста для сравнения слов: NFKC, нижний регистр, `ё` → `е`.
pub(super) fn normalize_text(text: &str) -> String {
    text.nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| if c == 'ё' { 'е' } else { c })
        .collect()
}

/// Префиксы ответа и пересылки (в нижнем регистре, после NFKC).
const REPLY_PREFIXES: [&str; 6] = ["пересл", "ответ", "отв", "fwd", "fw", "re"];

/// Срезать повторяющиеся префиксы `Re:`, `Fwd:`, `Fw:`, `Ответ:`, `Отв:`, `Пересл:` (в том
/// числе со счётчиком: `Re[2]:`, `Re(3):`, и с пробелом перед двоеточием). Текст уже
/// нормализован ([`normalize_text`]).
pub(super) fn strip_reply_prefixes(mut text: &str) -> &str {
    loop {
        let trimmed = text.trim_start();
        let next = REPLY_PREFIXES
            .iter()
            .find_map(|prefix| trimmed.strip_prefix(prefix).and_then(after_prefix_marker));
        match next {
            Some(rest) => text = rest,
            None => return trimmed,
        }
    }
}

/// Остаток после префикса: необязательный счётчик `[n]` или `(n)`, затем двоеточие.
fn after_prefix_marker(rest: &str) -> Option<&str> {
    let mut rest = rest;
    for (open, close) in [('[', ']'), ('(', ')')] {
        if let Some(inner) = rest.strip_prefix(open) {
            let end = inner.find(close)?;
            let counter = inner.get(..end)?.trim();
            if counter.is_empty() || !counter.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            rest = inner.get(end + close.len_utf8()..)?;
            break;
        }
    }
    rest.trim_start().strip_prefix(':')
}

/// Слова темы письма: нормализация, без префиксов ответа и пересылки, разбиение по
/// границам слов Unicode (UAX #29).
pub(super) fn subject_words(subject: &str) -> Vec<String> {
    let normalized = normalize_text(subject);
    strip_reply_prefixes(&normalized)
        .unicode_words()
        .map(str::to_string)
        .collect()
}

/// Слова значения условия по теме (фраза — последовательность слов подряд).
pub(super) fn phrase_words(value: &str) -> Vec<String> {
    normalize_text(value)
        .unicode_words()
        .map(str::to_string)
        .collect()
}

/// Есть ли в `words` фраза `phrase` целыми словами подряд.
pub(super) fn contains_phrase(words: &[String], phrase: &[String]) -> bool {
    !phrase.is_empty() && words.windows(phrase.len()).any(|window| window == phrase)
}

/// Наибольший размер скомпилированного регулярного выражения, в байтах
/// (`RegexBuilder::size_limit`): выражение вроде `\w{300}` с юникодными классами
/// разрастается в мегабайты, такое отклоняется при проверке политики.
pub(super) const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Наибольший размер кэша ленивого ДКА одного выражения, в байтах
/// (`RegexBuilder::dfa_size_limit`).
const REGEX_DFA_SIZE_LIMIT: usize = 2 << 20;

/// Сколько скомпилированных выражений держит кэш процесса.
const REGEX_CACHE_ENTRIES: usize = 256;

/// Компиляция регулярного выражения для темы: крейт `regex` (время проверки линейно от
/// длины темы, катастрофического отката нет), без учёта регистра по умолчанию (`(?-i)`
/// включает учёт), с ограничением размера. Значение не обрезается: пробелы по краям —
/// часть выражения.
pub(super) fn compile_regex(value: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(value)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
        .build()
}

/// Скомпилированное выражение из кэша процесса (`None` — выражение не годится): решение
/// компилирует значения условия для каждого письма, а компиляция выражения с юникодными
/// классами заметно дороже проверки.
fn cached_regex(value: &str) -> Option<Regex> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
    let cache = CACHE.get_or_init(Mutex::default);
    if let Some(found) = lock(cache).get(value) {
        return found.clone();
    }
    // Компиляция — без блокировки: другие решения не ждут её.
    let compiled = compile_regex(value).ok();
    let mut map = lock(cache);
    if map.len() >= REGEX_CACHE_ENTRIES {
        map.clear();
    }
    map.insert(value.to_owned(), compiled.clone());
    compiled
}

/// Ошибка выражения одной строкой (текст `regex` многострочный, с указателем на место).
pub(super) fn regex_error_line(error: &regex::Error) -> String {
    match error {
        regex::Error::CompiledTooBig(_) => "the regular expression is too large".to_owned(),
        _ => {
            let text = error.to_string();
            let line = text
                .lines()
                .map(str::trim)
                .find_map(|line| line.strip_prefix("error:"))
                .map(str::trim)
                .unwrap_or_else(|| text.lines().next().unwrap_or("").trim());
            format!("invalid regular expression: {line}")
        }
    }
}

/// Регулярное выражение условия вместе с исходной строкой: проверка расширения политики
/// сравнивает выражения как строки.
#[derive(Debug, Clone)]
pub(super) struct RegexValue {
    pub(super) source: String,
    regex: Regex,
}

impl RegexValue {
    pub(super) fn is_match(&self, text: &str) -> bool {
        self.regex.is_match(text)
    }
}

impl PartialEq for RegexValue {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for RegexValue {}

/// Разобранные значения условия. Пустой список — условие не выполняется никогда (в том
/// числе с [`super::Op::NotMatches`]): незаполненное условие ничего не разрешает.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Compiled {
    Address(Vec<AddressPattern>),
    Folder(Vec<String>),
    Subject(Vec<Vec<String>>),
    /// Фразы для текста письма (как у темы).
    Text(Vec<Vec<String>>),
    /// Регулярные выражения для темы. Не годятся (и всегда пусты) у других полей: такое
    /// условие не выполняется никогда.
    Regex(Vec<RegexValue>),
}

impl Compiled {
    pub(super) fn new(condition: &Condition) -> Self {
        let values = condition.values.iter();
        let phrases = |values: std::slice::Iter<'_, String>| {
            values
                .map(|v| phrase_words(v))
                .filter(|words| !words.is_empty())
                .collect()
        };
        if condition.op.is_regex() {
            if condition.field != Field::Subject {
                return Self::Regex(Vec::new());
            }
            return Self::Regex(
                values
                    .filter(|v| !v.trim().is_empty() && v.chars().count() <= MAX_VALUE_CHARS)
                    .filter_map(|v| {
                        cached_regex(v).map(|regex| RegexValue {
                            source: v.clone(),
                            regex,
                        })
                    })
                    .collect(),
            );
        }
        match condition.field {
            Field::Sender | Field::Recipient => {
                Self::Address(values.filter_map(|v| AddressPattern::parse(v)).collect())
            }
            Field::Folder => Self::Folder(values.filter_map(|v| folder_key(v)).collect()),
            Field::Subject => Self::Subject(phrases(values)),
            Field::Text => Self::Text(phrases(values)),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Address(v) => v.is_empty(),
            Self::Folder(v) => v.is_empty(),
            Self::Subject(v) | Self::Text(v) => v.is_empty(),
            Self::Regex(v) => v.is_empty(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_patterns() {
        assert_eq!(
            AddressPattern::parse(" Boss@Example.COM "),
            Some(AddressPattern::Exact("boss@example.com".into()))
        );
        assert_eq!(
            AddressPattern::parse("@Example.com."),
            Some(AddressPattern::Domain("example.com".into()))
        );
        assert_eq!(
            AddressPattern::parse("example.com"),
            Some(AddressPattern::Domain("example.com".into()))
        );
        for bad in [
            "",
            " ",
            "@",
            "a@",
            "a@b@c",
            "a b@c.d",
            "@.com",
            "a..b",
            ".example.com",
        ] {
            assert_eq!(AddressPattern::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn domains_and_subdomains() {
        let d = AddressPattern::parse("example.com").unwrap_or_else(|| unreachable!());
        assert!(d.matches("a@example.com"));
        assert!(d.matches("a@mail.Example.com"));
        assert!(d.matches("<a@example.com.>"));
        assert!(!d.matches("a@badexample.com"));
        assert!(!d.matches("a@example.com.evil.org"));
        assert!(!d.matches("example.com"));
        assert!(!d.matches(""));
    }

    #[test]
    fn covers() {
        let p = |v| AddressPattern::parse(v).unwrap_or_else(|| unreachable!());
        assert!(p("example.com").covers(&p("a.example.com")));
        assert!(p("example.com").covers(&p("x@a.example.com")));
        assert!(!p("a.example.com").covers(&p("example.com")));
        assert!(!p("x@example.com").covers(&p("example.com")));
        assert!(p("x@example.com").covers(&p("X@Example.com")));
        assert!(!p("example.com").covers(&p("x@badexample.com")));
    }

    #[test]
    fn reply_prefixes() {
        let s = |t: &str| strip_reply_prefixes(&normalize_text(t)).to_string();
        assert_eq!(s("Re: Fwd: RE[2]: Отв: Пересл: счёт"), "счет");
        assert_eq!(s("Ответ : Re(3):тема"), "тема");
        assert_eq!(s("ＲＥ： тема"), "тема");
        assert_eq!(s("Rest: тема"), "rest: тема");
        assert_eq!(s("Re[x]: тема"), "re[x]: тема");
        assert_eq!(s("Отвертка: тема"), "отвертка: тема");
    }

    #[test]
    fn regexes() {
        let re = |v: &str| compile_regex(v).map(|r| r.is_match("Re: Invoice №42"));
        assert_eq!(re(r"invoice\s+№\d+").ok(), Some(true));
        assert_eq!(re(r"^invoice").ok(), Some(false));
        assert_eq!(re(r"^(re:\s*)?invoice").ok(), Some(true));
        assert_eq!(re(r"(?-i)invoice").ok(), Some(false));
        assert_eq!(re(r"ИНВОЙС|invoice").ok(), Some(true));
        let too_big = compile_regex(r"\w{300}\w{300}").unwrap_err();
        assert_eq!(
            regex_error_line(&too_big),
            "the regular expression is too large"
        );
        let bad = compile_regex("(unclosed").unwrap_err();
        assert_eq!(
            regex_error_line(&bad),
            "invalid regular expression: unclosed group"
        );
        // Без учёта регистра — и для кириллицы.
        assert!(compile_regex("счёт").unwrap().is_match("СЧЁТ №1"));
        assert_eq!(
            cached_regex("a+").map(|r| r.as_str().to_owned()).as_deref(),
            Some("a+")
        );
        assert!(cached_regex("(").is_none());
    }

    #[test]
    fn folders() {
        assert!(folder_matches("Inbox", "INBOX", false, None));
        assert!(folder_matches("INBOX/Work", "INBOX", true, Some("/")));
        assert!(folder_matches("inbox.Work", "INBOX", true, None));
        assert!(!folder_matches("INBOX/Work", "INBOX", false, None));
        assert!(!folder_matches("INBOXES", "INBOX", true, None));
        assert!(!folder_matches("work", "Work", false, None));
        assert!(folder_matches("Work.A", "Work", true, Some(".")));
        assert!(!folder_matches("Work/A", "Work", true, Some(".")));
        assert!(!folder_matches("Work/", "Work", true, Some("/")));
        assert!(!folder_matches("Workshop", "Work", true, None));
        assert_eq!(label_as_folder("\\Inbox"), "INBOX");
        assert_eq!(label_as_folder("\\\\Inbox"), "INBOX");
        assert_eq!(label_as_folder("Inbox"), "Inbox");
        assert_eq!(label_as_folder("\\Sent"), "\\Sent");
    }
}
