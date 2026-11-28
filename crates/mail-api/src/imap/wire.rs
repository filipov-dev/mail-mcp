//! Сборка команд IMAP (строки в кавычках и литералы), наборы UID, даты поиска и
//! ограничение объёма ответа.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Аргумент команды.
#[derive(Debug, Clone, Copy)]
pub enum Arg<'a> {
    /// Атом или готовый фрагмент синтаксиса (`ALL`, `(UID RFC822.SIZE)`, `1:5`) — как есть.
    Raw(&'a str),
    /// Строка: в кавычках, если можно, иначе литералом `{n}`.
    Str(&'a str),
    /// `(` — без пробела после: `(FROM "a" TO "b")`.
    Open,
    /// `)` — без пробела перед (в том числе сразу после содержимого литерала).
    Close,
}

impl Arg<'_> {
    /// Нужен ли `CHARSET UTF-8` в `SEARCH`.
    pub fn is_non_ascii(&self) -> bool {
        matches!(self, Arg::Str(s) if !s.is_ascii())
    }
}

/// Можно ли передать строку в кавычках (RFC 3501: 7-битные символы без CR, LF и NUL).
fn quotable(s: &str) -> bool {
    s.len() <= 1024
        && s.bytes()
            .all(|b| (0x01..=0x7f).contains(&b) && b != b'\r' && b != b'\n')
}

/// Команда, разбитая на части по литералам: первая часть уходит с тегом, перед каждой
/// следующей клиент ждёт продолжения (`+`) от сервера. Каждая следующая часть начинается
/// с содержимого литерала.
pub fn build(verb: &str, args: &[Arg<'_>]) -> Vec<String> {
    let mut parts = vec![verb.to_string()];
    // После `(` следующий аргумент идёт без пробела.
    let mut glued = false;
    for arg in args {
        let Some(current) = parts.last_mut() else {
            break;
        };
        if !glued && !matches!(arg, Arg::Close) {
            current.push(' ');
        }
        glued = matches!(arg, Arg::Open);
        match arg {
            Arg::Open => current.push('('),
            Arg::Close => current.push(')'),
            Arg::Raw(text) => current.push_str(text),
            Arg::Str(text) if quotable(text) => {
                current.push('"');
                for c in text.chars() {
                    if c == '"' || c == '\\' {
                        current.push('\\');
                    }
                    current.push(c);
                }
                current.push('"');
            }
            Arg::Str(text) => {
                current.push_str(&format!("{{{}}}", text.len()));
                parts.push((*text).to_string());
            }
        }
    }
    parts
}

/// Набор UID для `UID FETCH`: по возрастанию, подряд идущие — диапазоном (`1:3,7`).
pub fn uid_set(uids: &[u32]) -> String {
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < sorted.len() {
        let start = sorted[i];
        let mut end = start;
        while i + 1 < sorted.len() && sorted[i + 1] == end.wrapping_add(1) {
            i += 1;
            end = sorted[i];
        }
        if !out.is_empty() {
            out.push(',');
        }
        if start == end {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{end}"));
        }
        i += 1;
    }
    out
}

/// Дата для `SINCE`/`BEFORE` (`1-Feb-1994`) по секундам Unix в UTC.
pub fn search_date(unix: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Алгоритм civil_from_days (Howard Hinnant): дни от 1970-01-01 в григорианскую дату.
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let year = year.clamp(1, 9999);
    let name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{day}-{name}-{year}")
}

/// Ответ сервера больше допустимого.
#[derive(Debug)]
pub struct ResponseTooLarge(pub usize);

impl std::fmt::Display for ResponseTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "server response exceeds {} bytes", self.0)
    }
}

impl std::error::Error for ResponseTooLarge {}

/// Поток с ограничением объёма чтения на одну команду: `async-imap` сам растит буфер до
/// 512 МиБ, а ответ на одну команду не должен занимать больше настроенного лимита.
pub struct Limited<S> {
    inner: S,
    limit: usize,
    remaining: usize,
}

impl<S> Limited<S> {
    pub fn new(inner: S, limit: usize) -> Self {
        Self {
            inner,
            limit,
            remaining: limit,
        }
    }

    /// Новый лимит перед очередной командой.
    pub fn reset(&mut self, limit: usize) {
        self.limit = limit;
        self.remaining = limit;
    }
}

impl<S> std::fmt::Debug for Limited<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limited")
            .field("limit", &self.limit)
            .field("remaining", &self.remaining)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Limited<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(Err(io::Error::other(ResponseTooLarge(this.limit))));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before);
            if read > this.remaining {
                this.remaining = 0;
                return Poll::Ready(Err(io::Error::other(ResponseTooLarge(this.limit))));
            }
            this.remaining -= read;
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Limited<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_quotes_and_literals() {
        assert_eq!(
            build("UID SEARCH", &[Arg::Raw("FROM"), Arg::Str("a\"b\\c")]),
            vec![r#"UID SEARCH FROM "a\"b\\c""#.to_string()]
        );
        assert_eq!(
            build(
                "UID SEARCH",
                &[
                    Arg::Raw("CHARSET UTF-8 FROM"),
                    Arg::Str("Иван"),
                    Arg::Raw("SUBJECT"),
                    Arg::Str("отчёт"),
                    Arg::Raw("ALL"),
                ]
            ),
            vec![
                "UID SEARCH CHARSET UTF-8 FROM {8}".to_string(),
                "Иван SUBJECT {10}".to_string(),
                "отчёт ALL".to_string(),
            ]
        );
        assert_eq!(
            build(
                "UID SEARCH",
                &[
                    Arg::Raw("OR"),
                    Arg::Open,
                    Arg::Raw("FROM"),
                    Arg::Str("a"),
                    Arg::Raw("SUBJECT"),
                    Arg::Str("Иван"),
                    Arg::Close,
                    Arg::Open,
                    Arg::Open,
                    Arg::Raw("TO"),
                    Arg::Str("b"),
                    Arg::Close,
                    Arg::Close,
                ]
            ),
            vec![
                r#"UID SEARCH OR (FROM "a" SUBJECT {8}"#.to_string(),
                r#"Иван) ((TO "b"))"#.to_string(),
            ]
        );
        assert_eq!(
            build("X", &[Arg::Str("line\r\nbreak")]),
            vec!["X {11}".to_string(), "line\r\nbreak".to_string()]
        );
    }

    #[test]
    fn uid_sets() {
        assert_eq!(uid_set(&[]), "");
        assert_eq!(uid_set(&[5]), "5");
        assert_eq!(uid_set(&[3, 1, 2, 7, 9, 8, 2]), "1:3,7:9");
        assert_eq!(uid_set(&[1, 3, 5]), "1,3,5");
        assert_eq!(uid_set(&[u32::MAX, 1]), "1,4294967295");
    }

    #[test]
    fn dates() {
        assert_eq!(search_date(0), "1-Jan-1970");
        assert_eq!(search_date(760_060_800), "1-Feb-1994");
        // 2024-02-29 23:59:59 UTC.
        assert_eq!(search_date(1_709_251_199), "29-Feb-2024");
        assert_eq!(search_date(-1), "31-Dec-1969");
    }
}
