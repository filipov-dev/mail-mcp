//! Текст из HTML-письма через `html2text`.
//!
//! Скрипты и стили `html2text` пропускает сам; картинки не выводятся (ни `alt`, ни адрес);
//! ссылки выводятся текстом с адресом в угловых скобках, чтобы агент видел, куда ведёт
//! ссылка, а не только её подпись. Таблицы раскладываются построчно (`raw_mode`): вёрстка
//! писем почти всегда таблицами, и столбцы только мешают читать.

use html2text::render::TextDecorator;

/// Ширина строки: абзацы не переносятся, переводы строк остаются только из разметки.
const WIDTH: usize = 10_000;
/// Сколько байт HTML разбирать на символ лимита текста: разметка писем раз в 5–20 больше
/// текста. Не меньше [`MIN_HTML_BYTES`] и не больше [`MAX_HTML_BYTES`].
const HTML_BYTES_PER_CHAR: usize = 16;
const MIN_HTML_BYTES: usize = 256 * 1024;
const MAX_HTML_BYTES: usize = 8 * 1024 * 1024;
/// Глубже — HTML разбирается простым конвертером `mail-parser`: построение дерева в
/// `html5ever` квадратично по глубине вложенности, и письмо из десятков тысяч `<div>`
/// подряд разбиралось бы минутами. В настоящих письмах глубина — десятки.
const MAX_NESTING: usize = 512;
/// Больше открывающих тегов — тоже простой конвертер: время `html5ever` растёт и от числа
/// элементов (обычное письмо — сотни или тысячи тегов).
const MAX_OPEN_TAGS: usize = 20_000;
/// Длиннее — адрес не показываем (обычно это трекинг или `data:`).
const MAX_URL_CHARS: usize = 2048;

/// Текст из HTML; второй элемент — HTML пришлось обрезать перед разбором (текст неполный).
pub(super) fn to_text(html: &str, max_text_chars: usize) -> (String, bool) {
    let limit = max_text_chars
        .saturating_mul(HTML_BYTES_PER_CHAR)
        .clamp(MIN_HTML_BYTES, MAX_HTML_BYTES);
    let (input, cut) = if html.len() > limit {
        (prefix_at_char_boundary(html, limit), true)
    } else {
        (html, false)
    };
    if too_complex(input) {
        return (tidy(&mail_parser::html_to_text(input)), cut);
    }
    let rendered = html2text::config::with_decorator(LinkDecorator::default())
        .raw_mode(true)
        .no_link_wrapping()
        .allow_width_overflow()
        .string_from_read(input.as_bytes(), WIDTH);
    let text = match rendered {
        Ok(text) => tidy(&text),
        // Запасной путь: простой разбор `mail-parser`.
        Err(_) => tidy(&mail_parser::html_to_text(input)),
    };
    (text, cut)
}

/// HTML слишком сложен для `html5ever`: оценка глубины вложенности больше
/// [`MAX_NESTING`] или открывающих тегов больше [`MAX_OPEN_TAGS`].
///
/// Глубина считается стеком имён: закрывающий тег снимает со стека всё до своего
/// открывающего (как `html5ever` закрывает вложенные элементы), а непарный закрывающий тег
/// пропускается — `html5ever` его тоже игнорирует, и `<div></x>` не уменьшает глубину.
/// Пустые элементы (`<br>`, `<img>`…), `<tag/>`, комментарии и `<!doctype>` не считаются.
/// Незакрытые `<p>` и `<li>` завышают оценку — это лишь уводит такие письма на простой
/// конвертер. Поиск по стеку не длиннее [`MAX_NESTING`]: время линейно по размеру HTML.
fn too_complex(html: &str) -> bool {
    const VOID: [&str; 14] = [
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr",
    ];
    let bytes = html.as_bytes();
    let mut stack: Vec<&[u8]> = Vec::new();
    let mut opened = 0usize;
    let mut i = 0usize;
    while let Some(offset) = bytes
        .get(i..)
        .and_then(|rest| rest.iter().position(|b| *b == b'<'))
    {
        let start = i + offset + 1;
        let end = bytes
            .get(start..)
            .and_then(|rest| rest.iter().position(|b| *b == b'>'))
            .map_or(bytes.len(), |pos| start + pos);
        let tag = bytes.get(start..end).unwrap_or_default();
        i = end;
        let (closing, rest) = match tag.split_first() {
            Some((b'/', rest)) => (true, rest),
            _ => (false, tag),
        };
        if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let name_len = rest
            .iter()
            .position(|b| !b.is_ascii_alphanumeric())
            .unwrap_or(rest.len());
        let name = rest.get(..name_len).unwrap_or_default();
        if closing {
            if let Some(pos) = stack
                .iter()
                .rposition(|open| open.eq_ignore_ascii_case(name))
            {
                stack.truncate(pos);
            }
            continue;
        }
        let void = VOID.iter().any(|v| v.as_bytes().eq_ignore_ascii_case(name));
        if void || tag.last() == Some(&b'/') {
            continue;
        }
        opened += 1;
        stack.push(name);
        if stack.len() > MAX_NESTING || opened > MAX_OPEN_TAGS {
            return true;
        }
    }
    false
}

fn prefix_at_char_boundary(text: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// Убирает пробелы в концах строк и схлопывает больше двух пустых строк подряд.
fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = 0usize;
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.trim().to_string()
}

/// Декоратор: ссылка — подпись и адрес (`подпись <адрес>`), без сносок; картинки — ничего.
#[derive(Debug, Clone, Default)]
struct LinkDecorator {
    urls: Vec<String>,
}

fn printable_url(url: &str) -> Option<String> {
    let url = url.trim();
    let lower = url.get(..5).unwrap_or(url).to_ascii_lowercase();
    if url.is_empty()
        || url.starts_with('#')
        || lower.starts_with("data:")
        || lower.starts_with("cid:")
        || url.chars().count() > MAX_URL_CHARS
    {
        return None;
    }
    Some(url.chars().filter(|c| !c.is_control()).collect())
}

impl TextDecorator for LinkDecorator {
    type Annotation = ();

    fn decorate_link_start(&mut self, url: &str) -> (String, Self::Annotation) {
        self.urls.push(url.to_string());
        (String::new(), ())
    }

    fn decorate_link_end(&mut self) -> String {
        match self.urls.pop().as_deref().and_then(printable_url) {
            Some(url) => format!(" <{url}>"),
            None => String::new(),
        }
    }

    fn decorate_em_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_em_end(&self) -> String {
        String::new()
    }

    fn decorate_strong_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_strong_end(&self) -> String {
        String::new()
    }

    fn decorate_strikeout_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_strikeout_end(&self) -> String {
        String::new()
    }

    fn decorate_code_start(&self) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn decorate_code_end(&self) -> String {
        String::new()
    }

    fn decorate_preformat_first(&self) -> Self::Annotation {}

    fn decorate_preformat_cont(&self) -> Self::Annotation {}

    fn decorate_image(&mut self, _src: &str, _title: &str) -> (String, Self::Annotation) {
        (String::new(), ())
    }

    fn header_prefix(&self, _level: usize) -> String {
        String::new()
    }

    fn quote_prefix(&self) -> String {
        "> ".to_string()
    }

    fn unordered_item_prefix(&self) -> String {
        "* ".to_string()
    }

    fn ordered_item_prefix(&self, i: i64) -> String {
        format!("{i}. ")
    }

    fn make_subblock_decorator(&self) -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_show_address_and_images_and_scripts_vanish() {
        let html = r#"<html><head><style>p { color: red }</style>
            <script>alert("x")</script></head><body>
            <p>Привет, <b>мир</b>!</p>
            <p>Счёт: <a href="https://pay.example.com/invoice?id=1">оплатить</a></p>
            <img src="https://tracker.example.com/pixel.gif" alt="logo">
            <p>Строка 1<br>Строка 2</p>
            </body></html>"#;
        let (text, cut) = to_text(html, 1000);
        assert!(!cut);
        assert!(text.contains("Привет, мир!"), "{text}");
        assert!(
            text.contains("оплатить <https://pay.example.com/invoice?id=1>"),
            "{text}"
        );
        assert!(text.contains("Строка 1\nСтрока 2"), "{text}");
        assert!(!text.contains("alert"), "{text}");
        assert!(!text.contains("color"), "{text}");
        assert!(!text.contains("logo"), "{text}");
        assert!(!text.contains("pixel"), "{text}");
    }

    #[test]
    fn complexity_estimate() {
        assert!(!too_complex(
            "<html><body><p>a<br>b<img src=x/></p></body></html>"
        ));
        assert!(!too_complex("<!doctype html><!-- c --><div/>"));
        assert!(!too_complex("a < b > c"));
        // Парные теги на каждом уровне — глубина не растёт.
        assert!(!too_complex(&"<div><b>x</b></div>".repeat(5_000)));
        // Закрывающий тег закрывает и незакрытые вложенные.
        assert!(!too_complex(&"<div><p><span>x</div>".repeat(5_000)));
        assert!(too_complex(&"<div>".repeat(MAX_NESTING + 1)));
        // Непарные закрывающие теги глубину не уменьшают.
        assert!(too_complex(&"<div></x>".repeat(MAX_NESTING + 1)));
        assert!(too_complex(&"<p>x</p>".repeat(MAX_OPEN_TAGS + 1)));
    }

    #[test]
    fn unmatched_closing_tags_are_fast() {
        // Около 1,6 МБ: без учёта непарных тегов html5ever разбирал такое десятки секунд.
        let html = "<div></x>".repeat(177_000);
        let started = std::time::Instant::now();
        let (text, _) = to_text(&html, 1_000_000);
        assert!(text.is_empty(), "{text}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn data_urls_are_not_printed() {
        let (text, _) = to_text(r#"<a href="data:text/html;base64,AAAA">x</a>"#, 100);
        assert_eq!(text, "x");
    }

    #[test]
    fn long_paragraphs_are_not_wrapped() {
        let words = "слово ".repeat(200);
        let (text, _) = to_text(&format!("<p>{words}</p>"), 10_000);
        assert_eq!(text.lines().count(), 1);
    }

    #[test]
    fn huge_html_is_cut_before_rendering() {
        let html = format!("<p>{}</p>", "ж".repeat(MIN_HTML_BYTES));
        let (text, cut) = to_text(&html, 10);
        assert!(cut);
        assert!(!text.is_empty());
    }

    #[test]
    fn deep_nesting_does_not_crash() {
        let html = format!("{}x{}", "<div>".repeat(40_000), "</div>".repeat(40_000));
        let started = std::time::Instant::now();
        let (text, _) = to_text(&html, 1_000_000);
        assert!(text.contains('x'), "{text}");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }
}
