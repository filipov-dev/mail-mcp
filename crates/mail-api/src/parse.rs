//! Разбор писем: заголовки, текст (из `text/plain` или HTML), вложения и цепочки.
//!
//! Всё построено на `mail-parser`: он не падает на битых письмах (повреждения отмечает
//! флагами частей), декодирует RFC 2047, quoted-printable, base64 и кодировки, включая
//! koi8-r, cp1251 и многобайтные (функция `full_encoding`). Функции модуля не паникуют на
//! любом входе: непонятное письмо даёт пустые поля, пустой текст и пустой список вложений.

mod html;

use std::collections::HashMap;

use mail_parser::{
    Header, HeaderForm, HeaderName, HeaderValue, Headers, MessageParser, MessagePart, PartKind,
};
use serde::{Deserialize, Serialize};

use crate::message::{Address, HeaderFields};

/// Пометка в конце обрезанного текста письма (текст уходит агенту, поэтому по-английски).
pub const TRUNCATION_MARK: &str = "\n[... message text truncated]";

/// Вложение письма (без содержимого).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentInfo {
    /// Номер вложения в письме, с нуля; по нему [`extract_attachment`] достаёт содержимое.
    /// Номера устойчивы: тот же разбор тех же байтов даёт тот же список.
    pub index: usize,
    /// Имя файла как в письме (`filename` из `Content-Disposition`, иначе `name` из
    /// `Content-Type`), уже декодированное. Не очищено от `/`, `..` и управляющих символов:
    /// перед записью на диск имя нужно проверить.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    /// `type/subtype` в нижнем регистре.
    pub content_type: String,
    /// Размер декодированного содержимого в байтах.
    pub size: u64,
    /// Вложенное письмо (`message/rfc822`, `message/global`): обычно пересланное. Его
    /// байты — письмо целиком, их можно снова разобрать [`parse_message`].
    pub is_message: bool,
}

/// Вложение вместе с декодированным содержимым.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub info: AttachmentInfo,
    pub bytes: Vec<u8>,
}

/// Разобранное письмо.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMessage {
    pub fields: HeaderFields,
    /// Текст письма: части `text/plain`, а если их нет — текст из `text/html`. Переводы
    /// строк — `\n`. Обрезанный текст кончается [`TRUNCATION_MARK`].
    pub text: String,
    /// Текст обрезан по лимиту символов.
    pub text_truncated: bool,
    /// Текстовой версии нет: текст получен из HTML.
    pub html_only: bool,
    pub attachments: Vec<AttachmentInfo>,
}

fn parser() -> MessageParser {
    MessageParser::new()
}

/// Поля заголовка из блока заголовков письма (`BODY.PEEK[HEADER]`) или из письма целиком.
///
/// Непонятный вход даёт пустые поля (под правила такое письмо не подходит).
pub fn parse_header_fields(raw_header: &[u8]) -> HeaderFields {
    match parser().parse_headers(raw_header) {
        Some(message) => header_fields(message.root().headers()),
        None => HeaderFields::default(),
    }
}

/// Разбирает письмо целиком: поля заголовка, текст (не длиннее `max_text_chars` символов,
/// не считая пометки об обрезке) и список вложений.
pub fn parse_message(raw: &[u8], max_text_chars: usize) -> ParsedMessage {
    try_parse_message(raw, max_text_chars).unwrap_or_default()
}

/// Как [`parse_message`], но письмо, которое не разобралось, — `None`, а не пустое письмо:
/// правилу по тексту нужно отличать пустой текст от непрочитанного.
pub fn try_parse_message(raw: &[u8], max_text_chars: usize) -> Option<ParsedMessage> {
    let message = parser().parse(raw)?;
    let root = message.root();
    let fields = header_fields(root.headers());

    let mut has_plain = false;
    let mut has_html = false;
    for part in root.text_body() {
        match part.kind() {
            PartKind::Text => has_plain = true,
            PartKind::Html => has_html = true,
            _ => {}
        }
    }

    let mut text = LimitedText::new(max_text_chars);
    for part in root.text_body() {
        if text.full {
            // Дальше ничего не влезет; если непустые части остались — текст обрезан.
            if part.is_text() && part.decoded_len() > 0 {
                text.truncated = true;
            }
            continue;
        }
        match part.kind() {
            PartKind::Text => {
                // Декодируем не больше, чем поместится (плюс символ — чтобы заметить обрезку).
                let budget = text.remaining().saturating_add(1);
                if let Some(body) = part.text_prefix(budget) {
                    let kept = text.push_part(&body);
                    // Префикс упёрся в бюджет, а хвостовые пробелы срезаны: обрезку видно
                    // только по полному тексту части (он уже ограничен размером письма).
                    if !text.truncated && body.chars().count() >= budget {
                        let longer = part.text().is_some_and(|full| {
                            normalize_newlines(&full).trim_end().chars().count() > kept
                        });
                        if longer {
                            text.truncated = true;
                        }
                    }
                }
            }
            PartKind::Html => {
                if let Some(body) = part.text() {
                    let (converted, cut) = html::to_text(&body, max_text_chars);
                    text.push_part(&converted);
                    if cut {
                        text.truncated = true;
                    }
                }
            }
            _ => {}
        }
    }
    let (text, text_truncated) = text.finish();

    Some(ParsedMessage {
        fields,
        text,
        text_truncated,
        html_only: has_html && !has_plain,
        attachments: attachment_parts(&message)
            .into_iter()
            .enumerate()
            .map(|(index, part)| attachment_info(index, &part))
            .collect(),
    })
}

/// Вложение номер `index` (как в [`ParsedMessage::attachments`]) с декодированным
/// содержимым; `None`, если такого нет.
pub fn extract_attachment(raw: &[u8], index: usize) -> Option<Attachment> {
    let message = parser().parse(raw)?;
    let part = attachment_parts(&message).into_iter().nth(index)?;
    Some(Attachment {
        info: attachment_info(index, &part),
        bytes: part.decoded().into_owned(),
    })
}

/// Ключ цепочки письма: первый элемент `References` (корень цепочки), иначе первый
/// `In-Reply-To`, иначе собственный `Message-ID`; `None`, если нет ничего.
///
/// Ключ работает, когда у всех писем цепочки `References` начинается с корня (так делают
/// почти все клиенты). Если у части писем `References` нет или он обрезан, ключи разойдутся —
/// для набора писем надёжнее [`group_threads`].
pub fn thread_key(fields: &HeaderFields) -> Option<String> {
    fields
        .references
        .first()
        .or_else(|| fields.in_reply_to.first())
        .or(fields.message_id.as_ref())
        .cloned()
}

/// Группирует письма в цепочки по `Message-ID`, `In-Reply-To` и `References`: два письма
/// в одной цепочке, если их связывает хотя бы один общий идентификатор (напрямую или через
/// другие письма набора). Возвращает группы номеров писем во входном порядке; каждое письмо
/// ровно в одной группе (письмо без идентификаторов — в своей).
///
/// Как пользоваться в ядре: собрать заголовки писем папки (или результата поиска), вызвать
/// функцию и выдать агенту группы. Для Gmail при наличии `X-GM-THRID`
/// ([`crate::message::MessageHeaders::thread_id`]) лучше группировать по нему: это цепочка
/// самого Gmail. Для поиска писем одной цепочки по одному письму достаточно [`thread_key`]
/// и поиска по `References`/`Message-ID`.
pub fn group_threads<'a, I>(messages: I) -> Vec<Vec<usize>>
where
    I: IntoIterator<Item = &'a HeaderFields>,
{
    let mut parent: Vec<usize> = Vec::new();
    let mut owner: HashMap<&'a str, usize> = HashMap::new();
    for (index, fields) in messages.into_iter().enumerate() {
        parent.push(index);
        let ids = fields
            .message_id
            .iter()
            .chain(&fields.in_reply_to)
            .chain(&fields.references);
        for id in ids {
            let key = id.trim();
            if key.is_empty() {
                continue;
            }
            match owner.get(key) {
                Some(&other) => union(&mut parent, index, other),
                None => {
                    owner.insert(key, index);
                }
            }
        }
    }
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut group_of_root: HashMap<usize, usize> = HashMap::new();
    for index in 0..parent.len() {
        let root = find(&mut parent, index);
        match group_of_root.get(&root) {
            Some(&group) => {
                if let Some(members) = groups.get_mut(group) {
                    members.push(index);
                }
            }
            None => {
                group_of_root.insert(root, groups.len());
                groups.push(vec![index]);
            }
        }
    }
    groups
}

fn find(parent: &mut [usize], mut index: usize) -> usize {
    // Итеративно, со сжатием пути через деда: без рекурсии на длинных цепочках.
    while let Some(&up) = parent.get(index) {
        if up == index {
            break;
        }
        let grand = parent.get(up).copied().unwrap_or(up);
        if let Some(slot) = parent.get_mut(index) {
            *slot = grand;
        }
        index = up;
    }
    index
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let (ra, rb) = (find(parent, a), find(parent, b));
    if ra != rb {
        // Корень — меньший номер: группы перечисляются по первому письму.
        let (low, high) = if ra < rb { (ra, rb) } else { (rb, ra) };
        if let Some(slot) = parent.get_mut(high) {
            *slot = low;
        }
    }
}

/// Текст с лимитом в символах.
struct LimitedText {
    out: String,
    used: usize,
    max: usize,
    truncated: bool,
    full: bool,
}

impl LimitedText {
    fn new(max: usize) -> Self {
        Self {
            out: String::new(),
            used: 0,
            max,
            truncated: false,
            full: max == 0,
        }
    }

    fn remaining(&self) -> usize {
        self.max.saturating_sub(self.used)
    }

    /// Добавляет часть текста письма; части разделяются пустой строкой. Возвращает, сколько
    /// символов самой части поместилось.
    fn push_part(&mut self, text: &str) -> usize {
        let text = normalize_newlines(text);
        let text = text.trim_end();
        if text.trim().is_empty() {
            return 0;
        }
        if !self.out.is_empty() {
            self.push("\n\n");
        }
        let before = self.used;
        self.push(text);
        self.used - before
    }

    fn push(&mut self, text: &str) {
        if self.full {
            if !text.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let remaining = self.remaining();
        match text.char_indices().nth(remaining) {
            Some((cut, _)) => {
                self.out.push_str(text.get(..cut).unwrap_or_default());
                self.used = self.max;
                self.truncated = true;
                self.full = true;
            }
            None => {
                self.out.push_str(text);
                self.used += text.chars().count();
                if self.used >= self.max {
                    self.full = true;
                }
            }
        }
    }

    fn finish(mut self) -> (String, bool) {
        if self.truncated {
            let kept = self.out.trim_end().len();
            self.out.truncate(kept);
            self.out.push_str(TRUNCATION_MARK);
        }
        (self.out, self.truncated)
    }
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Части письма, которые выдаются как вложения: всё, что почтовый клиент показал бы
/// вложением (RFC 8621 `attachments`: файлы, вложенные письма, картинки вне тела), и
/// inline-части с именем файла, кроме самих текстов письма. Части вложенных писем сюда не
/// входят: вложенное письмо — одно вложение.
fn attachment_parts<'m>(message: &'m mail_parser::Message<'_>) -> Vec<MessagePart<'m>> {
    message
        .root()
        .parts()
        .filter(|part| {
            if part.is_multipart() {
                return false;
            }
            if part.is_attachment() || part.is_message() {
                return true;
            }
            let body_text = (part.in_text_body() || part.in_html_body()) && part.is_text();
            !body_text && part.attachment_name().is_some()
        })
        .collect()
}

fn attachment_info(index: usize, part: &MessagePart<'_>) -> AttachmentInfo {
    let content_type = match part.content_type() {
        Some(ct) => match ct.subtype() {
            Some(subtype) => format!("{}/{}", ct.ctype(), subtype),
            None => ct.ctype().to_string(),
        },
        None if part.is_message() => "message/rfc822".to_string(),
        None => "text/plain".to_string(),
    }
    .to_ascii_lowercase();
    AttachmentInfo {
        index,
        filename: part
            .attachment_name()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string),
        content_type,
        size: u64::try_from(part.decoded_len()).unwrap_or(u64::MAX),
        is_message: part.is_message(),
    }
}

/// Поля заголовка из заголовков корневой части письма.
fn header_fields(headers: Headers<'_>) -> HeaderFields {
    let mut fields = HeaderFields {
        message_id: headers
            .message_id()
            .map(strip_angle)
            .filter(|id| !id.is_empty()),
        date: headers
            .date()
            .filter(|date| date.is_valid())
            .map(|date| date.to_timestamp()),
        from: addresses(headers.all_from()),
        to: addresses(headers.all_to()),
        cc: addresses(headers.all_cc()),
        subject: headers.subject().map(|subject| subject.trim().to_string()),
        in_reply_to: headers
            .value(HeaderName::InReplyTo)
            .map(|value| id_list(&value))
            .unwrap_or_default(),
        references: headers
            .value(HeaderName::References)
            .map(|value| id_list(&value))
            .unwrap_or_default(),
        ..HeaderFields::default()
    };
    let mut received = 0usize;
    for header in headers.iter() {
        let name = header.raw_name();
        if name.eq_ignore_ascii_case("received") {
            received += 1;
        } else if name.eq_ignore_ascii_case("delivered-to")
            || name.eq_ignore_ascii_case("x-original-to")
        {
            fields.delivered_to.extend(delivered_to(&header));
        } else if name.eq_ignore_ascii_case("authentication-results") {
            let value = unfold(header.raw_value());
            if !value.is_empty() {
                fields.authentication_results.push(value);
                fields.authentication_results_received_above.push(received);
            }
        }
    }
    fields
}

fn addresses<'m>(lists: impl Iterator<Item = mail_parser::AddressList<'m>>) -> Vec<Address> {
    let mut out = Vec::new();
    for list in lists {
        for mailbox in list.mailboxes() {
            let Some(address) = mailbox.address().map(str::trim).filter(|a| !a.is_empty()) else {
                continue;
            };
            out.push(Address {
                name: mailbox
                    .name()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_string),
                address: address.to_string(),
            });
        }
    }
    out
}

fn delivered_to(header: &Header<'_>) -> Vec<String> {
    let parsed = header.parse_as(HeaderForm::Addresses);
    let from_list: Vec<String> = parsed
        .value()
        .as_address()
        .map(|list| {
            list.mailboxes()
                .filter_map(|mailbox| mailbox.address())
                .map(str::trim)
                .filter(|address| !address.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !from_list.is_empty() {
        return from_list;
    }
    // Не разобралось как адрес — берём значение как есть.
    let raw = strip_angle(&unfold(header.raw_value()));
    if raw.is_empty() {
        Vec::new()
    } else {
        vec![raw]
    }
}

fn id_list(value: &HeaderValue<'_>) -> Vec<String> {
    let ids: Vec<String> = match value {
        HeaderValue::TextList(list) => list.iter().map(strip_angle).collect(),
        HeaderValue::Text(text) => text.split_whitespace().map(strip_angle).collect(),
        _ => Vec::new(),
    };
    ids.into_iter().filter(|id| !id.is_empty()).collect()
}

fn strip_angle(id: &str) -> String {
    let id = id.trim();
    let id = id.strip_prefix('<').unwrap_or(id);
    let id = id.strip_suffix('>').unwrap_or(id);
    id.trim().to_string()
}

/// Разворачивает значение заголовка (RFC 5322, 2.2.3): перевод строки с последующими
/// пробелами превращается в один пробел, края обрезаются. Байты не в UTF-8 заменяются на
/// U+FFFD.
fn unfold(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' || c == '\n' {
            while chars
                .peek()
                .is_some_and(|next| *next == '\r' || *next == '\n')
            {
                chars.next();
            }
            let mut folded = false;
            while chars
                .peek()
                .is_some_and(|next| *next == ' ' || *next == '\t')
            {
                chars.next();
                folded = true;
            }
            if folded && !out.ends_with(' ') {
                out.push(' ');
            }
        } else if c == '\t' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfold_joins_continuation_lines() {
        assert_eq!(
            unfold(b" mx.google.com;\r\n       dkim=pass\r\n\theader.i=@example.com\r\n"),
            "mx.google.com; dkim=pass header.i=@example.com"
        );
    }

    #[test]
    fn limited_text_counts_chars_not_bytes() {
        let mut text = LimitedText::new(3);
        text.push_part("ёжик");
        let (out, truncated) = text.finish();
        assert!(truncated);
        assert_eq!(out, format!("ёжи{TRUNCATION_MARK}"));
    }

    #[test]
    fn limited_text_exact_fit_is_not_truncated() {
        let mut text = LimitedText::new(4);
        text.push_part("ёжик");
        assert_eq!(text.finish(), ("ёжик".to_string(), false));
    }

    #[test]
    fn find_handles_long_chains() {
        let mut parent: Vec<usize> = (0..10_000).map(|i: usize| i.saturating_sub(1)).collect();
        assert_eq!(find(&mut parent, 9_999), 0);
    }
}
