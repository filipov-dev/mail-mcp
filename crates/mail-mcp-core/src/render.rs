//! JSON писем для агента и даты.

use mail_api::message::{Address, MessageHeaders};

use crate::message_id::MessageIds;
use mail_api::parse::ParsedMessage;
use serde_json::{Map, Value, json};

/// Краткое описание письма (поиск, цепочка): заголовки без текста; `id` подписан `ids`.
pub fn summary(headers: &MessageHeaders, ids: &MessageIds) -> Map<String, Value> {
    let fields = &headers.fields;
    let mut object = Map::new();
    object.insert("id".into(), json!(ids.encode(&headers.id)));
    object.insert("folder".into(), json!(headers.id.folder));
    object.insert("date".into(), json!(fields.date.map(format_date)));
    object.insert("from".into(), addresses(&fields.from));
    object.insert("to".into(), addresses(&fields.to));
    if !fields.cc.is_empty() {
        object.insert("cc".into(), addresses(&fields.cc));
    }
    object.insert("subject".into(), json!(fields.subject));
    if let Some(size) = headers.size {
        object.insert("size".into(), json!(size));
    }
    object
}

/// Письмо целиком: заголовки, текст и список вложений.
pub fn full(
    headers: &MessageHeaders,
    ids: &MessageIds,
    parsed: &ParsedMessage,
    truncated: bool,
) -> Value {
    let fields = &headers.fields;
    let mut object = summary(headers, ids);
    object.insert("message_id".into(), json!(fields.message_id));
    if !fields.in_reply_to.is_empty() {
        object.insert("in_reply_to".into(), json!(fields.in_reply_to));
    }
    if !fields.references.is_empty() {
        object.insert("references".into(), json!(fields.references));
    }
    if !headers.labels.is_empty() {
        object.insert("labels".into(), json!(headers.labels));
    }
    add_body(&mut object, parsed, truncated);
    Value::Object(object)
}

/// Текст и вложения письма.
pub fn add_body(object: &mut Map<String, Value>, parsed: &ParsedMessage, truncated: bool) {
    object.insert("text".into(), json!(parsed.text));
    if parsed.text_truncated {
        object.insert("text_truncated".into(), json!(true));
    }
    if parsed.html_only {
        object.insert("html_only".into(), json!(true));
    }
    if truncated {
        // Письмо больше лимита: конец текста и вложения могут потеряться.
        object.insert("message_truncated".into(), json!(true));
    }
    object.insert(
        "attachments".into(),
        Value::Array(
            parsed
                .attachments
                .iter()
                .map(|a| {
                    json!({
                        "index": a.index,
                        "filename": a.filename,
                        "content_type": a.content_type,
                        "size": a.size,
                        "is_message": a.is_message,
                    })
                })
                .collect(),
        ),
    );
}

fn addresses(list: &[Address]) -> Value {
    Value::Array(
        list.iter()
            .map(|a| match &a.name {
                Some(name) if !name.is_empty() => json!({"name": name, "address": a.address}),
                _ => json!({"address": a.address}),
            })
            .collect(),
    )
}

/// Секунды Unix → `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub fn format_date(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// `YYYY-MM-DD` → секунды Unix начала дня (UTC).
pub fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.trim().splitn(3, '-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let days_in_month = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day > days_in_month {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

// Алгоритмы Говарда Хиннанта (days_from_civil / civil_from_days).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        assert_eq!(format_date(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_date(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2024-02-29"), Some(1_709_164_800));
        assert_eq!(
            format_date(parse_date("2026-11-26").unwrap()),
            "2026-11-26T00:00:00Z"
        );
        assert_eq!(parse_date("2023-02-29"), None);
        assert_eq!(parse_date("2023-13-01"), None);
        assert_eq!(parse_date("yesterday"), None);
    }
}
