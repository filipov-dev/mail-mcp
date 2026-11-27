//! `search_messages`: поиск разрешённых писем в одной папке, новые первыми.
//!
//! Сервер ящика ищет кандидатов (`SEARCH`), ядро берёт их заголовки и оставляет только
//! разрешённые. Чтобы по выдаче нельзя было судить о скрытых письмах:
//! - общих чисел нет;
//! - `next_cursor` выдаётся, только если найдено ещё хотя бы одно разрешённое письмо (поиск
//!   смотрит на одно письмо дальше страницы), а не просто остались непросмотренные;
//! - исключение — предел просмотра [`MAX_SCAN`] за вызов: тогда курсор выдаётся с пометкой,
//!   что поиск остановился (иначе один вызов мог бы перебирать весь ящик);
//! - курсор зашифрован и подписан ([`crate::cursor`]): UID внутри не прочитать и не подменить.

use mail_api::store::ServerSearch;
use rmcp::model::JsonObject;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{SEARCH_MESSAGES, check_text, parse_args};
use crate::access::{Call, HEADER_BATCH};
use crate::cursor::Cursor;
use crate::error::ToolError;
use crate::render::{parse_date, summary};
use crate::server::Inner;

pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;

/// Сколько писем-кандидатов проверяется за один вызов.
pub const MAX_SCAN: usize = 2000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    folder: Option<String>,
    from: Option<String>,
    to: Option<String>,
    subject: Option<String>,
    text: Option<String>,
    since: Option<String>,
    before: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
}

/// Условия поиска после проверки: из них строится и запрос к серверу, и отпечаток курсора.
#[derive(Debug, Serialize)]
struct Query {
    folder: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    before: Option<String>,
}

pub(crate) async fn search_messages(inner: &Inner, args: JsonObject) -> Result<String, ToolError> {
    let (args, jq) = parse_args::<Args>(args, true)?;
    let limit = args.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ToolError::new(format!(
            "argument `limit` must be between 1 and {MAX_LIMIT}"
        )));
    }
    let date = |name: &str, value: Option<String>| -> Result<Option<(String, i64)>, ToolError> {
        match check_text(name, value)? {
            None => Ok(None),
            Some(text) => parse_date(&text)
                .map(|secs| Some((text, secs)))
                .ok_or_else(|| {
                    ToolError::new(format!("argument `{name}` must be a date `YYYY-MM-DD`"))
                }),
        }
    };
    let since = date("since", args.since)?;
    let before = date("before", args.before)?;
    let query = Query {
        folder: check_text("folder", args.folder)?.unwrap_or_else(|| "INBOX".to_owned()),
        from: check_text("from", args.from)?,
        to: check_text("to", args.to)?,
        subject: check_text("subject", args.subject)?,
        text: check_text("text", args.text)?,
        since: since.as_ref().map(|(text, _)| text.clone()),
        before: before.as_ref().map(|(text, _)| text.clone()),
    };
    let query_json = serde_json::to_string(&query).unwrap_or_default();
    let fingerprint = fnv1a(query_json.as_bytes());
    let cursor = match &args.cursor {
        None => None,
        Some(text) => Some(
            Cursor::decode(text)
                .filter(|c| c.query == fingerprint)
                .ok_or_else(|| {
                    ToolError::new(
                        "argument `cursor` is invalid, expired or belongs to a different search; \
                         repeat the search with the same criteria, or without `cursor`",
                    )
                })?,
        ),
    };

    let call = Call::start(inner, SEARCH_MESSAGES).await?;
    let folder = call
        .folder(&query.folder)
        .filter(|f| f.selectable)
        .ok_or_else(|| {
            ToolError::new(format!(
                "folder `{}` is not available; use a name from `list_mailboxes`",
                query.folder
            ))
        })?
        .name
        .clone();

    let search = ServerSearch {
        from: query.from.clone(),
        to: query.to.clone(),
        subject: query.subject.clone(),
        text: query.text.clone(),
        since: since.map(|(_, secs)| secs),
        before: before.map(|(_, secs)| secs),
        ..ServerSearch::default()
    };
    let found = call.store.uids(&folder, &search).await?;
    if let Some(cursor) = &cursor
        && cursor.uid_validity != found.uid_validity
    {
        return Err(ToolError::new(
            "the folder changed since the previous page; repeat the search without `cursor`",
        ));
    }
    // Новые первыми; после курсора — только письма старше последнего просмотренного.
    let candidates: Vec<u32> = found
        .uids
        .iter()
        .rev()
        .copied()
        .filter(|uid| cursor.as_ref().is_none_or(|c| *uid < c.uid))
        .collect();

    let mut allowed = Vec::new();
    let mut scanned = 0usize;
    let mut stopped_at_scan_limit = false;
    for chunk in candidates.chunks(HEADER_BATCH) {
        if allowed.len() > limit {
            break;
        }
        if scanned >= MAX_SCAN {
            stopped_at_scan_limit = true;
            break;
        }
        let batch = call
            .allowed_headers(&folder, found.uid_validity, chunk)
            .await?;
        scanned += chunk.len();
        allowed.extend(batch);
    }

    let more_allowed = allowed.len() > limit;
    allowed.truncate(limit);
    let next_cursor = if more_allowed {
        // Следующая страница начинается сразу после последнего выданного письма.
        allowed.last().map(|(headers, _)| headers.id.uid)
    } else if stopped_at_scan_limit {
        // Предел просмотра: продолжить с места остановки.
        candidates.get(scanned.saturating_sub(1)).copied()
    } else {
        None
    };

    let messages: Vec<Value> = allowed
        .iter()
        .map(|(headers, _)| Value::Object(summary(headers)))
        .collect();
    let mut result = json!({"folder": folder, "messages": messages});
    if let Some(uid) = next_cursor {
        result["next_cursor"] = json!(
            Cursor {
                uid_validity: found.uid_validity,
                uid,
                query: fingerprint,
            }
            .encode()
        );
        if !more_allowed {
            result["note"] = json!(format!(
                "the search stopped after checking {MAX_SCAN} messages; pass `next_cursor` as \
                 `cursor` to continue, or narrow the criteria"
            ));
        }
    }
    // Журнал — до фильтра и проверки размера: что бы ни вернулось агенту дальше (в том
    // числе через ошибку), письма уже записаны.
    let mut entries: Vec<_> = allowed
        .iter()
        .map(|(headers, decision)| call.message_entry(headers, decision))
        .collect();
    entries.push(call.search_entry(query_json, allowed.len()));
    call.record(entries).await?;
    inner.finish(result, jq.as_ref()).await
}

/// FNV-1a 64: стабильный между запусками отпечаток условий поиска для курсора.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}
