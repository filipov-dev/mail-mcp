//! `search_messages`: поиск разрешённых писем в одной папке, новые первыми.
//!
//! Сервер ящика ищет кандидатов (`SEARCH`), ядро берёт их заголовки и оставляет только
//! разрешённые. Чтобы по выдаче нельзя было судить о скрытых письмах:
//! - общих чисел нет;
//! - `next_cursor` выдаётся, только если найдено ещё хотя бы одно разрешённое письмо (поиск
//!   смотрит на одно письмо дальше страницы), а не просто остались непросмотренные;
//! - исключение — пределы за вызов: просмотра [`MAX_SCAN`] и проверок текста
//!   ([`crate::access::MAX_TEXT_CHECKS`], [`crate::access::TEXT_CHECK_BUDGET`]). Тогда курсор
//!   выдаётся с пометкой [`STOPPED`], что поиск остановился (иначе один вызов мог бы
//!   перебирать или скачивать весь ящик). Пометка раскрывает, что непроверенные письма
//!   есть, но не какой предел сработал: текст для всех пределов один;
//! - курсор зашифрован и подписан ([`crate::cursor`]): UID внутри не прочитать и не подменить;
//! - кандидаты заранее сужены по правилам ([`crate::policy::prefilter`]): сервер возвращает
//!   только письма, которые могут подойти под правила, поэтому заголовки скачиваются не для
//!   всей папки. Отбор зависит только от политики и папки, а не от писем, и только сужает
//!   кандидатов: ответ тот же, что при полном переборе, а пределы достигаются реже.

use mail_api::store::{FolderUids, ServerSearch};
use rmcp::model::JsonObject;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{SEARCH_MESSAGES, check_text, parse_args, with_prefilter};
use crate::access::{Call, HEADER_BATCH};
use crate::cursor::Cursor;
use crate::error::ToolError;
use crate::render::{parse_date, summary};
use crate::server::Inner;

pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;

/// Сколько писем-кандидатов проверяется за один вызов.
pub const MAX_SCAN: usize = 2000;

/// Пометка о пределе за вызов: одна для всех пределов.
pub const STOPPED: &str = "the search stopped before all messages were checked; pass \
     `next_cursor` as `cursor` to continue, or narrow the criteria";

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
    // Кандидаты — только письма, которые могут подойти под правила (отбор на сервере);
    // без действующих в папке правил сервер не спрашивается вовсе.
    let found = match with_prefilter(&call, &folder, search) {
        Some(search) => call.store.uids(&folder, &search).await?,
        None => FolderUids {
            uid_validity: cursor.as_ref().map_or(0, |c| c.uid_validity),
            uids: Vec::new(),
        },
    };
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
    let mut stopped = None;
    for chunk in candidates.chunks(HEADER_BATCH) {
        if allowed.len() > limit {
            break;
        }
        if scanned >= MAX_SCAN {
            stopped = Some(STOPPED);
            break;
        }
        let batch = call
            .allowed_headers(&folder, found.uid_validity, chunk)
            .await?;
        allowed.extend(batch.messages);
        if let Some(unchecked) = batch.unchecked_from {
            scanned += unchecked;
            stopped = Some(STOPPED);
            break;
        }
        scanned += chunk.len();
    }

    let more_allowed = allowed.len() > limit;
    allowed.truncate(limit);
    let next_cursor = if more_allowed {
        // Следующая страница начинается сразу после последнего выданного письма.
        allowed.last().map(|(headers, _)| headers.id.uid)
    } else if stopped.is_some() {
        // Предел просмотра: продолжить с места остановки (с первого непроверенного письма:
        // курсор выдаёт письма с UID меньше своего).
        match scanned.checked_sub(1) {
            Some(last) => candidates.get(last).copied(),
            None => candidates.first().map(|uid| uid.saturating_add(1)),
        }
    } else {
        None
    };

    let messages: Vec<Value> = allowed
        .iter()
        .map(|(headers, _)| Value::Object(summary(headers, &inner.config.message_ids)))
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
        if let (false, Some(note)) = (more_allowed, stopped) {
            result["note"] = json!(note);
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
