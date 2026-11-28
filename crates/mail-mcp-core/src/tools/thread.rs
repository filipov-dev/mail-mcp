//! `get_thread`: разрешённые письма цепочки, старые первыми.
//!
//! Gmail: цепочка самого Gmail (`X-GM-THRID`) в папке «Вся почта» (`\All`), если она есть.
//! Остальные серверы: письма папки исходного письма и папки отправленных, связанные с ним
//! через `Message-ID`, `In-Reply-To` и `References` (поиск по заголовкам на сервере, затем
//! [`group_threads`] по найденным разрешённым письмам). Скрытые письма в группировке не
//! участвуют вовсе, поэтому по составу и порядку ответа о них ничего не узнать. Поиски на
//! сервере сужены отбором по правилам ([`crate::policy::prefilter`]).

use std::collections::{BTreeSet, HashSet};

use mail_api::message::MessageHeaders;
use mail_api::parse::{group_threads, thread_key};
use mail_api::store::ServerSearch;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::{Value, json};

use super::message::{parse, text_limit};
use super::{GET_THREAD, parse_args, with_prefilter};
use crate::access::Call;
use crate::error::ToolError;
use crate::policy::Decision;
use crate::render::{add_body, summary};
use crate::server::Inner;

/// Длина текста каждого письма по умолчанию (с `include_text`).
pub const DEFAULT_TEXT_CHARS: usize = 20_000;

/// Наибольшее число писем в ответе (остаются самые новые).
pub const MAX_THREAD_MESSAGES: usize = 100;

/// Сколько идентификаторов из `References` искать на сервере.
const MAX_THREAD_IDS: usize = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    id: String,
    include_text: Option<bool>,
    max_text_chars: Option<usize>,
}

pub(crate) async fn get_thread(inner: &Inner, args: JsonObject) -> Result<String, ToolError> {
    let (args, jq) = parse_args::<Args>(args, true)?;
    let include_text = args.include_text.unwrap_or(false);
    let max_chars = text_limit(args.max_text_chars, DEFAULT_TEXT_CHARS)?;
    let call = Call::start(inner, GET_THREAD).await?;
    let root = call.lookup(&args.id).await?;

    let (mut messages, unchecked) = match root.0.thread_id.clone() {
        Some(thread_id) => gmail_thread(&call, root, thread_id).await?,
        None => header_thread(&call, root).await?,
    };

    // Одно письмо в нескольких папках (метки Gmail) — один раз; исходное письмо — первым.
    let mut seen_ids = HashSet::new();
    messages.retain(|(headers, _)| match &headers.fields.message_id {
        Some(id) => seen_ids.insert(id.clone()),
        None => true,
    });
    messages.sort_by_key(|(headers, _)| headers.fields.date.unwrap_or(i64::MIN));
    let truncated = messages.len() > MAX_THREAD_MESSAGES;
    if truncated {
        messages.drain(..messages.len() - MAX_THREAD_MESSAGES);
    }

    let mut items = Vec::with_capacity(messages.len());
    for (headers, _) in &messages {
        let mut object = summary(headers, &inner.config.message_ids);
        if include_text {
            // Письмо пропало с сервера между поиском и скачиванием — без текста.
            match call
                .store
                .raw_message(&headers.id, inner.max_message_bytes())
                .await?
            {
                Some(raw) => {
                    let truncated = raw.truncated;
                    let parsed = parse(raw.bytes, max_chars).await;
                    add_body(&mut object, &parsed, truncated);
                }
                None => {
                    object.insert("text".into(), Value::Null);
                }
            }
        }
        items.push(Value::Object(object));
    }
    let mut result = json!({"messages": items});
    if truncated {
        result["note"] = json!(format!(
            "only the {MAX_THREAD_MESSAGES} newest messages of the thread are listed"
        ));
    } else if unchecked {
        result["note"] = json!(
            "not all messages of the thread were checked within the limits of one call; the \
             thread may be incomplete"
        );
    }
    // Журнал — до фильтра и проверки размера (см. `get_message`).
    call.record(
        messages
            .iter()
            .map(|(headers, decision)| call.message_entry(headers, decision))
            .collect(),
    )
    .await?;
    inner.finish(result, jq.as_ref()).await
}

/// Письма цепочки и признак, что о части писем решение не принято (предел проверок текста).
type Found = (Vec<(MessageHeaders, Decision)>, bool);

/// Цепочка Gmail.
async fn gmail_thread(
    call: &Call<'_>,
    root: (MessageHeaders, Decision),
    thread_id: String,
) -> Result<Found, ToolError> {
    let folder = call
        .special_folder("\\All")
        .map(|f| f.name.clone())
        .unwrap_or_else(|| root.0.id.folder.clone());
    let search = ServerSearch {
        gmail_thread_id: Some(thread_id),
        ..ServerSearch::default()
    };
    let root_id = root.0.id.clone();
    let mut messages = vec![root];
    let Some(search) = with_prefilter(call, &folder, search) else {
        return Ok((messages, false));
    };
    let found = call.store.uids(&folder, &search).await?;
    let allowed = call
        .allowed_headers(&folder, found.uid_validity, &found.uids)
        .await?;
    for item in allowed.messages {
        if item.0.id != root_id {
            messages.push(item);
        }
    }
    Ok((messages, allowed.unchecked_from.is_some()))
}

/// Цепочка по `Message-ID`, `In-Reply-To` и `References`.
async fn header_thread(
    call: &Call<'_>,
    root: (MessageHeaders, Decision),
) -> Result<Found, ToolError> {
    let fields = &root.0.fields;
    // Предки: письма с идентификаторами из `References` и `In-Reply-To`.
    let mut ancestors: Vec<String> = Vec::new();
    for id in fields
        .in_reply_to
        .iter()
        .chain(fields.references.iter().rev())
    {
        if ancestors.len() >= MAX_THREAD_IDS {
            break;
        }
        if !ancestors.contains(id) && Some(id) != fields.message_id.as_ref() {
            ancestors.push(id.clone());
        }
    }
    // Потомки и соседи: письма, ссылающиеся на корень цепочки или на само письмо.
    let mut anchors: Vec<String> = Vec::new();
    for id in thread_key(fields).iter().chain(fields.message_id.iter()) {
        if !anchors.contains(id) {
            anchors.push(id.clone());
        }
    }
    let mut searches: Vec<ServerSearch> = ancestors
        .iter()
        .map(|id| header_search("Message-ID", id))
        .collect();
    for id in &anchors {
        searches.push(header_search("References", id));
        searches.push(header_search("In-Reply-To", id));
    }

    let mut folders = vec![root.0.id.folder.clone()];
    if let Some(sent) = call.special_folder("\\Sent")
        && !folders.contains(&sent.name)
    {
        folders.push(sent.name.clone());
    }

    let mut messages = vec![root];
    let mut unchecked = false;
    for folder in &folders {
        let mut uid_validity = None;
        let mut uids = BTreeSet::new();
        for search in &searches {
            let Some(search) = with_prefilter(call, folder, search.clone()) else {
                break;
            };
            let found = call.store.uids(folder, &search).await?;
            // UIDVALIDITY сменился между запросами — берём только первый набор.
            if *uid_validity.get_or_insert(found.uid_validity) == found.uid_validity {
                uids.extend(found.uids);
            }
        }
        let Some(uid_validity) = uid_validity else {
            continue;
        };
        let uids: Vec<u32> = uids.into_iter().collect();
        let allowed = call.allowed_headers(folder, uid_validity, &uids).await?;
        unchecked |= allowed.unchecked_from.is_some();
        for item in allowed.messages {
            if !messages.iter().any(|(h, _)| h.id == item.0.id) {
                messages.push(item);
            }
        }
    }

    // Поиск сервера — по подстроке; оставляем только связанные с исходным письмом.
    let groups = group_threads(messages.iter().map(|(h, _)| &h.fields));
    let keep: HashSet<usize> = groups
        .into_iter()
        .find(|group| group.contains(&0))
        .unwrap_or_else(|| vec![0])
        .into_iter()
        .collect();
    let messages = messages
        .into_iter()
        .enumerate()
        .filter(|(index, _)| keep.contains(index))
        .map(|(_, item)| item)
        .collect();
    Ok((messages, unchecked))
}

fn header_search(name: &str, value: &str) -> ServerSearch {
    ServerSearch {
        header: vec![(name.to_owned(), value.to_owned())],
        ..ServerSearch::default()
    }
}
