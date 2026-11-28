//! `get_message`: одно разрешённое письмо целиком.

use mail_api::message::{MessageHeaders, RawMessage};
use mail_api::parse::{ParsedMessage, parse_message};
use rmcp::model::JsonObject;
use serde::Deserialize;

use super::{GET_MESSAGE, parse_args};
use crate::access::{Call, not_found};
use crate::error::ToolError;
use crate::render::full;
use crate::server::Inner;

/// Наибольшая длина текста письма в ответе (символов).
pub const MAX_TEXT_CHARS: usize = 100_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    id: String,
    max_text_chars: Option<usize>,
}

pub(crate) async fn get_message(inner: &Inner, args: JsonObject) -> Result<String, ToolError> {
    let (args, jq) = parse_args::<Args>(args, true)?;
    let max_chars = text_limit(args.max_text_chars, MAX_TEXT_CHARS)?;
    let call = Call::start(inner, GET_MESSAGE).await?;
    // Решение — по заголовкам; текст скрытого письма не запрашивается.
    let (headers, decision) = call.lookup(&args.id).await?;
    let raw = download(&call, inner, &headers).await?;
    let truncated = raw.truncated;
    let parsed = parse(raw.bytes, max_chars).await;
    // Журнал — сразу после получения письма, до фильтра и проверки размера: ошибка `jq`
    // или размера не должна стать выдачей без записи.
    call.record(vec![call.message_entry(&headers, &decision)])
        .await?;
    inner
        .finish(
            full(&headers, &inner.config.message_ids, &parsed, truncated),
            jq.as_ref(),
        )
        .await
}

/// Проверка `max_text_chars`: от 1 до `max`, по умолчанию `max`.
pub(crate) fn text_limit(value: Option<usize>, max: usize) -> Result<usize, ToolError> {
    match value {
        None => Ok(max),
        Some(n) if (1..=MAX_TEXT_CHARS).contains(&n) => Ok(n),
        Some(_) => Err(ToolError::new(format!(
            "argument `max_text_chars` must be between 1 and {MAX_TEXT_CHARS}"
        ))),
    }
}

/// Письмо целиком (только для уже разрешённого письма). Пропало с сервера — [`not_found`].
pub(crate) async fn download(
    call: &Call<'_>,
    inner: &Inner,
    headers: &MessageHeaders,
) -> Result<RawMessage, ToolError> {
    call.store
        .raw_message(&headers.id, inner.max_message_bytes())
        .await?
        .ok_or_else(not_found)
}

/// Разбор письма вне потока runtime: большие письма разбираются заметное время.
pub(crate) async fn parse(bytes: Vec<u8>, max_chars: usize) -> ParsedMessage {
    tokio::task::spawn_blocking(move || parse_message(&bytes, max_chars))
        .await
        .unwrap_or_default()
}
