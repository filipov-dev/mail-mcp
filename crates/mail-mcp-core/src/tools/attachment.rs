//! `save_attachment`: вложение разрешённого письма — в новый файл в разрешённом каталоге.

use mail_api::parse::extract_attachment;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::json;

use super::message::download;
use super::{SAVE_ATTACHMENT, parse_args};
use crate::access::Call;
use crate::error::ToolError;
use crate::files::{display_path, write_new};
use crate::server::Inner;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {
    id: String,
    index: usize,
    save_to: String,
}

pub(crate) async fn save_attachment(inner: &Inner, args: JsonObject) -> Result<String, ToolError> {
    let (args, _) = parse_args::<Args>(args, false)?;
    let call = Call::start(inner, SAVE_ATTACHMENT).await?;
    let (headers, decision) = call.lookup(&args.id).await?;
    let raw = download(&call, inner, &headers).await?;
    if raw.truncated {
        return Err(ToolError::new(format!(
            "the message is larger than {} bytes, so its attachments cannot be saved completely",
            inner.max_message_bytes()
        )));
    }
    let index = args.index;
    let attachment = tokio::task::spawn_blocking(move || extract_attachment(&raw.bytes, index))
        .await
        .ok()
        .flatten()
        .ok_or_else(|| {
            ToolError::new(format!(
                "the message has no attachment with index {index}; see `attachments` in \
                 `get_message`"
            ))
        })?;
    let target = inner.files.target(
        &args.save_to,
        attachment.info.filename.as_deref(),
        attachment.info.index,
    )?;
    // Журнал — до выдачи: файл появится, только если запись в журнал удалась.
    call.record(vec![call.message_entry(&headers, &decision)])
        .await?;
    write_new(&target, &attachment.bytes).await?;
    let result = json!({
        "path": display_path(&target),
        "filename": attachment.info.filename,
        "content_type": attachment.info.content_type,
        "size": attachment.bytes.len(),
    });
    Ok(result.to_string())
}
