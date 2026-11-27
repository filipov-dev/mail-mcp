//! `list_mailboxes`: папки, в которых может быть разрешённая почта.

use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{LIST_MAILBOXES, parse_args};
use crate::access::Call;
use crate::error::ToolError;
use crate::server::Inner;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Args {}

pub(crate) async fn list_mailboxes(inner: &Inner, args: JsonObject) -> Result<String, ToolError> {
    let (Args {}, jq) = parse_args::<Args>(args, true)?;
    let call = Call::start(inner, LIST_MAILBOXES).await?;
    // Счётчиков писем нет: они раскрыли бы число скрытых писем.
    let mailboxes: Vec<Value> = call
        .folders
        .iter()
        .filter(|folder| call.may_hold_allowed(folder))
        .map(|folder| {
            let mut object = json!({"name": folder.name});
            if let Some(delimiter) = &folder.delimiter {
                object["delimiter"] = json!(delimiter);
            }
            if let Some(special) = &folder.special_use {
                object["special_use"] = json!(special);
            }
            object
        })
        .collect();
    inner
        .finish(json!({"mailboxes": mailboxes}), jq.as_ref())
        .await
}
