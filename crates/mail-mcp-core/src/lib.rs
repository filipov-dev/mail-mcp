//! Ядро mail-mcp: политика выдачи писем (режимы и разрешающие правила), журнал выдачи и
//! MCP-инструменты чтения разрешённых писем.
//!
//! Транспорт MCP и CLI — в крейте `mail-mcp`, IMAP и разбор писем — в `mail-api`.

mod access;
mod cursor;
pub mod error;
pub mod files;
pub mod journal;
pub mod jq;
pub mod message_id;
pub mod policy;
pub mod policy_store;
mod render;
pub mod server;
mod tools;

pub use access::{MAX_TEXT_CHECKS, TEXT_CHECK_BUDGET, TEXT_CHECK_BYTES};
pub use mail_api;
