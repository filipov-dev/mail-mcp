//! Ошибка вызова инструмента.
//!
//! Любая ошибка вызова возвращается MCP-клиенту как `CallToolResult` с `isError: true` и
//! текстом для агента на английском. Учётных данных в тексте нет: ошибки ящика
//! ([`mail_api::MailError`]) их не содержат, а аргументы инструментов их не принимают.

use std::fmt;

/// Ошибка вызова инструмента: текст для агента.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError(String);

impl ToolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ToolError {}

impl From<mail_api::MailError> for ToolError {
    fn from(err: mail_api::MailError) -> Self {
        Self(format!("mailbox error: {err}"))
    }
}
