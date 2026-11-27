//! Журнал выдачи писем агенту: какие письма, когда и каким инструментом были выданы.
//!
//! Тексты писем и вложения в журнал не пишутся. Если запись в журнал не удалась, письмо не
//! выдаётся.

use serde::{Deserialize, Serialize};

use crate::policy::{Mode, Reason};

mod file;

pub use file::FileJournal;

/// Запись журнала.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Время выдачи, секунды Unix.
    pub time: i64,
    pub profile: String,
    /// Инструмент MCP (`get_message`, `search_messages`…) или `call`.
    pub tool: String,
    pub mode: Mode,
    /// Выданное письмо (для поиска — `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<JournalMessage>,
    /// Для поиска: запрос агента и число выданных писем.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
}

/// Письмо в записи журнала.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalMessage {
    pub message_id: Option<String>,
    pub folder: String,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub reason: Reason,
}

/// Отбор записей для просмотра.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalFilter {
    /// Не раньше (секунды Unix).
    pub since: Option<i64>,
    pub tool: Option<String>,
    /// Подстрока адреса отправителя.
    pub sender: Option<String>,
    /// Не больше стольких записей, новые первыми.
    pub limit: Option<usize>,
}

/// Ошибка журнала.
#[derive(Debug, thiserror::Error)]
#[error("journal error: {0}")]
pub struct JournalError(pub String);

/// Журнал выдачи.
pub trait Journal: Send + Sync {
    /// Добавить запись. Ошибка — выдача не должна произойти.
    fn record(&self, entry: &JournalEntry) -> Result<(), JournalError>;
    /// Записи по отбору, новые первыми.
    fn list(&self, filter: &JournalFilter) -> Result<Vec<JournalEntry>, JournalError>;
    /// Удалить записи старше `before` (секунды Unix); число удалённых.
    fn prune(&self, before: i64) -> Result<usize, JournalError>;
}
