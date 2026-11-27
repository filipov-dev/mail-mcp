//! Трейт чтения ящика — контракт между IMAP-клиентом и ядром.
//!
//! Ядро решает, какие письма видит агент, по заголовкам ([`MailStore::headers`]) и только
//! для разрешённых скачивает письмо целиком ([`MailStore::raw_message`]). Тесты ядра
//! подставляют свою реализацию без сети.

use async_trait::async_trait;

use crate::MailError;
use crate::message::{Folder, MessageHeaders, MessageRef, RawMessage};

/// Условия поиска на сервере (IMAP `SEARCH`). Сервер ищет по подстроке и без учёта
/// границ слов, поэтому результат — только кандидаты: точную проверку делает ядро.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSearch {
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    /// Текст в заголовках и теле.
    pub text: Option<String>,
    /// Не раньше этой даты (секунды Unix, сравнивается по дню).
    pub since: Option<i64>,
    /// Раньше этой даты (секунды Unix, сравнивается по дню).
    pub before: Option<i64>,
    /// Поиск по заголовку: имя и подстрока значения (`HEADER Message-ID <...>`).
    pub header: Vec<(String, String)>,
    /// Цепочка Gmail (`X-GM-THRID`).
    pub gmail_thread_id: Option<String>,
}

/// UID писем папки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderUids {
    pub uid_validity: u32,
    /// По возрастанию: последние — самые новые.
    pub uids: Vec<u32>,
}

/// Чтение почтового ящика. Реализация не меняет ящик.
#[async_trait]
pub trait MailStore: Send + Sync {
    /// Папки ящика.
    async fn folders(&self) -> Result<Vec<Folder>, MailError>;

    /// UID писем папки, подходящих под условия (`ServerSearch::default()` — все письма).
    async fn uids(&self, folder: &str, search: &ServerSearch) -> Result<FolderUids, MailError>;

    /// Заголовки писем по UID. Если `UIDVALIDITY` папки уже другой — пустой список.
    /// Порядок результата — как в `uids`; отсутствующие письма пропускаются.
    async fn headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageHeaders>, MailError>;

    /// Письмо целиком, не больше `max_bytes` (`BODY.PEEK[]`, письмо не помечается
    /// прочитанным). `None` — письма нет или `UIDVALIDITY` другой.
    async fn raw_message(
        &self,
        id: &MessageRef,
        max_bytes: usize,
    ) -> Result<Option<RawMessage>, MailError>;
}
