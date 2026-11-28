//! Доступ к ящику в одном вызове инструмента: политика, решения о письмах и журнал выдачи.
//!
//! Порядок, на котором держится сокрытие писем:
//! 1. политика читается заново на каждом вызове ([`crate::policy_store::PolicySource`]);
//! 2. о письме сначала решают только по заголовкам ([`MailStore::headers`]) и папке;
//! 3. текст и вложения ([`MailStore::raw_message`]) запрашиваются для выдачи только у
//!    разрешённых писем. Исключение — правило с условием на текст письма: если письмо не
//!    разрешено по заголовкам, а у такого правила выполнены все остальные условия, письмо
//!    скачивается для проверки ([`Call::decide`]). Текст проверяется в памяти и сразу
//!    отбрасывается: агенту, в журнал и в логи он не попадает, решение «скрыто» после
//!    проверки ничем не отличается от решения по заголовкам;
//! 4. скрытое письмо и несуществующее дают одну и ту же ошибку [`not_found`];
//! 5. каждая выдача пишется в журнал до ответа; сбой журнала — ошибка без письма.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mail_api::message::{Folder, MessageHeaders, MessageRef};
use mail_api::store::MailStore;

use crate::error::ToolError;
use crate::journal::{JournalEntry, JournalMessage};
use crate::policy::{
    Decision, Field, MessageContext, MessageText, Mode, Policy, evaluate, evaluate_with_text,
    needs_text,
};
use crate::server::Inner;

/// Сколько писем за один вызов инструмента можно скачать для проверки текста правилом с
/// условием на текст. Дальше решение о таких письмах не принимается: поиск
/// останавливается с курсором, цепочка выдаётся без них.
pub const MAX_TEXT_CHECKS: usize = 200;

/// Сколько байт письма скачивается для проверки текста (`BODY.PEEK[]<0.N>`). Обрезанное
/// письмо — неполное: «не содержит» на нём не выполняется, «содержит» — только по
/// скачанной части. Так проверка текста не выбирает лимит трафика IMAP у почтовой службы.
pub const TEXT_CHECK_BYTES: usize = 1024 * 1024;

/// Сколько байт всего можно скачать для проверки текста за один вызов инструмента (по
/// размеру писем, но не больше [`TEXT_CHECK_BYTES`] на письмо). Дальше — как после
/// [`MAX_TEXT_CHECKS`]: решение о таких письмах не принимается.
pub const TEXT_CHECK_BUDGET: usize = 16 * 1024 * 1024;

/// Ответ на скрытое и на несуществующее письмо: один и тот же текст.
pub fn not_found() -> ToolError {
    ToolError::new(
        "message not found: the id is unknown or no longer valid (ids come from \
         `search_messages` and `get_thread`)",
    )
}

/// Состояние одного вызова инструмента.
pub struct Call<'a> {
    inner: &'a Inner,
    tool: &'static str,
    pub policy: Policy,
    pub store: Arc<dyn MailStore>,
    pub folders: Vec<Folder>,
    /// Доверенные `authserv-id` того же ящика, что `store`.
    authserv_ids: Vec<String>,
    /// Сколько писем уже скачано для проверки текста ([`MAX_TEXT_CHECKS`]).
    text_checks: AtomicUsize,
    /// Сколько байт уже скачано для проверки текста ([`TEXT_CHECK_BUDGET`]).
    text_bytes: AtomicUsize,
}

/// Разрешённые письма из списка UID.
#[derive(Debug, Default)]
pub struct Allowed {
    /// Разрешённые письма в порядке UID запроса.
    pub messages: Vec<(MessageHeaders, Decision)>,
    /// Номер (в списке UID запроса) первого письма, о котором решение не принято: кончился
    /// предел [`MAX_TEXT_CHECKS`]. Это письмо и следующие не проверены.
    pub unchecked_from: Option<usize>,
}

impl<'a> Call<'a> {
    /// Читает политику, подключается к ящику и получает список папок (разделитель уровней
    /// нужен правилам по папкам).
    pub async fn start(inner: &'a Inner, tool: &'static str) -> Result<Self, ToolError> {
        let source = Arc::clone(&inner.policy);
        // Чтение политики может обращаться к системному хранилищу: не в потоке runtime.
        // Ошибка — минимальная политика (как и при ошибке чтения внутри источника).
        let policy = tokio::task::spawn_blocking(move || source.current())
            .await
            .unwrap_or_default();
        let session = inner.store.session().await?;
        let store = session.store;
        let authserv_ids = session
            .authserv_ids
            .unwrap_or_else(|| inner.config.authserv_ids.clone());
        let folders = store.folders().await?;
        Ok(Self {
            inner,
            tool,
            policy,
            store,
            folders,
            authserv_ids,
            text_checks: AtomicUsize::new(0),
            text_bytes: AtomicUsize::new(0),
        })
    }

    /// Папка ящика по имени (`INBOX` — без учёта регистра, как в IMAP).
    pub fn folder(&self, name: &str) -> Option<&Folder> {
        self.folders.iter().find(|f| same_folder(&f.name, name))
    }

    /// Папка со специальным назначением (`\All`, `\Sent`…).
    pub fn special_folder(&self, special_use: &str) -> Option<&Folder> {
        self.folders.iter().find(|f| {
            f.selectable
                && f.special_use
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(special_use))
        })
    }

    /// Разделитель уровней для писем папки: её собственный, иначе первый известный.
    pub(crate) fn delimiter(&self, folder: &str) -> Option<&str> {
        self.folder(folder)
            .and_then(|f| f.delimiter.as_deref())
            .or_else(|| self.folders.iter().find_map(|f| f.delimiter.as_deref()))
    }

    /// Решение политики о письме: сначала по заголовкам и папке; если письмо по ним не
    /// разрешено, но правилу с условием на текст не хватает только текста
    /// ([`needs_text`]), — по тексту письма. Текст скачивается не больше
    /// [`TEXT_CHECK_BYTES`] (и `max_message_bytes`), проверяется в памяти и отбрасывается.
    ///
    /// `None` — решение не принято: кончился предел [`MAX_TEXT_CHECKS`] или
    /// [`TEXT_CHECK_BUDGET`] за вызов. Письмо, пропавшее с сервера до проверки текста, —
    /// скрытое.
    pub async fn decide(&self, headers: &MessageHeaders) -> Result<Option<Decision>, ToolError> {
        let sender_verified =
            mail_api::authres::sender_verified(&headers.fields, &self.authserv_ids);
        let context = MessageContext {
            headers,
            delimiter: self.delimiter(&headers.id.folder),
            sender_verified,
        };
        let decision = evaluate(&self.policy, &context);
        if decision.allowed || !needs_text(&self.policy, &context) {
            return Ok(Some(decision));
        }
        if self.text_checks.fetch_add(1, Ordering::Relaxed) >= MAX_TEXT_CHECKS {
            return Ok(None);
        }
        let limit = TEXT_CHECK_BYTES.min(self.inner.max_message_bytes());
        // Размер письма известен из заголовков; неизвестен — считается по пределу.
        let charge = headers
            .size
            .map_or(limit, |size| usize::try_from(size).unwrap_or(usize::MAX))
            .min(limit);
        let spent = self.text_bytes.fetch_add(charge, Ordering::Relaxed);
        if spent.saturating_add(charge) > TEXT_CHECK_BUDGET {
            return Ok(None);
        }
        let Some(raw) = self.store.raw_message(&headers.id, limit).await? else {
            return Ok(Some(decision));
        };
        // Разбор — вне потока runtime; текст живёт только до конца проверки.
        let text = tokio::task::spawn_blocking(move || {
            MessageText::from_message(&raw.bytes, raw.truncated)
        })
        .await
        .unwrap_or_default();
        Ok(Some(evaluate_with_text(&self.policy, &context, &text)))
    }

    /// Может ли в папке быть разрешённое письмо (для `list_mailboxes`).
    ///
    /// «Можно всё» — любая открываемая папка. «По правилам» — есть действующее правило, все
    /// условия по папке которого выполняются для письма в этой папке. Метки Gmail здесь не
    /// учитываются: письмо с меткой лежит и в папке с именем метки, она и попадёт в список.
    pub fn may_hold_allowed(&self, folder: &Folder) -> bool {
        if !folder.selectable {
            return false;
        }
        if self.policy.mode == Mode::All {
            return true;
        }
        // Ручные отметки привязаны к папкам писем.
        if self
            .policy
            .marks
            .iter()
            .any(|mark| mark.may_be_in(&folder.name))
        {
            return true;
        }
        let probe = MessageHeaders {
            id: MessageRef {
                folder: folder.name.clone(),
                uid_validity: 0,
                uid: 0,
            },
            size: None,
            labels: Vec::new(),
            thread_id: None,
            fields: Default::default(),
        };
        let context = MessageContext {
            headers: &probe,
            delimiter: folder.delimiter.as_deref(),
            sender_verified: false,
        };
        self.policy
            .rules
            .iter()
            .filter(|rule| rule.is_effective())
            .any(|rule| {
                rule.conditions
                    .iter()
                    .filter(|c| c.field == Field::Folder)
                    .all(|c| c.holds(&context))
            })
    }

    /// Разрешённое письмо по идентификатору; скрытое и несуществующее — [`not_found`].
    /// Идентификатор без верной подписи ([`crate::message_id`]) отклоняется до обращения к
    /// ящику: агент не может перебирать UID.
    pub async fn lookup(&self, id: &str) -> Result<(MessageHeaders, Decision), ToolError> {
        let reference = self
            .inner
            .config
            .message_ids
            .decode(id)
            .ok_or_else(not_found)?;
        // Папки нет — то же, что письма нет: по ответу нельзя отличить скрытое письмо.
        let folder = self.folder(&reference.folder).ok_or_else(not_found)?;
        if !folder.selectable {
            return Err(not_found());
        }
        let found = self
            .store
            .headers(&reference.folder, reference.uid_validity, &[reference.uid])
            .await?;
        let headers = found
            .into_iter()
            .find(|h| h.id.uid == reference.uid)
            .ok_or_else(not_found)?;
        match self.decide(&headers).await? {
            Some(decision) if decision.allowed => Ok((headers, decision)),
            _ => Err(not_found()),
        }
    }

    /// Разрешённые письма из `uids` папки (в порядке `uids`), заголовки — пачками.
    /// Останавливается на первом письме, о котором решение не принято
    /// ([`Allowed::unchecked_from`]).
    pub async fn allowed_headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Allowed, ToolError> {
        let mut allowed = Allowed::default();
        for (number, chunk) in uids.chunks(HEADER_BATCH).enumerate() {
            for headers in self.store.headers(folder, uid_validity, chunk).await? {
                match self.decide(&headers).await? {
                    Some(decision) if decision.allowed => {
                        allowed.messages.push((headers, decision));
                    }
                    Some(_) => {}
                    None => {
                        // Номер письма в `uids`: сервер мог пропустить отсутствующие, поэтому
                        // ищется по UID внутри пачки.
                        let offset = chunk
                            .iter()
                            .position(|uid| *uid == headers.id.uid)
                            .unwrap_or(0);
                        allowed.unchecked_from = Some(number * HEADER_BATCH + offset);
                        return Ok(allowed);
                    }
                }
            }
        }
        Ok(allowed)
    }

    /// Запись журнала о выданном письме.
    pub fn message_entry(&self, headers: &MessageHeaders, decision: &Decision) -> JournalEntry {
        let fields = &headers.fields;
        JournalEntry {
            time: now(),
            profile: self.inner.config.profile.clone(),
            tool: self.tool.to_owned(),
            mode: self.policy.mode,
            message: Some(JournalMessage {
                message_id: fields.message_id.clone(),
                folder: headers.id.folder.clone(),
                from: fields.from.first().map(|a| a.address.clone()),
                subject: fields.subject.clone(),
                reason: decision.reason.clone(),
            }),
            query: None,
            count: None,
        }
    }

    /// Запись журнала о поиске.
    pub fn search_entry(&self, query: String, count: usize) -> JournalEntry {
        JournalEntry {
            time: now(),
            profile: self.inner.config.profile.clone(),
            tool: self.tool.to_owned(),
            mode: self.policy.mode,
            message: None,
            query: Some(query),
            count: Some(count),
        }
    }

    /// Пишет записи в журнал. Ошибка — выдачи не будет: вызывающий возвращает её агенту
    /// вместо писем.
    pub async fn record(&self, entries: Vec<JournalEntry>) -> Result<(), ToolError> {
        let journal = Arc::clone(&self.inner.journal);
        let result = tokio::task::spawn_blocking(move || {
            entries
                .iter()
                .try_for_each(|entry| journal.record(entry))
                .map_err(|err| err.to_string())
        })
        .await
        .unwrap_or_else(|_| Err("the journal writer stopped unexpectedly".to_owned()));
        result.map_err(|err| {
            tracing::warn!(error = %err, "запись в журнал выдачи не удалась");
            ToolError::new(format!(
                "the access journal could not be written, so nothing was returned; ask the user \
                 to check the server log ({err})"
            ))
        })
    }
}

/// Сколько писем запрашивать у сервера за раз.
pub const HEADER_BATCH: usize = 50;

/// Одна ли это папка: `INBOX` без учёта регистра (RFC 3501), остальные — точно.
pub fn same_folder(a: &str, b: &str) -> bool {
    a == b || (a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX"))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
