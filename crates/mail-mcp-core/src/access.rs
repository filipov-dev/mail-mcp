//! Доступ к ящику в одном вызове инструмента: политика, решения о письмах и журнал выдачи.
//!
//! Порядок, на котором держится сокрытие писем:
//! 1. политика читается заново на каждом вызове ([`crate::policy_store::PolicySource`]);
//! 2. о письме решают только по заголовкам ([`MailStore::headers`]) и папке;
//! 3. текст и вложения ([`MailStore::raw_message`]) запрашиваются только для разрешённых писем;
//! 4. скрытое письмо и несуществующее дают одну и ту же ошибку [`not_found`];
//! 5. каждая выдача пишется в журнал до ответа; сбой журнала — ошибка без письма.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mail_api::message::{Folder, MessageHeaders, MessageRef};
use mail_api::store::MailStore;

use crate::error::ToolError;
use crate::journal::{JournalEntry, JournalMessage};
use crate::policy::{Decision, Field, MessageContext, Mode, Policy, evaluate};
use crate::server::Inner;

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

    fn delimiter(&self, folder: &str) -> Option<&str> {
        self.folder(folder)
            .and_then(|f| f.delimiter.as_deref())
            .or_else(|| self.folders.iter().find_map(|f| f.delimiter.as_deref()))
    }

    /// Решение политики о письме.
    pub fn decide(&self, headers: &MessageHeaders) -> Decision {
        let sender_verified =
            mail_api::authres::sender_verified(&headers.fields, &self.authserv_ids);
        evaluate(
            &self.policy,
            &MessageContext {
                headers,
                delimiter: self.delimiter(&headers.id.folder),
                sender_verified,
            },
        )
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
    pub async fn lookup(&self, id: &str) -> Result<(MessageHeaders, Decision), ToolError> {
        let reference = MessageRef::decode(id.trim()).ok_or_else(not_found)?;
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
        let decision = self.decide(&headers);
        if !decision.allowed {
            return Err(not_found());
        }
        Ok((headers, decision))
    }

    /// Разрешённые письма из `uids` папки (в порядке `uids`), заголовки — пачками.
    pub async fn allowed_headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<(MessageHeaders, Decision)>, ToolError> {
        let mut allowed = Vec::new();
        for chunk in uids.chunks(HEADER_BATCH) {
            for headers in self.store.headers(folder, uid_validity, chunk).await? {
                let decision = self.decide(&headers);
                if decision.allowed {
                    allowed.push((headers, decision));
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
