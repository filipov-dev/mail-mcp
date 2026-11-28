//! Ручные отметки владельца: разрешить агенту конкретное письмо или цепочку, не заводя под
//! них правило.
//!
//! Отметка привязана не к одному `Message-ID`: его вписывает отправитель, и письмо с чужим
//! `Message-ID`, совпадающим с отмеченным, прошло бы по отметке. Поэтому каждое отмеченное
//! письмо — это `Message-ID` вместе с местом в ящике: папкой, `UIDVALIDITY` и UID
//! ([`MarkedMessage`]). UID назначает сервер ящика, отправитель на него не влияет, а пока
//! `UIDVALIDITY` папки прежний, UID не переиспользуется (RFC 3501). Письмо подходит под
//! отметку, только если совпадают все четыре значения. Перенос письма в другую папку или
//! смена `UIDVALIDITY` снимают доступ (новый UID): отметка «закрывается», а не «открывается».
//!
//! Отметка цепочки — набор писем цепочки на момент отметки. Новые ответы в неё не входят:
//! ответ со ссылкой на отмеченное письмо (`References`, `In-Reply-To`) может прислать кто
//! угодно. Флаг [`Mark::follow_replies`] (по умолчанию выключен, с предупреждением)
//! разрешает и такие ответы — только в папках отметки.
//!
//! Отметки — часть политики ([`super::Policy::marks`]) и сохраняются с одобрением владельца:
//! новое письмо в отметке или включение [`Mark::follow_replies`] — расширение доступа
//! ([`widens`]), снятие отметки — нет. В режиме «Можно всё» отметки не нужны, но и не мешают.

use std::collections::HashSet;
use std::fmt;

use mail_api::message::MessageHeaders;
use mail_api::parse::{group_threads, thread_key};
use serde::{Deserialize, Serialize};

use super::{Decision, Reason};
use crate::access::same_folder;

/// Наибольшая длина подписи отметки (тема письма), в символах.
pub const MAX_LABEL_CHARS: usize = 120;
/// Наибольшее число писем в одной отметке.
pub const MAX_MARK_MESSAGES: usize = 500;

/// Что отмечено.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// Одно письмо.
    Message,
    /// Цепочка: письма цепочки на момент отметки.
    Thread,
}

/// Ручная отметка владельца.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    /// Постоянный идентификатор (`mark-N`) для журнала и сравнения политик.
    pub id: String,
    pub kind: MarkKind,
    /// Подпись для владельца и журнала: тема письма на момент отметки.
    pub label: String,
    /// Корень цепочки: первый `Message-ID` из `References`, иначе `In-Reply-To`, иначе свой
    /// `Message-ID` отмеченного письма ([`thread_key`]). Только для цепочки.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_root: Option<String>,
    /// Отмеченные письма. Одно письмо в нескольких папках (метки Gmail) — несколько записей.
    pub messages: Vec<MarkedMessage>,
    /// Только для цепочки: разрешать и новые ответы, которые ссылаются на корень или письма
    /// отметки, в папках отметки. Такой ответ может прислать кто угодно.
    #[serde(default, skip_serializing_if = "is_false")]
    pub follow_replies: bool,
    /// Когда отмечено, секунды Unix.
    #[serde(default)]
    pub created: i64,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Отмеченное письмо: `Message-ID` и место в ящике.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MarkedMessage {
    /// `Message-ID` без угловых скобок.
    pub message_id: String,
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
}

impl MarkedMessage {
    /// Место и `Message-ID` письма; `None`, если у письма нет `Message-ID`.
    pub fn of(headers: &MessageHeaders) -> Option<Self> {
        let message_id = headers.fields.message_id.as_deref()?.trim();
        if message_id.is_empty() {
            return None;
        }
        Some(Self {
            message_id: message_id.to_owned(),
            folder: headers.id.folder.clone(),
            uid_validity: headers.id.uid_validity,
            uid: headers.id.uid,
        })
    }

    /// То же письмо в том же месте ящика.
    fn is(&self, headers: &MessageHeaders) -> bool {
        self.uid == headers.id.uid
            && self.uid_validity == headers.id.uid_validity
            && same_folder(&self.folder, &headers.id.folder)
            && headers
                .fields
                .message_id
                .as_deref()
                .is_some_and(|id| id.trim() == self.message_id)
    }
}

impl Mark {
    /// Подходит ли письмо под отметку: оно само отмечено (то же место и `Message-ID`) или,
    /// с [`Mark::follow_replies`], это ответ в цепочку в папке отметки.
    pub fn matches(&self, headers: &MessageHeaders) -> bool {
        self.messages.iter().any(|m| m.is(headers)) || self.follows_reply(headers)
    }

    /// Разрешает ли отметка новые ответы.
    pub fn follows(&self) -> bool {
        self.follow_replies && self.kind == MarkKind::Thread
    }

    /// Ответ в цепочку отметки: в `In-Reply-To` или `References` есть корень или письмо
    /// отметки, а письмо лежит в одной из папок отметки.
    fn follows_reply(&self, headers: &MessageHeaders) -> bool {
        if !self.follows() || !self.folders().any(|f| same_folder(f, &headers.id.folder)) {
            return false;
        }
        let anchors = self.anchors();
        let fields = &headers.fields;
        fields
            .in_reply_to
            .iter()
            .chain(&fields.references)
            .any(|id| anchors.contains(id.trim()))
    }

    /// Папки отметки.
    pub fn folders(&self) -> impl Iterator<Item = &str> {
        let mut seen = HashSet::new();
        self.messages
            .iter()
            .map(|m| m.folder.as_str())
            .filter(move |f| seen.insert(*f))
    }

    /// Идентификаторы, ответы на которые разрешает [`Mark::follow_replies`].
    fn anchors(&self) -> HashSet<&str> {
        self.messages
            .iter()
            .map(|m| m.message_id.as_str())
            .chain(self.thread_root.as_deref())
            .collect()
    }

    /// Число разных писем отметки (по `Message-ID`).
    pub fn message_count(&self) -> usize {
        self.messages
            .iter()
            .map(|m| m.message_id.as_str())
            .collect::<HashSet<_>>()
            .len()
    }

    /// Может ли в папке быть письмо отметки (для `list_mailboxes`).
    pub fn may_be_in(&self, folder: &str) -> bool {
        self.folders().any(|f| same_folder(f, folder))
    }
}

/// Решение по отметкам, когда ни одно правило не подошло: первая подошедшая отметка
/// разрешает письмо, иначе [`Reason::NoRule`].
pub fn decide(marks: &[Mark], headers: &MessageHeaders) -> Decision {
    match marks.iter().find(|mark| mark.matches(headers)) {
        Some(mark) => Decision {
            allowed: true,
            reason: Reason::Mark {
                id: mark.id.clone(),
                label: mark.label.clone(),
            },
        },
        None => Decision {
            allowed: false,
            reason: Reason::NoRule,
        },
    }
}

/// Расширяют ли отметки `new` доступ по сравнению с `old`: в `new` есть отмеченное письмо
/// (то же место и `Message-ID`), которого нет ни в одной отметке `old`, или отметка с
/// [`Mark::follow_replies`], ответы которой не покрыты такой же отметкой `old` (те же или
/// более широкие корни и папки). Снятие отметок и выключение флага расширением не считаются.
pub fn widens(old: &[Mark], new: &[Mark]) -> bool {
    let known: HashSet<&MarkedMessage> = old.iter().flat_map(|m| &m.messages).collect();
    new.iter().any(|mark| {
        mark.messages.iter().any(|m| !known.contains(m))
            || (mark.follows()
                && !old
                    .iter()
                    .filter(|o| o.follows())
                    .any(|o| replies_within(mark, o)))
    })
}

/// Ответы, которые разрешает `narrow`, разрешает и `wide`.
fn replies_within(narrow: &Mark, wide: &Mark) -> bool {
    let anchors = wide.anchors();
    let folders: HashSet<&str> = wide.folders().collect();
    narrow.anchors().iter().all(|a| anchors.contains(a))
        && narrow.folders().all(|f| folders.contains(f))
}

/// Новый идентификатор отметки: `mark-N` больше всех существующих (идентификатор попадает в
/// журнал, поэтому номер снятой отметки не переиспользуется в пределах политики).
pub fn next_mark_id(marks: &[Mark]) -> String {
    let max = marks
        .iter()
        .filter_map(|m| m.id.strip_prefix("mark-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    let mut n = max + 1;
    loop {
        let id = format!("mark-{n}");
        if !marks.iter().any(|m| m.id == id) {
            return id;
        }
        n += 1;
    }
}

/// Подпись отметки по теме письма.
fn label_of(headers: &MessageHeaders) -> String {
    let subject = headers
        .fields
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(no subject)");
    subject.chars().take(MAX_LABEL_CHARS).collect()
}

/// Отметка одного письма; `None`, если у письма нет `Message-ID` (его не к чему привязать).
pub fn message_mark(id: String, headers: &MessageHeaders, created: i64) -> Option<Mark> {
    Some(Mark {
        id,
        kind: MarkKind::Message,
        label: label_of(headers),
        thread_root: None,
        messages: vec![MarkedMessage::of(headers)?],
        follow_replies: false,
        created,
    })
}

/// Отметка цепочки по письму `original` и найденным на сервере кандидатам.
///
/// В отметку попадают письма той же цепочки: при `X-GM-THRID` (Gmail) — с тем же
/// идентификатором цепочки Gmail, иначе — связанные с `original` через `Message-ID`,
/// `In-Reply-To` и `References` ([`group_threads`]: поиск сервера — по подстроке). Повторы
/// места убираются; письма без `Message-ID` пропускаются, их число — второе значение.
/// `None` — у самого `original` нет `Message-ID`.
pub fn thread_mark(
    id: String,
    original: &MessageHeaders,
    found: &[MessageHeaders],
    created: i64,
) -> Option<(Mark, usize)> {
    let first = MarkedMessage::of(original)?;
    let all: Vec<&MessageHeaders> = std::iter::once(original).chain(found).collect();
    let keep: Vec<&MessageHeaders> = match &original.thread_id {
        Some(thread) => all
            .into_iter()
            .filter(|h| h.thread_id.as_ref() == Some(thread))
            .collect(),
        None => {
            let groups = group_threads(all.iter().map(|h| &h.fields));
            let group: HashSet<usize> = groups
                .into_iter()
                .find(|g| g.contains(&0))
                .unwrap_or_else(|| vec![0])
                .into_iter()
                .collect();
            all.into_iter()
                .enumerate()
                .filter(|(index, _)| group.contains(index))
                .map(|(_, h)| h)
                .collect()
        }
    };
    let mut messages = vec![first];
    let mut skipped = 0;
    for headers in keep {
        match MarkedMessage::of(headers) {
            Some(marked) if messages.contains(&marked) => {}
            Some(_) if messages.len() >= MAX_MARK_MESSAGES => skipped += 1,
            Some(marked) => messages.push(marked),
            None => skipped += 1,
        }
    }
    Some((
        Mark {
            id,
            kind: MarkKind::Thread,
            label: label_of(original),
            thread_root: thread_key(&original.fields),
            messages,
            follow_replies: false,
            created,
        },
        skipped,
    ))
}

/// Ошибка заполнения отметки ([`super::Policy::validate`]).
pub(super) fn problems(mark: &Mark, duplicate_id: bool) -> Vec<MarkProblem> {
    let mut problems = Vec::new();
    if mark.id.trim().is_empty() {
        problems.push(MarkProblem::EmptyId);
    } else if duplicate_id {
        problems.push(MarkProblem::DuplicateId);
    }
    if mark.messages.is_empty() {
        problems.push(MarkProblem::NoMessages);
    }
    if mark.messages.len() > MAX_MARK_MESSAGES {
        problems.push(MarkProblem::TooManyMessages);
    }
    if mark
        .messages
        .iter()
        .any(|m| m.message_id.trim().is_empty() || m.folder.trim().is_empty() || m.uid == 0)
    {
        problems.push(MarkProblem::BadMessage);
    }
    if mark.follow_replies && mark.kind != MarkKind::Thread {
        problems.push(MarkProblem::FollowRepliesNotThread);
    }
    problems
}

/// Вид ошибки отметки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkProblem {
    EmptyId,
    DuplicateId,
    NoMessages,
    TooManyMessages,
    /// Письмо без `Message-ID`, папки или UID.
    BadMessage,
    FollowRepliesNotThread,
}

impl MarkProblem {
    /// Текст для владельца.
    pub fn text(self) -> &'static str {
        match self {
            Self::EmptyId => "the mark has no id",
            Self::DuplicateId => "another mark has the same id",
            Self::NoMessages => "the mark has no messages and allows nothing",
            Self::TooManyMessages => "the mark has too many messages",
            Self::BadMessage => "a marked message has no Message-ID, folder or UID",
            Self::FollowRepliesNotThread => "only a thread mark can follow new replies",
        }
    }
}

impl fmt::Display for MarkProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// Предупреждение об отметке.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkWarning {
    /// Отметка разрешает новые ответы в цепочку: их может прислать кто угодно.
    FollowsReplies,
}

impl fmt::Display for MarkWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::FollowsReplies => {
                "new replies to the thread are visible too; anyone can send a message that \
                 refers to it"
            }
        })
    }
}

impl Mark {
    /// Предупреждения об отметке.
    pub fn warnings(&self) -> Vec<MarkWarning> {
        if self.follows() {
            vec![MarkWarning::FollowsReplies]
        } else {
            Vec::new()
        }
    }
}
