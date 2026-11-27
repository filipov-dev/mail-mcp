//! Предпросмотр политики: последние письма папки и решение по ЧЕРНОВИКУ политики (ещё не
//! сохранённому) — видно ли письмо агенту и по какому правилу.
//!
//! С сервера берутся только заголовки (`uids` и `headers`), тексты писем не скачиваются.
//! Это экран владельца, а не выдача агенту, поэтому в журнал выдачи ничего не пишется.

use mail_api::message::{Folder, MessageHeaders};
use mail_mcp_core::policy::{Decision, MessageContext, Policy, Reason, evaluate};

use super::journal::format_time;

/// Папка по умолчанию.
pub const DEFAULT_FOLDER: &str = "INBOX";
/// Сколько последних писем показывать.
pub const PREVIEW_LIMIT: usize = 50;

/// Письмо для предпросмотра: заголовки и проверка подписи отправителя (считается при
/// загрузке, как у сервера: `authres::account_sender_verified`).
#[derive(Debug, Clone)]
pub struct PreviewMessage {
    pub headers: MessageHeaders,
    pub sender_verified: bool,
}

/// Загруженные письма папки.
#[derive(Debug, Clone)]
pub struct PreviewData {
    pub folder: String,
    /// Разделитель уровней папок (для условий «вместе с подпапками»).
    pub delimiter: Option<String>,
    /// Новые первыми.
    pub messages: Vec<PreviewMessage>,
}

/// Предпросмотр профиля: папка и результат загрузки.
#[derive(Debug, Clone)]
pub struct Preview {
    pub folder: String,
    pub result: Result<PreviewData, String>,
    pub selected: usize,
}

/// Строка предпросмотра.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewRow {
    pub date: String,
    pub from: String,
    pub subject: String,
    pub decision: Decision,
}

impl PreviewRow {
    /// Причина решения для экрана.
    pub fn reason(&self) -> String {
        match &self.decision.reason {
            Reason::AllMode => "allow all".into(),
            Reason::Rule { name, .. } => format!("rule: {name}"),
            Reason::NoRule => "no rule matches".into(),
        }
    }
}

/// Разделитель папки, иначе первый известный (как у сервера). `INBOX` — без учёта
/// регистра (RFC 3501).
pub fn delimiter_for(folders: &[Folder], folder: &str) -> Option<String> {
    folders
        .iter()
        .find(|f| same_folder(&f.name, folder))
        .and_then(|f| f.delimiter.clone())
        .or_else(|| folders.iter().find_map(|f| f.delimiter.clone()))
}

pub fn same_folder(a: &str, b: &str) -> bool {
    a == b || (a.eq_ignore_ascii_case("INBOX") && b.eq_ignore_ascii_case("INBOX"))
}

/// Решения по политике для каждого письма (тем же `evaluate`, что у сервера).
pub fn rows(policy: &Policy, data: &PreviewData) -> Vec<PreviewRow> {
    data.messages
        .iter()
        .map(|message| {
            let fields = &message.headers.fields;
            let decision = evaluate(
                policy,
                &MessageContext {
                    headers: &message.headers,
                    delimiter: data.delimiter.as_deref(),
                    sender_verified: message.sender_verified,
                },
            );
            PreviewRow {
                date: fields.date.map_or_else(|| "-".into(), format_time),
                from: fields
                    .from
                    .first()
                    .map_or_else(|| "-".into(), |a| a.address.clone()),
                subject: fields
                    .subject
                    .clone()
                    .unwrap_or_else(|| "(no subject)".into()),
                decision,
            }
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use mail_api::message::{Address, HeaderFields, MessageRef};
    use mail_mcp_core::policy::{Condition, Field, Mode, Op, Rule};

    use super::*;

    pub(crate) fn message(from: &str, subject: &str, verified: bool) -> PreviewMessage {
        PreviewMessage {
            headers: MessageHeaders {
                id: MessageRef {
                    folder: "INBOX".into(),
                    uid_validity: 1,
                    uid: 1,
                },
                size: None,
                labels: Vec::new(),
                thread_id: None,
                fields: HeaderFields {
                    date: Some(0),
                    from: vec![Address {
                        name: None,
                        address: from.into(),
                    }],
                    subject: Some(subject.into()),
                    ..Default::default()
                },
            },
            sender_verified: verified,
        }
    }

    pub(crate) fn data() -> PreviewData {
        PreviewData {
            folder: "INBOX".into(),
            delimiter: Some("/".into()),
            messages: vec![
                message("boss@example.com", "Report", true),
                message("boss@example.com", "Spoofed", false),
                message("news@example.org", "Weekly", true),
            ],
        }
    }

    pub(crate) fn verified_rule() -> Rule {
        Rule {
            id: "rule-1".into(),
            name: "Boss".into(),
            enabled: true,
            conditions: vec![Condition {
                field: Field::Sender,
                op: Op::Matches,
                values: vec!["@example.com".into()],
                require_verified: true,
                include_subfolders: false,
            }],
        }
    }

    #[test]
    fn decides_by_the_given_policy() {
        let hidden: Vec<bool> = rows(&Policy::default(), &data())
            .iter()
            .map(|r| r.decision.allowed)
            .collect();
        assert_eq!(hidden, [false, false, false]);
        let mut policy = Policy::default();
        policy.rules.push(verified_rule());
        let rows = rows(&policy, &data());
        assert!(rows[0].decision.allowed);
        assert_eq!(rows[0].reason(), "rule: Boss");
        // Подпись не подтверждена — правило с проверкой подписи не подходит.
        assert!(!rows[1].decision.allowed);
        assert_eq!(rows[1].reason(), "no rule matches");
        assert!(!rows[2].decision.allowed);
        policy.mode = Mode::All;
        assert!(
            super::rows(&policy, &data())
                .iter()
                .all(|r| r.decision.allowed)
        );
    }

    #[test]
    fn finds_the_folder_delimiter() {
        let folder = |name: &str, delimiter: Option<&str>| Folder {
            name: name.into(),
            delimiter: delimiter.map(Into::into),
            special_use: None,
            selectable: true,
        };
        let folders = [folder("Archive", None), folder("inbox", Some("."))];
        assert_eq!(delimiter_for(&folders, "INBOX").as_deref(), Some("."));
        assert_eq!(delimiter_for(&folders, "Archive").as_deref(), Some("."));
        assert_eq!(delimiter_for(&[], "INBOX"), None);
    }
}
