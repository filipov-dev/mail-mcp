//! Предпросмотр политики: последние письма папки и решение по ЧЕРНОВИКУ политики (ещё не
//! сохранённому) — видно ли письмо агенту и по какому правилу.
//!
//! С сервера берутся заголовки (`uids` и `headers`). Текст письма скачивается, только если
//! он нужен правилу с условием на текст ([`needs_text`], как у сервера): письмо не видно по
//! заголовкам, а остальные условия такого правила выполнены. Из текста в памяти остаются
//! только слова для проверки ([`MessageText`]), на диск ничего не пишется. Это экран
//! владельца, а не выдача агенту, поэтому в журнал выдачи ничего не пишется.

use mail_api::message::{Folder, MessageHeaders};
use mail_mcp_core::policy::{
    Condition, Decision, MessageContext, MessageText, Policy, Reason, evaluate, evaluate_with_text,
    needs_text,
};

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
    /// Слова текста, если при загрузке текст был нужен правилу черновика.
    pub text: Option<MessageText>,
}

impl PreviewMessage {
    fn context<'a>(&'a self, delimiter: Option<&'a str>) -> MessageContext<'a> {
        MessageContext {
            headers: &self.headers,
            delimiter,
            sender_verified: self.sender_verified,
        }
    }

    /// Нужно ли скачать текст письма для решения по `policy` (как у сервера).
    pub fn needs_text(&self, policy: &Policy, delimiter: Option<&str>) -> bool {
        needs_text(policy, &self.context(delimiter))
    }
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
    /// Решение зависит от текста, а он не загружен (правило изменилось после загрузки).
    pub text_missing: bool,
}

impl PreviewRow {
    /// Причина решения для экрана.
    pub fn reason(&self) -> String {
        if self.text_missing {
            return "text not loaded: g reloads".into();
        }
        match &self.decision.reason {
            Reason::AllMode => "allow all".into(),
            Reason::Rule { name, .. } => format!("rule: {name}"),
            Reason::Mark { label, .. } => format!("marked: {label}"),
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

/// Решения по политике для каждого письма (тем же `evaluate` и `evaluate_with_text`, что у
/// сервера).
pub fn rows(policy: &Policy, data: &PreviewData) -> Vec<PreviewRow> {
    data.messages
        .iter()
        .map(|message| {
            let fields = &message.headers.fields;
            let context = message.context(data.delimiter.as_deref());
            let mut decision = evaluate(policy, &context);
            let mut text_missing = false;
            if !decision.allowed && needs_text(policy, &context) {
                match &message.text {
                    Some(text) => decision = evaluate_with_text(policy, &context, text),
                    None => text_missing = true,
                }
            }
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
                text_missing,
            }
        })
        .collect()
}

/// Совпадения одного условия на загруженных письмах (для редактора условия).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionMatches {
    /// Для скольких писем условие выполнено.
    pub holds: usize,
    pub total: usize,
    /// У скольких писем загружен текст (для условий на текст).
    pub with_text: usize,
    /// Темы первых писем, для которых условие выполнено.
    pub examples: Vec<String>,
}

/// Сколько тем показывать в примерах.
const EXAMPLES: usize = 3;

/// Выполняется ли условие само по себе для каждого загруженного письма. Условие на текст
/// проверяется только у писем с загруженным текстом.
pub fn condition_matches(condition: &Condition, data: &PreviewData) -> ConditionMatches {
    let mut result = ConditionMatches {
        holds: 0,
        total: data.messages.len(),
        with_text: data.messages.iter().filter(|m| m.text.is_some()).count(),
        examples: Vec::new(),
    };
    for message in &data.messages {
        let context = message.context(data.delimiter.as_deref());
        if condition.holds_with_text(&context, message.text.as_ref()) {
            result.holds += 1;
            if result.examples.len() < EXAMPLES {
                result.examples.push(
                    message
                        .headers
                        .fields
                        .subject
                        .clone()
                        .unwrap_or_else(|| "(no subject)".into()),
                );
            }
        }
    }
    result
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
            text: None,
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

    fn text_rule() -> Rule {
        Rule {
            id: "rule-2".into(),
            name: "Boss reports".into(),
            enabled: true,
            conditions: vec![
                Condition {
                    field: Field::Sender,
                    op: Op::Matches,
                    values: vec!["boss@example.com".into()],
                    require_verified: false,
                    include_subfolders: false,
                },
                Condition {
                    field: Field::Text,
                    op: Op::Matches,
                    values: vec!["quarterly".into()],
                    require_verified: false,
                    include_subfolders: false,
                },
            ],
        }
    }

    #[test]
    fn text_rules_use_downloaded_texts() {
        let mut policy = Policy::default();
        policy.rules.push(text_rule());
        let mut data = data();
        // Текст нужен только письмам начальника (остальные условия выполнены).
        let delimiter = data.delimiter.clone();
        let needs: Vec<bool> = data
            .messages
            .iter()
            .map(|m| m.needs_text(&policy, delimiter.as_deref()))
            .collect();
        assert_eq!(needs, [true, true, false]);
        // Тексты не загружены: решение не принято, строка об этом говорит.
        let before = rows(&policy, &data);
        assert!(before[0].text_missing && !before[0].decision.allowed);
        assert_eq!(before[0].reason(), "text not loaded: g reloads");
        assert!(!before[2].text_missing);
        data.messages[0].text = Some(MessageText::new("The Quarterly report", true));
        data.messages[1].text = Some(MessageText::new("Nothing", true));
        let after = rows(&policy, &data);
        assert!(after[0].decision.allowed);
        assert_eq!(after[0].reason(), "rule: Boss reports");
        assert!(!after[1].decision.allowed && !after[1].text_missing);
        assert_eq!(after[1].reason(), "no rule matches");
        // Совпадения одного условия на загруженных письмах.
        let found = condition_matches(&text_rule().conditions[1], &data);
        assert_eq!(
            found,
            ConditionMatches {
                holds: 1,
                total: 3,
                with_text: 2,
                examples: vec!["Report".into()],
            }
        );
        let regex = Condition {
            field: Field::Subject,
            op: Op::MatchesRegex,
            values: vec!["^(report|weekly)$".into()],
            require_verified: false,
            include_subfolders: false,
        };
        let found = condition_matches(&regex, &data);
        assert_eq!((found.holds, found.examples.len()), (2, 2));
    }
}
