//! Ручные отметки писем и цепочек: в предпросмотре папки (`v` на вкладке Rules) владелец
//! отмечает письмо (`m`) или цепочку (`t`), снимает отметку (`x`); список отметок — `M`.
//!
//! Отметки — часть черновика политики (`Policy::marks`) и действуют после сохранения (`s`):
//! новая отметка расширяет доступ, поэтому на macOS сохранение подтверждается Touch ID или
//! паролем; снятие отметки — сужение. Письма цепочки ищутся на сервере только по
//! заголовкам; перед отметкой владелец видит, какие письма в неё попадут.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use mail_api::message::MessageHeaders;
use mail_api::store::ServerSearch;
use mail_mcp_core::policy::marks::{MAX_MARK_MESSAGES, message_mark, next_mark_id, thread_mark};
use mail_mcp_core::policy::{Mark, MarkKind, Mode};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};

use super::app::{App, Command, ConfirmAction, Prompt};
use super::journal::format_time;

/// Сколько идентификаторов из `References` искать на сервере.
const MAX_THREAD_IDS: usize = 30;
/// Сколько писем цепочки показать в подтверждении.
const CONFIRM_LIST: usize = 12;

/// Что подтверждает владелец.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkConfirm {
    /// Добавить отметку (из предпросмотра).
    Add(Box<Mark>),
    /// Разрешить новые ответы в цепочку отметки с этим номером (из списка отметок).
    FollowReplies(usize),
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Выбранное письмо предпросмотра.
fn selected_message(app: &App) -> Option<MessageHeaders> {
    let preview = app.detail.as_ref()?.preview.as_ref()?;
    let data = preview.result.as_ref().ok()?;
    data.messages
        .get(preview.selected)
        .map(|m| m.headers.clone())
}

/// Письмо одной строкой: папка, дата, отправитель, тема.
fn message_line(headers: &MessageHeaders) -> String {
    let fields = &headers.fields;
    format!(
        "  {}  {}  {}  {}",
        headers.id.folder,
        fields.date.map_or_else(|| "-".into(), format_time),
        fields.from.first().map_or("-", |a| a.address.as_str()),
        fields.subject.as_deref().unwrap_or("(no subject)")
    )
}

/// Клавиши отметок в предпросмотре; `None` — клавиша не про отметки.
pub fn preview_key(app: &mut App, key: KeyEvent) -> Option<Command> {
    match key.code {
        KeyCode::Char('m') => Some(mark_message(app)),
        KeyCode::Char('t') => Some(mark_thread(app)),
        KeyCode::Char('x') => Some(unmark(app)),
        _ => None,
    }
}

fn back_to_preview(app: &mut App, status: impl Into<String>) -> Command {
    app.set_status(status);
    app.prompt = Some(Prompt::Preview);
    Command::None
}

fn mark_message(app: &mut App) -> Command {
    let Some(headers) = selected_message(app) else {
        return back_to_preview(app, "no message selected");
    };
    let Some(detail) = app.detail.as_ref() else {
        return Command::None;
    };
    let draft = &detail.policy.draft;
    if draft.marks.iter().any(|m| m.matches(&headers)) {
        return back_to_preview(app, "the message is already marked (x removes the mark)");
    }
    let Some(mark) = message_mark(next_mark_id(&draft.marks), &headers, now()) else {
        return back_to_preview(
            app,
            "the message has no Message-ID and cannot be marked; use a rule instead",
        );
    };
    let mut lines = vec![
        "Show this message to the agent?".into(),
        message_line(&headers),
        String::new(),
        format!(
            "The mark is bound to this message in `{}` (Message-ID, UIDVALIDITY and UID):",
            headers.id.folder
        ),
        "a message with the same Message-ID elsewhere is not shown; moving this one to".into(),
        "another folder removes the access.".into(),
    ];
    if draft.mode == Mode::All {
        lines.push("Allow all is on: the agent sees every message anyway.".into());
    }
    lines.extend([
        "Save the rules (s) to apply; macOS asks for Touch ID or your password.".into(),
        String::new(),
        "Mark the message? (y/n)".into(),
    ]);
    app.prompt = Some(Prompt::Confirm {
        lines,
        action: ConfirmAction::Marks(MarkConfirm::Add(Box::new(mark))),
    });
    Command::None
}

fn mark_thread(app: &mut App) -> Command {
    let Some(message) = selected_message(app) else {
        return back_to_preview(app, "no message selected");
    };
    if message.fields.message_id.is_none() {
        return back_to_preview(
            app,
            "the message has no Message-ID and cannot be marked; use a rule instead",
        );
    }
    // Поиск цепочки — только с одобренными настройками ящика (как предпросмотр).
    let Some((profile, account)) = app.saved_account() else {
        app.prompt = Some(Prompt::Preview);
        return Command::None;
    };
    Command::MarkThread {
        profile,
        account,
        message: Box::new(message),
    }
}

/// Снимает отметки выбранного письма (для цепочки — всю отметку цепочки). Сужение: без
/// подтверждения, действует после сохранения.
fn unmark(app: &mut App) -> Command {
    let Some(headers) = selected_message(app) else {
        return back_to_preview(app, "no message selected");
    };
    let Some(detail) = app.detail.as_mut() else {
        return Command::None;
    };
    let marks = &mut detail.policy.draft.marks;
    let removed: Vec<String> = marks
        .iter()
        .filter(|m| m.matches(&headers))
        .map(|m| m.label.clone())
        .collect();
    if removed.is_empty() {
        return back_to_preview(app, "the message is not marked");
    }
    marks.retain(|m| !m.matches(&headers));
    let status = format!("mark \"{}\" removed (save with s)", removed.join("\", \""));
    back_to_preview(app, status)
}

/// Поиски писем цепочки на сервере (только заголовки): Gmail — по `X-GM-THRID`; иначе —
/// предки по `Message-ID` и письма, ссылающиеся на корень или само письмо.
pub fn thread_searches(original: &MessageHeaders) -> Vec<ServerSearch> {
    if let Some(thread) = &original.thread_id {
        return vec![ServerSearch {
            gmail_thread_id: Some(thread.clone()),
            ..ServerSearch::default()
        }];
    }
    let header = |name: &str, value: &str| ServerSearch {
        header: vec![(name.to_owned(), value.to_owned())],
        ..ServerSearch::default()
    };
    let fields = &original.fields;
    let mut ids: Vec<&String> = Vec::new();
    for id in fields
        .message_id
        .iter()
        .chain(&fields.in_reply_to)
        .chain(fields.references.iter().rev())
    {
        if ids.len() >= MAX_THREAD_IDS {
            break;
        }
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let mut searches: Vec<ServerSearch> = ids.iter().map(|id| header("Message-ID", id)).collect();
    let root = mail_api::parse::thread_key(fields);
    let mut anchors: Vec<&String> = root.iter().collect();
    if let Some(own) = &fields.message_id
        && !anchors.contains(&own)
    {
        anchors.push(own);
    }
    for id in anchors {
        searches.push(header("References", id));
        searches.push(header("In-Reply-To", id));
    }
    searches
}

/// Письма цепочки найдены: показать, что попадёт в отметку, и спросить владельца.
pub fn thread_loaded(
    app: &mut App,
    profile: &str,
    original: &MessageHeaders,
    result: Result<Vec<MessageHeaders>, String>,
) {
    let Some(detail) = app.detail.as_ref().filter(|d| d.name == profile) else {
        return;
    };
    let found = match result {
        Ok(found) => found,
        Err(err) => {
            back_to_preview(app, format!("the thread was not loaded: {err}"));
            return;
        }
    };
    let draft = &detail.policy.draft;
    let Some((mark, skipped)) = thread_mark(next_mark_id(&draft.marks), original, &found, now())
    else {
        back_to_preview(
            app,
            "the message has no Message-ID and cannot be marked; use a rule instead",
        );
        return;
    };
    let replaces = draft
        .marks
        .iter()
        .any(|m| m.kind == MarkKind::Thread && m.thread_root == mark.thread_root);
    let count = mark.message_count();
    let mut lines = vec![format!(
        "Show this thread to the agent: {count} message(s) in {}?",
        mark.folders().collect::<Vec<_>>().join(", ")
    )];
    let mut seen = HashSet::new();
    let mut shown: Vec<&MessageHeaders> = std::iter::once(original)
        .chain(&found)
        .filter(|h| mark.messages.iter().any(|m| is_at(m, h)) && seen.insert(&h.id))
        .collect();
    shown.sort_by_key(|h| h.fields.date.unwrap_or(i64::MIN));
    for headers in shown.iter().take(CONFIRM_LIST) {
        lines.push(message_line(headers));
    }
    if shown.len() > CONFIRM_LIST {
        lines.push(format!("  … and {} more", shown.len() - CONFIRM_LIST));
    }
    lines.push(String::new());
    if skipped > 0 {
        lines.push(format!(
            "{skipped} message(s) are left out: no Message-ID, or more than \
             {MAX_MARK_MESSAGES} messages."
        ));
    }
    lines.extend([
        "Check the list: anyone can send a message that claims to belong to a thread.".into(),
        "New replies are not included; mark the thread again to add them.".into(),
    ]);
    if replaces {
        lines.push("This updates the existing mark of the thread.".into());
    }
    lines.extend([
        "Save the rules (s) to apply; macOS asks for Touch ID or your password.".into(),
        String::new(),
        "Mark the thread? (y/n)".into(),
    ]);
    app.prompt = Some(Prompt::Confirm {
        lines,
        action: ConfirmAction::Marks(MarkConfirm::Add(Box::new(mark))),
    });
}

fn is_at(marked: &mail_mcp_core::policy::MarkedMessage, headers: &MessageHeaders) -> bool {
    marked.uid == headers.id.uid
        && marked.uid_validity == headers.id.uid_validity
        && marked.folder == headers.id.folder
}

/// Куда вернуться после подтверждения (или отказа).
pub fn return_to(confirm: &MarkConfirm) -> Prompt {
    match confirm {
        MarkConfirm::Add(_) => Prompt::Preview,
        MarkConfirm::FollowReplies(index) => Prompt::Marks { selected: *index },
    }
}

/// Владелец подтвердил.
pub fn confirmed(app: &mut App, confirm: MarkConfirm) -> Command {
    let prompt = return_to(&confirm);
    let Some(detail) = app.detail.as_mut() else {
        return Command::None;
    };
    let marks = &mut detail.policy.draft.marks;
    let status = match confirm {
        MarkConfirm::Add(mark) => {
            let mark = *mark;
            let existing = marks.iter_mut().find(|m| {
                mark.kind == MarkKind::Thread
                    && m.kind == MarkKind::Thread
                    && m.thread_root == mark.thread_root
            });
            match existing {
                // Повторная отметка цепочки — новый состав писем; идентификатор и флаг
                // ответов остаются.
                Some(old) => {
                    old.messages = mark.messages;
                    old.label = mark.label;
                    old.created = mark.created;
                    format!("thread mark \"{}\" updated (save with s)", old.label)
                }
                None => {
                    let text = match mark.kind {
                        MarkKind::Message => "message marked",
                        MarkKind::Thread => "thread marked",
                    };
                    let status = format!("{text}: \"{}\" (save with s)", mark.label);
                    marks.push(mark);
                    status
                }
            }
        }
        MarkConfirm::FollowReplies(index) => match marks.get_mut(index) {
            Some(mark) => {
                mark.follow_replies = true;
                format!(
                    "new replies to \"{}\" will be visible too (save with s)",
                    mark.label
                )
            }
            None => String::new(),
        },
    };
    app.set_status(status);
    app.prompt = Some(prompt);
    Command::None
}

/// `M` на вкладке Rules: список отметок.
pub fn open(app: &mut App) -> Command {
    if app.detail.is_some() {
        app.prompt = Some(Prompt::Marks { selected: 0 });
    }
    Command::None
}

/// Клавиши списка отметок.
pub fn list_key(app: &mut App, key: KeyEvent, selected: usize) -> Command {
    let Some(detail) = app.detail.as_mut() else {
        return Command::None;
    };
    let marks = &mut detail.policy.draft.marks;
    let last = marks.len().saturating_sub(1);
    let mut status = None;
    let mut prompt = None;
    let selected = match key.code {
        KeyCode::Esc | KeyCode::Char('q' | 'M') => return Command::None,
        KeyCode::Up | KeyCode::Char('k') => selected.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => (selected + 1).min(last),
        KeyCode::PageUp => selected.saturating_sub(10),
        KeyCode::PageDown => (selected + 10).min(last),
        KeyCode::Char('d') | KeyCode::Delete if selected < marks.len() => {
            let removed = marks.remove(selected);
            status = Some(format!("mark \"{}\" removed (save with s)", removed.label));
            selected.min(marks.len().saturating_sub(1))
        }
        KeyCode::Char('r') if selected < marks.len() => {
            let mark = &mut marks[selected];
            if mark.kind != MarkKind::Thread {
                status = Some("only a thread mark can follow new replies".to_owned());
            } else if mark.follow_replies {
                mark.follow_replies = false;
                status = Some(format!(
                    "new replies to \"{}\" are not visible any more (save with s)",
                    mark.label
                ));
            } else {
                prompt = Some(Prompt::Confirm {
                    lines: vec![
                        format!("Show new replies to \"{}\" too?", mark.label),
                        String::new(),
                        "Any message in the folders of the mark that refers to the thread".into(),
                        "(In-Reply-To, References) becomes visible to the agent. Anyone can".into(),
                        "write such a reply, so the agent may see mail from strangers.".into(),
                        "Saving asks for Touch ID or your password on macOS.".into(),
                        String::new(),
                        "Follow new replies? (y/n)".into(),
                    ],
                    action: ConfirmAction::Marks(MarkConfirm::FollowReplies(selected)),
                });
            }
            selected
        }
        _ => selected,
    };
    if let Some(status) = status {
        app.set_status(status);
    }
    app.prompt = Some(prompt.unwrap_or(Prompt::Marks { selected }));
    Command::None
}

/// Отметка одной строкой.
pub fn mark_summary(mark: &Mark) -> String {
    let kind = match mark.kind {
        MarkKind::Message => "message",
        MarkKind::Thread => "thread",
    };
    let mut text = format!(
        "[{kind}] \"{}\"  {} message(s) in {}  marked {}",
        mark.label,
        mark.message_count(),
        mark.folders().collect::<Vec<_>>().join(", "),
        format_time(mark.created)
    );
    if mark.follows() {
        text.push_str("  +new replies");
    }
    text
}

/// Строка о ручных отметках для списка правил.
pub fn rules_line(marks: &[Mark]) -> Line<'static> {
    if marks.is_empty() {
        return Line::from(
            " No marked messages. Mark a message or a thread in the preview (v), list: M",
        )
        .dim();
    }
    let messages: usize = marks.iter().map(Mark::message_count).sum();
    Line::from(format!(
        " Also visible: {messages} message(s) marked by hand in {} mark(s) — M to list",
        marks.len()
    ))
}

/// Окно со списком отметок черновика.
pub fn draw(frame: &mut Frame<'_>, app: &App, selected: usize) {
    let Some(detail) = app.detail.as_ref() else {
        return;
    };
    let draft = &detail.policy.draft;
    let area = frame.area();
    let popup = Rect {
        x: area.x + 2,
        y: area.y + 1,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(3),
    };
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Marked messages and threads ");
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let [head, list] = Layout::vertical([Constraint::Length(3), Constraint::Min(1)]).areas(inner);
    let mut head_lines = vec![
        Line::from(
            " Marked messages are visible to the agent without a rule. A mark is bound to the \
             message in its folder (Message-ID, UIDVALIDITY and UID).",
        ),
        Line::from(
            " A thread mark covers the messages it had when marked; r also shows new replies \
             (anyone can send one).",
        )
        .dim(),
    ];
    if draft.mode == Mode::All {
        head_lines.push(Line::from(" Allow all is on: marks are not needed now.").yellow());
    }
    frame.render_widget(Paragraph::new(head_lines).wrap(Wrap { trim: false }), head);
    if draft.marks.is_empty() {
        frame.render_widget(
            Paragraph::new(
                " No marks. Open the preview (v), select a message and press m (message) or t \
                 (thread).",
            )
            .dim(),
            list,
        );
        return;
    }
    let items: Vec<ListItem<'_>> = draft
        .marks
        .iter()
        .map(|mark| ListItem::new(format!(" {}", mark_summary(mark))))
        .collect();
    let mut state = ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(
        List::new(items).highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        list,
        &mut state,
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use mail_api::message::{Address, HeaderFields, MessageRef};

    use super::*;

    /// Письмо с `Message-ID` и ссылками.
    pub(crate) fn mail(
        folder: &str,
        uid: u32,
        id: &str,
        subject: &str,
        references: &[&str],
    ) -> MessageHeaders {
        MessageHeaders {
            id: MessageRef {
                folder: folder.into(),
                uid_validity: 1,
                uid,
            },
            size: None,
            labels: Vec::new(),
            thread_id: None,
            fields: HeaderFields {
                message_id: Some(id.into()),
                date: Some(i64::from(uid)),
                from: vec![Address {
                    name: None,
                    address: "boss@example.com".into(),
                }],
                subject: Some(subject.into()),
                in_reply_to: references
                    .last()
                    .map(|r| r.to_string())
                    .into_iter()
                    .collect(),
                references: references.iter().map(|r| r.to_string()).collect(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn thread_searches_cover_ancestors_and_replies() {
        let original = mail("INBOX", 2, "b@example.com", "Re: Plan", &["a@example.com"]);
        let searches = thread_searches(&original);
        let headers: Vec<(String, String)> =
            searches.iter().flat_map(|s| s.header.clone()).collect();
        assert!(headers.contains(&("Message-ID".into(), "a@example.com".into())));
        assert!(headers.contains(&("References".into(), "a@example.com".into())));
        assert!(headers.contains(&("In-Reply-To".into(), "b@example.com".into())));
        let mut gmail = original;
        gmail.thread_id = Some("t1".into());
        assert_eq!(
            thread_searches(&gmail),
            [ServerSearch {
                gmail_thread_id: Some("t1".into()),
                ..ServerSearch::default()
            }]
        );
    }

    #[test]
    fn summary_shows_kind_count_and_replies() {
        let original = mail("INBOX", 1, "a@example.com", "Plan", &[]);
        let reply = mail("Sent", 5, "b@example.com", "Re: Plan", &["a@example.com"]);
        let (mut mark, skipped) = thread_mark("mark-1".into(), &original, &[reply], 0).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(mark.message_count(), 2);
        mark.follow_replies = true;
        let text = mark_summary(&mark);
        assert!(text.contains("[thread] \"Plan\""), "{text}");
        assert!(text.contains("2 message(s) in INBOX, Sent"), "{text}");
        assert!(text.ends_with("+new replies"), "{text}");
    }
}
