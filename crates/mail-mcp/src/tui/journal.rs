//! Вкладка Journal: последние выдачи писем агенту с отбором по инструменту и отправителю,
//! срок хранения и чистка.

use mail_mcp_core::journal::{JournalEntry, JournalFilter};
use mail_mcp_core::policy::{Mode, Reason};

/// Сколько записей показывать.
pub const JOURNAL_LIMIT: usize = 500;

/// Состояние вкладки.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JournalView {
    /// Отбор по инструменту (точное имя); пусто — все.
    pub tool: String,
    /// Отбор по подстроке адреса отправителя; пусто — все.
    pub sender: String,
    /// `None` — ещё не загружено.
    pub entries: Option<Result<Vec<JournalEntry>, String>>,
    pub selected: usize,
}

impl JournalView {
    pub fn filter(&self) -> JournalFilter {
        let non_empty = |s: &str| {
            let s = s.trim();
            (!s.is_empty()).then(|| s.to_owned())
        };
        JournalFilter {
            since: None,
            tool: non_empty(&self.tool),
            sender: non_empty(&self.sender),
            limit: Some(JOURNAL_LIMIT),
        }
    }

    pub fn set_entries(&mut self, entries: Result<Vec<JournalEntry>, String>) {
        self.entries = Some(entries);
        self.clamp();
    }

    fn len(&self) -> usize {
        match &self.entries {
            Some(Ok(entries)) => entries.len(),
            _ => 0,
        }
    }

    fn clamp(&mut self) {
        self.selected = self.selected.min(self.len().saturating_sub(1));
    }

    pub fn move_selection(&mut self, delta: isize) {
        self.selected = self.selected.saturating_add_signed(delta);
        self.clamp();
    }

    /// Описание отбора для заголовка.
    pub fn filter_summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.tool.trim().is_empty() {
            parts.push(format!("tool = {}", self.tool.trim()));
        }
        if !self.sender.trim().is_empty() {
            parts.push(format!("sender contains {}", self.sender.trim()));
        }
        if parts.is_empty() {
            "all entries".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Запись одной строкой: время, инструмент, отправитель, тема, почему выдано.
pub fn entry_line(entry: &JournalEntry) -> String {
    let time = format_time(entry.time);
    match &entry.message {
        Some(message) => format!(
            "{time}  {:<16} {:<28} {}  [{}]",
            entry.tool,
            message.from.as_deref().unwrap_or("-"),
            message.subject.as_deref().unwrap_or("(no subject)"),
            reason_text(&message.reason)
        ),
        None => format!(
            "{time}  {:<16} query {:?}: {} message(s){}",
            entry.tool,
            entry.query.as_deref().unwrap_or(""),
            entry.count.unwrap_or(0),
            if entry.mode == Mode::All {
                "  [allow all]"
            } else {
                ""
            }
        ),
    }
}

fn reason_text(reason: &Reason) -> String {
    match reason {
        Reason::AllMode => "allow all".into(),
        Reason::Rule { name, .. } => format!("rule: {name}"),
        Reason::Mark { label, .. } => format!("marked: {label}"),
        Reason::NoRule => "no rule".into(),
    }
}

/// Время UTC `YYYY-MM-DD HH:MM` из секунд Unix (без зависимости от крейтов дат).
pub fn format_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60
    )
}

/// Дата по числу дней от 1970-01-01 (алгоритм Говарда Хиннанта, пролептический
/// григорианский календарь).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::journal::JournalMessage;

    use super::*;

    #[test]
    fn formats_unix_time_in_utc() {
        assert_eq!(format_time(0), "1970-01-01 00:00");
        assert_eq!(format_time(951_782_400), "2000-02-29 00:00");
        assert_eq!(format_time(1_798_761_599), "2026-12-31 23:59");
        assert_eq!(format_time(-60), "1969-12-31 23:59");
    }

    #[test]
    fn builds_filter_from_inputs() {
        let mut view = JournalView::default();
        assert_eq!(view.filter().tool, None);
        assert_eq!(view.filter_summary(), "all entries");
        view.tool = " get_message ".into();
        view.sender = "example.com".into();
        let filter = view.filter();
        assert_eq!(filter.tool.as_deref(), Some("get_message"));
        assert_eq!(filter.sender.as_deref(), Some("example.com"));
        assert_eq!(filter.limit, Some(JOURNAL_LIMIT));
        assert!(
            view.filter_summary()
                .contains("sender contains example.com")
        );
    }

    #[test]
    fn entry_line_shows_reason() {
        let entry = JournalEntry {
            time: 0,
            profile: "work".into(),
            tool: "get_message".into(),
            mode: Mode::Rules,
            message: Some(JournalMessage {
                message_id: None,
                folder: "INBOX".into(),
                from: Some("news@example.com".into()),
                subject: Some("Weekly".into()),
                reason: Reason::Rule {
                    id: "rule-1".into(),
                    name: "News".into(),
                },
            }),
            query: None,
            count: None,
        };
        let line = entry_line(&entry);
        assert!(line.contains("news@example.com"), "{line}");
        assert!(line.contains("[rule: News]"), "{line}");
    }

    #[test]
    fn selection_is_clamped_to_entries() {
        let mut view = JournalView::default();
        view.move_selection(5);
        assert_eq!(view.selected, 0);
        view.set_entries(Err("cannot read".into()));
        assert_eq!(view.selected, 0);
    }
}
