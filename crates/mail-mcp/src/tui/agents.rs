//! Вкладка Agents: кто подключался к профилю ([`crate::agents::AgentRegistry`]) и кому
//! владелец выдал права. Состояние и строки списка — здесь, отрисовка — в [`super::view`].

use crate::agents::AgentEntry;
use crate::approved::BIN;

/// Состояние вкладки.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentsView {
    /// `None` — ещё не загружено.
    pub entries: Option<Result<Vec<AgentEntry>, String>>,
    pub selected: usize,
}

impl AgentsView {
    pub fn set_entries(&mut self, entries: Result<Vec<AgentEntry>, String>) {
        self.entries = Some(entries);
        self.clamp();
    }

    pub fn len(&self) -> usize {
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

    /// Выбранный агент.
    pub fn selected_entry(&self) -> Option<&AgentEntry> {
        match &self.entries {
            Some(Ok(entries)) => entries.get(self.selected),
            _ => None,
        }
    }

    /// Заголовок: сколько допущено и сколько подключалось.
    pub fn summary(&self) -> String {
        match &self.entries {
            None => "loading…".into(),
            Some(Err(_)) => "not loaded".into(),
            Some(Ok(entries)) => {
                let granted = entries.iter().filter(|entry| entry.group.is_some()).count();
                format!("{granted} of {} agent(s) granted", entries.len())
            }
        }
    }
}

/// Агент одной строкой: допуск, ключ, путь, когда подключался последний раз.
pub fn entry_line(entry: &AgentEntry) -> String {
    let marker = if entry.group.is_some() { "+" } else { "-" };
    let exe = entry
        .record
        .exe
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "-".into());
    let seen = if entry.record.last_seen == 0 {
        "granted without a connection".into()
    } else {
        super::journal::format_time(entry.record.last_seen as i64)
    };
    let group = match &entry.group {
        Some(group) => format!("  → {group}"),
        None => String::new(),
    };
    format!(
        " {marker} {:<20} {:<44} {}{}{}",
        entry.key,
        exe,
        seen,
        group,
        if entry.record.known {
            String::new()
        } else {
            "  (unknown process)".into()
        },
    )
}

/// Подсказка внизу вкладки.
pub fn footer(profile: &str) -> String {
    format!(
        " An agent connects to `{BIN} serve --profile {profile}` and appears here until you \
         grant it. Space grants or revokes access (new agents ask for Touch ID or your \
         password); the change takes effect when the MCP client restarts. The mail policy \
         still decides which messages a granted agent sees."
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn entry(key: &str, granted: bool, last_seen: u64) -> AgentEntry {
        AgentEntry {
            key: key.into(),
            record: crate::agents::AgentRecord {
                exe: Some(PathBuf::from(format!("/usr/bin/{key}"))),
                chain: Vec::new(),
                known: !key.starts_with("unknown-"),
                first_seen: last_seen,
                last_seen,
            },
            group: granted.then(|| "default".to_owned()),
        }
    }

    #[test]
    fn selection_moves_and_clamps() {
        let mut view = AgentsView::default();
        view.move_selection(3);
        assert_eq!(view.selected, 0);
        view.set_entries(Ok(vec![entry("a", false, 0), entry("b", true, 1)]));
        view.move_selection(-5);
        assert_eq!(view.selected, 0);
        view.move_selection(1);
        assert_eq!(view.selected, 1);
        view.move_selection(1);
        assert_eq!(view.selected, 1);
        assert_eq!(view.selected_entry().map(|e| e.key.as_str()), Some("b"));
    }

    #[test]
    fn summary_counts_grants() {
        let mut view = AgentsView::default();
        assert_eq!(view.summary(), "loading…");
        view.set_entries(Err("cannot read".into()));
        assert_eq!(view.summary(), "not loaded");
        view.set_entries(Ok(vec![
            entry("a", true, 0),
            entry("b", false, 0),
            entry("c", true, 0),
        ]));
        assert_eq!(view.summary(), "2 of 3 agent(s) granted");
    }

    #[test]
    fn entry_line_shows_grant_exe_and_time() {
        let line = entry_line(&entry("claude", true, 951_782_400));
        assert!(line.contains('+'), "{line}");
        assert!(line.contains("claude"), "{line}");
        assert!(line.contains("/usr/bin/claude"), "{line}");
        assert!(line.contains("2000-02-29 00:00"), "{line}");
        let unknown = entry_line(&entry("unknown-zsh", false, 0));
        assert!(unknown.contains('-'), "{unknown}");
        assert!(unknown.contains("unknown process"), "{unknown}");
        assert!(
            unknown.contains("granted without a connection"),
            "{unknown}"
        );
    }

    #[test]
    fn footer_names_the_profile() {
        assert!(
            footer("work").contains("serve --profile work"),
            "{}",
            footer("work")
        );
        assert!(footer("work").contains("Touch ID"), "{}", footer("work"));
    }
}
