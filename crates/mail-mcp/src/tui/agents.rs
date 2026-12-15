//! Вкладка Agents: кто подключался к профилю ([`crate::agents::AgentRegistry`]) и кому
//! владелец выдал права — галочками отмечены группы ([`crate::groups`]), правила которых
//! действуют для агента (правила всех групп объединяются). Состояние и строки списка —
//! здесь, отрисовка — в [`super::view`].

use crate::agents::AgentEntry;
use crate::approved::BIN;

/// Галочки групп одного агента: все известные группы, курсор и что отмечено.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsChecklist {
    /// Ключ агента, чьи группы отмечаются.
    pub agent: String,
    /// Имена всех известных групп (манифест плюс группы из связок).
    pub names: Vec<String>,
    /// Отмечена ли группа с тем же индексом.
    pub checked: Vec<bool>,
    pub cursor: usize,
}

impl GroupsChecklist {
    /// Галочки агента `agent`: отмечены его группы из `bound`; `all` — все известные
    /// группы.
    pub fn new(agent: &str, all: &[String], bound: &[String]) -> Self {
        Self {
            agent: agent.to_owned(),
            names: all.to_vec(),
            checked: all
                .iter()
                .map(|name| bound.iter().any(|bound| bound == name))
                .collect(),
            cursor: 0,
        }
    }

    pub fn move_cursor(&mut self, delta: isize) {
        self.cursor = self
            .cursor
            .saturating_add_signed(delta)
            .min(self.names.len().saturating_sub(1));
    }

    /// Отметить или снять отметку под курсором.
    pub fn toggle(&mut self) {
        if let Some(checked) = self.checked.get_mut(self.cursor) {
            *checked = !*checked;
        }
    }

    pub fn any_checked(&self) -> bool {
        self.checked.iter().any(|checked| *checked)
    }

    /// Отмеченные группы (в порядке списка).
    pub fn checked_names(&self) -> Vec<String> {
        self.names
            .iter()
            .zip(&self.checked)
            .filter(|(_, checked)| **checked)
            .map(|(name, _)| name.clone())
            .collect()
    }
}

/// Состояние вкладки.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentsView {
    /// `None` — ещё не загружено.
    pub entries: Option<Result<Vec<AgentEntry>, String>>,
    pub selected: usize,
    /// Открытые галочки групп выбранного агента (`None` — закрыты).
    pub groups: Option<GroupsChecklist>,
}

impl AgentsView {
    pub fn set_entries(&mut self, entries: Result<Vec<AgentEntry>, String>) {
        self.entries = Some(entries);
        // Черновик галочек устарел: список агентов перечитан.
        self.groups = None;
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

    /// Открывает галочки выбранного агента: все группы `all`, отмечены его связки.
    pub fn open_groups(&mut self, all: &[String]) {
        if all.is_empty() {
            return;
        }
        let Some(entry) = self.selected_entry() else {
            return;
        };
        self.groups = Some(GroupsChecklist::new(&entry.key, all, &entry.groups));
    }

    /// Заголовок: сколько допущено и сколько подключалось.
    pub fn summary(&self) -> String {
        match &self.entries {
            None => "loading…".into(),
            Some(Err(_)) => "not loaded".into(),
            Some(Ok(entries)) => {
                let granted = entries
                    .iter()
                    .filter(|entry| !entry.groups.is_empty())
                    .count();
                format!("{granted} of {} agent(s) granted", entries.len())
            }
        }
    }
}

/// Агент одной строкой: допуск, ключ, путь, когда подключался последний раз.
pub fn entry_line(entry: &AgentEntry) -> String {
    let marker = if entry.groups.is_empty() { "-" } else { "+" };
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
    let groups = match entry.groups.as_slice() {
        [] => String::new(),
        groups => format!("  → {}", groups.join(", ")),
    };
    format!(
        " {marker} {:<20} {:<44} {}{}{}",
        entry.key,
        exe,
        seen,
        groups,
        if entry.record.known {
            String::new()
        } else {
            "  (unknown process)".into()
        },
    )
}

/// Строка галочки: `[x]` или `[ ]` и имя группы.
pub fn check_line(checklist: &GroupsChecklist, index: usize) -> String {
    let checked = checklist.checked.get(index).copied().unwrap_or(false);
    let mark = if checked { "[x]" } else { "[ ]" };
    let name = checklist.names.get(index).map(String::as_str).unwrap_or("");
    format!(" {mark} {name}")
}

/// Подсказка внизу вкладки.
pub fn footer(profile: &str) -> String {
    format!(
        " An agent connects to `{BIN} serve --profile {profile}` and appears here until you \
         grant it. Enter or Space opens the group checkboxes of the selected agent: check \
         the groups it may use and save with s (new agents ask for Touch ID or your \
         password); the change takes effect when the MCP client restarts. Rules of all \
         checked groups are combined."
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn entry(key: &str, groups: &[&str], last_seen: u64) -> AgentEntry {
        AgentEntry {
            key: key.into(),
            record: crate::agents::AgentRecord {
                exe: Some(PathBuf::from(format!("/usr/bin/{key}"))),
                chain: Vec::new(),
                known: !key.starts_with("unknown-"),
                first_seen: last_seen,
                last_seen,
            },
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    #[test]
    fn selection_moves_and_clamps() {
        let mut view = AgentsView::default();
        view.move_selection(3);
        assert_eq!(view.selected, 0);
        view.set_entries(Ok(vec![entry("a", &[], 0), entry("b", &["default"], 1)]));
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
            entry("a", &["default"], 0),
            entry("b", &[], 0),
            entry("c", &["news"], 0),
        ]));
        assert_eq!(view.summary(), "2 of 3 agent(s) granted");
    }

    #[test]
    fn entry_line_shows_grant_exe_and_time() {
        let line = entry_line(&entry("claude", &["default"], 951_782_400));
        assert!(line.contains('+'), "{line}");
        assert!(line.contains("claude"), "{line}");
        assert!(line.contains("/usr/bin/claude"), "{line}");
        assert!(line.contains("2000-02-29 00:00"), "{line}");
        assert!(line.contains("→ default"), "{line}");
        let both = entry_line(&entry("codex", &["all", "news"], 0));
        assert!(both.contains("→ all, news"), "{both}");
        let unknown = entry_line(&entry("unknown-zsh", &[], 0));
        assert!(unknown.contains('-'), "{unknown}");
        assert!(unknown.contains("unknown process"), "{unknown}");
        assert!(
            unknown.contains("granted without a connection"),
            "{unknown}"
        );
    }

    #[test]
    fn checklist_tracks_what_is_checked() {
        let all = ["default".to_owned(), "news".to_owned(), "work".to_owned()];
        let mut checklist = GroupsChecklist::new("claude", &all, &["news".to_owned()]);
        assert_eq!(checklist.checked, [false, true, false]);
        checklist.move_cursor(1);
        checklist.move_cursor(5);
        assert_eq!(checklist.cursor, 2);
        checklist.toggle();
        assert_eq!(checklist.checked_names(), ["news", "work"]);
        checklist.move_cursor(-2);
        checklist.toggle();
        assert_eq!(checklist.checked_names(), ["default", "news", "work"]);
        checklist.toggle();
        assert_eq!(checklist.checked_names(), ["news", "work"]);
        assert!(checklist.any_checked());
        // Открытие по выбранному агенту: отмечены его группы.
        let mut view = AgentsView::default();
        view.set_entries(Ok(vec![
            entry("claude", &["news"], 1),
            entry("zed", &[], 2),
        ]));
        view.open_groups(&all);
        let checklist = view.groups.as_ref().unwrap();
        assert_eq!(checklist.agent, "claude");
        assert_eq!(checklist.checked_names(), ["news"]);
        // Перечитывание списка закрывает черновик.
        view.set_entries(Ok(vec![entry("claude", &["news"], 1)]));
        assert!(view.groups.is_none());
        // Пустой список групп галочки не открывает.
        let mut view = AgentsView::default();
        view.set_entries(Ok(vec![entry("claude", &[], 1)]));
        view.open_groups(&[]);
        assert!(view.groups.is_none());
    }

    #[test]
    fn check_line_shows_the_mark() {
        let all = ["default".to_owned(), "news".to_owned()];
        let mut checklist = GroupsChecklist::new("claude", &all, &["news".to_owned()]);
        assert_eq!(check_line(&checklist, 0), " [ ] default");
        assert_eq!(check_line(&checklist, 1), " [x] news");
        checklist.toggle();
        assert_eq!(check_line(&checklist, 0), " [x] default");
    }

    #[test]
    fn footer_names_the_profile() {
        assert!(
            footer("work").contains("serve --profile work"),
            "{}",
            footer("work")
        );
        assert!(footer("work").contains("Touch ID"), "{}", footer("work"));
        assert!(footer("work").contains("checkboxes"), "{}", footer("work"));
    }
}
