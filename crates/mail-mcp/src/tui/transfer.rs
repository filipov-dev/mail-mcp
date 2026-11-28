//! Экспорт и импорт правил (вкладка Rules, `e` и `i`): перенести правила на другой
//! компьютер или в другой профиль, не вводя их заново.
//!
//! - В файле только правила ([`RulesFile`]): ни учётных данных, ни настроек ящика, ни режима
//!   (`Allow all` не переносится), ни ручных отметок (они привязаны к письмам этого ящика:
//!   папке, `UIDVALIDITY` и UID).
//! - Экспорт пишет только новый файл (`create_new`, 0600 на unix), существующий не
//!   перезаписывается.
//! - Импорт есть только здесь, в TUI: команды CLI для него нет, иначе агент подсунул бы свой
//!   файл. Файл читается и проверяется, владелец видит разницу с текущими правилами и
//!   выбирает «добавить» или «заменить»; правила попадают в черновик и действуют только
//!   после обычного сохранения (`s`), а расширение доступа на macOS подтверждается Touch ID
//!   или паролем. Режим и отметки импорт не меняет.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use mail_mcp_core::policy::{POLICY_FORMAT, Policy, Rule, widens};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::Rect;
use ratatui::style::Stylize;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use serde::{Deserialize, Serialize};

use super::app::{App, Command, InputPurpose, Prompt};
use super::input::TextInput;
use super::rules::rule_summary;

/// Наибольший размер файла импорта.
pub const MAX_IMPORT_BYTES: u64 = 1024 * 1024;

/// Файл экспорта: версия формата политики и правила. Других полей нет и быть не может
/// (`deny_unknown_fields`): файл с режимом или отметками не читается.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    pub format: u32,
    pub rules: Vec<Rule>,
}

/// Путь по умолчанию: `mail-mcp-rules-<профиль>.json` в домашнем каталоге (без него — в
/// текущем).
pub fn default_path(profile: &str) -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(format!("mail-mcp-rules-{profile}.json"))
}

/// Путь из строки ввода: `~` — домашний каталог, относительный — от текущего каталога.
pub fn expand(text: &str) -> Option<PathBuf> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let home = || dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    if text == "~" {
        return Some(home());
    }
    if let Some(rest) = text.strip_prefix("~/") {
        return Some(home().join(rest));
    }
    Some(PathBuf::from(text))
}

/// Пишет правила в новый файл; число правил. Существующий файл — ошибка.
pub fn export(path: &Path, rules: &[Rule]) -> Result<usize, String> {
    let file = RulesFile {
        format: POLICY_FORMAT,
        rules: rules.to_vec(),
    };
    let mut text = serde_json::to_string_pretty(&file).map_err(|err| err.to_string())?;
    text.push('\n');
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut out = options.open(path).map_err(|err| match err.kind() {
        ErrorKind::AlreadyExists => format!(
            "`{}` already exists: choose another file name",
            path.display()
        ),
        _ => format!("cannot create `{}`: {err}", path.display()),
    })?;
    out.write_all(text.as_bytes())
        .and_then(|()| out.sync_all())
        .map_err(|err| format!("cannot write `{}`: {err}", path.display()))?;
    Ok(file.rules.len())
}

/// Читает и проверяет файл правил.
pub fn read(path: &Path) -> Result<Vec<Rule>, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("cannot open `{}`: {err}", path.display()))?;
    let mut text = String::new();
    file.take(MAX_IMPORT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("cannot read `{}`: {err}", path.display()))?;
    if text.len() as u64 > MAX_IMPORT_BYTES {
        return Err(format!(
            "`{}` is larger than {} KiB: not a rules file",
            path.display(),
            MAX_IMPORT_BYTES / 1024
        ));
    }
    let file: RulesFile = serde_json::from_str(&text).map_err(|err| {
        format!(
            "`{}` is not a rules file exported by mail-mcp: {err}",
            path.display()
        )
    })?;
    if file.format > POLICY_FORMAT {
        return Err("the rules file is newer than this version of mail-mcp supports".into());
    }
    if file.rules.is_empty() {
        return Err("the rules file has no rules".into());
    }
    let problems = Policy {
        rules: file.rules.clone(),
        ..Policy::default()
    }
    .validate();
    if let Some(first) = problems.first() {
        return Err(format!(
            "the rules file has {} problem(s), the first: {first}",
            problems.len()
        ));
    }
    Ok(file.rules)
}

/// Импорт, который смотрит владелец.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportView {
    pub profile: String,
    pub path: PathBuf,
    /// Правила из файла.
    pub rules: Vec<Rule>,
    /// `true` — заменить текущие правила, `false` — добавить к ним.
    pub replace: bool,
    pub scroll: usize,
}

/// Изменение правила при импорте.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added(Rule),
    Changed { old: Rule, new: Rule },
    Removed(Rule),
    Unchanged(Rule),
}

/// Новый идентификатор правила, которого нет в `rules` (как в редакторе правил).
fn free_rule_id(rules: &[Rule]) -> String {
    let max = rules
        .iter()
        .filter_map(|r| r.id.strip_prefix("rule-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    let mut n = max + 1;
    loop {
        let id = format!("rule-{n}");
        if !rules.iter().any(|r| r.id == id) {
            return id;
        }
        n += 1;
    }
}

impl ImportView {
    /// Черновик после импорта: режим и отметки — прежние.
    ///
    /// - «Заменить»: правила — из файла.
    /// - «Добавить»: правило, которое уже есть (то же целиком), не повторяется; правило с
    ///   занятым идентификатором и другим содержимым добавляется под новым идентификатором.
    pub fn candidate(&self, draft: &Policy) -> Policy {
        let mut policy = draft.clone();
        if self.replace {
            policy.rules = self.rules.clone();
            return policy;
        }
        for rule in &self.rules {
            if policy.rules.contains(rule) {
                continue;
            }
            let mut rule = rule.clone();
            if policy.rules.iter().any(|r| r.id == rule.id) {
                rule.id = free_rule_id(&policy.rules);
            }
            policy.rules.push(rule);
        }
        policy
    }
}

/// Разница правил `current` и `candidate` по идентификаторам: добавленные, изменённые,
/// исчезнувшие и прежние (в порядке `candidate`, затем исчезнувшие).
pub fn diff(current: &[Rule], candidate: &[Rule]) -> Vec<Change> {
    let mut changes: Vec<Change> = candidate
        .iter()
        .map(|new| match current.iter().find(|old| old.id == new.id) {
            None => Change::Added(new.clone()),
            Some(old) if old == new => Change::Unchanged(new.clone()),
            Some(old) => Change::Changed {
                old: old.clone(),
                new: new.clone(),
            },
        })
        .collect();
    changes.extend(
        current
            .iter()
            .filter(|old| !candidate.iter().any(|new| new.id == old.id))
            .map(|old| Change::Removed(old.clone())),
    );
    changes
}

/// `e` на вкладке Rules: путь файла для экспорта.
pub fn start_export(app: &mut App) -> Command {
    let Some(detail) = app.detail.as_ref() else {
        return Command::None;
    };
    if detail.policy.saved.rules.is_empty() {
        app.set_status("no saved rules to export");
        return Command::None;
    }
    let path = default_path(&detail.name);
    app.prompt = Some(Prompt::Input {
        purpose: InputPurpose::ExportRules,
        input: TextInput::new(
            "export the saved rules to a new file",
            path.display().to_string(),
        ),
    });
    Command::None
}

/// `i` на вкладке Rules: путь файла для импорта.
pub fn start_import(app: &mut App) -> Command {
    let Some(detail) = app.detail.as_ref() else {
        return Command::None;
    };
    if detail.file.is_none() {
        app.set_status("save the mailbox first (Mailbox tab, s)");
        return Command::None;
    }
    let path = default_path(&detail.name);
    app.prompt = Some(Prompt::Input {
        purpose: InputPurpose::ImportRules,
        input: TextInput::new("import rules from the file", path.display().to_string()),
    });
    Command::None
}

/// Путь введён: команда экспорта (сохранённые правила, без режима и отметок).
pub fn submit_export(app: &mut App, text: &str) -> Command {
    let Some(path) = expand(text) else {
        app.set_status("not exported: the file name is empty");
        return Command::None;
    };
    match app.detail.as_ref() {
        Some(detail) => Command::ExportRules {
            path,
            rules: detail.policy.saved.rules.clone(),
            unsaved: detail.policy.is_dirty(),
        },
        None => Command::None,
    }
}

/// Путь введён: команда чтения файла.
pub fn submit_import(app: &mut App, text: &str) -> Command {
    let Some(path) = expand(text) else {
        app.set_status("not imported: the file name is empty");
        return Command::None;
    };
    match app.detail.as_ref() {
        Some(detail) => Command::ImportRules {
            profile: detail.name.clone(),
            path,
        },
        None => Command::None,
    }
}

/// Файл прочитан: показать разницу.
pub fn opened(app: &mut App, profile: &str, path: PathBuf, result: Result<Vec<Rule>, String>) {
    if app.detail.as_ref().is_none_or(|d| d.name != profile) {
        return;
    }
    match result {
        Ok(rules) => {
            app.set_status(format!(
                "{} rule(s) read: choose add (a) or replace (r), Enter applies them to the draft",
                rules.len()
            ));
            app.prompt = Some(Prompt::Import(Box::new(ImportView {
                profile: profile.to_owned(),
                path,
                rules,
                replace: false,
                scroll: 0,
            })));
        }
        Err(err) => app.set_status(format!("not imported: {err}")),
    }
}

/// Клавиши окна импорта.
pub fn import_key(app: &mut App, key: KeyEvent, mut view: ImportView) -> Command {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q' | 'n') => {
            app.set_status("import cancelled: nothing changed");
            return Command::None;
        }
        KeyCode::Char('a') => view.replace = false,
        KeyCode::Char('r') => view.replace = true,
        KeyCode::Up | KeyCode::Char('k') => view.scroll = view.scroll.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => view.scroll += 1,
        KeyCode::Enter | KeyCode::Char('y') => return apply(app, view),
        _ => {}
    }
    app.prompt = Some(Prompt::Import(Box::new(view)));
    Command::None
}

/// Правила из файла — в черновик. Сохранение — обычное (`s`), с одобрением при расширении.
fn apply(app: &mut App, view: ImportView) -> Command {
    let Some(detail) = app.detail.as_mut().filter(|d| d.name == view.profile) else {
        return Command::None;
    };
    let candidate = view.candidate(&detail.policy.draft);
    let problems = candidate.validate();
    if let Some(first) = problems.first() {
        app.set_status(format!("not imported: {first}"));
        app.prompt = Some(Prompt::Import(Box::new(view)));
        return Command::None;
    }
    let changes = diff(&detail.policy.draft.rules, &candidate.rules);
    let count = |f: fn(&Change) -> bool| changes.iter().filter(|c| f(c)).count();
    let added = count(|c| matches!(c, Change::Added(_)));
    let changed = count(|c| matches!(c, Change::Changed { .. }));
    let removed = count(|c| matches!(c, Change::Removed(_)));
    detail.policy.draft = candidate;
    detail.policy.clamp();
    app.set_status(format!(
        "imported into the draft: {added} added, {changed} changed, {removed} removed; review \
         and save with s"
    ));
    Command::None
}

/// Окно импорта: что изменится в правилах.
pub fn draw(frame: &mut Frame<'_>, app: &App, view: &ImportView) {
    let Some(detail) = app.detail.as_ref() else {
        return;
    };
    let candidate = view.candidate(&detail.policy.draft);
    let changes = diff(&detail.policy.draft.rules, &candidate.rules);
    let problems = candidate.validate();
    let choice = |on: bool, text: &'static str| {
        if on {
            Span::from(text).reversed().bold()
        } else {
            Span::from(text)
        }
    };
    let mut lines = vec![
        Line::from(vec![
            Span::from(" "),
            choice(!view.replace, " a  add to the current rules "),
            Span::from("  "),
            choice(view.replace, " r  replace the current rules "),
        ]),
        Line::from(
            " Only rules are imported: the mode (By rules / Allow all) and the marked messages \
             stay as they are.",
        )
        .dim(),
        Line::from(""),
    ];
    let mut unchanged = 0;
    for change in &changes {
        match change {
            Change::Added(rule) => {
                lines.push(Line::from(format!(" + {}: {}", rule.name, rule_summary(rule))).green())
            }
            Change::Changed { old, new } => {
                lines.push(Line::from(format!(" ~ {}: {}", new.name, rule_summary(new))).yellow());
                lines.push(
                    Line::from(format!("     was {}: {}", old.name, rule_summary(old))).dim(),
                );
            }
            Change::Removed(rule) => {
                lines.push(Line::from(format!(" - {}: {}", rule.name, rule_summary(rule))).red())
            }
            Change::Unchanged(_) => unchanged += 1,
        }
    }
    if unchanged > 0 {
        lines.push(Line::from(format!(" = {unchanged} rule(s) stay as they are")).dim());
    }
    if changes.iter().all(|c| matches!(c, Change::Unchanged(_))) {
        lines.push(Line::from(" Nothing changes: the rules are already there.").dim());
    }
    lines.push(Line::from(""));
    for problem in &problems {
        lines.push(Line::from(format!(" ✗ {problem}")).red());
    }
    if widens(&detail.policy.saved, &candidate) {
        lines.push(
            Line::from(
                " ! The agent gets wider access: saving asks for Touch ID or your password on \
                 macOS.",
            )
            .yellow(),
        );
    } else {
        lines.push(Line::from(" Saving these rules does not widen the access.").dim());
    }
    lines.push(
        Line::from(" Enter applies the rules to the draft; they take effect after saving (s).")
            .dim(),
    );
    let area = frame.area();
    let popup = Rect {
        x: area.x + 2,
        y: area.y + 1,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(3),
    };
    frame.render_widget(Clear, popup);
    let scroll = u16::try_from(view.scroll).unwrap_or(u16::MAX);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0))
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" Import rules · {} ", view.path.display())),
            ),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::policy::{Condition, Field, Mode, Op};

    use super::*;

    pub(crate) fn rule(id: &str, folder: &str) -> Rule {
        Rule {
            id: id.into(),
            name: format!("Rule {id}"),
            enabled: true,
            conditions: vec![Condition {
                field: Field::Folder,
                op: Op::Matches,
                values: vec![folder.into()],
                require_verified: false,
                include_subfolders: false,
            }],
        }
    }

    #[test]
    fn export_never_overwrites_and_import_reads_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let rules = vec![rule("rule-1", "Agent"), rule("rule-2", "Work")];
        assert_eq!(export(&path, &rules), Ok(2));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("mode"), "{text}");
        assert!(!text.contains("marks"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let err = export(&path, &rules).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(read(&path), Ok(rules));
    }

    #[test]
    fn import_rejects_mode_and_broken_files() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        // Режим «Можно всё» в файле не передать: поля `mode` в формате нет.
        let all = write("all.json", r#"{"format":1,"mode":"all","rules":[]}"#);
        assert!(read(&all).unwrap_err().contains("unknown field `mode`"));
        let marks = write("marks.json", r#"{"format":1,"rules":[],"marks":[]}"#);
        assert!(read(&marks).unwrap_err().contains("unknown field `marks`"));
        let empty = write("empty.json", r#"{"format":1,"rules":[]}"#);
        assert!(read(&empty).unwrap_err().contains("no rules"));
        let newer = write("newer.json", r#"{"format":99,"rules":[]}"#);
        assert!(read(&newer).unwrap_err().contains("newer"));
        let invalid = write(
            "invalid.json",
            r#"{"format":1,"rules":[{"id":"r","name":"r","conditions":[]}]}"#,
        );
        assert!(read(&invalid).unwrap_err().contains("1 problem(s)"));
        assert!(read(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn add_and_replace_keep_mode_and_marks() {
        let mut draft = Policy {
            mode: Mode::All,
            rules: vec![rule("rule-1", "Agent"), rule("rule-2", "Old")],
            ..Policy::default()
        };
        draft.marks.push(mail_mcp_core::policy::Mark {
            id: "mark-1".into(),
            kind: mail_mcp_core::policy::MarkKind::Message,
            label: "Plan".into(),
            thread_root: None,
            messages: vec![mail_mcp_core::policy::MarkedMessage {
                message_id: "a@example.com".into(),
                folder: "INBOX".into(),
                uid_validity: 1,
                uid: 1,
            }],
            follow_replies: false,
            created: 0,
        });
        let mut view = ImportView {
            profile: "work".into(),
            path: "rules.json".into(),
            rules: vec![rule("rule-1", "Agent"), rule("rule-2", "New")],
            replace: false,
            scroll: 0,
        };
        // Добавить: то же правило не повторяется, занятый id — новый.
        let added = view.candidate(&draft);
        assert_eq!(added.mode, Mode::All);
        assert_eq!(added.marks, draft.marks);
        let ids: Vec<&str> = added.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["rule-1", "rule-2", "rule-3"]);
        assert!(added.validate().is_empty());
        let changes = diff(&draft.rules, &added.rules);
        assert_eq!(
            changes
                .iter()
                .filter(|c| matches!(c, Change::Added(_)))
                .count(),
            1
        );
        // Заменить: правило 2 меняется.
        view.replace = true;
        let replaced = view.candidate(&draft);
        assert_eq!(replaced.marks, draft.marks);
        let changes = diff(&draft.rules, &replaced.rules);
        assert!(matches!(changes[0], Change::Unchanged(_)));
        assert!(matches!(changes[1], Change::Changed { .. }));
        view.rules = vec![rule("rule-9", "Agent")];
        let changes = diff(&draft.rules, &view.candidate(&draft).rules);
        assert!(matches!(changes[0], Change::Added(_)));
        assert!(matches!(changes[1], Change::Removed(_)));
        assert!(matches!(changes[2], Change::Removed(_)));
    }

    #[test]
    fn paths_expand_home() {
        assert_eq!(expand("  "), None);
        assert_eq!(expand("rules.json"), Some(PathBuf::from("rules.json")));
        if let Some(home) = dirs::home_dir() {
            assert_eq!(expand("~/r.json"), Some(home.join("r.json")));
        }
        assert!(default_path("work").ends_with("mail-mcp-rules-work.json"));
    }
}
