//! Вкладка Rules: режим выдачи писем и редактор разрешающих правил.
//!
//! Редактор правит черновик политики; одобренная политика меняется только сохранением
//! (`approved::save_policy`, на macOS расширение — после Touch ID). Три уровня: список
//! правил (с режимом), правило (название и условия), условие (поле, проверка, флаг,
//! значения). Логика И/ИЛИ видна на каждом уровне: правила — через ИЛИ, условия правила —
//! через И, значения условия — через ИЛИ.

use mail_mcp_core::policy::{Condition, Field, Mode, Op, Policy, Rule};
use ratatui::crossterm::event::{KeyCode, KeyEvent};

/// Где находится редактор.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Строка 0 — режим, строки 1.. — правила.
    List { selected: usize },
    /// Строка 0 — название, строки 1..=n — условия, n+1 — «добавить условие».
    Rule { rule: usize, selected: usize },
    /// Строки — [`CondRow`].
    Condition {
        rule: usize,
        condition: usize,
        selected: usize,
    },
}

/// Строка редактора условия.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondRow {
    Field,
    Check,
    /// «Только подтверждённый отправитель» или «вместе с подпапками».
    Flag,
    Value(usize),
    AddValue,
}

/// Что правится в строке ввода.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextTarget {
    RuleName {
        rule: usize,
    },
    /// `value: None` — новое значение.
    Value {
        rule: usize,
        condition: usize,
        value: Option<usize>,
    },
}

/// Что требует подтверждения.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// Переход в «Можно всё».
    AllowAll,
    DeleteRule(usize),
}

/// Что сделать приложению после клавиши.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    None,
    Status(String),
    Edit {
        target: TextTarget,
        label: String,
        initial: String,
    },
    Confirm(Confirm),
    /// Выбрать папку из списка папок ящика.
    PickFolder {
        rule: usize,
        condition: usize,
    },
    Save,
    /// Esc на верхнем уровне: вернуться к списку профилей.
    Back,
}

/// Порядок полей при переключении.
const FIELDS: [Field; 5] = [
    Field::Sender,
    Field::Recipient,
    Field::Folder,
    Field::Subject,
    Field::Text,
];

/// Название поля.
pub fn field_title(field: Field) -> &'static str {
    match field {
        Field::Sender => "Sender",
        Field::Recipient => "Recipient",
        Field::Folder => "Folder",
        Field::Subject => "Subject",
        Field::Text => "Text",
    }
}

/// Что сравнивается: подсказка к полю (для темы — и к проверке: слова или выражение).
pub fn field_hint(field: Field, op: Op) -> &'static str {
    match field {
        Field::Sender => "From address: user@example.com or @example.com (with subdomains)",
        Field::Recipient => "To, Cc, Delivered-To: user@example.com or @example.com",
        Field::Folder => "folder name (Gmail: label), exact",
        Field::Subject if op.is_regex() => {
            "regular expression, case-insensitive ((?-i) turns it off); Re:/Fwd: kept"
        }
        Field::Subject => "whole words, case-insensitive; Re:/Fwd: ignored",
        Field::Text => {
            "whole words in the message text; downloaded only for messages that pass the \
             other conditions"
        }
    }
}

/// Название проверки для поля.
pub fn op_title(field: Field, op: Op) -> &'static str {
    match (field, op) {
        (_, Op::MatchesRegex) => "matches regex",
        (_, Op::NotMatchesRegex) => "does not match regex",
        (Field::Subject | Field::Text, Op::Matches) => "contains",
        (Field::Subject | Field::Text, Op::NotMatches) => "does not contain",
        (_, Op::Matches) => "matches",
        (_, Op::NotMatches) => "does not match",
    }
}

/// Название флага условия; `None` — у поля флага нет.
pub fn flag_title(field: Field) -> Option<&'static str> {
    match field {
        Field::Sender => Some("Verified sender only (DKIM/DMARC)"),
        Field::Folder => Some("Include subfolders"),
        Field::Recipient | Field::Subject | Field::Text => None,
    }
}

/// Включён ли флаг условия.
pub fn flag_value(condition: &Condition) -> bool {
    match condition.field {
        Field::Sender => condition.require_verified,
        Field::Folder => condition.include_subfolders,
        Field::Recipient | Field::Subject | Field::Text => false,
    }
}

/// Условие одной строкой: `Sender matches a@example.com OR @example.org (verified)`.
pub fn condition_summary(condition: &Condition) -> String {
    let values = if condition.values.is_empty() {
        "(no values)".to_owned()
    } else {
        condition
            .values
            .iter()
            .map(|v| format!("\"{v}\""))
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    let mut text = format!(
        "{} {} {values}",
        field_title(condition.field),
        op_title(condition.field, condition.op)
    );
    if flag_value(condition) {
        text.push_str(match condition.field {
            Field::Sender => " [verified]",
            _ => " [+subfolders]",
        });
    }
    text
}

/// Правило одной строкой: условия через AND.
pub fn rule_summary(rule: &Rule) -> String {
    if rule.conditions.is_empty() {
        return "(no conditions: allows nothing)".to_owned();
    }
    rule.conditions
        .iter()
        .map(condition_summary)
        .collect::<Vec<_>>()
        .join("  AND  ")
}

/// Новый идентификатор правила: `rule-N` больше всех существующих (идентификатор попадает
/// в журнал, поэтому номер удалённого правила не переиспользуется в пределах политики).
fn next_rule_id(rules: &[Rule]) -> String {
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

/// Редактор политики профиля.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyEditor {
    /// Одобренная политика.
    pub saved: Policy,
    pub draft: Policy,
    /// Предупреждение загрузки (одобренной политики нет или она не читается).
    pub load_warning: Option<String>,
    pub view: View,
}

impl Default for PolicyEditor {
    fn default() -> Self {
        Self::new(Policy::default(), None)
    }
}

impl PolicyEditor {
    pub fn new(saved: Policy, load_warning: Option<String>) -> Self {
        Self {
            draft: saved.clone(),
            saved,
            load_warning,
            view: View::List { selected: 0 },
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.draft != self.saved
    }

    /// Политика сохранена: черновик становится одобренной политикой.
    pub fn mark_saved(&mut self) {
        self.saved = self.draft.clone();
        self.load_warning = None;
    }

    /// Строки редактора условия.
    pub fn condition_rows(&self, rule: usize, condition: usize) -> Vec<CondRow> {
        let Some(c) = self.condition(rule, condition) else {
            return vec![CondRow::Field];
        };
        let mut rows = vec![CondRow::Field, CondRow::Check];
        if flag_title(c.field).is_some() {
            rows.push(CondRow::Flag);
        }
        rows.extend((0..c.values.len()).map(CondRow::Value));
        rows.push(CondRow::AddValue);
        rows
    }

    pub fn rule(&self, rule: usize) -> Option<&Rule> {
        self.draft.rules.get(rule)
    }

    pub fn condition(&self, rule: usize, condition: usize) -> Option<&Condition> {
        self.draft.rules.get(rule)?.conditions.get(condition)
    }

    fn condition_mut(&mut self, rule: usize, condition: usize) -> Option<&mut Condition> {
        self.draft
            .rules
            .get_mut(rule)?
            .conditions
            .get_mut(condition)
    }

    /// Число строк текущего уровня.
    fn row_count(&self) -> usize {
        match self.view {
            View::List { .. } => 1 + self.draft.rules.len(),
            View::Rule { rule, .. } => self.rule(rule).map_or(0, |r| r.conditions.len()) + 2,
            View::Condition {
                rule, condition, ..
            } => self.condition_rows(rule, condition).len(),
        }
    }

    fn selected_mut(&mut self) -> &mut usize {
        match &mut self.view {
            View::List { selected }
            | View::Rule { selected, .. }
            | View::Condition { selected, .. } => selected,
        }
    }

    /// Держит выбор и индексы в пределах черновика (после удаления и отката).
    pub fn clamp(&mut self) {
        let rules = self.draft.rules.len();
        self.view = match self.view {
            View::Rule { rule, .. } | View::Condition { rule, .. } if rule >= rules => View::List {
                selected: rules.min(rule + 1),
            },
            View::Condition {
                rule, condition, ..
            } if condition >= self.draft.rules[rule].conditions.len() => View::Rule {
                rule,
                selected: condition + 1,
            },
            view => view,
        };
        let max = self.row_count().saturating_sub(1);
        let selected = self.selected_mut();
        *selected = (*selected).min(max);
    }

    fn move_selection(&mut self, delta: isize) {
        let max = self.row_count().saturating_sub(1);
        let selected = self.selected_mut();
        *selected = selected.saturating_add_signed(delta).min(max);
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                return Action::None;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                return Action::None;
            }
            KeyCode::Char('s') => return Action::Save,
            _ => {}
        }
        match self.view {
            View::List { selected } => self.list_key(key, selected),
            View::Rule { rule, selected } => self.rule_key(key, rule, selected),
            View::Condition {
                rule,
                condition,
                selected,
            } => self.condition_key(key, rule, condition, selected),
        }
    }

    fn list_key(&mut self, key: KeyEvent, selected: usize) -> Action {
        let rule = selected
            .checked_sub(1)
            .filter(|r| *r < self.draft.rules.len());
        match (key.code, rule) {
            (KeyCode::Esc | KeyCode::Left, _) => Action::Back,
            (KeyCode::Enter | KeyCode::Char(' '), None) => match self.draft.mode {
                Mode::Rules => Action::Confirm(Confirm::AllowAll),
                Mode::All => {
                    self.draft.mode = Mode::Rules;
                    Action::Status("mode: by rules (save with s)".into())
                }
            },
            (KeyCode::Char('m'), _) => {
                self.view = View::List { selected: 0 };
                self.list_key(KeyEvent::from(KeyCode::Enter), 0)
            }
            (KeyCode::Char('a') | KeyCode::Char('n'), _) => self.add_rule(),
            (KeyCode::Enter | KeyCode::Right, Some(rule)) => {
                self.view = View::Rule { rule, selected: 0 };
                Action::None
            }
            (KeyCode::Char(' '), Some(rule)) => self.toggle_rule(rule),
            (KeyCode::Char('d') | KeyCode::Delete, Some(rule)) => {
                Action::Confirm(Confirm::DeleteRule(rule))
            }
            (KeyCode::Char('u'), _) => self.revert(),
            _ => Action::None,
        }
    }

    fn rule_key(&mut self, key: KeyEvent, rule: usize, selected: usize) -> Action {
        let Some(count) = self.rule(rule).map(|r| r.conditions.len()) else {
            self.clamp();
            return Action::None;
        };
        let condition = selected.checked_sub(1).filter(|c| *c < count);
        match (key.code, selected, condition) {
            (KeyCode::Esc | KeyCode::Left, ..) => {
                self.view = View::List { selected: rule + 1 };
                Action::None
            }
            (KeyCode::Enter, 0, _) => Action::Edit {
                target: TextTarget::RuleName { rule },
                label: "rule name".into(),
                initial: self.rule(rule).map(|r| r.name.clone()).unwrap_or_default(),
            },
            (KeyCode::Enter | KeyCode::Right, _, Some(condition)) => {
                self.view = View::Condition {
                    rule,
                    condition,
                    selected: 0,
                };
                Action::None
            }
            (KeyCode::Enter, ..) | (KeyCode::Char('a'), ..) => self.add_condition(rule),
            (KeyCode::Char(' '), ..) => self.toggle_rule(rule),
            (KeyCode::Char('d') | KeyCode::Delete, _, Some(condition)) => {
                if let Some(r) = self.draft.rules.get_mut(rule) {
                    r.conditions.remove(condition);
                }
                self.clamp();
                Action::Status(format!("condition {} deleted", condition + 1))
            }
            _ => Action::None,
        }
    }

    fn condition_key(
        &mut self,
        key: KeyEvent,
        rule: usize,
        condition: usize,
        selected: usize,
    ) -> Action {
        let rows = self.condition_rows(rule, condition);
        let row = rows.get(selected).copied().unwrap_or(CondRow::Field);
        let is_folder = self
            .condition(rule, condition)
            .is_some_and(|c| c.field == Field::Folder);
        match (key.code, row) {
            (KeyCode::Esc | KeyCode::Left, _) => {
                self.view = View::Rule {
                    rule,
                    selected: condition + 1,
                };
                Action::None
            }
            (KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right, CondRow::Field) => {
                self.cycle_field(rule, condition);
                Action::None
            }
            (KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Right, CondRow::Check) => {
                self.toggle_op(rule, condition);
                Action::None
            }
            (KeyCode::Enter | KeyCode::Char(' '), CondRow::Flag) => {
                self.toggle_flag(rule, condition)
            }
            (KeyCode::Enter, CondRow::Value(value)) => Action::Edit {
                target: TextTarget::Value {
                    rule,
                    condition,
                    value: Some(value),
                },
                label: "value (empty deletes it)".into(),
                initial: self
                    .condition(rule, condition)
                    .and_then(|c| c.values.get(value).cloned())
                    .unwrap_or_default(),
            },
            (KeyCode::Char('l'), _) if is_folder => Action::PickFolder { rule, condition },
            (KeyCode::Enter, CondRow::AddValue) | (KeyCode::Char('a'), _) => Action::Edit {
                target: TextTarget::Value {
                    rule,
                    condition,
                    value: None,
                },
                label: "new value".into(),
                initial: String::new(),
            },
            (KeyCode::Char('d') | KeyCode::Delete, CondRow::Value(value)) => {
                if let Some(c) = self.condition_mut(rule, condition) {
                    c.values.remove(value);
                }
                self.clamp();
                Action::None
            }
            _ => Action::None,
        }
    }

    /// Добавляет правило и открывает его.
    pub fn add_rule(&mut self) -> Action {
        let id = next_rule_id(&self.draft.rules);
        let number = self.draft.rules.len() + 1;
        self.draft.rules.push(Rule {
            id,
            name: format!("Rule {number}"),
            enabled: true,
            conditions: Vec::new(),
        });
        self.view = View::Rule {
            rule: self.draft.rules.len() - 1,
            selected: 1,
        };
        Action::Status("rule added: press a to add a condition".into())
    }

    /// Добавляет условие «отправитель совпадает» и открывает его.
    fn add_condition(&mut self, rule: usize) -> Action {
        let Some(r) = self.draft.rules.get_mut(rule) else {
            return Action::None;
        };
        r.conditions.push(Condition {
            field: Field::Sender,
            op: Op::Matches,
            values: Vec::new(),
            require_verified: false,
            include_subfolders: false,
        });
        self.view = View::Condition {
            rule,
            condition: r.conditions.len() - 1,
            selected: 0,
        };
        Action::Status("condition added: choose the field, then add values (a)".into())
    }

    fn toggle_rule(&mut self, rule: usize) -> Action {
        match self.draft.rules.get_mut(rule) {
            Some(r) => {
                r.enabled = !r.enabled;
                Action::Status(format!(
                    "rule \"{}\" {}",
                    r.name,
                    if r.enabled { "enabled" } else { "disabled" }
                ))
            }
            None => Action::None,
        }
    }

    /// Следующее поле. Флаги сбрасываются: у каждого поля свой флаг. Регулярные выражения
    /// есть только у темы: у другого поля проверка становится словами (с тем же знаком).
    fn cycle_field(&mut self, rule: usize, condition: usize) {
        if let Some(c) = self.condition_mut(rule, condition) {
            let index = FIELDS.iter().position(|f| *f == c.field).unwrap_or(0);
            c.field = FIELDS[(index + 1) % FIELDS.len()];
            c.require_verified = false;
            c.include_subfolders = false;
            if c.field != Field::Subject && c.op.is_regex() {
                c.op = if c.op.is_negative() {
                    Op::NotMatches
                } else {
                    Op::Matches
                };
            }
        }
        self.clamp();
    }

    /// Следующая проверка: «совпадает» ↔ «не совпадает», у темы ещё «совпадает с выражением»
    /// и «не совпадает с выражением». Подтверждение отправителя у «не совпадает» ничего не
    /// значит (ошибка проверки политики), поэтому снимается.
    fn toggle_op(&mut self, rule: usize, condition: usize) {
        if let Some(c) = self.condition_mut(rule, condition) {
            c.op = match (c.op, c.field) {
                (Op::Matches, _) => Op::NotMatches,
                (Op::NotMatches, Field::Subject) => Op::MatchesRegex,
                (Op::MatchesRegex, Field::Subject) => Op::NotMatchesRegex,
                (Op::NotMatches | Op::MatchesRegex | Op::NotMatchesRegex, _) => Op::Matches,
            };
            if c.op != Op::Matches {
                c.require_verified = false;
            }
        }
    }

    fn toggle_flag(&mut self, rule: usize, condition: usize) -> Action {
        let Some(c) = self.condition_mut(rule, condition) else {
            return Action::None;
        };
        match c.field {
            Field::Sender if c.op != Op::Matches => {
                Action::Status("a verified sender applies only to \"matches\" conditions".into())
            }
            Field::Sender => {
                c.require_verified = !c.require_verified;
                Action::None
            }
            Field::Folder => {
                c.include_subfolders = !c.include_subfolders;
                Action::None
            }
            Field::Recipient | Field::Subject | Field::Text => Action::None,
        }
    }

    /// Принимает текст из строки ввода.
    pub fn apply_text(&mut self, target: TextTarget, text: &str) -> Action {
        let text = text.trim();
        match target {
            TextTarget::RuleName { rule } => {
                if text.is_empty() {
                    return Action::Status("the rule name is empty".into());
                }
                if let Some(r) = self.draft.rules.get_mut(rule) {
                    r.name = text.to_owned();
                }
                Action::None
            }
            TextTarget::Value {
                rule,
                condition,
                value,
            } => {
                let Some(c) = self.condition_mut(rule, condition) else {
                    return Action::None;
                };
                match (value, text.is_empty()) {
                    (None, true) => {}
                    (None, false) => c.values.push(text.to_owned()),
                    (Some(i), true) if i < c.values.len() => {
                        c.values.remove(i);
                    }
                    (Some(i), false) if i < c.values.len() => c.values[i] = text.to_owned(),
                    (Some(_), _) => {}
                }
                self.clamp();
                Action::None
            }
        }
    }

    /// Добавляет значение (выбор папки из списка).
    pub fn add_value(&mut self, rule: usize, condition: usize, value: &str) {
        if let Some(c) = self.condition_mut(rule, condition)
            && !c.values.iter().any(|v| v == value)
        {
            c.values.push(value.to_owned());
        }
    }

    pub fn confirm(&mut self, confirm: Confirm) -> String {
        match confirm {
            Confirm::AllowAll => {
                self.draft.mode = Mode::All;
                "mode: allow all (save with s; saving asks for your approval)".into()
            }
            Confirm::DeleteRule(rule) if rule < self.draft.rules.len() => {
                let removed = self.draft.rules.remove(rule);
                self.view = View::List { selected: rule };
                self.clamp();
                format!("rule \"{}\" deleted (save with s)", removed.name)
            }
            Confirm::DeleteRule(_) => String::new(),
        }
    }

    fn revert(&mut self) -> Action {
        if !self.is_dirty() {
            return Action::Status("no unsaved changes".into());
        }
        self.draft = self.saved.clone();
        self.clamp();
        Action::Status("changes reverted".into())
    }

    /// Проверка перед сохранением: черновик без ошибок и отличается от одобренного.
    pub fn ready_to_save(&self) -> Result<Policy, String> {
        let problems = self.draft.validate();
        if !problems.is_empty() {
            return Err(format!(
                "not saved: fix {} problem(s) shown below first",
                problems.len()
            ));
        }
        if !self.is_dirty() {
            return Err("nothing to save".into());
        }
        Ok(self.draft.clone())
    }
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::policy::{PolicyWarning, ProblemKind};
    use ratatui::crossterm::event::KeyModifiers;

    use super::*;

    fn press(editor: &mut PolicyEditor, code: KeyCode) -> Action {
        editor.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn char(editor: &mut PolicyEditor, c: char) -> Action {
        press(editor, KeyCode::Char(c))
    }

    /// Правило «отправитель @example.com с подписью И папка INBOX».
    fn build_rule(editor: &mut PolicyEditor) {
        char(editor, 'a'); // правило
        char(editor, 'a'); // условие: отправитель
        let action = char(editor, 'a');
        let Action::Edit { target, .. } = action else {
            panic!("{action:?}");
        };
        editor.apply_text(target, " @example.com ");
        // Строки условия: поле, проверка, флаг, значение, «добавить».
        press(editor, KeyCode::Down);
        press(editor, KeyCode::Down);
        assert_eq!(press(editor, KeyCode::Enter), Action::None); // verified
        press(editor, KeyCode::Esc);
        char(editor, 'a'); // второе условие
        press(editor, KeyCode::Enter); // Sender -> Recipient
        press(editor, KeyCode::Enter); // -> Folder
        let Action::Edit { target, .. } = char(editor, 'a') else {
            panic!();
        };
        editor.apply_text(target, "INBOX");
        press(editor, KeyCode::Esc);
        press(editor, KeyCode::Esc);
    }

    #[test]
    fn builds_a_rule_with_two_conditions() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        assert_eq!(editor.view, View::List { selected: 1 });
        let rule = &editor.draft.rules[0];
        assert_eq!(rule.id, "rule-1");
        assert_eq!(rule.conditions.len(), 2);
        assert_eq!(rule.conditions[0].values, ["@example.com"]);
        assert!(rule.conditions[0].require_verified);
        assert_eq!(rule.conditions[1].field, Field::Folder);
        assert!(editor.draft.validate().is_empty());
        assert!(editor.draft.warnings().is_empty());
        assert_eq!(
            rule_summary(rule),
            "Sender matches \"@example.com\" [verified]  AND  Folder matches \"INBOX\""
        );
        assert!(editor.is_dirty());
        assert_eq!(editor.ready_to_save(), Ok(editor.draft.clone()));
        editor.mark_saved();
        assert_eq!(editor.ready_to_save(), Err("nothing to save".into()));
    }

    #[test]
    fn empty_rule_cannot_be_saved() {
        let mut editor = PolicyEditor::default();
        char(&mut editor, 'a');
        let problems = editor.draft.validate();
        assert_eq!(problems[0].kind, ProblemKind::EmptyRule);
        assert!(editor.ready_to_save().is_err());
    }

    #[test]
    fn sender_only_rule_warns() {
        let mut editor = PolicyEditor::default();
        char(&mut editor, 'a');
        char(&mut editor, 'a');
        let Action::Edit { target, .. } = char(&mut editor, 'a') else {
            panic!();
        };
        editor.apply_text(target, "boss@example.com");
        assert!(matches!(
            editor.draft.warnings()[..],
            [PolicyWarning::Rule { rule: 0, .. }]
        ));
    }

    #[test]
    fn allow_all_needs_confirmation() {
        let mut editor = PolicyEditor::default();
        assert_eq!(
            press(&mut editor, KeyCode::Enter),
            Action::Confirm(Confirm::AllowAll)
        );
        assert_eq!(editor.draft.mode, Mode::Rules);
        editor.confirm(Confirm::AllowAll);
        assert_eq!(editor.draft.mode, Mode::All);
        assert_eq!(editor.draft.warnings(), [PolicyWarning::AllMode]);
        // Обратно — без подтверждения.
        assert!(matches!(
            press(&mut editor, KeyCode::Enter),
            Action::Status(_)
        ));
        assert_eq!(editor.draft.mode, Mode::Rules);
        assert!(!editor.is_dirty());
    }

    #[test]
    fn changing_field_or_check_drops_flags() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        editor.view = View::Condition {
            rule: 0,
            condition: 0,
            selected: 1,
        };
        press(&mut editor, KeyCode::Enter); // matches -> does not match
        let c = &editor.draft.rules[0].conditions[0];
        assert_eq!(c.op, Op::NotMatches);
        assert!(!c.require_verified);
        press(&mut editor, KeyCode::Down); // флаг
        assert!(matches!(
            press(&mut editor, KeyCode::Enter),
            Action::Status(_)
        ));
        assert!(!editor.draft.rules[0].conditions[0].require_verified);
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 2,
        };
        press(&mut editor, KeyCode::Enter); // подпапки
        assert!(editor.draft.rules[0].conditions[1].include_subfolders);
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        press(&mut editor, KeyCode::Enter); // Folder -> Subject
        let c = &editor.draft.rules[0].conditions[1];
        assert_eq!(c.field, Field::Subject);
        assert!(!c.include_subfolders);
        assert_eq!(
            editor.condition_rows(0, 1),
            [
                CondRow::Field,
                CondRow::Check,
                CondRow::Value(0),
                CondRow::AddValue
            ]
        );
    }

    #[test]
    fn values_are_edited_and_deleted() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        let target = TextTarget::Value {
            rule: 0,
            condition: 0,
            value: None,
        };
        editor.apply_text(target, "@example.org");
        editor.apply_text(target, "   ");
        assert_eq!(
            editor.draft.rules[0].conditions[0].values,
            ["@example.com", "@example.org"]
        );
        assert!(condition_summary(&editor.draft.rules[0].conditions[0]).contains(" OR "));
        editor.apply_text(
            TextTarget::Value {
                rule: 0,
                condition: 0,
                value: Some(0),
            },
            "",
        );
        assert_eq!(editor.draft.rules[0].conditions[0].values, ["@example.org"]);
        editor.view = View::Condition {
            rule: 0,
            condition: 0,
            selected: 3,
        };
        char(&mut editor, 'd');
        assert!(editor.draft.rules[0].conditions[0].values.is_empty());
        assert_eq!(
            editor.view,
            View::Condition {
                rule: 0,
                condition: 0,
                selected: 3
            }
        );
        assert_eq!(editor.condition_rows(0, 0)[3], CondRow::AddValue);
    }

    #[test]
    fn deleting_and_toggling_rules() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        char(&mut editor, 'a');
        press(&mut editor, KeyCode::Esc);
        assert_eq!(editor.draft.rules[1].id, "rule-2");
        assert_eq!(editor.view, View::List { selected: 2 });
        char(&mut editor, ' ');
        assert!(!editor.draft.rules[1].enabled);
        assert_eq!(
            char(&mut editor, 'd'),
            Action::Confirm(Confirm::DeleteRule(1))
        );
        editor.confirm(Confirm::DeleteRule(1));
        assert_eq!(editor.draft.rules.len(), 1);
        assert_eq!(editor.view, View::List { selected: 1 });
        // Новый номер не повторяет удалённый, пока в политике есть больший.
        editor.draft.rules[0].id = "rule-7".into();
        char(&mut editor, 'a');
        assert_eq!(editor.draft.rules[1].id, "rule-8");
    }

    #[test]
    fn revert_restores_saved_policy_and_clamps_view() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 3,
        };
        press(&mut editor, KeyCode::Esc);
        press(&mut editor, KeyCode::Esc);
        assert!(matches!(char(&mut editor, 'u'), Action::Status(_)));
        assert!(editor.draft.rules.is_empty());
        assert_eq!(editor.view, View::List { selected: 0 });
    }

    #[test]
    fn folder_picker_only_for_folder_conditions() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        editor.view = View::Condition {
            rule: 0,
            condition: 0,
            selected: 0,
        };
        assert_eq!(char(&mut editor, 'l'), Action::None);
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        assert_eq!(
            char(&mut editor, 'l'),
            Action::PickFolder {
                rule: 0,
                condition: 1
            }
        );
        editor.add_value(0, 1, "Work/Reports");
        editor.add_value(0, 1, "Work/Reports");
        assert_eq!(
            editor.draft.rules[0].conditions[1].values,
            ["INBOX", "Work/Reports"]
        );
    }

    #[test]
    fn subject_checks_include_regex_and_fields_include_text() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        // Условие 2 — папка; переключаем на тему.
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        press(&mut editor, KeyCode::Enter); // Folder -> Subject
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 1,
        };
        let mut titles = Vec::new();
        for _ in 0..4 {
            press(&mut editor, KeyCode::Enter);
            let c = &editor.draft.rules[0].conditions[1];
            titles.push(op_title(c.field, c.op));
        }
        assert_eq!(
            titles,
            [
                "does not contain",
                "matches regex",
                "does not match regex",
                "contains"
            ]
        );
        press(&mut editor, KeyCode::Enter);
        press(&mut editor, KeyCode::Enter);
        press(&mut editor, KeyCode::Enter); // does not match regex
        assert_eq!(editor.draft.rules[0].conditions[1].op, Op::NotMatchesRegex);
        assert!(field_hint(Field::Subject, Op::NotMatchesRegex).contains("regular expression"));
        // Другое поле: выражение становится словами с тем же знаком.
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        press(&mut editor, KeyCode::Enter); // Subject -> Text
        let c = &editor.draft.rules[0].conditions[1];
        assert_eq!((c.field, c.op), (Field::Text, Op::NotMatches));
        assert_eq!(op_title(c.field, c.op), "does not contain");
        assert_eq!(
            editor.condition_rows(0, 1),
            [
                CondRow::Field,
                CondRow::Check,
                CondRow::Value(0),
                CondRow::AddValue
            ]
        );
        // У текста проверки только две.
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 1,
        };
        press(&mut editor, KeyCode::Enter);
        assert_eq!(editor.draft.rules[0].conditions[1].op, Op::Matches);
        press(&mut editor, KeyCode::Enter);
        assert_eq!(editor.draft.rules[0].conditions[1].op, Op::NotMatches);
        editor.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        press(&mut editor, KeyCode::Enter); // Text -> Sender
        assert_eq!(editor.draft.rules[0].conditions[1].field, Field::Sender);
    }

    #[test]
    fn invalid_regex_blocks_saving() {
        let mut editor = PolicyEditor::default();
        build_rule(&mut editor);
        editor.draft.rules[0].conditions.push(Condition {
            field: Field::Subject,
            op: Op::MatchesRegex,
            values: vec!["(unclosed".into()],
            require_verified: false,
            include_subfolders: false,
        });
        assert_eq!(editor.draft.validate()[0].kind, ProblemKind::InvalidRegex);
        assert!(editor.ready_to_save().is_err());
        editor.draft.rules[0].conditions[2].values[0] = "^invoice \\d+$".into();
        assert!(editor.ready_to_save().is_ok());
        assert_eq!(
            condition_summary(&editor.draft.rules[0].conditions[2]),
            "Subject matches regex \"^invoice \\d+$\""
        );
    }
}
