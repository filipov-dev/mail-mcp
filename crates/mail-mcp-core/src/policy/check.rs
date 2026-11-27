//! Проверка политики для редактора (TUI): ошибки заполнения и предупреждения о правилах,
//! которые может выполнить кто угодно, кто напишет письмо.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::matching::{AddressPattern, folder_key, phrase_words};
use super::{Condition, Field, Mode, Op, POLICY_FORMAT, Policy, Rule};

/// Наибольшая длина одного значения условия, в символах.
pub const MAX_VALUE_CHARS: usize = 320;

/// Ошибка заполнения политики. Индексы — с нуля, по порядку в политике.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyProblem {
    /// Номер правила (`None` — проблема политики целиком).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<usize>,
    /// Идентификатор правила, если правило есть.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Номер условия в правиле.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<usize>,
    /// Номер значения в условии.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<usize>,
    pub kind: ProblemKind,
}

/// Вид ошибки заполнения.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemKind {
    /// Формат политики новее, чем понимает эта версия.
    UnsupportedFormat,
    /// Пустой идентификатор правила.
    EmptyRuleId,
    /// Идентификатор уже есть у другого правила.
    DuplicateRuleId,
    /// Правило без условий ничего не разрешает.
    EmptyRule,
    /// У условия нет ни одного значения (условие ничего не разрешает).
    EmptyValues,
    /// Пустое значение.
    BlankValue,
    /// Значение не годится для поля (не адрес и не домен; в теме нет ни одного слова).
    InvalidValue,
    /// Значение длиннее [`MAX_VALUE_CHARS`].
    ValueTooLong,
    /// `require_verified` задан не у отправителя.
    RequireVerifiedNotSender,
    /// `require_verified` у проверки «не совпадает» ничего не меняет.
    RequireVerifiedWithNotMatches,
    /// `include_subfolders` задан не у папки.
    IncludeSubfoldersNotFolder,
}

impl fmt::Display for ProblemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedFormat => "the policy format is newer than this version supports",
            Self::EmptyRuleId => "the rule has no id",
            Self::DuplicateRuleId => "another rule has the same id",
            Self::EmptyRule => "the rule has no conditions and allows nothing",
            Self::EmptyValues => "the condition has no values and allows nothing",
            Self::BlankValue => "the value is empty",
            Self::InvalidValue => "the value is not valid for this field",
            Self::ValueTooLong => "the value is too long",
            Self::RequireVerifiedNotSender => {
                "only a sender condition can require a verified sender"
            }
            Self::RequireVerifiedWithNotMatches => {
                "a verified sender has no effect on a \"does not match\" condition"
            }
            Self::IncludeSubfoldersNotFolder => "only a folder condition can include subfolders",
        })
    }
}

impl fmt::Display for PolicyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(rule) = self.rule {
            write!(f, "rule {}", rule + 1)?;
            if let Some(id) = self.rule_id.as_deref().filter(|id| !id.is_empty()) {
                write!(f, " ({id})")?;
            }
            if let Some(condition) = self.condition {
                write!(f, ", condition {}", condition + 1)?;
            }
            if let Some(value) = self.value {
                write!(f, ", value {}", value + 1)?;
            }
            f.write_str(": ")?;
        }
        write!(f, "{}", self.kind)
    }
}

/// Предупреждение о правиле.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleWarning {
    /// Правило опирается только на поля, которые задаёт отправитель письма (адрес
    /// отправителя без подтверждения, получатели, тема): такое письмо может прислать кто
    /// угодно. Надёжные условия — папка или подтверждённый отправитель.
    SenderControlledOnly,
}

impl fmt::Display for RuleWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SenderControlledOnly => {
                "the rule relies only on fields that anyone writing the message can set; \
                 add a folder or a verified sender condition"
            }
        })
    }
}

/// Предупреждение о политике.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PolicyWarning {
    /// Режим «Можно всё»: агенту доступны все письма.
    AllMode,
    /// Предупреждение о правиле.
    Rule {
        rule: usize,
        rule_id: String,
        warning: RuleWarning,
    },
}

impl fmt::Display for PolicyWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllMode => f.write_str("every message is available to the agent"),
            Self::Rule {
                rule,
                rule_id,
                warning,
            } => write!(f, "rule {} ({rule_id}): {warning}", rule + 1),
        }
    }
}

impl Policy {
    /// Ошибки заполнения: пустые значения и правила, неподходящие флаги, слишком длинные
    /// значения, повторы идентификаторов. Пустой список — политика заполнена правильно.
    pub fn validate(&self) -> Vec<PolicyProblem> {
        let mut problems = Vec::new();
        if self.format > POLICY_FORMAT {
            problems.push(PolicyProblem {
                rule: None,
                rule_id: None,
                condition: None,
                value: None,
                kind: ProblemKind::UnsupportedFormat,
            });
        }
        let mut ids = HashSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let problem = |condition, value, kind| PolicyProblem {
                rule: Some(index),
                rule_id: Some(rule.id.clone()),
                condition,
                value,
                kind,
            };
            if rule.id.trim().is_empty() {
                problems.push(problem(None, None, ProblemKind::EmptyRuleId));
            } else if !ids.insert(rule.id.as_str()) {
                problems.push(problem(None, None, ProblemKind::DuplicateRuleId));
            }
            if rule.conditions.is_empty() {
                problems.push(problem(None, None, ProblemKind::EmptyRule));
            }
            for (c, condition) in rule.conditions.iter().enumerate() {
                for (kind, value) in condition_problems(condition) {
                    problems.push(problem(Some(c), value, kind));
                }
            }
        }
        problems
    }

    /// Предупреждения: режим «Можно всё» и правила, которые может выполнить любой
    /// отправитель ([`Rule::warnings`]). Учитываются и выключенные правила.
    pub fn warnings(&self) -> Vec<PolicyWarning> {
        let mut warnings = Vec::new();
        if self.mode == Mode::All {
            warnings.push(PolicyWarning::AllMode);
        }
        for (index, rule) in self.rules.iter().enumerate() {
            for warning in rule.warnings() {
                warnings.push(PolicyWarning::Rule {
                    rule: index,
                    rule_id: rule.id.clone(),
                    warning,
                });
            }
        }
        warnings
    }
}

impl Rule {
    /// Предупреждения о правиле: [`RuleWarning::SenderControlledOnly`], если в правиле нет
    /// условия «папка совпадает» или «отправитель совпадает и подтверждён». Правило без
    /// условий — ошибка ([`Policy::validate`]), а не предупреждение.
    pub fn warnings(&self) -> Vec<RuleWarning> {
        if self.conditions.is_empty() {
            return Vec::new();
        }
        let anchored = self.conditions.iter().any(|c| {
            c.op == Op::Matches
                && match c.field {
                    Field::Folder => true,
                    Field::Sender => c.require_verified,
                    Field::Recipient | Field::Subject => false,
                }
        });
        if anchored {
            Vec::new()
        } else {
            vec![RuleWarning::SenderControlledOnly]
        }
    }
}

/// Ошибки одного условия: вид и номер значения.
fn condition_problems(condition: &Condition) -> Vec<(ProblemKind, Option<usize>)> {
    let mut problems = Vec::new();
    if condition.require_verified {
        if condition.field != Field::Sender {
            problems.push((ProblemKind::RequireVerifiedNotSender, None));
        } else if condition.op == Op::NotMatches {
            problems.push((ProblemKind::RequireVerifiedWithNotMatches, None));
        }
    }
    if condition.include_subfolders && condition.field != Field::Folder {
        problems.push((ProblemKind::IncludeSubfoldersNotFolder, None));
    }
    let all_blank = condition.values.iter().all(|v| v.trim().is_empty());
    if all_blank {
        problems.push((ProblemKind::EmptyValues, None));
    }
    for (index, value) in condition.values.iter().enumerate() {
        let kind = if value.trim().is_empty() {
            if all_blank {
                // Уже сказано: у условия нет значений.
                continue;
            }
            ProblemKind::BlankValue
        } else if value.chars().count() > MAX_VALUE_CHARS {
            ProblemKind::ValueTooLong
        } else if !value_is_valid(condition.field, value) {
            ProblemKind::InvalidValue
        } else {
            continue;
        };
        problems.push((kind, Some(index)));
    }
    problems
}

fn value_is_valid(field: Field, value: &str) -> bool {
    match field {
        Field::Sender | Field::Recipient => AddressPattern::parse(value).is_some(),
        Field::Folder => folder_key(value).is_some(),
        Field::Subject => !phrase_words(value).is_empty(),
    }
}
