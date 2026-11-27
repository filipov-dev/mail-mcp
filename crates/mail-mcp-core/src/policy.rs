//! Политика выдачи писем агенту: режим и разрешающие правила.
//!
//! - [`Mode::Rules`] (по умолчанию): по умолчанию скрыто всё; письмо разрешено, если подходит
//!   хотя бы под одно включённое правило. Условия правила — через И, значения условия —
//!   через ИЛИ. Порядок правил на решение не влияет.
//! - [`Mode::All`]: разрешены все письма подключённых папок.
//!
//! Разрешённое письмо отдаётся целиком: встроенных запретов и вырезания секретов нет.
//! Решение принимается только по заголовкам и папке, до скачивания текста письма.

use mail_api::message::MessageHeaders;
use serde::{Deserialize, Serialize};

mod check;
mod matching;
mod widen;

pub use check::{MAX_VALUE_CHARS, PolicyProblem, PolicyWarning, ProblemKind, RuleWarning};

/// Текущая версия формата политики.
pub const POLICY_FORMAT: u32 = 1;

/// Режим выдачи писем.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// По правилам; без правил скрыто всё.
    #[default]
    Rules,
    /// Можно всё.
    All,
}

/// Политика профиля. `Policy::default()` — минимальная: «По правилам» без правил.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default = "policy_format")]
    pub format: u32,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            format: POLICY_FORMAT,
            mode: Mode::Rules,
            rules: Vec::new(),
        }
    }
}

fn policy_format() -> u32 {
    POLICY_FORMAT
}

/// Разрешающее правило: письмо подходит, если выполнены все условия.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Постоянный идентификатор (для журнала и сравнения политик).
    pub id: String,
    pub name: String,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// Условия через И. Правило без условий не разрешает ничего.
    pub conditions: Vec<Condition>,
}

fn enabled_default() -> bool {
    true
}

/// Поле письма в условии.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// Отправитель (From): адрес или домен `@example.com` (вместе с поддоменами).
    Sender,
    /// Получатель: To, Cc и `Delivered-To`; адрес или домен.
    Recipient,
    /// Папка (или метка Gmail); с `include_subfolders` — вместе с вложенными.
    Folder,
    /// Тема: целое слово.
    Subject,
}

/// Проверка условия.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Совпадает хотя бы с одним значением (для темы — содержит хотя бы одно слово).
    Matches,
    /// Не совпадает ни с одним значением (для темы — не содержит ни одного слова).
    NotMatches,
}

/// Условие правила.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: Field,
    pub op: Op,
    /// Значения через ИЛИ.
    pub values: Vec<String>,
    /// Только для [`Field::Sender`]: отправитель должен быть подтверждён подписью
    /// (DKIM/DMARC своего провайдера).
    #[serde(default)]
    pub require_verified: bool,
    /// Только для [`Field::Folder`]: вместе с вложенными папками.
    #[serde(default)]
    pub include_subfolders: bool,
}

/// Письмо, о котором принимается решение.
#[derive(Debug, Clone, Copy)]
pub struct MessageContext<'a> {
    pub headers: &'a MessageHeaders,
    /// Разделитель уровней папок ящика (для `include_subfolders`).
    pub delimiter: Option<&'a str>,
    /// Подтверждён ли отправитель подписью ([`mail_api::authres`]).
    pub sender_verified: bool,
}

/// Почему письмо разрешено или скрыто.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reason {
    /// Режим «Можно всё».
    AllMode,
    /// Сработало правило (первое подошедшее по порядку списка).
    Rule { id: String, name: String },
    /// Ни одно правило не подошло.
    NoRule,
}

/// Решение о письме.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: Reason,
}

/// Решение о письме по политике.
///
/// «Можно всё» разрешает любое письмо. «По правилам» разрешает письмо, если подходит хотя бы
/// одно включённое правило ([`Rule::matches`]); в причине — первое подошедшее по порядку
/// списка (порядок на само решение не влияет).
pub fn evaluate(policy: &Policy, message: &MessageContext<'_>) -> Decision {
    if policy.mode == Mode::All {
        return Decision {
            allowed: true,
            reason: Reason::AllMode,
        };
    }
    match policy.rules.iter().find(|rule| rule.matches(message)) {
        Some(rule) => Decision {
            allowed: true,
            reason: Reason::Rule {
                id: rule.id.clone(),
                name: rule.name.clone(),
            },
        },
        None => Decision {
            allowed: false,
            reason: Reason::NoRule,
        },
    }
}

/// Расширяет ли `new` доступ по сравнению с `old` (тогда сохранение требует одобрения
/// владельца). При сомнении — `true`.
///
/// Проверка консервативная и синтаксическая:
/// - переход в «Можно всё» — расширение; из «Можно всё» в любой режим — нет;
/// - в режиме «По правилам» `new` не расширяет доступ, если каждое действующее правило `new`
///   (включённое, с условиями, у всех условий есть годные значения) не шире какого-то
///   действующего правила `old`: каждое условие правила `old` встречается в правиле `new` в
///   той же или более строгой форме (подробно — в [`Condition::narrower_or_equal`]); лишние
///   условия в `new` только сужают правило.
///
/// Удаление и выключение правил расширением не считаются.
pub fn widens(old: &Policy, new: &Policy) -> bool {
    match (old.mode, new.mode) {
        (Mode::All, _) => false,
        (_, Mode::All) => true,
        (Mode::Rules, Mode::Rules) => {
            new.rules
                .iter()
                .filter(|rule| rule.is_effective())
                .any(|candidate| {
                    !old.rules
                        .iter()
                        .filter(|rule| rule.is_effective())
                        .any(|existing| candidate.narrower_or_equal(existing))
                })
        }
    }
}

impl Rule {
    /// Подходит ли письмо под правило: правило включено, у него есть условия и выполнены
    /// все условия.
    pub fn matches(&self, message: &MessageContext<'_>) -> bool {
        self.enabled
            && !self.conditions.is_empty()
            && self.conditions.iter().all(|c| c.holds(message))
    }

    /// Может ли правило разрешить хоть одно письмо: включено, есть условия и у каждого
    /// условия есть хотя бы одно годное значение.
    pub fn is_effective(&self) -> bool {
        self.enabled
            && !self.conditions.is_empty()
            && self
                .conditions
                .iter()
                .all(|c| !matching::Compiled::new(c).is_empty())
    }

    /// Правило `self` разрешает только письма, которые разрешает и `other` (без учёта
    /// `enabled`): каждое условие `other` есть в `self` в той же или более строгой форме.
    /// `false`, если это нельзя показать синтаксически.
    pub fn narrower_or_equal(&self, other: &Rule) -> bool {
        !self.conditions.is_empty()
            && !other.conditions.is_empty()
            && other.conditions.iter().all(|wide| {
                self.conditions
                    .iter()
                    .any(|narrow| narrow.narrower_or_equal(wide))
            })
    }
}

impl Condition {
    /// Выполнено ли условие для письма.
    ///
    /// Условие без годных значений не выполняется никогда, в том числе с
    /// [`Op::NotMatches`]: незаполненное условие ничего не разрешает.
    ///
    /// - Отправитель: с [`Op::Matches`] — у письма есть `From`, каждый адрес `From` подходит
    ///   хотя бы под одно значение, а с `require_verified` ещё и отправитель подтверждён
    ///   подписью; с [`Op::NotMatches`] — ни один адрес `From` не подходит ни под одно
    ///   значение (подтверждение не учитывается) и `From` не пуст.
    /// - Получатель: любой адрес из To, Cc и `Delivered-To`; [`Op::NotMatches`] при пустом
    ///   списке адресов не выполняется.
    /// - Папка: папка письма или любая его метка Gmail.
    /// - Тема: фраза целыми словами подряд.
    pub fn holds(&self, message: &MessageContext<'_>) -> bool {
        let compiled = matching::Compiled::new(self);
        if compiled.is_empty() {
            return false;
        }
        let fields = &message.headers.fields;
        match (self.op, &compiled) {
            (Op::Matches, matching::Compiled::Address(patterns)) if self.field == Field::Sender => {
                (!self.require_verified || message.sender_verified)
                    && !fields.from.is_empty()
                    && fields
                        .from
                        .iter()
                        .all(|a| patterns.iter().any(|p| p.matches(&a.address)))
            }
            (Op::NotMatches, matching::Compiled::Address(_))
                if self.addresses(message).next().is_none() =>
            {
                // Адресов нет (заголовок не разобрался или пуст): «не совпадает» не
                // доказано, условие не выполняется — иначе битое письмо проходило бы.
                false
            }
            (op, compiled) => {
                let found = self.any_value_matches(compiled, message);
                match op {
                    Op::Matches => found,
                    Op::NotMatches => !found,
                }
            }
        }
    }

    /// Адреса письма, которые проверяет условие: `From` для отправителя; To, Cc и
    /// `Delivered-To` для получателя.
    fn addresses<'m>(
        &self,
        message: &'m MessageContext<'_>,
    ) -> Box<dyn Iterator<Item = &'m str> + 'm> {
        let fields = &message.headers.fields;
        match self.field {
            Field::Sender => Box::new(fields.from.iter().map(|a| a.address.as_str())),
            _ => Box::new(
                fields
                    .to
                    .iter()
                    .chain(&fields.cc)
                    .map(|a| a.address.as_str())
                    .chain(fields.delivered_to.iter().map(String::as_str)),
            ),
        }
    }

    /// Совпадает ли хотя бы одно значение хотя бы с одним из проверяемых полей письма.
    fn any_value_matches(
        &self,
        compiled: &matching::Compiled,
        message: &MessageContext<'_>,
    ) -> bool {
        let headers = message.headers;
        let fields = &headers.fields;
        match compiled {
            matching::Compiled::Address(patterns) => self
                .addresses(message)
                .any(|address| patterns.iter().any(|p| p.matches(address))),
            matching::Compiled::Folder(values) => {
                let mut names = std::iter::once(headers.id.folder.as_str())
                    .chain(headers.labels.iter().map(|l| matching::label_as_folder(l)));
                names.any(|name| {
                    values.iter().any(|value| {
                        matching::folder_matches(
                            name,
                            value,
                            self.include_subfolders,
                            message.delimiter,
                        )
                    })
                })
            }
            matching::Compiled::Subject(phrases) => {
                let words = matching::subject_words(fields.subject.as_deref().unwrap_or(""));
                phrases
                    .iter()
                    .any(|phrase| matching::contains_phrase(&words, phrase))
            }
        }
    }

    /// Условие `self` выполняется только для писем, для которых выполняется и `other`.
    /// Синтаксическая проверка, при сомнении — `false`:
    /// - то же поле и та же проверка, у обоих есть годные значения;
    /// - [`Op::Matches`]: каждое значение `self` покрыто значением `other` (адрес — тот же
    ///   адрес или адрес в домене `other`; домен — тот же домен или поддомен; папка — то же
    ///   имя; тема — фраза `self` содержит фразу `other` целыми словами); у отправителя
    ///   `require_verified` не снят, у папки `include_subfolders` не добавлен;
    /// - [`Op::NotMatches`]: наоборот, каждое значение `other` покрыто значением `self`
    ///   (исключений не меньше); у папки `include_subfolders` не снят.
    pub fn narrower_or_equal(&self, other: &Condition) -> bool {
        if self.field != other.field || self.op != other.op {
            return false;
        }
        let narrow = matching::Compiled::new(self);
        let wide = matching::Compiled::new(other);
        if narrow.is_empty() || wide.is_empty() {
            return false;
        }
        let flags = match (self.field, self.op) {
            (Field::Sender, Op::Matches) => self.require_verified || !other.require_verified,
            (Field::Folder, Op::Matches) => !self.include_subfolders || other.include_subfolders,
            (Field::Folder, Op::NotMatches) => self.include_subfolders || !other.include_subfolders,
            _ => true,
        };
        flags
            && match self.op {
                Op::Matches => widen::values_covered(&narrow, &wide),
                Op::NotMatches => widen::values_covered(&wide, &narrow),
            }
    }
}
