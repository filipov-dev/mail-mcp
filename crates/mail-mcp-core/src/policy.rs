//! Политика выдачи писем агенту: режим и разрешающие правила.
//!
//! - [`Mode::Rules`] (по умолчанию): по умолчанию скрыто всё; письмо разрешено, если подходит
//!   хотя бы под одно включённое правило. Условия правила — через И, значения условия —
//!   через ИЛИ. Порядок правил на решение не влияет.
//! - [`Mode::All`]: разрешены все письма подключённых папок.
//!
//! Разрешённое письмо отдаётся целиком: встроенных запретов и вырезания секретов нет.
//! Решение принимается по заголовкам и папке, до скачивания текста письма ([`evaluate`]).
//! Исключение — правила с условием на текст письма ([`Field::Text`]): текст нужен, только
//! если письмо не разрешено по заголовкам, а у такого правила выполнены все остальные
//! условия ([`needs_text`]); тогда решение — [`evaluate_with_text`].

use std::fmt;

use mail_api::message::MessageHeaders;
use serde::{Deserialize, Serialize};

mod check;
pub mod marks;
mod matching;
pub mod prefilter;
mod widen;

pub use check::{
    MAX_VALUE_CHARS, PolicyProblem, PolicyWarning, ProblemKind, RuleWarning, regex_error,
};
pub use marks::{Mark, MarkKind, MarkProblem, MarkWarning, MarkedMessage};

/// Текущая версия формата политики.
///
/// Новые поля и проверки условий (текст письма, регулярные выражения) формат не меняют:
/// это новые варианты [`Field`] и [`Op`]. Старая версия программы не разбирает политику с
/// незнакомым вариантом и действует по минимальной политике (агенту не видно ничего), а
/// не понимает новое условие по-своему. Поднимать формат нужно для изменений, которые
/// старая версия прочитала бы без ошибки, но иначе: новое поле условия или правила, смена
/// смысла существующего значения.
pub const POLICY_FORMAT: u32 = 1;

/// Сколько символов текста письма проверяется условием [`Field::Text`].
pub const TEXT_CHECK_CHARS: usize = 1_000_000;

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
    /// Ручные отметки писем и цепочек ([`marks`]): разрешают письма и без правила.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<Mark>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            format: POLICY_FORMAT,
            mode: Mode::Rules,
            rules: Vec::new(),
            marks: Vec::new(),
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
    /// Тема: целое слово (или регулярное выражение — [`Op::MatchesRegex`]).
    Subject,
    /// Текст письма: целое слово. Текст скачивается только для писем, у которых выполнены
    /// все остальные условия правила ([`needs_text`]).
    Text,
}

/// Проверка условия.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Совпадает хотя бы с одним значением (для темы и текста — содержит хотя бы одно слово).
    Matches,
    /// Не совпадает ни с одним значением (для темы и текста — не содержит ни одного слова).
    NotMatches,
    /// Только для темы: совпадает хотя бы с одним регулярным выражением.
    MatchesRegex,
    /// Только для темы: не совпадает ни с одним регулярным выражением.
    NotMatchesRegex,
}

impl Op {
    /// Проверка-исключение: «не совпадает», «не содержит».
    pub fn is_negative(self) -> bool {
        matches!(self, Self::NotMatches | Self::NotMatchesRegex)
    }

    /// Значения — регулярные выражения.
    pub fn is_regex(self) -> bool {
        matches!(self, Self::MatchesRegex | Self::NotMatchesRegex)
    }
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

/// Текст письма для условий [`Field::Text`]: слова после той же нормализации, что у темы.
/// Сам текст не хранится; `Debug` не показывает слова (текст не должен попасть в логи).
#[derive(Clone, Default)]
pub struct MessageText {
    words: Vec<String>,
    /// Текст прочитан целиком: письмо не обрезано по размеру и разобралось, текст не
    /// обрезан по [`TEXT_CHECK_CHARS`]. Без этого «не содержит» не доказано.
    complete: bool,
}

impl MessageText {
    /// Текст `text`; `complete` — текст письма полный (см. [`MessageText`]).
    pub fn new(text: &str, complete: bool) -> Self {
        Self {
            words: matching::phrase_words(text),
            complete,
        }
    }

    /// Текст из письма целиком (`truncated` — письмо обрезано по размеру при скачивании).
    /// Письмо, которое не разобралось, — пустой неполный текст: «содержит» и «не содержит»
    /// для него не выполняются.
    pub fn from_message(raw: &[u8], truncated: bool) -> Self {
        match mail_api::parse::try_parse_message(raw, TEXT_CHECK_CHARS) {
            Some(parsed) => Self::new(&parsed.text, !truncated && !parsed.text_truncated),
            None => Self::default(),
        }
    }

    /// Текст прочитан целиком.
    pub fn is_complete(&self) -> bool {
        self.complete
    }
}

impl fmt::Debug for MessageText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageText")
            .field("words", &self.words.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// Почему письмо разрешено или скрыто.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reason {
    /// Режим «Можно всё».
    AllMode,
    /// Сработало правило (первое подошедшее по порядку списка).
    Rule { id: String, name: String },
    /// Письмо отметил владелец ([`marks`]); правила не подошли.
    Mark { id: String, label: String },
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
        None => marks::decide(&policy.marks, message.headers),
    }
}

/// Нужен ли текст письма для решения: письмо не разрешено по заголовкам ([`evaluate`]), но
/// у какого-то действующего правила с условием на текст выполнены все условия по
/// заголовкам и папке. Только для таких писем текст скачивается и проверяется
/// [`evaluate_with_text`]; остальные письма остаются скрытыми без скачивания.
pub fn needs_text(policy: &Policy, message: &MessageContext<'_>) -> bool {
    policy.mode == Mode::Rules
        && policy
            .rules
            .iter()
            .any(|rule| rule.needs_text() && rule.matches_without_text(message))
        && !evaluate(policy, message).allowed
}

/// Решение о письме с его текстом: как [`evaluate`], но правила с условием на текст
/// проверяются по `text`. Если письмо разрешено и без текста, решение — от [`evaluate`].
pub fn evaluate_with_text(
    policy: &Policy,
    message: &MessageContext<'_>,
    text: &MessageText,
) -> Decision {
    let decision = evaluate(policy, message);
    if decision.allowed || policy.mode != Mode::Rules {
        return decision;
    }
    match policy
        .rules
        .iter()
        .find(|rule| rule.matches_with_text(message, Some(text)))
    {
        Some(rule) => Decision {
            allowed: true,
            reason: Reason::Rule {
                id: rule.id.clone(),
                name: rule.name.clone(),
            },
        },
        None => decision,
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
/// Удаление и выключение правил расширением не считаются. Отметки — [`marks::widens`].
pub fn widens(old: &Policy, new: &Policy) -> bool {
    if (old.mode, new.mode) == (Mode::Rules, Mode::Rules) && marks::widens(&old.marks, &new.marks) {
        return true;
    }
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
    /// Подходит ли письмо под правило без его текста: правило включено, у него есть
    /// условия и выполнены все условия. Условие на текст без текста не выполняется.
    pub fn matches(&self, message: &MessageContext<'_>) -> bool {
        self.matches_with_text(message, None)
    }

    /// Как [`Rule::matches`], но условия на текст проверяются по `text` (`None` — текста
    /// нет, такие условия не выполняются).
    pub fn matches_with_text(
        &self,
        message: &MessageContext<'_>,
        text: Option<&MessageText>,
    ) -> bool {
        self.enabled
            && !self.conditions.is_empty()
            && self
                .conditions
                .iter()
                .all(|c| c.holds_with_text(message, text))
    }

    /// Есть ли в правиле условие на текст письма.
    pub fn needs_text(&self) -> bool {
        self.conditions.iter().any(|c| c.field == Field::Text)
    }

    /// Правило действует и выполнены все его условия, кроме условий на текст.
    fn matches_without_text(&self, message: &MessageContext<'_>) -> bool {
        self.is_effective()
            && self
                .conditions
                .iter()
                .filter(|c| c.field != Field::Text)
                .all(|c| c.holds(message))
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
    /// - Тема: фраза целыми словами подряд; с [`Op::MatchesRegex`] — регулярное выражение.
    /// - Текст: без текста письма не выполняется (см. [`Condition::holds_with_text`]).
    pub fn holds(&self, message: &MessageContext<'_>) -> bool {
        self.holds_with_text(message, None)
    }

    /// Как [`Condition::holds`], но условие на текст проверяется по `text`: «содержит» —
    /// фраза есть в тексте; «не содержит» — фразы нет и текст прочитан целиком (иначе не
    /// доказано, и условие не выполняется). Без текста (`None`) условие на текст не
    /// выполняется.
    pub fn holds_with_text(
        &self,
        message: &MessageContext<'_>,
        text: Option<&MessageText>,
    ) -> bool {
        let compiled = matching::Compiled::new(self);
        if compiled.is_empty() {
            return false;
        }
        let fields = &message.headers.fields;
        if let matching::Compiled::Text(phrases) = &compiled {
            let Some(text) = text else {
                return false;
            };
            let found = phrases
                .iter()
                .any(|phrase| matching::contains_phrase(&text.words, phrase));
            return match self.op {
                Op::Matches => found,
                Op::NotMatches => !found && text.complete,
                Op::MatchesRegex | Op::NotMatchesRegex => false,
            };
        }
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
                if op.is_negative() { !found } else { found }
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
            matching::Compiled::Regex(regexes) => {
                // Тема как есть (после декодирования RFC 2047): без нормализации и без
                // срезания префиксов ответа — выражение пишет владелец, и оно должно
                // проверять ровно то, что он видит в теме.
                let subject = fields.subject.as_deref().unwrap_or("");
                regexes.iter().any(|regex| regex.is_match(subject))
            }
            // Текст проверяется в `holds_with_text`.
            matching::Compiled::Text(_) => false,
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
            && if self.op.is_negative() {
                widen::values_covered(&wide, &narrow)
            } else {
                widen::values_covered(&narrow, &wide)
            }
    }
}
