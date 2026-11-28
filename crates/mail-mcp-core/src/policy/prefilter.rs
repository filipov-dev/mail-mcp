//! Предварительный отбор писем папки по правилам политики: выражение IMAP `SEARCH`
//! ([`SearchExpr`]), которое сервер ящика выполняет вместе с условиями поиска агента.
//!
//! Это только оптимизация: точное решение о каждом письме всё равно принимает
//! [`super::evaluate`] по заголовкам. Поэтому главное свойство отбора — он не теряет писем,
//! которые разрешило бы правило; лишние письма (поиск сервера — подстрока без границ слов)
//! отсеет движок правил. Отсюда правила перевода:
//!
//! - правила между собой — ИЛИ, условия правила — И, значения условия — ИЛИ, как в
//!   политике;
//! - учитываются только действующие правила ([`super::Rule::is_effective`]), условия по
//!   папке которых выполняются для этой папки (как в `list_mailboxes`); ни одного — отбор
//!   «ни одного письма», сервер не спрашивается;
//! - условие по папке, которое не выполнилось по имени папки, могло бы выполниться по
//!   метке Gmail: такое правило остаётся под [`SearchExpr::IfLabels`] (в ящике без меток
//!   оно ничего не добавляет);
//! - условие, которое нельзя точно сузить на сервере, просто не участвует в отборе: «не
//!   совпадает» и «не содержит» (сервер ищет подстроку, исключение по подстроке потеряло бы
//!   письма), не-ASCII значения (регистр не-ASCII букв сервер может сравнивать точно),
//!   тема (движок сравнивает слова после NFKC, сервер — подстроку как есть), любые виды
//!   условий, о которых этот модуль не знает;
//! - правило, в котором не сузилось ни одно условие, может разрешить любое письмо папки:
//!   тогда отбора нет вовсе;
//! - режим «Можно всё» — без отбора;
//! - ручные отметки ([`super::marks`]) — ещё одно слагаемое ИЛИ: `UID <набор>` отмеченных
//!   писем этой папки (отметка подходит только к письму в той же папке, при любом
//!   `UIDVALIDITY` набор лишь шире). Отметка, разрешающая новые ответы в цепочку, в своих
//!   папках отключает отбор: ответ узнаётся по `References`, а не по UID.
//!
//! Перевод условия — в одном месте, [`narrow`]: новый вид условия попадает в ветку «не
//! сужает», пока его перевод не добавят туда явно.

use mail_api::message::{MessageHeaders, MessageRef};
use mail_api::store::SearchExpr;

use super::matching::{AddressPattern, Compiled};
use super::{Condition, Field, MessageContext, Mode, Op, Policy};
use crate::access::same_folder;

/// Сколько отмеченных писем одной папки ещё передаётся набором UID; больше — без отбора.
const MAX_MARKED_UIDS: usize = 2000;

/// Предварительный отбор писем одной папки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prefilter {
    /// Отбора нет: правила могут разрешить любое письмо папки.
    Unrestricted,
    /// Ни одно правило не действует в этой папке: кандидатов нет, сервер не спрашивается.
    Nothing,
    /// Кандидаты — письма, подходящие под выражение (через И с условиями агента).
    Search(SearchExpr),
}

impl Prefilter {
    /// Выражение отбора, если оно есть.
    pub fn search(&self) -> Option<&SearchExpr> {
        match self {
            Self::Search(expr) => Some(expr),
            Self::Unrestricted | Self::Nothing => None,
        }
    }
}

/// Отбор для папки `folder` с разделителем уровней `delimiter` (тем же, с которым ядро
/// решает о письмах этой папки).
pub fn prefilter(policy: &Policy, folder: &str, delimiter: Option<&str>) -> Prefilter {
    if policy.mode == Mode::All {
        return Prefilter::Unrestricted;
    }
    let probe = MessageHeaders {
        id: MessageRef {
            folder: folder.to_owned(),
            uid_validity: 0,
            uid: 0,
        },
        size: None,
        labels: Vec::new(),
        thread_id: None,
        fields: Default::default(),
    };
    let context = MessageContext {
        headers: &probe,
        delimiter,
        sender_verified: false,
    };

    let mut groups = Vec::new();
    for rule in policy.rules.iter().filter(|rule| rule.is_effective()) {
        // Условия по папке проверяются по имени папки. Не выполнилось «совпадает» (или
        // неизвестная проверка) — могло бы выполниться по метке Gmail; не выполнилось «не
        // совпадает» — метки его не исправят: правило в этой папке не действует.
        let mut by_name = true;
        let mut excluded = false;
        for condition in rule.conditions.iter().filter(|c| c.field == Field::Folder) {
            if !condition.holds(&context) {
                by_name = false;
                if condition.op.is_negative() {
                    excluded = true;
                }
            }
        }
        if excluded {
            continue;
        }
        let group = SearchExpr::And(rule.conditions.iter().filter_map(narrow).collect());
        if by_name {
            if group == SearchExpr::And(Vec::new()) {
                // Правило может разрешить любое письмо папки.
                return Prefilter::Unrestricted;
            }
            groups.push(group);
        } else {
            groups.push(SearchExpr::IfLabels(Box::new(group)));
        }
    }
    let mut marked = Vec::new();
    for mark in &policy.marks {
        if mark.follows() && mark.may_be_in(folder) {
            return Prefilter::Unrestricted;
        }
        marked.extend(
            mark.messages
                .iter()
                .filter(|m| same_folder(&m.folder, folder))
                .map(|m| m.uid),
        );
    }
    marked.sort_unstable();
    marked.dedup();
    if marked.len() > MAX_MARKED_UIDS {
        // Слишком длинная команда: отбора нет.
        return Prefilter::Unrestricted;
    }
    if !marked.is_empty() {
        groups.push(SearchExpr::Uids(marked));
    }
    if groups.is_empty() {
        Prefilter::Nothing
    } else {
        Prefilter::Search(SearchExpr::Or(groups))
    }
}

/// Условие правила как ключи поиска; `None` — условие не сужает отбор (его проверит
/// только движок правил).
///
/// Единственное место, где разбираются виды условий: всё, что не перечислено явно, —
/// «не сужает». Новый вид условия (текст письма, регулярное выражение, отметка по
/// `Message-ID`) сюда добавляется только с переводом, который не теряет писем.
fn narrow(condition: &Condition) -> Option<SearchExpr> {
    let compiled = Compiled::new(condition);
    match (condition.field, condition.op, &compiled) {
        (Field::Sender, Op::Matches, Compiled::Address(patterns)) => {
            // Движок требует, чтобы каждый адрес `From` подходил под значение: заголовок
            // `From` тогда содержит хотя бы одно значение.
            let values = address_values(patterns)?;
            Some(or(values.into_iter().map(SearchExpr::From).collect()))
        }
        (Field::Recipient, Op::Matches, Compiled::Address(patterns)) => {
            // Получатель для движка — To, Cc, `Delivered-To` и `X-Original-To`.
            let values = address_values(patterns)?;
            let keys = values
                .into_iter()
                .flat_map(|value| {
                    [
                        SearchExpr::To(value.clone()),
                        SearchExpr::Cc(value.clone()),
                        SearchExpr::Header("Delivered-To".into(), value.clone()),
                        SearchExpr::Header("X-Original-To".into(), value),
                    ]
                })
                .collect();
            Some(or(keys))
        }
        // Тема не сужает: движок сравнивает слова после NFKC, нижнего регистра и `ё` → `е`,
        // а сервер — подстроку как есть (и регистр не-ASCII букв может сравнивать точно).
        // `SUBJECT invoice` не нашёл бы `ＩＮＶＯＩＣＥ` или `𝐈𝐧𝐯𝐨𝐢𝐜𝐞`, `SUBJECT счет` — `Счёт`,
        // а правило их разрешает.
        // Тоже не сужают: «не совпадает» и «не содержит» (`NotMatches`, `NotMatchesRegex`:
        // исключение по подстроке потеряло бы письма), регулярные выражения (сервер их не
        // знает), текст письма (`TEXT` ищет и в заголовках, и в закодированном теле — не то
        // же, что движок по раскодированному тексту), папка (учтена отдельно) и всё остальное.
        _ => None,
    }
}

/// Строки поиска для адресов и доменов: точный адрес — как есть, домен — сам домен
/// (`FROM example.com` находит и поддомены, и лишние вроде `badexample.com` — их отсеет
/// движок). `None`, если хоть одно значение нельзя надёжно искать на сервере: не-ASCII
/// (регистр не-ASCII букв сервер может сравнивать точно, а движок — без учёта регистра) и
/// punycode (`xn--`: в письме тот же домен может быть записан Unicode), кавычки, скобки и
/// пробелы.
fn address_values(patterns: &[AddressPattern]) -> Option<Vec<String>> {
    let mut values = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        let value = match pattern {
            AddressPattern::Exact(address) => address,
            AddressPattern::Domain(domain) => domain,
        };
        // Экзотические адреса (кавычки, комментарии, пробелы в локальной части): сервер
        // может хранить их в заголовке иначе, чем видит движок после разбора.
        let exotic = value
            .chars()
            .any(|c| c.is_ascii_whitespace() || "\"(),:;<>[]\\".contains(c));
        if value.is_empty() || !value.is_ascii() || value.contains("xn--") || exotic {
            return None;
        }
        if !values.contains(value) {
            values.push(value.clone());
        }
    }
    (!values.is_empty()).then_some(values)
}

fn or(mut items: Vec<SearchExpr>) -> SearchExpr {
    if items.len() == 1 {
        items.remove(0)
    } else {
        SearchExpr::Or(items)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Rule;
    use super::*;

    fn condition(field: Field, op: Op, values: &[&str]) -> Condition {
        Condition {
            field,
            op,
            values: values.iter().map(|v| v.to_string()).collect(),
            require_verified: false,
            include_subfolders: false,
        }
    }

    fn rule(conditions: Vec<Condition>) -> Rule {
        Rule {
            id: "r".into(),
            name: "r".into(),
            enabled: true,
            conditions,
        }
    }

    fn policy(rules: Vec<Rule>) -> Policy {
        Policy {
            rules,
            ..Policy::default()
        }
    }

    fn from(v: &str) -> SearchExpr {
        SearchExpr::From(v.into())
    }

    #[test]
    fn all_mode_and_no_rules() {
        let all = Policy {
            mode: Mode::All,
            ..Policy::default()
        };
        assert_eq!(prefilter(&all, "INBOX", None), Prefilter::Unrestricted);
        assert_eq!(
            prefilter(&Policy::default(), "INBOX", None),
            Prefilter::Nothing
        );
    }

    #[test]
    fn rules_are_or_conditions_and_values_or() {
        let p = policy(vec![
            rule(vec![
                condition(
                    Field::Sender,
                    Op::Matches,
                    &["Boss@Example.com", "@corp.example", "boss@example.com"],
                ),
                // Тема на сервере не сужает: остаётся только отправитель.
                condition(Field::Subject, Op::Matches, &["invoice"]),
            ]),
            rule(vec![
                condition(Field::Sender, Op::Matches, &["a@example.org"]),
                condition(Field::Recipient, Op::Matches, &["me@example.net"]),
            ]),
        ]);
        let Prefilter::Search(SearchExpr::Or(groups)) = prefilter(&p, "INBOX", Some("/")) else {
            panic!("no filter");
        };
        assert_eq!(groups.len(), 2);
        assert_eq!(
            groups[0],
            SearchExpr::And(vec![SearchExpr::Or(vec![
                from("boss@example.com"),
                from("corp.example")
            ])])
        );
        let SearchExpr::And(second) = &groups[1] else {
            panic!("not a group");
        };
        assert_eq!(second.len(), 2);
        assert_eq!(second[0], from("a@example.org"));
    }

    #[test]
    fn recipient_covers_to_cc_and_delivered_to() {
        let p = policy(vec![rule(vec![condition(
            Field::Recipient,
            Op::Matches,
            &["me@example.net"],
        )])]);
        let Prefilter::Search(SearchExpr::Or(groups)) = prefilter(&p, "INBOX", None) else {
            panic!("no filter");
        };
        assert_eq!(
            groups,
            [SearchExpr::And(vec![SearchExpr::Or(vec![
                SearchExpr::To("me@example.net".into()),
                SearchExpr::Cc("me@example.net".into()),
                SearchExpr::Header("Delivered-To".into(), "me@example.net".into()),
                SearchExpr::Header("X-Original-To".into(), "me@example.net".into()),
            ])])]
        );
    }

    #[test]
    fn unnarrowable_rule_disables_the_filter() {
        for unnarrowable in [
            condition(Field::Sender, Op::NotMatches, &["spam@example.com"]),
            condition(Field::Subject, Op::NotMatches, &["code"]),
            condition(Field::Sender, Op::Matches, &["иван@пример.рф"]),
            condition(Field::Sender, Op::Matches, &["a@xn--e1afmkfd.xn--p1ai"]),
            condition(Field::Subject, Op::Matches, &["invoice"]),
            condition(Field::Subject, Op::Matches, &["счёт"]),
        ] {
            let p = policy(vec![
                rule(vec![condition(
                    Field::Sender,
                    Op::Matches,
                    &["a@example.com"],
                )]),
                rule(vec![unnarrowable.clone()]),
            ]);
            assert_eq!(
                prefilter(&p, "INBOX", None),
                Prefilter::Unrestricted,
                "{unnarrowable:?}"
            );
        }
    }

    #[test]
    fn folder_conditions_select_rules() {
        let work = rule(vec![
            condition(Field::Folder, Op::Matches, &["Work"]),
            condition(Field::Sender, Op::Matches, &["a@example.com"]),
        ]);
        let not_spam = rule(vec![
            condition(Field::Folder, Op::NotMatches, &["Spam"]),
            condition(Field::Sender, Op::Matches, &["b@example.com"]),
        ]);
        let p = policy(vec![work, not_spam]);
        let group = |v: &str| SearchExpr::And(vec![from(v)]);
        // В Work — оба правила.
        assert_eq!(
            prefilter(&p, "Work", Some("/")),
            Prefilter::Search(SearchExpr::Or(vec![
                group("a@example.com"),
                group("b@example.com")
            ]))
        );
        // Во входящих правило Work — только через метку Gmail.
        assert_eq!(
            prefilter(&p, "INBOX", Some("/")),
            Prefilter::Search(SearchExpr::Or(vec![
                SearchExpr::IfLabels(Box::new(group("a@example.com"))),
                group("b@example.com"),
            ]))
        );
        // В Spam «не совпадает» не выполнится и по меткам.
        assert_eq!(
            prefilter(&p, "Spam", Some("/")),
            Prefilter::Search(SearchExpr::Or(vec![SearchExpr::IfLabels(Box::new(group(
                "a@example.com"
            )))]))
        );
        // Только правило по папке — в своей папке без отбора.
        let folder_only = policy(vec![rule(vec![condition(
            Field::Folder,
            Op::Matches,
            &["Sent"],
        )])]);
        assert_eq!(
            prefilter(&folder_only, "Sent", None),
            Prefilter::Unrestricted
        );
        assert_eq!(
            prefilter(&folder_only, "INBOX", None),
            Prefilter::Search(SearchExpr::Or(vec![SearchExpr::IfLabels(Box::new(
                SearchExpr::And(vec![])
            ))]))
        );
        assert_eq!(
            prefilter(&folder_only, "INBOX", None)
                .search()
                .map(|e| e.resolve(false)),
            Some(mail_api::store::Resolved::Nothing)
        );
    }

    #[test]
    fn exotic_addresses_do_not_narrow() {
        for exotic in [
            "\"john doe\"@example.com",
            "john(comment)@example.com",
            "a b@example.com",
            "a@[192.0.2.1]",
        ] {
            let patterns = [AddressPattern::Exact(exotic.into())];
            assert_eq!(address_values(&patterns), None, "{exotic}");
        }
        let plain = [AddressPattern::Exact("a.b+c@example.com".into())];
        assert_eq!(
            address_values(&plain),
            Some(vec!["a.b+c@example.com".to_owned()])
        );
    }

    #[test]
    fn text_and_regex_conditions_do_not_narrow() {
        let narrowable = rule(vec![condition(
            Field::Sender,
            Op::Matches,
            &["a@example.com"],
        )]);
        for op in [Op::Matches, Op::NotMatches] {
            let text = condition(Field::Text, op, &["report"]);
            assert_eq!(narrow(&text), None, "{op:?}");
            // Правило только с условием на текст может разрешить любое письмо папки.
            let p = policy(vec![narrowable.clone(), rule(vec![text])]);
            assert_eq!(prefilter(&p, "INBOX", None), Prefilter::Unrestricted);
        }
        for op in [Op::MatchesRegex, Op::NotMatchesRegex] {
            let regex = condition(Field::Subject, op, &["^inv(oice)?$"]);
            assert_eq!(narrow(&regex), None, "{op:?}");
            let p = policy(vec![narrowable.clone(), rule(vec![regex])]);
            assert_eq!(prefilter(&p, "INBOX", None), Prefilter::Unrestricted);
        }
        // Вместе с сужаемым условием в правиле: сужает только отправитель, без НЕ.
        let p = policy(vec![rule(vec![
            condition(Field::Sender, Op::Matches, &["b@example.com"]),
            condition(Field::Text, Op::NotMatches, &["secret"]),
            condition(Field::Subject, Op::NotMatchesRegex, &["^spam"]),
        ])]);
        assert_eq!(
            prefilter(&p, "INBOX", None),
            Prefilter::Search(SearchExpr::Or(vec![SearchExpr::And(vec![from(
                "b@example.com"
            )])]))
        );
    }

    #[test]
    fn marks_add_their_uids() {
        use super::super::{Mark, MarkKind, MarkedMessage};
        let marked = |folder: &str, uid: u32| MarkedMessage {
            message_id: format!("{uid}@example.com"),
            folder: folder.into(),
            uid_validity: 7,
            uid,
        };
        let mark = |kind, messages, follow_replies| Mark {
            id: "mark-1".into(),
            kind,
            label: "x".into(),
            thread_root: None,
            messages,
            follow_replies,
            created: 0,
        };
        let mut p = policy(vec![rule(vec![condition(
            Field::Sender,
            Op::Matches,
            &["a@example.com"],
        )])]);
        p.marks = vec![
            mark(
                MarkKind::Thread,
                vec![marked("INBOX", 9), marked("Archive", 3), marked("inbox", 4)],
                false,
            ),
            mark(MarkKind::Message, vec![marked("INBOX", 4)], false),
        ];
        assert_eq!(
            prefilter(&p, "INBOX", None),
            Prefilter::Search(SearchExpr::Or(vec![
                SearchExpr::And(vec![from("a@example.com")]),
                SearchExpr::Uids(vec![4, 9]),
            ]))
        );
        // Только отметки, без правил: во входящих — набор, в другой папке — ничего.
        p.rules.clear();
        assert_eq!(
            prefilter(&p, "Archive", None),
            Prefilter::Search(SearchExpr::Or(vec![SearchExpr::Uids(vec![3])]))
        );
        assert_eq!(prefilter(&p, "Sent", None), Prefilter::Nothing);
        // Отметка с новыми ответами: в её папках отбора нет.
        p.marks[0].follow_replies = true;
        assert_eq!(prefilter(&p, "Archive", None), Prefilter::Unrestricted);
        assert_eq!(prefilter(&p, "Sent", None), Prefilter::Nothing);
    }

    #[test]
    fn disabled_and_empty_rules_are_ignored() {
        let mut off = rule(vec![condition(Field::Subject, Op::NotMatches, &["x"])]);
        off.enabled = false;
        let empty = rule(vec![condition(Field::Sender, Op::NotMatches, &[" "])]);
        assert_eq!(
            prefilter(&policy(vec![off, empty]), "INBOX", None),
            Prefilter::Nothing
        );
    }
}
