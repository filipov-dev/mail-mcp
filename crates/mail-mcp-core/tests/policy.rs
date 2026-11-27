//! Движок правил: решение о письме, проверка расширения политики, ошибки и предупреждения.

use mail_api::message::{Address, HeaderFields, MessageHeaders, MessageRef};
use mail_mcp_core::policy::{
    Condition, Decision, Field, MessageContext, Mode, Op, Policy, PolicyWarning, ProblemKind,
    Reason, Rule, RuleWarning, evaluate, widens,
};

// --- Построители -------------------------------------------------------------------------

#[derive(Clone)]
struct Mail {
    headers: MessageHeaders,
    delimiter: Option<&'static str>,
    verified: bool,
}

fn mail() -> Mail {
    Mail {
        headers: MessageHeaders {
            id: MessageRef {
                folder: "INBOX".into(),
                uid_validity: 1,
                uid: 1,
            },
            size: None,
            labels: Vec::new(),
            thread_id: None,
            fields: HeaderFields::default(),
        },
        delimiter: Some("/"),
        verified: false,
    }
}

fn addr(address: &str) -> Address {
    Address {
        name: Some("Display Name boss@example.com".into()),
        address: address.into(),
    }
}

impl Mail {
    fn from(mut self, address: &str) -> Self {
        self.headers.fields.from.push(addr(address));
        self
    }
    fn to(mut self, address: &str) -> Self {
        self.headers.fields.to.push(addr(address));
        self
    }
    fn cc(mut self, address: &str) -> Self {
        self.headers.fields.cc.push(addr(address));
        self
    }
    fn delivered_to(mut self, address: &str) -> Self {
        self.headers.fields.delivered_to.push(address.into());
        self
    }
    fn folder(mut self, folder: &str) -> Self {
        self.headers.id.folder = folder.into();
        self
    }
    fn label(mut self, label: &str) -> Self {
        self.headers.labels.push(label.into());
        self
    }
    fn subject(mut self, subject: &str) -> Self {
        self.headers.fields.subject = Some(subject.into());
        self
    }
    fn delimiter(mut self, delimiter: Option<&'static str>) -> Self {
        self.delimiter = delimiter;
        self
    }
    fn verified(mut self) -> Self {
        self.verified = true;
        self
    }
    fn decide(&self, policy: &Policy) -> Decision {
        evaluate(
            policy,
            &MessageContext {
                headers: &self.headers,
                delimiter: self.delimiter,
                sender_verified: self.verified,
            },
        )
    }
    fn allowed(&self, policy: &Policy) -> bool {
        self.decide(policy).allowed
    }
}

fn cond(field: Field, op: Op, values: &[&str]) -> Condition {
    Condition {
        field,
        op,
        values: values.iter().map(|v| v.to_string()).collect(),
        require_verified: false,
        include_subfolders: false,
    }
}

fn is(field: Field, values: &[&str]) -> Condition {
    cond(field, Op::Matches, values)
}

fn not(field: Field, values: &[&str]) -> Condition {
    cond(field, Op::NotMatches, values)
}

fn verified(mut c: Condition) -> Condition {
    c.require_verified = true;
    c
}

fn subfolders(mut c: Condition) -> Condition {
    c.include_subfolders = true;
    c
}

fn rule(id: &str, conditions: Vec<Condition>) -> Rule {
    Rule {
        id: id.into(),
        name: format!("rule {id}"),
        enabled: true,
        conditions,
    }
}

fn disabled(mut r: Rule) -> Rule {
    r.enabled = false;
    r
}

fn rules(rules: Vec<Rule>) -> Policy {
    Policy {
        rules,
        ..Policy::default()
    }
}

fn one(conditions: Vec<Condition>) -> Policy {
    rules(vec![rule("r", conditions)])
}

// --- Режимы ------------------------------------------------------------------------------

#[test]
fn default_policy_hides_everything() {
    let decision = mail().from("a@example.com").decide(&Policy::default());
    assert_eq!(
        decision,
        Decision {
            allowed: false,
            reason: Reason::NoRule
        }
    );
}

#[test]
fn all_mode_allows_everything() {
    let policy = Policy {
        mode: Mode::All,
        ..Policy::default()
    };
    let decision = mail().decide(&policy);
    assert_eq!(
        decision,
        Decision {
            allowed: true,
            reason: Reason::AllMode
        }
    );
}

#[test]
fn rule_without_conditions_allows_nothing() {
    assert!(!mail().allowed(&one(vec![])));
}

#[test]
fn disabled_rules_are_ignored() {
    let policy = rules(vec![disabled(rule(
        "r",
        vec![is(Field::Folder, &["INBOX"])],
    ))]);
    assert!(!mail().allowed(&policy));
}

#[test]
fn first_matching_rule_is_the_reason_order_does_not_change_decision() {
    let a = rule("a", vec![is(Field::Subject, &["отчёт"])]);
    let b = rule("b", vec![is(Field::Folder, &["INBOX"])]);
    let m = mail().subject("Отчёт за март");
    let ab = m.decide(&rules(vec![a.clone(), b.clone()]));
    let ba = m.decide(&rules(vec![b, a]));
    assert!(ab.allowed && ba.allowed);
    assert_eq!(
        ab.reason,
        Reason::Rule {
            id: "a".into(),
            name: "rule a".into()
        }
    );
    assert_eq!(
        ba.reason,
        Reason::Rule {
            id: "b".into(),
            name: "rule b".into()
        }
    );
}

// --- И / ИЛИ -----------------------------------------------------------------------------

#[test]
fn conditions_are_and_values_are_or() {
    let policy = one(vec![
        is(Field::Sender, &["a@example.com", "b@example.com"]),
        is(Field::Subject, &["счёт"]),
    ]);
    assert!(
        mail()
            .from("a@example.com")
            .subject("Счёт")
            .allowed(&policy)
    );
    assert!(
        mail()
            .from("b@example.com")
            .subject("Счёт")
            .allowed(&policy)
    );
    assert!(
        !mail()
            .from("c@example.com")
            .subject("Счёт")
            .allowed(&policy)
    );
    assert!(
        !mail()
            .from("a@example.com")
            .subject("Привет")
            .allowed(&policy)
    );
}

#[test]
fn any_rule_is_enough() {
    let policy = rules(vec![
        rule("a", vec![is(Field::Sender, &["a@example.com"])]),
        rule("b", vec![is(Field::Folder, &["Work"])]),
    ]);
    assert!(mail().from("a@example.com").allowed(&policy));
    assert!(mail().from("x@example.com").folder("Work").allowed(&policy));
    assert!(!mail().from("x@example.com").allowed(&policy));
}

// --- Отправитель -------------------------------------------------------------------------

#[test]
fn sender_exact_address_ignores_case_and_spaces() {
    let policy = one(vec![is(Field::Sender, &["  Boss@Example.COM "])]);
    assert!(mail().from("boss@example.com").allowed(&policy));
    assert!(mail().from("BOSS@EXAMPLE.COM").allowed(&policy));
    assert!(mail().from("<boss@example.com>").allowed(&policy));
    assert!(!mail().from("boss2@example.com").allowed(&policy));
    assert!(!mail().from("boss@example.com.evil.org").allowed(&policy));
    assert!(!mail().from("boss@mail.example.com").allowed(&policy));
}

#[test]
fn sender_ignores_display_name() {
    // Отображаемое имя содержит разрешённый адрес, но сравнивается только адрес.
    let policy = one(vec![is(Field::Sender, &["boss@example.com"])]);
    assert!(!mail().from("evil@evil.org").allowed(&policy));
}

#[test]
fn sender_unicode_case() {
    let policy = one(vec![is(Field::Sender, &["Иван@Пример.РФ"])]);
    assert!(mail().from("иван@пример.рф").allowed(&policy));
    let domain = one(vec![is(Field::Sender, &["@ПРИМЕР.рф"])]);
    assert!(mail().from("кто-то@почта.пример.рф").allowed(&domain));
}

#[test]
fn sender_domain_with_and_without_at() {
    for value in ["@example.com", "example.com", "Example.Com."] {
        let policy = one(vec![is(Field::Sender, &[value])]);
        assert!(mail().from("a@example.com").allowed(&policy), "{value}");
        assert!(
            mail().from("a@mail.example.com").allowed(&policy),
            "{value}"
        );
        assert!(mail().from("a@a.b.example.com").allowed(&policy), "{value}");
        assert!(!mail().from("a@badexample.com").allowed(&policy), "{value}");
        assert!(!mail().from("a@example.com.ru").allowed(&policy), "{value}");
        assert!(!mail().from("a@example.org").allowed(&policy), "{value}");
    }
}

#[test]
fn subdomain_value_does_not_match_parent() {
    let policy = one(vec![is(Field::Sender, &["mail.example.com"])]);
    assert!(mail().from("a@mail.example.com").allowed(&policy));
    assert!(!mail().from("a@example.com").allowed(&policy));
}

#[test]
fn sender_require_verified() {
    let policy = one(vec![verified(is(Field::Sender, &["example.com"]))]);
    assert!(!mail().from("a@example.com").allowed(&policy));
    assert!(mail().from("a@example.com").verified().allowed(&policy));
    assert!(!mail().from("a@other.com").verified().allowed(&policy));
}

#[test]
fn every_from_address_must_match() {
    let policy = one(vec![is(Field::Sender, &["boss@example.com"])]);
    assert!(
        !mail()
            .from("boss@example.com")
            .from("evil@evil.org")
            .allowed(&policy)
    );
    let both = one(vec![is(Field::Sender, &["boss@example.com", "evil.org"])]);
    assert!(
        mail()
            .from("boss@example.com")
            .from("evil@evil.org")
            .allowed(&both)
    );
}

#[test]
fn sender_without_from_never_matches() {
    assert!(!mail().allowed(&one(vec![is(Field::Sender, &["example.com"])])));
}

#[test]
fn sender_not_matches() {
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        not(Field::Sender, &["spam.com", "x@example.com"]),
    ]);
    assert!(mail().from("a@example.com").allowed(&policy));
    assert!(!mail().from("x@example.com").allowed(&policy));
    assert!(!mail().from("a@news.spam.com").allowed(&policy));
    // Нет адресов (From не разобрался): «не совпадает» не доказано — письмо не подходит.
    assert!(!mail().allowed(&policy));
    // Хотя бы один адрес From из исключённых — письмо не подходит.
    assert!(
        !mail()
            .from("a@example.com")
            .from("x@example.com")
            .allowed(&policy)
    );
}

// --- Получатель --------------------------------------------------------------------------

#[test]
fn recipient_to_cc_delivered_to() {
    let policy = one(vec![is(Field::Recipient, &["me@example.com"])]);
    assert!(mail().to("ME@example.com").allowed(&policy));
    assert!(
        mail()
            .to("other@x.org")
            .cc("me@example.com")
            .allowed(&policy)
    );
    assert!(mail().delivered_to("me@example.com").allowed(&policy));
    assert!(!mail().to("other@x.org").allowed(&policy));
    assert!(!mail().allowed(&policy));
}

#[test]
fn recipient_domain_and_not_matches() {
    let policy = one(vec![is(Field::Recipient, &["@team.example.com"])]);
    assert!(mail().cc("a@team.example.com").allowed(&policy));
    assert!(mail().cc("a@dev.team.example.com").allowed(&policy));
    assert!(!mail().cc("a@example.com").allowed(&policy));

    let not_list = one(vec![
        is(Field::Folder, &["INBOX"]),
        not(Field::Recipient, &["list@example.com"]),
    ]);
    assert!(mail().to("me@example.com").allowed(&not_list));
    assert!(
        !mail()
            .to("me@example.com")
            .delivered_to("list@example.com")
            .allowed(&not_list)
    );
    // Нет ни одного адреса получателя — условие «не совпадает» не выполняется.
    assert!(!mail().allowed(&not_list));
    // Тема без изменений: пустая тема «не содержит» слово.
    let no_word = one(vec![
        is(Field::Folder, &["INBOX"]),
        not(Field::Subject, &["spam"]),
    ]);
    assert!(mail().allowed(&no_word));
}

// --- Папка -------------------------------------------------------------------------------

#[test]
fn folder_inbox_case_insensitive_others_exact() {
    let inbox = one(vec![is(Field::Folder, &["inbox"])]);
    assert!(mail().folder("INBOX").allowed(&inbox));
    assert!(mail().folder("Inbox").allowed(&inbox));
    let work = one(vec![is(Field::Folder, &["Работа"])]);
    assert!(mail().folder("Работа").allowed(&work));
    assert!(!mail().folder("работа").allowed(&work));
    assert!(!mail().folder("Работа/Отчёты").allowed(&work));
}

#[test]
fn folder_subfolders() {
    let policy = one(vec![subfolders(is(Field::Folder, &["Работа"]))]);
    assert!(mail().folder("Работа").allowed(&policy));
    assert!(mail().folder("Работа/Отчёты").allowed(&policy));
    assert!(mail().folder("Работа/Отчёты/2026").allowed(&policy));
    assert!(!mail().folder("Работа.Отчёты").allowed(&policy));
    assert!(!mail().folder("Работаем").allowed(&policy));
    assert!(!mail().folder("Работа/").allowed(&policy));
    // Разделитель ящика — точка.
    let dot = mail().delimiter(Some("."));
    assert!(dot.clone().folder("Работа.Отчёты").allowed(&policy));
    assert!(!dot.folder("Работа/Отчёты").allowed(&policy));
    // Разделитель неизвестен: подходят и `/`, и `.`.
    let unknown = mail().delimiter(None);
    assert!(unknown.clone().folder("Работа/Отчёты").allowed(&policy));
    assert!(unknown.clone().folder("Работа.Отчёты").allowed(&policy));
    assert!(!unknown.folder("Работа-Отчёты").allowed(&policy));
}

#[test]
fn folder_inbox_subfolders() {
    let policy = one(vec![subfolders(is(Field::Folder, &["INBOX"]))]);
    assert!(mail().folder("INBOX/Work").allowed(&policy));
    assert!(mail().folder("Inbox/Work").allowed(&policy));
    assert!(!mail().folder("INBOXWork").allowed(&policy));
}

#[test]
fn gmail_labels() {
    let policy = one(vec![is(Field::Folder, &["Work"])]);
    let all_mail = mail().folder("[Gmail]/All Mail");
    assert!(all_mail.clone().label("Work").allowed(&policy));
    assert!(
        all_mail
            .clone()
            .label("\\Important")
            .label("Work")
            .allowed(&policy)
    );
    assert!(!all_mail.clone().label("Other").allowed(&policy));

    let inbox = one(vec![is(Field::Folder, &["INBOX"])]);
    assert!(all_mail.clone().label("\\Inbox").allowed(&inbox));
    assert!(!all_mail.clone().allowed(&inbox));

    let nested = one(vec![subfolders(is(Field::Folder, &["Work"]))]);
    assert!(all_mail.clone().label("Work/Clients").allowed(&nested));

    // «Не совпадает»: исключённая метка у письма есть — правило не подходит.
    let not_spam = one(vec![
        is(Field::Sender, &["example.com"]),
        not(Field::Folder, &["Spam"]),
    ]);
    assert!(all_mail.clone().from("a@example.com").allowed(&not_spam));
    assert!(
        !all_mail
            .from("a@example.com")
            .label("Spam")
            .allowed(&not_spam)
    );
}

#[test]
fn folder_not_matches_with_subfolders() {
    let policy = one(vec![
        is(Field::Sender, &["example.com"]),
        subfolders(not(Field::Folder, &["Archive"])),
    ]);
    let m = mail().from("a@example.com");
    assert!(m.clone().folder("INBOX").allowed(&policy));
    assert!(!m.clone().folder("Archive").allowed(&policy));
    assert!(!m.folder("Archive/2020").allowed(&policy));
}

// --- Тема --------------------------------------------------------------------------------

#[test]
fn subject_whole_words() {
    let policy = one(vec![is(Field::Subject, &["счёт"])]);
    assert!(mail().subject("Счёт за март").allowed(&policy));
    assert!(mail().subject("Ваш СЧЕТ готов").allowed(&policy));
    assert!(mail().subject("счет-фактура").allowed(&policy));
    assert!(mail().subject("Оплата (счёт №5)").allowed(&policy));
    assert!(!mail().subject("Пересчёт стоимости").allowed(&policy));
    assert!(!mail().subject("Счета за март").allowed(&policy));
    assert!(!mail().subject("Счётчик").allowed(&policy));
    assert!(!mail().allowed(&policy));
}

#[test]
fn subject_yo_and_e_both_ways() {
    let policy = one(vec![is(Field::Subject, &["отчет"])]);
    assert!(mail().subject("Отчёт").allowed(&policy));
    assert!(mail().subject("ОТЧЁТ").allowed(&policy));
    // Разложенная ё (е + U+0308) после NFKC — та же буква.
    assert!(mail().subject("Отче\u{0308}т").allowed(&policy));
}

#[test]
fn subject_nfkc() {
    let policy = one(vec![is(Field::Subject, &["invoice"])]);
    assert!(mail().subject("ＩＮＶＯＩＣＥ 42").allowed(&policy));
}

#[test]
fn subject_reply_prefixes_are_stripped() {
    let policy = one(vec![is(Field::Subject, &["re"])]);
    assert!(!mail().subject("Re: Re[2]: Fwd: тема").allowed(&policy));
    assert!(mail().subject("Re: про re и не только").allowed(&policy));

    let fwd = one(vec![not(Field::Subject, &["fwd", "пересл"])]);
    assert!(mail().subject("Fwd: Пересл: Отв: документы").allowed(&fwd));
    assert!(!mail().subject("Документы fwd").allowed(&fwd));

    let doc = one(vec![is(Field::Subject, &["документы"])]);
    assert!(mail().subject("Ответ: RE(3): FW: Документы").allowed(&doc));
}

#[test]
fn subject_phrase_is_a_sequence_of_words() {
    let policy = one(vec![is(Field::Subject, &["Счёт  за, март"])]);
    assert!(mail().subject("Re: счёт за март 2026").allowed(&policy));
    assert!(mail().subject("Ваш счет за март").allowed(&policy));
    assert!(!mail().subject("Счёт за апрель и март").allowed(&policy));
    assert!(!mail().subject("март за счёт").allowed(&policy));
}

#[test]
fn subject_not_matches() {
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        not(Field::Subject, &["пароль", "код подтверждения"]),
    ]);
    assert!(mail().subject("Счёт за март").allowed(&policy));
    assert!(!mail().subject("Ваш пароль").allowed(&policy));
    assert!(!mail().subject("Код подтверждения: 1234").allowed(&policy));
    assert!(mail().subject("Код доступа").allowed(&policy));
    assert!(mail().subject("Паролями не делимся").allowed(&policy));
    // Пустая тема: «не содержит» выполнено.
    assert!(mail().allowed(&policy));
}

// --- Пустые и негодные значения ----------------------------------------------------------

#[test]
fn condition_without_values_never_holds() {
    for c in [
        is(Field::Sender, &[]),
        not(Field::Sender, &[]),
        not(Field::Subject, &[" ", ""]),
        not(Field::Subject, &["..."]),
        not(Field::Recipient, &["a@", "@"]),
        not(Field::Folder, &["  "]),
    ] {
        let policy = one(vec![is(Field::Folder, &["INBOX"]), c.clone()]);
        assert!(!mail().from("a@example.com").allowed(&policy), "{c:?}");
    }
}

#[test]
fn blank_values_are_ignored_among_good_ones() {
    let policy = one(vec![is(Field::Sender, &["", "a@example.com", "  "])]);
    assert!(mail().from("a@example.com").allowed(&policy));
    assert!(!mail().from("b@example.com").allowed(&policy));
}

// --- Расширение политики -----------------------------------------------------------------

fn r(conditions: Vec<Condition>) -> Rule {
    rule("x", conditions)
}

#[test]
fn widens_modes() {
    let all = Policy {
        mode: Mode::All,
        ..Policy::default()
    };
    let some = one(vec![is(Field::Folder, &["INBOX"])]);
    assert!(widens(&Policy::default(), &all));
    assert!(widens(&some, &all));
    assert!(!widens(&all, &all));
    assert!(!widens(&all, &Policy::default()));
    assert!(!widens(&all, &some));
}

#[test]
fn widens_same_policy_is_not_widening() {
    let p = rules(vec![
        rule("a", vec![is(Field::Sender, &["a@example.com"])]),
        rule("b", vec![subfolders(is(Field::Folder, &["Work"]))]),
    ]);
    assert!(!widens(&p, &p));
    assert!(!widens(&Policy::default(), &Policy::default()));
}

#[test]
fn widens_adding_or_enabling_rule() {
    let base = rules(vec![disabled(rule(
        "a",
        vec![is(Field::Folder, &["Work"])],
    ))]);
    let enabled = rules(vec![rule("a", vec![is(Field::Folder, &["Work"])])]);
    assert!(widens(&base, &enabled));
    assert!(widens(&Policy::default(), &enabled));
    let more = rules(vec![
        rule("a", vec![is(Field::Folder, &["Work"])]),
        rule("b", vec![is(Field::Folder, &["Home"])]),
    ]);
    assert!(widens(&enabled, &more));
}

#[test]
fn removing_or_disabling_is_not_widening() {
    let two = rules(vec![
        rule("a", vec![is(Field::Folder, &["Work"])]),
        rule("b", vec![is(Field::Folder, &["Home"])]),
    ]);
    let one_left = rules(vec![rule("a", vec![is(Field::Folder, &["Work"])])]);
    let off = rules(vec![
        rule("a", vec![is(Field::Folder, &["Work"])]),
        disabled(rule("b", vec![is(Field::Folder, &["Home"])])),
    ]);
    assert!(!widens(&two, &one_left));
    assert!(!widens(&two, &off));
    assert!(!widens(&two, &Policy::default()));
    // Ничего не разрешающие правила (без условий, с пустыми значениями) — не расширение.
    let useless = rules(vec![
        rule("a", vec![is(Field::Folder, &["Work"])]),
        rule("c", vec![]),
        rule("d", vec![not(Field::Subject, &[])]),
    ]);
    assert!(!widens(&one_left, &useless));
}

#[test]
fn reordering_and_renaming_is_not_widening() {
    let a = rule("a", vec![is(Field::Folder, &["Work"])]);
    let b = rule("b", vec![is(Field::Sender, &["x@example.com"])]);
    let mut b2 = b.clone();
    b2.name = "другое имя".into();
    b2.id = "b2".into();
    assert!(!widens(&rules(vec![a.clone(), b]), &rules(vec![b2, a])));
}

#[test]
fn widens_values() {
    let old = one(vec![is(Field::Sender, &["a@example.com", "b@example.com"])]);
    assert!(!widens(
        &old,
        &one(vec![is(Field::Sender, &["a@example.com"])])
    ));
    assert!(!widens(
        &old,
        &one(vec![is(Field::Sender, &["A@Example.com "])])
    ));
    assert!(widens(
        &old,
        &one(vec![is(Field::Sender, &["a@example.com", "c@example.com"])])
    ));
    // Адрес → домен — расширение; домен → адрес в нём или поддомен — сужение.
    assert!(widens(
        &old,
        &one(vec![is(Field::Sender, &["example.com"])])
    ));
    let domain = one(vec![is(Field::Sender, &["@example.com"])]);
    assert!(!widens(
        &domain,
        &one(vec![is(Field::Sender, &["example.com"])])
    ));
    assert!(!widens(
        &domain,
        &one(vec![is(Field::Sender, &["x@mail.example.com"])])
    ));
    assert!(!widens(
        &domain,
        &one(vec![is(Field::Sender, &["mail.example.com"])])
    ));
    assert!(widens(
        &domain,
        &one(vec![is(Field::Sender, &["badexample.com"])])
    ));
    assert!(widens(
        &one(vec![is(Field::Sender, &["mail.example.com"])]),
        &domain
    ));
}

#[test]
fn widens_field_and_op_change() {
    let old = one(vec![is(Field::Sender, &["a@example.com"])]);
    assert!(widens(
        &old,
        &one(vec![is(Field::Recipient, &["a@example.com"])])
    ));
    assert!(widens(
        &old,
        &one(vec![not(Field::Sender, &["a@example.com"])])
    ));
}

#[test]
fn widens_extra_and_removed_conditions() {
    let old = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Sender, &["example.com"]),
    ]);
    // Лишнее условие сужает.
    let extra = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Sender, &["example.com"]),
        is(Field::Subject, &["счёт"]),
    ]);
    assert!(!widens(&old, &extra));
    // Убранное условие расширяет.
    assert!(widens(&old, &one(vec![is(Field::Folder, &["INBOX"])])));
    // Обратно — тоже расширение.
    assert!(widens(&extra, &old));
}

#[test]
fn widens_flags() {
    let plain = one(vec![is(Field::Sender, &["example.com"])]);
    let checked = one(vec![verified(is(Field::Sender, &["example.com"]))]);
    assert!(!widens(&plain, &checked));
    assert!(widens(&checked, &plain));

    let flat = one(vec![is(Field::Folder, &["Work"])]);
    let deep = one(vec![subfolders(is(Field::Folder, &["Work"]))]);
    assert!(widens(&flat, &deep));
    assert!(!widens(&deep, &flat));
    // Папка: имена сравниваются точно, кроме INBOX.
    assert!(widens(&flat, &one(vec![is(Field::Folder, &["work"])])));
    assert!(!widens(
        &one(vec![is(Field::Folder, &["INBOX"])]),
        &one(vec![is(Field::Folder, &["Inbox"])])
    ));
    // Вложенная папка под правилом с подпапками синтаксически не доказывается: расширение.
    assert!(widens(&deep, &one(vec![is(Field::Folder, &["Work/A"])])));
}

#[test]
fn widens_not_matches() {
    let base = |values: &[&str]| {
        one(vec![
            is(Field::Folder, &["INBOX"]),
            not(Field::Subject, values),
        ])
    };
    assert!(!widens(&base(&["пароль"]), &base(&["пароль"])));
    // Больше исключений — сужение, меньше — расширение.
    assert!(!widens(&base(&["пароль"]), &base(&["пароль", "код"])));
    assert!(widens(&base(&["пароль", "код"]), &base(&["пароль"])));
    // Исключение фразы вместо слова — исключено меньше писем: расширение.
    assert!(widens(&base(&["пароль"]), &base(&["ваш пароль"])));
    assert!(!widens(&base(&["ваш пароль"]), &base(&["пароль"])));

    let folder = |deep: bool| {
        let c = not(Field::Folder, &["Archive"]);
        one(vec![
            is(Field::Sender, &["example.com"]),
            if deep { subfolders(c) } else { c },
        ])
    };
    assert!(widens(&folder(true), &folder(false)));
    assert!(!widens(&folder(false), &folder(true)));
}

#[test]
fn widens_subject_phrases() {
    let word = one(vec![is(Field::Subject, &["счёт"])]);
    let phrase = one(vec![is(Field::Subject, &["счёт за март"])]);
    assert!(!widens(&word, &phrase));
    assert!(widens(&phrase, &word));
    assert!(!widens(&word, &one(vec![is(Field::Subject, &["СЧЕТ"])])));
}

#[test]
fn widens_split_rule_into_two_narrower() {
    let old = one(vec![is(Field::Sender, &["a@example.com", "b@example.com"])]);
    let split = rules(vec![
        rule("a", vec![is(Field::Sender, &["a@example.com"])]),
        rule("b", vec![is(Field::Sender, &["b@example.com"])]),
    ]);
    assert!(!widens(&old, &split));
    // Два правила в одно с объединением — расширение не доказывается (и это расширение
    // по форме), значит `true`.
    assert!(widens(&split, &old));
}

#[test]
fn widens_rule_with_values_but_disabled_old() {
    let old = rules(vec![disabled(r(vec![is(Field::Folder, &["INBOX"])]))]);
    let new = rules(vec![r(vec![is(Field::Folder, &["INBOX"])])]);
    assert!(widens(&old, &new));
}

// --- Проверка и предупреждения -----------------------------------------------------------

fn kinds(policy: &Policy) -> Vec<ProblemKind> {
    policy.validate().into_iter().map(|p| p.kind).collect()
}

#[test]
fn validate_good_policy() {
    let policy = rules(vec![
        rule(
            "a",
            vec![
                subfolders(is(Field::Folder, &["Work"])),
                verified(is(Field::Sender, &["example.com", "x@y.org"])),
            ],
        ),
        rule("b", vec![is(Field::Subject, &["счёт за март"])]),
    ]);
    assert_eq!(policy.validate(), vec![]);
    assert_eq!(Policy::default().validate(), vec![]);
}

#[test]
fn validate_problems() {
    let long = "a".repeat(400);
    let policy = rules(vec![
        rule("a", vec![]),
        rule("a", vec![is(Field::Sender, &[])]),
        rule(" ", vec![is(Field::Sender, &["", "a@b.c"])]),
        rule("d", vec![verified(is(Field::Subject, &["x"]))]),
        rule("e", vec![subfolders(is(Field::Sender, &["x.org"]))]),
        rule("f", vec![is(Field::Folder, &[long.as_str()])]),
        rule(
            "g",
            vec![is(Field::Recipient, &["a@"]), is(Field::Subject, &["..."])],
        ),
        rule("h", vec![verified(not(Field::Sender, &["x.org"]))]),
    ]);
    let problems = policy.validate();
    let kinds: Vec<_> = problems.iter().map(|p| (p.rule, p.kind)).collect();
    assert_eq!(
        kinds,
        vec![
            (Some(0), ProblemKind::EmptyRule),
            (Some(1), ProblemKind::DuplicateRuleId),
            (Some(1), ProblemKind::EmptyValues),
            (Some(2), ProblemKind::EmptyRuleId),
            (Some(2), ProblemKind::BlankValue),
            (Some(3), ProblemKind::RequireVerifiedNotSender),
            (Some(4), ProblemKind::IncludeSubfoldersNotFolder),
            (Some(5), ProblemKind::ValueTooLong),
            (Some(6), ProblemKind::InvalidValue),
            (Some(6), ProblemKind::InvalidValue),
            (Some(7), ProblemKind::RequireVerifiedWithNotMatches),
        ]
    );
    let blank = &problems[4];
    assert_eq!((blank.condition, blank.value), (Some(0), Some(0)));
    assert_eq!(
        problems[0].to_string(),
        "rule 1 (a): the rule has no conditions and allows nothing"
    );
}

#[test]
fn validate_format() {
    let policy = Policy {
        format: 99,
        ..Policy::default()
    };
    assert_eq!(kinds(&policy), vec![ProblemKind::UnsupportedFormat]);
}

#[test]
fn warnings_sender_controlled_rules() {
    let weak = [
        vec![is(Field::Sender, &["example.com"])],
        vec![is(Field::Recipient, &["me@example.com"])],
        vec![is(Field::Subject, &["счёт"])],
        vec![not(Field::Folder, &["Spam"]), is(Field::Subject, &["счёт"])],
        vec![verified(not(Field::Sender, &["x.org"]))],
    ];
    for conditions in weak {
        assert_eq!(
            r(conditions.clone()).warnings(),
            vec![RuleWarning::SenderControlledOnly],
            "{conditions:?}"
        );
    }
    let strong = [
        vec![is(Field::Folder, &["Work"])],
        vec![verified(is(Field::Sender, &["example.com"]))],
        vec![is(Field::Subject, &["счёт"]), is(Field::Folder, &["INBOX"])],
        vec![],
    ];
    for conditions in strong {
        assert_eq!(r(conditions.clone()).warnings(), vec![], "{conditions:?}");
    }
}

#[test]
fn policy_warnings() {
    let policy = Policy {
        mode: Mode::All,
        rules: vec![
            rule("a", vec![is(Field::Folder, &["Work"])]),
            disabled(rule("b", vec![is(Field::Subject, &["x"])])),
        ],
        ..Policy::default()
    };
    assert_eq!(
        policy.warnings(),
        vec![
            PolicyWarning::AllMode,
            PolicyWarning::Rule {
                rule: 1,
                rule_id: "b".into(),
                warning: RuleWarning::SenderControlledOnly,
            },
        ]
    );
    assert_eq!(Policy::default().warnings(), vec![]);
}
