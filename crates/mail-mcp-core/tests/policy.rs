//! Движок правил: решение о письме, проверка расширения политики, ошибки и предупреждения.

use mail_api::message::{Address, HeaderFields, MessageHeaders, MessageRef};
use mail_mcp_core::policy::marks::{message_mark, next_mark_id, thread_mark};
use mail_mcp_core::policy::{
    Condition, Decision, Field, Mark, MarkKind, MarkProblem, MarkWarning, MarkedMessage,
    MessageContext, MessageText, Mode, Op, Policy, PolicyWarning, ProblemKind, Reason, Rule,
    RuleWarning, evaluate, evaluate_with_text, needs_text, regex_error, widens,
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
    fn context(&self) -> MessageContext<'_> {
        MessageContext {
            headers: &self.headers,
            delimiter: self.delimiter,
            sender_verified: self.verified,
        }
    }
    fn needs_text(&self, policy: &Policy) -> bool {
        needs_text(policy, &self.context())
    }
    /// Решение с текстом письма (полным).
    fn with_text(&self, policy: &Policy, text: &str) -> Decision {
        evaluate_with_text(policy, &self.context(), &MessageText::new(text, true))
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

fn re(values: &[&str]) -> Condition {
    cond(Field::Subject, Op::MatchesRegex, values)
}

fn not_re(values: &[&str]) -> Condition {
    cond(Field::Subject, Op::NotMatchesRegex, values)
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

// --- Регулярные выражения в теме ---------------------------------------------------------

#[test]
fn subject_regex_matches() {
    let policy = one(vec![re(&[r"^invoice\s+#\d+$", r"счёт\s+№\d+"])]);
    assert!(mail().subject("Invoice #42").allowed(&policy));
    assert!(mail().subject("INVOICE   #7").allowed(&policy));
    assert!(mail().subject("Ваш СЧЁТ №15 готов").allowed(&policy));
    // Префиксы ответа не срезаются: выражение проверяет тему как есть.
    assert!(!mail().subject("Re: Invoice #42").allowed(&policy));
    assert!(!mail().subject("Invoice #42 and more").allowed(&policy));
    // «ё» и «е» в выражении различаются, нормализации нет.
    assert!(!mail().subject("Счет №15").allowed(&policy));
    assert!(!mail().allowed(&policy));

    let case = one(vec![re(&["(?-i)Invoice"])]);
    assert!(mail().subject("Invoice").allowed(&case));
    assert!(!mail().subject("invoice").allowed(&case));
}

#[test]
fn subject_regex_not_matches() {
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        not_re(&[r"\b(code|код)\b", r"\d{6}"]),
    ]);
    assert!(mail().subject("Weekly report").allowed(&policy));
    assert!(!mail().subject("Your code is ready").allowed(&policy));
    assert!(!mail().subject("Login 123456").allowed(&policy));
    assert!(mail().subject("Codes of conduct").allowed(&policy));
    // Пустая тема не совпадает с выражениями: исключение выполнено.
    assert!(mail().allowed(&policy));
}

#[test]
fn invalid_regex_never_holds() {
    for c in [
        re(&["(unclosed"]),
        not_re(&["(unclosed"]),
        re(&[r"\w{300}\w{300}"]),
        not_re(&[" "]),
        re(&[&"a".repeat(400)]),
        cond(Field::Sender, Op::MatchesRegex, &["example"]),
        cond(Field::Folder, Op::NotMatchesRegex, &["Spam"]),
        cond(Field::Text, Op::MatchesRegex, &["x"]),
    ] {
        let policy = one(vec![is(Field::Folder, &["INBOX"]), c.clone()]);
        let message = mail().from("a@example.com").subject("x");
        assert!(!message.allowed(&policy), "{c:?}");
        assert!(!message.needs_text(&policy), "{c:?}");
    }
    // Негодное выражение среди годных не мешает им.
    let policy = one(vec![re(&["(", "^ok$"])]);
    assert!(mail().subject("ok").allowed(&policy));
}

#[test]
fn widens_regex_only_by_identical_expressions() {
    let a = one(vec![re(&["^a"])]);
    let ab = one(vec![re(&["^a", "^b"])]);
    assert!(!widens(&a, &a.clone()));
    assert!(!widens(&ab, &a));
    assert!(widens(&a, &ab));
    // Любая правка выражения — расширение, даже если оно «уже».
    assert!(widens(&a, &one(vec![re(&["^ab"])])));
    assert!(widens(&a, &one(vec![re(&["^A"])])));
    // Выражение и слова темы не сравниваются.
    assert!(widens(&one(vec![is(Field::Subject, &["a"])]), &a));
    assert!(widens(&a, &one(vec![is(Field::Subject, &["a"])])));

    let ex = one(vec![is(Field::Folder, &["INBOX"]), not_re(&["code"])]);
    let more = one(vec![
        is(Field::Folder, &["INBOX"]),
        not_re(&["code", "пароль"]),
    ]);
    assert!(!widens(&ex, &more));
    assert!(widens(&more, &ex));
    assert!(widens(
        &ex,
        &one(vec![is(Field::Folder, &["INBOX"]), not_re(&["cod"])])
    ));
    // Правило только с ошибочными выражениями ничего не разрешает: и не расширяет, и не
    // покрывает годное.
    let bad = one(vec![re(&["("])]);
    assert!(!widens(&a, &bad));
    assert!(widens(&bad, &a));
}

#[test]
fn validate_regex() {
    let policy = rules(vec![
        rule("a", vec![re(&[r"^invoice \d+$"]), not_re(&["code"])]),
        rule("b", vec![re(&["(unclosed", "ok", r"\w{300}\w{300}"])]),
        rule(
            "c",
            vec![cond(Field::Sender, Op::MatchesRegex, &["(", "x"])],
        ),
        rule("d", vec![re(&[&"a".repeat(400)])]),
    ]);
    let problems: Vec<_> = policy
        .validate()
        .into_iter()
        .map(|p| (p.rule, p.value, p.kind))
        .collect();
    assert_eq!(
        problems,
        vec![
            (Some(1), Some(0), ProblemKind::InvalidRegex),
            (Some(1), Some(2), ProblemKind::InvalidRegex),
            (Some(2), None, ProblemKind::RegexNotSubject),
            (Some(3), Some(0), ProblemKind::ValueTooLong),
        ]
    );
    assert_eq!(
        regex_error("(unclosed").as_deref(),
        Some("invalid regular expression: unclosed group")
    );
    assert_eq!(
        regex_error(r"\w{300}\w{300}").as_deref(),
        Some("the regular expression is too large")
    );
    assert_eq!(regex_error(r"^ok\d+$"), None);
    // Выражение по теме — поле, которое задаёт отправитель.
    assert_eq!(
        r(vec![re(&["^x"])]).warnings(),
        vec![RuleWarning::SenderControlledOnly]
    );
}

#[test]
fn policy_json_format() {
    let policy = rules(vec![rule(
        "a",
        vec![
            re(&["^x"]),
            not(Field::Text, &["пароль"]),
            is(Field::Folder, &["INBOX"]),
        ],
    )]);
    let json = serde_json::to_value(&policy).unwrap();
    assert_eq!(json["format"], 1);
    let conditions = &json["rules"][0]["conditions"];
    assert_eq!(conditions[0]["field"], "subject");
    assert_eq!(conditions[0]["op"], "matches_regex");
    assert_eq!(conditions[1]["field"], "text");
    assert_eq!(conditions[1]["op"], "not_matches");
    let back: Policy = serde_json::from_value(json).unwrap();
    assert_eq!(back, policy);
    // Политика старого вида читается как раньше.
    let old: Policy = serde_json::from_str(
        r#"{"format":1,"mode":"rules","rules":[{"id":"a","name":"A","conditions":[
            {"field":"subject","op":"not_matches","values":["x"]}]}]}"#,
    )
    .unwrap();
    assert_eq!(old.rules[0].conditions[0].op, Op::NotMatches);
    // Незнакомая проверка или поле — ошибка разбора, а не тихо другое условие: старая
    // версия программы на новой политике так же откажется и возьмёт минимальную.
    for unknown in [
        r#"{"rules":[{"id":"a","name":"A","conditions":[{"field":"subject","op":"fuzzy","values":["x"]}]}]}"#,
        r#"{"rules":[{"id":"a","name":"A","conditions":[{"field":"body","op":"matches","values":["x"]}]}]}"#,
    ] {
        assert!(
            serde_json::from_str::<Policy>(unknown).is_err(),
            "{unknown}"
        );
    }
}

// --- Текст письма ------------------------------------------------------------------------

#[test]
fn text_condition_needs_the_text_only_after_other_conditions() {
    let policy = one(vec![
        verified(is(Field::Sender, &["example.com"])),
        is(Field::Text, &["акт сверки"]),
    ]);
    let good = mail().from("a@example.com").verified();
    // Без текста правило не выполняется: решение по заголовкам — скрыто.
    assert!(!good.allowed(&policy));
    assert!(good.needs_text(&policy));
    assert!(
        good.with_text(&policy, "Высылаю Акт  сверки за май.")
            .allowed
    );
    assert!(!good.with_text(&policy, "Высылаю акт и сверки").allowed);
    assert!(!good.with_text(&policy, "").allowed);
    // Остальные условия не выполнены — текст не нужен и не помогает.
    let stranger = mail().from("a@example.org").verified();
    assert!(!stranger.needs_text(&policy));
    assert!(!stranger.with_text(&policy, "акт сверки").allowed);
    let unverified = mail().from("a@example.com");
    assert!(!unverified.needs_text(&policy));
}

#[test]
fn text_is_not_needed_when_headers_already_allow() {
    let policy = rules(vec![
        rule(
            "text",
            vec![is(Field::Folder, &["INBOX"]), is(Field::Text, &["отчёт"])],
        ),
        rule("folder", vec![is(Field::Folder, &["INBOX"])]),
    ]);
    let message = mail();
    assert!(message.allowed(&policy));
    assert!(!message.needs_text(&policy));
    assert_eq!(
        message.decide(&policy).reason,
        Reason::Rule {
            id: "folder".into(),
            name: "rule folder".into(),
        }
    );
    // С текстом причина — первое подошедшее по порядку правило.
    let only_text = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Text, &["отчёт"]),
    ]);
    assert_eq!(
        message.with_text(&only_text, "Отчет готов").reason,
        Reason::Rule {
            id: "r".into(),
            name: "rule r".into(),
        }
    );
    // «Можно всё» текст не требует.
    let all = Policy {
        mode: Mode::All,
        ..only_text.clone()
    };
    assert!(!message.needs_text(&all));
    // Выключенное правило текст не требует.
    let off = rules(vec![disabled(rule(
        "t",
        vec![is(Field::Folder, &["INBOX"]), is(Field::Text, &["x"])],
    ))]);
    assert!(!message.needs_text(&off));
    // Правило с негодным условием не может выполниться — текст не нужен.
    let broken = one(vec![is(Field::Text, &["x"]), is(Field::Sender, &["a@"])]);
    assert!(!message.needs_text(&broken));
}

#[test]
fn text_words_follow_subject_rules() {
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Text, &["счёт"]),
    ]);
    let m = mail();
    assert!(m.with_text(&policy, "Ваш СЧЕТ готов").allowed);
    assert!(m.with_text(&policy, "ＳＣＨ счёт-фактура").allowed);
    assert!(!m.with_text(&policy, "Счётчик и пересчёт").allowed);
    // В тексте префиксы ответа не срезаются (это не тема).
    let re = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Text, &["re"]),
    ]);
    assert!(m.with_text(&re, "Re: hello").allowed);
}

#[test]
fn text_not_contains_needs_the_whole_text() {
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        not(Field::Text, &["пароль", "password"]),
    ]);
    let m = mail();
    assert!(m.needs_text(&policy));
    assert!(m.with_text(&policy, "Отчёт за май").allowed);
    assert!(!m.with_text(&policy, "Ваш пароль: 123").allowed);
    assert!(m.with_text(&policy, "").allowed);
    // Текст неполный (письмо обрезано или не разобралось): «не содержит» не доказано.
    let partial = MessageText::new("Отчёт за май", false);
    assert!(!evaluate_with_text(&policy, &m.context(), &partial).allowed);
    let unreadable = MessageText::default();
    assert!(!evaluate_with_text(&policy, &m.context(), &unreadable).allowed);
    assert!(!unreadable.is_complete());
    // А «содержит» по неполному тексту доказано.
    let contains = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Text, &["май"]),
    ]);
    assert!(evaluate_with_text(&contains, &m.context(), &partial).allowed);
}

#[test]
fn text_from_message_bytes() {
    let raw = b"From: a@example.com\r\nSubject: x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello Report\r\n";
    let text = MessageText::from_message(raw, false);
    assert!(text.is_complete());
    let policy = one(vec![
        is(Field::Folder, &["INBOX"]),
        is(Field::Text, &["report"]),
    ]);
    assert!(evaluate_with_text(&policy, &mail().context(), &text).allowed);
    // Обрезанное письмо — неполный текст.
    assert!(!MessageText::from_message(raw, true).is_complete());
    // Debug не показывает слова текста.
    assert!(!format!("{text:?}").contains("Report"));
}

#[test]
fn widens_text_like_subject() {
    let word = one(vec![is(Field::Text, &["счёт"])]);
    let phrase = one(vec![is(Field::Text, &["счёт за март"])]);
    assert!(!widens(&word, &phrase));
    assert!(widens(&phrase, &word));
    // Текст и тема — разные поля.
    assert!(widens(&word, &one(vec![is(Field::Subject, &["счёт"])])));
    assert!(widens(&one(vec![is(Field::Subject, &["счёт"])]), &word));
    let ex = one(vec![
        is(Field::Folder, &["Work"]),
        not(Field::Text, &["код"]),
    ]);
    let fewer = one(vec![is(Field::Folder, &["Work"])]);
    assert!(widens(&ex, &fewer));
    assert!(!widens(&fewer, &ex));
    assert!(!widens(
        &ex,
        &one(vec![
            is(Field::Folder, &["Work"]),
            not(Field::Text, &["код", "пароль"])
        ])
    ));
}

#[test]
fn validate_and_warn_text() {
    let policy = rules(vec![
        rule("a", vec![is(Field::Text, &["акт сверки"])]),
        rule("b", vec![is(Field::Text, &["..."])]),
        rule("c", vec![verified(is(Field::Text, &["x"]))]),
    ]);
    assert_eq!(
        kinds(&policy),
        vec![
            ProblemKind::InvalidValue,
            ProblemKind::RequireVerifiedNotSender
        ]
    );
    // Текст задаёт отправитель: не надёжное условие.
    assert_eq!(
        r(vec![is(Field::Text, &["x"])]).warnings(),
        vec![RuleWarning::SenderControlledOnly]
    );
    assert_eq!(
        r(vec![is(Field::Text, &["x"]), is(Field::Folder, &["Work"])]).warnings(),
        vec![]
    );
}

// --- Ручные отметки ----------------------------------------------------------------------

impl Mail {
    fn at(mut self, folder: &str, uid_validity: u32, uid: u32) -> Self {
        self.headers.id = MessageRef {
            folder: folder.into(),
            uid_validity,
            uid,
        };
        self
    }
    fn message_id(mut self, id: &str) -> Self {
        self.headers.fields.message_id = Some(id.into());
        self
    }
    fn replying_to(mut self, ids: &[&str]) -> Self {
        self.headers.fields.references = ids.iter().map(|i| i.to_string()).collect();
        self.headers.fields.in_reply_to = ids.last().map(|i| i.to_string()).into_iter().collect();
        self
    }
}

fn marked(message_id: &str, folder: &str, uid: u32) -> MarkedMessage {
    MarkedMessage {
        message_id: message_id.into(),
        folder: folder.into(),
        uid_validity: 1,
        uid,
    }
}

fn mark(id: &str, kind: MarkKind, messages: Vec<MarkedMessage>) -> Mark {
    Mark {
        id: id.into(),
        kind,
        label: format!("label {id}"),
        thread_root: messages.first().map(|m| m.message_id.clone()),
        messages,
        follow_replies: false,
        created: 0,
    }
}

fn with_marks(marks: Vec<Mark>) -> Policy {
    Policy {
        marks,
        ..Policy::default()
    }
}

#[test]
fn marked_message_is_allowed_by_place_and_message_id() {
    let policy = with_marks(vec![mark(
        "mark-1",
        MarkKind::Message,
        vec![marked("a@example.com", "INBOX", 5)],
    )]);
    let original = mail().at("INBOX", 1, 5).message_id("a@example.com");
    assert_eq!(
        original.decide(&policy),
        Decision {
            allowed: true,
            reason: Reason::Mark {
                id: "mark-1".into(),
                label: "label mark-1".into()
            }
        }
    );
    // `INBOX` — без учёта регистра, как в IMAP.
    assert!(
        mail()
            .at("inbox", 1, 5)
            .message_id("a@example.com")
            .allowed(&policy)
    );
    // Подделка: тот же Message-ID у другого письма (другой UID) не проходит.
    assert!(
        !mail()
            .at("INBOX", 1, 6)
            .message_id("a@example.com")
            .allowed(&policy)
    );
    // Другая папка, сменившийся UIDVALIDITY, другой или пустой Message-ID — тоже.
    assert!(
        !mail()
            .at("Archive", 1, 5)
            .message_id("a@example.com")
            .allowed(&policy)
    );
    assert!(
        !mail()
            .at("INBOX", 2, 5)
            .message_id("a@example.com")
            .allowed(&policy)
    );
    assert!(
        !mail()
            .at("INBOX", 1, 5)
            .message_id("b@example.com")
            .allowed(&policy)
    );
    assert!(!mail().at("INBOX", 1, 5).allowed(&policy));
    // «Можно всё» — причина прежняя.
    let all = Policy {
        mode: Mode::All,
        ..policy
    };
    assert_eq!(original.decide(&all).reason, Reason::AllMode);
}

#[test]
fn rules_come_first_in_the_reason() {
    let mut policy = with_marks(vec![mark(
        "mark-1",
        MarkKind::Message,
        vec![marked("a@example.com", "INBOX", 5)],
    )]);
    policy
        .rules
        .push(rule("inbox", vec![is(Field::Folder, &["INBOX"])]));
    let decision = mail()
        .at("INBOX", 1, 5)
        .message_id("a@example.com")
        .decide(&policy);
    assert!(matches!(decision.reason, Reason::Rule { .. }));
}

#[test]
fn thread_mark_does_not_follow_new_replies_by_default() {
    let mut thread = mark(
        "mark-1",
        MarkKind::Thread,
        vec![
            marked("a@example.com", "INBOX", 1),
            marked("b@example.com", "INBOX", 2),
        ],
    );
    let reply = mail()
        .at("INBOX", 1, 9)
        .message_id("new@example.org")
        .replying_to(&["a@example.com", "b@example.com"]);
    assert!(!reply.allowed(&with_marks(vec![thread.clone()])));
    // С флагом — ответ в папке отметки виден, в другой папке — нет.
    thread.follow_replies = true;
    let policy = with_marks(vec![thread]);
    assert!(reply.allowed(&policy));
    assert!(!reply.clone().at("Spam", 1, 9).allowed(&policy));
    assert!(
        !mail()
            .at("INBOX", 1, 10)
            .message_id("other@example.org")
            .replying_to(&["x@example.net"])
            .allowed(&policy)
    );
    assert_eq!(
        policy.warnings(),
        [PolicyWarning::Mark {
            mark: 0,
            label: "label mark-1".into(),
            warning: MarkWarning::FollowsReplies
        }]
    );
}

#[test]
fn building_marks_binds_messages_to_their_place() {
    let original = mail()
        .at("INBOX", 3, 7)
        .message_id("b@example.com")
        .subject("Re: Plan")
        .replying_to(&["a@example.com"]);
    let single = message_mark("mark-1".into(), &original.headers, 42).unwrap();
    assert_eq!(
        single.messages,
        [MarkedMessage {
            message_id: "b@example.com".into(),
            folder: "INBOX".into(),
            uid_validity: 3,
            uid: 7,
        }]
    );
    assert_eq!(single.label, "Re: Plan");
    assert!(message_mark("mark-1".into(), &mail().headers, 0).is_none());

    let root = mail().at("Sent", 3, 1).message_id("a@example.com");
    let unrelated = mail().at("INBOX", 3, 8).message_id("z@example.net");
    let no_id = mail().at("INBOX", 3, 9).replying_to(&["a@example.com"]);
    let (thread, skipped) = thread_mark(
        "mark-2".into(),
        &original.headers,
        &[
            root.headers.clone(),
            unrelated.headers.clone(),
            no_id.headers.clone(),
            original.headers.clone(),
        ],
        0,
    )
    .unwrap();
    // Корень цепочки — первый из References.
    assert_eq!(thread.thread_root.as_deref(), Some("a@example.com"));
    assert_eq!(skipped, 1);
    let places: Vec<(&str, u32)> = thread
        .messages
        .iter()
        .map(|m| (m.folder.as_str(), m.uid))
        .collect();
    assert_eq!(places, [("INBOX", 7), ("Sent", 1)]);

    // Gmail: цепочка по X-GM-THRID.
    let mut gmail = original.clone();
    gmail.headers.thread_id = Some("t1".into());
    let mut copy = mail()
        .at("[Gmail]/All Mail", 4, 70)
        .message_id("b@example.com");
    copy.headers.thread_id = Some("t1".into());
    let (thread, _) = thread_mark(
        "mark-3".into(),
        &gmail.headers,
        &[copy.headers.clone(), root.headers.clone()],
        0,
    )
    .unwrap();
    assert_eq!(thread.messages.len(), 2);
    assert_eq!(thread.message_count(), 1);

    assert_eq!(next_mark_id(&[single, thread]), "mark-4");
}

#[test]
fn widens_with_marks() {
    let one = mark(
        "mark-1",
        MarkKind::Thread,
        vec![marked("a@example.com", "INBOX", 1)],
    );
    let base = with_marks(vec![one.clone()]);
    assert!(widens(&Policy::default(), &base));
    assert!(!widens(&base, &base));
    // Снятие отметки — сужение; из «Можно всё» — тоже.
    assert!(!widens(&base, &Policy::default()));
    let all = Policy {
        mode: Mode::All,
        ..Policy::default()
    };
    assert!(!widens(&all, &base));
    // Другое место того же Message-ID — новое письмо.
    let moved = with_marks(vec![mark(
        "mark-1",
        MarkKind::Thread,
        vec![marked("a@example.com", "INBOX", 2)],
    )]);
    assert!(widens(&base, &moved));
    // Подпись и время отметки на доступ не влияют.
    let mut relabeled = one.clone();
    relabeled.label = "other".into();
    relabeled.created = 99;
    relabeled.id = "mark-7".into();
    assert!(!widens(&base, &with_marks(vec![relabeled])));
    // Новые ответы — расширение, их выключение — нет.
    let mut follows = one;
    follows.follow_replies = true;
    let following = with_marks(vec![follows.clone()]);
    assert!(widens(&base, &following));
    assert!(!widens(&following, &base));
    assert!(!widens(&following, &following));
    let mut wider = follows;
    wider.messages.push(marked("b@example.com", "Sent", 3));
    assert!(widens(&following, &with_marks(vec![wider])));
}

#[test]
fn mark_problems() {
    let good = mark(
        "mark-1",
        MarkKind::Message,
        vec![marked("a@example.com", "INBOX", 1)],
    );
    assert!(with_marks(vec![good.clone()]).validate().is_empty());
    let mut empty = good.clone();
    empty.messages.clear();
    let mut bad = good.clone();
    bad.id = "mark-2".into();
    bad.messages[0].uid = 0;
    bad.follow_replies = true;
    let problems = with_marks(vec![good.clone(), good, empty, bad]).validate();
    let kinds: Vec<(Option<usize>, ProblemKind)> =
        problems.iter().map(|p| (p.mark, p.kind)).collect();
    assert_eq!(
        kinds,
        [
            (Some(1), ProblemKind::Mark(MarkProblem::DuplicateId)),
            (Some(2), ProblemKind::Mark(MarkProblem::DuplicateId)),
            (Some(2), ProblemKind::Mark(MarkProblem::NoMessages)),
            (Some(3), ProblemKind::Mark(MarkProblem::BadMessage)),
            (
                Some(3),
                ProblemKind::Mark(MarkProblem::FollowRepliesNotThread)
            ),
        ]
    );
    assert_eq!(
        problems[2].to_string(),
        "mark 3: the mark has no messages and allows nothing"
    );
}

#[test]
fn marks_are_stored_only_when_present() {
    let json = serde_json::to_string(&Policy::default()).unwrap();
    assert!(!json.contains("marks"), "{json}");
    // Политика прежнего формата (без отметок) читается.
    let old: Policy = serde_json::from_str(r#"{"format":1,"mode":"rules","rules":[]}"#).unwrap();
    assert!(old.marks.is_empty());
    let policy = with_marks(vec![mark(
        "mark-1",
        MarkKind::Thread,
        vec![marked("a@example.com", "INBOX", 1)],
    )]);
    let json = serde_json::to_string(&policy).unwrap();
    assert!(json.contains(r#""kind":"thread""#), "{json}");
    assert!(!json.contains("follow_replies"), "{json}");
    assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
}
