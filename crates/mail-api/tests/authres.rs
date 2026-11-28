//! Проверка подписи отправителя на синтетических заголовках.

use mail_api::account::{AccountConfig, AuthMethod, Provider};
use mail_api::authres::{
    account_sender_verified, default_authserv_ids, sender_verified, trusted_authserv_ids,
    trusted_results,
};
use mail_api::message::HeaderFields;
use mail_api::parse::parse_header_fields;

fn fields(headers: &str) -> HeaderFields {
    parse_header_fields(
        format!("{headers}\n\nbody\n")
            .replace('\n', "\r\n")
            .as_bytes(),
    )
}

fn gmail() -> Vec<String> {
    vec!["mx.google.com".to_string()]
}

fn account(provider: Provider, authserv_ids: &[&str]) -> AccountConfig {
    AccountConfig {
        provider,
        host: "imap.example.net".into(),
        port: 993,
        username: "user@example.net".into(),
        auth: AuthMethod::AppPassword,
        oauth_client_id: None,
        oauth_tenant: None,
        authserv_ids: authserv_ids.iter().map(|id| id.to_string()).collect(),
    }
}

#[test]
fn genuine_dmarc_pass() {
    let f = fields(
        "Authentication-Results: mx.google.com;\n\
         \x20      dkim=pass header.i=@bank.example header.s=s1 header.b=xyz;\n\
         \x20      spf=pass (google.com: domain of b@bank.example designates 192.0.2.1 as permitted sender) smtp.mailfrom=b@bank.example;\n\
         \x20      dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=bank.example\n\
         From: Bank <noreply@Bank.Example>",
    );
    assert!(sender_verified(&f, &gmail()));
}

#[test]
fn dkim_only_relaxed_alignment() {
    // Яндекс: DMARC не пишет, только `header.i`.
    let trusted = vec!["*.yandex.net".to_string()];
    let f = fields(
        "Authentication-Results: mxfront2o.mail.yandex.net; spf=pass (mxfront2o.mail.yandex.net: domain of example.org designates 192.0.2.7 as permitted sender, rule=[ip4:192.0.2.0/24]) smtp.mail=info@example.org; dkim=pass header.i=@example.org\n\
         From: info@news.example.org",
    );
    assert!(sender_verified(&f, &trusted));

    // Подпись поддомена не подтверждает родительский домен.
    let f = fields(
        "Authentication-Results: mxfront2o.mail.yandex.net; dkim=pass header.d=news.example.org\n\
         From: info@example.org",
    );
    assert!(!sender_verified(&f, &trusted));
}

#[test]
fn forged_from_with_pass_of_other_domain() {
    let f = fields(
        "Authentication-Results: mx.google.com; dkim=pass header.i=@attacker.example; \
         spf=pass smtp.mailfrom=x@attacker.example; dmarc=pass header.from=attacker.example\n\
         From: Bank <noreply@bank.example>",
    );
    assert!(!sender_verified(&f, &gmail()));

    // Похожий домен — не родительский.
    let f = fields(
        "Authentication-Results: mx.google.com; dkim=pass header.d=ank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));
}

#[test]
fn failed_results_do_not_verify() {
    let f = fields(
        "Authentication-Results: mx.google.com; dkim=fail header.i=@bank.example; \
         dmarc=fail header.from=bank.example; spf=pass smtp.mailfrom=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));
}

#[test]
fn forged_header_below_genuine_one_is_ignored() {
    // Отправитель вписал «проверенный» заголовок с тем же authserv-id; настоящий выше.
    let f = fields(
        "Authentication-Results: mx.google.com; dkim=none; spf=softfail smtp.mailfrom=x@attacker.example; dmarc=fail header.from=bank.example\n\
         Received: from attacker.example by mx.google.com\n\
         Authentication-Results: mx.google.com; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));
    assert_eq!(trusted_results(&f, &gmail()).len(), 1);

    // Яндекс: подделка с другим именем сервера в том же домене тоже ниже блока.
    let trusted = vec!["*.yandex.net".to_string()];
    let f = fields(
        "Authentication-Results: mxfront1.mail.yandex.net; spf=pass smtp.mail=x@attacker.example\n\
         Authentication-Results: mxfront9.mail.yandex.net; dkim=pass header.i=@bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &trusted));
}

#[test]
fn foreign_headers_are_ignored() {
    // Чужой сервер «подтвердил» — не считается, даже если он выше.
    let f = fields(
        "Authentication-Results: relay.attacker.example; dmarc=pass header.from=bank.example\n\
         Authentication-Results: mx.google.com; dmarc=fail header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));

    // Внутренний заголовок другого сервера выше своего не мешает.
    let f = fields(
        "Authentication-Results: internal.filter.example; spam=no\n\
         Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(sender_verified(&f, &gmail()));
}

#[test]
fn missing_data() {
    assert!(!sender_verified(
        &fields("From: noreply@bank.example"),
        &gmail()
    ));
    assert!(!sender_verified(
        &fields("Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example"),
        &gmail()
    ));
    let f = fields(
        "Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &[]));
    assert!(!sender_verified(&HeaderFields::default(), &gmail()));
    // dmarc=pass без header.from и dkim=pass без домена.
    let f = fields(
        "Authentication-Results: mx.google.com; dmarc=pass; dkim=pass header.s=x\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));
}

#[test]
fn several_from_addresses() {
    let f = fields(
        "Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example, other@bank.example",
    );
    assert!(!sender_verified(&f, &gmail()));

    let f = fields(
        "Authentication-Results: mx.google.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example\n\
         From: evil@attacker.example",
    );
    assert!(!sender_verified(&f, &gmail()));
}

#[test]
fn icloud_block_of_headers() {
    let trusted: Vec<String> = default_authserv_ids(Provider::Icloud)
        .iter()
        .map(|id| id.to_string())
        .collect();
    let f = fields(
        "Authentication-Results: bimi.icloud.com; bimi=skipped reason=\"insufficient dmarc\"\n\
         Authentication-Results: dmarc.icloud.com; dmarc=fail header.from=bank.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dkim=none\n\
         Authentication-Results: spf.icloud.com; spf=fail smtp.mailfrom=x@attacker.example\n\
         Received: from attacker.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dkim=pass header.d=bank.example\n\
         From: noreply@bank.example",
    );
    assert_eq!(trusted_results(&f, &trusted).len(), 3);
    assert!(!sender_verified(&f, &trusted));

    let f = fields(
        "Authentication-Results: dmarc.icloud.com; dmarc=pass header.from=shop.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dkim=pass (2048-bit key) header.d=shop.example header.i=@shop.example header.b=abc\n\
         Authentication-Results: spf.icloud.com; spf=pass smtp.mailfrom=bounce@shop.example\n\
         From: Shop <orders@shop.example>",
    );
    assert!(sender_verified(&f, &trusted));
}

#[test]
fn account_defaults_and_overrides() {
    let gmail_account = account(Provider::Gmail, &[]);
    assert_eq!(trusted_authserv_ids(&gmail_account), ["mx.google.com"]);
    let custom = account(Provider::Custom, &[]);
    assert!(trusted_authserv_ids(&custom).is_empty());
    let own = account(Provider::Custom, &["*.mail.example.net"]);

    let f = fields(
        "Authentication-Results: mx3.mail.example.net; dkim=pass header.d=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(account_sender_verified(&f, &own));
    assert!(!account_sender_verified(&f, &custom));
    assert!(!account_sender_verified(&f, &gmail_account));
    assert!(account_sender_verified(
        &f,
        &account(Provider::Yandex, &["mx3.mail.example.net"])
    ));
    assert!(!account_sender_verified(
        &f,
        &account(Provider::Yandex, &[])
    ));
}

fn icloud() -> Vec<String> {
    default_authserv_ids(Provider::Icloud)
        .iter()
        .map(|id| id.to_string())
        .collect()
}

#[test]
fn icloud_trusts_only_its_checkers() {
    assert!(
        !icloud()
            .iter()
            .any(|id| id.starts_with("arc.") || id.starts_with("bimi."))
    );
    // Отправитель вписал bimi.icloud.com с dkim=pass ниже Received.
    let forged_below_received = fields(
        "Authentication-Results: dmarc.icloud.com; dmarc=fail header.from=bank.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dkim=none\n\
         Authentication-Results: spf.icloud.com; spf=fail smtp.mailfrom=x@attacker.example\n\
         Received: from attacker.example by p00-icloudmta.example\n\
         Authentication-Results: bimi.icloud.com; dkim=pass header.d=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&forged_below_received, &icloud()));
    // Даже если профиль доверяет всему *.icloud.com и Received между ними нет.
    let wide = vec!["*.icloud.com".to_string()];
    let forged_adjacent = fields(
        "Authentication-Results: dkim-verifier.icloud.com; dkim=none\n\
         Authentication-Results: bimi.icloud.com; dkim=pass header.d=bank.example; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&forged_adjacent, &wide));
    assert!(!sender_verified(&forged_adjacent, &icloud()));
    // dmarc от dkim-verifier и dkim от dmarc не принимаются.
    let wrong_methods = fields(
        "Authentication-Results: dmarc.icloud.com; dkim=pass header.d=bank.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(!sender_verified(&wrong_methods, &icloud()));
}

#[test]
fn icloud_missing_checker_is_not_filled_from_below_received() {
    // iCloud записал только dmarc и spf; отправитель вписал dkim-verifier ниже Received.
    let f = fields(
        "Authentication-Results: dmarc.icloud.com; dmarc=fail header.from=bank.example\n\
         Authentication-Results: spf.icloud.com; spf=fail smtp.mailfrom=x@attacker.example\n\
         Received: from attacker.example by p00-icloudmta.example\n\
         Authentication-Results: dkim-verifier.icloud.com; dkim=pass header.d=bank.example\n\
         From: noreply@bank.example",
    );
    assert_eq!(trusted_results(&f, &icloud()).len(), 2);
    assert!(!sender_verified(&f, &icloud()));
}

#[test]
fn provider_header_below_several_received() {
    // Gmail: свой A-R ниже нескольких Received.
    let f = fields(
        "Received: by 2002:a05:6000::1 with SMTP id x; Thu, 5 Nov 2026 03:00:00 -0800\n\
         Received: from mail.bank.example (mail.bank.example. [192.0.2.1]) by mx.google.com\n\
         Authentication-Results: mx.google.com; dkim=pass header.i=@bank.example; dmarc=pass header.from=bank.example\n\
         Received: by mail.bank.example\n\
         Authentication-Results: mx.google.com; dkim=pass header.d=attacker.example\n\
         From: noreply@bank.example",
    );
    assert_eq!(f.authentication_results_received_above, [2, 3]);
    assert!(sender_verified(&f, &gmail()));
}

#[test]
fn without_positions_block_is_one_header() {
    let mut f = fields(
        "Authentication-Results: dkim-verifier.icloud.com; dkim=none\n\
         Authentication-Results: dmarc.icloud.com; dmarc=pass header.from=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(sender_verified(&f, &icloud()));
    f.authentication_results_received_above.clear();
    assert_eq!(trusted_results(&f, &icloud()).len(), 1);
    assert!(!sender_verified(&f, &icloud()));
}

#[test]
fn outlook_has_no_default_authserv_id() {
    // Exchange Online пишет `Authentication-Results` без `authserv-id`: по умолчанию ему не
    // доверяем, и подпись отправителя не подтверждается.
    let outlook = account(Provider::Outlook, &[]);
    assert!(default_authserv_ids(Provider::Outlook).is_empty());
    assert!(trusted_authserv_ids(&outlook).is_empty());
    let f = fields(
        "Authentication-Results: spf=pass (sender IP is 192.0.2.1)\n\
         \x20smtp.mailfrom=bank.example; dkim=pass (signature was verified)\n\
         \x20header.d=bank.example;dmarc=pass action=none\n\
         \x20header.from=bank.example;compauth=pass reason=100\n\
         From: noreply@bank.example",
    );
    assert!(!account_sender_verified(&f, &outlook));

    // Свой шлюз перед ящиком со своим `authserv-id` задаётся в профиле.
    let gateway = account(Provider::Outlook, &["mx.gateway.example.net"]);
    let f = fields(
        "Authentication-Results: mx.gateway.example.net; dkim=pass header.d=bank.example\n\
         From: noreply@bank.example",
    );
    assert!(account_sender_verified(&f, &gateway));
}
