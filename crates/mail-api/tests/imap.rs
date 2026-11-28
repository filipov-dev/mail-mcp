//! IMAP-клиент против поддельного сервера: вход, папки, поиск, заголовки, тела, сбои.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use mail_api::MailError;
use mail_api::account::{AccountConfig, AuthMethod, Provider};
use mail_api::auth::{ImapAuth, ImapLogin};
use mail_api::imap::{ImapOptions, ImapStore, TlsRoots};
use mail_api::message::MessageRef;
use mail_api::store::{MailStore, SearchExpr, ServerSearch};
use support::fake_imap::{FakeFolder, FakeMessage, FakeServer, Script};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Login {
    Password(&'static str),
    Token(&'static str),
}

/// Источник данных для входа: по очереди, следующий — после каждого `rejected`.
struct TestAuth {
    logins: Vec<Login>,
    index: AtomicUsize,
    rejected: AtomicUsize,
}

impl TestAuth {
    fn new(logins: Vec<Login>) -> Arc<Self> {
        Arc::new(Self {
            logins,
            index: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
        })
    }

    fn password() -> Arc<Self> {
        Self::new(vec![Login::Password("secret")])
    }

    fn rejected(&self) -> usize {
        self.rejected.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ImapAuth for TestAuth {
    async fn login(&self) -> Result<ImapLogin, MailError> {
        let index = self.index.load(Ordering::SeqCst).min(self.logins.len() - 1);
        let username = "user@example.test".to_string();
        Ok(match self.logins[index] {
            Login::Password(password) => ImapLogin::Password {
                username,
                password: Zeroizing::new(password.into()),
            },
            Login::Token(token) => ImapLogin::XOAuth2 {
                username,
                access_token: Zeroizing::new(token.into()),
            },
        })
    }

    async fn rejected(&self) {
        self.rejected.fetch_add(1, Ordering::SeqCst);
        self.index.fetch_add(1, Ordering::SeqCst);
    }
}

fn account(port: u16) -> AccountConfig {
    AccountConfig {
        provider: Provider::Custom,
        host: "127.0.0.1".into(),
        port,
        username: "user@example.test".into(),
        auth: AuthMethod::AppPassword,
        oauth_client_id: None,
        oauth_tenant: None,
        authserv_ids: Vec::new(),
    }
}

fn store_with(
    server: &FakeServer,
    auth: Arc<TestAuth>,
    tweak: impl FnOnce(&mut ImapOptions),
) -> ImapStore {
    let mut options = ImapOptions {
        tls: TlsRoots::Custom(server.client_config()),
        ..ImapOptions::default()
    };
    tweak(&mut options);
    ImapStore::new(&account(server.port), auth, options).expect("store")
}

fn store(server: &FakeServer) -> ImapStore {
    store_with(server, TestAuth::password(), |_| {})
}

fn messages(count: u32) -> Vec<FakeMessage> {
    (1..=count)
        .map(|uid| {
            FakeMessage::new(
                uid,
                &format!("sender{uid}@example.test"),
                &format!("Subject {uid}"),
                "body",
            )
        })
        .collect()
}

#[tokio::test]
async fn password_login_and_cyrillic_folders() {
    let server = FakeServer::start(Script {
        capabilities: "IMAP4rev1 SPECIAL-USE LIST-EXTENDED".into(),
        folders: vec![
            FakeFolder::new("INBOX", "\\HasNoChildren", 1),
            FakeFolder::new("&BCAEMAQxBD4EQgQw-", "\\HasNoChildren", 2).with_messages(messages(3)),
            FakeFolder::new("Tom &- Jerry", "\\HasNoChildren", 3),
            FakeFolder::new("[Gmail]", "\\Noselect \\HasChildren", 4),
            FakeFolder::new("[Gmail]/&BB4EQgQ,BEAEMAQyBDsENQQ9BD0ESwQ1-", "\\Sent", 5),
            FakeFolder::new("[Gmail]/All Mail", "\\All \\HasNoChildren", 6),
        ],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    assert_eq!(server.connections(), 0, "the store connects lazily");

    let folders = store.folders().await.expect("folders");
    let names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "INBOX",
            "Работа",
            "Tom & Jerry",
            "[Gmail]",
            "[Gmail]/Отправленные",
            "[Gmail]/All Mail"
        ]
    );
    assert!(folders[0].selectable);
    assert!(!folders[3].selectable);
    assert_eq!(folders[4].special_use.as_deref(), Some("\\Sent"));
    assert_eq!(folders[5].special_use.as_deref(), Some("\\All"));
    assert_eq!(folders[1].special_use, None);
    assert_eq!(folders[1].delimiter.as_deref(), Some("/"));

    let uids = store
        .uids("Работа", &ServerSearch::default())
        .await
        .expect("uids");
    assert_eq!(uids.uid_validity, 2);
    assert_eq!(uids.uids, [1, 2, 3]);
    let uids = store
        .uids("Tom & Jerry", &ServerSearch::default())
        .await
        .expect("uids");
    assert!(uids.uids.is_empty());

    let commands = server.commands();
    assert_eq!(commands[0], r#"LOGIN "user@example.test" "secret""#);
    assert!(commands.contains(&r#"LIST "" "*" RETURN (SPECIAL-USE)"#.to_string()));
    assert!(commands.contains(&r#"EXAMINE "&BCAEMAQxBD4EQgQw-""#.to_string()));
    assert!(commands.contains(&r#"EXAMINE "Tom &- Jerry""#.to_string()));
    assert_eq!(server.commands_starting("UID SEARCH")[0], "UID SEARCH ALL");
    assert_eq!(server.connections(), 1, "one long-lived connection");
    server.assert_read_only();
}

#[tokio::test]
async fn check_reports_capabilities_and_folder_count() {
    let server = FakeServer::start(Script {
        folders: vec![
            FakeFolder::new("INBOX", "", 1),
            FakeFolder::new("Archive", "\\Archive", 2),
        ],
        ..Script::default()
    })
    .await;
    let report = store(&server).check().await.expect("check");
    assert_eq!(report.folders, 2);
    assert!(report.capabilities.contains(&"IMAP4REV1".to_string()));
    assert!(report.capabilities.contains(&"AUTH=XOAUTH2".to_string()));
    assert!(
        server.commands_starting("UID").is_empty(),
        "no messages read"
    );
    server.assert_read_only();
}

#[tokio::test]
async fn xoauth2_login() {
    let server = FakeServer::start(Script::default()).await;
    let auth = TestAuth::new(vec![Login::Token("token")]);
    let store = store_with(&server, auth.clone(), |_| {});
    store.check().await.expect("check");
    assert_eq!(auth.rejected(), 0);
    let commands = server.commands();
    assert_eq!(commands[0], "AUTHENTICATE XOAUTH2");
    assert_eq!(
        commands[1],
        "SASL user=user@example.test^Aauth=Bearer token^A^A"
    );
}

#[tokio::test]
async fn rejected_token_is_refreshed_once() {
    let server = FakeServer::start(Script {
        tokens: vec!["fresh".into()],
        ..Script::default()
    })
    .await;
    let auth = TestAuth::new(vec![Login::Token("stale"), Login::Token("fresh")]);
    let store = store_with(&server, auth.clone(), |_| {});
    store.check().await.expect("check after refresh");
    assert_eq!(auth.rejected(), 1);
    assert_eq!(server.connections(), 2, "the retry uses a new connection");
    assert!(
        server.commands().contains(&"SASL-EMPTY".to_string()),
        "the client answers the error challenge with an empty line"
    );
}

#[tokio::test]
async fn second_rejection_is_an_auth_error_without_secrets() {
    let server = FakeServer::start(Script::default()).await;
    let auth = TestAuth::new(vec![
        Login::Password("wrong-one"),
        Login::Password("wrong-two"),
    ]);
    let store = store_with(&server, auth.clone(), |_| {});
    let error = store.folders().await.expect_err("rejected");
    assert!(matches!(error, MailError::Auth(_)), "{error:?}");
    let text = error.to_string();
    assert!(
        !text.contains("wrong-one") && !text.contains("wrong-two"),
        "{text}"
    );
    assert_eq!(auth.rejected(), 2);

    let auth = TestAuth::new(vec![Login::Token("bad"), Login::Token("worse")]);
    let store = store_with(&server, auth.clone(), |_| {});
    let error = store.folders().await.expect_err("rejected");
    assert!(matches!(error, MailError::Auth(_)), "{error:?}");
    assert!(!error.to_string().contains("worse"));
    assert_eq!(auth.rejected(), 2);
}

#[tokio::test]
async fn search_criteria_and_charset() {
    let mut list = vec![
        FakeMessage::new(3, "alice@example.test", "Отчёт за май", "текст"),
        FakeMessage::new(5, "bob@example.test", "Hello", "world"),
        FakeMessage::new(9, "alice@example.test", "Hi", "world"),
    ];
    list[2].thread_id = Some(42);
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 11).with_messages(list)],
        ..Script::default()
    })
    .await;
    let store = store(&server);

    let found = store
        .uids(
            "INBOX",
            &ServerSearch {
                from: Some("alice@example.test".into()),
                ..ServerSearch::default()
            },
        )
        .await
        .expect("search");
    assert_eq!(found.uid_validity, 11);
    assert_eq!(found.uids, [3, 9]);

    let found = store
        .uids(
            "INBOX",
            &ServerSearch {
                subject: Some("отчёт".into()),
                since: Some(760_060_800),
                before: Some(1_709_251_199),
                ..ServerSearch::default()
            },
        )
        .await
        .expect("search");
    assert_eq!(found.uids, [3]);

    let found = store
        .uids(
            "INBOX",
            &ServerSearch {
                header: vec![("Message-ID".into(), "<5@example.test>".into())],
                text: Some("world".into()),
                // Без X-GM-EXT-1 условие по цепочке не отправляется.
                gmail_thread_id: Some("42".into()),
                ..ServerSearch::default()
            },
        )
        .await
        .expect("search");
    assert_eq!(found.uids, [5]);

    assert_eq!(
        server.commands_starting("UID SEARCH"),
        [
            r#"UID SEARCH FROM "alice@example.test""#,
            "UID SEARCH CHARSET UTF-8 SUBJECT {10}отчёт SINCE 1-Feb-1994 BEFORE 29-Feb-2024",
            r#"UID SEARCH TEXT "world" HEADER "Message-ID" "<5@example.test>""#,
        ]
    );
    server.assert_read_only();
}

fn with_cc(mut message: FakeMessage, cc: &str) -> FakeMessage {
    let text = String::from_utf8(message.raw).unwrap();
    message.raw = text
        .replacen("\r\n", &format!("\r\nCc: {cc}\r\n"), 1)
        .into_bytes();
    message
}

/// Отбор по правилам: И, ИЛИ (префиксная цепочка), НЕ, скобки, литералы; «ни одного
/// письма» — без команды `SEARCH`; сервер, отклонивший отбор, — поиск без отбора.
#[tokio::test]
async fn filter_expression() {
    let list = vec![
        FakeMessage::new(1, "boss@corp.example", "Invoice May", "x"),
        FakeMessage::new(2, "boss@corp.example", "Hello", "x"),
        with_cc(
            FakeMessage::new(3, "other@example.org", "Отчёт", "x"),
            "team@example.net",
        ),
        FakeMessage::new(4, "spam@example.org", "Invoice", "x"),
    ];
    let folders = vec![FakeFolder::new("INBOX", "", 11).with_messages(list)];
    let server = FakeServer::start(Script {
        folders: folders.clone(),
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let filter = SearchExpr::Or(vec![
        SearchExpr::And(vec![
            SearchExpr::From("corp.example".into()),
            SearchExpr::Subject("invoice".into()),
        ]),
        SearchExpr::Or(vec![
            SearchExpr::Cc("team@example.net".into()),
            SearchExpr::Subject("отчёт".into()),
        ]),
        // Без меток (не Gmail) — ни одного письма.
        SearchExpr::IfLabels(Box::new(SearchExpr::From("spam@example.org".into()))),
    ]);
    let search = ServerSearch {
        filter: Some(filter.clone()),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &search).await.unwrap().uids, [1, 3]);

    // Отбор сочетается с условиями агента через И; НЕ на верхнем уровне.
    let search = ServerSearch {
        subject: Some("invoice".into()),
        filter: Some(SearchExpr::And(vec![
            SearchExpr::Not(Box::new(SearchExpr::From("spam".into()))),
            SearchExpr::And(vec![]),
        ])),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &search).await.unwrap().uids, [1]);

    // Ни одного письма: сервер не спрашивается, `UIDVALIDITY` — из `EXAMINE`.
    let nothing = ServerSearch {
        filter: Some(SearchExpr::Or(vec![SearchExpr::IfLabels(Box::new(
            SearchExpr::And(vec![]),
        ))])),
        ..ServerSearch::default()
    };
    let found = store.uids("INBOX", &nothing).await.unwrap();
    assert_eq!((found.uid_validity, found.uids.len()), (11, 0));

    // Набор UID (ручные отметки) — через ИЛИ с остальным отбором, подряд — диапазоном.
    let marked = ServerSearch {
        filter: Some(SearchExpr::Or(vec![
            SearchExpr::From("spam@example.org".into()),
            SearchExpr::Uids(vec![3, 2, 9]),
        ])),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &marked).await.unwrap().uids, [2, 3, 4]);

    assert_eq!(
        server.commands_starting("UID SEARCH"),
        [
            "UID SEARCH CHARSET UTF-8 OR (FROM \"corp.example\" SUBJECT \"invoice\") OR \
             CC \"team@example.net\" SUBJECT {10}отчёт",
            r#"UID SEARCH SUBJECT "invoice" NOT FROM "spam""#,
            r#"UID SEARCH OR FROM "spam@example.org" UID 2:3,9"#,
        ]
    );
    server.assert_read_only();

    // Сервер не знает `OR`: поиск повторяется без отбора (кандидатов больше, но не меньше).
    let strict = FakeServer::start(Script {
        folders,
        rejected_search_key: Some("OR".into()),
        ..Script::default()
    })
    .await;
    let store = self::store(&strict);
    let search = ServerSearch {
        from: Some("example".into()),
        filter: Some(filter),
        ..ServerSearch::default()
    };
    assert_eq!(
        store.uids("INBOX", &search).await.unwrap().uids,
        [1, 2, 3, 4]
    );
    let sent = strict.commands_starting("UID SEARCH");
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1], r#"UID SEARCH FROM "example""#);
}

/// Gmail: под `IfLabels` — вложенное выражение; тема, домены и заголовки отбор не сужают
/// (Gmail ищет словами).
#[tokio::test]
async fn filter_on_gmail() {
    let server = FakeServer::start(Script {
        capabilities: "IMAP4rev1 X-GM-EXT-1 AUTH=XOAUTH2".into(),
        folders: vec![FakeFolder::new("INBOX", "", 3).with_messages(messages(3))],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let search = ServerSearch {
        filter: Some(SearchExpr::Or(vec![
            SearchExpr::IfLabels(Box::new(SearchExpr::From("sender1@".into()))),
            SearchExpr::And(vec![
                SearchExpr::From("sender2@".into()),
                SearchExpr::Subject("Q3-report".into()),
                SearchExpr::Or(vec![
                    SearchExpr::To("example.test".into()),
                    SearchExpr::Header("Delivered-To".into(), "x@example.test".into()),
                ]),
            ]),
        ])),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &search).await.unwrap().uids, [1, 2]);
    // Тема под НЕ на Gmail — «не знаю»: НЕ ни одного письма — все письма, отбора нет.
    let search = ServerSearch {
        filter: Some(SearchExpr::Not(Box::new(SearchExpr::Subject("x".into())))),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &search).await.unwrap().uids, [1, 2, 3]);
    assert_eq!(
        server.commands_starting("UID SEARCH"),
        [
            r#"UID SEARCH OR FROM "sender1@" FROM "sender2@""#,
            "UID SEARCH ALL"
        ]
    );
}

#[tokio::test]
async fn filter_is_strict_for_mail_services() {
    // Почтовая служба без расширений Gmail: поиск по индексу, домены и заголовки не сужают.
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 3).with_messages(messages(3))],
        ..Script::default()
    })
    .await;
    let mut account = account(server.port);
    account.provider = Provider::Yandex;
    let options = ImapOptions {
        tls: TlsRoots::Custom(server.client_config()),
        ..ImapOptions::default()
    };
    let store = ImapStore::new(&account, TestAuth::password(), options).expect("store");
    let search = ServerSearch {
        filter: Some(SearchExpr::Or(vec![
            SearchExpr::From("sender1@example.test".into()),
            SearchExpr::And(vec![
                SearchExpr::From("sender2@example.test".into()),
                SearchExpr::Or(vec![
                    SearchExpr::To("me@example.test".into()),
                    SearchExpr::Header("Delivered-To".into(), "me@example.test".into()),
                ]),
            ]),
        ])),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &search).await.unwrap().uids, [1, 2]);
    let domain = ServerSearch {
        filter: Some(SearchExpr::From("example.test".into())),
        ..ServerSearch::default()
    };
    assert_eq!(store.uids("INBOX", &domain).await.unwrap().uids, [1, 2, 3]);
    assert_eq!(
        server.commands_starting("UID SEARCH"),
        [
            r#"UID SEARCH OR FROM "sender1@example.test" FROM "sender2@example.test""#,
            "UID SEARCH ALL"
        ]
    );
}

#[tokio::test]
async fn headers_are_fetched_in_batches_in_request_order() {
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 7).with_messages(messages(450))],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let mut wanted: Vec<u32> = (1..=450).rev().collect();
    wanted.insert(10, 9999);
    let headers = store.headers("INBOX", 7, &wanted).await.expect("headers");
    assert_eq!(headers.len(), 450, "the missing message is skipped");
    let got: Vec<u32> = headers.iter().map(|h| h.id.uid).collect();
    let expected: Vec<u32> = (1..=450).rev().collect();
    assert_eq!(got, expected);
    let first = &headers[0];
    assert_eq!(
        first.id,
        MessageRef {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 450
        }
    );
    let raw_len = FakeMessage::new(450, "sender450@example.test", "Subject 450", "body")
        .raw
        .len();
    assert_eq!(first.size, Some(u32::try_from(raw_len).unwrap()));
    assert!(first.labels.is_empty());
    assert_eq!(first.thread_id, None);

    assert_eq!(
        server.commands_starting("UID FETCH"),
        [
            "UID FETCH 1:200 (UID RFC822.SIZE BODY.PEEK[HEADER])",
            "UID FETCH 201:400 (UID RFC822.SIZE BODY.PEEK[HEADER])",
            "UID FETCH 401:450,9999 (UID RFC822.SIZE BODY.PEEK[HEADER])",
        ]
    );
    assert!(
        store
            .headers("INBOX", 7, &[])
            .await
            .expect("empty")
            .is_empty()
    );
    server.assert_read_only();
}

#[tokio::test]
async fn changed_uid_validity_finds_nothing() {
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 7).with_messages(messages(2))],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let uids = store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("uids");
    assert_eq!(uids.uid_validity, 7);
    server.set_uid_validity("INBOX", 8);

    assert!(
        store
            .headers("INBOX", 7, &[1, 2])
            .await
            .expect("headers")
            .is_empty()
    );
    let id = MessageRef {
        folder: "INBOX".into(),
        uid_validity: 7,
        uid: 1,
    };
    assert!(store.raw_message(&id, 1024).await.expect("raw").is_none());
    assert!(
        server.commands_starting("UID FETCH").is_empty(),
        "nothing is fetched with a stale UIDVALIDITY"
    );
    assert_eq!(
        store
            .headers("INBOX", 8, &[1, 2])
            .await
            .expect("headers")
            .len(),
        2
    );
}

#[tokio::test]
async fn raw_message_is_truncated_to_the_limit() {
    let body = "x".repeat(1000);
    let message = FakeMessage::new(4, "a@example.test", "Big", &body);
    let full = message.raw.clone();
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 7).with_messages(vec![message])],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let id = MessageRef {
        folder: "INBOX".into(),
        uid_validity: 7,
        uid: 4,
    };

    let raw = store
        .raw_message(&id, 100)
        .await
        .expect("raw")
        .expect("found");
    assert_eq!(raw.bytes, full[..100]);
    assert!(raw.truncated);
    assert_eq!(raw.size, Some(u32::try_from(full.len()).unwrap()));

    let raw = store
        .raw_message(&id, 1 << 20)
        .await
        .expect("raw")
        .expect("found");
    assert_eq!(raw.bytes, full);
    assert!(!raw.truncated);

    let missing = MessageRef {
        uid: 5,
        ..id.clone()
    };
    assert!(
        store
            .raw_message(&missing, 100)
            .await
            .expect("raw")
            .is_none()
    );
    let gone = MessageRef {
        folder: "Deleted".into(),
        ..id
    };
    assert!(store.raw_message(&gone, 100).await.expect("raw").is_none());

    assert_eq!(
        server.commands_starting("UID FETCH")[0],
        "UID FETCH 4 (UID RFC822.SIZE BODY.PEEK[]<0.100>)"
    );
    server.assert_read_only();
}

#[tokio::test]
async fn command_timeout_drops_the_connection() {
    let server = FakeServer::start(Script::default()).await;
    let store = store_with(&server, TestAuth::password(), |options| {
        options.command_timeout = Duration::from_millis(300);
    });
    store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("first call");
    server.delay_next("UID SEARCH", Duration::from_secs(3));
    let error = store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect_err("timeout");
    assert!(matches!(error, MailError::Timeout(_)), "{error:?}");
    assert!(error.to_string().contains("UID SEARCH"), "{error}");

    store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("works after reconnect");
    assert_eq!(server.connections(), 2);
}

#[tokio::test]
async fn lost_connection_is_reopened_once() {
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 7).with_messages(messages(2))],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("first call");
    server.drop_next("EXAMINE");
    let uids = store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("transparent reconnect");
    assert_eq!(uids.uids, [1, 2]);
    assert_eq!(server.connections(), 2);

    // Обрыв на только что открытом соединении не повторяется.
    let store = store_with(&server, TestAuth::password(), |_| {});
    server.drop_next("CAPABILITY");
    let error = store.folders().await.expect_err("lost during login");
    assert!(matches!(error, MailError::Connection(_)), "{error:?}");
}

#[tokio::test]
async fn gmail_extensions() {
    let mut list = messages(2);
    list[0].labels = vec![
        "\\Inbox".into(),
        "&BCAEMAQxBD4EQgQw-".into(),
        "Important".into(),
    ];
    list[0].thread_id = Some(1_234_567_890_123);
    list[1].thread_id = Some(77);
    let server = FakeServer::start(Script {
        capabilities: "IMAP4rev1 X-GM-EXT-1 AUTH=XOAUTH2".into(),
        folders: vec![FakeFolder::new("[Gmail]/All Mail", "\\All", 9).with_messages(list)],
        ..Script::default()
    })
    .await;
    let store = store(&server);
    let headers = store
        .headers("[Gmail]/All Mail", 9, &[1, 2])
        .await
        .expect("headers");
    assert_eq!(headers[0].labels, ["\\Inbox", "Работа", "Important"]);
    assert_eq!(headers[0].thread_id.as_deref(), Some("1234567890123"));
    assert_eq!(headers[1].thread_id.as_deref(), Some("77"));
    assert_eq!(
        server.commands_starting("UID FETCH"),
        ["UID FETCH 1:2 (UID RFC822.SIZE BODY.PEEK[HEADER] X-GM-LABELS X-GM-THRID)"]
    );

    let found = store
        .uids(
            "[Gmail]/All Mail",
            &ServerSearch {
                gmail_thread_id: Some("77".into()),
                ..ServerSearch::default()
            },
        )
        .await
        .expect("search");
    assert_eq!(found.uids, [2]);
    assert_eq!(
        server.commands_starting("UID SEARCH"),
        ["UID SEARCH X-GM-THRID 77"]
    );
    let error = store
        .uids(
            "[Gmail]/All Mail",
            &ServerSearch {
                gmail_thread_id: Some("1 OR ALL".into()),
                ..ServerSearch::default()
            },
        )
        .await
        .expect_err("not a number");
    assert!(matches!(error, MailError::Config(_)), "{error:?}");
    server.assert_read_only();
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let server = FakeServer::start(Script::default()).await;
    let store = store_with(&server, TestAuth::password(), |options| {
        options.tls = TlsRoots::Custom(server.untrusted_client_config());
    });
    let error = store.folders().await.expect_err("untrusted");
    assert!(matches!(error, MailError::Connection(_)), "{error:?}");
    assert!(error.to_string().contains("TLS"), "{error}");
    assert!(server.commands().is_empty());
}

#[tokio::test]
async fn oversized_response_is_an_error() {
    let mut big = FakeMessage::new(1, "a@example.test", "Big", "body");
    let mut raw = format!("X-Padding: {}\r\n", "p".repeat(8000)).into_bytes();
    raw.extend_from_slice(&big.raw);
    big.raw = raw;
    let server = FakeServer::start(Script {
        folders: vec![FakeFolder::new("INBOX", "", 7).with_messages(vec![big])],
        ..Script::default()
    })
    .await;
    let store = store_with(&server, TestAuth::password(), |options| {
        options.max_response_bytes = 2048;
    });
    let error = store
        .headers("INBOX", 7, &[1])
        .await
        .expect_err("too large");
    assert!(matches!(error, MailError::Protocol(_)), "{error:?}");
    assert!(error.to_string().contains("2048"), "{error}");
    assert!(
        !error.to_string().contains("ppp"),
        "no message content in errors"
    );
    store
        .uids("INBOX", &ServerSearch::default())
        .await
        .expect("works after reconnect");
}

#[tokio::test]
async fn unreachable_server_is_a_connection_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    let store = ImapStore::new(&account(port), TestAuth::password(), ImapOptions::default())
        .expect("constructing does not connect");
    let error = store.folders().await.expect_err("refused");
    assert!(matches!(error, MailError::Connection(_)), "{error:?}");
}
