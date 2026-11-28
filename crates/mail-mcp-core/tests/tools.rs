//! MCP-инструменты через клиент `rmcp` поверх `tokio::io::duplex`: ящик — в памяти, политика —
//! со счётчиком чтений, журнал — файл во временном каталоге. Сети и системного хранилища нет.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use mail_api::MailError;
use mail_api::message::{Folder, MessageHeaders, MessageRef, RawMessage};
use mail_api::parse::parse_header_fields;
use mail_api::store::{FolderUids, MailStore, SearchExpr, ServerSearch};
use mail_mcp_core::journal::{FileJournal, Journal, JournalEntry, JournalError, JournalFilter};
use mail_mcp_core::message_id::MessageIds;
use mail_mcp_core::policy::{
    Condition, Field, Mark, MarkKind, MarkedMessage, Mode, Op, Policy, Reason, Rule,
};
use mail_mcp_core::policy_store::PolicySource;
use mail_mcp_core::server::{MailServer, ServerConfig, StoreProvider, StoreSession};
use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock};
use rmcp::service::RunningService;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};

// ---------------------------------------------------------------- ящик в памяти

struct Stored {
    folder: &'static str,
    uid: u32,
    raw: Vec<u8>,
    labels: Vec<String>,
    thread_id: Option<String>,
}

const UIDV: u32 = 7;

#[derive(Default)]
struct FakeStore {
    folders: Vec<Folder>,
    messages: Vec<Stored>,
    /// UID писем, которые скачивались целиком (`raw_message`).
    downloaded: Mutex<Vec<(String, u32)>>,
    /// Ящик недоступен: любая операция — ошибка.
    broken: bool,
    /// Сервер без отбора (`ServerSearch::filter` не учитывается): полный перебор.
    ignore_filter: bool,
    /// Сколько заголовков писем отдал ящик (`headers`).
    fetched_headers: AtomicUsize,
}

fn folder(name: &str, special_use: Option<&str>, selectable: bool) -> Folder {
    Folder {
        name: name.into(),
        delimiter: Some("/".into()),
        special_use: special_use.map(Into::into),
        selectable,
    }
}

fn headers_of(message: &Stored) -> MessageHeaders {
    MessageHeaders {
        id: MessageRef {
            folder: message.folder.into(),
            uid_validity: UIDV,
            uid: message.uid,
        },
        size: Some(message.raw.len() as u32),
        labels: message.labels.clone(),
        thread_id: message.thread_id.clone(),
        fields: parse_header_fields(&message.raw),
    }
}

fn contains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Значения заголовка `name` из сырого письма (без свёртки строк — тестовым письмам хватает).
fn header_values(raw: &[u8], name: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    head.split("\r\n")
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
        .collect()
}

impl FakeStore {
    fn check(&self) -> Result<(), MailError> {
        if self.broken {
            Err(MailError::Connection("the server is unreachable".into()))
        } else {
            Ok(())
        }
    }

    /// Ящик с метками (как Gmail): у писем есть метки или цепочки Gmail.
    fn has_labels(&self) -> bool {
        self.messages
            .iter()
            .any(|m| !m.labels.is_empty() || m.thread_id.is_some())
    }

    /// Отбор как на сервере: подстрока без учёта регистра в заголовке (тема — декодированная).
    fn filter_matches(&self, message: &Stored, expr: &SearchExpr) -> bool {
        let raw = &message.raw;
        let header = |name: &str| header_values(raw, name).join(" ");
        match expr {
            SearchExpr::And(items) => items.iter().all(|e| self.filter_matches(message, e)),
            SearchExpr::Or(items) => items.iter().any(|e| self.filter_matches(message, e)),
            SearchExpr::Not(inner) => !self.filter_matches(message, inner),
            SearchExpr::IfLabels(inner) => self.has_labels() && self.filter_matches(message, inner),
            SearchExpr::From(v) => contains(&header("From"), v),
            SearchExpr::To(v) => contains(&header("To"), v),
            SearchExpr::Cc(v) => contains(&header("Cc"), v),
            SearchExpr::Subject(v) => {
                contains(parse_header_fields(raw).subject.as_deref().unwrap_or(""), v)
            }
            SearchExpr::Header(name, v) => contains(&header(name), v),
            SearchExpr::Uids(uids) => uids.contains(&message.uid),
        }
    }

    fn matches(&self, message: &Stored, search: &ServerSearch) -> bool {
        let raw = &message.raw;
        let fields = parse_header_fields(raw);
        let header = |name: &str| header_values(raw, name).join(" ");
        (self.ignore_filter
            || search
                .filter
                .as_ref()
                .is_none_or(|f| self.filter_matches(message, f)))
            && search
                .from
                .as_ref()
                .is_none_or(|v| contains(&header("From"), v))
            && search
                .to
                .as_ref()
                .is_none_or(|v| contains(&header("To"), v))
            && search
                .subject
                .as_ref()
                .is_none_or(|v| contains(fields.subject.as_deref().unwrap_or(""), v))
            && search
                .text
                .as_ref()
                .is_none_or(|v| contains(&String::from_utf8_lossy(raw), v))
            && search
                .header
                .iter()
                .all(|(name, value)| contains(&header(name), value))
            && search
                .gmail_thread_id
                .as_ref()
                .is_none_or(|t| message.thread_id.as_ref() == Some(t))
            && search
                .since
                .is_none_or(|s| fields.date.is_some_and(|d| d / 86_400 >= s / 86_400))
            && search
                .before
                .is_none_or(|b| fields.date.is_some_and(|d| d / 86_400 < b / 86_400))
    }
}

#[async_trait]
impl MailStore for FakeStore {
    async fn folders(&self) -> Result<Vec<Folder>, MailError> {
        self.check()?;
        Ok(self.folders.clone())
    }

    async fn uids(&self, folder: &str, search: &ServerSearch) -> Result<FolderUids, MailError> {
        self.check()?;
        if !self.folders.iter().any(|f| f.name == folder) {
            return Err(MailError::Protocol(format!("no folder {folder}")));
        }
        let mut uids: Vec<u32> = self
            .messages
            .iter()
            .filter(|m| m.folder == folder && self.matches(m, search))
            .map(|m| m.uid)
            .collect();
        uids.sort_unstable();
        Ok(FolderUids {
            uid_validity: UIDV,
            uids,
        })
    }

    async fn headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageHeaders>, MailError> {
        self.check()?;
        if uid_validity != UIDV {
            return Ok(Vec::new());
        }
        let found: Vec<MessageHeaders> = uids
            .iter()
            .filter_map(|uid| {
                self.messages
                    .iter()
                    .find(|m| m.folder == folder && m.uid == *uid)
            })
            .map(headers_of)
            .collect();
        self.fetched_headers
            .fetch_add(found.len(), Ordering::SeqCst);
        Ok(found)
    }

    async fn raw_message(
        &self,
        id: &MessageRef,
        max_bytes: usize,
    ) -> Result<Option<RawMessage>, MailError> {
        self.check()?;
        self.downloaded
            .lock()
            .unwrap()
            .push((id.folder.clone(), id.uid));
        if id.uid_validity != UIDV {
            return Ok(None);
        }
        Ok(self
            .messages
            .iter()
            .find(|m| m.folder == id.folder && m.uid == id.uid)
            .map(|m| {
                let truncated = m.raw.len() > max_bytes;
                RawMessage {
                    bytes: m.raw[..m.raw.len().min(max_bytes)].to_vec(),
                    truncated,
                    size: Some(m.raw.len() as u32),
                }
            }))
    }
}

/// Поставщик ящика со счётчиком подключений и (по желанию) своими доверенными
/// `authserv-id`, как у настоящего поставщика из одобренных настроек.
struct Provider {
    store: Arc<FakeStore>,
    calls: AtomicUsize,
    authserv_ids: Mutex<Option<Vec<String>>>,
}

#[async_trait]
impl StoreProvider for Provider {
    async fn store(&self) -> Result<Arc<dyn MailStore>, MailError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.store.clone())
    }

    async fn session(&self) -> Result<StoreSession, MailError> {
        Ok(StoreSession {
            store: self.store().await?,
            authserv_ids: self.authserv_ids.lock().unwrap().clone(),
        })
    }
}

/// Политика со счётчиком чтений.
struct CountingPolicy {
    policy: Mutex<Policy>,
    reads: AtomicUsize,
}

impl PolicySource for CountingPolicy {
    fn current(&self) -> Policy {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.policy.lock().unwrap().clone()
    }
}

/// Журнал, в который нельзя записать.
struct BrokenJournal;

impl Journal for BrokenJournal {
    fn record(&self, _entry: &JournalEntry) -> Result<(), JournalError> {
        Err(JournalError("disk full".into()))
    }
    fn list(&self, _filter: &JournalFilter) -> Result<Vec<JournalEntry>, JournalError> {
        Ok(Vec::new())
    }
    fn prune(&self, _before: i64) -> Result<usize, JournalError> {
        Ok(0)
    }
}

// ---------------------------------------------------------------- письма

struct Mail<'a> {
    from: &'a str,
    subject: &'a str,
    message_id: &'a str,
    date: &'a str,
    in_reply_to: Option<&'a str>,
    references: &'a [&'a str],
    extra_headers: &'a [&'a str],
    body: &'a str,
}

const DEFAULT_MAIL: Mail<'static> = Mail {
    from: "alice@example.com",
    subject: "Hello",
    message_id: "x@example.com",
    date: "Mon, 02 Mar 2026 10:00:00 +0000",
    in_reply_to: None,
    references: &[],
    extra_headers: &[],
    body: "Plain body",
};

fn raw(mail: Mail<'_>) -> Vec<u8> {
    let mut text = String::new();
    for header in mail.extra_headers {
        text.push_str(header);
        text.push_str("\r\n");
    }
    text.push_str(&format!(
        "From: {}\r\nTo: me@example.net\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}>\r\n",
        mail.from, mail.subject, mail.date, mail.message_id
    ));
    if let Some(parent) = mail.in_reply_to {
        text.push_str(&format!("In-Reply-To: <{parent}>\r\n"));
    }
    if !mail.references.is_empty() {
        let refs: Vec<String> = mail.references.iter().map(|r| format!("<{r}>")).collect();
        text.push_str(&format!("References: {}\r\n", refs.join(" ")));
    }
    text.push_str("MIME-Version: 1.0\r\n");
    text.push_str(mail.body);
    text.into_bytes()
}

fn plain(body: &str) -> String {
    format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n")
}

fn with_attachment(name: &str) -> String {
    format!(
        "Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n\
         --b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee the report.\r\n\
         --b1\r\nContent-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nUkVQT1JULURBVEE=\r\n--b1--\r\n"
    )
}

fn stored(folder: &'static str, uid: u32, raw: Vec<u8>) -> Stored {
    Stored {
        folder,
        uid,
        raw,
        labels: Vec::new(),
        thread_id: None,
    }
}

/// Ящик: в INBOX письма Алисы (разрешены) и Мэллори (скрыты), в Sent — ответ владельца.
fn mailbox() -> FakeStore {
    let report_body = with_attachment("../report.bin");
    let reply_body = plain("Reply from Alice");
    let secret_body = plain("SECRET-BODY");
    let hidden_reply = plain("HIDDEN-REPLY");
    let sent_body = plain("My answer");
    FakeStore {
        folders: vec![
            folder("INBOX", None, true),
            folder("Sent", Some("\\Sent"), true),
            folder("[Gmail]", None, false),
            folder("Archive", None, true),
        ],
        messages: vec![
            stored(
                "INBOX",
                1,
                raw(Mail {
                    subject: "Report",
                    message_id: "a1@example.com",
                    date: "Mon, 02 Mar 2026 10:00:00 +0000",
                    body: &report_body,
                    ..DEFAULT_MAIL
                }),
            ),
            stored(
                "INBOX",
                2,
                raw(Mail {
                    from: "mallory@example.org",
                    subject: "Secret",
                    message_id: "m1@example.org",
                    date: "Tue, 03 Mar 2026 10:00:00 +0000",
                    body: &secret_body,
                    ..DEFAULT_MAIL
                }),
            ),
            stored(
                "INBOX",
                3,
                raw(Mail {
                    subject: "Re: Report",
                    message_id: "a2@example.com",
                    date: "Wed, 04 Mar 2026 10:00:00 +0000",
                    in_reply_to: Some("a1@example.com"),
                    references: &["a1@example.com"],
                    body: &reply_body,
                    ..DEFAULT_MAIL
                }),
            ),
            stored(
                "INBOX",
                4,
                raw(Mail {
                    from: "mallory@example.org",
                    subject: "Re: Report",
                    message_id: "m2@example.org",
                    date: "Thu, 05 Mar 2026 10:00:00 +0000",
                    in_reply_to: Some("a2@example.com"),
                    references: &["a1@example.com", "a2@example.com"],
                    body: &hidden_reply,
                    ..DEFAULT_MAIL
                }),
            ),
            stored(
                "Sent",
                1,
                raw(Mail {
                    from: "me@example.net",
                    subject: "Re: Report",
                    message_id: "s1@example.net",
                    date: "Tue, 03 Mar 2026 12:00:00 +0000",
                    in_reply_to: Some("a1@example.com"),
                    references: &["a1@example.com"],
                    body: &sent_body,
                    ..DEFAULT_MAIL
                }),
            ),
        ],
        ..FakeStore::default()
    }
}

fn condition(field: Field, values: &[&str]) -> Condition {
    Condition {
        field,
        op: Op::Matches,
        values: values.iter().map(|v| v.to_string()).collect(),
        require_verified: false,
        include_subfolders: false,
    }
}

fn rule(id: &str, conditions: Vec<Condition>) -> Rule {
    Rule {
        id: id.into(),
        name: format!("rule {id}"),
        enabled: true,
        conditions,
    }
}

/// Разрешены письма Алисы и папка отправленных.
fn rules_policy() -> Policy {
    Policy {
        rules: vec![
            rule(
                "alice",
                vec![condition(Field::Sender, &["alice@example.com"])],
            ),
            rule("sent", vec![condition(Field::Folder, &["Sent"])]),
        ],
        ..Policy::default()
    }
}

fn all_policy() -> Policy {
    Policy {
        mode: Mode::All,
        ..Policy::default()
    }
}

// ---------------------------------------------------------------- сервер

struct Harness {
    client: RunningService<RoleClient, ()>,
    store: Arc<FakeStore>,
    provider: Arc<Provider>,
    policy: Arc<CountingPolicy>,
    journal_path: PathBuf,
    _dir: tempfile::TempDir,
    /// Разрешённый каталог для вложений.
    files: PathBuf,
}

impl Harness {
    fn journal(&self) -> Vec<JournalEntry> {
        let mut entries = FileJournal::new(&self.journal_path)
            .list(&JournalFilter::default())
            .unwrap();
        entries.reverse();
        entries
    }

    fn downloaded(&self) -> Vec<(String, u32)> {
        self.store.downloaded.lock().unwrap().clone()
    }

    async fn call(&self, name: &str, arguments: Value) -> CallToolResult {
        let Value::Object(arguments) = arguments else {
            panic!("не объект");
        };
        self.client
            .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments))
            .await
            .unwrap()
    }

    async fn ok(&self, name: &str, arguments: Value) -> Value {
        let result = self.call(name, arguments).await;
        assert_ne!(result.is_error, Some(true), "{}", text(&result));
        serde_json::from_str(&text(&result)).unwrap()
    }

    async fn err(&self, name: &str, arguments: Value) -> String {
        let result = self.call(name, arguments).await;
        assert_eq!(result.is_error, Some(true), "{}", text(&result));
        text(&result)
    }
}

struct Setup {
    store: FakeStore,
    policy: Policy,
    journal: Option<Arc<dyn Journal>>,
    config: ServerConfig,
    provider_authserv_ids: Option<Vec<String>>,
}

impl Setup {
    fn new(policy: Policy) -> Self {
        Self {
            store: mailbox(),
            policy,
            journal: None,
            config: ServerConfig::default(),
            provider_authserv_ids: None,
        }
    }

    async fn start(self) -> Harness {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let journal_path = dir.path().join("journal.jsonl");
        let store = Arc::new(self.store);
        let provider = Arc::new(Provider {
            store: store.clone(),
            calls: AtomicUsize::new(0),
            authserv_ids: Mutex::new(self.provider_authserv_ids),
        });
        let policy = Arc::new(CountingPolicy {
            policy: Mutex::new(self.policy),
            reads: AtomicUsize::new(0),
        });
        let journal = self
            .journal
            .unwrap_or_else(|| Arc::new(FileJournal::new(&journal_path)));
        let config = ServerConfig {
            profile: "work".into(),
            mailbox: "me@example.net".into(),
            allowed_dirs: vec![files.clone()],
            message_ids: message_ids(),
            ..self.config
        };
        let server = MailServer::new(config, provider.clone(), policy.clone(), journal);
        let (server_io, client_io) = tokio::io::duplex(4 * 1024 * 1024);
        tokio::spawn(async move {
            let running = server.serve(server_io).await.unwrap();
            let _ = running.waiting().await;
        });
        let client = ().serve(client_io).await.unwrap();
        Harness {
            client,
            store,
            provider,
            policy,
            journal_path,
            _dir: dir,
            files,
        }
    }
}

async fn start(policy: Policy) -> Harness {
    Setup::new(policy).start().await
}

fn text(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block: &ContentBlock| block.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Ключ подписи идентификаторов писем тестового сервера.
fn message_ids() -> MessageIds {
    MessageIds::new([5; 32])
}

fn id(folder: &str, uid: u32) -> String {
    message_ids().encode(&MessageRef {
        folder: folder.into(),
        uid_validity: UIDV,
        uid,
    })
}

fn subjects(result: &Value) -> Vec<String> {
    result["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["subject"].as_str().unwrap().to_owned())
        .collect()
}

fn ids(result: &Value) -> Vec<String> {
    result["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_owned())
        .collect()
}

// ---------------------------------------------------------------- тесты

#[tokio::test]
async fn tools_list_needs_no_mailbox_and_is_read_only() {
    let h = start(rules_policy()).await;
    let info = h.client.peer_info().unwrap();
    let instructions = info.instructions.clone().unwrap();
    assert!(instructions.contains("only the messages"), "{instructions}");
    assert!(instructions.contains("mail-mcp ui"));
    assert!(instructions.contains("untrusted") || instructions.contains("Untrusted"));

    let tools = h.client.list_all_tools().await.unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "get_message",
            "get_thread",
            "list_mailboxes",
            "save_attachment",
            "search_messages"
        ]
    );
    for tool in &tools {
        let annotations = tool.annotations.as_ref().unwrap();
        assert_eq!(annotations.read_only_hint, Some(true));
        assert_eq!(annotations.destructive_hint, Some(false));
    }
    // Ни ящик, ни политика не тронуты.
    assert_eq!(h.provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.policy.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unknown_tool_is_a_protocol_error() {
    let h = start(rules_policy()).await;
    let result = h
        .client
        .call_tool(CallToolRequestParams::new("send_message"))
        .await;
    assert!(result.is_err());
}

#[tokio::test]
async fn list_mailboxes_follows_policy() {
    // Без правил не видно ни одной папки.
    let h = start(Policy::default()).await;
    let result = h.ok("list_mailboxes", json!({})).await;
    assert_eq!(result, json!({"mailboxes": []}));

    // Правило только по папке: видна только эта папка.
    let only_sent = Policy {
        rules: vec![rule("sent", vec![condition(Field::Folder, &["Sent"])])],
        ..Policy::default()
    };
    let h = start(only_sent).await;
    let result = h.ok("list_mailboxes", json!({})).await;
    assert_eq!(
        result,
        json!({"mailboxes": [{"name": "Sent", "delimiter": "/", "special_use": "\\Sent"}]})
    );

    // Правило без условия по папке и «Можно всё»: все открываемые папки, без счётчиков.
    for policy in [rules_policy(), all_policy()] {
        let h = start(policy).await;
        let result = h
            .ok("list_mailboxes", json!({"jq": "[.mailboxes[].name]"}))
            .await;
        assert_eq!(result, json!(["INBOX", "Sent", "Archive"]));
    }
}

#[tokio::test]
async fn search_shows_only_allowed_messages() {
    let h = start(rules_policy()).await;
    let result = h.ok("search_messages", json!({})).await;
    // Новые первыми; письма Мэллори не видны, чисел нет.
    assert_eq!(subjects(&result), ["Re: Report", "Report"]);
    assert_eq!(ids(&result), [id("INBOX", 3), id("INBOX", 1)]);
    let object = result.as_object().unwrap();
    assert!(!object.contains_key("next_cursor"));
    assert!(!object.contains_key("total"));
    assert!(!result.to_string().contains("mallory"));
    // Поиск текста не скачивает.
    assert!(h.downloaded().is_empty());

    // Поиск по скрытому отправителю ничего не находит.
    let result = h.ok("search_messages", json!({"from": "mallory"})).await;
    assert_eq!(result["messages"], json!([]));

    // Журнал: каждое выданное письмо и сам поиск.
    let journal = h.journal();
    assert_eq!(journal.len(), 4);
    let first: Vec<_> = journal[..2]
        .iter()
        .map(|e| e.message.as_ref().unwrap().message_id.clone().unwrap())
        .collect();
    assert_eq!(first, ["a2@example.com", "a1@example.com"]);
    assert_eq!(journal[0].tool, "search_messages");
    assert_eq!(journal[0].profile, "work");
    assert_eq!(
        journal[0].message.as_ref().unwrap().reason,
        Reason::Rule {
            id: "alice".into(),
            name: "rule alice".into()
        }
    );
    assert_eq!(journal[2].count, Some(2));
    assert!(journal[2].query.as_ref().unwrap().contains("INBOX"));
    assert_eq!(journal[3].count, Some(0));
    assert!(journal[3].query.as_ref().unwrap().contains("mallory"));
}

#[tokio::test]
async fn search_pages_hide_hidden_messages() {
    let h = start(rules_policy()).await;
    let page = h.ok("search_messages", json!({"limit": 1})).await;
    assert_eq!(ids(&page), [id("INBOX", 3)]);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();

    let page = h
        .ok("search_messages", json!({"limit": 1, "cursor": cursor}))
        .await;
    assert_eq!(ids(&page), [id("INBOX", 1)]);
    // Дальше только скрытых писем нет, а их наличие не выдаётся курсором.
    assert!(page.get("next_cursor").is_none(), "{page}");

    // Курсор от другого поиска не принимается.
    let err = h
        .err(
            "search_messages",
            json!({"limit": 1, "cursor": cursor, "subject": "Report"}),
        )
        .await;
    assert!(err.contains("cursor"), "{err}");

    // Страница из двух писем: последних скрытых нет — нет и курсора.
    let page = h
        .ok("search_messages", json!({"limit": 2, "subject": "report"}))
        .await;
    assert_eq!(ids(&page), [id("INBOX", 3), id("INBOX", 1)]);
    assert!(page.get("next_cursor").is_none());
}

#[tokio::test]
async fn search_validates_arguments() {
    let h = start(rules_policy()).await;
    let err = h.err("search_messages", json!({"since": "March"})).await;
    assert!(err.contains("YYYY-MM-DD"), "{err}");
    let err = h.err("search_messages", json!({"limit": 1000})).await;
    assert!(err.contains("limit"), "{err}");
    let err = h.err("search_messages", json!({"folder": "Nope"})).await;
    assert!(err.contains("list_mailboxes"), "{err}");
    let err = h.err("search_messages", json!({"bogus": 1})).await;
    assert!(err.contains("unknown field"), "{err}");
    let err = h.err("search_messages", json!({"subject": "a\r\nb"})).await;
    assert!(err.contains("control characters"), "{err}");
    let err = h.err("search_messages", json!({"jq": ".a |"})).await;
    assert!(err.contains("jq"), "{err}");

    let result = h
        .ok(
            "search_messages",
            json!({"since": "2026-03-04", "jq": "[.messages[].subject]"}),
        )
        .await;
    assert_eq!(result, json!(["Re: Report"]));
    let result = h
        .ok(
            "search_messages",
            json!({"before": "2026-03-04", "folder": "inbox"}),
        )
        .await;
    assert_eq!(subjects(&result), ["Report"]);
}

#[tokio::test]
async fn unsigned_ids_are_rejected_without_the_mailbox() {
    let h = start(rules_policy()).await;
    let missing = h.err("get_message", json!({"id": id("INBOX", 99)})).await;
    let before = h.store.fetched_headers.load(Ordering::SeqCst);
    let allowed = MessageRef {
        folder: "INBOX".into(),
        uid_validity: UIDV,
        uid: 1,
    };
    // Открытый формат и чужой ключ: ответ как у несуществующего письма, ящик не спрошен.
    for forged in [allowed.encode(), MessageIds::new([6; 32]).encode(&allowed)] {
        assert_eq!(h.err("get_message", json!({"id": forged})).await, missing);
        assert_eq!(h.err("get_thread", json!({"id": forged})).await, missing);
    }
    assert_eq!(h.store.fetched_headers.load(Ordering::SeqCst), before);
    // Подписанный — принимается; id из ответов подходит для следующего вызова.
    let found = h.ok("search_messages", json!({})).await;
    let first = ids(&found)[0].clone();
    h.ok("get_message", json!({"id": first})).await;
}

#[tokio::test]
async fn hidden_message_looks_like_missing_one() {
    let h = start(rules_policy()).await;
    let hidden = h.err("get_message", json!({"id": id("INBOX", 2)})).await;
    let missing = h.err("get_message", json!({"id": id("INBOX", 99)})).await;
    let garbage = h.err("get_message", json!({"id": "not-an-id"})).await;
    let no_folder = h.err("get_message", json!({"id": id("Secret", 1)})).await;
    let stale = h
        .err(
            "get_message",
            json!({"id": message_ids().encode(&MessageRef { folder: "INBOX".into(), uid_validity: 1, uid: 1 })}),
        )
        .await;
    assert_eq!(hidden, missing);
    assert_eq!(hidden, garbage);
    assert_eq!(hidden, no_folder);
    assert_eq!(hidden, stale);
    assert!(!hidden.contains("SECRET"));

    // Для тредов и вложений — то же самое.
    let thread = h.err("get_thread", json!({"id": id("INBOX", 2)})).await;
    assert_eq!(thread, missing);
    let save = h
        .err(
            "save_attachment",
            json!({"id": id("INBOX", 2), "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert_eq!(save, missing);

    // Текст скрытого письма не скачивался, журнал пуст.
    assert!(h.downloaded().is_empty(), "{:?}", h.downloaded());
    assert!(h.journal().is_empty());
}

#[tokio::test]
async fn get_message_returns_allowed_message_and_journals_it() {
    let h = start(rules_policy()).await;
    let message = h.ok("get_message", json!({"id": id("INBOX", 1)})).await;
    assert_eq!(message["subject"], "Report");
    assert_eq!(message["message_id"], "a1@example.com");
    assert_eq!(message["from"], json!([{"address": "alice@example.com"}]));
    assert_eq!(message["date"], "2026-03-02T10:00:00Z");
    assert!(
        message["text"]
            .as_str()
            .unwrap()
            .contains("See the report.")
    );
    assert_eq!(
        message["attachments"],
        json!([{
            "index": 0,
            "filename": "../report.bin",
            "content_type": "application/octet-stream",
            "size": 11,
            "is_message": false
        }])
    );
    assert_eq!(h.downloaded(), [("INBOX".to_owned(), 1)]);

    let journal = h.journal();
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].tool, "get_message");
    assert_eq!(journal[0].mode, Mode::Rules);
    let entry = journal[0].message.as_ref().unwrap();
    assert_eq!(entry.folder, "INBOX");
    assert_eq!(entry.from.as_deref(), Some("alice@example.com"));
    assert_eq!(entry.subject.as_deref(), Some("Report"));
    // Текста письма в журнале нет.
    let raw = std::fs::read_to_string(&h.journal_path).unwrap();
    assert!(!raw.contains("See the report"));

    // Обрезка текста и jq.
    let text = h
        .ok(
            "get_message",
            json!({"id": id("INBOX", 3), "max_text_chars": 5, "jq": "{text, text_truncated}"}),
        )
        .await;
    assert_eq!(text["text_truncated"], true, "{text}");
    assert!(text["text"].as_str().unwrap().starts_with("Rep"));
}

#[tokio::test]
async fn journal_failure_blocks_delivery() {
    let mut setup = Setup::new(rules_policy());
    setup.journal = Some(Arc::new(BrokenJournal));
    let h = setup.start().await;
    for (tool, args) in [
        ("get_message", json!({"id": id("INBOX", 1)})),
        ("search_messages", json!({})),
        (
            "get_thread",
            json!({"id": id("INBOX", 1), "include_text": true}),
        ),
    ] {
        let err = h.err(tool, args).await;
        assert!(err.contains("journal"), "{tool}: {err}");
        assert!(
            !err.contains("Report") && !err.contains("See the report"),
            "{err}"
        );
    }
    let err = h
        .err(
            "save_attachment",
            json!({"id": id("INBOX", 1), "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert!(err.contains("journal"), "{err}");
    assert_eq!(std::fs::read_dir(&h.files).unwrap().count(), 0);
}

#[tokio::test]
async fn all_mode_shows_everything() {
    let h = start(all_policy()).await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(result["messages"].as_array().unwrap().len(), 4);
    let secret = h.ok("get_message", json!({"id": id("INBOX", 2)})).await;
    assert!(secret["text"].as_str().unwrap().contains("SECRET-BODY"));
    let journal = h.journal();
    let last = journal.last().unwrap();
    assert_eq!(last.mode, Mode::All);
    assert_eq!(last.message.as_ref().unwrap().reason, Reason::AllMode);
}

#[tokio::test]
async fn policy_is_read_on_every_call() {
    let h = start(all_policy()).await;
    h.ok("get_message", json!({"id": id("INBOX", 2)})).await;
    // Владелец сузил доступ — следующий вызов уже не видит письмо.
    *h.policy.policy.lock().unwrap() = rules_policy();
    h.err("get_message", json!({"id": id("INBOX", 2)})).await;
    assert_eq!(h.policy.reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn thread_contains_only_allowed_messages() {
    let h = start(rules_policy()).await;
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 3)})).await;
    // Старые первыми; ответ Мэллори не виден, ответ из «Отправленных» виден.
    assert_eq!(
        ids(&thread),
        [id("INBOX", 1), id("Sent", 1), id("INBOX", 3)]
    );
    assert!(!thread.to_string().contains("mallory"));
    assert!(thread["messages"][0].get("text").is_none());
    assert!(h.downloaded().is_empty());

    let thread = h
        .ok(
            "get_thread",
            json!({"id": id("INBOX", 1), "include_text": true, "jq": "[.messages[].text]"}),
        )
        .await;
    let texts: Vec<&str> = thread
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert_eq!(texts.len(), 3);
    assert!(texts.iter().all(|t| !t.contains("HIDDEN")));
    // Скачаны только разрешённые письма.
    let mut downloaded = h.downloaded();
    downloaded.sort();
    assert_eq!(
        downloaded,
        [
            ("INBOX".to_owned(), 1),
            ("INBOX".to_owned(), 3),
            ("Sent".to_owned(), 1)
        ]
    );
    assert_eq!(h.journal().len(), 6);
}

#[tokio::test]
async fn gmail_thread_uses_thread_id() {
    let mut setup = Setup::new(rules_policy());
    let mut store = mailbox();
    store
        .folders
        .push(folder("[Gmail]/All Mail", Some("\\All"), true));
    for message in &mut store.messages {
        message.thread_id = Some("t1".into());
    }
    let copies: Vec<Stored> = store
        .messages
        .iter()
        .map(|m| Stored {
            folder: "[Gmail]/All Mail",
            uid: m.uid + if m.folder == "Sent" { 100 } else { 0 },
            raw: m.raw.clone(),
            labels: vec![],
            thread_id: Some("t1".into()),
        })
        .collect();
    store.messages.extend(copies);
    setup.store = store;
    let h = setup.start().await;
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 1)})).await;
    // Исходное письмо — со своим id, копии в «Вся почта» без повторов; Мэллори не видна;
    // ответ владельца в «Вся почта» без метки отправленных правилу по папке не подходит.
    assert_eq!(ids(&thread), [id("INBOX", 1), id("[Gmail]/All Mail", 3)]);
}

#[tokio::test]
async fn verified_sender_rule_uses_trusted_results() {
    let mut setup = Setup::new(Policy {
        rules: vec![rule(
            "signed",
            vec![Condition {
                require_verified: true,
                ..condition(Field::Sender, &["@example.com"])
            }],
        )],
        ..Policy::default()
    });
    setup.config.authserv_ids = vec!["mx.example.net".into()];
    setup.store.messages = vec![
        stored(
            "INBOX",
            1,
            raw(Mail {
                subject: "Signed",
                message_id: "v1@example.com",
                extra_headers: &[
                    "Authentication-Results: mx.example.net; dkim=pass header.d=example.com",
                ],
                body: &plain("ok"),
                ..DEFAULT_MAIL
            }),
        ),
        stored(
            "INBOX",
            2,
            raw(Mail {
                subject: "Forged",
                message_id: "v2@example.com",
                extra_headers: &[
                    "Authentication-Results: evil.example.org; dkim=pass header.d=example.com",
                ],
                body: &plain("forged"),
                ..DEFAULT_MAIL
            }),
        ),
    ];
    let h = setup.start().await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(subjects(&result), ["Signed"]);
}

#[tokio::test]
async fn mailbox_errors_are_tool_errors() {
    let mut setup = Setup::new(rules_policy());
    setup.store.broken = true;
    let h = setup.start().await;
    let err = h.err("list_mailboxes", json!({})).await;
    assert!(err.contains("connection failed"), "{err}");
    let err = h.err("get_message", json!({"id": id("INBOX", 1)})).await;
    assert!(err.contains("mailbox error"), "{err}");
    // Сервер жив.
    assert_eq!(h.client.list_all_tools().await.unwrap().len(), 5);
}

#[tokio::test]
async fn response_size_is_limited() {
    let mut setup = Setup::new(all_policy());
    setup.config.max_response_bytes = Some(200);
    let h = setup.start().await;
    let err = h.err("get_message", json!({"id": id("INBOX", 1)})).await;
    assert!(err.contains("larger than 200 bytes"), "{err}");
    // Ошибка размера сообщает только факт, а письмо уже записано в журнал: журнал пишется
    // до проверки размера.
    assert!(!err.contains("Report") && !err.contains("alice"), "{err}");
    assert_eq!(h.journal().len(), 1);
    let small = h
        .ok(
            "get_message",
            json!({"id": id("INBOX", 1), "jq": ".subject"}),
        )
        .await;
    assert_eq!(small, "Report");
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

#[tokio::test]
async fn save_attachment_stays_in_allowed_dirs_and_never_overwrites() {
    let h = start(rules_policy()).await;
    let message = id("INBOX", 1);

    // В каталог — под очищенным именем из письма.
    let saved = h
        .ok(
            "save_attachment",
            json!({"id": message, "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    let path = PathBuf::from(saved["path"].as_str().unwrap());
    assert_eq!(path.file_name().unwrap(), "report.bin");
    // Сервер отдаёт путь без verbatim-префикса Windows (`\\?\`), канонический путь — с ним.
    assert_eq!(
        path.parent().unwrap(),
        Path::new(&mail_mcp_core::files::display_path(
            &h.files.canonicalize().unwrap()
        ))
    );
    assert_eq!(read(&path), b"REPORT-DATA");
    assert_eq!(saved["size"], 11);

    // Повтор — отказ, файл не тронут.
    std::fs::write(&path, b"mine").unwrap();
    let err = h
        .err(
            "save_attachment",
            json!({"id": message, "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(read(&path), b"mine");

    // Явное имя файла.
    let named = h.files.join("copy.bin");
    h.ok(
        "save_attachment",
        json!({"id": message, "index": 0, "save_to": named.to_str().unwrap()}),
    )
    .await;
    assert_eq!(read(&named), b"REPORT-DATA");

    // За пределами разрешённых каталогов — отказ, в том числе через `..` и симлинки.
    let outside = tempfile::tempdir().unwrap();
    let escape = h.files.join("..").join("escape.bin");
    for target in [
        outside.path().join("x.bin"),
        escape.clone(),
        outside.path().to_path_buf(),
    ] {
        let err = h
            .err(
                "save_attachment",
                json!({"id": message, "index": 0, "save_to": target.to_str().unwrap()}),
            )
            .await;
        assert!(err.contains("outside the allowed directories"), "{err}");
    }
    assert!(!escape.exists());
    #[cfg(unix)]
    {
        let link_dir = h.files.join("link");
        std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();
        let err = h
            .err(
                "save_attachment",
                json!({"id": message, "index": 0, "save_to": link_dir.join("x.bin").to_str().unwrap()}),
            )
            .await;
        assert!(err.contains("outside the allowed directories"), "{err}");
        let link_file = h.files.join("victim.bin");
        std::os::unix::fs::symlink(outside.path().join("victim"), &link_file).unwrap();
        let err = h
            .err(
                "save_attachment",
                json!({"id": message, "index": 0, "save_to": link_file.to_str().unwrap()}),
            )
            .await;
        assert!(err.contains("already exists"), "{err}");
        assert!(!outside.path().join("victim").exists());
    }
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);

    // Нет такого вложения.
    let err = h
        .err(
            "save_attachment",
            json!({"id": message, "index": 5, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert!(err.contains("no attachment with index 5"), "{err}");

    // В журнале — две выдачи вложения.
    let saves = h
        .journal()
        .into_iter()
        .filter(|e| e.tool == "save_attachment")
        .count();
    assert_eq!(saves, 2);
}

#[tokio::test]
async fn jq_errors_do_not_leak_and_journal_is_written() {
    let h = start(rules_policy()).await;
    for filter in [
        "error(.text)",
        "error(.subject)",
        ".text | tonumber",
        ".subject + 1",
        "halt_error(.text | length)",
    ] {
        let err = h
            .err("get_message", json!({"id": id("INBOX", 1), "jq": filter}))
            .await;
        assert!(err.contains("jq"), "{filter}: {err}");
        for secret in ["See the report", "Report", "alice", "15"] {
            assert!(!err.contains(secret), "{filter}: {err}");
        }
    }
    let err = h
        .err(
            "search_messages",
            json!({"jq": "error(.messages[0].subject)"}),
        )
        .await;
    assert!(!err.contains("Report"), "{err}");
    let err = h
        .err(
            "get_thread",
            json!({"id": id("INBOX", 1), "include_text": true, "jq": "error(.messages[0].text)"}),
        )
        .await;
    assert!(!err.contains("See the report"), "{err}");
    // Каждая попытка уже записана: 5 писем, поиск (2 письма + запись поиска), тред (3).
    let journal = h.journal();
    let tools: Vec<&str> = journal.iter().map(|e| e.tool.as_str()).collect();
    assert_eq!(tools.iter().filter(|t| **t == "get_message").count(), 5);
    assert_eq!(tools.iter().filter(|t| **t == "search_messages").count(), 3);
    assert_eq!(tools.iter().filter(|t| **t == "get_thread").count(), 3);
}

#[tokio::test]
async fn tampered_cursor_is_rejected() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let h = start(all_policy()).await;
    let page = h.ok("search_messages", json!({"limit": 1})).await;
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    // Курсор непрозрачен: внутри нет открытого UID и JSON.
    let bytes = URL_SAFE_NO_PAD.decode(&cursor).unwrap();
    assert!(serde_json::from_slice::<Value>(&bytes).is_err());
    let mut forged = bytes.clone();
    for i in 0..forged.len() {
        forged[i] ^= 0x01;
        let err = h
            .err(
                "search_messages",
                json!({"limit": 1, "cursor": URL_SAFE_NO_PAD.encode(&forged)}),
            )
            .await;
        assert!(err.contains("cursor"), "{err}");
        forged[i] ^= 0x01;
    }
    // Курсор старого формата (base64 JSON) — тоже отказ.
    let legacy = URL_SAFE_NO_PAD.encode(br#"{"v":7,"u":2,"q":0}"#);
    let err = h
        .err("search_messages", json!({"limit": 1, "cursor": legacy}))
        .await;
    assert!(err.contains("cursor"), "{err}");
    // Настоящий курсор работает.
    let next = h
        .ok("search_messages", json!({"limit": 1, "cursor": cursor}))
        .await;
    assert_eq!(next["messages"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn session_authserv_ids_override_config() {
    let mut setup = Setup::new(Policy {
        rules: vec![rule(
            "signed",
            vec![Condition {
                require_verified: true,
                ..condition(Field::Sender, &["@example.com"])
            }],
        )],
        ..Policy::default()
    });
    // В конфиге — доверенный сервер старого ящика; поставщик знает доверенные нового.
    setup.config.authserv_ids = vec!["mx.example.net".into()];
    setup.provider_authserv_ids = Some(vec!["mx.example.org".into()]);
    setup.store.messages = vec![stored(
        "INBOX",
        1,
        raw(Mail {
            subject: "Signed",
            message_id: "v1@example.com",
            extra_headers: &[
                "Authentication-Results: mx.example.net; dkim=pass header.d=example.com",
            ],
            body: &plain("ok"),
            ..DEFAULT_MAIL
        }),
    )];
    let h = setup.start().await;
    // Заголовок от сервера, которому новый ящик не доверяет: письмо скрыто.
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(result["messages"], json!([]));
    // Владелец снова доверяет этому серверу — следующий вызов видит письмо.
    *h.provider.authserv_ids.lock().unwrap() = Some(vec!["mx.example.net".into()]);
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(subjects(&result), ["Signed"]);
}

// ---------------------------------------------------------------- отбор по правилам

/// Большой ящик: 800 писем от разных отправителей с разными темами и получателями.
fn big_mailbox(ignore_filter: bool) -> FakeStore {
    let senders = [
        "alice@example.com",
        "bob@mail.example.com",
        "carol@badexample.com",
        "Dave@Example.ORG",
        "eve@example.net",
    ];
    let subjects = [
        "Invoice May",
        "Re: Fwd: invoice",
        "Q3-report ready",
        "Счёт за май",
        "Weekly digest",
        "invoices list",
        "ＩＮＶＯＩＣＥ wide",
    ];
    let mut messages = Vec::new();
    for uid in 1..=800u32 {
        let from = senders[(uid as usize * 7) % senders.len()];
        let subject = subjects[(uid as usize * 11) % subjects.len()];
        let cc = if uid % 13 == 0 {
            "Cc: Team <team@example.org>\r\n"
        } else {
            ""
        };
        let raw = format!(
            "From: {from}\r\nTo: me@example.net\r\n{cc}Subject: {subject}\r\n\
             Date: Mon, 02 Mar 2026 10:00:00 +0000\r\nMessage-ID: <{uid}@example.com>\r\n\r\nbody"
        );
        let folder = if uid % 10 == 0 { "Archive" } else { "INBOX" };
        messages.push(stored(folder, uid, raw.into_bytes()));
    }
    FakeStore {
        folders: vec![
            folder("INBOX", None, true),
            folder("Archive", None, true),
            folder("Sent", Some("\\Sent"), true),
        ],
        messages,
        ignore_filter,
        ..FakeStore::default()
    }
}

fn cond(field: Field, op: Op, values: &[&str]) -> Condition {
    Condition {
        op,
        ..condition(field, values)
    }
}

/// Все страницы поиска (id писем по порядку) и число скачанных заголовков.
async fn search_all(h: &Harness, folder: &str) -> (Vec<String>, usize) {
    let mut found = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut args = json!({"folder": folder, "limit": 100});
        if let Some(cursor) = &cursor {
            args["cursor"] = json!(cursor);
        }
        let page = h.ok("search_messages", args).await;
        found.extend(ids(&page));
        match page.get("next_cursor").and_then(Value::as_str) {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    (found, h.store.fetched_headers.load(Ordering::SeqCst))
}

#[tokio::test]
async fn prefilter_matches_full_scan_and_reads_only_candidates() {
    let policies = vec![
        // Точный адрес и домен с поддоменами (`badexample.com` сервер найдёт, движок отсеет).
        vec![rule(
            "sender",
            vec![condition(
                Field::Sender,
                &["ALICE@example.com", "@example.com"],
            )],
        )],
        // Тема целым словом: `invoices` и полноширинные буквы — только движок.
        vec![rule(
            "subject",
            vec![condition(Field::Subject, &["invoice"])],
        )],
        // Получатель через Cc и правило по папке.
        vec![
            rule(
                "team",
                vec![condition(Field::Recipient, &["team@example.org"])],
            ),
            rule(
                "archive",
                vec![
                    condition(Field::Folder, &["Archive"]),
                    condition(Field::Sender, &["dave@example.org"]),
                ],
            ),
        ],
        // И внутри правила, «не содержит» не сужает, но правило сужено отправителем.
        vec![rule(
            "and",
            vec![
                condition(Field::Sender, &["eve@example.net"]),
                cond(Field::Subject, Op::NotMatches, &["digest"]),
            ],
        )],
        // Правило без сужаемых условий: отбора нет, результат тот же.
        vec![
            rule(
                "alice",
                vec![condition(Field::Sender, &["alice@example.com"])],
            ),
            rule("cyr", vec![condition(Field::Subject, &["счёт"])]),
        ],
        // Правило только для другой папки: во входящих кандидатов нет.
        vec![rule("sent", vec![condition(Field::Folder, &["Sent"])])],
    ];
    for rules in policies {
        let policy = Policy {
            rules: rules.clone(),
            ..Policy::default()
        };
        for folder in ["INBOX", "Archive"] {
            let mut full = Setup::new(policy.clone());
            full.store = big_mailbox(true);
            let full = full.start().await;
            let mut fast = Setup::new(policy.clone());
            fast.store = big_mailbox(false);
            let fast = fast.start().await;
            let (expected, scanned_all) = search_all(&full, folder).await;
            let (got, scanned) = search_all(&fast, folder).await;
            let names: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
            assert_eq!(got, expected, "{names:?} in {folder}");
            assert!(scanned <= scanned_all, "{names:?} in {folder}");
            // Сужаемые правила — заголовки только кандидатов (3 отправителя из 5 подходят
            // под подстроку `example.com`, а под правила — 2).
            // В Archive все письма — от Алисы.
            if folder == "INBOX"
                && (names == ["sender"] || names == ["and"] || names == ["team", "archive"])
            {
                assert!(!got.is_empty(), "{names:?} in {folder}");
                assert!(scanned < scanned_all, "{scanned} of {scanned_all}");
            }
            if names == ["and"] && folder == "INBOX" {
                assert!(scanned * 3 < scanned_all, "{scanned} of {scanned_all}");
            }
            if names == ["sent"] {
                assert!(got.is_empty());
                assert_eq!(scanned, 0);
            }
        }
    }
}

#[tokio::test]
async fn prefilter_with_text_conditions_and_marks_matches_full_scan() {
    let marked = |uid: u32| MarkedMessage {
        message_id: format!("{uid}@example.com"),
        folder: "INBOX".into(),
        uid_validity: UIDV,
        uid,
    };
    let mark = |id: &str, kind, messages, follow_replies| Mark {
        id: id.into(),
        kind,
        label: "marked".into(),
        thread_root: None,
        messages,
        follow_replies,
        created: 0,
    };
    // Письма Боба (не под правилами), отмеченные вручную.
    let marks = vec![
        mark("mark-1", MarkKind::Message, vec![marked(1)], false),
        mark(
            "mark-2",
            MarkKind::Thread,
            vec![marked(6), marked(11)],
            false,
        ),
    ];
    let rules = vec![
        rule(
            "alice-text",
            vec![
                condition(Field::Sender, &["alice@example.com"]),
                text_condition(Op::Matches, &["body"]),
            ],
        ),
        rule(
            "eve-not-secret",
            vec![
                condition(Field::Sender, &["eve@example.net"]),
                text_condition(Op::NotMatches, &["secret"]),
            ],
        ),
    ];
    for (rules, follow) in [(rules.clone(), false), (Vec::new(), false), (rules, true)] {
        let mut marks = marks.clone();
        marks[1].follow_replies = follow;
        let policy = Policy {
            rules: rules.clone(),
            marks,
            ..Policy::default()
        };
        let mut full = Setup::new(policy.clone());
        full.store = big_mailbox(true);
        let full = full.start().await;
        let mut fast = Setup::new(policy);
        fast.store = big_mailbox(false);
        let fast = fast.start().await;
        let (expected, scanned_all) = search_all(&full, "INBOX").await;
        let (got, scanned) = search_all(&fast, "INBOX").await;
        assert_eq!(got, expected, "rules: {}, follow: {follow}", rules.len());
        for uid in [1, 6, 11] {
            assert!(got.contains(&id("INBOX", uid)), "{uid}");
        }
        if follow {
            // Отметка с новыми ответами: отбора нет, но результат тот же.
            assert_eq!(scanned, scanned_all);
        } else {
            assert!(scanned * 2 < scanned_all, "{scanned} of {scanned_all}");
        }
        if rules.is_empty() {
            assert_eq!(got.len(), 3);
            assert_eq!(scanned, 3);
        }
    }
}

#[tokio::test]
async fn prefilter_keeps_threads_complete() {
    for ignore_filter in [false, true] {
        let mut setup = Setup::new(rules_policy());
        setup.store.ignore_filter = ignore_filter;
        let h = setup.start().await;
        let thread = h.ok("get_thread", json!({"id": id("INBOX", 3)})).await;
        assert_eq!(
            ids(&thread),
            [id("INBOX", 1), id("Sent", 1), id("INBOX", 3)],
            "ignore_filter={ignore_filter}"
        );
    }
}

#[tokio::test]
async fn prefilter_keeps_messages_allowed_by_gmail_labels() {
    // Письмо во входящих с меткой Work: правило «папка Work и отправитель» его разрешает.
    let mut store = mailbox();
    store.messages[1].labels = vec!["\\Inbox".into(), "Work".into()];
    let policy = Policy {
        rules: vec![rule(
            "work",
            vec![
                condition(Field::Folder, &["Work"]),
                condition(Field::Sender, &["mallory@example.org"]),
            ],
        )],
        ..Policy::default()
    };
    let mut setup = Setup::new(policy);
    setup.store = store;
    let h = setup.start().await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(ids(&result), [id("INBOX", 2)]);
    // Только кандидат отбора (письма Мэллори), а не вся папка.
    assert_eq!(h.store.fetched_headers.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------- условия на текст и выражения

fn text_condition(op: Op, values: &[&str]) -> Condition {
    Condition {
        op,
        ..condition(Field::Text, values)
    }
}

/// Письма Алисы, в тексте которых есть «reply» (только ответ Алисы, письмо 3).
fn text_policy() -> Policy {
    Policy {
        rules: vec![rule(
            "alice-replies",
            vec![
                condition(Field::Sender, &["alice@example.com"]),
                text_condition(Op::Matches, &["reply"]),
            ],
        )],
        ..Policy::default()
    }
}

fn sorted(mut list: Vec<(String, u32)>) -> Vec<(String, u32)> {
    list.sort();
    list
}

#[tokio::test]
async fn text_rule_downloads_only_messages_that_pass_other_conditions() {
    let h = start(text_policy()).await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(ids(&result), [id("INBOX", 3)]);
    // Скачаны для проверки только письма Алисы; письма Мэллори — нет.
    assert_eq!(
        sorted(h.downloaded()),
        [("INBOX".to_owned(), 1), ("INBOX".to_owned(), 3)]
    );
    // В журнале — только выданное письмо и поиск, текстов нет.
    let journal = h.journal();
    assert_eq!(journal.len(), 2);
    assert_eq!(
        journal[0].message.as_ref().unwrap().reason,
        Reason::Rule {
            id: "alice-replies".into(),
            name: "rule alice-replies".into()
        }
    );
    let raw = std::fs::read_to_string(&h.journal_path).unwrap();
    assert!(!raw.contains("Reply from Alice") && !raw.contains("See the report"));
    // Сводка поиска текста не содержит.
    assert!(!result.to_string().contains("Reply from Alice"));
}

#[tokio::test]
async fn text_rule_hidden_message_looks_like_missing_one() {
    let h = start(text_policy()).await;
    // Письмо Алисы без слова в тексте: скрыто, как несуществующее.
    let hidden = h.err("get_message", json!({"id": id("INBOX", 1)})).await;
    let missing = h.err("get_message", json!({"id": id("INBOX", 99)})).await;
    let stranger = h.err("get_message", json!({"id": id("INBOX", 2)})).await;
    assert_eq!(hidden, missing);
    assert_eq!(stranger, missing);
    assert!(!hidden.contains("report"));
    let save = h
        .err(
            "save_attachment",
            json!({"id": id("INBOX", 1), "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert_eq!(save, missing);
    let thread = h.err("get_thread", json!({"id": id("INBOX", 1)})).await;
    assert_eq!(thread, missing);
    assert!(h.journal().is_empty());
    // Письмо Мэллори не скачивалось: его заголовки не прошли условие по отправителю.
    assert!(!h.downloaded().contains(&("INBOX".to_owned(), 2)));

    // Разрешённое письмо — целиком.
    let message = h.ok("get_message", json!({"id": id("INBOX", 3)})).await;
    assert!(
        message["text"]
            .as_str()
            .unwrap()
            .contains("Reply from Alice")
    );
    assert_eq!(h.journal().len(), 1);
}

#[tokio::test]
async fn text_rule_in_threads_and_attachments() {
    let mut policy = text_policy();
    policy
        .rules
        .push(rule("sent", vec![condition(Field::Folder, &["Sent"])]));
    policy.rules.push(rule(
        "report-text",
        vec![
            condition(Field::Folder, &["INBOX"]),
            text_condition(Op::Matches, &["the report"]),
        ],
    ));
    let h = start(policy).await;
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 3)})).await;
    assert_eq!(
        ids(&thread),
        [id("INBOX", 1), id("Sent", 1), id("INBOX", 3)]
    );
    assert!(thread.get("note").is_none(), "{thread}");
    // Ответ Мэллори (папка INBOX прошла) скачан для проверки, но не выдан и не записан.
    assert!(!thread.to_string().contains("mallory"));
    assert!(h.journal().iter().all(|e| {
        e.message
            .as_ref()
            .is_none_or(|m| m.from.as_deref() != Some("mallory@example.org"))
    }));

    let saved = h
        .ok(
            "save_attachment",
            json!({"id": id("INBOX", 1), "index": 0, "save_to": h.files.to_str().unwrap()}),
        )
        .await;
    assert_eq!(saved["filename"], "../report.bin");
}

#[tokio::test]
async fn text_not_contains_needs_the_whole_message() {
    let policy = Policy {
        rules: vec![rule(
            "no-report",
            vec![
                condition(Field::Sender, &["alice@example.com"]),
                text_condition(Op::NotMatches, &["report"]),
            ],
        )],
        ..Policy::default()
    };
    let h = start(policy.clone()).await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(ids(&result), [id("INBOX", 3)]);

    // Письмо обрезано по размеру — «не содержит» не доказано, письмо скрыто.
    let mut setup = Setup::new(policy);
    setup.config.max_message_bytes = Some(200);
    let h = setup.start().await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(result["messages"], json!([]));
}

#[tokio::test]
async fn text_checks_download_little_and_have_a_byte_budget() {
    let mut store = mailbox();
    store.messages.clear();
    let filler = "word ".repeat(mail_mcp_core::TEXT_CHECK_BYTES / 5 + 1000);
    // Слово в начале — найдено в скачанной части; после предела — нет, письмо скрыто.
    let early = plain(&format!("needle {filler}"));
    let late = plain(&format!("{filler} needle"));
    let count = (mail_mcp_core::TEXT_CHECK_BUDGET / mail_mcp_core::TEXT_CHECK_BYTES) as u32 + 4;
    for uid in 1..=count {
        let message_id = format!("b{uid}@example.com");
        let body = if uid == count - 1 { &late } else { &early };
        store.messages.push(stored(
            "INBOX",
            uid,
            raw(Mail {
                message_id: &message_id,
                body,
                ..DEFAULT_MAIL
            }),
        ));
    }
    let mut setup = Setup::new(Policy {
        rules: vec![rule(
            "needle",
            vec![
                condition(Field::Sender, &["alice@example.com"]),
                text_condition(Op::Matches, &["needle"]),
            ],
        )],
        ..Policy::default()
    });
    setup.store = store;
    let h = setup.start().await;
    let page = h.ok("search_messages", json!({"limit": 100})).await;
    // Новые первыми: последнее письмо — да, предпоследнее (слово после предела) — нет.
    let found = ids(&page);
    assert!(found.contains(&id("INBOX", count)), "{page}");
    assert!(!found.contains(&id("INBOX", count - 1)), "{page}");
    // Бюджет байт кончился раньше, чем письма: пометка та же, что у других пределов.
    assert!(
        page["note"]
            .as_str()
            .unwrap()
            .contains("stopped before all messages were checked"),
        "{page}"
    );
    assert!(page.get("next_cursor").is_some(), "{page}");
    let checked = h.downloaded().len();
    assert!(checked * mail_mcp_core::TEXT_CHECK_BYTES <= mail_mcp_core::TEXT_CHECK_BUDGET);
    assert!(checked < count as usize);
}

#[tokio::test]
async fn text_checks_are_limited_per_call() {
    let mut store = mailbox();
    store.messages.clear();
    let count = mail_mcp_core::MAX_TEXT_CHECKS as u32 + 5;
    let body = plain("nothing here");
    for uid in 1..=count {
        let message_id = format!("n{uid}@example.com");
        store.messages.push(stored(
            "INBOX",
            uid,
            raw(Mail {
                message_id: &message_id,
                body: &body,
                ..DEFAULT_MAIL
            }),
        ));
    }
    let mut setup = Setup::new(Policy {
        rules: vec![rule(
            "needle",
            vec![
                condition(Field::Sender, &["alice@example.com"]),
                text_condition(Op::Matches, &["needle"]),
            ],
        )],
        ..Policy::default()
    });
    setup.store = store;
    let h = setup.start().await;
    let page = h.ok("search_messages", json!({})).await;
    assert_eq!(page["messages"], json!([]));
    assert!(
        page["note"]
            .as_str()
            .unwrap()
            .contains("stopped before all messages were checked"),
        "{page}"
    );
    assert_eq!(h.downloaded().len(), 200);
    let cursor = page["next_cursor"].as_str().unwrap().to_owned();
    let page = h.ok("search_messages", json!({"cursor": cursor})).await;
    assert_eq!(page["messages"], json!([]));
    assert!(page.get("next_cursor").is_none(), "{page}");
    // Продолжение проверило оставшиеся письма, каждое — один раз.
    let mut downloaded = h.downloaded();
    downloaded.sort();
    downloaded.dedup();
    assert_eq!(downloaded.len(), count as usize);
    assert_eq!(h.downloaded().len(), count as usize);
}

#[tokio::test]
async fn subject_regex_rule_works_in_tools() {
    let policy = Policy {
        rules: vec![rule(
            "replies",
            vec![
                condition(Field::Folder, &["INBOX"]),
                Condition {
                    op: Op::MatchesRegex,
                    ..condition(Field::Subject, &["^re:\\s+report$"])
                },
                Condition {
                    op: Op::NotMatches,
                    ..condition(Field::Sender, &["example.org"])
                },
            ],
        )],
        ..Policy::default()
    };
    let h = start(policy).await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(ids(&result), [id("INBOX", 3)]);
    // Решение по заголовкам: ничего не скачано.
    assert!(h.downloaded().is_empty());
    let hidden = h.err("get_message", json!({"id": id("INBOX", 1)})).await;
    let missing = h.err("get_message", json!({"id": id("INBOX", 99)})).await;
    assert_eq!(hidden, missing);
}

// ---------------------------------------------------------------- ручные отметки

fn marked(message_id: &str, folder: &str, uid: u32) -> MarkedMessage {
    MarkedMessage {
        message_id: message_id.into(),
        folder: folder.into(),
        uid_validity: UIDV,
        uid,
    }
}

fn marks_policy(kind: MarkKind, messages: Vec<MarkedMessage>) -> Policy {
    Policy {
        marks: vec![Mark {
            id: "mark-1".into(),
            kind,
            label: "Marked by hand".into(),
            thread_root: messages.first().map(|m| m.message_id.clone()),
            messages,
            follow_replies: false,
            created: 0,
        }],
        ..Policy::default()
    }
}

#[tokio::test]
async fn marked_message_is_visible_without_rules() {
    let mut setup = Setup::new(marks_policy(
        MarkKind::Message,
        vec![marked("m1@example.org", "INBOX", 2)],
    ));
    // Подделка: другое письмо с тем же Message-ID.
    let forged_body = plain("FORGED");
    setup.store.messages.push(stored(
        "INBOX",
        6,
        raw(Mail {
            from: "mallory@example.org",
            subject: "Forged",
            message_id: "m1@example.org",
            date: "Fri, 06 Mar 2026 10:00:00 +0000",
            body: &forged_body,
            ..DEFAULT_MAIL
        }),
    ));
    let h = setup.start().await;
    let result = h.ok("search_messages", json!({})).await;
    assert_eq!(subjects(&result), ["Secret"]);
    let message = h.ok("get_message", json!({"id": id("INBOX", 2)})).await;
    assert!(message.to_string().contains("SECRET-BODY"));
    let hidden = h.err("get_message", json!({"id": id("INBOX", 6)})).await;
    assert!(hidden.contains("message not found"), "{hidden}");
    h.err("get_message", json!({"id": id("INBOX", 1)})).await;
    // Цепочка отмеченного письма — только оно само.
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 2)})).await;
    assert_eq!(ids(&thread), [id("INBOX", 2)]);
    // Папка отметки видна в списке папок.
    let result = h
        .ok("list_mailboxes", json!({"jq": "[.mailboxes[].name]"}))
        .await;
    assert_eq!(result, json!(["INBOX"]));
    let entry = h.journal().into_iter().find_map(|e| e.message).unwrap();
    assert_eq!(
        entry.reason,
        Reason::Mark {
            id: "mark-1".into(),
            label: "Marked by hand".into()
        }
    );
    // Владелец снял отметку — письмо снова скрыто.
    *h.policy.policy.lock().unwrap() = Policy::default();
    h.err("get_message", json!({"id": id("INBOX", 2)})).await;
}

#[tokio::test]
async fn marked_thread_does_not_show_new_replies_unless_asked() {
    let messages = vec![
        marked("a1@example.com", "INBOX", 1),
        marked("a2@example.com", "INBOX", 3),
        marked("s1@example.net", "Sent", 1),
    ];
    let h = start(marks_policy(MarkKind::Thread, messages.clone())).await;
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 1)})).await;
    // Ответ Мэллори пришёл в цепочку, но отмечен не был.
    assert_eq!(
        ids(&thread),
        [id("INBOX", 1), id("Sent", 1), id("INBOX", 3)]
    );
    assert!(!thread.to_string().contains("mallory"));
    h.err("get_message", json!({"id": id("INBOX", 4)})).await;

    let mut policy = marks_policy(MarkKind::Thread, messages);
    policy.marks[0].follow_replies = true;
    *h.policy.policy.lock().unwrap() = policy;
    let thread = h.ok("get_thread", json!({"id": id("INBOX", 1)})).await;
    assert_eq!(ids(&thread).len(), 4);
    h.ok("get_message", json!({"id": id("INBOX", 4)})).await;
    // Письма вне цепочки по-прежнему скрыты.
    h.err("get_message", json!({"id": id("INBOX", 2)})).await;
}
