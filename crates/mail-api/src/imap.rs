//! IMAP-клиент поверх TLS: вход, папки, заголовки и письма по UID; реализация
//! [`crate::store::MailStore`].
//!
//! Клиент только читает ящик: папки открываются через `EXAMINE` (только чтение), тела — через
//! `BODY.PEEK` (письмо не помечается прочитанным); `SELECT`, `STORE`, `COPY`, `MOVE`,
//! `EXPUNGE` и `APPEND` не отправляются никогда.
//!
//! От `async-imap` берутся транспорт, разбор ответов (`imap-proto`), `LOGIN` и
//! `AUTHENTICATE`. Остальные команды клиент отправляет сам через
//! [`async_imap::Session::run_command`] и разбирает ответы сам: встроенные методы
//! `async-imap` не проверяют итоговый статус `FETCH`/`LIST`, не отдают `X-GM-THRID` и не
//! умеют литералы (нужны для `SEARCH CHARSET UTF-8` с не-ASCII строками).
//!
//! Журнал: здесь пишутся только имена команд. Но `async-imap` на уровне `trace` (крейт `log`)
//! пишет команды и ответы целиком, включая `LOGIN` с паролем и тексты писем, поэтому
//! подписчик журнала бинарника должен глушить `async_imap` и `imap_proto` (например,
//! `async_imap=warn,imap_proto=warn`).

mod mutf7;
mod wire;

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_imap::imap_proto::{
    AttributeValue, Capability, MailboxDatum, MessageSection, NameAttribute, Outcome, RequestId,
    Response, ResponseCode, SectionPath, Status,
};
use async_trait::async_trait;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::MailError;
use crate::account::{AccountConfig, Provider};
use crate::auth::{ImapAuth, ImapLogin};
use crate::message::{Folder, MessageHeaders, MessageRef, RawMessage};
use crate::store::{FolderUids, MailStore, MessageLabels, Resolved, SearchExpr, ServerSearch};

pub use mutf7::{decode as decode_mailbox_name, encode as encode_mailbox_name};
use wire::{Arg, Limited, ResponseTooLarge};

/// Тайм-аут подключения (TCP, TLS и приветствие сервера) по умолчанию.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Тайм-аут одной команды по умолчанию.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// Наибольший ответ на одну команду по умолчанию.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Сколько писем запрашивать одним `UID FETCH` по умолчанию.
pub const DEFAULT_FETCH_BATCH: usize = 200;

/// Наибольшее число ключей в отборе (`ServerSearch::filter`); длиннее — поиск без отбора.
const MAX_FILTER_KEYS: usize = 200;

/// Запас на служебную часть ответа `FETCH` сверх тела письма.
const FETCH_OVERHEAD: usize = 64 * 1024;
/// Сколько символов текста ошибки сервера показывать.
const SERVER_TEXT_LIMIT: usize = 200;

/// Каким корневым сертификатам доверять.
#[derive(Debug, Clone, Default)]
pub enum TlsRoots {
    /// Системное хранилище сертификатов (`rustls-platform-verifier`).
    #[default]
    Platform,
    /// Своя конфигурация rustls (например, с тестовым корневым сертификатом). Сертификат
    /// сервера проверяется по ней.
    Custom(Arc<ClientConfig>),
}

/// Настройки подключения.
#[derive(Debug, Clone)]
pub struct ImapOptions {
    pub tls: TlsRoots,
    pub connect_timeout: Duration,
    pub command_timeout: Duration,
    /// Наибольший ответ на одну команду; больше — ошибка и разрыв соединения.
    pub max_response_bytes: usize,
    /// Сколько писем запрашивать одним `UID FETCH`.
    pub fetch_batch: usize,
}

impl Default for ImapOptions {
    fn default() -> Self {
        Self {
            tls: TlsRoots::Platform,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            fetch_batch: DEFAULT_FETCH_BATCH,
        }
    }
}

/// Результат проверки подключения (для TUI): вход удался, ящик отвечает.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// Возможности сервера после входа (`CAPABILITY`), в верхнем регистре.
    pub capabilities: Vec<String>,
    /// Число папок ящика.
    pub folders: usize,
}

type ImapStream = Limited<TlsStream<TcpStream>>;
type ImapClient = async_imap::Client<ImapStream>;
type ImapSession = async_imap::Session<ImapStream>;

/// Ящик IMAP. Соединение одно, открывается при первом вызове и переоткрывается после обрыва.
pub struct ImapStore {
    host: String,
    port: u16,
    auth: Arc<dyn ImapAuth>,
    options: ImapOptions,
    state: Mutex<State>,
    /// Имя папки (декодированное) → имя на сервере из последнего `LIST`: если сервер прислал
    /// имя не в modified UTF-7, обратное кодирование дало бы другое имя.
    wire_names: std::sync::Mutex<HashMap<String, String>>,
    /// Строгий отбор ([`relax`]): у почтовых служб (всё, кроме [`Provider::Custom`]) поиск
    /// идёт по индексу, а не по подстроке RFC 3501.
    strict_search: bool,
}

impl std::fmt::Debug for ImapStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapStore")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    conn: Option<Conn>,
    tls: Option<Arc<ClientConfig>>,
}

/// Почему не удалась операция на соединении.
enum Failure {
    /// Соединение оборвалось: можно переподключиться и повторить.
    Lost(&'static str),
    /// Соединение в неизвестном состоянии (тайм-аут, слишком большой или битый ответ):
    /// закрыть, не повторять.
    Broken(MailError),
    /// Сервер ответил `NO`/`BAD` на команду; соединение живо.
    Rejected { verb: &'static str, text: String },
    /// Другая ошибка команды; соединение живо.
    Command(MailError),
}

impl Failure {
    fn into_error(self) -> MailError {
        match self {
            Failure::Lost(message) => MailError::Connection(message.into()),
            Failure::Broken(error) | Failure::Command(error) => error,
            Failure::Rejected { verb, text } => {
                MailError::Protocol(format!("{verb} failed: {text}"))
            }
        }
    }
}

/// Выполнить операцию на соединении: подключиться, если соединения нет; после обрыва уже
/// открытого соединения переподключиться и повторить один раз (все команды только читают,
/// повтор безопасен).
macro_rules! with_conn {
    ($self:ident, $conn:ident, $body:expr) => {{
        let mut guard = $self.state.lock().await;
        let mut retried = false;
        loop {
            let fresh = guard.conn.is_none();
            if fresh {
                let opened = $self.open(&mut guard.tls).await?;
                guard.conn = Some(opened);
            }
            let Some($conn) = guard.conn.as_mut() else {
                break Err(MailError::Connection("not connected".into()));
            };
            match $body.await {
                Ok(value) => break Ok(value),
                Err(Failure::Lost(message)) => {
                    guard.conn = None;
                    if fresh || retried {
                        break Err(MailError::Connection(message.into()));
                    }
                    retried = true;
                    tracing::debug!("IMAP connection lost, reconnecting");
                }
                Err(Failure::Broken(error)) => {
                    guard.conn = None;
                    break Err(error);
                }
                Err(failure) => break Err(failure.into_error()),
            }
        }
    }};
}

impl ImapStore {
    /// Ящик по настройкам профиля. Не подключается: соединение открывается при первом
    /// вызове. Имя для входа берётся из [`ImapAuth::login`].
    pub fn new(
        account: &AccountConfig,
        auth: Arc<dyn ImapAuth>,
        options: ImapOptions,
    ) -> Result<Self, MailError> {
        let host = account.host.trim();
        if host.is_empty() {
            return Err(MailError::Config("IMAP host is empty".into()));
        }
        if account.port == 0 {
            return Err(MailError::Config("IMAP port must not be 0".into()));
        }
        if ServerName::try_from(host.to_string()).is_err() {
            return Err(MailError::Config(format!("invalid IMAP host name: {host}")));
        }
        if options.fetch_batch == 0 || options.max_response_bytes == 0 {
            return Err(MailError::Config(
                "IMAP fetch batch and response limit must be positive".into(),
            ));
        }
        Ok(Self {
            host: host.to_string(),
            port: account.port,
            auth,
            options,
            state: Mutex::new(State::default()),
            wire_names: std::sync::Mutex::new(HashMap::new()),
            strict_search: account.provider != Provider::Custom,
        })
    }

    /// Проверка подключения: вход, число папок и возможности сервера; письма не читаются.
    pub async fn check(&self) -> Result<CheckReport, MailError> {
        let options = &self.options;
        let (capabilities, folders) = with_conn!(self, conn, async {
            let folders = conn.list(options).await?;
            Ok::<_, Failure>((conn.capabilities.clone(), folders.len()))
        })?;
        Ok(CheckReport {
            capabilities,
            folders,
        })
    }

    /// Закрыть соединение (`LOGOUT`), если оно открыто. Следующий вызов подключится заново.
    pub async fn disconnect(&self) {
        let conn = self.state.lock().await.conn.take();
        if let Some(mut conn) = conn {
            let _ = tokio::time::timeout(self.options.connect_timeout, conn.session.logout()).await;
        }
    }

    /// Имя папки для команды: как прислал сервер, иначе — в modified UTF-7.
    fn wire_name(&self, name: &str) -> String {
        let names = self
            .wire_names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        names
            .get(name)
            .cloned()
            .unwrap_or_else(|| mutf7::encode(name))
    }

    fn tls_config(&self) -> Result<Arc<ClientConfig>, MailError> {
        match &self.options.tls {
            TlsRoots::Custom(config) => Ok(config.clone()),
            TlsRoots::Platform => {
                use rustls_platform_verifier::ConfigVerifierExt as _;
                crate::tls::install_crypto_provider();
                ClientConfig::with_platform_verifier()
                    .map(Arc::new)
                    .map_err(|e| {
                        MailError::Connection(format!("cannot load system TLS roots: {e}"))
                    })
            }
        }
    }

    /// Подключиться и войти. Если сервер отклонил данные для входа, источник данных узнаёт
    /// об этом ([`ImapAuth::rejected`]) и вход повторяется один раз на новом соединении.
    async fn open(&self, tls: &mut Option<Arc<ClientConfig>>) -> Result<Conn, MailError> {
        let config = match tls {
            Some(config) => config.clone(),
            None => {
                let config = self.tls_config()?;
                *tls = Some(config.clone());
                config
            }
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let client = self.handshake(config.clone()).await?;
            let login = self.auth.login().await?;
            let password = matches!(login, ImapLogin::Password { .. });
            tracing::debug!(host = %self.host, method = if password { "LOGIN" } else { "XOAUTH2" }, "IMAP login");
            let outcome =
                tokio::time::timeout(self.options.command_timeout, login_with(client, login))
                    .await
                    .map_err(|_| {
                        MailError::Timeout(format!(
                            "IMAP login did not complete in {}",
                            seconds(self.options.command_timeout)
                        ))
                    })?;
            match outcome {
                Ok(session) => {
                    let mut conn = Conn {
                        session,
                        capabilities: Vec::new(),
                    };
                    conn.load_capabilities(&self.options)
                        .await
                        .map_err(Failure::into_error)?;
                    return Ok(conn);
                }
                Err(LoginError::Rejected) => {
                    self.auth.rejected().await;
                    if attempt < 2 {
                        tracing::debug!("IMAP login rejected, retrying once");
                        continue;
                    }
                    return Err(MailError::Auth(if password {
                        "the IMAP server rejected the login and app password; check them in \
                         the profile"
                            .into()
                    } else {
                        "the IMAP server rejected the OAuth access token even after refreshing \
                         it; sign in again"
                            .into()
                    }));
                }
                Err(LoginError::Failed(error)) => return Err(error),
            }
        }
    }

    /// TCP, TLS и приветствие сервера.
    async fn handshake(&self, config: Arc<ClientConfig>) -> Result<ImapClient, MailError> {
        let (host, port) = (self.host.as_str(), self.port);
        let timeout = self.options.connect_timeout;
        let timed_out = || {
            MailError::Timeout(format!(
                "connecting to {host}:{port} took longer than {}",
                seconds(timeout)
            ))
        };
        tracing::debug!(host, port, "connecting to IMAP server");
        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
            .await
            .map_err(|_| timed_out())?
            .map_err(|e| MailError::Connection(format!("cannot connect to {host}:{port}: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| MailError::Config(format!("invalid IMAP host name: {host}")))?;
        let tls = tokio::time::timeout(
            timeout,
            TlsConnector::from(config).connect(server_name, tcp),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|e| MailError::Connection(format!("TLS handshake with {host} failed: {e}")))?;
        let mut client = ImapClient::new(Limited::new(tls, self.options.max_response_bytes));
        let greeting = tokio::time::timeout(timeout, client.read_response())
            .await
            .map_err(|_| timed_out())?
            .map_err(|e| io_failure(e).into_error())?
            .ok_or_else(|| MailError::Connection("the IMAP server closed the connection".into()))?;
        match greeting.parsed() {
            Response::Data {
                status: Status::Ok, ..
            } => Ok(client),
            Response::Data {
                status: Status::Bye,
                ..
            } => Err(MailError::Connection(
                "the IMAP server refused the connection".into(),
            )),
            Response::Data {
                status: Status::PreAuth,
                ..
            } => Err(MailError::Protocol(
                "PREAUTH greeting is not supported".into(),
            )),
            _ => Err(MailError::Protocol(
                "unexpected IMAP server greeting".into(),
            )),
        }
    }
}

#[async_trait]
impl MailStore for ImapStore {
    async fn folders(&self) -> Result<Vec<Folder>, MailError> {
        let options = &self.options;
        let listed = with_conn!(self, conn, conn.list(options))?;
        let mut names = self
            .wire_names
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        names.clear();
        let mut folders = Vec::with_capacity(listed.len());
        for (folder, wire) in listed {
            names.insert(folder.name.clone(), wire);
            folders.push(folder);
        }
        Ok(folders)
    }

    async fn uids(&self, folder: &str, search: &ServerSearch) -> Result<FolderUids, MailError> {
        let options = &self.options;
        let mailbox = self.wire_name(folder);
        let strict = self.strict_search;
        with_conn!(self, conn, conn.search(&mailbox, search, options, strict))
    }

    async fn headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageHeaders>, MailError> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let options = &self.options;
        let mailbox = self.wire_name(folder);
        with_conn!(
            self,
            conn,
            conn.headers(folder, &mailbox, uid_validity, uids, options)
        )
    }

    async fn raw_message(
        &self,
        id: &MessageRef,
        max_bytes: usize,
    ) -> Result<Option<RawMessage>, MailError> {
        let options = &self.options;
        let mailbox = self.wire_name(&id.folder);
        with_conn!(self, conn, conn.raw(id, &mailbox, max_bytes, options))
    }

    async fn labels(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageLabels>, MailError> {
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let options = &self.options;
        let mailbox = self.wire_name(folder);
        with_conn!(
            self,
            conn,
            conn.labels(&mailbox, uid_validity, uids, options)
        )
    }
}

/// Итог входа.
enum LoginError {
    /// Сервер отклонил данные для входа (`NO`).
    Rejected,
    Failed(MailError),
}

async fn login_with(client: ImapClient, login: ImapLogin) -> Result<ImapSession, LoginError> {
    match login {
        ImapLogin::Password { username, password } => client
            .login(&username, password.as_str())
            .await
            .map_err(|(error, _)| login_error(error)),
        ImapLogin::XOAuth2 {
            username,
            access_token,
        } => {
            let sasl = XOAuth2 {
                response: Some(Zeroizing::new(format!(
                    "user={username}\x01auth=Bearer {}\x01\x01",
                    access_token.as_str()
                ))),
            };
            client
                .authenticate("XOAUTH2", sasl)
                .await
                .map_err(|(error, _)| login_error(error))
        }
    }
}

fn login_error(error: async_imap::error::Error) -> LoginError {
    use async_imap::error::Error;
    // Тексты ошибок async-imap не используются: в них бывает ответ сервера целиком.
    let error = match error {
        Error::No(_) => return LoginError::Rejected,
        Error::Bad(_) => MailError::Protocol("the IMAP server rejected the login command".into()),
        Error::Validate(_) => MailError::Auth(
            "the login or password contains line breaks that IMAP cannot send".into(),
        ),
        Error::Io(e) => io_failure(e).into_error(),
        Error::ConnectionLost => {
            MailError::Connection("the IMAP server closed the connection during login".into())
        }
        Error::Parse(_) => MailError::Protocol("malformed IMAP response during login".into()),
        _ => MailError::Protocol("IMAP login failed".into()),
    };
    LoginError::Failed(error)
}

/// SASL XOAUTH2: первый ответ — `user=…\x01auth=Bearer …\x01\x01`. Если токен не подошёл,
/// сервер присылает продолжение с описанием ошибки, клиент отвечает пустой строкой, и
/// сервер завершает команду с `NO`.
struct XOAuth2 {
    response: Option<Zeroizing<String>>,
}

struct SaslResponse(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for SaslResponse {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl async_imap::Authenticator for XOAuth2 {
    type Response = SaslResponse;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        let bytes = self
            .response
            .take()
            .map(|response| response.as_bytes().to_vec())
            .unwrap_or_default();
        SaslResponse(Zeroizing::new(bytes))
    }
}

/// Ошибка ввода-вывода соединения. Текст ошибок разбора не используется: `async-imap`
/// кладёт в него непрочитанные данные ответа (то есть, возможно, содержимое писем).
fn io_failure(error: io::Error) -> Failure {
    if let Some(too_large) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ResponseTooLarge>())
    {
        return Failure::Broken(MailError::Protocol(too_large.to_string()));
    }
    match error.kind() {
        // rustls сообщает об ошибках TLS как InvalidData; его тексты без данных писем.
        io::ErrorKind::InvalidData => {
            Failure::Broken(MailError::Connection(format!("TLS error: {error}")))
        }
        io::ErrorKind::Other => {
            Failure::Broken(MailError::Protocol("malformed IMAP server response".into()))
        }
        _ => Failure::Lost("the connection to the IMAP server was lost"),
    }
}

fn imap_failure(error: async_imap::error::Error) -> Failure {
    use async_imap::error::Error;
    match error {
        Error::Io(e) => io_failure(e),
        Error::ConnectionLost => Failure::Lost("the IMAP server closed the connection"),
        Error::Validate(_) => Failure::Command(MailError::Config(
            "IMAP command argument contains a line break".into(),
        )),
        _ => Failure::Broken(MailError::Protocol("unexpected IMAP client error".into())),
    }
}

/// Текст ответа сервера для ошибки: без управляющих символов и не длиннее лимита.
fn server_text(information: Option<&str>) -> String {
    let text: String = information
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(SERVER_TEXT_LIMIT)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        "no details from the server".into()
    } else {
        text.to_string()
    }
}

/// Открытая папка.
enum Examined {
    Open {
        uid_validity: u32,
    },
    /// Папки нет (`NO [NONEXISTENT]`, RFC 5530).
    Missing,
}

/// Поля одного ответа `FETCH`.
#[derive(Default)]
struct Fetched {
    uid: Option<u32>,
    size: Option<u32>,
    header: Option<Vec<u8>>,
    body: Option<Vec<u8>>,
    labels: Vec<String>,
    thread_id: Option<String>,
}

fn fetched(attrs: &[AttributeValue<'_>]) -> Fetched {
    let mut out = Fetched::default();
    for attr in attrs {
        match attr {
            AttributeValue::Uid(uid) => out.uid = Some(*uid),
            AttributeValue::Rfc822Size(size) => out.size = Some(*size),
            AttributeValue::BodySection {
                section: Some(SectionPath::Full(MessageSection::Header)),
                data,
                ..
            }
            | AttributeValue::Rfc822Header(data) => {
                out.header = Some(data.as_deref().unwrap_or_default().to_vec());
            }
            AttributeValue::BodySection {
                section: None,
                data,
                ..
            } => out.body = Some(data.as_deref().unwrap_or_default().to_vec()),
            AttributeValue::GmailLabels(labels) => {
                out.labels = labels
                    .iter()
                    .map(|label| {
                        // Системные метки (`\Inbox`, `\Sent`) — как есть, остальные — имена
                        // в modified UTF-7.
                        if label.starts_with('\\') {
                            label.to_string()
                        } else {
                            mutf7::decode_or_raw(label)
                        }
                    })
                    .collect();
            }
            AttributeValue::GmailThrId(id) => out.thread_id = Some(id.to_string()),
            _ => {}
        }
    }
    out
}

fn special_use(attributes: &[NameAttribute<'_>]) -> Option<String> {
    attributes.iter().find_map(|attribute| {
        let name = match attribute {
            NameAttribute::All => "\\All",
            NameAttribute::Archive => "\\Archive",
            NameAttribute::Drafts => "\\Drafts",
            NameAttribute::Flagged => "\\Flagged",
            NameAttribute::Junk => "\\Junk",
            NameAttribute::Sent => "\\Sent",
            NameAttribute::Trash => "\\Trash",
            NameAttribute::Extension(name) if name.eq_ignore_ascii_case("\\Important") => {
                "\\Important"
            }
            _ => return None,
        };
        Some(name.to_string())
    })
}

fn selectable(attributes: &[NameAttribute<'_>]) -> bool {
    !attributes.iter().any(|attribute| match attribute {
        NameAttribute::NoSelect => true,
        NameAttribute::Extension(name) => name.eq_ignore_ascii_case("\\NonExistent"),
        _ => false,
    })
}

/// Итог команды, если `response` — её завершающий ответ.
fn done_status(
    verb: &'static str,
    tag: &RequestId,
    response: &Response<'_>,
) -> Option<Result<(), Failure>> {
    match response {
        Response::Done {
            tag: done_tag,
            status,
            outcome,
        } if *done_tag == *tag => Some(match status {
            Status::Ok => Ok(()),
            _ => Err(Failure::Rejected {
                verb,
                text: server_text(outcome.information.as_deref()),
            }),
        }),
        _ => None,
    }
}

/// Соединение после входа.
struct Conn {
    session: ImapSession,
    /// Возможности сервера в верхнем регистре.
    capabilities: Vec<String>,
}

impl Conn {
    fn has(&self, capability: &str) -> bool {
        self.capabilities
            .iter()
            .any(|known| known.eq_ignore_ascii_case(capability))
    }

    fn gmail(&self) -> bool {
        self.has("X-GM-EXT-1")
    }

    /// Команда с тайм-аутом: каждый нетеговый ответ уходит в `handler`, итоговый статус
    /// проверен.
    async fn exec<F>(
        &mut self,
        verb: &'static str,
        args: &[Arg<'_>],
        budget: usize,
        options: &ImapOptions,
        handler: F,
    ) -> Result<(), Failure>
    where
        F: FnMut(&Response<'_>) + Send,
    {
        // В журнал — только имя команды: аргументы бывают адресами, темами и токенами.
        tracing::debug!(command = verb, "IMAP command");
        let parts = wire::build(verb, args);
        match tokio::time::timeout(
            options.command_timeout,
            self.exec_parts(verb, &parts, budget, handler),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(Failure::Broken(MailError::Timeout(format!(
                "IMAP {verb} did not complete in {}",
                seconds(options.command_timeout)
            )))),
        }
    }

    async fn exec_parts<F>(
        &mut self,
        verb: &'static str,
        parts: &[String],
        budget: usize,
        mut handler: F,
    ) -> Result<(), Failure>
    where
        F: FnMut(&Response<'_>) + Send,
    {
        self.session.get_mut().reset(budget);
        let Some((first, rest)) = parts.split_first() else {
            return Err(Failure::Command(MailError::Protocol(
                "empty command".into(),
            )));
        };
        let tag = self
            .session
            .run_command(first)
            .await
            .map_err(imap_failure)?;
        for part in rest {
            // Перед литералом — ждать `+` от сервера.
            loop {
                let response = self
                    .session
                    .read_response()
                    .await
                    .map_err(io_failure)?
                    .ok_or(Failure::Lost("the IMAP server closed the connection"))?;
                let parsed = response.parsed();
                if matches!(parsed, Response::Continue(_)) {
                    break;
                }
                if let Some(done) = done_status(verb, &tag, parsed) {
                    done?;
                    return Err(Failure::Broken(MailError::Protocol(format!(
                        "the IMAP server completed {verb} before receiving the literal"
                    ))));
                }
            }
            self.session
                .run_command_untagged(part)
                .await
                .map_err(imap_failure)?;
        }
        loop {
            let response = self
                .session
                .read_response()
                .await
                .map_err(io_failure)?
                .ok_or(Failure::Lost("the IMAP server closed the connection"))?;
            let parsed = response.parsed();
            if let Some(done) = done_status(verb, &tag, parsed) {
                return done;
            }
            handler(parsed);
        }
    }

    async fn load_capabilities(&mut self, options: &ImapOptions) -> Result<(), Failure> {
        let mut capabilities = Vec::new();
        self.exec(
            "CAPABILITY",
            &[],
            options.max_response_bytes,
            options,
            |response| {
                if let Response::Capabilities(list) = response {
                    capabilities.extend(list.iter().map(|capability| match capability {
                        Capability::Imap4rev1 => "IMAP4REV1".to_string(),
                        Capability::Auth(mechanism) => {
                            format!("AUTH={}", mechanism.to_uppercase())
                        }
                        Capability::Atom(atom) => atom.to_uppercase(),
                    }));
                }
            },
        )
        .await?;
        capabilities.sort();
        capabilities.dedup();
        self.capabilities = capabilities;
        Ok(())
    }

    async fn list(&mut self, options: &ImapOptions) -> Result<Vec<(Folder, String)>, Failure> {
        let mut args = vec![Arg::Str(""), Arg::Str("*")];
        if self.has("SPECIAL-USE") && self.has("LIST-EXTENDED") {
            args.push(Arg::Raw("RETURN (SPECIAL-USE)"));
        }
        let mut folders = Vec::new();
        self.exec(
            "LIST",
            &args,
            options.max_response_bytes,
            options,
            |response| {
                if let Response::MailboxData(MailboxDatum::List(data)) = response {
                    let wire = data.name.to_string();
                    folders.push((
                        Folder {
                            name: mutf7::decode_or_raw(&wire),
                            delimiter: data.delimiter.as_ref().map(|d| d.to_string()),
                            special_use: special_use(&data.name_attributes),
                            selectable: selectable(&data.name_attributes),
                        },
                        wire,
                    ));
                }
            },
        )
        .await?;
        Ok(folders)
    }

    async fn examine(&mut self, mailbox: &str, options: &ImapOptions) -> Result<Examined, Failure> {
        let mut uid_validity = None;
        let result = self
            .exec(
                "EXAMINE",
                &[Arg::Str(mailbox)],
                options.max_response_bytes,
                options,
                |response| {
                    if let Response::Data {
                        outcome:
                            Outcome {
                                code: Some(ResponseCode::UidValidity(value)),
                                ..
                            },
                        ..
                    } = response
                    {
                        uid_validity = Some(*value);
                    }
                },
            )
            .await;
        match result {
            Ok(()) => {}
            Err(Failure::Rejected { text, .. })
                if text.to_ascii_uppercase().contains("[NONEXISTENT]") =>
            {
                return Ok(Examined::Missing);
            }
            Err(failure) => return Err(failure),
        }
        uid_validity
            .map(|uid_validity| Examined::Open { uid_validity })
            .ok_or_else(|| {
                Failure::Command(MailError::Protocol(
                    "the IMAP server did not report UIDVALIDITY".into(),
                ))
            })
    }

    async fn search(
        &mut self,
        mailbox: &str,
        search: &ServerSearch,
        options: &ImapOptions,
        strict: bool,
    ) -> Result<FolderUids, Failure> {
        let uid_validity = match self.examine(mailbox, options).await? {
            Examined::Open { uid_validity } => uid_validity,
            Examined::Missing => {
                return Err(Failure::Command(MailError::Protocol(
                    "the folder does not exist".into(),
                )));
            }
        };
        let since = search.since.map(wire::search_date);
        let before = search.before.map(wire::search_date);
        let thread_id = match &search.gmail_thread_id {
            Some(id) if self.gmail() => {
                if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Failure::Command(MailError::Config(
                        "Gmail thread id must be a decimal number".into(),
                    )));
                }
                Some(id.as_str())
            }
            // Без расширений Gmail условие не передаётся: сервер вернёт больше кандидатов,
            // точную проверку делает ядро.
            _ => None,
        };

        let filter = match search.filter.as_ref() {
            None => None,
            Some(filter) => match relax(filter, strict || self.gmail(), true).resolve(self.gmail())
            {
                Resolved::Nothing => {
                    // Отбор не пропускает ни одного письма: сервер не спрашиваем.
                    return Ok(FolderUids {
                        uid_validity,
                        uids: Vec::new(),
                    });
                }
                Resolved::All => None,
                // Слишком длинная команда: сервер может её отклонить, отбора нет.
                Resolved::Expr(expr) if expr.keys() > MAX_FILTER_KEYS => None,
                Resolved::Expr(expr) => Some(expr),
            },
        };
        let since = since.as_deref();
        let before = before.as_deref();
        let mut sets = Vec::new();
        if let Some(filter) = &filter {
            uid_sets(filter, &mut sets);
        }
        let mut uids = match self
            .uid_search(
                search_args(search, since, before, thread_id, filter.as_ref(), &sets),
                options,
            )
            .await
        {
            // Сервер не понял отбор (`BAD`/`NO`): отбор — только оптимизация, повторяем
            // без него.
            Err(Failure::Rejected { .. }) if filter.is_some() => {
                tracing::debug!("IMAP server rejected the prefilter, searching without it");
                self.uid_search(
                    search_args(search, since, before, thread_id, None, &[]),
                    options,
                )
                .await?
            }
            other => other?,
        };
        uids.sort_unstable();
        uids.dedup();
        Ok(FolderUids { uid_validity, uids })
    }

    async fn uid_search(
        &mut self,
        args: Vec<Arg<'_>>,
        options: &ImapOptions,
    ) -> Result<Vec<u32>, Failure> {
        let mut uids = Vec::new();
        self.exec(
            "UID SEARCH",
            &args,
            options.max_response_bytes,
            options,
            |response| {
                if let Response::MailboxData(MailboxDatum::Search(found)) = response {
                    uids.extend_from_slice(found);
                }
            },
        )
        .await?;
        Ok(uids)
    }

    async fn headers(
        &mut self,
        folder: &str,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
        options: &ImapOptions,
    ) -> Result<Vec<MessageHeaders>, Failure> {
        match self.examine(mailbox, options).await? {
            Examined::Open {
                uid_validity: current,
            } if current == uid_validity => {}
            _ => return Ok(Vec::new()),
        }
        let items = if self.gmail() {
            "(UID RFC822.SIZE BODY.PEEK[HEADER] X-GM-LABELS X-GM-THRID)"
        } else {
            "(UID RFC822.SIZE BODY.PEEK[HEADER])"
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut sorted: Vec<u32> = wanted.iter().copied().collect();
        sorted.sort_unstable();

        let mut found: HashMap<u32, MessageHeaders> = HashMap::new();
        for batch in sorted.chunks(options.fetch_batch) {
            let set = wire::uid_set(batch);
            self.exec(
                "UID FETCH",
                &[Arg::Raw(&set), Arg::Raw(items)],
                options.max_response_bytes,
                options,
                |response| {
                    let Response::Fetch(_, attrs) = response else {
                        return;
                    };
                    let fetched = fetched(attrs);
                    // Ответы FETCH без UID или с чужим UID — уведомления сервера об
                    // изменениях других писем.
                    let Some(uid) = fetched.uid.filter(|uid| wanted.contains(uid)) else {
                        return;
                    };
                    let fields = crate::parse::parse_header_fields(
                        fetched.header.as_deref().unwrap_or_default(),
                    );
                    found.insert(
                        uid,
                        MessageHeaders {
                            id: MessageRef {
                                folder: folder.to_string(),
                                uid_validity,
                                uid,
                            },
                            size: fetched.size,
                            labels: fetched.labels,
                            thread_id: fetched.thread_id,
                            fields,
                        },
                    );
                },
            )
            .await?;
        }
        Ok(uids.iter().filter_map(|uid| found.remove(uid)).collect())
    }

    /// Метки Gmail (или только UID — в ящике без меток) по UID: без заголовков.
    async fn labels(
        &mut self,
        mailbox: &str,
        uid_validity: u32,
        uids: &[u32],
        options: &ImapOptions,
    ) -> Result<Vec<MessageLabels>, Failure> {
        match self.examine(mailbox, options).await? {
            Examined::Open {
                uid_validity: current,
            } if current == uid_validity => {}
            _ => return Ok(Vec::new()),
        }
        let items = if self.gmail() {
            "(UID X-GM-LABELS X-GM-THRID)"
        } else {
            "(UID)"
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        let mut sorted: Vec<u32> = wanted.iter().copied().collect();
        sorted.sort_unstable();
        let mut found: HashMap<u32, MessageLabels> = HashMap::new();
        for batch in sorted.chunks(options.fetch_batch.saturating_mul(10).max(1)) {
            let set = wire::uid_set(batch);
            self.exec(
                "UID FETCH",
                &[Arg::Raw(&set), Arg::Raw(items)],
                options.max_response_bytes,
                options,
                |response| {
                    let Response::Fetch(_, attrs) = response else {
                        return;
                    };
                    let fetched = fetched(attrs);
                    let Some(uid) = fetched.uid.filter(|uid| wanted.contains(uid)) else {
                        return;
                    };
                    found.insert(
                        uid,
                        MessageLabels {
                            uid,
                            labels: fetched.labels,
                            thread_id: fetched.thread_id,
                        },
                    );
                },
            )
            .await?;
        }
        Ok(uids.iter().filter_map(|uid| found.remove(uid)).collect())
    }

    async fn raw(
        &mut self,
        id: &MessageRef,
        mailbox: &str,
        max_bytes: usize,
        options: &ImapOptions,
    ) -> Result<Option<RawMessage>, Failure> {
        match self.examine(mailbox, options).await? {
            Examined::Open { uid_validity } if uid_validity == id.uid_validity => {}
            _ => return Ok(None),
        }
        let uid = id.uid.to_string();
        let items = if max_bytes == 0 {
            "(UID RFC822.SIZE)".to_string()
        } else {
            format!("(UID RFC822.SIZE BODY.PEEK[]<0.{max_bytes}>)")
        };
        let budget = options
            .max_response_bytes
            .max(max_bytes.saturating_add(FETCH_OVERHEAD));
        let mut message = None;
        self.exec(
            "UID FETCH",
            &[Arg::Raw(&uid), Arg::Raw(&items)],
            budget,
            options,
            |response| {
                let Response::Fetch(_, attrs) = response else {
                    return;
                };
                let fetched = fetched(attrs);
                if fetched.uid != Some(id.uid) || message.is_some() {
                    return;
                }
                let mut bytes = fetched.body.unwrap_or_default();
                let mut truncated = match fetched.size {
                    Some(size) => usize::try_from(size).unwrap_or(usize::MAX) > max_bytes,
                    None => bytes.len() >= max_bytes,
                };
                if bytes.len() > max_bytes {
                    bytes.truncate(max_bytes);
                    truncated = true;
                }
                message = Some(RawMessage {
                    bytes,
                    truncated,
                    size: fetched.size,
                });
            },
        )
        .await?;
        Ok(message)
    }
}

/// Аргументы `UID SEARCH`: условия поиска и отбор (через И).
fn search_args<'a>(
    search: &'a ServerSearch,
    since: Option<&'a str>,
    before: Option<&'a str>,
    thread_id: Option<&'a str>,
    filter: Option<&'a SearchExpr>,
    sets: &'a [String],
) -> Vec<Arg<'a>> {
    let mut args: Vec<Arg<'a>> = Vec::new();
    for (key, value) in [
        ("FROM", &search.from),
        ("TO", &search.to),
        ("SUBJECT", &search.subject),
        ("TEXT", &search.text),
    ] {
        if let Some(value) = value {
            args.push(Arg::Raw(key));
            args.push(Arg::Str(value));
        }
    }
    if let Some(since) = since {
        args.push(Arg::Raw("SINCE"));
        args.push(Arg::Raw(since));
    }
    if let Some(before) = before {
        args.push(Arg::Raw("BEFORE"));
        args.push(Arg::Raw(before));
    }
    for (name, value) in &search.header {
        args.push(Arg::Raw("HEADER"));
        args.push(Arg::Str(name));
        args.push(Arg::Str(value));
    }
    if let Some(thread_id) = thread_id {
        args.push(Arg::Raw("X-GM-THRID"));
        args.push(Arg::Raw(thread_id));
    }
    let mut next = 0;
    match filter {
        // Верхний уровень `SEARCH` — уже И: скобки не нужны.
        Some(SearchExpr::And(items)) => items
            .iter()
            .for_each(|item| push_expr(&mut args, item, sets, &mut next)),
        Some(expr) => push_expr(&mut args, expr, sets, &mut next),
        None => {}
    }
    if args.is_empty() {
        args.push(Arg::Raw("ALL"));
    }
    if args.iter().any(Arg::is_non_ascii) {
        args.insert(0, Arg::Raw("CHARSET UTF-8"));
    }
    args
}

/// Выражение отбора в синтаксисе `SEARCH`: И — в скобках, ИЛИ — префиксная цепочка
/// `OR a OR b c`. Выражение уже упрощено ([`SearchExpr::resolve`]): И и ИЛИ — не меньше
/// чем из двух частей.
///
/// Наборы UID ([`SearchExpr::Uids`]) заранее записаны строками в `sets` ([`uid_sets`]) в том же
/// порядке обхода; `next` — номер следующего.
fn push_expr<'a>(
    args: &mut Vec<Arg<'a>>,
    expr: &'a SearchExpr,
    sets: &'a [String],
    next: &mut usize,
) {
    match expr {
        SearchExpr::And(items) => {
            args.push(Arg::Open);
            if items.is_empty() {
                args.push(Arg::Raw("ALL"));
            }
            items
                .iter()
                .for_each(|item| push_expr(args, item, sets, next));
            args.push(Arg::Close);
        }
        SearchExpr::Or(items) => {
            if items.is_empty() {
                // Не бывает после `resolve`; «ни одного письма» без отдельного ключа.
                args.extend([Arg::Raw("NOT"), Arg::Raw("ALL")]);
            }
            for (index, item) in items.iter().enumerate() {
                if index + 1 < items.len() {
                    args.push(Arg::Raw("OR"));
                }
                push_expr(args, item, sets, next);
            }
        }
        SearchExpr::Not(inner) => {
            args.push(Arg::Raw("NOT"));
            push_expr(args, inner, sets, next);
        }
        SearchExpr::IfLabels(inner) => push_expr(args, inner, sets, next),
        SearchExpr::From(value) => args.extend([Arg::Raw("FROM"), Arg::Str(value)]),
        SearchExpr::To(value) => args.extend([Arg::Raw("TO"), Arg::Str(value)]),
        SearchExpr::Cc(value) => args.extend([Arg::Raw("CC"), Arg::Str(value)]),
        SearchExpr::Subject(value) => args.extend([Arg::Raw("SUBJECT"), Arg::Str(value)]),
        SearchExpr::Header(name, value) => {
            args.extend([Arg::Raw("HEADER"), Arg::Str(name), Arg::Str(value)]);
        }
        SearchExpr::Uids(_) => {
            // `sets` построен обходом того же выражения, так что набор есть всегда; иначе —
            // `ALL`, чтобы команда осталась правильной.
            match sets.get(*next) {
                Some(set) => args.extend([Arg::Raw("UID"), Arg::Raw(set)]),
                None => args.push(Arg::Raw("ALL")),
            }
            *next += 1;
        }
    }
}

/// Наборы UID выражения строками (`1:3,7`) в порядке обхода [`push_expr`].
fn uid_sets(expr: &SearchExpr, out: &mut Vec<String>) {
    match expr {
        SearchExpr::And(items) | SearchExpr::Or(items) => {
            items.iter().for_each(|item| uid_sets(item, out));
        }
        SearchExpr::Not(inner) | SearchExpr::IfLabels(inner) => uid_sets(inner, out),
        SearchExpr::Uids(uids) => out.push(wire::uid_set(uids)),
        SearchExpr::From(_)
        | SearchExpr::To(_)
        | SearchExpr::Cc(_)
        | SearchExpr::Subject(_)
        | SearchExpr::Header(..) => {}
    }
}

/// Ключи, которые сервер этого ящика может выполнить не как поиск подстроки, заменяются на
/// «не знаю»: в положительной позиции — все письма, под `NOT` — ни одного. В строгом режиме
/// (`strict`) остаются только точные адреса (`FROM a@example.com`); тема, домены
/// (`FROM example.com` и поддомены) и произвольные заголовки (`HEADER Delivered-To`) отбор
/// не сужают. Строгий режим — для Gmail (ищет словами своего разбора) и всех почтовых
/// служб (Яндекс, iCloud, Exchange Online ищут по своему индексу: поддомен или заголовок
/// там может не найтись). По RFC 3501 (подстрока) — только свой сервер.
fn relax(expr: &SearchExpr, strict: bool, positive: bool) -> SearchExpr {
    let unknown = || {
        if positive {
            SearchExpr::And(Vec::new())
        } else {
            SearchExpr::Or(Vec::new())
        }
    };
    match expr {
        SearchExpr::And(items) => {
            SearchExpr::And(items.iter().map(|i| relax(i, strict, positive)).collect())
        }
        SearchExpr::Or(items) => {
            SearchExpr::Or(items.iter().map(|i| relax(i, strict, positive)).collect())
        }
        SearchExpr::Not(inner) => SearchExpr::Not(Box::new(relax(inner, strict, !positive))),
        SearchExpr::IfLabels(inner) => {
            SearchExpr::IfLabels(Box::new(relax(inner, strict, positive)))
        }
        SearchExpr::From(value) | SearchExpr::To(value) | SearchExpr::Cc(value)
            if strict && !value.contains('@') =>
        {
            unknown()
        }
        SearchExpr::Subject(_) | SearchExpr::Header(..) if strict => unknown(),
        leaf => leaf.clone(),
    }
}

/// Длительность для текста ошибки: `60 s`, `0.3 s`.
fn seconds(duration: Duration) -> String {
    let secs = duration.as_secs_f64();
    if secs.fract() == 0.0 {
        format!("{secs:.0} s")
    } else {
        format!("{secs:.1} s")
    }
}
