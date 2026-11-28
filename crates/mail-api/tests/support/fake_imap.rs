//! Поддельный IMAP-сервер для тестов: TLS с самоподписанным сертификатом на
//! `127.0.0.1:0`, скриптуемые папки и письма, журнал команд и сбои по запросу (задержка
//! ответа, обрыв соединения).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Команды, которых клиент только для чтения не должен отправлять никогда.
const FORBIDDEN: &[&str] = &[
    "SELECT",
    "STORE",
    "UID STORE",
    "COPY",
    "UID COPY",
    "MOVE",
    "UID MOVE",
    "EXPUNGE",
    "UID EXPUNGE",
    "APPEND",
    "CREATE",
    "DELETE",
    "RENAME",
    "SUBSCRIBE",
    "UNSUBSCRIBE",
];

#[derive(Debug, Clone)]
pub struct FakeMessage {
    pub uid: u32,
    pub raw: Vec<u8>,
    /// Метки Gmail в виде на проводе (`\Inbox`, имена в modified UTF-7).
    pub labels: Vec<String>,
    pub thread_id: Option<u64>,
}

impl FakeMessage {
    pub fn new(uid: u32, from: &str, subject: &str, body: &str) -> Self {
        let raw = format!(
            "From: {from}\r\nTo: me@example.test\r\nSubject: {subject}\r\n\
             Message-ID: <{uid}@example.test>\r\n\r\n{body}"
        );
        Self {
            uid,
            raw: raw.into_bytes(),
            labels: Vec::new(),
            thread_id: None,
        }
    }

    fn header(&self) -> &[u8] {
        match self.raw.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(end) => &self.raw[..end + 4],
            None => &self.raw,
        }
    }

    fn header_field(&self, name: &str) -> String {
        let header = String::from_utf8_lossy(self.header()).to_string();
        let prefix = format!("{}:", name.to_lowercase());
        header
            .split("\r\n")
            .find(|line| line.to_lowercase().starts_with(&prefix))
            .map(|line| line[prefix.len()..].trim().to_string())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub struct FakeFolder {
    /// Имя на проводе (modified UTF-7).
    pub wire_name: String,
    pub attributes: String,
    pub uid_validity: u32,
    pub messages: Vec<FakeMessage>,
}

impl FakeFolder {
    pub fn new(wire_name: &str, attributes: &str, uid_validity: u32) -> Self {
        Self {
            wire_name: wire_name.into(),
            attributes: attributes.into(),
            uid_validity,
            messages: Vec::new(),
        }
    }

    pub fn with_messages(mut self, messages: Vec<FakeMessage>) -> Self {
        self.messages = messages;
        self
    }
}

#[derive(Debug, Clone)]
pub struct Script {
    pub capabilities: String,
    pub username: String,
    pub passwords: Vec<String>,
    pub tokens: Vec<String>,
    pub folders: Vec<FakeFolder>,
    /// `UID SEARCH` с этим ключом отклоняется (`BAD`), как на сервере, который его не знает.
    pub rejected_search_key: Option<String>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            capabilities: "IMAP4rev1 AUTH=XOAUTH2".into(),
            username: "user@example.test".into(),
            passwords: vec!["secret".into()],
            tokens: vec!["token".into()],
            folders: vec![FakeFolder::new("INBOX", "\\HasNoChildren", 7)],
            rejected_search_key: None,
        }
    }
}

#[derive(Default)]
struct Faults {
    delay: Option<(String, Duration)>,
    drop_on: Option<String>,
}

struct Shared {
    script: Script,
    faults: Faults,
    log: Vec<String>,
    connections: usize,
}

pub struct FakeServer {
    pub port: u16,
    shared: Arc<Mutex<Shared>>,
    cert: CertificateDer<'static>,
    task: JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    pub async fn start(script: Script) -> Self {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
            .expect("generate certificate");
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("server config");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let shared = Arc::new(Mutex::new(Shared {
            script,
            faults: Faults::default(),
            log: Vec::new(),
            connections: 0,
        }));
        let task_shared = shared.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let shared = task_shared.clone();
                tokio::spawn(async move {
                    shared.lock().unwrap().connections += 1;
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve(tls, shared).await;
                    }
                });
            }
        });
        Self {
            port,
            shared,
            cert,
            task,
        }
    }

    /// Конфигурация клиента, доверяющая сертификату сервера.
    pub fn client_config(&self) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.clone()).expect("add root");
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// Конфигурация клиента без корневых сертификатов: сертификат сервера не пройдёт.
    pub fn untrusted_client_config(&self) -> Arc<ClientConfig> {
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    /// Команды клиента без тегов, литералы подставлены на место.
    pub fn commands(&self) -> Vec<String> {
        self.shared.lock().unwrap().log.clone()
    }

    /// Команды, начинающиеся с `prefix`.
    pub fn commands_starting(&self, prefix: &str) -> Vec<String> {
        self.commands()
            .into_iter()
            .filter(|command| command.starts_with(prefix))
            .collect()
    }

    pub fn connections(&self) -> usize {
        self.shared.lock().unwrap().connections
    }

    pub fn set_uid_validity(&self, wire_name: &str, uid_validity: u32) {
        let mut shared = self.shared.lock().unwrap();
        for folder in &mut shared.script.folders {
            if folder.wire_name == wire_name {
                folder.uid_validity = uid_validity;
            }
        }
    }

    /// Следующая команда `verb` (на любом соединении) обрывает соединение без ответа.
    pub fn drop_next(&self, verb: &str) {
        self.shared.lock().unwrap().faults.drop_on = Some(verb.into());
    }

    /// Ответ на следующую команду `verb` задержится на `delay`.
    pub fn delay_next(&self, verb: &str, delay: Duration) {
        self.shared.lock().unwrap().faults.delay = Some((verb.into(), delay));
    }

    /// Клиент не менял ящик и не читал тела без `PEEK`.
    pub fn assert_read_only(&self) {
        for command in self.commands() {
            let verb = verb_of(&tokenize(&command).0);
            assert!(
                !FORBIDDEN.contains(&verb.as_str()),
                "client sent a modifying command: {command}"
            );
            if verb.ends_with("FETCH") {
                for item in command.split(' ') {
                    let item = item.trim_matches(|c| c == '(' || c == ')');
                    assert!(
                        !(item.starts_with("BODY[") || item == "RFC822" || item == "RFC822.TEXT"),
                        "client fetched without PEEK: {command}"
                    );
                }
            }
        }
    }
}

/// Имя команды: первое слово, для `UID …` — два.
fn verb_of(tokens: &[String]) -> String {
    let first = tokens.first().map(|t| t.to_uppercase()).unwrap_or_default();
    if first == "UID" {
        let second = tokens.get(1).map(|t| t.to_uppercase()).unwrap_or_default();
        format!("UID {second}")
    } else {
        first
    }
}

/// Разбить строку команды на слова (строки в кавычках — без кавычек). Если строка
/// заканчивается литералом `{n}`, он не попадает в слова, а возвращается его размер.
fn tokenize(line: &str) -> (Vec<String>, Option<usize>) {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut value = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => {
                        if let Some(escaped) = chars.next() {
                            value.push(escaped);
                        }
                    }
                    '"' => break,
                    other => value.push(other),
                }
            }
            tokens.push(value);
            continue;
        }
        let mut atom = String::new();
        while let Some(&c) = chars.peek() {
            if c == ' ' {
                break;
            }
            atom.push(c);
            chars.next();
        }
        tokens.push(atom);
    }
    let literal = tokens.last().and_then(|last| {
        last.strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .and_then(|n| n.parse::<usize>().ok())
    });
    if literal.is_some() {
        tokens.pop();
    }
    (tokens, literal)
}

struct Command {
    tag: String,
    tokens: Vec<String>,
    /// Без тега, литералы подставлены.
    text: String,
}

type Reader = BufReader<tokio::io::ReadHalf<TlsStream<TcpStream>>>;
type Writer = tokio::io::WriteHalf<TlsStream<TcpStream>>;

async fn read_line(reader: &mut Reader) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    if reader.read_until(b'\n', &mut buf).await? == 0 {
        return Ok(None);
    }
    while buf.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

async fn read_command(
    reader: &mut Reader,
    writer: &mut Writer,
) -> std::io::Result<Option<Command>> {
    let mut text = String::new();
    let mut tokens = Vec::new();
    loop {
        let Some(segment) = read_line(reader).await? else {
            return Ok(None);
        };
        text.push_str(&segment);
        let (mut words, literal) = tokenize(&segment);
        tokens.append(&mut words);
        let Some(size) = literal else {
            break;
        };
        writer.write_all(b"+ go ahead\r\n").await?;
        writer.flush().await?;
        let mut literal = vec![0; size];
        reader.read_exact(&mut literal).await?;
        let literal = String::from_utf8_lossy(&literal).into_owned();
        text.push_str(&literal);
        tokens.push(literal);
    }
    if tokens.is_empty() {
        return Ok(Some(Command {
            tag: "*".into(),
            tokens,
            text,
        }));
    }
    let tag = tokens.remove(0);
    let text = text
        .strip_prefix(&tag)
        .map(|rest| rest.trim_start().to_string())
        .unwrap_or(text);
    Ok(Some(Command { tag, tokens, text }))
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

async fn serve(stream: TlsStream<TcpStream>, shared: Arc<Mutex<Shared>>) -> std::io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    writer.write_all(b"* OK fake IMAP ready\r\n").await?;
    writer.flush().await?;
    let mut selected: Option<String> = None;
    loop {
        let Some(command) = read_command(&mut reader, &mut writer).await? else {
            return Ok(());
        };
        let verb = verb_of(&command.tokens);
        let tag = command.tag.clone();
        let (delay, drop_now) = {
            let mut shared = shared.lock().unwrap();
            shared.log.push(command.text.clone());
            let delay = match &shared.faults.delay {
                Some((delay_verb, delay)) if *delay_verb == verb => {
                    let delay = *delay;
                    shared.faults.delay = None;
                    Some(delay)
                }
                _ => None,
            };
            let drop_now = shared.faults.drop_on.as_deref() == Some(verb.as_str());
            if drop_now {
                shared.faults.drop_on = None;
            }
            (delay, drop_now)
        };
        if drop_now {
            return Ok(());
        }
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let args = &command.tokens[1.min(command.tokens.len())..];
        let mut out: Vec<u8> = Vec::new();
        match verb.as_str() {
            "CAPABILITY" => {
                let caps = shared.lock().unwrap().script.capabilities.clone();
                out.extend(format!("* CAPABILITY {caps}\r\n{tag} OK done\r\n").bytes());
            }
            "NOOP" => out.extend(format!("{tag} OK done\r\n").bytes()),
            "LOGOUT" => {
                writer
                    .write_all(format!("* BYE bye\r\n{tag} OK done\r\n").as_bytes())
                    .await?;
                writer.flush().await?;
                return Ok(());
            }
            "LOGIN" => {
                let ok = {
                    let shared = shared.lock().unwrap();
                    args.len() == 2
                        && args[0] == shared.script.username
                        && shared.script.passwords.contains(&args[1])
                };
                if ok {
                    out.extend(format!("{tag} OK logged in\r\n").bytes());
                } else {
                    out.extend(
                        format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n").bytes(),
                    );
                }
            }
            "AUTHENTICATE" => {
                if args.first().map(|a| a.to_uppercase()).as_deref() != Some("XOAUTH2") {
                    out.extend(format!("{tag} NO unsupported mechanism\r\n").bytes());
                } else {
                    writer.write_all(b"+ \r\n").await?;
                    writer.flush().await?;
                    let line = read_line(&mut reader).await?.unwrap_or_default();
                    let decoded = STANDARD
                        .decode(line.trim())
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                        .unwrap_or_default();
                    let accepted = {
                        let mut shared = shared.lock().unwrap();
                        shared
                            .log
                            .push(format!("SASL {}", decoded.replace('\x01', "^A")));
                        let user = shared.script.username.clone();
                        shared.script.tokens.iter().any(|token| {
                            decoded == format!("user={user}\x01auth=Bearer {token}\x01\x01")
                        })
                    };
                    if accepted {
                        out.extend(format!("{tag} OK authenticated\r\n").bytes());
                    } else {
                        // Как Gmail: продолжение с JSON об ошибке, клиент отвечает пустой
                        // строкой, затем NO.
                        let error = STANDARD.encode(br#"{"status":"400","schemes":"Bearer"}"#);
                        writer
                            .write_all(format!("+ {error}\r\n").as_bytes())
                            .await?;
                        writer.flush().await?;
                        let answer = read_line(&mut reader).await?.unwrap_or_default();
                        shared.lock().unwrap().log.push(if answer.is_empty() {
                            "SASL-EMPTY".into()
                        } else {
                            "SASL-NONEMPTY".into()
                        });
                        out.extend(
                            format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
                                .bytes(),
                        );
                    }
                }
            }
            "LIST" => {
                let shared = shared.lock().unwrap();
                for folder in &shared.script.folders {
                    out.extend(
                        format!(
                            "* LIST ({}) \"/\" {}\r\n",
                            folder.attributes,
                            quote(&folder.wire_name)
                        )
                        .bytes(),
                    );
                }
                out.extend(format!("{tag} OK done\r\n").bytes());
            }
            "EXAMINE" => {
                let name = args.first().cloned().unwrap_or_default();
                let shared = shared.lock().unwrap();
                match shared.script.folders.iter().find(|f| f.wire_name == name) {
                    Some(folder) => {
                        selected = Some(name);
                        let next = folder.messages.iter().map(|m| m.uid).max().unwrap_or(0) + 1;
                        out.extend(
                            format!(
                                "* FLAGS (\\Seen \\Answered)\r\n* {} EXISTS\r\n* 0 RECENT\r\n\
                                 * OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {next}] next\r\n\
                                 {tag} OK [READ-ONLY] EXAMINE completed\r\n",
                                folder.messages.len(),
                                folder.uid_validity
                            )
                            .bytes(),
                        );
                    }
                    None => {
                        selected = None;
                        out.extend(format!("{tag} NO [NONEXISTENT] Unknown Mailbox\r\n").bytes());
                    }
                }
            }
            "UID SEARCH" => {
                let shared = shared.lock().unwrap();
                match selected
                    .as_ref()
                    .and_then(|name| shared.script.folders.iter().find(|f| f.wire_name == *name))
                {
                    None => out.extend(format!("{tag} BAD no mailbox selected\r\n").bytes()),
                    Some(_)
                        if shared
                            .script
                            .rejected_search_key
                            .as_ref()
                            .is_some_and(|key| {
                                split_parens(args)
                                    .iter()
                                    .any(|t| t.eq_ignore_ascii_case(key))
                            }) =>
                    {
                        out.extend(format!("{tag} BAD unsupported search key\r\n").bytes());
                    }
                    Some(folder) => match search(folder, &args[1.min(args.len())..]) {
                        Ok(uids) => {
                            let list: Vec<String> = uids.iter().map(u32::to_string).collect();
                            let sep = if list.is_empty() { "" } else { " " };
                            out.extend(
                                format!("* SEARCH{sep}{}\r\n{tag} OK done\r\n", list.join(" "))
                                    .bytes(),
                            );
                        }
                        Err(message) => out.extend(format!("{tag} BAD {message}\r\n").bytes()),
                    },
                }
            }
            "UID FETCH" => {
                let shared = shared.lock().unwrap();
                match selected
                    .as_ref()
                    .and_then(|name| shared.script.folders.iter().find(|f| f.wire_name == *name))
                {
                    None => out.extend(format!("{tag} BAD no mailbox selected\r\n").bytes()),
                    Some(folder) => {
                        let set = parse_set(args.get(1).map(String::as_str).unwrap_or(""));
                        let items = args.get(2..).map(|a| a.join(" ")).unwrap_or_default();
                        for (index, message) in folder.messages.iter().enumerate() {
                            if set.contains(&message.uid) {
                                out.extend(fetch_response(index + 1, message, &items));
                            }
                        }
                        out.extend(format!("{tag} OK done\r\n").bytes());
                    }
                }
            }
            _ => out.extend(format!("{tag} BAD unsupported command\r\n").bytes()),
        }
        writer.write_all(&out).await?;
        writer.flush().await?;
    }
}

fn parse_set(set: &str) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for part in set.split(',') {
        match part.split_once(':') {
            Some((start, end)) => {
                if let (Ok(start), Ok(end)) = (start.parse::<u32>(), end.parse::<u32>()) {
                    out.extend(start.min(end)..=start.max(end));
                }
            }
            None => {
                if let Ok(uid) = part.parse() {
                    out.insert(uid);
                }
            }
        }
    }
    out
}

fn contains(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Ключ поиска поддельного сервера.
enum Key {
    All,
    Header(String, String),
    Text(String),
    Ignored,
    Thread(u64),
    /// `UID 1:3,7`.
    Uids(Vec<(u32, u32)>),
    Or(Box<Key>, Box<Key>),
    Not(Box<Key>),
    Group(Vec<Key>),
}

/// Слова команды со скобками отдельно: `((TO` → `(`, `(`, `TO`. Строки в кавычках с
/// круглыми скобками по краям тесты не используют.
fn split_parens(keys: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for key in keys {
        let mut rest = key.as_str();
        while let Some(tail) = rest.strip_prefix('(') {
            out.push("(".to_string());
            rest = tail;
        }
        let mut closing = 0;
        while let Some(head) = rest.strip_suffix(')') {
            closing += 1;
            rest = head;
        }
        if !rest.is_empty() {
            out.push(rest.to_string());
        }
        out.extend(std::iter::repeat_n(")".to_string(), closing));
    }
    out
}

fn parse_key(tokens: &[String], pos: &mut usize) -> Result<Key, String> {
    let key = tokens
        .get(*pos)
        .cloned()
        .ok_or("missing search key")?
        .to_uppercase();
    *pos += 1;
    let mut value = || -> Result<String, String> {
        let value = tokens
            .get(*pos)
            .cloned()
            .ok_or(format!("missing {key} value"))?;
        *pos += 1;
        Ok(value)
    };
    Ok(match key.as_str() {
        "ALL" => Key::All,
        "FROM" | "TO" | "CC" | "SUBJECT" => Key::Header(key.clone(), value()?),
        "TEXT" => Key::Text(value()?),
        "HEADER" => {
            let name = value()?;
            Key::Header(name, value()?)
        }
        "SINCE" | "BEFORE" => {
            value()?;
            Key::Ignored
        }
        "UID" => {
            let mut ranges = Vec::new();
            for part in value()?.split(',') {
                let (a, b) = part.split_once(':').unwrap_or((part, part));
                let a: u32 = a.parse().map_err(|_| "bad uid set")?;
                let b: u32 = b.parse().map_err(|_| "bad uid set")?;
                ranges.push((a.min(b), a.max(b)));
            }
            Key::Uids(ranges)
        }
        "X-GM-THRID" => Key::Thread(value()?.parse().map_err(|_| "bad thread id")?),
        "OR" => {
            let left = parse_key(tokens, pos)?;
            let right = parse_key(tokens, pos)?;
            Key::Or(Box::new(left), Box::new(right))
        }
        "NOT" => Key::Not(Box::new(parse_key(tokens, pos)?)),
        "(" => {
            let mut keys = Vec::new();
            loop {
                match tokens.get(*pos).map(String::as_str) {
                    Some(")") => {
                        *pos += 1;
                        break;
                    }
                    Some(_) => keys.push(parse_key(tokens, pos)?),
                    None => return Err("unbalanced parentheses".into()),
                }
            }
            if keys.is_empty() {
                return Err("empty parentheses".into());
            }
            Key::Group(keys)
        }
        other => return Err(format!("unknown search key {other}")),
    })
}

fn matches(key: &Key, message: &FakeMessage) -> bool {
    match key {
        Key::All | Key::Ignored => true,
        Key::Header(name, value) => contains(&message.header_field(name), value),
        Key::Text(value) => contains(&String::from_utf8_lossy(&message.raw), value),
        Key::Thread(wanted) => message.thread_id == Some(*wanted),
        Key::Uids(ranges) => ranges.iter().any(|(a, b)| (*a..=*b).contains(&message.uid)),
        Key::Or(left, right) => matches(left, message) || matches(right, message),
        Key::Not(inner) => !matches(inner, message),
        Key::Group(keys) => keys.iter().all(|k| matches(k, message)),
    }
}

fn search(folder: &FakeFolder, keys: &[String]) -> Result<Vec<u32>, String> {
    let mut tokens = split_parens(keys);
    if tokens
        .first()
        .is_some_and(|t| t.eq_ignore_ascii_case("CHARSET"))
    {
        if tokens.get(1).map(|t| t.to_uppercase()).as_deref() != Some("UTF-8") {
            return Err("unsupported charset".into());
        }
        tokens.drain(..2);
    }
    let mut pos = 0;
    let mut parsed = Vec::new();
    while pos < tokens.len() {
        parsed.push(parse_key(&tokens, &mut pos)?);
    }
    Ok(folder
        .messages
        .iter()
        .filter(|message| parsed.iter().all(|key| matches(key, message)))
        .map(|message| message.uid)
        .collect())
}

fn fetch_response(seq: usize, message: &FakeMessage, items: &str) -> Vec<u8> {
    let upper = items.to_uppercase();
    let mut out = format!("* {seq} FETCH (UID {}", message.uid).into_bytes();
    if upper.contains("RFC822.SIZE") {
        out.extend(format!(" RFC822.SIZE {}", message.raw.len()).bytes());
    }
    if upper.contains("X-GM-THRID")
        && let Some(thread_id) = message.thread_id
    {
        out.extend(format!(" X-GM-THRID {thread_id}").bytes());
    }
    if upper.contains("X-GM-LABELS") {
        let labels: Vec<String> = message
            .labels
            .iter()
            .map(|label| {
                if label.starts_with('\\') {
                    label.clone()
                } else {
                    quote(label)
                }
            })
            .collect();
        out.extend(format!(" X-GM-LABELS ({})", labels.join(" ")).bytes());
    }
    if upper.contains("BODY.PEEK[HEADER]") {
        let header = message.header();
        out.extend(format!(" BODY[HEADER] {{{}}}\r\n", header.len()).bytes());
        out.extend_from_slice(header);
    }
    if let Some(start) = upper.find("BODY.PEEK[]<0.") {
        let rest = &upper[start + "BODY.PEEK[]<0.".len()..];
        let limit: usize = rest
            .split('>')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(usize::MAX);
        let body = &message.raw[..message.raw.len().min(limit)];
        out.extend(format!(" BODY[]<0> {{{}}}\r\n", body.len()).bytes());
        out.extend_from_slice(body);
    }
    out.extend(b")\r\n");
    out
}
