//! Локальный кэш заголовков писем (SQLite): декоратор [`MailStore`], ядро о нём не знает.
//!
//! Хранится только то, что ядро получает из [`MailStore::headers`] ([`MessageHeaders`]:
//! адреса, тема, даты, идентификаторы, `Authentication-Results`, метки Gmail); текстов писем
//! и вложений в кэше нет. Файл — `<данные>/cache/<профиль>.sqlite3`
//! ([`crate::profiles::ProfileRepo::cache_path`]), права 0600, каталог 0700. В кэше есть и
//! заголовки писем, скрытых правилами: ядро решает о письме по его заголовкам. Поэтому кэш
//! включает только владелец (одобренное значение [`crate::approved::ApprovedCache`] и
//! `header_cache` профиля, по умолчанию выключен), а содержимое зашифровано.
//!
//! Шифрование: у профиля свой случайный 32-байтный ключ ([`CacheKey`]) в системном
//! хранилище (запись `<профиль>:header-cache-key` сервиса `dev.filipov.mail-mcp`). Процесс,
//! который может прочитать файл, но не ключ, не видит в файле ни заголовков, ни имён папок:
//! - заголовки письма (JSON) — XChaCha20-Poly1305 со случайным nonce; связанные данные —
//!   ящик, папка, `UIDVALIDITY` и UID, так что запись нельзя переставить к другому письму,
//!   а строку, которую записал процесс со старым ящиком, не прочитать после смены ящика;
//! - имена папок и ящик (сервер, порт, логин) — только как HMAC-SHA256 ключом кэша;
//! - открыто остаются UID, `UIDVALIDITY`, число писем и размер записей.
//!
//! Нет ключа, другой ключ или запись не расшифровывается — кэш сбрасывается. Ключ не
//! попадает в логи и тексты ошибок.
//!
//! Почему кэш не расходится с ящиком:
//! - письмо с тем же UID при том же `UIDVALIDITY` не меняется (RFC 3501), поэтому заголовки
//!   письма можно хранить, пока `UIDVALIDITY` папки прежний; сменился — папка в кэше
//!   сбрасывается;
//! - список писем (поиск, [`MailStore::uids`]) всегда идёт на сервер, кэш хранит только
//!   заголовки найденных писем;
//! - заголовки из кэша отдаются без проверки, только если сервер вернул письмо в поиске за
//!   последние [`RECENT_TTL`]; иначе (запрос письма по `id`) и в Gmail кэш сначала
//!   спрашивает сервер ([`MailStore::labels`]: только UID и метки, без заголовков), есть ли
//!   ещё письмо и какие у него метки. Метки Gmail меняются, а от них зависят правила по
//!   папке: в Gmail они перечитываются всегда;
//! - полный список папки (поиск без условий, и не реже раза в [`PRUNE_INTERVAL`]) удаляет
//!   из кэша письма, которых в папке больше нет;
//! - кэш другой версии программы, другого ящика (сервер, порт, логин) или другого ключа
//!   сбрасывается.
//!
//! Ошибка кэша (битая база, нет места, нет прав) не ломает работу: она пишется в stderr, и
//! дальше этот процесс работает без кэша. Ошибки ящика возвращаются как есть.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use mail_api::MailError;
use mail_api::account::AccountConfig;
use mail_api::credentials::{CredentialStore, SecretKind};
use mail_api::message::{Folder, MessageHeaders, MessageRef, RawMessage};
use mail_api::store::{FolderUids, MailStore, MessageLabels, ServerSearch};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Версия формата кэша вместе с версией программы: разбор заголовков меняется между
/// версиями, поэтому кэш другой версии сбрасывается целиком.
const FORMAT: &str = concat!("2:", env!("CARGO_PKG_VERSION"));

/// Сколько заголовки письма из недавнего поиска отдаются без проверки на сервере.
pub const RECENT_TTL: Duration = Duration::from_secs(120);

/// Как часто сверять папку с полным списком писем на сервере (удалённые уходят из кэша).
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

/// Сколько ждать блокировки базы другим процессом (`serve` для Claude Code и Codex сразу).
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Длина nonce XChaCha20-Poly1305: случайный nonce такой длины не повторяется на практике.
const NONCE_LEN: usize = 24;

/// Ключ шифрования кэша профиля: 32 случайных байта ([`crate::keys`]). Не выводится в
/// `Debug`.
pub struct CacheKey(crate::keys::Key);

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CacheKey(..)")
    }
}

/// Ключ кэша профиля из системного хранилища; нет ключа — `Ok(None)`. Запись, которая не
/// разбирается как ключ, — ошибка (значение в текст не попадает).
pub fn load_key(store: &dyn CredentialStore, profile: &str) -> anyhow::Result<Option<CacheKey>> {
    Ok(crate::keys::load(store, profile, SecretKind::HeaderCacheKey)?.map(CacheKey))
}

/// Ключ кэша профиля; нет ключа или он испорчен — создаётся новый, а файл кэша (записи
/// прежнего ключа) стирается.
pub fn load_or_create_key(
    store: &dyn CredentialStore,
    profile: &str,
    path: &Path,
) -> anyhow::Result<CacheKey> {
    if let Ok(Some(key)) = load_key(store, profile) {
        return Ok(key);
    }
    erase(path)?;
    let (key, _) = crate::keys::load_or_create(store, profile, SecretKind::HeaderCacheKey)?;
    Ok(CacheKey(key))
}

/// Стереть кэш профиля вместе с ключом (выключение кэша и стирание в TUI).
pub fn forget(store: &dyn CredentialStore, profile: &str, path: &Path) -> anyhow::Result<()> {
    let erased = erase(path);
    store.delete(profile, SecretKind::HeaderCacheKey)?;
    erased
}

/// Ключи, производные от ключа кэша: шифрование записей и идентификаторы имён; `mailbox` —
/// идентификатор ящика, к которому привязаны записи.
struct Crypto {
    aead: XChaCha20Poly1305,
    names: Zeroizing<[u8; 32]>,
    mailbox: String,
}

impl Crypto {
    fn new(key: &CacheKey, account: &AccountConfig) -> Self {
        let records = Zeroizing::new(hmac(key.0.as_slice(), &[b"mail-mcp header cache records"]));
        let names = Zeroizing::new(hmac(key.0.as_slice(), &[b"mail-mcp header cache names"]));
        let mut crypto = Self {
            aead: XChaCha20Poly1305::new(&(*records).into()),
            names,
            mailbox: String::new(),
        };
        crypto.mailbox = crypto.id("mailbox", &mailbox_key(account));
        crypto
    }

    /// Идентификатор имени (папки, ящика) вместо него самого: HMAC в hex.
    fn id(&self, kind: &str, value: &str) -> String {
        let mac = hmac(
            self.names.as_slice(),
            &[kind.as_bytes(), b"\0", value.as_bytes()],
        );
        let mut hex = String::with_capacity(64);
        for byte in mac {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Запись письма: nonce и шифротекст.
    fn seal(&self, folder: &str, uid_validity: u32, uid: u32, plain: &[u8]) -> Option<Vec<u8>> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let aad = associated(&self.mailbox, folder, uid_validity, uid);
        let sealed = self
            .aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .ok()?;
        let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&sealed);
        Some(out)
    }

    /// Расшифровать запись письма; `None` — запись не от этого ключа или не этого письма.
    fn open(
        &self,
        folder: &str,
        uid_validity: u32,
        uid: u32,
        blob: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        if blob.len() < NONCE_LEN {
            return None;
        }
        let (nonce, sealed) = blob.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let aad = associated(&self.mailbox, folder, uid_validity, uid);
        self.aead
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .ok()
            .map(Zeroizing::new)
    }
}

/// Связанные данные записи: идентификаторы ящика и папки, `UIDVALIDITY` и UID.
fn associated(mailbox: &str, folder: &str, uid_validity: u32, uid: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(mailbox.len() + folder.len() + 10);
    aad.extend_from_slice(mailbox.as_bytes());
    aad.push(0);
    aad.extend_from_slice(folder.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&uid_validity.to_be_bytes());
    aad.extend_from_slice(&uid.to_be_bytes());
    aad
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // Ключ любой длины годится для HMAC: ошибки здесь не бывает.
    let mut mac = match <HmacSha256 as Mac>::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return [0u8; 32],
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Ящик с кэшем заголовков. Если кэш не открылся — сам ящик без изменений.
pub async fn wrap(
    inner: Arc<dyn MailStore>,
    path: &Path,
    account: &AccountConfig,
    key: CacheKey,
) -> Arc<dyn MailStore> {
    let path = path.to_path_buf();
    let crypto = Arc::new(Crypto::new(&key, account));
    let mailbox = crypto.mailbox.clone();
    let opened = tokio::task::spawn_blocking(move || open(&path, &mailbox))
        .await
        .map_err(|_| anyhow::anyhow!("the cache task stopped"))
        .and_then(|result| result);
    match opened {
        Ok(conn) => Arc::new(HeaderCache::new(inner, conn, crypto)),
        Err(err) => {
            tracing::warn!("header cache is not available, working without it: {err:#}");
            inner
        }
    }
}

/// Стереть кэш профиля: сначала строки (тот же файл видят работающие серверы, а в Windows
/// открытый файл не удалить), затем файлы базы. Нет кэша — не ошибка.
pub fn erase(path: &Path) -> anyhow::Result<()> {
    let files = database_files(path);
    if !files.iter().any(|file| file.exists()) {
        return Ok(());
    }
    let cleared = clear_rows(path);
    let mut removal = Ok(());
    for file in &files {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                removal = Err(err).with_context(|| format!("failed to delete {}", file.display()))
            }
        }
    }
    match (removal, cleared) {
        (Ok(()), _) | (Err(_), Ok(())) => Ok(()),
        (Err(err), Err(_)) => Err(err),
    }
}

fn clear_rows(path: &Path) -> anyhow::Result<()> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    conn.execute_batch(
        "PRAGMA secure_delete = ON; DELETE FROM messages; DELETE FROM folders;
         DELETE FROM meta; VACUUM;",
    )?;
    Ok(())
}

/// Файл базы и служебные файлы SQLite рядом с ним.
fn database_files(path: &Path) -> Vec<PathBuf> {
    let mut files = vec![path.to_path_buf()];
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        files.push(PathBuf::from(name));
    }
    files
}

/// Ящик, к которому относится кэш: другой сервер или логин — другие письма.
fn mailbox_key(account: &AccountConfig) -> String {
    format!(
        "{}:{}:{}",
        account.host.trim().to_ascii_lowercase(),
        account.port,
        account.username.trim()
    )
}

/// Открыть (или создать) базу. Битая база удаляется и создаётся заново.
fn open(path: &Path, mailbox: &str) -> anyhow::Result<Connection> {
    match open_once(path, mailbox) {
        Ok(conn) => Ok(conn),
        Err(err) if is_corrupt(&err) => {
            tracing::warn!("the header cache is damaged, recreating it: {err:#}");
            erase(path)?;
            open_once(path, mailbox)
        }
        Err(err) => Err(err),
    }
}

fn is_corrupt(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _))
                if matches!(
                    failure.code,
                    rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
                )
        )
    })
}

/// Таблицы кэша. Папка — идентификатор ([`Crypto::id`]), заголовки — шифротекст
/// ([`Crypto::seal`]).
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS folders (
         id TEXT PRIMARY KEY,
         uid_validity INTEGER NOT NULL
     );
     CREATE TABLE IF NOT EXISTS messages (
         folder TEXT NOT NULL,
         uid INTEGER NOT NULL,
         headers BLOB NOT NULL,
         PRIMARY KEY (folder, uid)
     ) WITHOUT ROWID;";

/// `mailbox` — идентификатор ящика ([`Crypto::id`]): зависит и от ключа, так что кэш
/// другого ключа тоже сбрасывается.
fn open_once(path: &Path, mailbox: &str) -> anyhow::Result<Connection> {
    if let Some(dir) = path.parent() {
        crate::profiles::create_private_dir(dir)?;
        // Каталог мог остаться от прежней версии или быть создан с другими правами.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("failed to restrict {}", dir.display()))?;
        }
    }
    create_private_file(path)?;
    let mut conn = Connection::open(path)
        .with_context(|| format!("failed to open the header cache {}", path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // Удалённые строки затираются: в файле не остаётся записей удалённых писем.
    conn.execute_batch(
        "PRAGMA secure_delete = ON;
         CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    let tx = conn.transaction()?;
    let meta = |key: &str| -> rusqlite::Result<Option<String>> {
        tx.query_row("SELECT value FROM meta WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .optional()
    };
    if meta("format")?.as_deref() != Some(FORMAT) || meta("mailbox")?.as_deref() != Some(mailbox) {
        // Таблицы другого формата пересоздаются, а не только чистятся.
        tx.execute_batch(
            "DROP TABLE IF EXISTS messages; DROP TABLE IF EXISTS folders; DELETE FROM meta;",
        )?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('format', ?1), ('mailbox', ?2)",
            params![FORMAT, mailbox],
        )?;
    }
    tx.execute_batch(SCHEMA)?;
    tx.commit()?;
    Ok(conn)
}

/// Файл базы с правами 0600 (SQLite создаёт служебные файлы с теми же правами).
fn create_private_file(path: &Path) -> anyhow::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to restrict {}", path.display()))?;
    }
    Ok(())
}

/// Письма из недавнего поиска папки.
struct Recent {
    uid_validity: u32,
    uids: HashSet<u32>,
    at: Instant,
}

/// Ящик с кэшем заголовков.
pub struct HeaderCache {
    inner: Arc<dyn MailStore>,
    /// `None` — кэш выключился после ошибки.
    db: Arc<Mutex<Option<Connection>>>,
    crypto: Arc<Crypto>,
    recent: Mutex<HashMap<String, Recent>>,
    /// Когда папка последний раз сверялась с полным списком писем.
    pruned: Mutex<HashMap<String, Instant>>,
}

/// Строка кэша не расшифровалась: кэш сбрасывается целиком.
#[derive(Debug)]
struct Undecryptable;

impl HeaderCache {
    fn new(inner: Arc<dyn MailStore>, conn: Connection, crypto: Arc<Crypto>) -> Self {
        Self {
            inner,
            db: Arc::new(Mutex::new(Some(conn))),
            crypto,
            recent: Mutex::new(HashMap::new()),
            pruned: Mutex::new(HashMap::new()),
        }
    }

    /// Операция с базой вне потока runtime. Ошибка — `None`, и кэш выключается до конца
    /// работы процесса.
    async fn with_db<T, F>(&self, op: F) -> Option<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Crypto) -> rusqlite::Result<T> + Send + 'static,
    {
        let db = Arc::clone(&self.db);
        let crypto = Arc::clone(&self.crypto);
        tokio::task::spawn_blocking(move || {
            let mut guard = db.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let conn = guard.as_mut()?;
            match op(conn, &crypto) {
                Ok(value) => Some(value),
                Err(err) => {
                    tracing::warn!("header cache error, working without the cache: {err}");
                    *guard = None;
                    None
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    fn remember(&self, folder: &str, found: &FolderUids) {
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        match recent.get_mut(folder) {
            Some(entry)
                if entry.uid_validity == found.uid_validity
                    && now.duration_since(entry.at) < RECENT_TTL =>
            {
                entry.uids.extend(found.uids.iter().copied());
                entry.at = now;
            }
            _ => {
                recent.insert(
                    folder.to_owned(),
                    Recent {
                        uid_validity: found.uid_validity,
                        uids: found.uids.iter().copied().collect(),
                        at: now,
                    },
                );
            }
        }
    }

    /// UID из `uids`, которые сервер вернул в поиске папки недавно.
    fn recently_found(&self, folder: &str, uid_validity: u32, uids: &[u32]) -> HashSet<u32> {
        let recent = self
            .recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match recent.get(folder) {
            Some(entry)
                if entry.uid_validity == uid_validity && entry.at.elapsed() < RECENT_TTL =>
            {
                uids.iter()
                    .copied()
                    .filter(|uid| entry.uids.contains(uid))
                    .collect()
            }
            _ => HashSet::new(),
        }
    }

    fn prune_due(&self, folder: &str) -> bool {
        let pruned = self
            .pruned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pruned
            .get(folder)
            .is_none_or(|at| at.elapsed() >= PRUNE_INTERVAL)
    }

    fn mark_pruned(&self, folder: &str) {
        self.pruned
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(folder.to_owned(), Instant::now());
    }

    /// `UIDVALIDITY` папки в кэше; сменился — письма папки удаляются. С полным списком
    /// писем (`all`) удаляются и письма, которых в папке больше нет. Возвращает, есть ли в
    /// кэше письма папки.
    async fn sync_folder(&self, folder: &str, uid_validity: u32, all: Option<Vec<u32>>) -> bool {
        let folder = folder.to_owned();
        self.with_db(move |conn, crypto| {
            let folder = crypto.id("folder", &folder);
            let tx = conn.transaction()?;
            let known: Option<u32> = tx
                .query_row(
                    "SELECT uid_validity FROM folders WHERE id = ?1",
                    [&folder],
                    |row| row.get(0),
                )
                .optional()?;
            if known != Some(uid_validity) {
                tx.execute("DELETE FROM messages WHERE folder = ?1", [&folder])?;
                tx.execute(
                    "INSERT OR REPLACE INTO folders (id, uid_validity) VALUES (?1, ?2)",
                    params![folder, uid_validity],
                )?;
            }
            if let Some(all) = all {
                let present: HashSet<u32> = all.into_iter().collect();
                let cached: Vec<u32> = {
                    let mut stmt = tx.prepare("SELECT uid FROM messages WHERE folder = ?1")?;
                    stmt.query_map([&folder], |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()?
                };
                let mut delete =
                    tx.prepare("DELETE FROM messages WHERE folder = ?1 AND uid = ?2")?;
                for uid in cached.into_iter().filter(|uid| !present.contains(uid)) {
                    delete.execute(params![folder, uid])?;
                }
            }
            let any: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM messages WHERE folder = ?1)",
                [&folder],
                |row| row.get(0),
            )?;
            tx.commit()?;
            Ok(any)
        })
        .await
        .unwrap_or(false)
    }

    /// Заголовки из кэша для `uids` папки (если в кэше тот же `UIDVALIDITY`). Запись не
    /// расшифровалась — кэш сбрасывается целиком (файл подменён или испорчен).
    async fn cached(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> HashMap<u32, MessageHeaders> {
        let name = folder.to_owned();
        let uids = uids.to_vec();
        self.with_db(move |conn, crypto| {
            let folder = crypto.id("folder", &name);
            let read =
                || -> rusqlite::Result<Result<HashMap<u32, MessageHeaders>, Undecryptable>> {
                    let known: Option<u32> = conn
                        .query_row(
                            "SELECT uid_validity FROM folders WHERE id = ?1",
                            [&folder],
                            |row| row.get(0),
                        )
                        .optional()?;
                    let mut found = HashMap::new();
                    if known != Some(uid_validity) {
                        return Ok(Ok(found));
                    }
                    let mut stmt = conn
                        .prepare("SELECT headers FROM messages WHERE folder = ?1 AND uid = ?2")?;
                    for uid in &uids {
                        let blob: Option<Vec<u8>> = stmt
                            .query_row(params![folder, uid], |row| row.get(0))
                            .optional()?;
                        let Some(blob) = blob else { continue };
                        let Some(json) = crypto.open(&folder, uid_validity, *uid, &blob) else {
                            return Ok(Err(Undecryptable));
                        };
                        // Расшифровалась, но не разбирается (другая версия разбора) — как будто
                        // записи нет: заголовки скачаются заново.
                        if let Ok(mut headers) = serde_json::from_slice::<MessageHeaders>(&json) {
                            headers.id = MessageRef {
                                folder: name.clone(),
                                uid_validity,
                                uid: *uid,
                            };
                            found.insert(*uid, headers);
                        }
                    }
                    Ok(Ok(found))
                };
            match read()? {
                Ok(found) => Ok(found),
                Err(Undecryptable) => {
                    tracing::warn!(
                        "a header cache record cannot be decrypted with the cache key; \
                         resetting the cache"
                    );
                    conn.execute_batch("DELETE FROM messages; DELETE FROM folders;")?;
                    Ok(HashMap::new())
                }
            }
        })
        .await
        .unwrap_or_default()
    }

    /// Записать заголовки и удалить письма, которых больше нет.
    async fn store(
        &self,
        folder: &str,
        uid_validity: u32,
        headers: Vec<MessageHeaders>,
        gone: Vec<u32>,
    ) {
        if headers.is_empty() && gone.is_empty() {
            return;
        }
        let folder = folder.to_owned();
        self.with_db(move |conn, crypto| {
            let folder = crypto.id("folder", &folder);
            let tx = conn.transaction()?;
            let known: Option<u32> = tx
                .query_row(
                    "SELECT uid_validity FROM folders WHERE id = ?1",
                    [&folder],
                    |row| row.get(0),
                )
                .optional()?;
            match known {
                Some(known) if known != uid_validity => {
                    // Папка в кэше уже от другого `UIDVALIDITY`: эти заголовки устарели.
                    return Ok(());
                }
                Some(_) => {}
                None => {
                    tx.execute(
                        "INSERT INTO folders (id, uid_validity) VALUES (?1, ?2)",
                        params![folder, uid_validity],
                    )?;
                }
            }
            {
                let mut insert = tx.prepare(
                    "INSERT OR REPLACE INTO messages (folder, uid, headers) VALUES (?1, ?2, ?3)",
                )?;
                for headers in &headers {
                    if headers.id.uid_validity != uid_validity {
                        continue;
                    }
                    let Ok(json) = serde_json::to_vec(headers).map(Zeroizing::new) else {
                        continue;
                    };
                    let Some(blob) = crypto.seal(&folder, uid_validity, headers.id.uid, &json)
                    else {
                        continue;
                    };
                    insert.execute(params![folder, headers.id.uid, blob])?;
                }
                let mut delete =
                    tx.prepare("DELETE FROM messages WHERE folder = ?1 AND uid = ?2")?;
                for uid in gone {
                    delete.execute(params![folder, uid])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await;
    }
}

#[async_trait]
impl MailStore for HeaderCache {
    async fn folders(&self) -> Result<Vec<Folder>, MailError> {
        self.inner.folders().await
    }

    async fn uids(&self, folder: &str, search: &ServerSearch) -> Result<FolderUids, MailError> {
        let found = self.inner.uids(folder, search).await?;
        let full = *search == ServerSearch::default();
        let all = full.then(|| found.uids.clone());
        let has_rows = self.sync_folder(folder, found.uid_validity, all).await;
        if full {
            self.mark_pruned(folder);
        } else if has_rows && self.prune_due(folder) {
            // Сверка с полным списком: письма, удалённые из папки, уходят из кэша. Ошибка
            // ящика здесь не мешает поиску: сверка повторится при следующем поиске.
            self.mark_pruned(folder);
            if let Ok(all) = self.inner.uids(folder, &ServerSearch::default()).await
                && all.uid_validity == found.uid_validity
            {
                self.sync_folder(folder, all.uid_validity, Some(all.uids))
                    .await;
            }
        }
        self.remember(folder, &found);
        Ok(found)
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
        let mut cached = self.cached(folder, uid_validity, uids).await;
        let mut gone = Vec::new();
        let mut relabelled = Vec::new();
        if !cached.is_empty() {
            let recent = self.recently_found(folder, uid_validity, uids);
            // Gmail: у его писем всегда есть цепочка (`X-GM-THRID`), а метки меняются.
            let gmail = cached
                .values()
                .any(|h| h.thread_id.is_some() || !h.labels.is_empty());
            if gmail || !cached.keys().all(|uid| recent.contains(uid)) {
                let mut check: Vec<u32> = cached.keys().copied().collect();
                check.sort_unstable();
                let fresh: HashMap<u32, MessageLabels> = self
                    .inner
                    .labels(folder, uid_validity, &check)
                    .await?
                    .into_iter()
                    .map(|labels| (labels.uid, labels))
                    .collect();
                cached.retain(|uid, headers| match fresh.get(uid) {
                    Some(current) => {
                        if headers.labels != current.labels
                            || headers.thread_id != current.thread_id
                        {
                            headers.labels = current.labels.clone();
                            headers.thread_id = current.thread_id.clone();
                            relabelled.push(headers.clone());
                        }
                        true
                    }
                    None => {
                        gone.push(*uid);
                        false
                    }
                });
            }
        }
        let missing: Vec<u32> = uids
            .iter()
            .copied()
            .filter(|uid| !cached.contains_key(uid) && !gone.contains(uid))
            .collect();
        let fetched = if missing.is_empty() {
            Vec::new()
        } else {
            self.inner.headers(folder, uid_validity, &missing).await?
        };
        let mut to_store = fetched.clone();
        // Метки Gmail поменялись: в кэше — свежие.
        to_store.extend(relabelled);
        self.store(folder, uid_validity, to_store, gone).await;
        let mut by_uid = cached;
        for headers in fetched {
            by_uid.insert(headers.id.uid, headers);
        }
        Ok(uids.iter().filter_map(|uid| by_uid.remove(uid)).collect())
    }

    async fn raw_message(
        &self,
        id: &MessageRef,
        max_bytes: usize,
    ) -> Result<Option<RawMessage>, MailError> {
        self.inner.raw_message(id, max_bytes).await
    }

    async fn labels(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageLabels>, MailError> {
        self.inner.labels(folder, uid_validity, uids).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mail_api::account::{AuthMethod, IMAPS_PORT, Provider};
    use mail_api::message::HeaderFields;

    use super::*;

    /// Ящик в памяти со счётчиками запросов.
    #[derive(Default)]
    struct Fake {
        state: Mutex<FakeState>,
        /// Сколько заголовков отдано (`headers`).
        headers: AtomicUsize,
        /// Сколько писем проверено через `labels`.
        labels: AtomicUsize,
        searches: AtomicUsize,
    }

    #[derive(Default)]
    struct FakeState {
        uid_validity: u32,
        /// UID и метки писем папки `INBOX`.
        messages: Vec<(u32, Vec<String>)>,
        gmail: bool,
    }

    impl Fake {
        fn new(uids: &[u32], gmail: bool) -> Arc<Self> {
            let fake = Self::default();
            {
                let mut state = fake.state.lock().unwrap();
                state.uid_validity = 7;
                state.messages = uids.iter().map(|uid| (*uid, Vec::new())).collect();
                state.gmail = gmail;
            }
            Arc::new(fake)
        }

        fn headers_of(state: &FakeState, uid: u32, labels: &[String]) -> MessageHeaders {
            MessageHeaders {
                id: MessageRef {
                    folder: "INBOX".into(),
                    uid_validity: state.uid_validity,
                    uid,
                },
                size: Some(100 + uid),
                labels: labels.to_vec(),
                thread_id: state.gmail.then(|| format!("{uid}")),
                fields: HeaderFields {
                    message_id: Some(format!("{uid}@example.com")),
                    subject: Some(format!("Subject {uid}")),
                    ..HeaderFields::default()
                },
            }
        }

        fn counts(&self) -> (usize, usize) {
            (
                self.headers.swap(0, Ordering::SeqCst),
                self.labels.swap(0, Ordering::SeqCst),
            )
        }
    }

    #[async_trait]
    impl MailStore for Fake {
        async fn folders(&self) -> Result<Vec<Folder>, MailError> {
            Ok(Vec::new())
        }

        async fn uids(&self, _: &str, search: &ServerSearch) -> Result<FolderUids, MailError> {
            self.searches.fetch_add(1, Ordering::SeqCst);
            let state = self.state.lock().unwrap();
            let uids = state
                .messages
                .iter()
                .map(|(uid, _)| *uid)
                .filter(|uid| search.from.as_deref() != Some("odd") || uid % 2 == 1)
                .collect();
            Ok(FolderUids {
                uid_validity: state.uid_validity,
                uids,
            })
        }

        async fn headers(
            &self,
            _: &str,
            uid_validity: u32,
            uids: &[u32],
        ) -> Result<Vec<MessageHeaders>, MailError> {
            let state = self.state.lock().unwrap();
            if uid_validity != state.uid_validity {
                return Ok(Vec::new());
            }
            let found: Vec<MessageHeaders> = uids
                .iter()
                .filter_map(|uid| state.messages.iter().find(|(u, _)| u == uid))
                .map(|(uid, labels)| Self::headers_of(&state, *uid, labels))
                .collect();
            self.headers.fetch_add(found.len(), Ordering::SeqCst);
            Ok(found)
        }

        async fn raw_message(
            &self,
            _: &MessageRef,
            _: usize,
        ) -> Result<Option<RawMessage>, MailError> {
            Ok(None)
        }

        async fn labels(
            &self,
            _: &str,
            uid_validity: u32,
            uids: &[u32],
        ) -> Result<Vec<MessageLabels>, MailError> {
            let state = self.state.lock().unwrap();
            if uid_validity != state.uid_validity {
                return Ok(Vec::new());
            }
            self.labels.fetch_add(uids.len(), Ordering::SeqCst);
            Ok(uids
                .iter()
                .filter_map(|uid| state.messages.iter().find(|(u, _)| u == uid))
                .map(|(uid, labels)| MessageLabels {
                    uid: *uid,
                    labels: labels.clone(),
                    thread_id: state.gmail.then(|| format!("{uid}")),
                })
                .collect())
        }
    }

    fn account(username: &str) -> AccountConfig {
        AccountConfig {
            provider: Provider::Custom,
            host: "imap.example.com".into(),
            port: IMAPS_PORT,
            username: username.into(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: Vec::new(),
        }
    }

    fn key(byte: u8) -> CacheKey {
        CacheKey(Zeroizing::new([byte; 32]))
    }

    fn rows(path: &Path) -> i64 {
        Connection::open(path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap()
    }

    async fn cache(fake: &Arc<Fake>, path: &Path) -> Arc<dyn MailStore> {
        wrap(fake.clone(), path, &account("me@example.com"), key(7)).await
    }

    async fn search(store: &Arc<dyn MailStore>, from: Option<&str>) -> Vec<MessageHeaders> {
        let search = ServerSearch {
            from: from.map(Into::into),
            ..ServerSearch::default()
        };
        let found = store.uids("INBOX", &search).await.unwrap();
        store
            .headers("INBOX", found.uid_validity, &found.uids)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn repeated_search_comes_from_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache").join("work.sqlite3");
        let fake = Fake::new(&[1, 2, 3, 4], false);
        let store = cache(&fake, &path).await;
        let direct = search(&(fake.clone() as Arc<dyn MailStore>), Some("odd")).await;
        fake.counts();

        assert_eq!(search(&store, Some("odd")).await, direct);
        assert_eq!(fake.counts(), (2, 0));
        // Повтор — из кэша, без запросов заголовков и проверок.
        assert_eq!(search(&store, Some("odd")).await, direct);
        assert_eq!(fake.counts(), (0, 0));
        // Новый процесс: тот же файл.
        let again = cache(&fake, &path).await;
        assert_eq!(search(&again, Some("odd")).await, direct);
        assert_eq!(fake.counts(), (0, 0));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
    }

    #[tokio::test]
    async fn deleted_messages_and_new_uid_validity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2, 3], false);
        let store = cache(&fake, &path).await;
        search(&store, None).await;
        fake.counts();

        // Письмо по `id` (не из недавнего поиска) — сначала проверка, есть ли оно.
        let fresh = cache(&fake, &path).await;
        let one = fresh.headers("INBOX", 7, &[2]).await.unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(fake.counts(), (0, 1));
        fake.state
            .lock()
            .unwrap()
            .messages
            .retain(|(uid, _)| *uid != 2);
        assert!(fresh.headers("INBOX", 7, &[2]).await.unwrap().is_empty());
        assert_eq!(fake.counts(), (0, 1));
        // Удалённое письмо ушло из кэша.
        let rows: i64 = Connection::open(&path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2);

        // Полный список папки удаляет и остальные исчезнувшие письма.
        fake.state
            .lock()
            .unwrap()
            .messages
            .retain(|(uid, _)| *uid != 3);
        let all = search(&fresh, None).await;
        assert_eq!(all.iter().map(|h| h.id.uid).collect::<Vec<_>>(), [1]);
        let rows: i64 = Connection::open(&path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);

        // Новый `UIDVALIDITY`: папка в кэше сброшена, заголовки скачиваются заново.
        fake.state.lock().unwrap().uid_validity = 8;
        fake.counts();
        let all = search(&fresh, None).await;
        assert_eq!(all[0].id.uid_validity, 8);
        assert_eq!(fake.counts(), (1, 0));
        assert!(fresh.headers("INBOX", 7, &[1]).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn periodic_prune_with_a_narrow_search() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2, 3], false);
        let store = cache(&fake, &path).await;
        search(&store, None).await;
        fake.state
            .lock()
            .unwrap()
            .messages
            .retain(|(uid, _)| *uid != 2);
        // Новый процесс сверяет папку при первом поиске, даже узком.
        let fresh = cache(&fake, &path).await;
        fake.searches.store(0, Ordering::SeqCst);
        search(&fresh, Some("odd")).await;
        assert_eq!(fake.searches.load(Ordering::SeqCst), 2);
        search(&fresh, Some("odd")).await;
        assert_eq!(fake.searches.load(Ordering::SeqCst), 3);
        let rows: i64 = Connection::open(&path)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 2);
    }

    #[tokio::test]
    async fn gmail_labels_are_always_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2], true);
        fake.state.lock().unwrap().messages[0].1 = vec!["Agent".into()];
        let store = cache(&fake, &path).await;
        assert_eq!(search(&store, None).await[0].labels, ["Agent"]);
        fake.counts();
        // Владелец снял метку: решение по правилам по папке — по свежим меткам.
        fake.state.lock().unwrap().messages[0].1.clear();
        let found = search(&store, None).await;
        assert!(found[0].labels.is_empty());
        assert_eq!(fake.counts(), (0, 2));
        let fresh = cache(&fake, &path).await;
        assert!(search(&fresh, None).await[0].labels.is_empty());
    }

    #[tokio::test]
    async fn other_mailbox_or_broken_file_resets_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2], false);
        search(&cache(&fake, &path).await, None).await;
        fake.counts();
        // Другой логин — другой ящик: кэш сброшен.
        let other = wrap(fake.clone(), &path, &account("other@example.com"), key(7)).await;
        search(&other, None).await;
        assert_eq!(fake.counts(), (2, 0));

        // Испорченный файл создаётся заново.
        std::fs::write(&path, b"not a database, just garbage bytes......").unwrap();
        let store = cache(&fake, &path).await;
        assert_eq!(search(&store, None).await.len(), 2);
        assert_eq!(fake.counts(), (2, 0));

        // Кэш не открыть (на месте файла — каталог): работа без кэша.
        let blocked = dir.path().join("blocked.sqlite3");
        std::fs::create_dir(&blocked).unwrap();
        let store = cache(&fake, &blocked).await;
        assert_eq!(search(&store, None).await.len(), 2);
        assert_eq!(search(&store, None).await.len(), 2);
        assert_eq!(fake.counts(), (4, 0));
    }

    #[tokio::test]
    async fn erase_removes_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        erase(&path).unwrap();
        let fake = Fake::new(&[1, 2], false);
        let store = cache(&fake, &path).await;
        search(&store, None).await;
        // Открытый файл в Windows не удалить (тогда стираются только строки): закрываем кэш,
        // как это делает выход сервера.
        drop(store);
        erase(&path).unwrap();
        assert!(!path.exists());
        fake.counts();
        // Новый процесс — пустой кэш.
        search(&cache(&fake, &path).await, None).await;
        assert_eq!(fake.counts(), (2, 0));
    }

    #[tokio::test]
    async fn file_holds_no_plain_headers_or_folder_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2], true);
        fake.state.lock().unwrap().messages[0].1 = vec!["Secret-Label".into()];
        let store = cache(&fake, &path).await;
        assert_eq!(search(&store, None).await.len(), 2);
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        for plain in [
            "Subject 1",
            "1@example.com",
            "Secret-Label",
            "INBOX",
            "imap.example.com",
            "me@example.com",
        ] {
            assert!(
                !bytes.windows(plain.len()).any(|w| w == plain.as_bytes()),
                "{plain} is stored in plain text"
            );
        }
        assert_eq!(rows(&path), 2);
    }

    #[tokio::test]
    async fn other_key_or_swapped_record_resets_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let fake = Fake::new(&[1, 2], false);
        search(&cache(&fake, &path).await, None).await;
        fake.counts();
        // Другой ключ: прежние записи не читаются, кэш сброшен при открытии.
        let other = wrap(fake.clone(), &path, &account("me@example.com"), key(8)).await;
        assert_eq!(rows(&path), 0);
        search(&other, None).await;
        assert_eq!(fake.counts(), (2, 0));
        drop(other);

        // Запись переставлена к другому письму: не расшифровывается, кэш сброшен, заголовки
        // скачаны заново и верные.
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "UPDATE messages SET headers = (SELECT headers FROM messages WHERE uid = 2) \
             WHERE uid = 1",
        )
        .unwrap();
        drop(conn);
        let store = wrap(fake.clone(), &path, &account("me@example.com"), key(8)).await;
        let found = store.headers("INBOX", 7, &[1]).await.unwrap();
        assert_eq!(found[0].fields.subject.as_deref(), Some("Subject 1"));
        assert_eq!(fake.counts(), (1, 0));
        // Сброшено всё, в кэше — только заново скачанное письмо.
        assert_eq!(rows(&path), 1);
    }

    #[test]
    fn keys_live_in_the_credential_store() {
        use mail_api::credentials::MemoryCredentialStore;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.sqlite3");
        let store = MemoryCredentialStore::default();
        assert!(load_key(&store, "work").unwrap().is_none());
        std::fs::write(&path, b"old").unwrap();
        let first = load_or_create_key(&store, "work", &path).unwrap();
        // Новый ключ — прежний файл стёрт.
        assert!(!path.exists());
        let text = store
            .get("work", SecretKind::HeaderCacheKey)
            .unwrap()
            .unwrap();
        assert!(!text.is_empty());
        assert_eq!(format!("{first:?}"), "CacheKey(..)");
        let again = load_or_create_key(&store, "work", &path).unwrap();
        assert_eq!(*again.0, *first.0);
        // Испорченная запись заменяется новым ключом.
        store
            .set("work", SecretKind::HeaderCacheKey, "not a key")
            .unwrap();
        assert!(load_key(&store, "work").is_err());
        let fresh = load_or_create_key(&store, "work", &path).unwrap();
        assert_ne!(*fresh.0, *first.0);
        std::fs::write(&path, b"cache").unwrap();
        forget(&store, "work", &path).unwrap();
        assert!(!path.exists());
        assert!(load_key(&store, "work").unwrap().is_none());
    }

    #[tokio::test]
    async fn rows_of_an_old_mailbox_are_not_served() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir(&cache_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = cache_dir.join("work.sqlite3");
        let fake = Fake::new(&[1, 2], false);
        // Старый процесс со старым ящиком, новый — уже с другим (сменён в TUI).
        let old = cache(&fake, &path).await;
        let new = wrap(fake.clone(), &path, &account("other@example.com"), key(7)).await;
        search(&old, None).await;
        assert_eq!(rows(&path), 2);
        fake.counts();
        // Строки старого ящика не расшифровываются для нового: скачано заново.
        assert_eq!(search(&new, None).await.len(), 2);
        assert_eq!(fake.counts(), (2, 0));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }
}
