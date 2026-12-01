//! Профили: настройки в `~/.config/mail-mcp/profiles.toml`, секреты — в системном хранилище
//! ([`mail_api::credentials`]).
//!
//! Один профиль — один почтовый ящик. В файле профилей нет паролей и токенов: только
//! настройки ящика ([`AccountConfig`]), каталоги для сохранения вложений, срок хранения
//! журнала выдачи, кэш заголовков и уровень логов. Профили и их секреты меняет только TUI
//! (`mail-mcp ui`); команд CLI для этого нет.
//!
//! Формат файла:
//!
//! ```toml
//! [profiles.work]
//! provider = "yandex"
//! host = "imap.yandex.ru"
//! port = 993
//! username = "me@yandex.ru"
//! auth = "app_password"
//! allow_path = ["/Users/me/Downloads/mail"]
//! journal_retention_days = 90
//! header_cache = true
//! log_level = "info"
//! ```

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use mail_api::account::{AccountConfig, AuthMethod, Provider};
use mail_api::credentials::{CredentialStore, validate_profile_name};
use mcp_kit::{AccessLevel, ProfileAccess};
use serde::{Deserialize, Serialize};

/// Переменная окружения, которая переопределяет каталог конфигурации (нужна для тестов
/// CLI). Каталог данных от неё не зависит (см. [`data_dir`]).
pub const CONFIG_DIR_ENV: &str = "MAIL_MCP_CONFIG_DIR";

/// Имя каталога программы в каталогах конфигурации и данных.
const APP_DIR: &str = "mail-mcp";

/// Имя файла профилей в каталоге конфигурации.
pub const PROFILES_FILE: &str = "profiles.toml";

/// Каталог журналов выдачи в каталоге данных.
const JOURNAL_DIR: &str = "journal";

/// Каталог кэша заголовков писем в каталоге данных.
const CACHE_DIR: &str = "cache";

/// Срок хранения журнала выдачи по умолчанию, дней.
pub const DEFAULT_JOURNAL_RETENTION_DAYS: u32 = 90;

/// Наибольший срок хранения журнала, дней (10 лет): защита от опечаток.
pub const MAX_JOURNAL_RETENTION_DAYS: u32 = 3650;

/// Настройки профиля. Секретов здесь нет.
///
/// В файле поля [`AccountConfig`] лежат прямо в таблице профиля, рядом с `allow_path` и
/// `journal_retention_days`. Неизвестное поле — ошибка разбора: так пароль, по ошибке
/// вписанный в файл (`password = "..."`), не будет молча проигнорирован.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawProfile")]
pub struct Profile {
    /// Ящик: провайдер, сервер IMAP, логин, способ входа.
    #[serde(flatten)]
    pub account: AccountConfig,
    /// Каталоги, куда инструментам можно сохранять вложения, кроме рабочего и временного.
    /// Абсолютные пути.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_path: Vec<PathBuf>,
    /// Сколько дней хранить записи журнала выдачи писем агенту.
    pub journal_retention_days: u32,
    /// Хранить заголовки писем в локальном кэше ([`crate::cache`]). По умолчанию выключено:
    /// в кэше и заголовки писем, скрытых правилами.
    #[serde(skip_serializing_if = "is_false")]
    pub header_cache: bool,
    /// Уровень или фильтр логов (`info`, `mail_mcp=debug`); без него — `RUST_LOG`, иначе
    /// значение по умолчанию ([`crate::cli::serve::init_logging`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_level: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Профиль в том виде, как он лежит в файле: известные поля и всё остальное.
///
/// `deny_unknown_fields` с `flatten` не работает, поэтому неизвестные поля собираются в
/// `unknown` (вложенная структура забирает свои поля первой) и отклоняются в
/// [`TryFrom`].
#[derive(Deserialize)]
struct RawProfile {
    #[serde(flatten)]
    account: AccountConfig,
    #[serde(default)]
    allow_path: Vec<PathBuf>,
    #[serde(default = "default_retention")]
    journal_retention_days: u32,
    #[serde(default)]
    header_cache: bool,
    #[serde(default)]
    log_level: Option<String>,
    #[serde(flatten)]
    unknown: BTreeMap<String, toml::Value>,
}

fn default_retention() -> u32 {
    DEFAULT_JOURNAL_RETENTION_DAYS
}

impl TryFrom<RawProfile> for Profile {
    type Error = String;

    fn try_from(raw: RawProfile) -> Result<Self, Self::Error> {
        if let Some(name) = raw.unknown.keys().next() {
            // Значение поля в ошибку не попадает: это может быть пароль.
            return Err(format!(
                "unknown field `{}`; profiles.toml holds no passwords or tokens, set them in \
                 `mail-mcp ui`",
                name.escape_debug()
            ));
        }
        Ok(Self {
            account: raw.account,
            allow_path: raw.allow_path,
            journal_retention_days: raw.journal_retention_days,
            header_cache: raw.header_cache,
            log_level: raw.log_level,
        })
    }
}

impl Profile {
    /// Новый профиль ящика с настройками по умолчанию.
    pub fn new(account: AccountConfig) -> Self {
        Self {
            account,
            allow_path: Vec::new(),
            journal_retention_days: DEFAULT_JOURNAL_RETENTION_DAYS,
            header_cache: false,
            log_level: None,
        }
    }

    /// Права профиля в терминах mcp-kit.
    ///
    /// Сервер только читает почту, поэтому уровень всегда [`AccessLevel::Read`]: уровней
    /// записи и удаления у него нет. Сверх чтения есть только каталоги `allow_path`
    /// (сохранение вложений): на macOS действуют только одобренные владельцем
    /// ([`mcp_kit::approval`]).
    pub fn access(&self) -> ProfileAccess {
        ProfileAccess::new(AccessLevel::Read, self.allow_path.clone())
    }

    /// Проверяет настройки перед сохранением и запуском сервера.
    pub fn validate(&self) -> anyhow::Result<()> {
        let account = &self.account;
        let host = account.host.trim();
        if host.is_empty() {
            bail!("the IMAP server is not set");
        }
        if host != account.host || has_bad_chars(host) || host.contains('/') {
            bail!(
                "invalid IMAP server `{}`: expected a host name like imap.example.com",
                account.host.escape_debug()
            );
        }
        if account.port == 0 {
            bail!("invalid IMAP port 0");
        }
        if account.username.trim().is_empty() {
            bail!("the mailbox login (username) is not set");
        }
        // Логин уходит в команду IMAP `LOGIN`: перевод строки в нём — внедрение команд.
        if account.username.chars().any(char::is_control) {
            bail!("the mailbox login contains control characters");
        }
        if account.auth == AuthMethod::OAuth {
            if !account.provider.supports_oauth() {
                bail!(
                    "OAuth sign-in is not available for provider `{}`; use an app password",
                    provider_name(account)
                );
            }
            match account.oauth_client_id.as_deref().map(str::trim) {
                None | Some("") => bail!("OAuth sign-in needs an OAuth client ID"),
                Some(id) if has_bad_chars(id) => bail!("the OAuth client ID is invalid"),
                Some(_) => {}
            }
        }
        // Арендатор Microsoft подставляется в путь адресов OAuth.
        if let Some(tenant) = account.oauth_tenant.as_deref() {
            if account.provider != Provider::Outlook {
                bail!(
                    "the Microsoft tenant is set for provider `{}`; it is used only by the \
                     outlook provider",
                    provider_name(account)
                );
            }
            if mail_api::oauth::check_tenant(tenant).is_err() {
                bail!(
                    "invalid Microsoft tenant `{}`: expected common, organizations, consumers, \
                     a tenant ID (GUID) or a domain like contoso.onmicrosoft.com",
                    tenant.escape_debug()
                );
            }
        }
        for id in &account.authserv_ids {
            if id.trim().is_empty() || has_bad_chars(id) {
                bail!(
                    "invalid trusted authserv-id `{}`: expected a host name like mx.example.net \
                     or *.example.net",
                    id.escape_debug()
                );
            }
        }
        for path in &self.allow_path {
            if !path.is_absolute() {
                bail!(
                    "allowed directory `{}` is not an absolute path",
                    path.display()
                );
            }
        }
        if self.journal_retention_days == 0
            || self.journal_retention_days > MAX_JOURNAL_RETENTION_DAYS
        {
            bail!(
                "journal retention must be 1-{MAX_JOURNAL_RETENTION_DAYS} days, got {}",
                self.journal_retention_days
            );
        }
        if let Some(filter) = &self.log_level {
            crate::cli::serve::check_log_filter(filter)?;
        }
        Ok(())
    }
}

/// Пробелы и управляющие символы недопустимы в именах хостов и идентификаторах.
fn has_bad_chars(value: &str) -> bool {
    value.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Имя провайдера, как оно записано в файле (`custom`, `icloud`).
fn provider_name(account: &AccountConfig) -> String {
    toml::Value::try_from(account.provider)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{:?}", account.provider))
}

/// Содержимое `profiles.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ProfilesDocument {
    profiles: BTreeMap<String, Profile>,
}

/// Файл профилей и каталог данных (журналы выдачи).
#[derive(Debug, Clone)]
pub struct ProfileRepo {
    config_dir: PathBuf,
    data_dir: PathBuf,
}

impl ProfileRepo {
    /// Профили в каталоге `config_dir`, данные — в `data_dir` (тесты, TUI с явными путями).
    pub fn new(config_dir: impl Into<PathBuf>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            data_dir: data_dir.into(),
        }
    }

    /// Каталоги пользователя: [`config_dir`] и [`data_dir`].
    pub fn open_default() -> anyhow::Result<Self> {
        Ok(Self::new(config_dir()?, data_dir()?))
    }

    /// Путь к `profiles.toml`.
    pub fn path(&self) -> PathBuf {
        self.config_dir.join(PROFILES_FILE)
    }

    /// Каталог данных программы.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Файл журнала выдачи профиля: `<данные>/journal/<профиль>.jsonl`.
    pub fn journal_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        validate_profile_name(name)?;
        Ok(self
            .data_dir
            .join(JOURNAL_DIR)
            .join(format!("{name}.jsonl")))
    }

    /// Кэш заголовков писем профиля: `<данные>/cache/<профиль>.sqlite3`.
    pub fn cache_path(&self, name: &str) -> anyhow::Result<PathBuf> {
        validate_profile_name(name)?;
        Ok(self
            .data_dir
            .join(CACHE_DIR)
            .join(format!("{name}.sqlite3")))
    }

    fn read(&self) -> anyhow::Result<ProfilesDocument> {
        let path = self.path();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ProfilesDocument::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", path.display()));
            }
        };
        toml::from_str(&text).with_context(|| format!("failed to parse {}", path.display()))
    }

    /// Записывает файл атомарно: временный файл в том же каталоге, затем переименование.
    /// Оборванная запись не оставляет полупустой `profiles.toml`. На unix файл — 0600,
    /// создаваемый каталог — 0700. Комментарии файла не сохраняются.
    fn write(&self, document: &ProfilesDocument) -> anyhow::Result<()> {
        let path = self.path();
        create_private_dir(&self.config_dir)?;
        let text = toml::to_string_pretty(document).context("failed to serialize profiles")?;
        // `tempfile` создаёт файл с правами 0600 на unix.
        let mut file = tempfile::Builder::new()
            .prefix(".profiles.toml.")
            .suffix(".tmp")
            .tempfile_in(&self.config_dir)
            .with_context(|| format!("failed to create a file in {}", self.config_dir.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.as_file().sync_all())
            .with_context(|| format!("failed to write {}", path.display()))?;
        file.persist(&path)
            .map_err(|err| err.error)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    /// Все профили файла по имени. Настройки не проверяются: TUI показывает и неполные
    /// профили, чтобы их можно было исправить.
    pub fn list(&self) -> anyhow::Result<BTreeMap<String, Profile>> {
        Ok(self.read()?.profiles)
    }

    /// Профиль, если он есть в файле (без проверки настроек).
    pub fn get(&self, name: &str) -> anyhow::Result<Option<Profile>> {
        validate_profile_name(name)?;
        Ok(self.read()?.profiles.remove(name))
    }

    /// Профиль для работы (`serve`, `call`): должен существовать и пройти проверку.
    pub fn load(&self, name: &str) -> anyhow::Result<Profile> {
        let Some(profile) = self.get(name)? else {
            bail!("profile `{name}` does not exist; create it in `mail-mcp ui`");
        };
        profile
            .validate()
            .with_context(|| format!("profile `{name}` is invalid; fix it in `mail-mcp ui`"))?;
        Ok(profile)
    }

    /// Создаёт или заменяет профиль. Секреты не трогает.
    pub fn save(&self, name: &str, profile: &Profile) -> anyhow::Result<()> {
        validate_profile_name(name)?;
        profile
            .validate()
            .with_context(|| format!("profile `{name}` is invalid"))?;
        let mut document = self.read()?;
        document.profiles.insert(name.to_owned(), profile.clone());
        self.write(&document)
    }

    /// Удаляет профиль: сначала все одобрения ([`crate::approved::forget`]), затем секреты,
    /// кэш заголовков писем и запись в файле. Возвращает `true`, если профиль был в файле.
    ///
    /// Если одобрение удалить не удалось, секреты и профиль остаются; если не удалось
    /// удалить секреты, остаётся профиль: удаление можно повторить. Всё удаляется, даже если
    /// профиля в файле уже нет. Журнал выдачи остаётся: это история того, что видел агент.
    pub fn remove(&self, name: &str, store: &dyn CredentialStore) -> anyhow::Result<bool> {
        crate::approved::forget(name, || self.erase(name, store))
    }

    /// Секреты, кэш заголовков и запись в файле; одобрения к этому моменту уже удалены.
    fn erase(&self, name: &str, store: &dyn CredentialStore) -> anyhow::Result<bool> {
        store
            .delete_all(name)
            .with_context(|| format!("failed to delete the secrets of profile `{name}`"))?;
        crate::cache::erase(&self.cache_path(name)?)
            .with_context(|| format!("failed to delete the header cache of profile `{name}`"))?;
        let mut document = self.read()?;
        let removed = document.profiles.remove(name).is_some();
        if removed {
            self.write(&document)?;
        }
        Ok(removed)
    }
}

/// Создаёт каталог (и родителей); на unix новый каталог доступен только владельцу.
pub(crate) fn create_private_dir(dir: &Path) -> anyhow::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .with_context(|| format!("failed to create {}", dir.display()))
}

/// Каталог конфигурации: `MAIL_MCP_CONFIG_DIR`, иначе `~/.config/mail-mcp`.
///
/// На macOS тоже используется `~/.config`, а не `~/Library/Application Support`: так путь
/// одинаков на macOS и Linux (как у других серверов). На Linux учитывается
/// `XDG_CONFIG_HOME`, на Windows — `%APPDATA%\mail-mcp`.
pub fn config_dir() -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os(CONFIG_DIR_ENV).filter(|dir| !dir.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let base = if cfg!(target_os = "macos") {
        dirs::home_dir().map(|home| home.join(".config"))
    } else {
        dirs::config_dir()
    };
    base.map(|base| base.join(APP_DIR))
        .context("cannot determine the user configuration directory")
}

/// Каталог данных (журналы выдачи, кэш заголовков): `~/.local/share/mail-mcp`.
///
/// На macOS — тоже `~/.local/share`, по той же причине, что и [`config_dir`]. На Linux
/// учитывается `XDG_DATA_HOME`, на Windows — `%APPDATA%\mail-mcp`.
///
/// Своей переменной окружения у каталога нет: журнал — это история того, что видел агент,
/// и агент, переписавший регистрацию сервера в MCP-клиенте, не должен уводить его туда, где
/// его не увидит TUI. Тесты передают каталоги в [`ProfileRepo::new`].
pub fn data_dir() -> anyhow::Result<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        dirs::home_dir().map(|home| home.join(".local").join("share"))
    } else {
        dirs::data_dir()
    };
    base.map(|base| base.join(APP_DIR))
        .context("cannot determine the user data directory")
}

#[cfg(test)]
mod tests {
    use mail_api::account::{IMAPS_PORT, Provider};
    use mail_api::credentials::{MemoryCredentialStore, SecretKind};
    use mcp_kit::approval::ApprovalStore as _;
    use mcp_kit::approval::policy::PolicyStore;
    use mcp_kit::approval::testing::{MemoryPolicyStore, MemoryStore};

    use super::*;
    use crate::approved;

    fn repo(dir: &Path) -> ProfileRepo {
        ProfileRepo::new(dir.join("config"), dir.join("data"))
    }

    fn account() -> AccountConfig {
        AccountConfig {
            provider: Provider::Yandex,
            host: "imap.yandex.ru".into(),
            port: IMAPS_PORT,
            username: "me@example.com".into(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: vec![],
        }
    }

    fn absolute(dir: &Path, name: &str) -> PathBuf {
        dir.join(name)
    }

    /// Одобрения профиля в памяти: права и одно значение (политика).
    #[derive(Default)]
    struct Approvals {
        access: MemoryStore,
        policy: MemoryPolicyStore,
    }

    impl Approvals {
        fn of(name: &str) -> Self {
            let approvals = Self::default();
            approvals
                .access
                .save(
                    name,
                    &ProfileAccess::new(AccessLevel::Read, vec!["/".into()]),
                )
                .unwrap();
            approvals.policy.save(name, "{}").unwrap();
            approvals
        }

        fn is_empty(&self) -> bool {
            self.access.items.borrow().is_empty() && self.policy.items.borrow().is_empty()
        }

        /// [`ProfileRepo::remove`] с этими одобрениями.
        fn remove(
            &self,
            repo: &ProfileRepo,
            name: &str,
            store: &MemoryCredentialStore,
        ) -> anyhow::Result<bool> {
            approved::forget_with(Some(&self.access), &[&self.policy], name, || {
                repo.erase(name, store)
            })
        }
    }

    #[test]
    fn save_list_get_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        assert!(repo.list().unwrap().is_empty());
        assert_eq!(repo.get("work").unwrap(), None);

        let mut work = Profile::new(account());
        work.allow_path = vec![absolute(dir.path(), "attachments")];
        work.journal_retention_days = 30;
        repo.save("work", &work).unwrap();
        let home = Profile::new(AccountConfig {
            provider: Provider::Custom,
            host: "mail.example.org".into(),
            port: 1993,
            authserv_ids: vec!["*.example.org".into()],
            ..account()
        });
        repo.save("home", &home).unwrap();

        assert_eq!(repo.get("work").unwrap().as_ref(), Some(&work));
        assert_eq!(repo.load("home").unwrap(), home);
        let names: Vec<_> = repo.list().unwrap().into_keys().collect();
        assert_eq!(names, ["home", "work"]);

        let text = fs::read_to_string(repo.path()).unwrap();
        assert!(text.contains("[profiles.work]"), "{text}");
        assert!(text.contains("host = \"imap.yandex.ru\""), "{text}");
        assert!(text.contains("provider = \"yandex\""), "{text}");
        assert!(text.contains("auth = \"app_password\""), "{text}");
        assert!(text.contains("journal_retention_days = 30"), "{text}");
        assert!(text.contains("allow_path = ["), "{text}");
        // Пустые необязательные поля не записываются.
        assert!(!text.contains("oauth_client_id"), "{text}");
        assert_eq!(text.matches("allow_path").count(), 1, "{text}");

        // Замена профиля.
        work.journal_retention_days = 7;
        repo.save("work", &work).unwrap();
        assert_eq!(repo.get("work").unwrap().unwrap().journal_retention_days, 7);

        // Временных файлов не остаётся.
        let files: Vec<_> = fs::read_dir(dir.path().join("config"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, [std::ffi::OsString::from(PROFILES_FILE)]);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        repo.save("work", &Profile::new(account())).unwrap();
        let mode = fs::metadata(repo.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let mode = fs::metadata(dir.path().join("config"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn parses_hand_written_file_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        fs::create_dir_all(dir.path().join("config")).unwrap();
        fs::write(
            repo.path(),
            "# comment\n[profiles.work]\nhost = \"imap.example.com\"\nusername = \"me\"\n",
        )
        .unwrap();
        let work = repo.load("work").unwrap();
        assert_eq!(work.account.provider, Provider::Custom);
        assert_eq!(work.account.port, IMAPS_PORT);
        assert_eq!(work.account.auth, AuthMethod::AppPassword);
        assert!(work.allow_path.is_empty());
        assert!(!work.header_cache);
        assert_eq!(work.log_level, None);
        assert_eq!(work.journal_retention_days, DEFAULT_JOURNAL_RETENTION_DAYS);
        assert_eq!(work.access(), ProfileAccess::read_only());
    }

    #[test]
    fn rejects_unknown_fields_without_echoing_values() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        fs::create_dir_all(dir.path().join("config")).unwrap();
        fs::write(
            repo.path(),
            "[profiles.work]\nhost = \"h\"\nusername = \"u\"\npassword = \"hunter2-secret\"\n",
        )
        .unwrap();
        let err = format!("{:#}", repo.list().unwrap_err());
        assert!(err.contains("unknown field `password`"), "{err}");
        assert!(err.contains("mail-mcp ui"), "{err}");
        assert!(!err.contains("hunter2-secret"), "{err}");

        fs::write(repo.path(), "[other]\nx = 1\n").unwrap();
        assert!(repo.list().is_err());
    }

    #[test]
    fn missing_profile_has_a_hint() {
        let dir = tempfile::tempdir().unwrap();
        let err = repo(dir.path()).load("work").unwrap_err().to_string();
        assert!(err.contains("does not exist"), "{err}");
        assert!(err.contains("mail-mcp ui"), "{err}");
    }

    #[test]
    fn validation() {
        Profile::new(account()).validate().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cases: Vec<(&str, Profile)> = vec![
            (
                "not set",
                Profile::new(AccountConfig {
                    host: "  ".into(),
                    ..account()
                }),
            ),
            (
                "invalid IMAP server",
                Profile::new(AccountConfig {
                    host: "imap example.com".into(),
                    ..account()
                }),
            ),
            (
                "invalid IMAP server",
                Profile::new(AccountConfig {
                    host: "https://imap.example.com".into(),
                    ..account()
                }),
            ),
            (
                "port 0",
                Profile::new(AccountConfig {
                    port: 0,
                    ..account()
                }),
            ),
            (
                "username",
                Profile::new(AccountConfig {
                    username: " ".into(),
                    ..account()
                }),
            ),
            (
                "control characters",
                Profile::new(AccountConfig {
                    username: "me\r\nA1 LOGOUT".into(),
                    ..account()
                }),
            ),
            (
                "not available for provider `icloud`",
                Profile::new(AccountConfig {
                    provider: Provider::Icloud,
                    auth: AuthMethod::OAuth,
                    oauth_client_id: Some("id".into()),
                    ..account()
                }),
            ),
            (
                "not available for provider `custom`",
                Profile::new(AccountConfig {
                    provider: Provider::Custom,
                    auth: AuthMethod::OAuth,
                    oauth_client_id: Some("id".into()),
                    ..account()
                }),
            ),
            (
                "needs an OAuth client ID",
                Profile::new(AccountConfig {
                    auth: AuthMethod::OAuth,
                    ..account()
                }),
            ),
            (
                "needs an OAuth client ID",
                Profile::new(AccountConfig {
                    auth: AuthMethod::OAuth,
                    oauth_client_id: Some(" ".into()),
                    ..account()
                }),
            ),
            (
                "invalid Microsoft tenant",
                Profile::new(AccountConfig {
                    provider: Provider::Outlook,
                    oauth_tenant: Some("contoso/../evil".into()),
                    ..account()
                }),
            ),
            (
                "used only by the outlook provider",
                Profile::new(AccountConfig {
                    provider: Provider::Gmail,
                    oauth_tenant: Some("common".into()),
                    ..account()
                }),
            ),
            (
                "authserv-id",
                Profile::new(AccountConfig {
                    authserv_ids: vec![String::new()],
                    ..account()
                }),
            ),
            (
                "not an absolute path",
                Profile {
                    allow_path: vec!["relative/dir".into()],
                    ..Profile::new(account())
                },
            ),
            (
                "journal retention",
                Profile {
                    journal_retention_days: 0,
                    ..Profile::new(account())
                },
            ),
            (
                "journal retention",
                Profile {
                    journal_retention_days: MAX_JOURNAL_RETENTION_DAYS + 1,
                    ..Profile::new(account())
                },
            ),
            (
                "log_level",
                Profile {
                    log_level: Some("=[".into()),
                    ..Profile::new(account())
                },
            ),
        ];
        let repo = repo(dir.path());
        for (expected, profile) in cases {
            let err = profile.validate().unwrap_err().to_string();
            assert!(err.contains(expected), "{expected}: {err}");
            let err = format!("{:#}", repo.save("work", &profile).unwrap_err());
            assert!(err.contains(expected), "{expected}: {err}");
        }
        // Неудачные сохранения файл не создают.
        assert!(!repo.path().exists());

        let oauth = Profile::new(AccountConfig {
            provider: Provider::Gmail,
            host: "imap.gmail.com".into(),
            auth: AuthMethod::OAuth,
            oauth_client_id: Some("client.apps.googleusercontent.com".into()),
            ..account()
        });
        oauth.validate().unwrap();
        repo.save("gmail", &oauth).unwrap();
        assert_eq!(repo.load("gmail").unwrap(), oauth);

        let outlook = Profile::new(AccountConfig {
            provider: Provider::Outlook,
            host: "outlook.office365.com".into(),
            auth: AuthMethod::OAuth,
            oauth_client_id: Some("00000000-0000-0000-0000-000000000001".into()),
            oauth_tenant: Some("contoso.onmicrosoft.com".into()),
            ..account()
        });
        outlook.validate().unwrap();
        repo.save("outlook", &outlook).unwrap();
        assert_eq!(repo.load("outlook").unwrap(), outlook);
        let text = std::fs::read_to_string(repo.path()).unwrap();
        assert!(text.contains("provider = \"outlook\""), "{text}");
        assert!(
            text.contains("oauth_tenant = \"contoso.onmicrosoft.com\""),
            "{text}"
        );
    }

    #[test]
    fn load_validates_hand_edited_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        fs::create_dir_all(dir.path().join("config")).unwrap();
        fs::write(
            repo.path(),
            "[profiles.work]\nhost = \"\"\nusername = \"me\"\n",
        )
        .unwrap();
        // TUI видит неполный профиль, сервер его не запускает.
        assert!(repo.get("work").unwrap().is_some());
        let err = format!("{:#}", repo.load("work").unwrap_err());
        assert!(err.contains("fix it in `mail-mcp ui`"), "{err}");
    }

    #[test]
    fn profile_names_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let store = MemoryCredentialStore::default();
        for bad in ["", "a b", "../x", "a.b", "-x"] {
            assert!(repo.save(bad, &Profile::new(account())).is_err(), "{bad}");
            assert!(repo.get(bad).is_err(), "{bad}");
            assert!(
                Approvals::default().remove(&repo, bad, &store).is_err(),
                "{bad}"
            );
            assert!(repo.journal_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remove_deletes_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let store = MemoryCredentialStore::default();
        repo.save("work", &Profile::new(account())).unwrap();
        repo.save("home", &Profile::new(account())).unwrap();
        for kind in SecretKind::ALL {
            store.set("work", kind, "secret").unwrap();
        }
        store.set("home", SecretKind::AppPassword, "keep").unwrap();

        let approvals = Approvals::of("work");
        assert!(approvals.remove(&repo, "work", &store).unwrap());
        assert!(approvals.is_empty());
        assert_eq!(repo.get("work").unwrap(), None);
        for kind in SecretKind::ALL {
            assert!(store.get("work", kind).unwrap().is_none(), "{kind:?}");
        }
        assert!(repo.get("home").unwrap().is_some());
        assert!(
            store
                .get("home", SecretKind::AppPassword)
                .unwrap()
                .is_some()
        );

        // Профиля в файле уже нет: остатки секретов и одобрений всё равно удаляются.
        store
            .set("work", SecretKind::AppPassword, "orphan")
            .unwrap();
        let approvals = Approvals::of("work");
        assert!(!approvals.remove(&repo, "work", &store).unwrap());
        assert!(approvals.is_empty());
        assert!(
            store
                .get("work", SecretKind::AppPassword)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn failed_removal_of_approvals_keeps_the_profile_and_its_secrets() {
        for broken_access in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let repo = repo(dir.path());
            let store = MemoryCredentialStore::default();
            repo.save("work", &Profile::new(account())).unwrap();
            for kind in SecretKind::ALL {
                store.set("work", kind, "secret").unwrap();
            }
            let mut approvals = Approvals::of("work");
            approvals.access.broken = broken_access;
            approvals.policy.broken = !broken_access;
            let err = approvals.remove(&repo, "work", &store).unwrap_err();
            assert!(format!("{err:#}").contains("locked"), "{err:#}");
            assert!(repo.get("work").unwrap().is_some());
            for kind in SecretKind::ALL {
                assert!(store.get("work", kind).unwrap().is_some(), "{kind:?}");
            }
            // Хранилище снова доступно: повторное удаление доходит до конца.
            approvals.access.broken = false;
            approvals.policy.broken = false;
            assert!(approvals.remove(&repo, "work", &store).unwrap());
            assert!(approvals.is_empty());
            assert_eq!(repo.get("work").unwrap(), None);
        }
    }

    #[test]
    fn access_has_only_allowed_directories() {
        let dir = tempfile::tempdir().unwrap();
        let mut profile = Profile::new(account());
        assert!(profile.access().is_read_only());
        let root = absolute(dir.path(), "attachments");
        profile.allow_path = vec![root.clone()];
        let access = profile.access();
        assert_eq!(access.level, AccessLevel::Read);
        assert_eq!(access.allow_path, vec![root]);
        assert!(!access.is_read_only());
    }

    #[test]
    fn journal_and_data_paths() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        assert_eq!(repo.data_dir(), dir.path().join("data"));
        assert_eq!(
            repo.journal_path("work").unwrap(),
            dir.path().join("data").join("journal").join("work.jsonl")
        );
        assert_eq!(repo.path(), dir.path().join("config").join("profiles.toml"));
        assert_eq!(
            repo.cache_path("work").unwrap(),
            dir.path().join("data").join("cache").join("work.sqlite3")
        );
        assert!(repo.cache_path("../x").is_err());
    }

    #[test]
    fn header_cache_flag_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let mut profile = Profile::new(account());
        assert!(!profile.header_cache);
        repo.save("work", &profile).unwrap();
        let text = std::fs::read_to_string(repo.path()).unwrap();
        assert!(!text.contains("header_cache"), "{text}");
        profile.header_cache = true;
        repo.save("work", &profile).unwrap();
        let text = std::fs::read_to_string(repo.path()).unwrap();
        assert!(text.contains("header_cache = true"), "{text}");
        assert!(repo.get("work").unwrap().unwrap().header_cache);

        let cache = repo.cache_path("work").unwrap();
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"cache").unwrap();
        let store = MemoryCredentialStore::default();
        assert!(Approvals::default().remove(&repo, "work", &store).unwrap());
        assert!(!cache.exists());
    }

    #[test]
    fn log_level_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let mut profile = Profile::new(account());
        repo.save("work", &profile).unwrap();
        let text = fs::read_to_string(repo.path()).unwrap();
        assert!(!text.contains("log_level"), "{text}");
        profile.log_level = Some("mail_mcp=debug".into());
        repo.save("work", &profile).unwrap();
        assert_eq!(repo.load("work").unwrap(), profile);
    }
}
