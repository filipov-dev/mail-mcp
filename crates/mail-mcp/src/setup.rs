//! Сборка MCP-сервера профиля: общая для `serve` и `call` (и TUI, если ему нужен сервер).
//!
//! При сборке не нужны ни сеть, ни учётные данные: ящик ([`ImapStoreProvider`]) подключается
//! при первом вызове инструмента, политика ([`ApprovedPolicySource`]) читается из системного
//! хранилища при каждом вызове. Профиля может не быть в `profiles.toml`, системное хранилище
//! может быть недоступно — сервер всё равно стартует, а инструменты вернут ошибку с
//! подсказкой открыть `mail-mcp ui`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use mail_api::MailError;
use mail_api::account::{AccountConfig, AuthMethod};
use mail_api::auth::ImapAuth;
use mail_api::credentials::{
    CredentialStore, KeyringCredentialStore, PasswordAuth, SecretKind, validate_profile_name,
};
use mail_api::imap::{ImapOptions, ImapStore};
use mail_api::oauth::OAuthAuth;
use mail_api::store::MailStore;
use mail_mcp_core::journal::{FileJournal, Journal};
use mail_mcp_core::jq::JqRunner;
use mail_mcp_core::message_id::MessageIds;
use mail_mcp_core::policy::{Mark, Policy};
use mail_mcp_core::policy_store::PolicySource;
use mail_mcp_core::server::{MailServer, ServerConfig, StoreProvider, StoreSession};
use mcp_kit::approval::{self, ApprovalStore};

use crate::approved::{self, LoadedValue};
use crate::profiles::{MAX_JOURNAL_RETENTION_DAYS, Profile, ProfileRepo};

/// Профиль, если не задан ни `--profile`, ни переменная окружения.
pub const DEFAULT_PROFILE: &str = "default";
/// Переменная окружения с профилем (`serve`, `call`, `connect`, `ui`).
pub const PROFILE_ENV: &str = "MAIL_MCP_PROFILE";

/// Чтение одобренных правил по ключу: правил группы ([`crate::groups`]).
pub type PolicyLoader = Arc<dyn Fn(&str) -> LoadedValue<Policy> + Send + Sync>;
/// Чтение ручных отметок профиля ([`crate::approved::load_marks`]).
pub type MarksLoader = Arc<dyn Fn(&str) -> anyhow::Result<Vec<Mark>> + Send + Sync>;
/// Чтение одобренных настроек ящика профиля.
pub type AccountLoader = Arc<dyn Fn(&str) -> anyhow::Result<Option<AccountConfig>> + Send + Sync>;
/// Одобрен ли кэш заголовков профиля ([`approved::load_header_cache`]).
pub type HeaderCacheLoader = Arc<dyn Fn(&str) -> anyhow::Result<bool> + Send + Sync>;

/// Откуда сервер берёт секреты и одобренные значения. В тестах — хранилища в памяти.
#[derive(Clone)]
pub struct Sources {
    pub credentials: Arc<dyn CredentialStore>,
    /// Правила группы по имени группы.
    pub policy: PolicyLoader,
    /// Отметки профиля: письма, разрешённые владельцем вне правил группы.
    pub marks: MarksLoader,
    pub account: AccountLoader,
    pub header_cache: HeaderCacheLoader,
    pub imap: ImapOptions,
    /// Где выполняются фильтры `jq`.
    pub jq: JqRunner,
}

impl Sources {
    /// Системное хранилище этой платформы; фильтры `jq` — в дочернем процессе этого
    /// бинарника ([`crate::cli::jq_worker`]).
    pub fn system() -> Self {
        Self {
            credentials: Arc::new(KeyringCredentialStore),
            policy: Arc::new(approved::load_group_policy_loaded),
            marks: Arc::new(approved::load_marks),
            account: Arc::new(approved::load_account),
            header_cache: Arc::new(approved::load_header_cache),
            imap: ImapOptions::default(),
            jq: crate::cli::jq_worker::current_runner(),
        }
    }
}

/// Всё, что нужно для запуска сервера профиля.
pub struct Setup {
    pub config: ServerConfig,
    pub store: Arc<dyn StoreProvider>,
    pub policy: Arc<dyn PolicySource>,
    pub journal: Arc<dyn Journal>,
    /// Предупреждения для stderr: профиля нет, политика не одобрена, права урезаны.
    pub warnings: Vec<String>,
}

impl Setup {
    /// Собирает сервер профиля `profile` с правилами групп `groups` (для `serve` — группы
    /// связанного агента, для `call` — [`crate::groups::DEFAULT_GROUP`]). Правила групп
    /// объединяются: письмо видно, если оно подходит под правило любой из групп.
    /// `approvals` — одобренные права (macOS), `None` — платформа без одобрения.
    pub fn load(
        profile: &str,
        groups: &[String],
        repo: &ProfileRepo,
        approvals: Option<&dyn ApprovalStore>,
        sources: &Sources,
    ) -> anyhow::Result<Self> {
        validate_profile_name(profile)?;
        let mut warnings = Vec::new();

        // Профиль в файле нужен только для каталогов `allow_path`, срока журнала и адреса в
        // инструкциях: без него сервер стартует, а инструменты подскажут открыть `ui`.
        let saved = match repo.get(profile) {
            Ok(Some(saved)) => Some(saved),
            Ok(None) => {
                warnings.push(format!(
                    "profile `{profile}` does not exist in {}; set it up with `mail-mcp ui`",
                    repo.path().display()
                ));
                None
            }
            Err(err) => {
                warnings.push(format!("{err:#}; running without the profile settings"));
                None
            }
        };

        let extra_dirs = resolve_dirs(profile, saved.as_ref(), approvals, &mut warnings);

        // Одобренный ящик при старте нужен только для адреса в инструкциях; доверенные
        // `authserv-id` берутся из одобренных настроек на каждом вызове
        // (`ImapStoreProvider::session`). Если хранилище недоступно, ошибка подключения придёт
        // при первом вызове инструмента.
        let account = match (sources.account)(profile) {
            Ok(account) => account,
            Err(err) => {
                warnings.push(format!("{err:#}"));
                None
            }
        };
        let mailbox = account
            .as_ref()
            .or(saved.as_ref().map(|saved| &saved.account))
            .map(|account| account.username.clone())
            .unwrap_or_default();

        let policy = GroupPolicySource::new(
            profile,
            groups,
            sources.policy.clone(),
            sources.marks.clone(),
        );
        if let Some(warning) = policy.initial_warning() {
            warnings.push(warning);
        }

        let journal = FileJournal::new(repo.journal_path(profile)?);
        if let Some(saved) = &saved {
            // Срок вне допустимого (0 стёр бы весь журнал) — журнал не чистится.
            if (1..=MAX_JOURNAL_RETENTION_DAYS).contains(&saved.journal_retention_days) {
                prune_journal(&journal, saved.journal_retention_days);
            } else {
                warnings.push(format!(
                    "journal_retention_days = {} in profile `{profile}` is outside 1-{} days; the \
                     journal is not pruned. Fix it with `mail-mcp ui`",
                    saved.journal_retention_days, MAX_JOURNAL_RETENTION_DAYS
                ));
            }
        }

        // Кэш заголовков — только если он включён в профиле. Одобрение владельца
        // проверяется на каждом вызове (`ImapStoreProvider::session`): выключение в TUI
        // действует без перезапуска; здесь — только предупреждение при старте.
        let cache = match &saved {
            Some(saved) if saved.header_cache => {
                match (sources.header_cache)(profile) {
                    Ok(true) => {}
                    Ok(false) => warnings.push(format!(
                        "header_cache is on for profile `{profile}` in profiles.toml, but the \
                         owner did not approve it on this computer; the header cache is not \
                         used. Turn it on in `mail-mcp ui`"
                    )),
                    Err(err) => {
                        warnings.push(format!("{err:#}; the header cache is not used"));
                    }
                }
                Some(repo.cache_path(profile)?)
            }
            _ => None,
        };

        // Без одобренного ящика писем не будет и id не выдаются: ключ в хранилище не нужен.
        let message_ids = if account.is_some() {
            message_ids(profile, sources.credentials.as_ref(), &mut warnings)
        } else {
            MessageIds::process()
        };

        let mut allowed_dirs = default_dirs();
        for dir in extra_dirs {
            if !allowed_dirs.contains(&dir) {
                allowed_dirs.push(dir);
            }
        }
        Ok(Self {
            config: ServerConfig {
                profile: profile.to_owned(),
                mailbox,
                allowed_dirs,
                jq: sources.jq.clone(),
                message_ids,
                ..ServerConfig::default()
            },
            store: Arc::new(ImapStoreProvider::new(profile, sources).with_cache(cache)),
            policy: Arc::new(policy),
            journal: Arc::new(journal),
            warnings,
        })
    }

    pub fn server(self) -> MailServer {
        MailServer::new(self.config, self.store, self.policy, self.journal)
    }
}

/// Подпись идентификаторов писем ключом профиля из системного хранилища (нет — создаётся):
/// идентификаторы переживают перезапуск и действуют между вызовами `mail-mcp call`. Хранилище
/// недоступно — ключ процесса с предупреждением. В файл на диске ключ не пишется: его
/// прочитал бы любой процесс пользователя.
fn message_ids(
    profile: &str,
    credentials: &dyn CredentialStore,
    warnings: &mut Vec<String>,
) -> MessageIds {
    match crate::keys::load_or_create(credentials, profile, SecretKind::MessageIdKey) {
        Ok((key, _)) => MessageIds::new(*key),
        Err(err) => {
            warnings.push(format!(
                "{err:#}; message ids are valid only until this server process exits"
            ));
            MessageIds::process()
        }
    }
}

/// Каталоги `allow_path` профиля, на macOS — урезанные до одобренных.
///
/// Испорченные каталоги профиля (относительный путь) запуск не останавливают: сервер
/// работает без дополнительных каталогов и предупреждает.
fn resolve_dirs(
    profile: &str,
    saved: Option<&Profile>,
    approvals: Option<&dyn ApprovalStore>,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let configured = saved.map(Profile::access).unwrap_or_default();
    match approval::verify(approvals, profile, &configured) {
        Ok(verified) => {
            warnings.extend(verified.warning(approved::BIN, profile));
            verified.effective.allow_path
        }
        Err(err) => {
            warnings.push(format!(
                "the allowed directories of profile `{profile}` are invalid ({err}); saving \
                 attachments is limited to the working and temporary directories. Fix them in \
                 `mail-mcp ui`"
            ));
            Vec::new()
        }
    }
}

/// Рабочий каталог (кроме корня и домашнего: это почти весь диск) и временный каталог.
fn default_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = dirs::home_dir().map(|home| canonical(&home));
    if let Ok(cwd) = std::env::current_dir() {
        let cwd = canonical(&cwd);
        if cwd.parent().is_some() && Some(&cwd) != home.as_ref() {
            dirs.push(cwd);
        }
    }
    let temp = canonical(&std::env::temp_dir());
    if !dirs.contains(&temp) {
        dirs.push(temp);
    }
    dirs
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Удаляет из журнала записи старше срока хранения профиля. Сбой — предупреждение в stderr:
/// старые записи останутся до следующего запуска.
fn prune_journal(journal: &FileJournal, retention_days: u32) {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return;
    };
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    let before = now.saturating_sub(i64::from(retention_days) * 86_400);
    if let Err(err) = journal.prune(before) {
        tracing::warn!("failed to prune the journal: {err}");
    }
}

/// Итоговая политика: правила групп связки (письмо видно, если оно подходит под правило
/// любой из групп) плюс отметки профиля. Читается заново при каждом вызове инструмента:
/// правки в TUI действуют без перезапуска. Нет правил ни одной группы или их не прочитать
/// — минимальная (не видно ничего), с предупреждением в stderr, когда оно появляется или
/// меняется; не читаются отметки — они не действуют, тоже с предупреждением.
pub struct GroupPolicySource {
    profile: String,
    /// Имена групп связки, отсортированные и без повторов.
    groups: Vec<String>,
    load: PolicyLoader,
    marks: MarksLoader,
    last_warning: Mutex<Option<String>>,
}

impl GroupPolicySource {
    pub fn new(profile: &str, groups: &[String], load: PolicyLoader, marks: MarksLoader) -> Self {
        let mut groups = groups.to_vec();
        groups.sort();
        groups.dedup();
        Self {
            profile: profile.to_owned(),
            groups,
            load,
            marks,
            last_warning: Mutex::new(None),
        }
    }

    /// Читает политику при старте и возвращает предупреждение (для stderr), если она не
    /// одобрена; повторно это же предупреждение не выводится.
    fn initial_warning(&self) -> Option<String> {
        let (_, warning) = self.composite();
        self.remember(warning.clone());
        warning
    }

    /// Объединение правил всех групп плюс отметки профиля.
    fn composite(&self) -> (Policy, Option<String>) {
        let mut policy = Policy::default();
        let mut warnings: Vec<String> = Vec::new();
        if self.groups.is_empty() {
            warnings.push(
                "no group is bound for this profile; no messages are visible to the agent".into(),
            );
        }
        for group in &self.groups {
            let loaded = (self.load)(group);
            // Правила группы — ИЛИ: правила разных групп просто складываются.
            policy.rules.extend(loaded.value.rules);
            if loaded.value.mode == mail_mcp_core::policy::Mode::All {
                policy.mode = mail_mcp_core::policy::Mode::All;
            }
            if let Some(warning) = loaded.warning {
                warnings.push(warning);
            }
        }
        let mut warning = (!warnings.is_empty()).then(|| warnings.join("; "));
        match (self.marks)(&self.profile) {
            Ok(marks) => policy.marks = marks,
            Err(err) => {
                let marks_warning = format!(
                    "marked messages of profile `{profile}` are not in effect ({err:#})",
                    profile = self.profile
                );
                warning = Some(match warning {
                    Some(warning) => format!("{warning}; {marks_warning}"),
                    None => marks_warning,
                });
            }
        }
        (policy, warning)
    }

    /// Запоминает предупреждение; `true`, если оно новое.
    fn remember(&self, warning: Option<String>) -> bool {
        let mut last = self
            .last_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *last == warning {
            return false;
        }
        *last = warning;
        true
    }
}

impl PolicySource for GroupPolicySource {
    fn current(&self) -> Policy {
        let (policy, warning) = self.composite();
        if self.remember(warning.clone())
            && let Some(warning) = &warning
        {
            tracing::warn!("{warning}");
        }
        policy
    }
}

/// Готовый ящик: для каких одобренных настроек и с кэшем ли он.
type CachedStore = (AccountConfig, bool, Arc<dyn MailStore>);

/// Ленивое подключение к ящику: настройки — одобренные (`mail-mcp.account`, а не
/// `profiles.toml`), секреты — из системного хранилища при входе.
///
/// Одобренные настройки читаются при каждом вызове: если владелец поменял ящик в TUI,
/// сервер переподключается к новому без перезапуска. Пока настройки те же, соединение одно.
pub struct ImapStoreProvider {
    profile: String,
    credentials: Arc<dyn CredentialStore>,
    account: AccountLoader,
    options: ImapOptions,
    /// Файл кэша заголовков ([`crate::cache`]); `None` — без кэша.
    cache: Option<PathBuf>,
    cache_approved: HeaderCacheLoader,
    /// Ящик для одобренных настроек и того, с кэшем ли он.
    cached: tokio::sync::Mutex<Option<CachedStore>>,
}

impl ImapStoreProvider {
    pub fn new(profile: &str, sources: &Sources) -> Self {
        Self {
            profile: profile.to_owned(),
            credentials: sources.credentials.clone(),
            account: sources.account.clone(),
            options: sources.imap.clone(),
            cache: None,
            cache_approved: sources.header_cache.clone(),
            cached: tokio::sync::Mutex::new(None),
        }
    }

    /// Ящик с кэшем заголовков в файле `cache` (`None` — без кэша).
    pub fn with_cache(mut self, cache: Option<PathBuf>) -> Self {
        self.cache = cache;
        self
    }

    /// Нужен ли кэш сейчас: включён в профиле и одобрен владельцем. Ошибка хранилища — без
    /// кэша (с предупреждением).
    async fn cache_wanted(&self) -> bool {
        if self.cache.is_none() {
            return false;
        }
        let load = self.cache_approved.clone();
        let profile = self.profile.clone();
        match tokio::task::spawn_blocking(move || load(&profile)).await {
            Ok(Ok(approved)) => approved,
            Ok(Err(err)) => {
                tracing::warn!("{err:#}; working without the header cache");
                false
            }
            Err(_) => false,
        }
    }

    /// Ящик с кэшем: ключ — из системного хранилища (нет — создаётся, кэш сбрасывается).
    /// Ключ не получить — ящик без кэша.
    async fn with_header_cache(
        &self,
        store: Arc<dyn MailStore>,
        path: &std::path::Path,
        account: &AccountConfig,
    ) -> Arc<dyn MailStore> {
        let credentials = self.credentials.clone();
        let profile = self.profile.clone();
        let key_path = path.to_path_buf();
        let key = tokio::task::spawn_blocking(move || {
            crate::cache::load_or_create_key(credentials.as_ref(), &profile, &key_path)
        })
        .await;
        match key {
            Ok(Ok(key)) => crate::cache::wrap(store, path, account, key).await,
            Ok(Err(err)) => {
                tracing::warn!(
                    "header cache key is not available, working without the cache: {err:#}"
                );
                store
            }
            Err(_) => store,
        }
    }

    async fn approved_account(&self) -> Result<AccountConfig, MailError> {
        let load = self.account.clone();
        let profile = self.profile.clone();
        // Keychain может ждать ответа пользователя: не держим поток рантайма.
        let account = tokio::task::spawn_blocking(move || load(&profile))
            .await
            .map_err(|_| MailError::Credentials("the system keychain request failed".into()))?
            .map_err(|err| MailError::Credentials(format!("{err:#}")))?;
        account.ok_or_else(|| {
            MailError::Config(format!(
                "profile `{}` has no approved mailbox settings on this computer; set up the \
                 mailbox with `mail-mcp ui`",
                self.profile
            ))
        })
    }
}

#[async_trait]
impl StoreProvider for ImapStoreProvider {
    async fn store(&self) -> Result<Arc<dyn MailStore>, MailError> {
        Ok(self.session().await?.store)
    }

    /// Ящик и доверенные `authserv-id` — из одного чтения одобренных настроек.
    async fn session(&self) -> Result<StoreSession, MailError> {
        let account = self.approved_account().await?;
        let authserv_ids = Some(mail_api::authres::trusted_authserv_ids(&account));
        let use_cache = self.cache_wanted().await;
        let mut cached = self.cached.lock().await;
        if let Some((known, with_cache, store)) = cached.as_ref()
            && *known == account
            && *with_cache == use_cache
        {
            return Ok(StoreSession {
                store: store.clone(),
                authserv_ids,
            });
        }
        let mut store = build_store(
            &self.profile,
            &account,
            self.credentials.clone(),
            self.options.clone(),
        )?;
        if let Some(path) = &self.cache
            && use_cache
        {
            // Кэш открывается заново для каждого ящика: кэш другого ящика сбрасывается.
            store = self.with_header_cache(store, path, &account).await;
        }
        *cached = Some((account, use_cache, store.clone()));
        Ok(StoreSession {
            store,
            authserv_ids,
        })
    }
}

/// Единственное место, где создаётся IMAP-клиент. Не подключается: соединение открывается
/// при первом запросе к ящику.
fn build_store(
    profile: &str,
    account: &AccountConfig,
    credentials: Arc<dyn CredentialStore>,
    options: ImapOptions,
) -> Result<Arc<dyn MailStore>, MailError> {
    // Те же проверки, что при сохранении профиля: логин уходит в команду IMAP.
    Profile::new(account.clone()).validate().map_err(|err| {
        MailError::Config(format!(
            "the approved mailbox settings of profile `{profile}` are invalid ({err:#}); fix \
             them with `mail-mcp ui`"
        ))
    })?;
    let auth: Arc<dyn ImapAuth> = match account.auth {
        AuthMethod::AppPassword => Arc::new(PasswordAuth::new(
            profile,
            account.username.clone(),
            credentials,
        )),
        AuthMethod::OAuth => Arc::new(OAuthAuth::from_account(credentials, profile, account)?),
    };
    Ok(Arc::new(ImapStore::new(account, auth, options)?))
}

#[cfg(test)]
mod tests {
    use mail_api::account::{IMAPS_PORT, Provider};
    use mail_api::credentials::MemoryCredentialStore;
    use mail_mcp_core::policy::Mode;
    use mcp_kit::ProfileAccess;
    use mcp_kit::approval::testing::MemoryStore as MemoryApprovals;

    use super::*;

    fn account(host: &str) -> AccountConfig {
        AccountConfig {
            provider: Provider::Yandex,
            host: host.into(),
            port: IMAPS_PORT,
            username: "me@example.com".into(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: vec![],
        }
    }

    fn sources(
        policy: Arc<Mutex<Option<Policy>>>,
        account: Arc<Mutex<Option<AccountConfig>>>,
    ) -> Sources {
        Sources {
            credentials: Arc::new(MemoryCredentialStore::default()),
            marks: Arc::new(|_profile: &str| Ok(Vec::new())),
            policy: Arc::new(move |_profile: &str| match policy.lock().unwrap().clone() {
                Some(value) => LoadedValue {
                    value,
                    warning: None,
                },
                None => LoadedValue {
                    value: Policy::default(),
                    warning: Some(
                        "no approved rules for group `default`; no messages are visible to the \
                         agent"
                            .into(),
                    ),
                },
            }),
            account: Arc::new(move |_profile: &str| Ok(account.lock().unwrap().clone())),
            header_cache: Arc::new(|_profile: &str| Ok(false)),
            imap: ImapOptions::default(),
            jq: JqRunner::in_process(),
        }
    }

    fn empty_sources() -> Sources {
        sources(Arc::default(), Arc::default())
    }

    fn repo(dir: &Path) -> ProfileRepo {
        ProfileRepo::new(dir.join("config"), dir.join("data"))
    }

    #[test]
    fn starts_without_profile_and_approvals() {
        let dir = tempfile::tempdir().unwrap();
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo(dir.path()),
            None,
            &empty_sources(),
        )
        .unwrap();
        assert_eq!(setup.config.profile, "work");
        assert_eq!(setup.config.mailbox, "");
        assert!(setup.config.authserv_ids.is_empty());
        assert!(!setup.config.allowed_dirs.is_empty());
        let text = setup.warnings.join("\n");
        assert!(text.contains("does not exist"), "{text}");
        assert!(text.contains("no approved rules"), "{text}");
        // Минимальная политика: не видно ничего.
        assert_eq!(setup.policy.current(), Policy::default());
        assert!(
            Setup::load(
                "a b",
                &["default".to_owned()],
                &repo(dir.path()),
                None,
                &empty_sources()
            )
            .is_err()
        );
    }

    #[test]
    fn unreadable_account_leaves_authserv_ids_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mut sources = empty_sources();
        sources.account = Arc::new(|_: &str| anyhow::bail!("keychain is locked"));
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo(dir.path()),
            None,
            &sources,
        )
        .unwrap();
        assert!(setup.config.authserv_ids.is_empty());
        assert!(setup.warnings.join("\n").contains("locked"));
    }

    #[test]
    fn approved_account_gives_mailbox() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let mut saved = account("imap.example.org");
        saved.username = "file@example.org".into();
        repo.save("work", &Profile::new(saved)).unwrap();
        let sources = sources(
            Arc::new(Mutex::new(Some(Policy::default()))),
            Arc::new(Mutex::new(Some(account("imap.yandex.ru")))),
        );
        let setup = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        // Адрес — из одобренных настроек, а не из profiles.toml; доверенные `authserv-id`
        // не фиксируются при старте, а берутся на каждом вызове (`session`).
        assert_eq!(setup.config.mailbox, "me@example.com");
        assert!(setup.config.authserv_ids.is_empty());
        assert!(setup.warnings.is_empty(), "{:?}", setup.warnings);
    }

    #[tokio::test]
    async fn session_authserv_ids_follow_the_approved_account() {
        let account_slot = Arc::new(Mutex::new(Some(account("imap.yandex.ru"))));
        let sources = sources(Arc::default(), account_slot.clone());
        let provider = ImapStoreProvider::new("work", &sources);
        let first = provider.session().await.unwrap();
        assert_eq!(
            first.authserv_ids,
            Some(mail_api::authres::trusted_authserv_ids(&account(
                "imap.yandex.ru"
            )))
        );
        // Владелец сменил доверенные серверы в TUI: следующий вызов видит новые.
        let mut changed = account("imap.yandex.ru");
        changed.authserv_ids = vec!["mx.example.net".into()];
        *account_slot.lock().unwrap() = Some(changed);
        let second = provider.session().await.unwrap();
        assert_eq!(second.authserv_ids, Some(vec!["mx.example.net".to_owned()]));
    }

    #[tokio::test]
    async fn header_cache_follows_the_approval_on_every_call() {
        use mail_api::credentials::SecretKind;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache").join("work.sqlite3");
        let approved = Arc::new(Mutex::new(false));
        let mut sources = sources(
            Arc::default(),
            Arc::new(Mutex::new(Some(account("imap.yandex.ru")))),
        );
        let flag = approved.clone();
        sources.header_cache = Arc::new(move |_: &str| Ok(*flag.lock().unwrap()));
        let credentials = sources.credentials.clone();
        let provider = ImapStoreProvider::new("work", &sources).with_cache(Some(path.clone()));

        // Не одобрен: без кэша, ключ не создаётся, файла нет.
        let plain = provider.store().await.unwrap();
        assert!(
            credentials
                .get("work", SecretKind::HeaderCacheKey)
                .unwrap()
                .is_none()
        );
        assert!(!path.exists());
        // Одобрен: ключ создан, ящик другой (с кэшем), файл с правами владельца.
        *approved.lock().unwrap() = true;
        let cached = provider.store().await.unwrap();
        assert!(!Arc::ptr_eq(&plain, &cached));
        assert!(
            credentials
                .get("work", SecretKind::HeaderCacheKey)
                .unwrap()
                .is_some()
        );
        assert!(path.exists());
        assert!(Arc::ptr_eq(&cached, &provider.store().await.unwrap()));
        // Одобрение снято: следующий вызов — снова без кэша.
        *approved.lock().unwrap() = false;
        assert!(!Arc::ptr_eq(&cached, &provider.store().await.unwrap()));
    }

    #[test]
    fn message_ids_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let sources = empty_sources();
        // Без одобренного ящика ключ не создаётся.
        Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        assert!(
            sources
                .credentials
                .get("work", SecretKind::MessageIdKey)
                .unwrap()
                .is_none()
        );
        let sources = Sources {
            account: Arc::new(|_profile: &str| Ok(Some(account("imap.example.com")))),
            ..sources
        };
        let first = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        let reference = mail_api::message::MessageRef {
            folder: "INBOX".into(),
            uid_validity: 7,
            uid: 3,
        };
        let id = first.config.message_ids.encode(&reference);
        // Следующий процесс (`mail-mcp call`) с тем же хранилищем принимает тот же id.
        let second = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        assert_eq!(
            second.config.message_ids.decode(&id),
            Some(reference.clone())
        );
        assert!(
            sources
                .credentials
                .get("work", SecretKind::MessageIdKey)
                .unwrap()
                .is_some()
        );
        // Ключ удалён (профиль удалён) — прежние id не действуют.
        sources
            .credentials
            .delete("work", SecretKind::MessageIdKey)
            .unwrap();
        let third = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        assert_eq!(third.config.message_ids.decode(&id), None);
    }

    #[test]
    fn unapproved_header_cache_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let mut profile = Profile::new(account("imap.yandex.ru"));
        profile.header_cache = true;
        repo.save("work", &profile).unwrap();
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            None,
            &empty_sources(),
        )
        .unwrap();
        assert!(
            setup.warnings.iter().any(|w| w.contains("did not approve")),
            "{:?}",
            setup.warnings
        );
    }

    #[test]
    fn invalid_journal_retention_does_not_prune() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        repo.save("work", &Profile::new(account("imap.yandex.ru")))
            .unwrap();
        // Испорченный вручную файл: срок 0 стёр бы весь журнал.
        let path = repo.path();
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.replace("journal_retention_days = 90", "journal_retention_days = 0");
        assert!(text.contains("journal_retention_days = 0"), "{text}");
        std::fs::write(&path, text).unwrap();

        let journal_path = repo.journal_path("work").unwrap();
        let journal = FileJournal::new(&journal_path);
        journal
            .record(&mail_mcp_core::journal::JournalEntry {
                time: 1,
                profile: "work".into(),
                tool: "get_message".into(),
                mode: Mode::Rules,
                message: None,
                query: None,
                count: None,
            })
            .unwrap();
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            None,
            &empty_sources(),
        )
        .unwrap();
        assert!(
            setup.warnings.join("\n").contains("journal_retention_days"),
            "{:?}",
            setup.warnings
        );
        let left = journal
            .list(&mail_mcp_core::journal::JournalFilter::default())
            .unwrap();
        assert_eq!(left.len(), 1);
    }

    #[test]
    fn only_approved_directories_of_the_profile_are_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        let allowed = dir.path().join("mail");
        std::fs::create_dir_all(allowed.join("sub")).unwrap();
        let mut profile = Profile::new(account("imap.yandex.ru"));
        profile.allow_path = vec![allowed.clone()];
        repo.save("work", &profile).unwrap();
        let sources = empty_sources();

        // Linux и Windows: одобрения нет, каталоги профиля действуют.
        let setup = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        let allowed = canonical(&allowed);
        assert!(setup.config.allowed_dirs.contains(&allowed));

        // macOS без одобрения: каталоги профиля не действуют, сервер предупреждает.
        let approvals = MemoryApprovals::default();
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            Some(&approvals),
            &sources,
        )
        .unwrap();
        assert!(!setup.config.allowed_dirs.contains(&allowed));
        assert!(setup.warnings.join("\n").contains("not approved"));

        approvals.items.borrow_mut().insert(
            "work".into(),
            ProfileAccess::new(mcp_kit::AccessLevel::Read, vec![allowed.clone()]),
        );
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            Some(&approvals),
            &sources,
        )
        .unwrap();
        assert!(setup.config.allowed_dirs.contains(&allowed));

        // Одобрен только вложенный каталог: в файле шире — действует пересечение.
        let sub = allowed.join("sub");
        profile.allow_path = vec![sub.clone(), allowed.clone()];
        repo.save("work", &profile).unwrap();
        approvals.items.borrow_mut().insert(
            "work".into(),
            ProfileAccess::new(mcp_kit::AccessLevel::Read, vec![sub.clone()]),
        );
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            Some(&approvals),
            &sources,
        )
        .unwrap();
        assert!(setup.config.allowed_dirs.contains(&sub));
        assert!(!setup.config.allowed_dirs.contains(&allowed));
        assert!(setup.warnings.join("\n").contains("only"));
    }

    /// Относительный путь в файле не останавливает сервер: каталогов просто нет.
    #[test]
    fn invalid_directories_are_ignored_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let repo = repo(dir.path());
        std::fs::create_dir_all(dir.path().join("config")).unwrap();
        std::fs::write(
            repo.path(),
            "[profiles.work]\nhost = \"h\"\nusername = \"u\"\nallow_path = [\"mail\"]\n",
        )
        .unwrap();
        let setup = Setup::load(
            "work",
            &["default".to_owned()],
            &repo,
            None,
            &empty_sources(),
        )
        .unwrap();
        assert_eq!(setup.config.allowed_dirs, default_dirs());
        assert!(setup.warnings.join("\n").contains("are invalid"));
    }

    #[test]
    fn policy_is_read_on_every_call() {
        let policy = Arc::new(Mutex::new(None));
        let source = GroupPolicySource::new(
            "work",
            &["default".to_owned()],
            sources(policy.clone(), Arc::default()).policy,
            Arc::new(|_: &str| Ok(Vec::new())),
        );
        assert_eq!(
            source.initial_warning().as_deref(),
            Some("no approved rules for group `default`; no messages are visible to the agent")
        );
        assert_eq!(source.current(), Policy::default());
        let all = Policy {
            mode: Mode::All,
            ..Policy::default()
        };
        *policy.lock().unwrap() = Some(all.clone());
        assert_eq!(source.current(), all);
        *policy.lock().unwrap() = None;
        assert_eq!(source.current(), Policy::default());
    }

    #[test]
    fn marks_follow_the_profile_on_every_call() {
        let marks = Arc::new(Mutex::new(Vec::new()));
        let source = GroupPolicySource::new(
            "work",
            &["default".to_owned()],
            sources(
                Arc::new(Mutex::new(Some(Policy {
                    mode: Mode::All,
                    ..Policy::default()
                }))),
                Arc::default(),
            )
            .policy,
            {
                let marks = marks.clone();
                Arc::new(move |_: &str| Ok(marks.lock().unwrap().clone()))
            },
        );
        // «Можно всё» без отметок; отметка добавляется в TUI и действует без перезапуска.
        assert_eq!(source.current().marks, Vec::new());
        *marks.lock().unwrap() = vec![Mark {
            id: "m1".into(),
            kind: mail_mcp_core::policy::MarkKind::Thread,
            label: "Thread".into(),
            thread_root: None,
            messages: Vec::new(),
            follow_replies: false,
            created: 0,
        }];
        let current = source.current();
        assert_eq!(current.marks.len(), 1);
        assert_eq!(current.mode, Mode::All);
    }

    /// Правила всех групп связки объединяются (ИЛИ), «Можно всё» любой группы открывает
    /// всё; имя группы в предупреждении говорит само за себя.
    #[test]
    fn rules_of_all_bound_groups_are_combined() {
        let rule = |id: &str| mail_mcp_core::policy::Rule {
            id: id.into(),
            name: format!("rule {id}"),
            enabled: true,
            conditions: Vec::new(),
        };
        let mut by_group = std::collections::BTreeMap::new();
        let mut narrow = Policy::default();
        narrow.rules.push(rule("a"));
        by_group.insert("narrow".to_owned(), narrow);
        let wide = Policy {
            mode: Mode::All,
            rules: vec![rule("b")],
            ..Policy::default()
        };
        by_group.insert("wide".to_owned(), wide);
        let by_group = Arc::new(Mutex::new(by_group));
        let load: PolicyLoader = {
            let by_group = by_group.clone();
            Arc::new(move |name: &str| match by_group.lock().unwrap().get(name) {
                Some(policy) => LoadedValue {
                    value: policy.clone(),
                    warning: None,
                },
                None => LoadedValue {
                    value: Policy::default(),
                    warning: Some(format!(
                        "no approved rules for group `{name}`; no messages are visible to the \
                         agent"
                    )),
                },
            })
        };
        let marks: MarksLoader = Arc::new(|_: &str| Ok(Vec::new()));

        // Правила двух групп складываются, «Можно всё» широкой группы действует на всё.
        let source = GroupPolicySource::new(
            "work",
            &["narrow".to_owned(), "wide".to_owned()],
            load.clone(),
            marks.clone(),
        );
        let current = source.current();
        assert_eq!(current.mode, Mode::All);
        assert_eq!(
            current
                .rules
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(source.initial_warning().is_none());

        // Группа без сохранённых правил — предупреждение с её именем, правила второй
        // группы действуют.
        let source = GroupPolicySource::new(
            "work",
            &["narrow".to_owned(), "empty".to_owned()],
            load.clone(),
            marks.clone(),
        );
        assert_eq!(
            source.initial_warning().as_deref(),
            Some("no approved rules for group `empty`; no messages are visible to the agent")
        );
        assert_eq!(source.current().rules.len(), 1);

        // Связки нет — не видно ничего.
        let source = GroupPolicySource::new("work", &[], load, marks);
        assert_eq!(source.current(), Policy::default());
        let warning = source.initial_warning();
        let bound = warning
            .as_deref()
            .is_some_and(|warning| warning.contains("no group is bound"));
        assert!(bound, "{warning:?}");
    }

    #[tokio::test]
    async fn store_is_lazy_and_follows_the_approved_account() {
        let account_slot = Arc::new(Mutex::new(None));
        let sources = sources(Arc::default(), account_slot.clone());
        let provider = ImapStoreProvider::new("work", &sources);
        let err = provider.store().await.err().unwrap();
        assert!(err.to_string().contains("mail-mcp ui"), "{err}");

        // Клиент создаётся без подключения; пока настройки те же — тот же клиент.
        *account_slot.lock().unwrap() = Some(account("imap.example.com"));
        let first = provider.store().await.unwrap();
        let again = provider.store().await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        *account_slot.lock().unwrap() = Some(account("imap.example.org"));
        let other = provider.store().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &other));

        // Неверные одобренные настройки — ошибка конфигурации, а не попытка входа.
        let mut bad = account("imap.example.com");
        bad.username = "me@example.com\r\nA1 LOGOUT".into();
        *account_slot.lock().unwrap() = Some(bad);
        let err = provider.store().await.err().unwrap();
        assert!(matches!(err, MailError::Config(_)), "{err}");

        // OAuth без client ID — тоже ошибка конфигурации.
        let mut oauth = account("imap.yandex.ru");
        oauth.auth = AuthMethod::OAuth;
        *account_slot.lock().unwrap() = Some(oauth);
        assert!(matches!(
            provider.store().await.err().unwrap(),
            MailError::Config(_)
        ));
    }
}
