//! Сервисная часть TUI: профили, одобренные настройки, системное хранилище, журнал, IMAP.
//!
//! Состояние TUI ([`super::app::App`]) работает только через трейт [`Backend`], поэтому
//! тесты не трогают терминал, системное хранилище, Touch ID и сеть.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use mail_api::account::{AccountConfig, AuthMethod};
use mail_api::authres::account_sender_verified;
use mail_api::credentials::{CredentialStore, KeyringCredentialStore, PasswordAuth, SecretKind};
use mail_api::imap::{ImapOptions, ImapStore};
use mail_api::message::MessageHeaders;
use mail_api::oauth::OAuthAuth;
use mail_api::store::{MailStore as _, ServerSearch};
use mail_mcp_core::journal::{FileJournal, Journal as _, JournalEntry, JournalFilter};
use mail_mcp_core::policy::{MessageText, Policy};
use mail_mcp_core::server::DEFAULT_MAX_MESSAGE_BYTES;
use mcp_kit::approval;
use mcp_kit::approval::policy::PolicyStore as _;
use mcp_kit::registrations::{self, ConfigPaths, Registration};

use super::app::GroupTab;
use super::input::SecretText;
use super::mailbox::Credentials;
use super::marks::thread_searches;
use super::preview::{self, PreviewData, PreviewMessage};
use crate::agents::AgentEntry;
use crate::approved::{self, Saved};
use crate::clients::claude::SystemRunner;
use crate::clients::repair::{self, Place};
use crate::clients::{IDENTITY, codex};
use crate::profiles::{Profile, ProfileRepo};

/// Имя бинарника.
pub const BIN: &str = "mail-mcp";

/// Всё, что TUI показывает о профиле. Без секретов: о паролях и токенах — только наличие.
#[derive(Debug, Clone)]
pub struct ProfileData {
    /// Профиль из `profiles.toml` (`None` — его там нет).
    pub file: Option<Profile>,
    /// Одобренные настройки ящика. Только с ними TUI ходит в сеть с паролем или токеном.
    pub account: Option<AccountConfig>,
    /// Настройки ящика из `profiles.toml`, если одобренных нет или они не читаются: только
    /// заполняют форму как неодобренный черновик. Файл может переписать кто угодно (и
    /// агент), поэтому по нему TUI не подключается.
    pub unapproved_account: Option<AccountConfig>,
    /// Замечания о настройках ящика (не одобрены, расходятся, не читаются).
    pub notes: Vec<String>,
    pub credentials: Credentials,

    /// Каталоги `allow_path` не одобрены (macOS) или одобрение не читается.
    pub dirs_note: Option<String>,
    /// Одобрен ли кэш заголовков; `None` — одобрение не читается.
    pub header_cache_approved: Option<bool>,
}

/// Результат проверки подключения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub summary: String,
    /// Имена папок ящика (для выбора папки в правиле).
    pub folders: Vec<String>,
}

/// Регистрация сервера в MCP-клиенте для вкладки Clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEntry {
    pub registration: Registration,
    /// Команда, которую запись получит при исправлении; `Err` — как исправить вручную.
    pub repair: Result<String, String>,
}

/// Регистрации и то, что прочитать не удалось.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Clients {
    pub entries: Vec<ClientEntry>,
    pub problems: Vec<String>,
}

/// Сервисная часть TUI. Ошибки — текстом для строки состояния, без секретов.
pub trait Backend {
    /// Имена профилей из `profiles.toml`.
    fn profile_names(&self) -> Result<Vec<String>, String>;
    /// Настройки, учётные данные (наличие) и политика профиля.
    fn load(&self, profile: &str) -> ProfileData;
    /// Сохраняет настройки ящика: сначала одобренные (на macOS — Touch ID), затем
    /// `profiles.toml`. Отказ владельца — ошибка, файл не меняется.
    fn save_mailbox(&self, profile: &str, data: &Profile) -> Result<Saved, String>;
    /// Пишет секрет в системное хранилище.
    fn set_secret(&self, profile: &str, kind: SecretKind, value: &SecretText)
    -> Result<(), String>;
    /// Удаляет все секреты профиля из системного хранилища.
    fn remove_credentials(&self, profile: &str) -> Result<(), String>;
    /// Удаляет профиль: сначала одобрения, затем секреты, кэш и запись `profiles.toml`.
    fn delete_profile(&self, profile: &str) -> Result<(), String>;
    /// Переименовывает профиль: одобренные значения, секреты, журнал, кэш заголовков и
    /// запись `profiles.toml` переносятся на новое имя; регистрации в MCP-клиентах
    /// обновляются на новый профиль. Сообщение — для строки состояния.
    fn rename_profile(&self, old: &str, new: &str) -> Result<String, String>;
    /// Сохраняет правила группы: режим и правила — в группу, отметки — на профиль
    /// ([`crate::approved`]); каждое расширение — после одобрения владельца.
    fn save_group_policy(
        &self,
        profile: &str,
        group: &str,
        policy: &Policy,
    ) -> Result<(Saved, Saved), String>;
    /// Одобренные правила группы вместе с отметками профиля (для редактора);
    /// `None` — правил ещё нет (группа пустая).
    fn load_group(&self, profile: &str, group: &str) -> Result<Option<Policy>, String>;
    /// Все группы: манифест (`groups.toml`) плюс группы, на которые ссылаются связки
    /// (например, `default` из прежних версий, живущий только в хранилище). Признаки —
    /// «правила сохранены» и «на группу есть связка агента».
    fn groups(&self) -> Result<Vec<GroupTab>, String>;
    /// Добавляет группу в манифест (правила сохранит редактор).
    fn add_group(&self, name: &str) -> Result<(), String>;
    /// Удаляет группу: манифест и правила; запрещено, пока на неё ссылаются связки.
    fn delete_group(&self, name: &str) -> Result<(), String>;
    /// Миграция доступа 0.4 → 0.5 (идемпотентна): группа default, связки.
    fn migrate_access(&self, profile: &str) -> Result<String, String>;
    fn journal(&self, profile: &str, filter: &JournalFilter) -> Result<Vec<JournalEntry>, String>;
    /// Агенты профиля: записи `agents.toml` и допущенные из системного хранилища
    /// ([`crate::agents::entries`]).
    fn agents(&self, profile: &str) -> Result<Vec<AgentEntry>, String>;
    /// Сохраняет связки агентов с группами; расширение — после одобрения владельца.
    fn save_agent_grants(
        &self,
        profile: &str,
        bindings: &[crate::agents::Binding],
    ) -> Result<Saved, String>;
    /// Удаляет запись агента из `agents.toml`; права не трогает.
    fn forget_agent(&self, key: &str) -> Result<bool, String>;
    /// Удаляет записи журнала старше `before` (секунды Unix).
    fn prune_journal(&self, profile: &str, before: i64) -> Result<usize, String>;
    /// Меняет срок хранения журнала в `profiles.toml`.
    fn save_retention(&self, profile: &str, days: u32) -> Result<(), String>;
    /// Включает кэш заголовков писем (одобрение владельца — macOS: Touch ID или пароль, ключ
    /// шифрования в системном хранилище, `profiles.toml`) или выключает его (без запроса;
    /// кэш и ключ стираются). Отказ — ошибка, ничего не меняется.
    fn save_header_cache(&self, profile: &str, enabled: bool) -> Result<(), String>;
    /// Стирает кэш заголовков писем профиля вместе с ключом (следующий сервер создаст новый).
    fn erase_header_cache(&self, profile: &str) -> Result<(), String>;
    /// Сохраняет каталоги `allow_path`: сначала одобрение прав (macOS: Touch ID или пароль,
    /// на других ОС без запроса), затем `profiles.toml`. Отказ — ошибка, файл не меняется.
    /// Возвращает сохранённые каталоги (после разрешения ссылок) и был ли запрос.
    fn save_dirs(&self, profile: &str, dirs: &[PathBuf]) -> Result<(Vec<PathBuf>, bool), String>;
    /// Меняет уровень логов в `profiles.toml`; `None` — по умолчанию.
    fn save_log_level(&self, profile: &str, level: Option<&str>) -> Result<(), String>;
    /// Регистрации сервера в MCP-клиентах.
    fn registrations(&self) -> Clients;
    /// Исправляет регистрацию ([`repair::repair`]). Возвращает сообщение для владельца.
    fn repair_registration(&self, registration: &Registration) -> Result<String, String>;
    /// Вход в ящик с сохранёнными настройками и учётными данными.
    fn check_connection(
        &self,
        profile: &str,
        account: &AccountConfig,
    ) -> impl Future<Output = Result<CheckResult, String>>;
    /// Заголовки последних `limit` писем папки (новые первыми) для предпросмотра политики.
    /// Текст скачивается только у писем, которым его требует правило `policy` с условием
    /// на текст (как у сервера); журнал выдачи не пишется: это экран владельца.
    fn preview(
        &self,
        profile: &str,
        account: &AccountConfig,
        folder: &str,
        limit: usize,
        policy: &Policy,
    ) -> impl Future<Output = Result<PreviewData, String>>;
    /// Заголовки писем цепочки `original` для ручной отметки: из папки письма, папки
    /// отправленных и «Вся почта» (Gmail). Тексты не скачиваются, журнал не пишется.
    fn thread_messages(
        &self,
        profile: &str,
        account: &AccountConfig,
        original: &MessageHeaders,
    ) -> impl Future<Output = Result<Vec<MessageHeaders>, String>>;
}

/// Сколько писем цепочки читать из одной папки (самые новые).
const MAX_THREAD_SCAN: usize = 500;

/// Настоящие файлы, системное хранилище и IMAP.
pub struct SystemBackend {
    repo: ProfileRepo,
    store: Arc<dyn CredentialStore>,
}

impl SystemBackend {
    pub fn open() -> anyhow::Result<Self> {
        Ok(Self {
            repo: ProfileRepo::open_default()?,
            store: Arc::new(KeyringCredentialStore),
        })
    }

    /// Ящик с одобренными настройками и учётными данными из системного хранилища.
    /// `expected` — настройки, которые видит владелец; подключение — только если они и есть
    /// одобренные ([`approved_account`]).
    fn imap(&self, profile: &str, expected: &AccountConfig) -> Result<ImapStore, String> {
        let account = &approved_account(profile, expected)?;
        let auth: Arc<dyn mail_api::auth::ImapAuth> = match account.auth {
            AuthMethod::AppPassword => Arc::new(PasswordAuth::new(
                profile,
                account.username.clone(),
                self.store.clone(),
            )),
            AuthMethod::OAuth => Arc::new(
                OAuthAuth::from_account(self.store.clone(), profile, account).map_err(text)?,
            ),
        };
        ImapStore::new(account, auth, ImapOptions::default()).map_err(text)
    }
}

/// Одобренные настройки ящика, если они совпадают с `expected`. Пароль или токен уходит
/// только туда, куда разрешил владелец: настройки из `profiles.toml` (их может переписать
/// агент) и несохранённый черновик для подключения не годятся.
pub fn approved_account(profile: &str, expected: &AccountConfig) -> Result<AccountConfig, String> {
    match approved::load_account(profile) {
        Ok(Some(approved)) if approved == *expected => Ok(approved),
        Ok(Some(_)) => {
            Err("the approved mailbox settings differ from the form; save the mailbox first".into())
        }
        Ok(None) => Err("the mailbox settings are not approved: save the mailbox first".into()),
        Err(err) => Err(format!("cannot read the approved mailbox: {}", chain(err))),
    }
}

/// Замечание, если каталоги профиля не действуют: не одобрены на этом Mac или одобрение
/// не читается. Проверка — та же, что у `serve` (`approval::verify`).
fn dirs_note(profile: &str, data: &Profile) -> Option<String> {
    let store = approval::platform_store(approved::BIN);
    match approval::verify(store.as_deref(), profile, &data.access()) {
        Ok(verified) if verified.is_effective() => None,
        Ok(_) => Some(
            "the attachment directories are not approved on this Mac: the server ignores them \
             until you save them here (Touch ID or your password)"
                .into(),
        ),
        Err(err) => Some(format!("attachment directories: {err}")),
    }
}

fn text(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// `anyhow` с цепочкой причин в одну строку.
fn chain(err: anyhow::Error) -> String {
    format!("{err:#}")
}

impl Backend for SystemBackend {
    fn profile_names(&self) -> Result<Vec<String>, String> {
        Ok(self.repo.list().map_err(chain)?.into_keys().collect())
    }

    fn load(&self, profile: &str) -> ProfileData {
        let mut notes = Vec::new();
        let file = match self.repo.get(profile) {
            Ok(file) => file,
            Err(err) => {
                notes.push(format!("profiles.toml: {}", chain(err)));
                None
            }
        };
        let file_account = file.as_ref().map(|p| p.account.clone());
        let (account, unapproved_account) = match approved::load_account(profile) {
            Ok(Some(account)) => {
                if file_account.as_ref().is_some_and(|f| *f != account) {
                    notes.push(
                        "profiles.toml differs from the approved mailbox; the server uses the \
                         approved one. Save to align them."
                            .into(),
                    );
                }
                (Some(account), None)
            }
            Ok(None) => {
                if file_account.is_some() {
                    notes.push(
                        "the mailbox settings from profiles.toml are not approved: check them \
                         and save the mailbox to approve them"
                            .into(),
                    );
                }
                (None, file_account)
            }
            Err(err) => {
                notes.push(format!("approved mailbox: {}", chain(err)));
                (None, file_account)
            }
        };
        let mut credentials = Credentials::default();
        for kind in SecretKind::LOGIN {
            match self.store.get(profile, kind) {
                // Значение сразу освобождается (и затирается): TUI нужно только наличие.
                Ok(value) => credentials.set(kind, value.is_some()),
                Err(err) => {
                    credentials.error = Some(text(err));
                    break;
                }
            }
        }
        let dirs_note = file.as_ref().and_then(|data| dirs_note(profile, data));
        ProfileData {
            file,
            account,
            unapproved_account,
            notes,
            credentials,
            dirs_note,
            header_cache_approved: approved::load_header_cache(profile).ok(),
        }
    }

    fn save_mailbox(&self, profile: &str, data: &Profile) -> Result<Saved, String> {
        data.validate().map_err(chain)?;
        let saved = approved::save_account(profile, &data.account).map_err(chain)?;
        self.repo.save(profile, data).map_err(chain)?;
        Ok(saved)
    }

    fn set_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        value: &SecretText,
    ) -> Result<(), String> {
        self.store.set(profile, kind, value.as_str()).map_err(text)
    }

    fn remove_credentials(&self, profile: &str) -> Result<(), String> {
        self.store.delete_all(profile).map_err(text)
    }

    fn delete_profile(&self, profile: &str) -> Result<(), String> {
        self.repo
            .remove(profile, self.store.as_ref())
            .map(drop)
            .map_err(chain)
    }

    fn rename_profile(&self, old: &str, new: &str) -> Result<String, String> {
        if old == new {
            return Err("the name did not change".into());
        }
        mail_api::credentials::validate_profile_name(new)
            .map_err(|err| chain(anyhow::anyhow!(err)))?;
        let data = match self.repo.get(old).map_err(chain)? {
            Some(data) => data,
            None => return Err(format!("profile `{old}` is not in profiles.toml")),
        };
        if self.repo.get(new).map_err(chain)?.is_some() {
            return Err(format!("profile `{new}` already exists"));
        }
        if self.repo.get(old).map_err(chain)?.is_none() {
            unreachable!()
        }

        // 1. Настройки под новым именем (`profiles.toml` пока содержит оба).
        self.repo.save(new, &data).map_err(chain)?;

        // 2. Одобренные значения (политика, ящик, кэш, связки, отметки, права) —
        //    перезапись без одобрения: состав одобрен под старым именем.
        approved::copy_approvals(old, new).map_err(chain)?;

        // 3. Секреты: копия под новым именем; старые удаляет `repo.remove` на шаге 5.
        for kind in [
            SecretKind::AppPassword,
            SecretKind::OAuthRefreshToken,
            SecretKind::OAuthClientSecret,
            SecretKind::HeaderCacheKey,
            SecretKind::MessageIdKey,
        ] {
            if let Some(value) = self.store.get(old, kind).map_err(text)? {
                self.store.set(new, kind, &value).map_err(text)?;
            }
        }

        // 4. Файлы: журнал и кэш заголовков (если есть).
        let journal = self.repo.journal_path(old).map_err(chain)?;
        if journal.exists() {
            let target = self.repo.journal_path(new).map_err(chain)?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(text)?;
            }
            std::fs::rename(&journal, &target).map_err(text)?;
        }
        let cache = self.repo.cache_path(old).map_err(chain)?;
        if cache.exists() {
            let target = self.repo.cache_path(new).map_err(chain)?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(text)?;
            }
            std::fs::rename(&cache, &target).map_err(text)?;
        }

        // 5. Старый профиль: одобрения (уже пустые), секреты, файлы, запись в файле.
        self.repo.remove(old, self.store.as_ref()).map_err(chain)?;

        // 6. Регистрации в клиентах: та же команда, но с новым профилем. Записи,
        //    которые нельзя обновить без потерь, перечисляются в ответе.
        let clients = self.registrations();
        let mut updated = 0usize;
        let mut manual = Vec::new();
        for entry in &clients.entries {
            if entry.registration.serve.profile != old || !entry.registration.is_stdio_serve() {
                continue;
            }
            let mut renamed = entry.registration.clone();
            renamed.serve.profile = new.to_owned();
            match self.repair_registration(&renamed) {
                Ok(_) => updated += 1,
                Err(err) => manual.push(format!("`{}`: {err}", entry.registration.name)),
            }
        }
        let mut note = String::new();
        if updated > 0 {
            note.push_str(&format!("; {updated} registration(s) now run the new name"));
        }
        if !manual.is_empty() {
            note.push_str(&format!("; change by hand: {}", manual.join("; ")));
        }
        Ok(note)
    }

    fn save_group_policy(
        &self,
        profile: &str,
        group: &str,
        policy: &Policy,
    ) -> Result<(Saved, Saved), String> {
        crate::groups::validate_group_name(group).map_err(chain)?;
        // Правила — в группу (без отметок), отметки — на профиль: два одобрения.
        let rules = approved::save_group_policy(
            group,
            &Policy {
                marks: Vec::new(),
                ..policy.clone()
            },
        )
        .map_err(chain)?;
        let marks = approved::save_marks(profile, policy.marks.clone()).map_err(chain)?;
        Ok((rules, marks))
    }

    fn load_group(&self, profile: &str, group: &str) -> Result<Option<Policy>, String> {
        crate::groups::validate_group_name(group).map_err(chain)?;
        let rules = approved::load_group_policy(group).map_err(chain)?;
        let marks = approved::load_marks(profile).map_err(chain)?;
        Ok(rules.map(|mut policy| {
            policy.marks = marks;
            policy
        }))
    }

    fn groups(&self) -> Result<Vec<GroupTab>, String> {
        let registry = crate::groups::open_default().map_err(chain)?;
        let manifest = registry.list().map_err(chain)?;
        // Группы из связок всех профилей: ссылаются на правила в хранилище, даже если
        // записи в манифесте нет (например, `default` создан старой версией).
        let bindings_store = crate::agents::forget_store().map_err(chain)?;
        let mut referenced = std::collections::BTreeSet::new();
        for profile in self.repo.list().map_err(chain)?.into_keys() {
            for binding in
                crate::agents::load_bindings_with(&bindings_store, &profile).map_err(chain)?
            {
                for group in &binding.groups {
                    referenced.insert(group.clone());
                }
            }
        }
        let mut names: std::collections::BTreeSet<String> = manifest.keys().cloned().collect();
        names.extend(referenced.iter().cloned());
        Ok(names
            .into_iter()
            .map(|name| {
                let saved = approved::load_group_policy(&name).ok().flatten().is_some();
                GroupTab {
                    referenced: referenced.contains(&name),
                    name,
                    saved,
                }
            })
            .collect())
    }

    fn add_group(&self, name: &str) -> Result<(), String> {
        let registry = crate::groups::open_default().map_err(chain)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|span| span.as_secs())
            .unwrap_or(0);
        registry.add(name, now).map(|_| ()).map_err(chain)
    }

    fn delete_group(&self, name: &str) -> Result<(), String> {
        // Группу нельзя удалить, пока на неё ссылаются связки любого профиля.
        let repo = self.repo.clone();
        let profiles = repo.list().map_err(chain)?.into_keys();
        let bindings_store = crate::agents::forget_store().map_err(chain)?;
        for profile in profiles {
            for binding in
                crate::agents::load_bindings_with(&bindings_store, &profile).map_err(chain)?
            {
                if binding.groups.iter().any(|group| group == name) {
                    return Err(format!(
                        "the group `{name}` is used by the agent `{}` of profile `{profile}`; \
                         uncheck it first",
                        binding.agent
                    ));
                }
            }
        }
        let registry = crate::groups::open_default().map_err(chain)?;
        registry.forget(name).map_err(chain)?;
        let store = crate::groups::policy_store().map_err(chain)?;
        store.remove(name).map_err(text)
    }

    fn migrate_access(&self, profile: &str) -> Result<String, String> {
        let agents_store = crate::agents::forget_store().map_err(text)?;
        let policy_store =
            approval::policy::platform_policy_store(approved::BIN, approved::POLICY_KIND)
                .map_err(text)?;
        let group_store = crate::groups::policy_store().map_err(text)?;
        let marks_store = approved::marks_store().map_err(text)?;
        let registry = crate::groups::open_default().map_err(chain)?;
        let presence = mcp_kit::approval::platform_presence();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|span| span.as_secs())
            .unwrap_or(0);
        let stores = crate::migrate::Stores {
            agents_store: &agents_store,
            policy_store: &policy_store,
            group_store: &group_store,
            marks_store: &marks_store,
        };
        match crate::migrate::run(&stores, &registry, presence.as_deref(), profile, now)
            .map_err(chain)?
        {
            crate::migrate::Outcome::Done => Ok("access is up to date".into()),
            crate::migrate::Outcome::Nothing => Ok("nothing to migrate".into()),
            crate::migrate::Outcome::Migrated(saved) => Ok(match saved {
                Saved::AfterPrompt => {
                    "migrated: the group `default` holds the old rules, agents are bound to it"
                        .to_owned()
                }
                Saved::WithoutPrompt => {
                    "migrated: the group `default` holds the old rules".to_owned()
                }
            }),
        }
    }

    fn journal(&self, profile: &str, filter: &JournalFilter) -> Result<Vec<JournalEntry>, String> {
        let path = self.repo.journal_path(profile).map_err(chain)?;
        FileJournal::new(path).list(filter).map_err(text)
    }

    fn agents(&self, profile: &str) -> Result<Vec<AgentEntry>, String> {
        let registry = crate::agents::open_default().map_err(chain)?;
        let store = crate::agents::forget_store().map_err(chain)?;
        crate::agents::entries(&registry, &store, profile).map_err(chain)
    }

    fn save_agent_grants(
        &self,
        profile: &str,
        bindings: &[crate::agents::Binding],
    ) -> Result<Saved, String> {
        let saved = crate::agents::save_bindings(profile, bindings.to_vec()).map_err(chain)?;
        // Связанные группы попадают в манифест: они видны и переключаются на вкладке
        // Groups, даже если запись о них появилась раньше самой группы (`default`
        // прежних версий). Манифест — только имена, одобрения не нужно.
        let registry = crate::groups::open_default().map_err(chain)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|span| span.as_secs())
            .unwrap_or(0);
        for group in bindings.iter().flat_map(|binding| &binding.groups) {
            registry.add(group, now).map_err(chain)?;
        }
        Ok(saved)
    }

    fn forget_agent(&self, key: &str) -> Result<bool, String> {
        crate::agents::open_default()
            .and_then(|registry| registry.forget(key))
            .map_err(chain)
    }

    fn prune_journal(&self, profile: &str, before: i64) -> Result<usize, String> {
        let path = self.repo.journal_path(profile).map_err(chain)?;
        FileJournal::new(path).prune(before).map_err(text)
    }

    fn save_dirs(&self, profile: &str, dirs: &[PathBuf]) -> Result<(Vec<PathBuf>, bool), String> {
        let Some(mut data) = self.repo.get(profile).map_err(chain)? else {
            return Err("save the mailbox first".into());
        };
        data.allow_path = dirs.to_vec();
        data.validate().map_err(chain)?;
        // Та же служба (`mail-mcp.access`), что читает `serve` (`setup::resolve_dirs`).
        let saved = approval::save_access(approved::BIN, profile, &data.access(), |access| {
            data.allow_path = access.allow_path.clone();
            self.repo.save(profile, &data).map_err(chain)
        })?;
        Ok((saved.access.allow_path, saved.prompted))
    }

    fn save_retention(&self, profile: &str, days: u32) -> Result<(), String> {
        let Some(mut data) = self.repo.get(profile).map_err(chain)? else {
            return Err("save the mailbox first".into());
        };
        data.journal_retention_days = days;
        self.repo.save(profile, &data).map_err(chain)
    }

    fn save_log_level(&self, profile: &str, level: Option<&str>) -> Result<(), String> {
        let Some(mut data) = self.repo.get(profile).map_err(chain)? else {
            return Err("save the mailbox first".into());
        };
        data.log_level = level.map(str::to_owned);
        self.repo.save(profile, &data).map_err(chain)
    }

    fn save_header_cache(&self, profile: &str, enabled: bool) -> Result<(), String> {
        let Some(mut data) = self.repo.get(profile).map_err(chain)? else {
            return Err("save the mailbox first".into());
        };
        let path = self.repo.cache_path(profile).map_err(chain)?;
        if enabled {
            // Сначала одобрение: отказ ничего не меняет.
            approved::save_header_cache(profile, true).map_err(chain)?;
            crate::cache::load_or_create_key(self.store.as_ref(), profile, &path).map_err(chain)?;
        } else {
            // Сначала одобренное значение: работающие серверы перестают писать в кэш на
            // следующем вызове.
            approved::save_header_cache(profile, false).map_err(chain)?;
        }
        data.header_cache = enabled;
        self.repo.save(profile, &data).map_err(chain)?;
        if !enabled {
            crate::cache::forget(self.store.as_ref(), profile, &path).map_err(chain)?;
        }
        Ok(())
    }

    fn erase_header_cache(&self, profile: &str) -> Result<(), String> {
        let path = self.repo.cache_path(profile).map_err(chain)?;
        crate::cache::forget(self.store.as_ref(), profile, &path).map_err(chain)
    }

    fn registrations(&self) -> Clients {
        let cwd = std::env::current_dir().ok();
        let found = registrations::find(&ConfigPaths::discover(cwd.as_deref()), &IDENTITY);
        let exe = mcp_kit::exe::registration_path();
        let plan = |registration: &Registration| {
            let exe = exe.as_deref().map_err(text)?;
            let place = Place {
                exe,
                cwd: cwd.as_deref(),
            };
            repair::plan(registration, place).map(|spec| spec.display())
        };
        Clients {
            entries: found
                .registrations
                .into_iter()
                .map(|registration| ClientEntry {
                    repair: plan(&registration),
                    registration,
                })
                .collect(),
            problems: found.problems,
        }
    }

    fn repair_registration(&self, registration: &Registration) -> Result<String, String> {
        let exe = mcp_kit::exe::registration_path().map_err(text)?;
        let cwd = std::env::current_dir().ok();
        let codex_home = codex::default_codex_home().map_err(chain)?;
        let place = Place {
            exe: &exe,
            cwd: cwd.as_deref(),
        };
        repair::repair(&mut SystemRunner, &codex_home, registration, place)
    }

    async fn check_connection(
        &self,
        profile: &str,
        account: &AccountConfig,
    ) -> Result<CheckResult, String> {
        let store = self.imap(profile, account)?;
        let result = async {
            let report = store.check().await.map_err(text)?;
            let folders = store.folders().await.map_err(text)?;
            Ok(CheckResult {
                summary: format!(
                    "signed in to {}: {} folder(s)",
                    account.host, report.folders
                ),
                folders: folders
                    .into_iter()
                    .filter(|f| f.selectable)
                    .map(|f| f.name)
                    .collect(),
            })
        }
        .await;
        store.disconnect().await;
        result
    }

    async fn preview(
        &self,
        profile: &str,
        account: &AccountConfig,
        folder: &str,
        limit: usize,
        policy: &Policy,
    ) -> Result<PreviewData, String> {
        let store = self.imap(profile, account)?;
        let result = async {
            // Список папок нужен и для разделителя уровней, и чтобы `ImapStore` знал
            // серверное имя папки.
            let folders = store.folders().await.map_err(text)?;
            let Some(found) = folders
                .iter()
                .find(|f| preview::same_folder(&f.name, folder))
            else {
                return Err(format!("folder `{folder}` not found in the mailbox"));
            };
            let name = found.name.clone();
            let delimiter = preview::delimiter_for(&folders, &name);
            let uids = store
                .uids(&name, &ServerSearch::default())
                .await
                .map_err(text)?;
            let last = &uids.uids[uids.uids.len().saturating_sub(limit)..];
            // Заголовки (`BODY.PEEK[HEADER...]`); текст — только если он нужен правилу.
            let headers = store
                .headers(&name, uids.uid_validity, last)
                .await
                .map_err(text)?;
            let mut messages = Vec::with_capacity(headers.len());
            for headers in headers.into_iter().rev() {
                let mut message = PreviewMessage {
                    sender_verified: account_sender_verified(&headers.fields, account),
                    headers,
                    text: None,
                };
                if message.needs_text(policy, delimiter.as_deref()) {
                    // `BODY.PEEK[]`: письмо не помечается прочитанным; в памяти остаются
                    // только слова текста.
                    message.text = store
                        .raw_message(&message.headers.id, DEFAULT_MAX_MESSAGE_BYTES)
                        .await
                        .map_err(text)?
                        .map(|raw| MessageText::from_message(&raw.bytes, raw.truncated));
                }
                messages.push(message);
            }
            Ok(PreviewData {
                folder: name,
                delimiter,
                messages,
            })
        }
        .await;
        store.disconnect().await;
        result
    }

    async fn thread_messages(
        &self,
        profile: &str,
        account: &AccountConfig,
        original: &MessageHeaders,
    ) -> Result<Vec<MessageHeaders>, String> {
        let store = self.imap(profile, account)?;
        let result = async {
            let folders = store.folders().await.map_err(text)?;
            let special = |name: &str| {
                folders.iter().find(|f| {
                    f.selectable
                        && f.special_use
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(name))
                })
            };
            let mut names: Vec<String> = vec![original.id.folder.clone()];
            for folder in [special("\\Sent"), special("\\All")].into_iter().flatten() {
                if !names.iter().any(|n| preview::same_folder(n, &folder.name)) {
                    names.push(folder.name.clone());
                }
            }
            let searches = thread_searches(original);
            let mut found = Vec::new();
            for folder in &names {
                let mut uid_validity = None;
                let mut uids = BTreeSet::new();
                for search in &searches {
                    let result = store.uids(folder, search).await.map_err(text)?;
                    // UIDVALIDITY сменился между запросами — только первый набор.
                    if *uid_validity.get_or_insert(result.uid_validity) == result.uid_validity {
                        uids.extend(result.uids);
                    }
                }
                let Some(uid_validity) = uid_validity else {
                    continue;
                };
                let uids: Vec<u32> = uids.into_iter().rev().take(MAX_THREAD_SCAN).collect();
                // Только заголовки (`BODY.PEEK[HEADER...]`).
                for chunk in uids.chunks(50) {
                    found.extend(
                        store
                            .headers(folder, uid_validity, chunk)
                            .await
                            .map_err(text)?,
                    );
                }
            }
            Ok(found)
        }
        .await;
        store.disconnect().await;
        result
    }
}
