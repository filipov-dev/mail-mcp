//! Состояние TUI и разбор клавиш. Без терминала, хранилища и сети: проверяется тестами.

use std::path::PathBuf;

use mail_api::account::{AccountConfig, AuthMethod};
use mail_api::credentials::{SecretKind, validate_profile_name};
use mail_api::message::MessageHeaders;
use mail_mcp_core::journal::JournalFilter;
use mail_mcp_core::policy::{Policy, Rule};
use mcp_kit::registrations::{self, Registration};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::agents::AgentsView;
use super::backend::{ClientEntry, Clients, ProfileData};
use super::input::{InputOutcome, SecretText, TextInput};
use super::journal::JournalView;
use super::mailbox::{MailboxForm, Row};
use super::marks::{self, MarkConfirm};
use super::preview::{self, DEFAULT_FOLDER, Preview, PreviewData};
use super::rules::{self, PolicyEditor, TextTarget, View};
use super::transfer::{self, ImportView};
use crate::approved::Saved;
use crate::cli::serve::check_log_filter;
use crate::profiles::{MAX_JOURNAL_RETENTION_DAYS, Profile};

/// Вкладки правой панели.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Mailbox,
    Groups,
    Agents,
    Journal,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Self::Mailbox, Self::Groups, Self::Agents, Self::Journal];

    pub fn title(self) -> &'static str {
        match self {
            Self::Mailbox => "Mailbox",
            Self::Groups => "Groups",
            Self::Journal => "Journal",
            Self::Agents => "Agents",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }
}

/// Какая панель принимает клавиши.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Profiles,
    Details,
}

/// Профиль в списке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileItem {
    pub name: String,
    /// Есть в `profiles.toml`. Новый профиль появляется там после сохранения ящика.
    pub saved: bool,
}

/// Выбранный профиль: настройки и черновики.
#[derive(Debug, Clone)]
pub struct Detail {
    pub name: String,
    pub file: Option<Profile>,
    pub notes: Vec<String>,
    pub mailbox: MailboxForm,
    pub policy: PolicyEditor,
    pub journal: JournalView,
    /// Агенты профиля: кто подключался и кому выданы права.
    pub agents: AgentsView,
    /// Папки ящика после проверки подключения.
    pub folders: Option<Vec<String>>,
    /// Предпросмотр политики (последние письма папки); решения считаются по черновику
    /// при каждой отрисовке.
    pub preview: Option<Preview>,
    /// Папка предпросмотра.
    pub preview_folder: String,
    /// Одобрен ли кэш заголовков; `None` — одобрение не читается.
    pub header_cache_approved: Option<bool>,
}

impl Detail {
    pub fn new(name: &str, data: ProfileData) -> Self {
        let mut mailbox = match (data.account, data.unapproved_account) {
            (None, Some(file)) => MailboxForm::unapproved(file, data.credentials),
            (approved, _) => MailboxForm::new(approved, data.credentials),
        };
        if let Some(file) = &data.file {
            mailbox.dirs = file.allow_path.clone();
            mailbox.saved_dirs = file.allow_path.clone();
        }
        mailbox.dirs_note = data.dirs_note;
        Self {
            name: name.to_owned(),
            mailbox,
            // Правила группы загружаются при входе на вкладку Groups (tab_on_enter).
            policy: PolicyEditor::new(Policy::default(), None),
            file: data.file,
            notes: data.notes,
            journal: JournalView::default(),
            agents: AgentsView::default(),
            folders: None,
            preview: None,
            preview_folder: DEFAULT_FOLDER.to_owned(),
            header_cache_approved: data.header_cache_approved,
        }
    }

    pub fn is_dirty(&self) -> bool {
        (self.mailbox.is_edited() && self.file.is_some())
            || self.mailbox.dirs_dirty()
            || self.policy.is_dirty()
    }

    pub fn retention_days(&self) -> Option<u32> {
        self.file.as_ref().map(|p| p.journal_retention_days)
    }

    /// Уровень логов профиля; `None` — по умолчанию.
    pub fn log_level(&self) -> Option<&str> {
        self.file.as_ref().and_then(|p| p.log_level.as_deref())
    }

    /// Работает ли кэш заголовков писем профиля: включён в `profiles.toml` и одобрен.
    pub fn header_cache(&self) -> Option<bool> {
        self.file
            .as_ref()
            .map(|p| p.header_cache && self.header_cache_approved == Some(true))
    }

    /// Кэш включён в `profiles.toml`, но не одобрен (или одобрение не читается): сервер его
    /// не использует.
    pub fn header_cache_unapproved(&self) -> bool {
        self.file.as_ref().is_some_and(|p| p.header_cache)
            && self.header_cache_approved != Some(true)
    }
}

/// Что вводится в строке ввода. `Copy` нет: часть вариантов несёт данные.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputPurpose {
    NewProfile,
    Mailbox(Row),
    Secret(SecretKind),
    Rule(TextTarget),
    JournalTool,
    JournalSender,
    Retention,
    PreviewFolder,
    /// Каталог для вложений: `None` — новый.
    Dir(Option<usize>),
    LogLevel,
    /// Файл для экспорта правил.
    ExportRules,
    /// Файл для импорта правил.
    ImportRules,
    /// Имя новой группы правил.
    NewGroup,
    /// Новое имя профиля (`old` переименовывается).
    RenameProfile {
        old: String,
    },
}

/// Действие после подтверждения.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmAction {
    DeleteProfile(String),
    RemoveCredentials(String),
    Rules(rules::Confirm),
    /// Ручные отметки писем.
    Marks(MarkConfirm),
    PruneJournal {
        profile: String,
        days: u32,
    },
    EraseHeaderCache(String),
    RepairRegistration(Box<Registration>),
    /// Удалить группу правил (если на неё не ссылаются связки).
    DeleteGroup(String),
    /// Перейти к профилю с этим номером, отбросив черновики.
    DiscardAndSelect(usize),
    DiscardAndQuit,
}

/// Окно поверх экрана или строка ввода.
#[derive(Debug, Clone, PartialEq)]
pub enum Prompt {
    Input {
        purpose: InputPurpose,
        input: TextInput,
    },
    Confirm {
        lines: Vec<String>,
        action: ConfirmAction,
    },
    PickFolder {
        rule: usize,
        condition: usize,
        selected: usize,
    },
    /// Предпросмотр политики поверх вкладки Rules.
    Preview,
    /// Список ручных отметок черновика.
    Marks { selected: usize },
    /// Импорт правил: разница с текущими правилами.
    Import(Box<ImportView>),
    /// Вход через браузер: ждём возврата (клавиши разбирает цикл событий).
    OAuth {
        url: String,
        redirect_uri: String,
        opened: bool,
    },
}

/// Что сделать после клавиши. Выполняет [`super::execute`].
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    None,
    Quit,
    Reload,
    LoadProfile(String),
    DeleteProfile(String),
    SaveMailbox {
        profile: String,
        data: Profile,
    },
    SetSecret {
        profile: String,
        kind: SecretKind,
        value: SecretText,
    },
    RemoveCredentials(String),
    SignIn {
        profile: String,
        account: AccountConfig,
    },
    CheckConnection {
        profile: String,
        account: AccountConfig,
    },
    /// Сохраняет правила группы (режим и правила — в группу, отметки — на профиль);
    /// каждое расширение — после одобрения владельца.
    SaveGroupPolicy {
        profile: String,
        group: String,
        policy: Policy,
    },
    /// Миграция доступа 0.4 → 0.5, затем группы и агенты перечитываются.
    MigrateAccess {
        profile: String,
    },
    /// Добавить группу в манифест; правила сохранит редактор.
    AddGroup {
        name: String,
    },
    /// Удалить пустую от связок группу.
    DeleteGroup {
        name: String,
    },
    LoadJournal {
        profile: String,
        filter: JournalFilter,
    },
    /// Выдать или отозвать доступ: связки агентов с группами; расширение — после
    /// одобрения владельца.
    SaveAgents {
        profile: String,
        bindings: Vec<crate::agents::Binding>,
    },
    /// Удалить запись агента из `agents.toml` (права это не трогает).
    ForgetAgent {
        profile: String,
        key: String,
    },
    /// Переименовать профиль: одобренные значения, секреты, журнал, кэш и регистрации
    /// переносятся на новое имя.
    RenameProfile {
        old: String,
        new: String,
    },
    SaveRetention {
        profile: String,
        days: u32,
    },
    PruneJournal {
        profile: String,
        days: u32,
    },
    /// Включить или выключить кэш заголовков писем (`profiles.toml`).
    SaveHeaderCache {
        profile: String,
        enabled: bool,
    },
    /// Стереть кэш заголовков писем профиля.
    EraseHeaderCache(String),
    /// Каталоги для вложений: одобрение (macOS), затем `profiles.toml`.
    SaveDirs {
        profile: String,
        dirs: Vec<PathBuf>,
    },
    /// Уровень логов в `profiles.toml`; `None` — по умолчанию.
    SaveLogLevel {
        profile: String,
        level: Option<String>,
    },
    /// Записать в MCP-клиент регистрацию без удалённых параметров.
    RepairRegistration(Box<Registration>),
    /// Заголовки последних писем папки для предпросмотра (и тексты писем, которые нужны
    /// правилам с условием на текст из `policy` — черновика на момент загрузки).
    Preview {
        profile: String,
        account: AccountConfig,
        folder: String,
        policy: Policy,
    },
    /// Заголовки писем цепочки для ручной отметки.
    MarkThread {
        profile: String,
        account: AccountConfig,
        message: Box<MessageHeaders>,
    },
    /// Записать сохранённые правила в новый файл.
    ExportRules {
        path: PathBuf,
        rules: Vec<Rule>,
        /// В черновике есть несохранённые изменения (они не экспортируются).
        unsaved: bool,
    },
    /// Прочитать файл правил для импорта.
    ImportRules {
        profile: String,
        path: PathBuf,
    },
}

/// Текст строки состояния, пока команда выполняется.
pub fn busy_message(command: &Command) -> String {
    match command {
        Command::SaveMailbox { .. } => {
            "saving the mailbox… (approve with Touch ID or your password)".into()
        }
        Command::SaveGroupPolicy { .. } => {
            "saving the rules… (wider access asks for Touch ID or your password)".into()
        }
        Command::MigrateAccess { .. } => "loading…".into(),
        Command::Reload | Command::LoadProfile(_) | Command::LoadJournal { .. } => {
            "loading…".into()
        }
        Command::AddGroup { .. } | Command::DeleteGroup { .. } => "saving…".into(),
        Command::SetSecret { kind, .. } => format!("saving the {}…", kind.description()),
        Command::CheckConnection { .. } => "connecting to the IMAP server…".into(),
        Command::SignIn { .. } => "starting the browser sign-in…".into(),
        Command::DeleteProfile(_) => "deleting…".into(),
        Command::RemoveCredentials(_) => "removing credentials…".into(),
        Command::PruneJournal { .. } => "pruning the journal…".into(),
        Command::SaveAgents { .. } => {
            "saving agent access… (new agents ask for Touch ID or your password)".into()
        }
        Command::ForgetAgent { .. } => "removing the agent…".into(),
        Command::RenameProfile { .. } => "renaming the profile…".into(),
        Command::SaveHeaderCache { .. } => "saving…".into(),
        Command::EraseHeaderCache(_) => "erasing the header cache…".into(),
        Command::SaveRetention { .. } | Command::SaveLogLevel { .. } => "saving…".into(),
        Command::RepairRegistration(_) => "registering again…".into(),
        Command::SaveDirs { .. } => {
            "saving the directories… (new ones ask for Touch ID or your password)".into()
        }
        Command::Preview { folder, .. } => {
            format!("loading the latest message headers of `{folder}`…")
        }
        Command::MarkThread { .. } => "looking for the messages of the thread…".into(),
        Command::ExportRules { .. } => "exporting the rules…".into(),
        Command::ImportRules { .. } => "reading the rules file…".into(),
        Command::None | Command::Quit => String::new(),
    }
}

/// Сообщение о сохранении с одобрением.
pub fn saved_message(what: &str, saved: Saved) -> String {
    match saved {
        Saved::WithoutPrompt => format!("{what} saved"),
        Saved::AfterPrompt => format!("{what} saved and approved"),
    }
}

/// Одна группа в полосе вкладки Groups и в галочках агентов.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTab {
    pub name: String,
    /// Правила группы сохранены в системном хранилище.
    pub saved: bool,
    /// На группу ссылается связка какого-то агента: удалить её нельзя, пока ссылка есть.
    pub referenced: bool,
}

/// Состояние списка групп на вкладке Groups. Список — манифест (`groups.toml`) плюс все
/// группы, на которые ссылаются связки (например, `default` из прежних версий): видно всё,
/// что существует.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupsUI {
    /// `None` — ещё не загружено.
    pub names: Option<Result<Vec<GroupTab>, String>>,
    pub selected: usize,
}

impl GroupsUI {
    pub fn set_names(&mut self, names: Result<Vec<GroupTab>, String>) {
        self.names = Some(names);
        self.selected = self.selected.min(self.len().saturating_sub(1));
    }

    pub fn len(&self) -> usize {
        match &self.names {
            Some(Ok(names)) => names.len(),
            _ => 0,
        }
    }

    pub fn move_selection(&mut self, delta: isize) {
        self.selected = self.selected.saturating_add_signed(delta);
        self.selected = self.selected.min(self.len().saturating_sub(1));
    }

    /// Выбранная группа; без групп — группа по умолчанию.
    pub fn selected_name(&self) -> Option<String> {
        match &self.names {
            Some(Ok(names)) => names.get(self.selected).map(|tab| tab.name.clone()),
            _ => None,
        }
    }

    /// Имена всех известных групп: для галочек агента.
    pub fn all_names(&self) -> Vec<String> {
        match &self.names {
            Some(Ok(names)) => names.iter().map(|tab| tab.name.clone()).collect(),
            _ => Vec::new(),
        }
    }
}

/// Состояние TUI.
#[derive(Debug)]
pub struct App {
    pub profiles: Vec<ProfileItem>,
    /// Группы правил: имена из манифеста с признаком «правила сохранены».
    pub groups: GroupsUI,
    pub load_error: Option<String>,
    pub selected: usize,
    pub tab: Tab,
    pub focus: Focus,
    pub detail: Option<Detail>,
    pub clients: Clients,
    pub client_selected: usize,
    /// Чем кончилось исправление регистрации. На вкладке, а не в строке состояния: текст
    /// длинный.
    pub client_message: Option<String>,
    pub prompt: Option<Prompt>,
    pub status: String,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            profiles: Vec::new(),
            groups: GroupsUI::default(),
            load_error: None,
            selected: 0,
            tab: Tab::Mailbox,
            focus: Focus::Profiles,
            detail: None,
            clients: Clients::default(),
            client_selected: 0,
            client_message: None,
            prompt: None,
            status: "↑↓ profile · → open · n new profile · q quit".into(),
        }
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }

    pub fn current_name(&self) -> Option<&str> {
        self.profiles.get(self.selected).map(|p| p.name.as_str())
    }

    /// Новый список профилей. Несохранённые новые профили остаются в списке; выбор
    /// сохраняется по имени (или `prefer`, если он задан). Возвращает профиль для загрузки.
    pub fn set_profiles(
        &mut self,
        names: Result<Vec<String>, String>,
        prefer: Option<&str>,
    ) -> Option<String> {
        let current = prefer
            .map(str::to_owned)
            .or_else(|| self.current_name().map(str::to_owned));
        let mut items: Vec<ProfileItem> = Vec::new();
        match names {
            Ok(names) => {
                self.load_error = None;
                items.extend(
                    names
                        .into_iter()
                        .map(|name| ProfileItem { name, saved: true }),
                );
            }
            Err(err) => self.load_error = Some(err),
        }
        for old in &self.profiles {
            if !old.saved && !items.iter().any(|i| i.name == old.name) {
                items.push(old.clone());
            }
        }
        if let Some(name) = &current
            && !items.iter().any(|i| &i.name == name)
            && prefer == Some(name.as_str())
            && validate_profile_name(name).is_ok()
        {
            items.push(ProfileItem {
                name: name.clone(),
                saved: false,
            });
        }
        self.profiles = items;
        self.selected = current
            .and_then(|name| self.profiles.iter().position(|p| p.name == name))
            .unwrap_or(0)
            .min(self.profiles.len().saturating_sub(1));
        let name = self.current_name().map(str::to_owned);
        if name.is_none() {
            self.detail = None;
        }
        name
    }

    /// Данные выбранного профиля загружены.
    pub fn set_detail(&mut self, name: &str, data: ProfileData) {
        if self.current_name() != Some(name) {
            return;
        }
        let journal = self
            .detail
            .take()
            .filter(|d| d.name == name)
            .map(|d| d.journal);
        let mut detail = Detail::new(name, data);
        if let Some(journal) = journal {
            detail.journal.tool = journal.tool;
            detail.journal.sender = journal.sender;
        }
        self.detail = Some(detail);
    }

    fn detail_mut(&mut self, name: &str) -> Option<&mut Detail> {
        self.detail.as_mut().filter(|d| d.name == name)
    }

    pub fn is_dirty(&self) -> bool {
        self.detail.as_ref().is_some_and(Detail::is_dirty)
    }

    /// Ящик сохранён: черновик становится сохранённым, профиль — есть в файле.
    pub fn mailbox_saved(&mut self, name: &str, data: Profile) {
        if let Some(item) = self.profiles.iter_mut().find(|p| p.name == name) {
            item.saved = true;
        }
        if let Some(detail) = self.detail_mut(name) {
            detail.mailbox.saved = Some(data.account.clone());
            detail.mailbox.unapproved = None;
            detail.file = Some(data);
            detail.notes.retain(|n| !n.contains("mailbox"));
        }
    }

    pub fn secret_saved(&mut self, name: &str, kind: SecretKind) {
        if let Some(detail) = self.detail_mut(name) {
            detail.mailbox.credentials.set(kind, true);
        }
    }

    pub fn credentials_removed(&mut self, name: &str) {
        if let Some(detail) = self.detail_mut(name) {
            detail.mailbox.credentials = Default::default();
        }
    }

    pub fn policy_saved(&mut self, name: &str) {
        if let Some(detail) = self.detail_mut(name) {
            detail.policy.mark_saved();
        }
    }

    /// Каталоги сохранены (пути — после разрешения ссылок, как их одобрил mcp-kit).
    pub fn dirs_saved(&mut self, name: &str, dirs: Vec<PathBuf>) {
        if let Some(detail) = self.detail_mut(name) {
            if let Some(file) = detail.file.as_mut() {
                file.allow_path = dirs.clone();
            }
            detail.mailbox.dirs = dirs.clone();
            detail.mailbox.saved_dirs = dirs;
            detail.mailbox.dirs_note = None;
        }
    }

    pub fn log_level_saved(&mut self, name: &str, level: Option<String>) {
        if let Some(file) = self.detail_mut(name).and_then(|d| d.file.as_mut()) {
            file.log_level = level;
        }
    }

    /// Записи для вкладки Clients: этого профиля и те, чьего профиля нет в списке (иначе их
    /// не исправить ни на одном экране).
    pub fn client_entries(&self) -> Vec<&ClientEntry> {
        let current = self.current_name();
        self.clients
            .entries
            .iter()
            .filter(|entry| {
                let profile = entry.registration.serve.profile.as_str();
                Some(profile) == current || !self.profiles.iter().any(|p| p.name == profile)
            })
            .collect()
    }

    pub fn retention_saved(&mut self, name: &str, days: u32) {
        if let Some(file) = self.detail_mut(name).and_then(|d| d.file.as_mut()) {
            file.journal_retention_days = days;
        }
    }

    pub fn header_cache_saved(&mut self, name: &str, enabled: bool) {
        if let Some(detail) = self.detail_mut(name) {
            detail.header_cache_approved = Some(enabled);
            if let Some(file) = detail.file.as_mut() {
                file.header_cache = enabled;
            }
        }
    }

    pub fn set_check(&mut self, name: &str, result: Result<(String, Vec<String>), String>) {
        if let Some(detail) = self.detail_mut(name) {
            match result {
                Ok((summary, folders)) => {
                    detail.mailbox.check = Some(Ok(summary));
                    detail.folders = Some(folders);
                }
                Err(err) => detail.mailbox.check = Some(Err(err)),
            }
        }
    }

    pub fn set_journal(
        &mut self,
        name: &str,
        entries: Result<Vec<mail_mcp_core::journal::JournalEntry>, String>,
    ) {
        if let Some(detail) = self.detail_mut(name) {
            detail.journal.set_entries(entries);
        }
    }

    pub fn set_agents(
        &mut self,
        name: &str,
        entries: Result<Vec<crate::agents::AgentEntry>, String>,
    ) {
        if let Some(detail) = self.detail_mut(name) {
            detail.agents.set_entries(entries);
        }
    }

    pub fn set_groups(&mut self, names: Result<Vec<GroupTab>, String>) {
        self.groups.set_names(names);
    }

    /// Черновик правил выбранной группы загружен (правила группы + отметки профиля).
    pub fn set_group_editor(&mut self, name: &str, policy: Result<Option<Policy>, String>) {
        if self.current_name() != Some(name) {
            return;
        }
        let Some(detail) = self.detail.as_mut() else {
            return;
        };
        match policy {
            Ok(policy) => {
                detail.policy = PolicyEditor::new(policy.unwrap_or_default(), None);
            }
            Err(err) => {
                detail.policy = PolicyEditor::new(Policy::default(), Some(err));
            }
        }
    }

    /// Профиль переименован: список и загруженный профиль переходят на новое имя.
    pub fn profile_renamed(&mut self, old: &str, new: &str) {
        let new = new.to_owned();
        for item in &mut self.profiles {
            if item.name == old {
                item.name = new.clone();
            }
        }
        if let Some(detail) = &mut self.detail
            && detail.name == old
        {
            detail.name = new;
        }
    }

    /// Профиль удалён.
    pub fn profile_deleted(&mut self, name: &str) -> Option<String> {
        self.profiles.retain(|p| p.name != name);
        if self.detail.as_ref().is_some_and(|d| d.name == name) {
            self.detail = None;
        }
        self.selected = self.selected.min(self.profiles.len().saturating_sub(1));
        self.focus = Focus::Profiles;
        self.current_name().map(str::to_owned)
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Command {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Command::Quit;
        }
        if self.prompt.is_some() {
            return self.handle_prompt(key);
        }
        match key.code {
            KeyCode::Char('q') => return self.quit(),
            KeyCode::Tab => return self.switch_tab((self.tab.index() + 1) % Tab::ALL.len()),
            KeyCode::BackTab => {
                return self.switch_tab((self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len());
            }
            KeyCode::Char(c @ '1'..='4') => return self.switch_tab(usize::from(c as u8 - b'1')),
            KeyCode::F(5) => return Command::Reload,
            _ => {}
        }
        match self.focus {
            Focus::Profiles => self.profiles_key(key),
            Focus::Details => self.details_key(key),
        }
    }

    fn quit(&mut self) -> Command {
        if self.is_dirty() {
            self.confirm(
                vec!["Quit and discard unsaved changes? (y/n)".into()],
                ConfirmAction::DiscardAndQuit,
            );
            return Command::None;
        }
        Command::Quit
    }

    fn switch_tab(&mut self, index: usize) -> Command {
        self.tab = Tab::ALL[index.min(Tab::ALL.len() - 1)];
        self.tab_on_enter()
    }

    /// Журнал, группы и агенты перечитываются при каждом открытии вкладки; перед ними
    /// выполняется миграция доступа.
    fn tab_on_enter(&self) -> Command {
        match (&self.detail, self.tab) {
            (Some(detail), Tab::Journal) => Command::LoadJournal {
                profile: detail.name.clone(),
                filter: detail.journal.filter(),
            },
            (Some(detail), Tab::Groups) | (Some(detail), Tab::Agents) => Command::MigrateAccess {
                profile: detail.name.clone(),
            },
            _ => Command::None,
        }
    }

    fn confirm(&mut self, lines: Vec<String>, action: ConfirmAction) {
        self.prompt = Some(Prompt::Confirm { lines, action });
    }

    fn input(&mut self, purpose: InputPurpose, input: TextInput) {
        self.prompt = Some(Prompt::Input { purpose, input });
    }

    fn profiles_key(&mut self, key: KeyEvent) -> Command {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.select(self.selected.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.select(self.selected + 1),
            KeyCode::Right | KeyCode::Enter if self.detail.is_some() => {
                self.focus = Focus::Details;
                self.tab_on_enter()
            }
            KeyCode::Char('n') => {
                self.input(
                    InputPurpose::NewProfile,
                    TextInput::new("new profile name", ""),
                );
                Command::None
            }
            KeyCode::Char('R') => {
                let Some(name) = self.current_name().map(str::to_owned) else {
                    return Command::None;
                };
                if self.is_dirty() {
                    self.set_status("save or discard the changes of the current profile first");
                    return Command::None;
                }
                self.input(
                    InputPurpose::RenameProfile { old: name },
                    TextInput::new("new profile name", ""),
                );
                Command::None
            }
            KeyCode::Char('D') | KeyCode::Delete => {
                if let Some(name) = self.current_name().map(str::to_owned) {
                    self.confirm(
                        vec![
                            format!("Delete profile `{name}`?"),
                            "Its approvals (mailbox, rules, directories, header cache), all its"
                                .into(),
                            "secrets and the header cache are deleted too. The journal is kept."
                                .into(),
                            "(y/n)".into(),
                        ],
                        ConfirmAction::DeleteProfile(name),
                    );
                }
                Command::None
            }
            KeyCode::Esc => self.quit(),
            _ => Command::None,
        }
    }

    /// Переход к профилю; черновики текущего — только после подтверждения.
    fn select(&mut self, index: usize) -> Command {
        let index = index.min(self.profiles.len().saturating_sub(1));
        if index == self.selected {
            return Command::None;
        }
        if self.is_dirty() {
            let name = self.current_name().unwrap_or_default().to_owned();
            self.confirm(
                vec![format!("Discard unsaved changes of `{name}`? (y/n)")],
                ConfirmAction::DiscardAndSelect(index),
            );
            return Command::None;
        }
        self.selected = index;
        self.detail = None;
        self.current_name()
            .map_or(Command::None, |name| Command::LoadProfile(name.to_owned()))
    }

    fn details_key(&mut self, key: KeyEvent) -> Command {
        let Some(detail) = self.detail.as_ref() else {
            self.focus = Focus::Profiles;
            return Command::None;
        };
        // Esc и ← идут к профилям только с верхнего уровня вкладки: у правил — список,
        // у агентов — закрытые галочки групп.
        let at_top = !(self.tab == Tab::Groups && !matches!(detail.policy.view, View::List { .. }))
            && !(self.tab == Tab::Agents && detail.agents.groups.is_some());
        if at_top && matches!(key.code, KeyCode::Esc | KeyCode::Left) {
            self.focus = Focus::Profiles;
            return Command::None;
        }
        match self.tab {
            Tab::Mailbox => self.mailbox_key(key),
            Tab::Groups => self.groups_key(key),
            Tab::Agents => self.agents_key(key),
            Tab::Journal => self.journal_key(key),
        }
    }

    /// Вкладка Agents: `Enter` или `Space` открывает галочки групп выбранного агента,
    /// `x` удаляет запись из списка, `g` перечитывает.
    fn agents_key(&mut self, key: KeyEvent) -> Command {
        let Some(detail) = self.detail.as_ref() else {
            return Command::None;
        };
        let checklist_open = detail.agents.groups.is_some();
        match key.code {
            KeyCode::Char('g') => return self.tab_on_enter(),
            KeyCode::Char('x') | KeyCode::Delete if !checklist_open => {
                let Some(entry) = self
                    .detail
                    .as_ref()
                    .and_then(|detail| detail.agents.selected_entry().cloned())
                else {
                    return Command::None;
                };
                return Command::ForgetAgent {
                    profile: detail.name.clone(),
                    key: entry.key,
                };
            }
            _ => {}
        }
        if checklist_open {
            return self.checklist_key(key);
        }
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.agents_move(-1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.agents_move(1);
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                self.open_checklist();
            }
            // Ремонт следующей проблемной регистрации этого профиля (или сироты).
            KeyCode::Char('f') => {
                let profile = detail.name.clone();
                let problematic: Vec<_> = self
                    .client_entries()
                    .into_iter()
                    .filter(|entry| {
                        entry.registration.serve.profile == profile
                            || !self
                                .profiles
                                .iter()
                                .any(|p| p.name == entry.registration.serve.profile)
                    })
                    .filter(|entry| !registrations::check(&entry.registration).is_empty())
                    .cloned()
                    .collect();
                if problematic.is_empty() {
                    self.set_status("no registrations to repair");
                    return Command::None;
                }
                let entry = &problematic[self.client_selected % problematic.len()];
                self.client_selected = self.client_selected.wrapping_add(1);
                let entry = entry.clone();
                self.repair_client(Some(entry));
            }
            _ => {}
        }
        Command::None
    }

    /// Галочки групп открытого агента: `↑↓` двигает курсор, `Space` отмечает, `s`
    /// сохраняет (расширение — одобрение владельца), `Esc` закрывает без сохранения.
    fn checklist_key(&mut self, key: KeyEvent) -> Command {
        // Что сделать после клавиши и что написать в строке состояния.
        enum ChecklistAction {
            Navigate,
            Toggle(&'static str),
            Save,
            Discard,
        }
        let action = {
            let Some(detail) = self.detail.as_mut() else {
                return Command::None;
            };
            let Some(checklist) = detail.agents.groups.as_mut() else {
                return Command::None;
            };
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    checklist.move_cursor(-1);
                    ChecklistAction::Navigate
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    checklist.move_cursor(1);
                    ChecklistAction::Navigate
                }
                KeyCode::Char(' ') => {
                    checklist.toggle();
                    if checklist.any_checked() {
                        ChecklistAction::Toggle(
                            "s to save (Touch ID or your password asks only when access grows)",
                        )
                    } else {
                        ChecklistAction::Toggle(
                            "s to revoke all groups of this agent (no approval needed)",
                        )
                    }
                }
                KeyCode::Char('s') | KeyCode::Enter => ChecklistAction::Save,
                KeyCode::Esc => ChecklistAction::Discard,
                _ => ChecklistAction::Navigate,
            }
        };
        match action {
            ChecklistAction::Navigate => {}
            ChecklistAction::Toggle(status) => self.set_status(status),
            ChecklistAction::Save => return self.save_checklist(),
            ChecklistAction::Discard => {
                if let Some(detail) = self.detail.as_mut() {
                    detail.agents.groups = None;
                }
                self.set_status("changes discarded");
            }
        }
        Command::None
    }

    /// Открывает галочки групп выбранного агента: все известные группы, отмечены те,
    /// что в его связке.
    fn open_checklist(&mut self) -> Command {
        let names = self.groups.all_names();
        if names.is_empty() {
            self.set_status("no groups yet: create one on the Groups tab (n)");
            return Command::None;
        }
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        detail.agents.open_groups(&names);
        Command::None
    }

    /// Связки: выбранный агент — по галочкам, остальные — как были.
    fn save_checklist(&mut self) -> Command {
        let Some(profile) = self.require_saved() else {
            return Command::None;
        };
        let Some(detail) = self.detail.as_ref() else {
            return Command::None;
        };
        let Some(checklist) = &detail.agents.groups else {
            return Command::None;
        };
        let selected = checklist.agent.clone();
        let mut bindings: Vec<crate::agents::Binding> = detail
            .agents
            .entries
            .iter()
            .flatten()
            .flat_map(|entries| entries.iter())
            .map(|entry| crate::agents::Binding {
                agent: entry.key.clone(),
                groups: entry.groups.clone(),
            })
            .filter(|binding| !binding.groups.is_empty())
            .collect();
        bindings.retain(|binding| binding.agent != selected);
        let groups = checklist.checked_names();
        if !groups.is_empty() {
            bindings.push(crate::agents::Binding {
                agent: selected,
                groups,
            });
        }
        // Черновик закроет `set_agents` после сохранения; при отказе владельца галочки
        // открываются заново.
        if let Some(detail) = self.detail.as_mut() {
            detail.agents.groups = None;
        }
        Command::SaveAgents { profile, bindings }
    }

    fn agents_move(&mut self, delta: isize) -> Command {
        if let Some(detail) = self.detail.as_mut() {
            detail.agents.move_selection(delta);
        }
        Command::None
    }

    fn repair_client(&mut self, entry: Option<ClientEntry>) {
        let Some(ClientEntry {
            registration,
            repair,
        }) = entry
        else {
            return;
        };
        if registrations::check(&registration).is_empty() {
            self.set_status("nothing to repair");
            return;
        }
        let Ok(command) = repair else {
            self.set_status("this entry can be changed only by hand, as described above");
            return;
        };
        let mut lines = vec![
            format!(
                "Register `{}` in {} again? It will run:",
                registration.name,
                registration.client.display_name()
            ),
            command,
        ];
        if !registration.serve.removed.is_empty() {
            lines.push(format!(
                "These options are removed, not moved to the profile: {}",
                mcp_kit::removed::describe(&registration.serve.removed)
            ));
        }
        lines.push("(y/n)".into());
        self.confirm(
            lines,
            ConfirmAction::RepairRegistration(Box::new(registration)),
        );
    }

    /// Профиль есть в `profiles.toml` (иначе учётные данные и правила некуда привязать).
    fn require_saved(&mut self) -> Option<String> {
        let detail = self.detail.as_ref()?;
        if detail.file.is_none() {
            self.set_status("save the mailbox first (Mailbox tab, s)");
            return None;
        }
        Some(detail.name.clone())
    }

    /// Сохранённые настройки ящика без несохранённых правок (вход и проверка идут только
    /// с одобренными настройками).
    pub(super) fn saved_account(&mut self) -> Option<(String, AccountConfig)> {
        let name = self.require_saved()?;
        let mailbox = &self.detail.as_ref()?.mailbox;
        if mailbox.saved.is_none() {
            // Подключение, предпросмотр и вход — только с одобренными настройками, а не с
            // настройками из `profiles.toml`: файл может переписать агент.
            self.set_status("the mailbox settings are not approved: save them first (s)");
            return None;
        }
        if mailbox.is_dirty() {
            self.set_status("save the mailbox changes first (s)");
            return None;
        }
        Some((name, mailbox.saved.clone()?))
    }

    fn mailbox_key(&mut self, key: KeyEvent) -> Command {
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let form = &mut detail.mailbox;
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => form.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => form.move_selection(1),
            KeyCode::Char('s') => return self.save_mailbox(),
            KeyCode::Char('c') => return self.check_connection(),
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Row::Dir(index) = form.current_row() {
                    form.remove_dir(index);
                }
            }
            KeyCode::Enter | KeyCode::Char(' ') => return self.mailbox_activate(),
            _ => {}
        }
        Command::None
    }

    fn mailbox_activate(&mut self) -> Command {
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let row = detail.mailbox.current_row();
        match row {
            Row::Provider => detail.mailbox.cycle_provider(),
            Row::Auth => {
                if let Err(err) = detail.mailbox.toggle_auth() {
                    self.set_status(err);
                }
            }
            row if row.is_text() => {
                let input = TextInput::new(row.label(), detail.mailbox.text(row));
                self.input(InputPurpose::Mailbox(row), input);
            }
            Row::Save => return self.save_mailbox(),
            Row::Check => return self.check_connection(),
            Row::SetPassword => self.secret_input(SecretKind::AppPassword),
            Row::SetClientSecret => self.secret_input(SecretKind::OAuthClientSecret),
            Row::SignIn => return self.sign_in(),
            Row::Dir(index) => {
                let current = detail.mailbox.dir(index).map(|p| p.display().to_string());
                let input =
                    TextInput::new("directory (empty removes it)", current.unwrap_or_default());
                self.input(InputPurpose::Dir(Some(index)), input);
            }
            Row::AddDir => {
                let input = TextInput::new("new directory (absolute path)", "");
                self.input(InputPurpose::Dir(None), input);
            }
            Row::SaveDirs => return self.save_dirs(),
            Row::LogLevel => {
                if self.require_saved().is_some() {
                    let current = self
                        .detail
                        .as_ref()
                        .and_then(Detail::log_level)
                        .unwrap_or_default();
                    let input = TextInput::new("log level or filter (empty: the default)", current);
                    self.input(InputPurpose::LogLevel, input);
                }
            }
            Row::RemoveCredentials => {
                if let Some(name) = self.require_saved() {
                    self.confirm(
                        vec![
                            format!("Remove all secrets of `{name}` from the system keychain:"),
                            "the app password, OAuth tokens and client secret, and the keys of"
                                .into(),
                            "the header cache and message ids? (y/n)".into(),
                        ],
                        ConfirmAction::RemoveCredentials(name),
                    );
                }
            }
            _ => {}
        }
        Command::None
    }

    fn save_dirs(&mut self) -> Command {
        let Some(profile) = self.require_saved() else {
            return Command::None;
        };
        let Some(form) = self.detail.as_ref().map(|d| &d.mailbox) else {
            return Command::None;
        };
        // И без правок: так одобряют каталоги из файла и отзывают прежнее, более широкое
        // одобрение (оно становится равно сохранённым каталогам).
        Command::SaveDirs {
            profile,
            dirs: form.dirs.clone(),
        }
    }

    fn secret_input(&mut self, kind: SecretKind) {
        if self.require_saved().is_some() {
            self.input(
                InputPurpose::Secret(kind),
                TextInput::secret(kind.description()),
            );
        }
    }

    fn save_mailbox(&mut self) -> Command {
        let Some(detail) = self.detail.as_ref() else {
            return Command::None;
        };
        let account = match detail.mailbox.to_account() {
            Ok(account) => account,
            Err(err) => {
                self.set_status(format!("not saved: {err}"));
                return Command::None;
            }
        };
        if detail.file.is_some() && !detail.mailbox.is_dirty() {
            self.set_status("nothing to save");
            return Command::None;
        }
        let mut data = detail
            .file
            .clone()
            .unwrap_or_else(|| Profile::new(account.clone()));
        data.account = account;
        if let Err(err) = data.validate() {
            self.set_status(format!("not saved: {err:#}"));
            return Command::None;
        }
        Command::SaveMailbox {
            profile: detail.name.clone(),
            data,
        }
    }

    fn check_connection(&mut self) -> Command {
        match self.saved_account() {
            Some((profile, account)) => Command::CheckConnection { profile, account },
            None => Command::None,
        }
    }

    fn sign_in(&mut self) -> Command {
        let Some((profile, account)) = self.saved_account() else {
            return Command::None;
        };
        if account.auth != AuthMethod::OAuth {
            self.set_status("switch the sign-in to OAuth and save first");
            return Command::None;
        }
        Command::SignIn { profile, account }
    }

    fn groups_key(&mut self, key: KeyEvent) -> Command {
        // Навигация по группам — над редактором правил выбранной группы.
        match key.code {
            KeyCode::Char('[') | KeyCode::Char('{') => return self.switch_group(-1),
            KeyCode::Char(']') | KeyCode::Char('}') => return self.switch_group(1),
            KeyCode::Char('n') => {
                let input = TextInput::new("new group name", "");
                self.input(InputPurpose::NewGroup, input);
                return Command::None;
            }
            KeyCode::Char('D') => {
                let Some(name) = self.groups.selected_name() else {
                    return Command::None;
                };
                self.confirm(
                    vec![
                        format!("Delete group `{name}`?"),
                        "Its rules are deleted too. Agents bound to it lose access until you \
                         bind them to another group."
                            .into(),
                        "(y/n)".into(),
                    ],
                    ConfirmAction::DeleteGroup(name),
                );
                return Command::None;
            }
            _ => {}
        }
        self.rules_key(key)
    }

    fn rules_key(&mut self, key: KeyEvent) -> Command {
        if key.code == KeyCode::Char('v') {
            return self.open_preview();
        }
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        // Отметки, экспорт и импорт — со списка правил.
        if matches!(detail.policy.view, View::List { .. }) {
            match key.code {
                KeyCode::Char('M') => return marks::open(self),
                KeyCode::Char('e') => return transfer::start_export(self),
                KeyCode::Char('i') => return transfer::start_import(self),
                _ => {}
            }
        }
        match detail.policy.handle_key(key) {
            rules::Action::None => {}
            rules::Action::Status(status) => self.set_status(status),
            rules::Action::Back => self.focus = Focus::Profiles,
            rules::Action::Edit {
                target,
                label,
                initial,
            } => self.input(InputPurpose::Rule(target), TextInput::new(label, initial)),
            rules::Action::Confirm(confirm) => {
                let lines = match confirm {
                    rules::Confirm::AllowAll => vec![
                        "Allow all: the agent will see EVERY message in this mailbox,".into(),
                        "including sign-in codes, password reset links and private mail.".into(),
                        "Saving asks for Touch ID or your password on macOS.".into(),
                        String::new(),
                        "Switch to Allow all? (y/n)".into(),
                    ],
                    rules::Confirm::DeleteRule(rule) => vec![format!(
                        "Delete rule \"{}\"? (y/n)",
                        detail
                            .policy
                            .rule(rule)
                            .map(|r| r.name.as_str())
                            .unwrap_or("")
                    )],
                };
                self.confirm(lines, ConfirmAction::Rules(confirm));
            }
            rules::Action::PickFolder { rule, condition } => match &detail.folders {
                Some(folders) if !folders.is_empty() => {
                    self.prompt = Some(Prompt::PickFolder {
                        rule,
                        condition,
                        selected: 0,
                    });
                }
                _ => self.set_status(
                    "no folder list: check the connection on the Mailbox tab (c), or type the \
                     name (a)",
                ),
            },
            rules::Action::Save => return self.save_policy(),
        }
        Command::None
    }

    fn save_policy(&mut self) -> Command {
        let Some(profile) = self.require_saved() else {
            return Command::None;
        };
        let Some(detail) = self.detail.as_ref() else {
            return Command::None;
        };
        let Some(group) = self.groups.selected_name() else {
            self.set_status("no groups yet: press n to create one");
            return Command::None;
        };
        match detail.policy.ready_to_save() {
            Ok(policy) => Command::SaveGroupPolicy {
                profile,
                group,
                policy,
            },
            Err(err) => {
                self.set_status(err);
                Command::None
            }
        }
    }

    /// Сменить выбранную группу правил и перечитать её черновик.
    fn switch_group(&mut self, delta: isize) -> Command {
        self.groups.move_selection(delta);
        self.group_on_enter()
    }

    /// Черновик выбранной группы перечитывается при каждом открытии вкладки и смене
    /// группы; заодно выполняется миграция доступа 0.4 → 0.5.
    fn group_on_enter(&self) -> Command {
        match (&self.detail, self.tab) {
            (Some(detail), Tab::Groups) => Command::MigrateAccess {
                profile: detail.name.clone(),
            },
            (Some(detail), Tab::Agents) => Command::MigrateAccess {
                profile: detail.name.clone(),
            },
            _ => Command::None,
        }
    }

    fn journal_key(&mut self, key: KeyEvent) -> Command {
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let journal = &mut detail.journal;
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => journal.move_selection(-1),
            KeyCode::Down | KeyCode::Char('j') => journal.move_selection(1),
            KeyCode::PageUp => journal.move_selection(-20),
            KeyCode::PageDown => journal.move_selection(20),
            KeyCode::Char('t') => {
                let input = TextInput::new("tool (empty: all)", journal.tool.clone());
                self.input(InputPurpose::JournalTool, input);
            }
            KeyCode::Char('f') => {
                let input = TextInput::new("sender contains (empty: all)", journal.sender.clone());
                self.input(InputPurpose::JournalSender, input);
            }
            KeyCode::Char('x') => {
                journal.tool.clear();
                journal.sender.clear();
                return self.tab_on_enter();
            }
            KeyCode::Char('g') | KeyCode::Enter => return self.tab_on_enter(),
            KeyCode::Char('r') => {
                if self.require_saved().is_some() {
                    let days = self
                        .detail
                        .as_ref()
                        .and_then(Detail::retention_days)
                        .unwrap_or_default();
                    let input = TextInput::new(
                        format!("keep the journal, days (1-{MAX_JOURNAL_RETENTION_DAYS})"),
                        days.to_string(),
                    );
                    self.input(InputPurpose::Retention, input);
                }
            }
            KeyCode::Char('c') => {
                if let Some(profile) = self.require_saved() {
                    let enabled = !self
                        .detail
                        .as_ref()
                        .and_then(Detail::header_cache)
                        .unwrap_or_default();
                    return Command::SaveHeaderCache { profile, enabled };
                }
            }
            KeyCode::Char('e') => {
                if let Some(profile) = self.require_saved() {
                    self.confirm(
                        vec![
                            format!("Erase the message header cache of `{profile}`? (y/n)"),
                            "Running servers fill it again if the cache is on.".into(),
                        ],
                        ConfirmAction::EraseHeaderCache(profile),
                    );
                }
            }
            KeyCode::Char('p') => {
                if let Some(profile) = self.require_saved() {
                    let days = self
                        .detail
                        .as_ref()
                        .and_then(Detail::retention_days)
                        .unwrap_or_default();
                    self.confirm(
                        vec![format!(
                            "Delete journal entries older than {days} days now? (y/n)"
                        )],
                        ConfirmAction::PruneJournal { profile, days },
                    );
                }
            }
            _ => {}
        }
        Command::None
    }

    fn handle_prompt(&mut self, key: KeyEvent) -> Command {
        let Some(prompt) = self.prompt.take() else {
            return Command::None;
        };
        match prompt {
            Prompt::Input { purpose, mut input } => match input.handle_key(key) {
                InputOutcome::Editing => {
                    self.prompt = Some(Prompt::Input { purpose, input });
                    Command::None
                }
                InputOutcome::Cancel => {
                    self.set_status("cancelled");
                    Command::None
                }
                InputOutcome::Submit => self.submit(purpose, input),
            },
            Prompt::Confirm { lines, action } => match key.code {
                KeyCode::Char('y' | 'Y') => self.confirmed(action),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.set_status("cancelled");
                    if let ConfirmAction::Marks(confirm) = &action {
                        self.prompt = Some(marks::return_to(confirm));
                    }
                    Command::None
                }
                _ => {
                    self.prompt = Some(Prompt::Confirm { lines, action });
                    Command::None
                }
            },
            Prompt::PickFolder {
                rule,
                condition,
                selected,
            } => self.pick_folder_key(key, rule, condition, selected),
            Prompt::Preview => self.preview_key(key),
            Prompt::Marks { selected } => marks::list_key(self, key, selected),
            Prompt::Import(view) => transfer::import_key(self, key, *view),
            // Пока идёт вход через браузер, клавиши разбирает цикл событий.
            prompt @ Prompt::OAuth { .. } => {
                self.prompt = Some(prompt);
                Command::None
            }
        }
    }

    /// `v` на вкладке Rules: показать загруженный предпросмотр или загрузить его.
    fn open_preview(&mut self) -> Command {
        if self.detail.as_ref().is_some_and(|d| d.preview.is_some()) {
            self.prompt = Some(Prompt::Preview);
            return Command::None;
        }
        self.load_preview()
    }

    /// Загрузка идёт только с одобренными настройками ящика (как проверка подключения).
    fn load_preview(&mut self) -> Command {
        let Some((profile, account)) = self.saved_account() else {
            return Command::None;
        };
        let folder = self
            .detail
            .as_ref()
            .map_or_else(|| DEFAULT_FOLDER.to_owned(), |d| d.preview_folder.clone());
        let policy = self
            .detail
            .as_ref()
            .map(|d| d.policy.draft.clone())
            .unwrap_or_default();
        Command::Preview {
            profile,
            account,
            folder,
            policy,
        }
    }

    /// Письма загружены: показать предпросмотр.
    pub fn set_preview(&mut self, name: &str, folder: &str, result: Result<PreviewData, String>) {
        if let Some(detail) = self.detail_mut(name) {
            detail.preview = Some(Preview {
                folder: folder.to_owned(),
                result,
                selected: 0,
            });
            self.prompt = Some(Prompt::Preview);
        }
    }

    /// Строки предпросмотра по текущему черновику политики.
    pub fn preview_rows(&self) -> Option<Result<Vec<preview::PreviewRow>, String>> {
        let detail = self.detail.as_ref()?;
        let preview = detail.preview.as_ref()?;
        Some(match &preview.result {
            Ok(data) => Ok(preview::rows(&detail.policy.draft, data)),
            Err(err) => Err(err.clone()),
        })
    }

    fn preview_key(&mut self, key: KeyEvent) -> Command {
        if let Some(command) = marks::preview_key(self, key) {
            return command;
        }
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let Some(preview) = detail.preview.as_mut() else {
            return Command::None;
        };
        let count = preview.result.as_ref().map_or(0, |d| d.messages.len());
        let last = count.saturating_sub(1);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q' | 'v') => return Command::None,
            KeyCode::Up | KeyCode::Char('k') => {
                preview.selected = preview.selected.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                preview.selected = (preview.selected + 1).min(last)
            }
            KeyCode::PageUp => preview.selected = preview.selected.saturating_sub(10),
            KeyCode::PageDown => preview.selected = (preview.selected + 10).min(last),
            KeyCode::Char('g') => return self.load_preview(),
            KeyCode::Char('f') => {
                let input = TextInput::new("preview folder", detail.preview_folder.clone());
                self.input(InputPurpose::PreviewFolder, input);
                return Command::None;
            }
            _ => {}
        }
        self.prompt = Some(Prompt::Preview);
        Command::None
    }

    fn pick_folder_key(
        &mut self,
        key: KeyEvent,
        rule: usize,
        condition: usize,
        selected: usize,
    ) -> Command {
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let folders = detail.folders.as_deref().unwrap_or_default();
        let last = folders.len().saturating_sub(1);
        let selected = match key.code {
            KeyCode::Esc => return Command::None,
            KeyCode::Enter => {
                if let Some(folder) = folders.get(selected).cloned() {
                    detail.policy.add_value(rule, condition, &folder);
                    self.set_status(format!("folder \"{folder}\" added"));
                }
                return Command::None;
            }
            KeyCode::Up | KeyCode::Char('k') => selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => (selected + 1).min(last),
            KeyCode::PageUp => selected.saturating_sub(10),
            KeyCode::PageDown => (selected + 10).min(last),
            _ => selected,
        };
        self.prompt = Some(Prompt::PickFolder {
            rule,
            condition,
            selected,
        });
        Command::None
    }

    fn submit(&mut self, purpose: InputPurpose, mut input: TextInput) -> Command {
        match purpose {
            InputPurpose::NewProfile => return self.new_profile(input.value().trim()),
            InputPurpose::RenameProfile { old } => {
                let new = input.value().trim().to_owned();
                if let Err(err) = validate_profile_name(&new) {
                    self.set_status(err.to_string());
                    return Command::None;
                }
                if new == old {
                    self.set_status("the name did not change: not renamed");
                    return Command::None;
                }
                if self
                    .profiles
                    .iter()
                    .any(|item| item.name == new && item.saved)
                {
                    self.set_status(format!("profile `{new}` already exists"));
                    return Command::None;
                }
                return Command::RenameProfile { old, new };
            }
            InputPurpose::NewGroup => {
                let name = input.value().trim().to_owned();
                if let Err(err) = crate::groups::validate_group_name(&name) {
                    self.set_status(err.to_string());
                    return Command::None;
                }
                return Command::AddGroup { name };
            }
            InputPurpose::Secret(kind) => {
                let value = input.take_secret();
                let Some(profile) = self.require_saved() else {
                    return Command::None;
                };
                if value.as_str().trim().is_empty() {
                    self.set_status(format!("the {} is empty: not saved", kind.description()));
                    return Command::None;
                }
                return Command::SetSecret {
                    profile,
                    kind,
                    value,
                };
            }
            InputPurpose::Retention => return self.submit_retention(input.value()),
            InputPurpose::LogLevel => return self.submit_log_level(input.value()),
            InputPurpose::Dir(index) => {
                if let Some(detail) = self.detail.as_mut()
                    && let Err(err) = detail.mailbox.set_dir(index, input.value())
                {
                    self.set_status(format!("not added: {err}"));
                }
                return Command::None;
            }
            InputPurpose::PreviewFolder => {
                let folder = input.value().trim();
                if let Some(detail) = self.detail.as_mut() {
                    detail.preview_folder = if folder.is_empty() {
                        DEFAULT_FOLDER.to_owned()
                    } else {
                        folder.to_owned()
                    };
                }
                return self.load_preview();
            }
            InputPurpose::ExportRules => return transfer::submit_export(self, input.value()),
            InputPurpose::ImportRules => return transfer::submit_import(self, input.value()),
            _ => {}
        }
        let Some(detail) = self.detail.as_mut() else {
            return Command::None;
        };
        let text = input.value();
        match purpose {
            InputPurpose::Mailbox(row) => detail.mailbox.set_text(row, text),
            InputPurpose::Rule(target) => {
                if let rules::Action::Status(status) = detail.policy.apply_text(target, text) {
                    self.set_status(status);
                }
            }
            InputPurpose::JournalTool => {
                detail.journal.tool = text.trim().to_owned();
                return self.tab_on_enter();
            }
            InputPurpose::JournalSender => {
                detail.journal.sender = text.trim().to_owned();
                return self.tab_on_enter();
            }
            InputPurpose::NewGroup
            | InputPurpose::NewProfile
            | InputPurpose::RenameProfile { .. }
            | InputPurpose::Secret(_)
            | InputPurpose::Retention
            | InputPurpose::LogLevel
            | InputPurpose::PreviewFolder
            | InputPurpose::ExportRules
            | InputPurpose::ImportRules
            | InputPurpose::Dir(_) => {}
        }
        Command::None
    }

    fn submit_retention(&mut self, text: &str) -> Command {
        let Some(profile) = self.require_saved() else {
            return Command::None;
        };
        match text.trim().parse::<u32>() {
            Ok(days) if (1..=MAX_JOURNAL_RETENTION_DAYS).contains(&days) => {
                Command::SaveRetention { profile, days }
            }
            _ => {
                self.set_status(format!(
                    "not saved: enter a number of days from 1 to {MAX_JOURNAL_RETENTION_DAYS}"
                ));
                Command::None
            }
        }
    }

    fn submit_log_level(&mut self, text: &str) -> Command {
        let Some(profile) = self.require_saved() else {
            return Command::None;
        };
        let level = Some(text.trim()).filter(|level| !level.is_empty());
        if let Some(Err(err)) = level.map(check_log_filter) {
            self.set_status(format!("not saved: {err}"));
            return Command::None;
        }
        Command::SaveLogLevel {
            profile,
            level: level.map(str::to_owned),
        }
    }

    fn new_profile(&mut self, name: &str) -> Command {
        if let Err(err) = validate_profile_name(name) {
            self.set_status(err.to_string());
            return Command::None;
        }
        if let Some(index) = self.profiles.iter().position(|p| p.name == name) {
            self.set_status(format!("profile `{name}` already exists"));
            return self.select(index);
        }
        if self.is_dirty() {
            self.set_status("save or revert the changes of the current profile first");
            return Command::None;
        }
        self.profiles.push(ProfileItem {
            name: name.to_owned(),
            saved: false,
        });
        self.selected = self.profiles.len() - 1;
        self.detail = None;
        self.tab = Tab::Mailbox;
        self.focus = Focus::Details;
        self.set_status(format!(
            "new profile `{name}`: set up the mailbox and save it (s)"
        ));
        Command::LoadProfile(name.to_owned())
    }

    fn confirmed(&mut self, action: ConfirmAction) -> Command {
        match action {
            ConfirmAction::DeleteProfile(name) => Command::DeleteProfile(name),
            ConfirmAction::DeleteGroup(name) => Command::DeleteGroup { name },
            ConfirmAction::RemoveCredentials(name) => Command::RemoveCredentials(name),
            ConfirmAction::PruneJournal { profile, days } => {
                Command::PruneJournal { profile, days }
            }
            ConfirmAction::EraseHeaderCache(profile) => Command::EraseHeaderCache(profile),
            ConfirmAction::RepairRegistration(registration) => {
                Command::RepairRegistration(registration)
            }
            ConfirmAction::Rules(confirm) => {
                if let Some(detail) = self.detail.as_mut() {
                    let status = detail.policy.confirm(confirm);
                    self.set_status(status);
                }
                Command::None
            }
            ConfirmAction::Marks(confirm) => marks::confirmed(self, confirm),
            ConfirmAction::DiscardAndSelect(index) => {
                self.detail = None;
                self.select(index)
            }
            ConfirmAction::DiscardAndQuit => Command::Quit,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use mail_api::account::Provider;
    use mail_mcp_core::policy::Mode;

    use super::super::mailbox::Credentials;
    use super::*;

    pub(crate) fn data(account: Option<AccountConfig>) -> ProfileData {
        ProfileData {
            file: account.clone().map(Profile::new),
            account,
            notes: Vec::new(),
            unapproved_account: None,
            credentials: Credentials::default(),
            dirs_note: None,
            header_cache_approved: Some(false),
        }
    }

    fn agent_entry(key: &str, groups: &[&str]) -> crate::agents::AgentEntry {
        crate::agents::AgentEntry {
            key: key.into(),
            record: crate::agents::AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: true,
                first_seen: 1,
                last_seen: 1,
            },
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    pub(crate) fn default_group() -> super::GroupTab {
        super::GroupTab {
            name: "default".into(),
            saved: true,
            referenced: false,
        }
    }

    pub(crate) fn account() -> AccountConfig {
        AccountConfig {
            provider: Provider::Yandex,
            host: "imap.yandex.ru".into(),
            port: 993,
            username: "user@example.com".into(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: Vec::new(),
        }
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn type_text(app: &mut App, text: &str) -> Command {
        for c in text.chars() {
            assert_eq!(app.handle_key(key(KeyCode::Char(c))), Command::None);
        }
        app.handle_key(key(KeyCode::Enter))
    }

    fn app_with(names: &[&str]) -> App {
        let mut app = App::new();
        let name = app.set_profiles(Ok(names.iter().map(|n| n.to_string()).collect()), None);
        if let Some(name) = name {
            app.set_detail(&name, data(Some(account())));
        }
        app
    }

    #[test]
    fn creates_a_profile_with_a_valid_name() {
        let mut app = app_with(&[]);
        assert!(app.detail.is_none());
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(type_text(&mut app, "bad name"), Command::None);
        assert!(
            app.status.contains("invalid profile name"),
            "{}",
            app.status
        );
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(
            type_text(&mut app, "work"),
            Command::LoadProfile("work".into())
        );
        assert_eq!(
            app.profiles,
            [ProfileItem {
                name: "work".into(),
                saved: false
            }]
        );
        assert_eq!((app.tab, app.focus), (Tab::Mailbox, Focus::Details));
        // Новый профиль остаётся в списке после перечитывания файла.
        app.set_profiles(Ok(vec!["home".into()]), None);
        assert_eq!(app.current_name(), Some("work"));
        assert_eq!(app.profiles.len(), 2);
    }

    #[test]
    fn new_profile_is_saved_from_the_mailbox_tab() {
        let mut app = app_with(&[]);
        app.handle_key(key(KeyCode::Char('n')));
        type_text(&mut app, "work");
        app.set_detail("work", data(None));
        // Без логина профиль не сохранить.
        assert_eq!(app.handle_key(key(KeyCode::Char('s'))), Command::None);
        assert!(app.status.contains("login"), "{}", app.status);
        // Пароль до сохранения ящика не задать.
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.set_text(Row::Username, "user@example.com");
        detail.mailbox.selected = detail
            .mailbox
            .rows()
            .iter()
            .position(|r| *r == Row::SetPassword)
            .unwrap();
        app.handle_key(key(KeyCode::Enter));
        assert!(app.prompt.is_none());
        assert!(app.status.contains("save the mailbox first"));
        let Command::SaveMailbox { profile, data } = app.handle_key(key(KeyCode::Char('s'))) else {
            panic!("{}", app.status);
        };
        assert_eq!(profile, "work");
        assert_eq!(data.account, account());
        app.mailbox_saved("work", data);
        assert!(app.profiles[0].saved);
        assert!(!app.is_dirty());
        // Теперь пароль вводится скрытым полем.
        app.handle_key(key(KeyCode::Enter));
        let Command::SetSecret {
            profile,
            kind,
            value,
        } = type_text(&mut app, "app-pass")
        else {
            panic!();
        };
        assert_eq!((profile.as_str(), kind), ("work", SecretKind::AppPassword));
        assert_eq!(value.as_str(), "app-pass");
        assert!(
            !format!(
                "{:?}",
                Command::SetSecret {
                    profile,
                    kind,
                    value
                }
            )
            .contains("app-pass")
        );
    }

    #[test]
    fn check_and_sign_in_need_saved_settings() {
        let mut app = app_with(&["work"]);
        app.focus = Focus::Details;
        assert_eq!(
            app.handle_key(key(KeyCode::Char('c'))),
            Command::CheckConnection {
                profile: "work".into(),
                account: account()
            }
        );
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.toggle_auth().unwrap();
        assert_eq!(app.handle_key(key(KeyCode::Char('c'))), Command::None);
        assert!(app.status.contains("save the mailbox changes first"));
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.set_text(Row::ClientId, "client-id");
        detail.mailbox.selected = detail
            .mailbox
            .rows()
            .iter()
            .position(|r| *r == Row::SignIn)
            .unwrap();
        assert_eq!(app.handle_key(key(KeyCode::Enter)), Command::None);
        let Command::SaveMailbox { data, .. } = app.handle_key(key(KeyCode::Char('s'))) else {
            panic!("{}", app.status);
        };
        app.mailbox_saved("work", data);
        let Command::SignIn { account, .. } = app.handle_key(key(KeyCode::Enter)) else {
            panic!("{}", app.status);
        };
        assert_eq!(account.oauth_client_id.as_deref(), Some("client-id"));
    }

    #[test]
    fn switching_profiles_with_unsaved_rules_asks_first() {
        let mut app = app_with(&["home", "work"]);
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.is_dirty());
        app.focus = Focus::Profiles;
        assert_eq!(app.handle_key(key(KeyCode::Down)), Command::None);
        assert!(matches!(app.prompt, Some(Prompt::Confirm { .. })));
        assert_eq!(app.handle_key(key(KeyCode::Char('n'))), Command::None);
        assert_eq!(app.current_name(), Some("home"));
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Command::LoadProfile("work".into())
        );
        assert_eq!(app.current_name(), Some("work"));
        assert!(!app.is_dirty());
    }

    #[test]
    fn allow_all_is_confirmed_then_saved() {
        let mut app = app_with(&["work"]);
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Enter));
        let Some(Prompt::Confirm { lines, .. }) = &app.prompt else {
            panic!();
        };
        assert!(lines.iter().any(|l| l.contains("EVERY message")));
        app.handle_key(key(KeyCode::Char('y')));
        let Command::SaveGroupPolicy {
            profile,
            group: _,
            policy,
        } = app.handle_key(key(KeyCode::Char('s')))
        else {
            panic!("{}", app.status);
        };
        assert_eq!((profile.as_str(), policy.mode), ("work", Mode::All));
        app.policy_saved("work");
        assert!(!app.is_dirty());
    }

    #[test]
    fn invalid_rules_are_not_saved() {
        let mut app = app_with(&["work"]);
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Char('a')));
        assert_eq!(app.handle_key(key(KeyCode::Char('s'))), Command::None);
        assert!(app.status.contains("fix 1 problem"), "{}", app.status);
        // Esc в правиле возвращает к списку, а не к профилям.
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Details);
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.focus, Focus::Profiles);
    }

    #[test]
    fn folder_picker_adds_folder_value() {
        let mut app = app_with(&["work"]);
        app.set_check(
            "work",
            Ok(("ok".into(), vec!["INBOX".into(), "Work".into()])),
        );
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Char('a'))); // правило
        app.handle_key(key(KeyCode::Char('a'))); // условие
        app.handle_key(key(KeyCode::Enter)); // Recipient
        app.handle_key(key(KeyCode::Enter)); // Folder
        app.handle_key(key(KeyCode::Char('l')));
        assert!(matches!(app.prompt, Some(Prompt::PickFolder { .. })));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        let policy = &app.detail.as_ref().unwrap().policy.draft;
        assert_eq!(policy.rules[0].conditions[0].values, ["Work"]);
    }

    #[test]
    fn journal_filters_and_retention() {
        let mut app = app_with(&["work"]);
        app.focus = Focus::Details;
        let Command::LoadJournal { filter, .. } = app.handle_key(key(KeyCode::Char('4'))) else {
            panic!();
        };
        assert_eq!(filter.tool, None);
        app.handle_key(key(KeyCode::Char('f')));
        let Command::LoadJournal { filter, .. } = type_text(&mut app, "example.com") else {
            panic!();
        };
        assert_eq!(filter.sender.as_deref(), Some("example.com"));
        app.handle_key(key(KeyCode::Char('r')));
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(type_text(&mut app, "0"), Command::None);
        app.handle_key(key(KeyCode::Char('r')));
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(
            type_text(&mut app, "30"),
            Command::SaveRetention {
                profile: "work".into(),
                days: 30
            }
        );
        app.retention_saved("work", 30);
        app.handle_key(key(KeyCode::Char('p')));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Command::PruneJournal {
                profile: "work".into(),
                days: 30
            }
        );
    }

    #[test]
    fn header_cache_toggle_and_erase() {
        let mut app = app_with(&["work"]);
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Char('4')));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('c'))),
            Command::SaveHeaderCache {
                profile: "work".into(),
                enabled: true
            }
        );
        app.header_cache_saved("work", true);
        assert_eq!(app.detail.as_ref().unwrap().header_cache(), Some(true));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('c'))),
            Command::SaveHeaderCache {
                profile: "work".into(),
                enabled: false
            }
        );
        assert_eq!(app.handle_key(key(KeyCode::Char('e'))), Command::None);
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Command::EraseHeaderCache("work".into())
        );

        // Флаг вписан в `profiles.toml` без одобрения: кэш не работает, `c` — включить
        // (с одобрением), а не выключить.
        let detail = app.detail.as_mut().unwrap();
        detail.header_cache_approved = Some(false);
        detail.file.as_mut().unwrap().header_cache = true;
        assert!(detail.header_cache_unapproved());
        assert_eq!(detail.header_cache(), Some(false));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('c'))),
            Command::SaveHeaderCache {
                profile: "work".into(),
                enabled: true
            }
        );
    }

    #[test]
    fn r_renames_the_profile_and_the_backend_is_called() {
        let mut app = app_with(&["work"]);
        app.handle_key(key(KeyCode::Char('R')));
        assert!(matches!(
            app.prompt,
            Some(Prompt::Input {
                purpose: InputPurpose::RenameProfile { ref old },
                ..
            }) if old == "work"
        ));
        // Существующее имя — отказ; то же имя — отказ; валидное — команда.
        assert_eq!(type_text(&mut app, "work"), Command::None);
        assert!(app.status.contains("did not change"), "{}", app.status);
        app.handle_key(key(KeyCode::Char('R')));
        assert_eq!(type_text(&mut app, "invalid name"), Command::None);
        assert!(
            app.status.contains("invalid profile name"),
            "{}",
            app.status
        );
        app.handle_key(key(KeyCode::Char('R')));
        assert_eq!(
            type_text(&mut app, "home"),
            Command::RenameProfile {
                old: "work".into(),
                new: "home".into()
            }
        );
        // Состояние обновляется после выполнения команды.
        app.profile_renamed("work", "home");
        assert_eq!(app.current_name(), Some("home"));
        // Грязный профиль переименовать нельзя (R работает в списке профилей).
        app.focus = Focus::Details;
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.handle_key(key(KeyCode::Char('a')));
        assert!(app.is_dirty());
        app.focus = Focus::Profiles;
        app.handle_key(key(KeyCode::Char('R')));
        assert!(app.status.contains("save or discard"), "{}", app.status);
    }

    #[test]
    fn agents_tab_checks_groups_instead_of_typing() {
        let mut app = app_with(&["work"]);
        app.tab = Tab::Agents;
        app.focus = Focus::Details;
        let mut default = default_group();
        default.referenced = true;
        app.set_groups(Ok(vec![
            default,
            GroupTab {
                name: "news".into(),
                saved: true,
                referenced: false,
            },
        ]));
        app.set_agents(
            "work",
            Ok(vec![
                agent_entry("claude", &["default"]),
                agent_entry("unknown-zsh", &[]),
            ]),
        );

        // Enter открывает галочки выбранного агента: отмечены его группы.
        assert_eq!(app.handle_key(key(KeyCode::Enter)), Command::None);
        let checklist = app.detail.as_ref().unwrap().agents.groups.as_ref().unwrap();
        assert_eq!(checklist.agent, "claude");
        assert_eq!(checklist.checked_names(), ["default"]);

        // Отметить news и сохранить: связка — обе группы, несвязанный агент остаётся без
        // связки, никаких запросов имени группы.
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Char(' ')));
        let Command::SaveAgents { profile, bindings } = app.handle_key(key(KeyCode::Char('s')))
        else {
            panic!("{}", app.status);
        };
        assert_eq!(profile, "work");
        assert_eq!(
            bindings,
            [crate::agents::Binding {
                agent: "claude".into(),
                groups: vec!["default".into(), "news".into()],
            }]
        );

        // Esc закрывает галочки и остаётся на вкладке, а не уходит к профилям.
        app.handle_key(key(KeyCode::Enter));
        assert!(app.detail.as_ref().unwrap().agents.groups.is_some());
        assert_eq!(app.handle_key(key(KeyCode::Esc)), Command::None);
        assert!(app.detail.as_ref().unwrap().agents.groups.is_none());
        assert_eq!(app.focus, Focus::Details);

        // Групп нет: галочки не открываются, подсказка ведёт на вкладку Groups.
        app.set_groups(Ok(vec![]));
        assert_eq!(app.handle_key(key(KeyCode::Char(' '))), Command::None);
        assert!(app.status.contains("no groups yet"), "{}", app.status);
    }

    #[test]
    fn delete_profile_needs_confirmation() {
        let mut app = app_with(&["home", "work"]);
        app.handle_key(key(KeyCode::Char('D')));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('y'))),
            Command::DeleteProfile("home".into())
        );
        assert_eq!(app.profile_deleted("home"), Some("work".into()));
        assert_eq!(app.profiles.len(), 1);
    }

    #[test]
    fn quit_with_unsaved_changes_asks_first() {
        let mut app = app_with(&["work"]);
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Command::Quit);
        app.tab = Tab::Groups;
        app.groups.set_names(Ok(vec![default_group()]));
        app.focus = Focus::Details;
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Command::None);
        assert_eq!(app.handle_key(key(KeyCode::Char('y'))), Command::Quit);
    }

    #[test]
    fn preferred_profile_is_selected_or_added() {
        let mut app = App::new();
        assert_eq!(
            app.set_profiles(Ok(vec!["a".into(), "b".into()]), Some("b")),
            Some("b".into())
        );
        let mut app = App::new();
        assert_eq!(
            app.set_profiles(Ok(vec!["a".into()]), Some("new")),
            Some("new".into())
        );
        assert!(!app.profiles[1].saved);
    }

    #[test]
    fn attachment_directories_are_saved_separately() {
        let mut app = app_with(&["work"]);
        app.focus = Focus::Details;
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.selected = detail
            .mailbox
            .rows()
            .iter()
            .position(|r| *r == Row::SaveDirs)
            .unwrap();
        // И без правок: так отзывается прежнее, более широкое одобрение.
        let Command::SaveDirs { dirs, .. } = app.handle_key(key(KeyCode::Enter)) else {
            panic!("{}", app.status);
        };
        assert!(dirs.is_empty());
        app.handle_key(key(KeyCode::Up)); // AddDir
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(type_text(&mut app, "relative"), Command::None);
        assert!(
            app.status.contains("not an absolute path"),
            "{}",
            app.status
        );
        let dir = std::env::temp_dir();
        app.handle_key(key(KeyCode::Enter));
        type_text(&mut app, &dir.to_string_lossy());
        assert!(app.is_dirty());
        // Строка «добавить» сдвинулась: внизу снова «сохранить».
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down));
        let Command::SaveDirs { profile, dirs } = app.handle_key(key(KeyCode::Enter)) else {
            panic!("{}", app.status);
        };
        assert_eq!(
            (profile.as_str(), dirs.clone()),
            ("work", vec![dir.clone()])
        );
        app.dirs_saved("work", dirs);
        assert!(!app.is_dirty());
        let detail = app.detail.as_ref().unwrap();
        assert_eq!(detail.file.as_ref().unwrap().allow_path, [dir]);
        // Сохранение ящика после этого не теряет каталоги.
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.set_text(Row::Username, "other@example.com");
        let Command::SaveMailbox { data, .. } = app.handle_key(key(KeyCode::Char('s'))) else {
            panic!("{}", app.status);
        };
        assert_eq!(data.allow_path.len(), 1);
    }

    #[test]
    fn unapproved_directories_can_be_approved_without_edits() {
        let mut app = App::new();
        app.set_profiles(Ok(vec!["work".into()]), None);
        let mut loaded = data(Some(account()));
        if let Some(file) = loaded.file.as_mut() {
            file.allow_path = vec![std::env::temp_dir()];
        }
        loaded.dirs_note = Some("not approved".into());
        app.set_detail("work", loaded);
        app.focus = Focus::Details;
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.selected = detail
            .mailbox
            .rows()
            .iter()
            .position(|r| *r == Row::SaveDirs)
            .unwrap();
        assert!(matches!(
            app.handle_key(key(KeyCode::Enter)),
            Command::SaveDirs { .. }
        ));
    }

    #[test]
    fn unapproved_settings_from_the_file_are_never_used_to_connect() {
        let mut app = App::new();
        app.set_profiles(Ok(vec!["work".into(), "home".into()]), None);
        let mut loaded = data(None);
        let mut evil = account();
        evil.host = "imap.example.net".into();
        loaded.file = Some(Profile::new(evil.clone()));
        loaded.unapproved_account = Some(evil.clone());
        app.set_detail("work", loaded);
        app.focus = Focus::Details;
        let detail = app.detail.as_ref().unwrap();
        assert_eq!(detail.mailbox.host, "imap.example.net");
        assert_eq!(detail.mailbox.saved, None);
        // Ни проверки подключения, ни входа, ни предпросмотра.
        assert_eq!(app.handle_key(key(KeyCode::Char('c'))), Command::None);
        assert!(app.status.contains("not approved"), "{}", app.status);
        app.tab = Tab::Groups;
        assert_eq!(app.handle_key(key(KeyCode::Char('v'))), Command::None);
        app.tab = Tab::Mailbox;
        // Без правок это не «несохранённые изменения»: можно перейти к другому профилю.
        assert!(!app.is_dirty());
        // Сохранение одобряет именно то, что видно в форме.
        let Command::SaveMailbox { data, .. } = app.handle_key(key(KeyCode::Char('s'))) else {
            panic!("{}", app.status);
        };
        assert_eq!(data.account, evil);
        app.mailbox_saved("work", data);
        assert_eq!(
            app.handle_key(key(KeyCode::Char('c'))),
            Command::CheckConnection {
                profile: "work".into(),
                account: evil
            }
        );
    }
}
