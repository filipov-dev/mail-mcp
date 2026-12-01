//! Вкладка Mailbox: провайдер, сервер IMAP, логин, способ входа и учётные данные.
//!
//! Форма держит черновик настроек ящика; сохраняется он через одобренные настройки
//! (`approved::save_account`) и `profiles.toml`. Учётные данные (пароль приложения, вход
//! через OAuth) пишутся в системное хранилище отдельными действиями и в форме не хранятся.
//!
//! Здесь же каталоги для сохранения вложений (`allow_path`): на macOS они действуют только
//! после одобрения владельцем (`mcp_kit::approval`, служба `mail-mcp.access`), поэтому
//! сохраняются отдельным действием — сначала одобрение, затем `profiles.toml`. Последняя
//! строка — уровень логов: сохраняется сразу после ввода, одобрения не требует.

use std::path::{Path, PathBuf};

use mail_api::account::{AccountConfig, AuthMethod, IMAPS_PORT, Provider};
use mail_api::credentials::SecretKind;
use mail_api::oauth::{MICROSOFT_DEFAULT_TENANT, MICROSOFT_IMAP_SCOPE, YANDEX_SCOPE};

/// Порт приёмника OAuth для Яндекса. Яндекс сверяет Redirect URI с тем, что указан при
/// регистрации приложения, вместе с портом, поэтому порт постоянный (а не случайный, как у
/// Gmail: Desktop-клиенты Google принимают любой loopback-порт). Тот же адрес владелец
/// указывает в настройках приложения: [`YANDEX_REDIRECT_URI`].
pub const YANDEX_REDIRECT_PORT: u16 = 8765;
/// Redirect URI приложения Яндекса (`CallbackListener::redirect_uri` на этом порту).
pub const YANDEX_REDIRECT_URI: &str = "http://127.0.0.1:8765";

/// Redirect URI приложения Microsoft Entra (платформа «Mobile and desktop applications»).
/// Microsoft не сравнивает порт у адресов `localhost`, поэтому приёмник — на случайном
/// порту, а браузер возвращается на `http://localhost:<порт>`.
pub const MICROSOFT_REDIRECT_URI: &str = "http://localhost";

/// Порт приёмника OAuth провайдера: `0` — случайный.
pub fn oauth_redirect_port(provider: Provider) -> u16 {
    match provider {
        Provider::Yandex => YANDEX_REDIRECT_PORT,
        Provider::Gmail | Provider::Outlook | Provider::Icloud | Provider::Custom => 0,
    }
}

/// Строка формы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Provider,
    Host,
    Port,
    Username,
    Auth,
    ClientId,
    /// Арендатор Microsoft Entra (только Outlook и OAuth).
    Tenant,
    TrustedIds,
    Save,
    SetPassword,
    SignIn,
    SetClientSecret,
    Check,
    RemoveCredentials,
    /// Каталог для вложений (номер в черновике).
    Dir(usize),
    AddDir,
    SaveDirs,
    LogLevel,
}

impl Row {
    pub fn label(self) -> &'static str {
        match self {
            Self::Provider => "Provider",
            Self::Host => "IMAP server",
            Self::Port => "Port",
            Self::Username => "Login",
            Self::Auth => "Sign-in",
            Self::ClientId => "OAuth client ID",
            Self::Tenant => "Microsoft tenant",
            Self::TrustedIds => "Trusted authserv-id",
            Self::Save => "[ Save mailbox ]",
            Self::SetPassword => "[ Set app password ]",
            Self::SignIn => "[ Sign in with browser ]",
            Self::SetClientSecret => "[ Set OAuth client secret ]",
            Self::Check => "[ Check connection ]",
            Self::RemoveCredentials => "[ Remove stored credentials ]",
            Self::Dir(0) => "Attachment directories",
            Self::Dir(_) => "",
            Self::AddDir => "[ + Add directory ]",
            Self::SaveDirs => "[ Save directories ]",
            Self::LogLevel => "Log level",
        }
    }

    /// Текстовое поле (Enter открывает строку ввода).
    pub fn is_text(self) -> bool {
        matches!(
            self,
            Self::Host
                | Self::Port
                | Self::Username
                | Self::ClientId
                | Self::Tenant
                | Self::TrustedIds
        )
    }
}

/// Что лежит в системном хранилище (только наличие, не значения).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub app_password: bool,
    pub refresh_token: bool,
    pub client_secret: bool,
    /// Хранилище недоступно или не ответило.
    pub error: Option<String>,
}

impl Credentials {
    pub fn set(&mut self, kind: SecretKind, present: bool) {
        match kind {
            SecretKind::AppPassword => self.app_password = present,
            SecretKind::OAuthRefreshToken => self.refresh_token = present,
            SecretKind::OAuthClientSecret => self.client_secret = present,
            // Не учётные данные ящика: в форме не показывается.
            SecretKind::HeaderCacheKey | SecretKind::MessageIdKey => {}
        }
    }
}

/// Черновик настроек ящика.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxForm {
    pub provider: Provider,
    pub host: String,
    pub port: String,
    pub username: String,
    pub auth: AuthMethod,
    pub client_id: String,
    /// Арендатор Microsoft; пусто — [`MICROSOFT_DEFAULT_TENANT`].
    pub tenant: String,
    /// Через запятую.
    pub trusted_ids: String,
    /// Одобренные настройки; `None` — ящик не настроен или не одобрен. Только с ними TUI
    /// подключается к ящику.
    pub saved: Option<AccountConfig>,
    /// Неодобренные настройки из `profiles.toml`, которыми заполнена форма (черновик).
    pub unapproved: Option<AccountConfig>,
    pub credentials: Credentials,
    pub selected: usize,
    /// Результат последней проверки подключения.
    pub check: Option<Result<String, String>>,
    /// Черновик каталогов для вложений.
    pub dirs: Vec<PathBuf>,
    /// Каталоги в `profiles.toml`.
    pub saved_dirs: Vec<PathBuf>,
    /// Состояние одобрения каталогов (macOS); `None` — одобрены или одобрение не нужно.
    pub dirs_note: Option<String>,
}

pub const PROVIDERS: [Provider; 5] = [
    Provider::Yandex,
    Provider::Gmail,
    Provider::Outlook,
    Provider::Icloud,
    Provider::Custom,
];

pub fn provider_title(provider: Provider) -> &'static str {
    match provider {
        Provider::Yandex => "Yandex",
        Provider::Gmail => "Gmail",
        Provider::Outlook => "Outlook / Microsoft 365",
        Provider::Icloud => "iCloud",
        Provider::Custom => "Other (custom server)",
    }
}

pub fn auth_title(auth: AuthMethod) -> &'static str {
    match auth {
        AuthMethod::AppPassword => "App password",
        AuthMethod::OAuth => "OAuth (browser)",
    }
}

impl Default for MailboxForm {
    fn default() -> Self {
        Self::new(None, Credentials::default())
    }
}

impl MailboxForm {
    /// Форма по сохранённым настройкам; без них — Яндекс с сервером по умолчанию.
    pub fn new(saved: Option<AccountConfig>, credentials: Credentials) -> Self {
        let mut form = Self {
            provider: Provider::Yandex,
            host: Provider::Yandex
                .default_imap_host()
                .unwrap_or_default()
                .to_owned(),
            port: IMAPS_PORT.to_string(),
            username: String::new(),
            auth: AuthMethod::AppPassword,
            client_id: String::new(),
            tenant: String::new(),
            trusted_ids: String::new(),
            saved: None,
            unapproved: None,
            credentials,
            selected: 0,
            check: None,
            dirs: Vec::new(),
            saved_dirs: Vec::new(),
            dirs_note: None,
        };
        if let Some(account) = &saved {
            form.fill(account);
        }
        form.saved = saved;
        form
    }

    /// Форма по неодобренным настройкам (из `profiles.toml`): поля заполнены, но ящик
    /// считается не сохранённым, пока владелец не сохранит (и не одобрит) его.
    pub fn unapproved(account: AccountConfig, credentials: Credentials) -> Self {
        let mut form = Self::new(None, credentials);
        form.fill(&account);
        form.unapproved = Some(account);
        form
    }

    fn fill(&mut self, account: &AccountConfig) {
        self.provider = account.provider;
        self.host = account.host.clone();
        self.port = account.port.to_string();
        self.username = account.username.clone();
        self.auth = account.auth;
        self.client_id = account.oauth_client_id.clone().unwrap_or_default();
        self.tenant = account.oauth_tenant.clone().unwrap_or_default();
        self.trusted_ids = account.authserv_ids.join(", ");
    }

    /// Строки формы: поля OAuth — только при входе через OAuth.
    pub fn rows(&self) -> Vec<Row> {
        let mut rows = vec![
            Row::Provider,
            Row::Host,
            Row::Port,
            Row::Username,
            Row::Auth,
        ];
        if self.auth == AuthMethod::OAuth {
            rows.push(Row::ClientId);
            if self.provider == Provider::Outlook {
                rows.push(Row::Tenant);
            }
        }
        rows.extend([Row::TrustedIds, Row::Save]);
        match self.auth {
            AuthMethod::AppPassword => rows.push(Row::SetPassword),
            // Клиент Microsoft публичный: секрета у него нет, и сервер его не отправляет.
            AuthMethod::OAuth if self.provider == Provider::Outlook => rows.push(Row::SignIn),
            AuthMethod::OAuth => rows.extend([Row::SetClientSecret, Row::SignIn]),
        }
        rows.extend([Row::Check, Row::RemoveCredentials]);
        rows.extend((0..self.dirs.len()).map(Row::Dir));
        rows.extend([Row::AddDir, Row::SaveDirs, Row::LogLevel]);
        rows
    }

    pub fn current_row(&self) -> Row {
        let rows = self.rows();
        rows.get(self.selected.min(rows.len() - 1))
            .copied()
            .unwrap_or(Row::Provider)
    }

    pub fn move_selection(&mut self, delta: isize) {
        let len = self.rows().len();
        self.selected = self.selected.saturating_add_signed(delta).min(len - 1);
    }

    /// Значение текстового поля.
    pub fn text(&self, row: Row) -> &str {
        match row {
            Row::Host => &self.host,
            Row::Port => &self.port,
            Row::Username => &self.username,
            Row::ClientId => &self.client_id,
            Row::Tenant => &self.tenant,
            Row::TrustedIds => &self.trusted_ids,
            _ => "",
        }
    }

    pub fn set_text(&mut self, row: Row, value: &str) {
        let value = value.trim().to_owned();
        match row {
            Row::Host => self.host = value,
            Row::Port => self.port = value,
            Row::Username => self.username = value,
            Row::ClientId => self.client_id = value,
            Row::Tenant => self.tenant = value,
            Row::TrustedIds => self.trusted_ids = value,
            _ => {}
        }
    }

    /// Следующий провайдер. Сервер меняется на сервер провайдера, если он был пустым или
    /// сервером прежнего провайдера; OAuth выключается, если новый провайдер его не умеет.
    pub fn cycle_provider(&mut self) {
        let index = PROVIDERS
            .iter()
            .position(|p| *p == self.provider)
            .unwrap_or(0);
        let old = self.provider;
        self.provider = PROVIDERS[(index + 1) % PROVIDERS.len()];
        let old_host = old.default_imap_host().unwrap_or_default();
        if self.host.is_empty() || self.host == old_host {
            self.host = self
                .provider
                .default_imap_host()
                .unwrap_or_default()
                .to_owned();
        }
        if !self.provider.supports_oauth() {
            self.auth = AuthMethod::AppPassword;
        }
        self.clamp();
    }

    /// Переключает способ входа. `Err` — провайдер не поддерживает OAuth.
    pub fn toggle_auth(&mut self) -> Result<(), String> {
        self.auth = match self.auth {
            AuthMethod::AppPassword if !self.provider.supports_oauth() => {
                return Err(format!(
                    "OAuth sign-in is not available for {}; use an app password",
                    provider_title(self.provider)
                ));
            }
            AuthMethod::AppPassword => AuthMethod::OAuth,
            AuthMethod::OAuth => AuthMethod::AppPassword,
        };
        self.clamp();
        Ok(())
    }

    fn clamp(&mut self) {
        self.selected = self.selected.min(self.rows().len() - 1);
    }

    /// Настройки ящика из черновика. Полная проверка — `Profile::validate` перед записью.
    pub fn to_account(&self) -> Result<AccountConfig, String> {
        let port = self
            .port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("invalid port `{}`: expected 1-65535", self.port))?;
        let client_id = self.client_id.trim();
        let tenant = self.tenant.trim();
        Ok(AccountConfig {
            provider: self.provider,
            host: self.host.trim().to_owned(),
            port,
            username: self.username.trim().to_owned(),
            auth: self.auth,
            // Идентификатор клиента сохраняется и при входе по паролю: так его не нужно
            // вводить заново, если владелец вернётся к OAuth.
            oauth_client_id: (!client_id.is_empty()).then(|| client_id.to_owned()),
            // Арендатор есть только у Microsoft; как и client ID, он остаётся при входе по
            // паролю.
            oauth_tenant: (self.provider == Provider::Outlook && !tenant.is_empty())
                .then(|| tenant.to_owned()),
            authserv_ids: self
                .trusted_ids
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect(),
        })
    }

    /// Каталоги для вложений изменены и не сохранены.
    pub fn dirs_dirty(&self) -> bool {
        self.dirs != self.saved_dirs
    }

    /// Добавляет (`index: None`) или заменяет каталог; пустой текст удаляет его. Каталог —
    /// абсолютный путь, как требует `Profile::validate`; существует ли он, проверяется при
    /// сохранении (одобрение разрешает ссылки).
    pub fn set_dir(&mut self, index: Option<usize>, text: &str) -> Result<(), String> {
        let text = text.trim();
        if text.is_empty() {
            if let Some(i) = index.filter(|i| *i < self.dirs.len()) {
                self.dirs.remove(i);
                self.clamp();
            }
            return Ok(());
        }
        if text.chars().any(char::is_control) {
            return Err("the directory contains control characters".into());
        }
        let path = PathBuf::from(text);
        if !path.is_absolute() {
            return Err(format!("`{text}` is not an absolute path"));
        }
        if self
            .dirs
            .iter()
            .enumerate()
            .any(|(i, p)| Some(i) != index && p == &path)
        {
            return Err(format!("`{text}` is already in the list"));
        }
        match index.filter(|i| *i < self.dirs.len()) {
            Some(i) => self.dirs[i] = path,
            None => self.dirs.push(path),
        }
        Ok(())
    }

    pub fn remove_dir(&mut self, index: usize) {
        if index < self.dirs.len() {
            self.dirs.remove(index);
            self.clamp();
        }
    }

    pub fn dir(&self, index: usize) -> Option<&Path> {
        self.dirs.get(index).map(PathBuf::as_path)
    }

    /// Владелец правил форму: черновик отличается от того, чем она заполнена (одобренных
    /// или неодобренных настроек). Неодобренные настройки без правок — не «несохранённые
    /// изменения» для переходов между профилями, но и не сохранённый ящик.
    pub fn is_edited(&self) -> bool {
        match (
            self.saved.as_ref().or(self.unapproved.as_ref()),
            self.to_account(),
        ) {
            (Some(base), Ok(account)) => *base != account,
            (None, _) | (Some(_), Err(_)) => true,
        }
    }

    /// Черновик отличается от одобренного (или одобренного нет).
    pub fn is_dirty(&self) -> bool {
        match (&self.saved, self.to_account()) {
            (Some(saved), Ok(account)) => *saved != account,
            (None, _) => true,
            (Some(_), Err(_)) => true,
        }
    }

    /// Подсказки провайдера (под формой).
    pub fn hints(&self) -> Vec<String> {
        let mut hints = Vec::new();
        match (self.provider, self.auth) {
            (Provider::Yandex, AuthMethod::OAuth) => {
                hints.push(format!(
                    "Register an app at https://oauth.yandex.ru/client/new with the permission \
                     \"{YANDEX_SCOPE}\" (read mail over IMAP) and the Redirect URI \
                     {YANDEX_REDIRECT_URI} exactly; paste its ClientID above. Port \
                     {YANDEX_REDIRECT_PORT} must be free during the sign-in."
                ));
            }
            (Provider::Yandex, AuthMethod::AppPassword) => hints.push(
                "Create an app password for Mail in Yandex ID: Security, App passwords.".into(),
            ),
            (Provider::Gmail, AuthMethod::OAuth) => hints.push(
                "Create a \"Desktop app\" OAuth client in Google Cloud Console and enable the \
                 Gmail API; set its client ID and client secret. Gmail grants full mailbox \
                 access over IMAP; the server still only reads."
                    .into(),
            ),
            (Provider::Gmail, AuthMethod::AppPassword) => hints.push(
                "Gmail app passwords need 2-Step Verification: Google Account, Security, App \
                 passwords."
                    .into(),
            ),
            (Provider::Outlook, AuthMethod::OAuth) => hints.push(format!(
                "Register an app in Microsoft Entra (portal.azure.com, App registrations) with \
                 the platform \"Mobile and desktop applications\" and the redirect URI \
                 {MICROSOFT_REDIRECT_URI}; add the delegated permissions \
                 {MICROSOFT_IMAP_SCOPE} and offline_access; paste its Application (client) \
                 ID above. No client secret is used. Tenant: empty for \
                 {MICROSOFT_DEFAULT_TENANT} (Outlook.com and any organization), or your \
                 organization's tenant ID or domain for a single-tenant app."
            )),
            (Provider::Outlook, AuthMethod::AppPassword) => hints.push(
                "Microsoft has turned off password sign-in to IMAP for Microsoft 365 and most \
                 Outlook.com accounts; use OAuth (browser)."
                    .into(),
            ),
            (Provider::Icloud, _) => hints.push(
                "Create an app-specific password at account.apple.com: Sign-In and Security, \
                 App-Specific Passwords."
                    .into(),
            ),
            (Provider::Custom, _) => {
                hints.push("Use the IMAP server of your mail provider (TLS, port 993).".into())
            }
        }
        hints.push(
            "Attachment directories: where save_attachment may write besides the working and \
             temporary directories. On macOS saving them asks for Touch ID; until then the \
             server ignores them."
                .into(),
        );
        hints.push(
            "Trusted authserv-id: hosts whose Authentication-Results headers confirm a sender \
             (comma-separated); empty — the provider's default."
                .into(),
        );
        hints
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> AccountConfig {
        AccountConfig {
            provider: Provider::Gmail,
            host: "imap.gmail.com".into(),
            port: 993,
            username: "user@example.com".into(),
            auth: AuthMethod::OAuth,
            oauth_client_id: Some("client.example.com".into()),
            oauth_tenant: None,
            authserv_ids: vec!["mx.example.net".into()],
        }
    }

    #[test]
    fn round_trips_saved_account() {
        let form = MailboxForm::new(Some(account()), Credentials::default());
        assert_eq!(form.to_account(), Ok(account()));
        assert!(!form.is_dirty());
        assert!(form.rows().contains(&Row::SignIn));
        assert!(!form.rows().contains(&Row::SetPassword));
    }

    #[test]
    fn settings_from_the_file_are_an_unapproved_draft() {
        let form = MailboxForm::unapproved(account(), Credentials::default());
        assert_eq!(form.to_account(), Ok(account()));
        assert_eq!(form.saved, None);
        assert!(form.is_dirty());
        assert!(!form.is_edited());
    }

    #[test]
    fn new_form_is_dirty_and_uses_app_password() {
        let form = MailboxForm::default();
        assert!(form.is_dirty());
        assert_eq!(form.host, "imap.yandex.ru");
        assert!(form.rows().contains(&Row::SetPassword));
        assert!(!form.rows().contains(&Row::ClientId));
    }

    #[test]
    fn provider_change_updates_default_host_and_drops_oauth() {
        let mut form = MailboxForm::new(Some(account()), Credentials::default());
        form.cycle_provider(); // Gmail -> Outlook: OAuth остаётся
        assert_eq!(form.provider, Provider::Outlook);
        assert_eq!(form.host, "outlook.office365.com");
        assert_eq!(form.auth, AuthMethod::OAuth);
        form.cycle_provider(); // Outlook -> iCloud
        assert_eq!(form.provider, Provider::Icloud);
        assert_eq!(form.host, "imap.mail.me.com");
        assert_eq!(form.auth, AuthMethod::AppPassword);
        assert!(form.toggle_auth().is_err());
        form.set_text(Row::Host, " mail.example.org ");
        form.cycle_provider(); // iCloud -> Custom: свой сервер остаётся
        assert_eq!(form.host, "mail.example.org");
        form.cycle_provider(); // Custom -> Yandex
        assert_eq!(form.host, "mail.example.org");
        assert!(form.toggle_auth().is_ok());
        assert_eq!(form.auth, AuthMethod::OAuth);
    }

    #[test]
    fn rejects_bad_port_and_parses_trusted_ids() {
        let mut form = MailboxForm::default();
        form.set_text(Row::Port, "0");
        assert!(form.to_account().is_err());
        form.set_text(Row::Port, "70000");
        assert!(form.to_account().is_err());
        form.set_text(Row::Port, "1993");
        form.set_text(Row::TrustedIds, "mx.example.net, , *.example.org");
        let account = form.to_account().unwrap();
        assert_eq!(account.port, 1993);
        assert_eq!(account.authserv_ids, ["mx.example.net", "*.example.org"]);
    }

    #[test]
    fn selection_stays_in_range_when_rows_shrink() {
        let mut form = MailboxForm::new(Some(account()), Credentials::default());
        form.move_selection(100);
        assert_eq!(form.current_row(), Row::LogLevel);
        form.toggle_auth().unwrap();
        assert_eq!(form.current_row(), Row::LogLevel);
        form.move_selection(-100);
        assert_eq!(form.current_row(), Row::Provider);
    }

    #[test]
    fn yandex_oauth_hint_names_the_read_only_scope_and_redirect_uri() {
        let mut form = MailboxForm::default();
        form.toggle_auth().unwrap();
        assert!(form.hints()[0].contains("mail:imap_ro"));
        assert!(form.hints()[0].contains("http://127.0.0.1:8765"));
        assert_eq!(
            YANDEX_REDIRECT_URI,
            format!("http://127.0.0.1:{YANDEX_REDIRECT_PORT}")
        );
        assert_eq!(oauth_redirect_port(Provider::Yandex), YANDEX_REDIRECT_PORT);
        assert_eq!(oauth_redirect_port(Provider::Gmail), 0);
    }

    #[test]
    fn outlook_oauth_has_a_tenant_and_no_client_secret() {
        let mut form = MailboxForm::default();
        form.cycle_provider(); // Yandex -> Gmail
        form.cycle_provider(); // Gmail -> Outlook
        assert_eq!(form.provider, Provider::Outlook);
        assert_eq!(provider_title(form.provider), "Outlook / Microsoft 365");
        assert_eq!(form.host, "outlook.office365.com");
        assert!(!form.rows().contains(&Row::Tenant));
        form.toggle_auth().unwrap();
        let rows = form.rows();
        assert!(rows.contains(&Row::ClientId));
        assert!(rows.contains(&Row::Tenant));
        assert!(rows.contains(&Row::SignIn));
        assert!(!rows.contains(&Row::SetClientSecret));
        assert!(Row::Tenant.is_text());

        form.set_text(Row::Username, "user@example.com");
        form.set_text(Row::ClientId, "00000000-0000-0000-0000-000000000001");
        let account = form.to_account().unwrap();
        assert_eq!(account.oauth_tenant, None);
        form.set_text(Row::Tenant, " contoso.onmicrosoft.com ");
        let account = form.to_account().unwrap();
        assert_eq!(
            account.oauth_tenant.as_deref(),
            Some("contoso.onmicrosoft.com")
        );
        assert_eq!(
            MailboxForm::new(Some(account.clone()), Credentials::default()).to_account(),
            Ok(account.clone())
        );
        // Смена арендатора — изменение ящика (одобряется заново).
        let mut changed = MailboxForm::new(Some(account), Credentials::default());
        changed.set_text(Row::Tenant, "organizations");
        assert!(changed.is_dirty());

        // У других провайдеров арендатора нет.
        form.cycle_provider(); // Outlook -> iCloud
        assert_eq!(form.to_account().unwrap().oauth_tenant, None);

        let outlook = MailboxForm {
            provider: Provider::Outlook,
            auth: AuthMethod::OAuth,
            ..MailboxForm::default()
        };
        let hint = &outlook.hints()[0];
        assert!(hint.contains("http://localhost"), "{hint}");
        assert!(hint.contains("IMAP.AccessAsUser.All"), "{hint}");
        assert!(hint.contains("offline_access"), "{hint}");
        assert_eq!(oauth_redirect_port(Provider::Outlook), 0);
    }

    #[test]
    fn edits_attachment_directories() {
        let mut form = MailboxForm::default();
        assert!(!form.dirs_dirty());
        assert!(form.set_dir(None, "relative/dir").is_err());
        let dir = std::env::temp_dir();
        let text = dir.to_string_lossy().into_owned();
        form.set_dir(None, &text).unwrap();
        assert!(form.set_dir(None, &text).is_err());
        assert!(form.dirs_dirty());
        assert_eq!(form.dir(0), Some(dir.as_path()));
        assert!(form.rows().contains(&Row::Dir(0)));
        form.set_dir(Some(0), "").unwrap();
        assert!(form.dirs.is_empty());
        form.set_dir(None, &text).unwrap();
        form.remove_dir(0);
        assert!(!form.dirs_dirty());
    }
}
