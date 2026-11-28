//! OAuth 2.0 для IMAP (XOAUTH2): код авторизации с PKCE, обмен и обновление токенов,
//! готовые настройки Gmail, Яндекса и Microsoft (Outlook.com, Microsoft 365); реализация [`crate::auth::ImapAuth`].
//!
//! Вход (TUI):
//! 1. [`OAuthLogin::start`] поднимает приёмник на `127.0.0.1` со случайным портом и готовит
//!    PKCE и `state` (адрес возврата у провайдера — `http://127.0.0.1:<порт>` или
//!    `http://localhost:<порт>`, [`RedirectHost`]); [`OAuthLogin::authorization_url`] — адрес, который TUI открывает в
//!    браузере (или показывает пользователю).
//! 2. [`OAuthLogin::finish_and_store`] ждёт возврата браузера, меняет код на токены и
//!    сохраняет refresh-токен в системное хранилище ([`SecretKind::OAuthRefreshToken`]).
//!
//! Сервер: [`OAuthAuth::from_account`] даёт [`crate::auth::ImapAuth`], который выпускает
//! access-токены из refresh-токена по мере надобности. Access-токен живёт только в памяти.
//!
//! Токены, коды авторизации и секрет клиента не попадают в ошибки, логи и `Debug`.
//!
//! [`SecretKind::OAuthRefreshToken`]: crate::credentials::SecretKind::OAuthRefreshToken

mod callback;
mod imap_auth;
mod login;
mod pkce;
mod token;

pub use callback::{AuthorizationCode, CallbackListener};
pub use imap_auth::OAuthAuth;
pub use login::{DEFAULT_LOGIN_TIMEOUT, OAuthLogin};
pub use pkce::Pkce;
pub use token::{ClientCredentials, TokenClient, Tokens};

use url::Url;

use crate::MailError;
use crate::account::{AccountConfig, Provider};

/// Адрес авторизации Google.
pub const GMAIL_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
/// Адрес выдачи токенов Google.
pub const GMAIL_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Область Gmail для IMAP. Области IMAP только на чтение у Google нет: XOAUTH2 принимает
/// только полный доступ к ящику
/// (<https://developers.google.com/workspace/gmail/imap/xoauth2-protocol>).
pub const GMAIL_SCOPE: &str = "https://mail.google.com/";

/// Адрес авторизации Яндекс OAuth.
pub const YANDEX_AUTHORIZE_URL: &str = "https://oauth.yandex.ru/authorize";
/// Адрес выдачи токенов Яндекс OAuth.
pub const YANDEX_TOKEN_URL: &str = "https://oauth.yandex.ru/token";
/// Область Яндекса для IMAP только на чтение («Доступ на чтение писем в почтовом ящике»);
/// `mail:imap_full` добавляет удаление писем, серверу оно не нужно. Источник — справка
/// Яндекс Почты: <https://yandex.ru/support/mail-business/web/security/oauth.html>.
/// Область должна быть выбрана и в настройках OAuth-приложения пользователя: Яндекс выдаёт
/// только права, указанные при регистрации приложения.
pub const YANDEX_SCOPE: &str = "mail:imap_ro";

/// Сервер входа Microsoft identity platform; адреса —
/// `<сервер>/<арендатор>/oauth2/v2.0/authorize|token`
/// (<https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow>).
pub const MICROSOFT_LOGIN_URL: &str = "https://login.microsoftonline.com";
/// Арендатор по умолчанию: и личные аккаунты Microsoft (Outlook.com), и рабочие и учебные
/// аккаунты любой организации — если приложение зарегистрировано для них.
pub const MICROSOFT_DEFAULT_TENANT: &str = "common";
/// Область IMAP Exchange Online (делегированный доступ от имени пользователя). Области
/// только на чтение у Microsoft для IMAP нет. Источник:
/// <https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth>.
pub const MICROSOFT_IMAP_SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All";
/// Области запроса Microsoft: IMAP и `offline_access` — без него Microsoft не выдаёт
/// refresh-токен.
pub const MICROSOFT_SCOPE: &str = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access";
/// Предел длины арендатора: доменное имя — не длиннее 253 символов.
const MAX_TENANT_LEN: usize = 253;

/// Хост в адресе возврата, который видит провайдер. Приёмник в обоих случаях слушает только
/// `127.0.0.1` ([`CallbackListener`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectHost {
    /// `http://127.0.0.1:<порт>` (RFC 8252, раздел 7.3): Google и Яндекс.
    Loopback,
    /// `http://localhost:<порт>`: Microsoft для приложений «Mobile and desktop
    /// applications» регистрирует `http://localhost` и при сравнении адреса возврата не
    /// учитывает порт только у `localhost`
    /// (<https://learn.microsoft.com/en-us/entra/identity-platform/reply-url#localhost-exceptions>);
    /// `http://127.0.0.1` в портале Azure не добавить. Браузер сам разрешает `localhost` в
    /// loopback-адрес; если сначала он пробует `::1`, где приёмника нет, — получает отказ
    /// соединения и переходит на `127.0.0.1`. Перехват кода чужой программой на `::1` того
    /// же случайного порта ничего не даёт без verifier PKCE.
    Localhost,
}

impl RedirectHost {
    /// Адрес возврата для порта приёмника.
    pub fn redirect_uri(self, port: u16) -> String {
        match self {
            Self::Loopback => format!("http://127.0.0.1:{port}"),
            Self::Localhost => format!("http://localhost:{port}"),
        }
    }
}

/// Настройки OAuth провайдера: адреса, область и дополнительные параметры авторизации.
///
/// Поля открыты, чтобы тесты могли подставить адреса `wiremock`
/// ([`OAuthSettings::with_endpoints`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthSettings {
    pub provider: Provider,
    pub authorize_url: String,
    pub token_url: String,
    pub scope: String,
    /// Дополнительные параметры адреса авторизации.
    pub authorize_params: Vec<(String, String)>,
    /// Хост адреса возврата.
    pub redirect_host: RedirectHost,
    /// Публичный клиент: секрет клиента не отправляется, даже если он есть в хранилище
    /// (Microsoft отклоняет запрос публичного клиента с `client_secret`).
    pub public_client: bool,
    /// Передавать `scope` и в запросах к эндпоинту токенов (обмен кода и обновление):
    /// Microsoft выдаёт токен для ресурса первой области запроса.
    pub scope_in_token_requests: bool,
}

impl OAuthSettings {
    /// Gmail: `access_type=offline` и `prompt=consent`, чтобы Google выдал refresh-токен и
    /// при повторном входе.
    pub fn gmail() -> Self {
        Self {
            provider: Provider::Gmail,
            authorize_url: GMAIL_AUTHORIZE_URL.into(),
            token_url: GMAIL_TOKEN_URL.into(),
            scope: GMAIL_SCOPE.into(),
            authorize_params: vec![
                ("access_type".into(), "offline".into()),
                ("prompt".into(), "consent".into()),
            ],
            redirect_host: RedirectHost::Loopback,
            public_client: false,
            scope_in_token_requests: false,
        }
    }

    /// Яндекс.
    pub fn yandex() -> Self {
        Self {
            provider: Provider::Yandex,
            authorize_url: YANDEX_AUTHORIZE_URL.into(),
            token_url: YANDEX_TOKEN_URL.into(),
            scope: YANDEX_SCOPE.into(),
            authorize_params: Vec::new(),
            redirect_host: RedirectHost::Loopback,
            public_client: false,
            scope_in_token_requests: false,
        }
    }

    /// Microsoft (Outlook.com и Microsoft 365) с арендатором `tenant` (`None` или пусто —
    /// [`MICROSOFT_DEFAULT_TENANT`]). Клиент публичный (платформа «Mobile and desktop
    /// applications»): без секрета, с PKCE, адрес возврата `http://localhost:<порт>`.
    /// Refresh-токен Microsoft выдаёт новый при каждом обновлении; [`OAuthAuth`] сохраняет
    /// его сразу.
    pub fn microsoft(tenant: Option<&str>) -> Result<Self, MailError> {
        let tenant = tenant
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(MICROSOFT_DEFAULT_TENANT);
        check_tenant(tenant)?;
        Ok(Self {
            provider: Provider::Outlook,
            authorize_url: format!("{MICROSOFT_LOGIN_URL}/{tenant}/oauth2/v2.0/authorize"),
            token_url: format!("{MICROSOFT_LOGIN_URL}/{tenant}/oauth2/v2.0/token"),
            scope: MICROSOFT_SCOPE.into(),
            authorize_params: Vec::new(),
            redirect_host: RedirectHost::Localhost,
            public_client: true,
            scope_in_token_requests: true,
        })
    }

    /// Готовые настройки провайдера; `None` — провайдер не поддерживает OAuth. Для
    /// Microsoft — арендатор по умолчанию; арендатор ящика учитывает [`Self::for_account`].
    pub fn for_provider(provider: Provider) -> Option<Self> {
        match provider {
            Provider::Gmail => Some(Self::gmail()),
            Provider::Yandex => Some(Self::yandex()),
            Provider::Outlook => Self::microsoft(None).ok(),
            Provider::Icloud | Provider::Custom => None,
        }
    }

    /// Настройки для ящика: провайдер и, для Microsoft, арендатор ящика. `Ok(None)` —
    /// провайдер не поддерживает OAuth; ошибка — недопустимый арендатор.
    pub fn for_account(account: &AccountConfig) -> Result<Option<Self>, MailError> {
        match account.provider {
            Provider::Outlook => Self::microsoft(account.oauth_tenant.as_deref()).map(Some),
            provider => Ok(Self::for_provider(provider)),
        }
    }

    /// Те же настройки с другими адресами (для тестов).
    pub fn with_endpoints(mut self, authorize_url: &str, token_url: &str) -> Self {
        self.authorize_url = authorize_url.into();
        self.token_url = token_url.into();
        self
    }
}

/// Разбирает адрес OAuth-эндпоинта: только `https`, кроме `http` на локальном адресе
/// (`wiremock` в тестах), чтобы секрет клиента и токены не ушли по открытому каналу.
fn endpoint_url(value: &str, what: &str) -> Result<Url, MailError> {
    let url =
        Url::parse(value).map_err(|_| MailError::Config(format!("invalid OAuth {what} URL")))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err(MailError::Config(format!(
            "OAuth {what} URL must use https"
        ))),
    }
}

/// Проверяет арендатора Microsoft: он подставляется в путь адресов авторизации и токенов,
/// поэтому допустимы только символы доменного имени и GUID (`common`, `organizations`,
/// `consumers`, `00000000-0000-0000-0000-000000000000`, `contoso.onmicrosoft.com`).
pub fn check_tenant(tenant: &str) -> Result<(), MailError> {
    let valid = !tenant.is_empty()
        && tenant.len() <= MAX_TENANT_LEN
        && tenant
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !tenant.starts_with(['.', '-'])
        && !tenant.ends_with(['.', '-'])
        && !tenant.contains("..");
    if valid {
        Ok(())
    } else {
        Err(MailError::Config(
            "invalid Microsoft tenant: expected common, organizations, consumers, a tenant ID \
             (GUID) or a domain like contoso.onmicrosoft.com"
                .into(),
        ))
    }
}

/// Проверяет идентификатор OAuth-клиента: он подставляется в адрес авторизации и форму.
fn check_client_id(client_id: &str) -> Result<(), MailError> {
    if client_id.is_empty()
        || client_id.len() > 512
        || !client_id.chars().all(|c| c.is_ascii_graphic())
    {
        return Err(MailError::Config(
            "invalid OAuth client ID: expected a single line of printable characters without \
             spaces"
                .into(),
        ));
    }
    Ok(())
}
