//! OAuth 2.0 для IMAP (XOAUTH2): код авторизации с PKCE, обмен и обновление токенов,
//! готовые настройки Gmail и Яндекса; реализация [`crate::auth::ImapAuth`].
//!
//! Вход (TUI):
//! 1. [`OAuthLogin::start`] поднимает приёмник на `127.0.0.1` со случайным портом и готовит
//!    PKCE и `state`; [`OAuthLogin::authorization_url`] — адрес, который TUI открывает в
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
use crate::account::Provider;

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
        }
    }

    /// Готовые настройки провайдера; `None` — провайдер не поддерживает OAuth.
    pub fn for_provider(provider: Provider) -> Option<Self> {
        match provider {
            Provider::Gmail => Some(Self::gmail()),
            Provider::Yandex => Some(Self::yandex()),
            Provider::Icloud | Provider::Custom => None,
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
