//! Настройки почтового ящика профиля: провайдер, сервер IMAP, логин и способ входа.
//!
//! Секретов здесь нет: пароль приложения и токены OAuth лежат только в системном
//! хранилище ([`crate::credentials`]).

use serde::{Deserialize, Serialize};

/// Почтовый провайдер: задаёт значения по умолчанию (сервер IMAP, OAuth, `authserv-id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Yandex,
    Gmail,
    Icloud,
    /// Outlook.com и Microsoft 365 (Exchange Online): один сервер IMAP и вход через
    /// Microsoft identity platform.
    Outlook,
    /// Свой сервер: всё задаётся вручную.
    #[default]
    Custom,
}

impl Provider {
    /// Сервер IMAP по умолчанию.
    pub fn default_imap_host(self) -> Option<&'static str> {
        match self {
            Provider::Yandex => Some("imap.yandex.ru"),
            Provider::Gmail => Some("imap.gmail.com"),
            Provider::Icloud => Some("imap.mail.me.com"),
            Provider::Outlook => Some("outlook.office365.com"),
            Provider::Custom => None,
        }
    }

    /// Поддерживает ли провайдер вход через OAuth (готовые настройки в [`crate::oauth`]).
    pub fn supports_oauth(self) -> bool {
        matches!(self, Provider::Yandex | Provider::Gmail | Provider::Outlook)
    }
}

/// Способ входа в ящик.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// Пароль приложения (`LOGIN`), хранится в системном хранилище.
    #[default]
    AppPassword,
    /// OAuth 2.0 (`AUTHENTICATE XOAUTH2`): refresh-токен в системном хранилище,
    /// access-токен только в памяти процесса.
    OAuth,
}

/// Порт IMAP поверх TLS.
pub const IMAPS_PORT: u16 = 993;

/// Настройки ящика профиля (часть профиля, без секретов).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountConfig {
    #[serde(default)]
    pub provider: Provider,
    /// Сервер IMAP; подключение только по TLS.
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Логин (обычно адрес ящика).
    pub username: String,
    #[serde(default)]
    pub auth: AuthMethod,
    /// Идентификатор своего OAuth-клиента (для [`AuthMethod::OAuth`]); секрет клиента, если
    /// он нужен, — в системном хранилище.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    /// Арендатор Microsoft Entra для входа через OAuth у [`Provider::Outlook`]: `common`
    /// (по умолчанию), `organizations`, `consumers`, идентификатор (GUID) или домен
    /// организации. От него зависит, у какого каталога Microsoft просить токен, поэтому это
    /// часть одобряемых настроек ящика. У других провайдеров не используется.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_tenant: Option<String>,
    /// Каким заголовкам `Authentication-Results` доверять (`authserv-id`, допускается
    /// шаблон `*.example.net`). Пусто — значения провайдера по умолчанию
    /// ([`crate::authres`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authserv_ids: Vec<String>,
}

fn default_port() -> u16 {
    IMAPS_PORT
}
