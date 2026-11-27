//! Данные для входа в IMAP — контракт между учётными данными, OAuth и IMAP-клиентом.

use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::MailError;

/// Чем входить в ящик.
pub enum ImapLogin {
    /// `LOGIN` с паролем приложения.
    Password {
        username: String,
        password: Zeroizing<String>,
    },
    /// `AUTHENTICATE XOAUTH2` с access-токеном.
    XOAuth2 {
        username: String,
        access_token: Zeroizing<String>,
    },
}

impl std::fmt::Debug for ImapLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Секреты в отладочный вывод не попадают.
        match self {
            ImapLogin::Password { username, .. } => f
                .debug_struct("Password")
                .field("username", username)
                .finish_non_exhaustive(),
            ImapLogin::XOAuth2 { username, .. } => f
                .debug_struct("XOAuth2")
                .field("username", username)
                .finish_non_exhaustive(),
        }
    }
}

/// Источник данных для входа: пароль из хранилища или свежий access-токен OAuth.
#[async_trait]
pub trait ImapAuth: Send + Sync {
    /// Данные для очередного входа.
    async fn login(&self) -> Result<ImapLogin, MailError>;

    /// Сервер отклонил последние данные: OAuth сбрасывает access-токен, чтобы следующий
    /// [`ImapAuth::login`] обновил его.
    async fn rejected(&self) {}
}
