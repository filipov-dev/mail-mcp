//! Ошибки клиента почты.
//!
//! Тексты ошибок уходят агенту и в stderr, поэтому в них не бывает паролей, токенов, кодов
//! авторизации и текстов писем.

/// Ошибка работы с почтовым ящиком.
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// Сервер отклонил вход: неверный пароль приложения, отозванный или истёкший токен.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// Учётных данных профиля нет в системном хранилище или хранилище недоступно.
    #[error("credentials are not available: {0}")]
    Credentials(String),
    /// Не удалось подключиться к серверу или TLS-рукопожатие не прошло.
    #[error("connection failed: {0}")]
    Connection(String),
    /// Сервер ответил ошибкой или нарушил протокол.
    #[error("IMAP error: {0}")]
    Protocol(String),
    /// OAuth: ошибка получения или обновления токена.
    #[error("OAuth error: {0}")]
    OAuth(String),
    /// Операция не уложилась в тайм-аут.
    #[error("timed out: {0}")]
    Timeout(String),
    /// Неверные настройки профиля.
    #[error("invalid configuration: {0}")]
    Config(String),
}
