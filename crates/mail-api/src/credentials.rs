//! Учётные данные профиля в системном хранилище: пароль приложения, refresh-токен и секрет
//! OAuth-клиента, а также ключи шифрования кэша заголовков и подписи идентификаторов писем.
//! Сервис хранилища —
//! `dev.filipov.mail-mcp`.
//!
//! Значения не читаются из переменных окружения и не передаются в аргументах; команды,
//! которая их печатает, нет. Записывает их только TUI.
//!
//! Запасного файлового хранилища нет: если системное хранилище недоступно (Linux без
//! Secret Service), операции завершаются ошибкой [`MailError::Credentials`] с подсказкой.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::MailError;
use crate::auth::{ImapAuth, ImapLogin};

/// Сервис системного хранилища.
pub const KEYRING_SERVICE: &str = "dev.filipov.mail-mcp";

/// Вид секрета профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    AppPassword,
    OAuthRefreshToken,
    OAuthClientSecret,
    /// Ключ шифрования локального кэша заголовков писем (32 байта в base64). Не учётные
    /// данные ящика: TUI показывает только наличие [`SecretKind::LOGIN`].
    HeaderCacheKey,
    /// Ключ подписи идентификаторов писем, которые видит агент (32 байта в base64).
    MessageIdKey,
}

impl SecretKind {
    /// Все виды секретов профиля: удаление профиля удаляет каждый.
    pub const ALL: [SecretKind; 5] = [
        SecretKind::AppPassword,
        SecretKind::OAuthRefreshToken,
        SecretKind::OAuthClientSecret,
        SecretKind::HeaderCacheKey,
        SecretKind::MessageIdKey,
    ];

    /// Учётные данные для входа в ящик.
    pub const LOGIN: [SecretKind; 3] = [
        SecretKind::AppPassword,
        SecretKind::OAuthRefreshToken,
        SecretKind::OAuthClientSecret,
    ];

    /// Суффикс учётной записи в хранилище: `<профиль>:<суффикс>`.
    pub fn account_suffix(self) -> &'static str {
        match self {
            SecretKind::AppPassword => "app-password",
            SecretKind::OAuthRefreshToken => "oauth-refresh-token",
            SecretKind::OAuthClientSecret => "oauth-client-secret",
            SecretKind::HeaderCacheKey => "header-cache-key",
            SecretKind::MessageIdKey => "message-id-key",
        }
    }

    /// Название для сообщений пользователю.
    pub fn description(self) -> &'static str {
        match self {
            SecretKind::AppPassword => "app password",
            SecretKind::OAuthRefreshToken => "OAuth refresh token",
            SecretKind::OAuthClientSecret => "OAuth client secret",
            SecretKind::HeaderCacheKey => "header cache key",
            SecretKind::MessageIdKey => "message id key",
        }
    }
}

/// Максимальная длина имени профиля.
pub const MAX_PROFILE_NAME_LEN: usize = 64;

/// Имена устройств Windows: файл `nul.jsonl` там не создать, а имя профиля становится именем
/// файла журнала.
const WINDOWS_RESERVED_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Проверяет имя профиля.
///
/// Имя попадает в имя учётной записи хранилища (`<профиль>:<суффикс>`), ключ TOML, имя
/// файла журнала и аргументы команд MCP-клиентов, поэтому допускаются только латинские
/// буквы, цифры, `-` и `_`, 1–64 символа, без `-` в начале (иначе имя читается как флаг).
pub fn validate_profile_name(name: &str) -> Result<(), MailError> {
    let valid_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    let reserved = WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved));
    if name.is_empty()
        || name.len() > MAX_PROFILE_NAME_LEN
        || !valid_chars
        || name.starts_with('-')
        || reserved
    {
        return Err(MailError::Config(format!(
            "invalid profile name `{}`: use 1-{MAX_PROFILE_NAME_LEN} characters from A-Z, a-z, \
             0-9, `-`, `_`, not starting with `-` and not a reserved device name (con, nul, ...)",
            name.escape_debug()
        )));
    }
    Ok(())
}

/// Хранилище секретов профилей.
pub trait CredentialStore: Send + Sync {
    /// Секрет или `None`, если его нет.
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>, MailError>;
    fn set(&self, profile: &str, kind: SecretKind, value: &str) -> Result<(), MailError>;
    /// Удалить секрет; отсутствие — не ошибка.
    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), MailError>;

    /// Удалить все секреты профиля ([`SecretKind::ALL`]); отсутствующие — не ошибка.
    fn delete_all(&self, profile: &str) -> Result<(), MailError> {
        for kind in SecretKind::ALL {
            self.delete(profile, kind)?;
        }
        Ok(())
    }
}

/// Системное хранилище на этой платформе — Secret Service (D-Bus). На Linux и BSD keyring
/// работает только через него, и «хранилище недоступно» там почти всегда означает, что в
/// сессии нет демона Secret Service.
const USES_SECRET_SERVICE: bool = cfg!(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
));

/// Подсказка для Linux без Secret Service.
const SECRET_SERVICE_HINT: &str = "no Secret Service (org.freedesktop.secrets) is available \
on the D-Bus session bus. mail-mcp stores passwords and tokens only in the system keychain. \
Run it in a desktop session with a keyring daemon (GNOME Keyring, KDE Wallet, KeePassXC with \
Secret Service integration). On a headless machine start a session bus and an unlocked keyring \
first, for example: dbus-run-session -- sh, then inside it \
gnome-keyring-daemon --unlock --components=secrets (reads the keyring password from stdin)";

/// Хранилище на базе системного keyring: Keychain на macOS, Credential Manager на Windows,
/// Secret Service на Linux (через zbus, без libdbus). Сервис — [`KEYRING_SERVICE`], учётная
/// запись — `<профиль>:<суффикс>` ([`SecretKind::account_suffix`]).
///
/// Вызовы синхронные. Secret Service крутит D-Bus в своём потоке (`async-io`), поэтому их
/// можно делать из кода внутри tokio-рантайма; но Keychain может ждать ответа пользователя,
/// так что из асинхронного кода лучше звать через `spawn_blocking` (как [`PasswordAuth`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct KeyringCredentialStore;

impl KeyringCredentialStore {
    /// Имя учётной записи хранилища для секрета профиля.
    pub fn account(profile: &str, kind: SecretKind) -> String {
        format!("{profile}:{}", kind.account_suffix())
    }

    fn entry(profile: &str, kind: SecretKind) -> Result<keyring::Entry, MailError> {
        validate_profile_name(profile)?;
        keyring::Entry::new(KEYRING_SERVICE, &Self::account(profile, kind))
            .map_err(|err| map_error(profile, kind, err))
    }
}

/// Переводит ошибку keyring в [`MailError::Credentials`]. Значение секрета в текст ошибки
/// не попадает.
fn map_error(profile: &str, kind: SecretKind, err: keyring::Error) -> MailError {
    map_error_for(profile, kind, err, USES_SECRET_SERVICE)
}

/// [`map_error`] с явной платформой: так подсказку для Secret Service можно проверить в
/// тестах на любой ОС.
fn map_error_for(
    profile: &str,
    kind: SecretKind,
    err: keyring::Error,
    secret_service: bool,
) -> MailError {
    let what = kind.description();
    let message = match err {
        keyring::Error::NoEntry => {
            format!("no {what} is stored for profile `{profile}`; set it in `mail-mcp ui`")
        }
        // `BadEncoding` содержит байты сохранённого значения — их не выводим.
        keyring::Error::BadEncoding(_) => format!(
            "the {what} stored for profile `{profile}` is not valid text; set it again in \
             `mail-mcp ui`"
        ),
        // Нет сессионной шины D-Bus, нет демона Secret Service или хранилище заблокировано.
        keyring::Error::NoStorageAccess(details) | keyring::Error::PlatformFailure(details)
            if secret_service =>
        {
            format!(
                "the system keychain is not available for the {what} of profile `{profile}`: \
                 {SECRET_SERVICE_HINT}. Details: {details}"
            )
        }
        keyring::Error::NoStorageAccess(details) => format!(
            "the system keychain is not available for the {what} of profile `{profile}`: \
             {details}"
        ),
        other => format!("system keychain error for the {what} of profile `{profile}`: {other}"),
    };
    MailError::Credentials(message)
}

impl CredentialStore for KeyringCredentialStore {
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>, MailError> {
        match Self::entry(profile, kind)?.get_password() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_error(profile, kind, err)),
        }
    }

    fn set(&self, profile: &str, kind: SecretKind, value: &str) -> Result<(), MailError> {
        Self::entry(profile, kind)?
            .set_password(value)
            .map_err(|err| map_error(profile, kind, err))
    }

    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), MailError> {
        match Self::entry(profile, kind)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(map_error(profile, kind, err)),
        }
    }
}

/// Вход по паролю приложения (`LOGIN`).
///
/// Пароль читается из хранилища при каждом [`ImapAuth::login`] и в памяти между входами не
/// держится: так новый пароль, сохранённый в TUI, действует без перезапуска сервера.
pub struct PasswordAuth {
    profile: String,
    username: String,
    store: Arc<dyn CredentialStore>,
}

impl PasswordAuth {
    pub fn new(
        profile: impl Into<String>,
        username: impl Into<String>,
        store: Arc<dyn CredentialStore>,
    ) -> Self {
        Self {
            profile: profile.into(),
            username: username.into(),
            store,
        }
    }
}

impl std::fmt::Debug for PasswordAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordAuth")
            .field("profile", &self.profile)
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ImapAuth for PasswordAuth {
    async fn login(&self) -> Result<ImapLogin, MailError> {
        let store = Arc::clone(&self.store);
        let profile = self.profile.clone();
        // Keychain может ждать ответа пользователя: не держим поток рантайма.
        let password =
            tokio::task::spawn_blocking(move || store.get(&profile, SecretKind::AppPassword))
                .await
                .map_err(|_| {
                    MailError::Credentials("the system keychain request failed".into())
                })??;
        match password {
            Some(password) if !password.is_empty() => Ok(ImapLogin::Password {
                username: self.username.clone(),
                password,
            }),
            _ => Err(MailError::Credentials(format!(
                "no app password is stored for profile `{}`; set it in `mail-mcp ui`",
                self.profile
            ))),
        }
    }
}

type MemoryItems = HashMap<(String, SecretKind), Zeroizing<String>>;

/// Хранилище в памяти для тестов.
#[derive(Debug, Default)]
pub struct MemoryCredentialStore {
    items: Mutex<MemoryItems>,
}

impl MemoryCredentialStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, MemoryItems>, MailError> {
        self.items
            .lock()
            .map_err(|_| MailError::Credentials("memory store is poisoned".into()))
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn get(&self, profile: &str, kind: SecretKind) -> Result<Option<Zeroizing<String>>, MailError> {
        Ok(self.lock()?.get(&(profile.to_string(), kind)).cloned())
    }

    fn set(&self, profile: &str, kind: SecretKind, value: &str) -> Result<(), MailError> {
        self.lock()?.insert(
            (profile.to_string(), kind),
            Zeroizing::new(value.to_string()),
        );
        Ok(())
    }

    fn delete(&self, profile: &str, kind: SecretKind) -> Result<(), MailError> {
        self.lock()?.remove(&(profile.to_string(), kind));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names() {
        for good in [
            "default",
            "work",
            "claude-code",
            "ci_1",
            "A1",
            &"x".repeat(64),
        ] {
            validate_profile_name(good).unwrap();
        }
        for bad in [
            "",
            "-x",
            "a b",
            "a.b",
            "..",
            "a/b",
            "a\\b",
            "a:b",
            "проф",
            "NUL",
            "com1",
            &"x".repeat(65),
        ] {
            let err = validate_profile_name(bad).unwrap_err();
            assert!(matches!(err, MailError::Config(_)), "{bad}: {err:?}");
        }
        // Управляющие символы в тексте ошибки экранируются.
        let err = validate_profile_name("a\nb").unwrap_err().to_string();
        assert!(!err.contains('\n'), "{err}");
    }

    #[test]
    fn accounts_and_kinds() {
        assert_eq!(
            KeyringCredentialStore::account("work", SecretKind::AppPassword),
            "work:app-password"
        );
        assert_eq!(
            KeyringCredentialStore::account("work", SecretKind::OAuthRefreshToken),
            "work:oauth-refresh-token"
        );
        let suffixes: std::collections::HashSet<_> = SecretKind::ALL
            .iter()
            .map(|kind| kind.account_suffix())
            .collect();
        assert_eq!(suffixes.len(), SecretKind::ALL.len());
    }

    #[test]
    fn keyring_store_rejects_bad_profile_names_before_the_keychain() {
        let store = KeyringCredentialStore;
        assert!(matches!(
            store.get("a:b", SecretKind::AppPassword),
            Err(MailError::Config(_))
        ));
        assert!(matches!(
            store.set("", SecretKind::AppPassword, "x"),
            Err(MailError::Config(_))
        ));
        assert!(matches!(
            store.delete("-x", SecretKind::AppPassword),
            Err(MailError::Config(_))
        ));
    }

    #[test]
    fn keyring_errors_are_mapped_without_values() {
        let kind = SecretKind::AppPassword;
        let err = map_error("work", kind, keyring::Error::NoEntry);
        assert!(matches!(err, MailError::Credentials(_)), "{err:?}");
        assert!(err.to_string().contains("mail-mcp ui"), "{err}");

        let err = map_error(
            "work",
            kind,
            keyring::Error::BadEncoding(b"secret-bytes".to_vec()),
        );
        let text = err.to_string();
        assert!(matches!(err, MailError::Credentials(_)), "{err:?}");
        assert!(!text.contains("secret-bytes"), "{text}");
        assert!(text.contains("app password"), "{text}");
        assert!(text.contains("`work`"), "{text}");
    }

    #[test]
    fn missing_secret_service_gets_a_hint() {
        let kind = SecretKind::OAuthRefreshToken;
        let no_bus = || keyring::Error::PlatformFailure("no session bus".into());
        let text = map_error_for("p", kind, no_bus(), true).to_string();
        assert!(text.contains("Secret Service"), "{text}");
        assert!(text.contains("dbus-run-session"), "{text}");
        assert!(text.contains("no session bus"), "{text}");
        assert!(text.contains("OAuth refresh token"), "{text}");

        let text = map_error_for(
            "p",
            kind,
            keyring::Error::NoStorageAccess("locked".into()),
            true,
        )
        .to_string();
        assert!(text.contains("Secret Service"), "{text}");

        // На macOS и Windows подсказки про D-Bus нет.
        let text = map_error_for("p", kind, no_bus(), false).to_string();
        assert!(!text.contains("Secret Service"), "{text}");
        assert!(text.contains("keychain error"), "{text}");
        let text = map_error_for(
            "p",
            kind,
            keyring::Error::NoStorageAccess("denied".into()),
            false,
        )
        .to_string();
        assert!(text.contains("not available"), "{text}");
    }

    #[test]
    fn memory_store_round_trip_and_delete_all() {
        let store = MemoryCredentialStore::default();
        assert!(
            store
                .get("work", SecretKind::AppPassword)
                .unwrap()
                .is_none()
        );
        store.set("work", SecretKind::AppPassword, "p1").unwrap();
        store
            .set("work", SecretKind::OAuthRefreshToken, "r1")
            .unwrap();
        store.set("home", SecretKind::AppPassword, "p2").unwrap();
        assert_eq!(
            store
                .get("work", SecretKind::AppPassword)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("p1")
        );
        store.delete("work", SecretKind::OAuthClientSecret).unwrap();
        store.delete_all("work").unwrap();
        for kind in SecretKind::ALL {
            assert!(store.get("work", kind).unwrap().is_none());
        }
        assert!(
            store
                .get("home", SecretKind::AppPassword)
                .unwrap()
                .is_some()
        );
    }

    fn auth(store: &Arc<MemoryCredentialStore>) -> PasswordAuth {
        PasswordAuth::new("work", "me@example.com", Arc::clone(store) as _)
    }

    #[tokio::test]
    async fn password_auth_reads_the_store_on_every_login() {
        let store = Arc::new(MemoryCredentialStore::default());
        let auth = auth(&store);

        let err = auth.login().await.unwrap_err();
        assert!(matches!(err, MailError::Credentials(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("mail-mcp ui"), "{text}");
        assert!(text.contains("`work`"), "{text}");

        store.set("work", SecretKind::AppPassword, "").unwrap();
        assert!(matches!(auth.login().await, Err(MailError::Credentials(_))));

        store.set("work", SecretKind::AppPassword, "first").unwrap();
        match auth.login().await.unwrap() {
            ImapLogin::Password { username, password } => {
                assert_eq!(username, "me@example.com");
                assert_eq!(password.as_str(), "first");
            }
            other => panic!("unexpected login {other:?}"),
        }

        // Новый пароль действует без пересоздания.
        store
            .set("work", SecretKind::AppPassword, "second")
            .unwrap();
        let login = auth.login().await.unwrap();
        let debug = format!("{login:?} {auth:?}");
        assert!(!debug.contains("second"), "{debug}");
        match login {
            ImapLogin::Password { password, .. } => assert_eq!(password.as_str(), "second"),
            other => panic!("unexpected login {other:?}"),
        }

        store.delete("work", SecretKind::AppPassword).unwrap();
        assert!(auth.login().await.is_err());
    }

    /// Проверка с настоящим системным хранилищем: запускать вручную (`cargo test -- --ignored`).
    #[test]
    #[ignore = "uses the real system keychain"]
    fn keyring_store_round_trip() {
        let store = KeyringCredentialStore;
        let profile = "mail-mcp-test-profile";
        store.delete_all(profile).unwrap();
        assert!(
            store
                .get(profile, SecretKind::AppPassword)
                .unwrap()
                .is_none()
        );
        store
            .set(profile, SecretKind::AppPassword, "value")
            .unwrap();
        assert_eq!(
            store
                .get(profile, SecretKind::AppPassword)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("value")
        );
        store.delete_all(profile).unwrap();
        store.delete(profile, SecretKind::AppPassword).unwrap();
        assert!(
            store
                .get(profile, SecretKind::AppPassword)
                .unwrap()
                .is_none()
        );
    }
}
