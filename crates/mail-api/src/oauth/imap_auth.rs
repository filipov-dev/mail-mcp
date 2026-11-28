//! [`ImapAuth`] для OAuth: свежий access-токен из refresh-токена профиля.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Mutex;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::token::{ClientCredentials, TokenClient};
use super::{OAuthSettings, check_client_id};
use crate::MailError;
use crate::account::{AccountConfig, AuthMethod};
use crate::auth::{ImapAuth, ImapLogin};
use crate::credentials::{CredentialStore, SecretKind};

/// За сколько до истечения обновлять access-токен: между выдачей токена и командой
/// `AUTHENTICATE` проходит подключение и TLS.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// Срок жизни, если провайдер его не сообщил (обычно час).
const DEFAULT_LIFETIME: Duration = Duration::from_secs(3600);

struct CachedToken {
    access_token: Zeroizing<String>,
    /// Когда обновить (срок жизни минус [`REFRESH_MARGIN`]).
    refresh_at: Instant,
}

/// Вход в IMAP через XOAUTH2 для профиля.
///
/// Refresh-токен и секрет клиента читаются из хранилища при каждом обновлении (TUI мог
/// заменить их, пока сервер работает); access-токен — только в памяти.
pub struct OAuthAuth {
    store: Arc<dyn CredentialStore>,
    profile: String,
    username: String,
    client_id: String,
    tokens: TokenClient,
    cache: Mutex<Option<CachedToken>>,
}

impl std::fmt::Debug for OAuthAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthAuth")
            .field("profile", &self.profile)
            .field("username", &self.username)
            .field("provider", &self.tokens.settings().provider)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl OAuthAuth {
    pub fn new(
        store: Arc<dyn CredentialStore>,
        profile: &str,
        username: &str,
        settings: OAuthSettings,
        client_id: &str,
    ) -> Result<Self, MailError> {
        check_client_id(client_id)?;
        Ok(Self {
            store,
            profile: profile.to_string(),
            username: username.to_string(),
            client_id: client_id.to_string(),
            tokens: TokenClient::new(settings)?,
            cache: Mutex::new(None),
        })
    }

    /// Вход для ящика профиля с [`AuthMethod::OAuth`]: настройки провайдера (для Microsoft —
    /// с арендатором ящика) и client ID из профиля.
    pub fn from_account(
        store: Arc<dyn CredentialStore>,
        profile: &str,
        account: &AccountConfig,
    ) -> Result<Self, MailError> {
        if account.auth != AuthMethod::OAuth {
            return Err(MailError::Config(format!(
                "profile `{profile}` does not sign in with OAuth"
            )));
        }
        let settings = OAuthSettings::for_account(account)?.ok_or_else(|| {
            MailError::Config(format!(
                "profile `{profile}`: the mail provider has no OAuth sign-in; use an app password"
            ))
        })?;
        let client_id = account
            .oauth_client_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                MailError::Config(format!(
                    "profile `{profile}` has no OAuth client ID; set it in `mail-mcp ui`"
                ))
            })?;
        Self::new(store, profile, &account.username, settings, client_id)
    }

    /// Новый access-токен по refresh-токену; новый refresh-токен (ротация) сохраняется.
    async fn refresh(&self) -> Result<CachedToken, MailError> {
        let profile = self.profile.clone();
        let (refresh_token, client_secret) = store_call(self.store.clone(), move |s| {
            Ok((
                s.get(&profile, SecretKind::OAuthRefreshToken)?,
                s.get(&profile, SecretKind::OAuthClientSecret)?,
            ))
        })
        .await?;
        let refresh_token = refresh_token.filter(|t| !t.is_empty()).ok_or_else(|| {
            MailError::Credentials(format!(
                "profile `{}` has no OAuth refresh token; sign in to the mailbox with OAuth in \
                 `mail-mcp ui`",
                self.profile
            ))
        })?;
        let client = ClientCredentials::new(
            &self.client_id,
            client_secret.as_deref().map(String::as_str),
        );
        let started = Instant::now();
        let tokens = self.tokens.refresh(&client, &refresh_token).await?;

        if let Some(new_refresh) = tokens.refresh_token.clone()
            && *new_refresh != *refresh_token
        {
            let profile = self.profile.clone();
            let saved = store_call(self.store.clone(), move |s| {
                s.set(&profile, SecretKind::OAuthRefreshToken, &new_refresh)
            })
            .await;
            if let Err(err) = saved {
                // Access-токен уже получен: вход продолжается, а при следующем обновлении
                // прежний refresh-токен может оказаться недействительным.
                tracing::warn!(
                    profile = %self.profile,
                    "failed to save the new OAuth refresh token: {err}"
                );
            }
        }

        let lifetime = tokens.expires_in.unwrap_or(DEFAULT_LIFETIME);
        Ok(CachedToken {
            access_token: tokens.access_token,
            refresh_at: started + lifetime.saturating_sub(REFRESH_MARGIN),
        })
    }
}

#[async_trait]
impl ImapAuth for OAuthAuth {
    async fn login(&self) -> Result<ImapLogin, MailError> {
        // Замок держится и во время обновления: параллельные входы ждут один запрос.
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref()
            && Instant::now() < cached.refresh_at
        {
            return Ok(ImapLogin::XOAuth2 {
                username: self.username.clone(),
                access_token: cached.access_token.clone(),
            });
        }
        *cache = None;
        let fresh = self.refresh().await?;
        let access_token = fresh.access_token.clone();
        *cache = Some(fresh);
        Ok(ImapLogin::XOAuth2 {
            username: self.username.clone(),
            access_token,
        })
    }

    async fn rejected(&self) {
        *self.cache.lock().await = None;
    }
}

/// Вызов синхронного хранилища вне потока runtime: системное хранилище может ждать
/// (D-Bus, запрос разблокировки).
pub(super) async fn store_call<T, F>(store: Arc<dyn CredentialStore>, f: F) -> Result<T, MailError>
where
    T: Send + 'static,
    F: FnOnce(&dyn CredentialStore) -> Result<T, MailError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || f(store.as_ref()))
        .await
        .map_err(|_| MailError::Credentials("the credential store task failed".into()))?
}
