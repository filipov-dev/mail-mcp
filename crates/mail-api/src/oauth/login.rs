//! Вход через OAuth: адрес авторизации, ожидание возврата браузера, обмен кода и
//! сохранение refresh-токена.

use std::sync::Arc;
use std::time::Duration;

use url::Url;
use zeroize::Zeroizing;

use super::callback::{AuthorizationCode, CallbackListener};
use super::imap_auth::store_call;
use super::pkce::{Pkce, random_token};
use super::token::{ClientCredentials, TokenClient, Tokens};
use super::{OAuthSettings, check_client_id, endpoint_url};
use crate::MailError;
use crate::credentials::{CredentialStore, SecretKind};

/// Сколько ждать возврата браузера по умолчанию.
pub const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(300);

/// Начатый вход: приёмник уже слушает, адрес авторизации готов.
///
/// ```no_run
/// # async fn run(store: std::sync::Arc<dyn mail_api::credentials::CredentialStore>)
/// # -> Result<(), mail_api::MailError> {
/// use mail_api::oauth::{DEFAULT_LOGIN_TIMEOUT, OAuthLogin, OAuthSettings};
///
/// let login = OAuthLogin::start(OAuthSettings::gmail(), "client-id.apps.googleusercontent.com")
///     .await?
///     .with_login_hint("user@gmail.com");
/// let url = login.authorization_url(); // TUI открывает его в браузере
/// # let _ = url;
/// login
///     .finish_and_store(store, "work", DEFAULT_LOGIN_TIMEOUT)
///     .await?;
/// # Ok(()) }
/// ```
pub struct OAuthLogin {
    tokens: TokenClient,
    authorize_url: Url,
    client_id: String,
    pkce: Pkce,
    state: Zeroizing<String>,
    login_hint: Option<String>,
    listener: CallbackListener,
}

impl std::fmt::Debug for OAuthLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `state` и verifier PKCE не показываются.
        f.debug_struct("OAuthLogin")
            .field("provider", &self.tokens.settings().provider)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri())
            .finish_non_exhaustive()
    }
}

impl OAuthLogin {
    /// Начинает вход: приёмник на `127.0.0.1` со случайным портом.
    pub async fn start(settings: OAuthSettings, client_id: &str) -> Result<Self, MailError> {
        Self::start_on_port(settings, client_id, 0).await
    }

    /// Начинает вход с приёмником на заданном порту (`0` — случайный): для провайдеров,
    /// которые сравнивают redirect URI с зарегистрированным вместе с портом.
    pub async fn start_on_port(
        settings: OAuthSettings,
        client_id: &str,
        port: u16,
    ) -> Result<Self, MailError> {
        check_client_id(client_id)?;
        let authorize_url = endpoint_url(&settings.authorize_url, "authorization")?;
        let tokens = TokenClient::new(settings)?;
        let listener = CallbackListener::bind(port).await?;
        Ok(Self {
            tokens,
            authorize_url,
            client_id: client_id.to_string(),
            pkce: Pkce::generate(),
            state: random_token(16),
            login_hint: None,
            listener,
        })
    }

    /// Подсказка провайдеру, каким аккаунтом входить (`login_hint`, обычно адрес ящика).
    pub fn with_login_hint(mut self, login_hint: &str) -> Self {
        let hint = login_hint.trim();
        self.login_hint = (!hint.is_empty()).then(|| hint.to_string());
        self
    }

    /// Redirect URI приёмника в том виде, в каком его ждёт провайдер (его же нужно указать
    /// в настройках OAuth-клиента, если провайдер требует): `127.0.0.1` или `localhost`
    /// ([`super::RedirectHost`]) и порт приёмника.
    pub fn redirect_uri(&self) -> String {
        self.tokens
            .settings()
            .redirect_host
            .redirect_uri(self.listener.port())
    }

    /// Адрес авторизации для браузера.
    pub fn authorization_url(&self) -> String {
        let settings = self.tokens.settings();
        let redirect_uri = self.redirect_uri();
        let mut url = self.authorize_url.clone();
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("scope", &settings.scope)
                .append_pair("state", &self.state)
                .append_pair("code_challenge", self.pkce.challenge())
                .append_pair("code_challenge_method", self.pkce.method());
            for (key, value) in &settings.authorize_params {
                query.append_pair(key, value);
            }
            if let Some(hint) = &self.login_hint {
                query.append_pair("login_hint", hint);
            }
        }
        url.into()
    }

    /// Ждёт возврата браузера и меняет код на токены.
    pub async fn finish(
        self,
        client_secret: Option<&str>,
        timeout: Duration,
    ) -> Result<Tokens, MailError> {
        let code = self.listener.wait_for_code(&self.state, timeout).await?;
        self.exchange(&code, client_secret).await
    }

    /// Ждёт возврата браузера, меняет код на токены и сохраняет refresh-токен профиля
    /// (заменяя прежний). Секрет клиента берётся из хранилища
    /// ([`SecretKind::OAuthClientSecret`]), если он там есть, поэтому TUI сохраняет его
    /// до вызова.
    pub async fn finish_and_store(
        self,
        store: Arc<dyn CredentialStore>,
        profile: &str,
        timeout: Duration,
    ) -> Result<Tokens, MailError> {
        let code = self.listener.wait_for_code(&self.state, timeout).await?;
        let owned_profile = profile.to_string();
        let secret = store_call(store.clone(), move |s| {
            s.get(&owned_profile, SecretKind::OAuthClientSecret)
        })
        .await?;
        let tokens = self
            .exchange(&code, secret.as_deref().map(String::as_str))
            .await?;
        let Some(refresh) = tokens.refresh_token.clone() else {
            return Err(MailError::OAuth(
                "the provider returned no refresh token, so the sign-in cannot be kept; revoke \
                 the app's access in the account settings and sign in again"
                    .into(),
            ));
        };
        let owned_profile = profile.to_string();
        store_call(store, move |s| {
            s.set(&owned_profile, SecretKind::OAuthRefreshToken, &refresh)
        })
        .await?;
        Ok(tokens)
    }

    async fn exchange(
        &self,
        code: &AuthorizationCode,
        client_secret: Option<&str>,
    ) -> Result<Tokens, MailError> {
        let client = ClientCredentials::new(&self.client_id, client_secret);
        self.tokens
            .exchange_code(
                &client,
                code.secret(),
                self.pkce.verifier(),
                &self.redirect_uri(),
            )
            .await
    }
}
