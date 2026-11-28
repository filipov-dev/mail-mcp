//! Эндпоинт токенов: обмен кода авторизации и обновление access-токена.
//!
//! Запросы — `application/x-www-form-urlencoded` (RFC 6749, раздел 4.1.3 и 6). Ответы и
//! тела запросов содержат секреты, поэтому в ошибки попадают только HTTP-статус, код
//! ошибки OAuth и её описание, если в нём нет ни одного из отправленных секретов.

use std::time::Duration;

use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use super::{OAuthSettings, check_client_id, endpoint_url};
use crate::MailError;
use crate::account::Provider;

/// Тайм-аут запроса к эндпоинту токенов.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Предел размера ответа: ответ с токенами — сотни байт.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// Предел длины описания ошибки в тексте ошибки.
const MAX_DESCRIPTION_CHARS: usize = 200;

/// OAuth-клиент пользователя: идентификатор и, если провайдер его требует, секрет.
#[derive(Clone)]
pub struct ClientCredentials {
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
}

impl ClientCredentials {
    pub fn new(client_id: &str, client_secret: Option<&str>) -> Self {
        Self {
            client_id: client_id.to_string(),
            client_secret: client_secret
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_string())),
        }
    }
}

impl std::fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .finish()
    }
}

/// Токены из ответа провайдера.
pub struct Tokens {
    /// Access-токен: только в памяти.
    pub access_token: Zeroizing<String>,
    /// Срок жизни access-токена, если провайдер его сообщил.
    pub expires_in: Option<Duration>,
    /// Refresh-токен, если провайдер его прислал (при обновлении — только при ротации).
    pub refresh_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_in", &self.expires_in)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .finish_non_exhaustive()
    }
}

/// Вид запроса: от него зависит смысл `invalid_grant`.
#[derive(Clone, Copy)]
enum Grant {
    AuthorizationCode,
    RefreshToken,
}

/// Клиент эндпоинта токенов провайдера.
#[derive(Clone)]
pub struct TokenClient {
    http: reqwest::Client,
    settings: OAuthSettings,
    token_url: Url,
}

impl std::fmt::Debug for TokenClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenClient")
            .field("provider", &self.settings.provider)
            .field("token_url", &self.settings.token_url)
            .finish_non_exhaustive()
    }
}

impl TokenClient {
    pub fn new(settings: OAuthSettings) -> Result<Self, MailError> {
        let token_url = endpoint_url(&settings.token_url, "token")?;
        crate::tls::install_crypto_provider();
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            // Перенаправление POST с секретами на другой адрес не следуем.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("mail-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| {
                MailError::Connection(format!(
                    "failed to create the HTTP client: {}",
                    error_chain(&err)
                ))
            })?;
        Ok(Self {
            http,
            settings,
            token_url,
        })
    }

    pub fn settings(&self) -> &OAuthSettings {
        &self.settings
    }

    /// Обмен кода авторизации на токены (с `code_verifier` PKCE).
    pub async fn exchange_code(
        &self,
        client: &ClientCredentials,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<Tokens, MailError> {
        check_client_id(&client.client_id)?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", code_verifier),
            ("redirect_uri", redirect_uri),
            ("client_id", &client.client_id),
        ];
        self.add_client_fields(&mut form, client);
        let mut secrets = vec![code, code_verifier];
        secrets.extend(client.client_secret.as_deref().map(String::as_str));
        self.request(&form, Grant::AuthorizationCode, &secrets)
            .await
    }

    /// Новый access-токен по refresh-токену.
    pub async fn refresh(
        &self,
        client: &ClientCredentials,
        refresh_token: &str,
    ) -> Result<Tokens, MailError> {
        check_client_id(&client.client_id)?;
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", &client.client_id),
        ];
        self.add_client_fields(&mut form, client);
        let mut secrets = vec![refresh_token];
        secrets.extend(client.client_secret.as_deref().map(String::as_str));
        self.request(&form, Grant::RefreshToken, &secrets).await
    }

    /// Секрет клиента (кроме публичных клиентов) и `scope`, если провайдер ждёт его и в
    /// запросах токенов ([`OAuthSettings::scope_in_token_requests`]).
    fn add_client_fields<'a>(
        &'a self,
        form: &mut Vec<(&'static str, &'a str)>,
        client: &'a ClientCredentials,
    ) {
        if self.settings.scope_in_token_requests {
            form.push(("scope", &self.settings.scope));
        }
        if let Some(secret) = &client.client_secret
            && !self.settings.public_client
        {
            form.push(("client_secret", secret));
        }
    }

    async fn request(
        &self,
        form: &[(&str, &str)],
        grant: Grant,
        secrets: &[&str],
    ) -> Result<Tokens, MailError> {
        let mut response = self
            .http
            .post(self.token_url.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .form(form)
            .send()
            .await
            .map_err(send_error)?;
        let status = response.status();
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(send_error)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(MailError::OAuth(format!(
                    "token endpoint returned a too large response (HTTP {})",
                    status.as_u16()
                )));
            }
            body.extend_from_slice(&chunk);
        }
        if status.is_success() {
            parse_tokens(&body)
        } else {
            Err(token_error(
                status.as_u16(),
                &body,
                grant,
                self.settings.provider,
                secrets,
            ))
        }
    }
}

#[derive(Deserialize)]
struct RawTokens {
    access_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<serde_json::Value>,
    #[serde(default)]
    refresh_token: Option<String>,
}

fn parse_tokens(body: &[u8]) -> Result<Tokens, MailError> {
    let raw: RawTokens = serde_json::from_slice(body)
        .map_err(|_| MailError::OAuth("token endpoint returned an invalid response".into()))?;
    let access_token = Zeroizing::new(raw.access_token.unwrap_or_default());
    let refresh_token = raw
        .refresh_token
        .filter(|t| !t.is_empty())
        .map(Zeroizing::new);
    if access_token.is_empty() {
        return Err(MailError::OAuth(
            "token endpoint returned no access token".into(),
        ));
    }
    if let Some(kind) = raw.token_type
        && !kind.eq_ignore_ascii_case("bearer")
    {
        return Err(MailError::OAuth(format!(
            "token endpoint returned an unsupported token type `{}`",
            safe_text(&kind, &[])
        )));
    }
    // Срок жизни — число секунд; некоторые провайдеры присылают его строкой.
    let expires_in = match raw.expires_in {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
    .map(Duration::from_secs);
    Ok(Tokens {
        access_token,
        expires_in,
        refresh_token,
    })
}

#[derive(Deserialize)]
struct RawError {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn token_error(
    status: u16,
    body: &[u8],
    grant: Grant,
    provider: Provider,
    secrets: &[&str],
) -> MailError {
    let raw: Option<RawError> = serde_json::from_slice(body).ok();
    let Some(code) = raw
        .as_ref()
        .and_then(|r| r.error.as_deref())
        .map(error_code)
        .filter(|c| !c.is_empty())
    else {
        return MailError::OAuth(format!("token endpoint returned HTTP {status}"));
    };
    let description = raw
        .as_ref()
        .and_then(|r| r.error_description.as_deref())
        .map(|d| safe_text(d, secrets))
        .filter(|d| !d.is_empty())
        .map(|d| format!(": {d}"))
        .unwrap_or_default();
    match (code.as_str(), grant) {
        ("invalid_grant", Grant::RefreshToken) => MailError::Auth(revoked_message(provider)),
        ("invalid_grant" | "bad_verification_code", Grant::AuthorizationCode) => {
            MailError::OAuth(format!(
                "the authorization code was rejected ({code}{description}); it has expired or \
                 was already used: start the sign-in again"
            ))
        }
        ("invalid_client" | "unauthorized_client", _) => MailError::OAuth(format!(
            "the OAuth client was rejected ({code}{description}); check the client ID and \
             client secret of the profile in `mail-mcp ui`"
        )),
        _ => MailError::OAuth(format!(
            "token endpoint returned HTTP {status} ({code}{description})"
        )),
    }
}

/// Текст для отозванного или истёкшего refresh-токена.
fn revoked_message(provider: Provider) -> String {
    let mut message = "the OAuth refresh token was revoked or has expired (invalid_grant); sign \
                       in to the mailbox again in `mail-mcp ui`"
        .to_string();
    if provider == Provider::Gmail {
        message.push_str(
            ". Gmail: while the OAuth client's app is in the Testing publishing status, Google \
             expires its refresh tokens after 7 days; publish the app (In production) to keep \
             the sign-in",
        );
    }
    message
}

/// Код ошибки OAuth: только `[A-Za-z0-9_.-]` (RFC 6749 допускает печатный ASCII).
fn error_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

/// Описание ошибки от провайдера: одна строка без управляющих символов, не длиннее
/// предела; если в нём встречается отправленный секрет — описание скрывается целиком.
fn safe_text(text: &str, secrets: &[&str]) -> String {
    if secrets.iter().any(|s| !s.is_empty() && text.contains(s)) {
        return "[redacted]".into();
    }
    let mut out: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DESCRIPTION_CHARS)
        .collect();
    if text.chars().count() > MAX_DESCRIPTION_CHARS {
        out.push('…');
    }
    out.trim().to_string()
}

fn send_error(err: reqwest::Error) -> MailError {
    if err.is_timeout() {
        MailError::Timeout("OAuth token request timed out".into())
    } else {
        MailError::Connection(format!(
            "OAuth token request failed: {}",
            error_chain(&err.without_url())
        ))
    }
}

/// Текст ошибки с причинами: у `reqwest` сама ошибка — «error sending request», а суть
/// («connection refused», ошибка TLS) — в `source()`.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn description_with_secret_is_hidden() {
        assert_eq!(safe_text("bad code abc123", &["abc123"]), "[redacted]");
        assert_eq!(safe_text("Bad\nRequest", &["zzz"]), "Bad Request");
        assert_eq!(safe_text("x", &[""]), "x");
        let long = "a".repeat(500);
        assert_eq!(
            safe_text(&long, &[]).chars().count(),
            MAX_DESCRIPTION_CHARS + 1
        );
    }

    #[test]
    fn error_code_is_sanitized() {
        assert_eq!(error_code("invalid_grant"), "invalid_grant");
        assert_eq!(error_code("bad`code\n<x>"), "badcodex");
    }

    #[test]
    fn expires_in_as_string() {
        let tokens =
            parse_tokens(br#"{"access_token":"a","expires_in":"120","token_type":"Bearer"}"#)
                .unwrap();
        assert_eq!(tokens.expires_in, Some(Duration::from_secs(120)));
        assert!(tokens.refresh_token.is_none());
    }

    #[test]
    fn unsupported_token_type() {
        let err = parse_tokens(br#"{"access_token":"a","token_type":"mac"}"#).unwrap_err();
        assert!(err.to_string().contains("unsupported token type"), "{err}");
        let err = parse_tokens(br#"{"token_type":"bearer"}"#).unwrap_err();
        assert!(err.to_string().contains("no access token"), "{err}");
    }
}
