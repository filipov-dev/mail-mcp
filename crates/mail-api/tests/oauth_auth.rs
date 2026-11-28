//! `OAuthAuth`: кэш access-токена, раннее обновление, `rejected`, ротация refresh-токена.

use std::sync::Arc;

use mail_api::MailError;
use mail_api::account::{AccountConfig, AuthMethod, Provider};
use mail_api::auth::{ImapAuth, ImapLogin};
use mail_api::credentials::{CredentialStore, MemoryCredentialStore, SecretKind};
use mail_api::oauth::{OAuthAuth, OAuthSettings};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn store_with_refresh(token: &str) -> Arc<MemoryCredentialStore> {
    let store = Arc::new(MemoryCredentialStore::default());
    store
        .set("p", SecretKind::OAuthRefreshToken, token)
        .unwrap();
    store
}

fn auth(server: &MockServer, store: Arc<MemoryCredentialStore>) -> OAuthAuth {
    let settings = OAuthSettings::gmail()
        .with_endpoints("https://a.example.test", &format!("{}/token", server.uri()));
    OAuthAuth::new(store, "p", "user@gmail.com", settings, "client").unwrap()
}

async fn mount_refresh(server: &MockServer, expires_in: u64, calls: u64) {
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-SECRET",
            "expires_in": expires_in,
            "token_type": "Bearer"
        })))
        .expect(calls)
        .mount(server)
        .await;
}

fn token_of(login: ImapLogin) -> String {
    match login {
        ImapLogin::XOAuth2 {
            username,
            access_token,
        } => {
            assert_eq!(username, "user@gmail.com");
            access_token.to_string()
        }
        other => panic!("unexpected login {other:?}"),
    }
}

#[tokio::test]
async fn caches_access_token() {
    let server = MockServer::start().await;
    mount_refresh(&server, 3600, 1).await;
    let auth = auth(&server, store_with_refresh("refresh-1"));
    assert_eq!(token_of(auth.login().await.unwrap()), "access-SECRET");
    assert_eq!(token_of(auth.login().await.unwrap()), "access-SECRET");
    assert!(!format!("{auth:?}").contains("SECRET"));
}

#[tokio::test]
async fn refreshes_before_expiry() {
    // Срок жизни меньше запаса в 60 с: каждый вход обновляет токен.
    let server = MockServer::start().await;
    mount_refresh(&server, 30, 2).await;
    let auth = auth(&server, store_with_refresh("refresh-1"));
    auth.login().await.unwrap();
    auth.login().await.unwrap();
}

#[tokio::test]
async fn rejected_forces_refresh() {
    let server = MockServer::start().await;
    mount_refresh(&server, 3600, 2).await;
    let auth = auth(&server, store_with_refresh("refresh-1"));
    auth.login().await.unwrap();
    auth.rejected().await;
    auth.login().await.unwrap();
}

#[tokio::test]
async fn stores_rotated_refresh_token_and_sends_secret() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("refresh_token=refresh-1"))
        .and(body_string_contains("client_secret=the-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-2",
            "expires_in": 3600,
            "refresh_token": "refresh-2"
        })))
        .expect(1)
        .mount(&server)
        .await;
    let store = store_with_refresh("refresh-1");
    store
        .set("p", SecretKind::OAuthClientSecret, "the-secret")
        .unwrap();
    let auth = auth(&server, store.clone());
    assert_eq!(token_of(auth.login().await.unwrap()), "access-2");
    assert_eq!(
        store
            .get("p", SecretKind::OAuthRefreshToken)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("refresh-2")
    );
}

#[tokio::test]
async fn missing_refresh_token() {
    let server = MockServer::start().await;
    let auth = auth(&server, Arc::new(MemoryCredentialStore::default()));
    let err = auth.login().await.unwrap_err();
    assert!(matches!(err, MailError::Credentials(_)), "{err:?}");
    assert!(err.to_string().contains("mail-mcp ui"), "{err}");
}

#[tokio::test]
async fn revoked_refresh_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_json(
            serde_json::json!({"error": "invalid_grant", "error_description": "Bad Request"}),
        ))
        .mount(&server)
        .await;
    let auth = auth(&server, store_with_refresh("refresh-SECRET"));
    let err = auth.login().await.unwrap_err();
    assert!(matches!(err, MailError::Auth(_)), "{err:?}");
    assert!(err.to_string().contains("7 days"), "{err}");
    assert!(!err.to_string().contains("SECRET"), "{err}");
}

#[test]
fn from_account_checks_profile() {
    let store: Arc<dyn CredentialStore> = Arc::new(MemoryCredentialStore::default());
    let mut account = AccountConfig {
        provider: Provider::Yandex,
        host: "imap.yandex.ru".into(),
        port: 993,
        username: "user@yandex.ru".into(),
        auth: AuthMethod::OAuth,
        oauth_client_id: Some("yandex-client".into()),
        oauth_tenant: None,
        authserv_ids: Vec::new(),
    };
    assert!(OAuthAuth::from_account(store.clone(), "p", &account).is_ok());

    account.oauth_client_id = None;
    let err = OAuthAuth::from_account(store.clone(), "p", &account).unwrap_err();
    assert!(err.to_string().contains("no OAuth client ID"), "{err}");

    account.oauth_client_id = Some("c".into());
    account.provider = Provider::Icloud;
    let err = OAuthAuth::from_account(store.clone(), "p", &account).unwrap_err();
    assert!(err.to_string().contains("app password"), "{err}");

    account.provider = Provider::Gmail;
    account.auth = AuthMethod::AppPassword;
    let err = OAuthAuth::from_account(store, "p", &account).unwrap_err();
    assert!(
        err.to_string().contains("does not sign in with OAuth"),
        "{err}"
    );
}
