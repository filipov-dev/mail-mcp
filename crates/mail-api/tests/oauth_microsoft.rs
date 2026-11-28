//! OAuth Microsoft (Outlook.com, Microsoft 365): адреса с арендатором, параметры
//! авторизации, адрес возврата `localhost`, публичный клиент без секрета, `scope` в запросах
//! токенов и ротация refresh-токена.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use mail_api::MailError;
use mail_api::account::{AccountConfig, AuthMethod, Provider};
use mail_api::auth::{ImapAuth, ImapLogin};
use mail_api::credentials::{CredentialStore, MemoryCredentialStore, SecretKind};
use mail_api::oauth::{
    MICROSOFT_LOGIN_URL, MICROSOFT_SCOPE, OAuthAuth, OAuthLogin, OAuthSettings, RedirectHost,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WAIT: Duration = Duration::from_secs(5);
const CLIENT_ID: &str = "00000000-0000-0000-0000-000000000001";
const TENANT: &str = "contoso.onmicrosoft.com";

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

/// Настройки Microsoft с эндпоинтом токенов на `wiremock`: путь (с арендатором) тот же, что
/// у настоящего адреса, меняется только сервер.
fn settings_on(server: &MockServer, tenant: Option<&str>) -> OAuthSettings {
    let settings = OAuthSettings::microsoft(tenant).unwrap();
    let token_url = settings
        .token_url
        .replace(MICROSOFT_LOGIN_URL, &server.uri());
    let authorize_url = settings.authorize_url.clone();
    settings.with_endpoints(&authorize_url, &token_url)
}

fn outlook_account(tenant: Option<&str>) -> AccountConfig {
    AccountConfig {
        provider: Provider::Outlook,
        host: "outlook.office365.com".into(),
        port: 993,
        username: "user@example.com".into(),
        auth: AuthMethod::OAuth,
        oauth_client_id: Some(CLIENT_ID.into()),
        oauth_tenant: tenant.map(str::to_owned),
        authserv_ids: Vec::new(),
    }
}

/// Возврат браузера так, как его шлёт браузер после `http://localhost:<порт>`: соединение
/// на loopback, `Host: localhost:<порт>`, путь `/` (Microsoft дописывает косую черту).
async fn browser_get_localhost(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[test]
fn endpoints_and_scope() {
    let common = OAuthSettings::microsoft(None).unwrap();
    assert_eq!(common.provider, Provider::Outlook);
    assert_eq!(
        common.authorize_url,
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
    );
    assert_eq!(
        common.token_url,
        "https://login.microsoftonline.com/common/oauth2/v2.0/token"
    );
    assert_eq!(
        common.scope,
        "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
    );
    assert_eq!(common.scope, MICROSOFT_SCOPE);
    assert!(common.authorize_params.is_empty());
    assert_eq!(common.redirect_host, RedirectHost::Localhost);
    assert!(common.public_client);
    assert!(common.scope_in_token_requests);
    assert_eq!(OAuthSettings::microsoft(Some("  ")).unwrap(), common);
    assert_eq!(OAuthSettings::for_provider(Provider::Outlook), Some(common));

    let org = OAuthSettings::microsoft(Some(TENANT)).unwrap();
    assert_eq!(
        org.authorize_url,
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/authorize"
    );
    assert_eq!(
        org.token_url,
        "https://login.microsoftonline.com/contoso.onmicrosoft.com/oauth2/v2.0/token"
    );
    for tenant in [
        "organizations",
        "consumers",
        "9188040d-6c67-4c5b-b112-36a304b66dad",
    ] {
        let settings = OAuthSettings::microsoft(Some(tenant)).unwrap();
        assert!(
            settings.token_url.contains(&format!("/{tenant}/oauth2/")),
            "{tenant}"
        );
    }

    // Арендатор попадает в путь адреса: ни разделителей, ни кодирования.
    let long = "a".repeat(254);
    for bad in [
        "contoso/../x",
        "a?b",
        "a#b",
        "a%2Fb",
        "a b",
        "..",
        ".contoso",
        "contoso-",
        "кот.рф",
        long.as_str(),
    ] {
        let err = OAuthSettings::microsoft(Some(bad)).unwrap_err();
        assert!(matches!(err, MailError::Config(_)), "{bad}: {err:?}");
        assert!(mail_api::oauth::check_tenant(bad).is_err(), "{bad}");
    }

    // Остальные провайдеры — прежний адрес возврата и секрет клиента.
    for settings in [OAuthSettings::gmail(), OAuthSettings::yandex()] {
        assert_eq!(settings.redirect_host, RedirectHost::Loopback);
        assert!(!settings.public_client);
        assert!(!settings.scope_in_token_requests);
    }
    assert_eq!(
        RedirectHost::Localhost.redirect_uri(5000),
        "http://localhost:5000"
    );
    assert_eq!(
        RedirectHost::Loopback.redirect_uri(5000),
        "http://127.0.0.1:5000"
    );
}

#[test]
fn settings_for_account_use_its_tenant() {
    let settings = OAuthSettings::for_account(&outlook_account(Some(TENANT)))
        .unwrap()
        .unwrap();
    assert!(settings.authorize_url.contains("/contoso.onmicrosoft.com/"));
    let settings = OAuthSettings::for_account(&outlook_account(None))
        .unwrap()
        .unwrap();
    assert!(settings.authorize_url.contains("/common/"));
    let err = OAuthSettings::for_account(&outlook_account(Some("a/b"))).unwrap_err();
    assert!(
        err.to_string().contains("invalid Microsoft tenant"),
        "{err}"
    );

    // У других провайдеров поле арендатора ничего не меняет.
    let mut gmail = outlook_account(Some(TENANT));
    gmail.provider = Provider::Gmail;
    assert_eq!(
        OAuthSettings::for_account(&gmail).unwrap(),
        Some(OAuthSettings::gmail())
    );
    let mut icloud = gmail;
    icloud.provider = Provider::Icloud;
    assert_eq!(OAuthSettings::for_account(&icloud).unwrap(), None);

    assert!(Provider::Outlook.supports_oauth());
    assert_eq!(
        Provider::Outlook.default_imap_host(),
        Some("outlook.office365.com")
    );
}

#[test]
fn from_account_checks_the_tenant() {
    let store: Arc<dyn CredentialStore> = Arc::new(MemoryCredentialStore::default());
    assert!(OAuthAuth::from_account(store.clone(), "p", &outlook_account(None)).is_ok());
    assert!(OAuthAuth::from_account(store.clone(), "p", &outlook_account(Some(TENANT))).is_ok());
    let err = OAuthAuth::from_account(store, "p", &outlook_account(Some("x?y"))).unwrap_err();
    assert!(matches!(err, MailError::Config(_)), "{err:?}");
}

#[tokio::test]
async fn full_login_with_localhost_redirect_and_no_secret() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{TENANT}/oauth2/v2.0/token")))
        .and(body_string_contains("grant_type=authorization_code"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "Bearer",
            "scope": "https://outlook.office.com/IMAP.AccessAsUser.All",
            "expires_in": 3599,
            "ext_expires_in": 3599,
            "access_token": "access-SECRET-1",
            "refresh_token": "refresh-SECRET-1"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // Секрет, оставшийся от другого провайдера, публичному клиенту не отправляется.
    let store = Arc::new(MemoryCredentialStore::default());
    store
        .set("work", SecretKind::OAuthClientSecret, "stale-SECRET")
        .unwrap();
    let login = OAuthLogin::start(settings_on(&server, Some(TENANT)), CLIENT_ID)
        .await
        .unwrap()
        .with_login_hint("user@example.com");

    let redirect = url::Url::parse(&login.redirect_uri()).unwrap();
    assert_eq!(redirect.scheme(), "http");
    assert_eq!(redirect.host_str(), Some("localhost"));
    let port = redirect.port().unwrap();
    assert_ne!(port, 0);
    assert!(format!("{login:?}").contains("http://localhost:"));

    let url = url::Url::parse(&login.authorization_url()).unwrap();
    assert_eq!(url.host_str(), Some("login.microsoftonline.com"));
    assert_eq!(url.path(), format!("/{TENANT}/oauth2/v2.0/authorize"));
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["client_id"], CLIENT_ID);
    assert_eq!(params["scope"], MICROSOFT_SCOPE);
    assert_eq!(params["redirect_uri"], format!("http://localhost:{port}"));
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["login_hint"], "user@example.com");
    assert!(!params.contains_key("access_type"));
    assert!(!params.contains_key("prompt"));
    let state = params["state"].clone();

    let store_dyn: Arc<dyn CredentialStore> = store.clone();
    let target = format!("/?code=M.C507_SECRET&state={state}");
    let (tokens, page) = tokio::join!(
        login.finish_and_store(store_dyn, "work", WAIT),
        browser_get_localhost(port, &target)
    );
    let tokens = tokens.unwrap();
    assert_eq!(tokens.access_token.as_str(), "access-SECRET-1");
    assert_eq!(tokens.expires_in, Some(Duration::from_secs(3599)));
    assert!(page.contains("Signed in"), "{page}");
    assert_eq!(
        store
            .get("work", SecretKind::OAuthRefreshToken)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("refresh-SECRET-1")
    );

    let requests = server.received_requests().await.unwrap();
    let body = form(&requests[0].body);
    assert_eq!(body["grant_type"], "authorization_code");
    assert_eq!(body["code"], "M.C507_SECRET");
    assert_eq!(body["client_id"], CLIENT_ID);
    assert_eq!(body["redirect_uri"], params["redirect_uri"]);
    assert_eq!(body["scope"], MICROSOFT_SCOPE);
    let pkce = mail_api::oauth::Pkce::from_verifier(&body["code_verifier"]).unwrap();
    assert_eq!(pkce.challenge(), params["code_challenge"]);
    assert!(!body.contains_key("client_secret"), "{body:?}");
}

#[tokio::test]
async fn refresh_sends_scope_and_stores_the_rotated_token() {
    let server = MockServer::start().await;
    // Microsoft выдаёт новый refresh-токен при каждом обновлении.
    Mock::given(method("POST"))
        .and(path("/common/oauth2/v2.0/token"))
        .and(body_string_contains("refresh_token=refresh-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "Bearer",
            "expires_in": 3599,
            "access_token": "access-SECRET-2",
            "refresh_token": "refresh-2"
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/common/oauth2/v2.0/token"))
        .and(body_string_contains("refresh_token=refresh-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "token_type": "Bearer",
            "expires_in": 3599,
            "access_token": "access-SECRET-3",
            "refresh_token": "refresh-3"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let store = Arc::new(MemoryCredentialStore::default());
    store
        .set("p", SecretKind::OAuthRefreshToken, "refresh-1")
        .unwrap();
    store
        .set("p", SecretKind::OAuthClientSecret, "stale-SECRET")
        .unwrap();
    let auth = OAuthAuth::new(
        store.clone(),
        "p",
        "user@example.com",
        settings_on(&server, None),
        CLIENT_ID,
    )
    .unwrap();

    let refreshed = |login: ImapLogin| match login {
        ImapLogin::XOAuth2 {
            username,
            access_token,
        } => {
            // Логин XOAUTH2 — адрес ящика.
            assert_eq!(username, "user@example.com");
            access_token.to_string()
        }
        other => panic!("unexpected login {other:?}"),
    };
    assert_eq!(refreshed(auth.login().await.unwrap()), "access-SECRET-2");
    let saved = |store: &MemoryCredentialStore| {
        store
            .get("p", SecretKind::OAuthRefreshToken)
            .unwrap()
            .map(|t| t.to_string())
    };
    assert_eq!(saved(&store).as_deref(), Some("refresh-2"));
    // Следующее обновление — уже новым refresh-токеном.
    auth.rejected().await;
    assert_eq!(refreshed(auth.login().await.unwrap()), "access-SECRET-3");
    assert_eq!(saved(&store).as_deref(), Some("refresh-3"));

    for request in server.received_requests().await.unwrap() {
        let body = form(&request.body);
        assert_eq!(body["grant_type"], "refresh_token");
        assert_eq!(body["client_id"], CLIENT_ID);
        assert_eq!(body["scope"], MICROSOFT_SCOPE);
        assert!(!body.contains_key("client_secret"), "{body:?}");
    }
}

#[tokio::test]
async fn microsoft_errors_are_single_line_and_without_secrets() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "error_description": "AADSTS70000: The provided value for the 'refresh_token' is \
                                  invalid.\r\nTrace ID: 00000000-0000-0000-0000-000000000000",
            "error_codes": [70000]
        })))
        .mount(&server)
        .await;
    let store = Arc::new(MemoryCredentialStore::default());
    store
        .set("p", SecretKind::OAuthRefreshToken, "refresh-SECRET")
        .unwrap();
    let auth = OAuthAuth::new(
        store,
        "p",
        "user@example.com",
        settings_on(&server, None),
        CLIENT_ID,
    )
    .unwrap();
    let err = auth.login().await.unwrap_err();
    assert!(matches!(err, MailError::Auth(_)), "{err:?}");
    let text = err.to_string();
    assert!(text.contains("sign in to the mailbox again"), "{text}");
    // Подсказка про статус Testing — только для Gmail.
    assert!(!text.contains("7 days"), "{text}");
    assert!(!text.contains("SECRET"), "{text}");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "invalid_client",
            "error_description": "AADSTS7000218: The request body must contain the following \
                                  parameter: 'client_assertion' or 'client_secret'.\r\nTrace ID: x"
        })))
        .mount(&server)
        .await;
    let client = mail_api::oauth::TokenClient::new(settings_on(&server, None)).unwrap();
    let err = client
        .refresh(
            &mail_api::oauth::ClientCredentials::new(CLIENT_ID, None),
            "refresh-SECRET",
        )
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("AADSTS7000218"), "{text}");
    assert!(!text.contains('\r') && !text.contains('\n'), "{text:?}");
}
