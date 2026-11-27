//! Локальный приёмник возврата браузера и вход целиком.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use mail_api::MailError;
use mail_api::credentials::{CredentialStore, MemoryCredentialStore, SecretKind};
use mail_api::oauth::{CallbackListener, OAuthLogin, OAuthSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const WAIT: Duration = Duration::from_secs(5);

/// Запрос браузера: строка запроса и ответ приёмника целиком.
async fn browser_get(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: test\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn receives_code() {
    let listener = CallbackListener::bind(0).await.unwrap();
    let port = listener.port();
    assert_ne!(port, 0);
    assert_eq!(listener.redirect_uri(), format!("http://127.0.0.1:{port}"));

    let (code, (favicon, page)) = tokio::join!(listener.wait_for_code("st-1", WAIT), async {
        // Посторонний запрос не завершает ожидание.
        let favicon = browser_get(port, "/favicon.ico").await;
        let page = browser_get(port, "/?state=st-1&code=4%2F0Ab-c%3D&scope=x").await;
        (favicon, page)
    });
    let code = code.unwrap();
    assert_eq!(code.secret(), "4/0Ab-c=");
    assert!(!format!("{code:?}").contains("0Ab"));
    assert!(favicon.starts_with("HTTP/1.1 404"), "{favicon}");
    assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
    assert!(page.contains("You can close this window"), "{page}");
    assert!(!page.contains("0Ab"), "{page}");
}

#[tokio::test]
async fn rejects_wrong_state() {
    let listener = CallbackListener::bind(0).await.unwrap();
    let port = listener.port();
    let (result, page) = tokio::join!(
        listener.wait_for_code("expected", WAIT),
        browser_get(port, "/?state=other&code=SECRETCODE")
    );
    let err = result.unwrap_err();
    assert!(matches!(err, MailError::OAuth(_)), "{err:?}");
    assert!(err.to_string().contains("state mismatch"), "{err}");
    assert!(!err.to_string().contains("SECRETCODE"));
    assert!(page.starts_with("HTTP/1.1 400"), "{page}");
}

#[tokio::test]
async fn provider_error() {
    let listener = CallbackListener::bind(0).await.unwrap();
    let port = listener.port();
    let (result, page) = tokio::join!(
        listener.wait_for_code("s", WAIT),
        browser_get(
            port,
            "/?error=access_denied&error_description=User+denied%3Cscript%3E&state=s"
        )
    );
    let err = result.unwrap_err();
    let text = err.to_string();
    assert!(text.contains("access_denied"), "{text}");
    assert!(text.contains("cancelled"), "{text}");
    assert!(page.contains("access_denied"), "{page}");
    assert!(!page.contains("<script>alert"), "{page}");
}

#[tokio::test]
async fn times_out() {
    let listener = CallbackListener::bind(0).await.unwrap();
    let err = listener
        .wait_for_code("s", Duration::from_millis(200))
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::Timeout(_)), "{err:?}");
}

#[tokio::test]
async fn full_login_stores_refresh_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains("code=the-code"))
        .and(body_string_contains("client_secret=client-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-1",
            "expires_in": 3600,
            "refresh_token": "refresh-1",
            "token_type": "Bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let store = Arc::new(MemoryCredentialStore::default());
    store
        .set("work", SecretKind::OAuthClientSecret, "client-secret")
        .unwrap();
    let settings = OAuthSettings::gmail().with_endpoints(
        "https://accounts.example.test/o/oauth2/v2/auth",
        &format!("{}/token", server.uri()),
    );
    let login = OAuthLogin::start(settings, "client.apps.example")
        .await
        .unwrap()
        .with_login_hint("user@gmail.com");
    let debug = format!("{login:?}");

    let url = url::Url::parse(&login.authorization_url()).unwrap();
    assert_eq!(url.host_str(), Some("accounts.example.test"));
    let params: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["client_id"], "client.apps.example");
    assert_eq!(params["scope"], "https://mail.google.com/");
    assert_eq!(params["code_challenge_method"], "S256");
    assert_eq!(params["code_challenge"].len(), 43);
    assert_eq!(params["access_type"], "offline");
    assert_eq!(params["prompt"], "consent");
    assert_eq!(params["login_hint"], "user@gmail.com");
    assert_eq!(params["redirect_uri"], login.redirect_uri());
    let state = params["state"].clone();
    assert!(state.len() >= 22);
    assert!(!debug.contains(&state), "{debug}");

    let port = url::Url::parse(&params["redirect_uri"])
        .unwrap()
        .port()
        .unwrap();
    let store_dyn: Arc<dyn CredentialStore> = store.clone();
    let target = format!("/?code=the-code&state={state}");
    let (tokens, page) = tokio::join!(
        login.finish_and_store(store_dyn, "work", WAIT),
        browser_get(port, &target)
    );
    let tokens = tokens.unwrap();
    assert_eq!(tokens.access_token.as_str(), "access-1");
    assert!(page.contains("Signed in"), "{page}");
    assert_eq!(
        store
            .get("work", SecretKind::OAuthRefreshToken)
            .unwrap()
            .as_deref()
            .map(String::as_str),
        Some("refresh-1")
    );

    // Проверка PKCE: verifier из обмена соответствует challenge из адреса.
    let requests = server.received_requests().await.unwrap();
    let body = String::from_utf8(requests[0].body.clone()).unwrap();
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let pkce = mail_api::oauth::Pkce::from_verifier(&form["code_verifier"]).unwrap();
    assert_eq!(pkce.challenge(), params["code_challenge"]);
    assert_eq!(form["redirect_uri"], params["redirect_uri"]);
}

#[tokio::test]
async fn login_without_refresh_token_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-1",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    let store: Arc<dyn CredentialStore> = Arc::new(MemoryCredentialStore::default());
    let settings = OAuthSettings::yandex().with_endpoints(
        "https://oauth.example.test/authorize",
        &format!("{}/token", server.uri()),
    );
    let login = OAuthLogin::start(settings, "yandex-client").await.unwrap();
    let url = url::Url::parse(&login.authorization_url()).unwrap();
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let port = url::Url::parse(&login.redirect_uri())
        .unwrap()
        .port()
        .unwrap();
    let target = format!("/?code=c&state={state}");
    let (result, _) = tokio::join!(
        login.finish_and_store(store.clone(), "home", WAIT),
        browser_get(port, &target)
    );
    let err = result.unwrap_err();
    assert!(err.to_string().contains("no refresh token"), "{err}");
    assert!(
        store
            .get("home", SecretKind::OAuthRefreshToken)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn invalid_client_id_is_rejected() {
    let err = OAuthLogin::start(OAuthSettings::gmail(), "bad id")
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::Config(_)), "{err:?}");
}
