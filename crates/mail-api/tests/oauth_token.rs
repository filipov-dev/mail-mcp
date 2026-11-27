//! Эндпоинт токенов: обмен кода, обновление, ошибки провайдера и сети.

use mail_api::MailError;
use mail_api::oauth::{ClientCredentials, OAuthSettings, TokenClient};
use std::time::Duration;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CODE: &str = "auth-code-SECRET-123";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const REFRESH: &str = "refresh-SECRET-456";
const CLIENT_SECRET: &str = "client-SECRET-789";

fn client(server: &MockServer, settings: OAuthSettings) -> TokenClient {
    let settings = settings.with_endpoints(
        "https://accounts.example.test/auth",
        &format!("{}/token", server.uri()),
    );
    TokenClient::new(settings).unwrap()
}

fn assert_no_secrets(text: &str) {
    for secret in [CODE, VERIFIER, REFRESH, CLIENT_SECRET, "access-SECRET"] {
        assert!(!text.contains(secret), "secret leaked: {text}");
    }
}

#[tokio::test]
async fn exchanges_code_with_pkce_and_secret() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(body_string_contains("grant_type=authorization_code"))
        .and(body_string_contains(format!("code={CODE}")))
        .and(body_string_contains(format!("code_verifier={VERIFIER}")))
        .and(body_string_contains(
            "redirect_uri=http%3A%2F%2F127.0.0.1%3A4567",
        ))
        .and(body_string_contains("client_id=my-client"))
        .and(body_string_contains(format!(
            "client_secret={CLIENT_SECRET}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-SECRET-1",
            "expires_in": 3599,
            "refresh_token": REFRESH,
            "token_type": "Bearer",
            "scope": "https://mail.google.com/"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let tokens = client(&server, OAuthSettings::gmail())
        .exchange_code(
            &ClientCredentials::new("my-client", Some(CLIENT_SECRET)),
            CODE,
            VERIFIER,
            "http://127.0.0.1:4567",
        )
        .await
        .unwrap();
    assert_eq!(tokens.access_token.as_str(), "access-SECRET-1");
    assert_eq!(tokens.expires_in, Some(Duration::from_secs(3599)));
    assert_eq!(
        tokens.refresh_token.as_deref().map(String::as_str),
        Some(REFRESH)
    );
    assert_no_secrets(&format!("{tokens:?}"));
}

#[tokio::test]
async fn refresh_without_client_secret() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("grant_type=refresh_token"))
        .and(body_string_contains(format!("refresh_token={REFRESH}")))
        .and(body_string_contains("client_id=yandex-client"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "access-SECRET-2",
            "expires_in": 31536000,
            "refresh_token": "refresh-SECRET-rotated",
            "token_type": "bearer"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let creds = ClientCredentials::new("yandex-client", None);
    assert_no_secrets(&format!("{creds:?}"));
    let tokens = client(&server, OAuthSettings::yandex())
        .refresh(&creds, REFRESH)
        .await
        .unwrap();
    assert_eq!(tokens.access_token.as_str(), "access-SECRET-2");
    assert_eq!(
        tokens.refresh_token.as_deref().map(String::as_str),
        Some("refresh-SECRET-rotated")
    );
    let requests = server.received_requests().await.unwrap();
    let body = String::from_utf8(requests[0].body.clone()).unwrap();
    assert!(!body.contains("client_secret"), "{body}");
}

async fn error_server(status: u16, body: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn invalid_grant_on_refresh_asks_to_sign_in_again() {
    let body = serde_json::json!({
        "error": "invalid_grant",
        "error_description": "Token has been expired or revoked."
    });
    let server = error_server(400, body.clone()).await;
    let creds = ClientCredentials::new("c", Some(CLIENT_SECRET));
    let err = client(&server, OAuthSettings::gmail())
        .refresh(&creds, REFRESH)
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(matches!(err, MailError::Auth(_)), "{err:?}");
    assert!(text.contains("revoked or has expired"), "{text}");
    assert!(text.contains("mail-mcp ui"), "{text}");
    assert!(text.contains("7 days"), "{text}");
    assert_no_secrets(&text);

    let server = error_server(400, body).await;
    let err = client(&server, OAuthSettings::yandex())
        .refresh(&creds, REFRESH)
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::Auth(_)), "{err:?}");
    assert!(!err.to_string().contains("7 days"), "{err}");
}

#[tokio::test]
async fn invalid_grant_on_exchange_and_redacted_description() {
    let server = error_server(
        400,
        serde_json::json!({
            "error": "invalid_grant",
            "error_description": format!("Code {CODE} is expired")
        }),
    )
    .await;
    let err = client(&server, OAuthSettings::yandex())
        .exchange_code(
            &ClientCredentials::new("c", None),
            CODE,
            VERIFIER,
            "http://127.0.0.1:1",
        )
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(matches!(err, MailError::OAuth(_)), "{err:?}");
    assert!(text.contains("authorization code was rejected"), "{text}");
    assert!(text.contains("[redacted]"), "{text}");
    assert_no_secrets(&text);
}

#[tokio::test]
async fn invalid_client_and_other_errors() {
    let server = error_server(
        401,
        serde_json::json!({"error": "invalid_client", "error_description": "Unauthorized"}),
    )
    .await;
    let err = client(&server, OAuthSettings::gmail())
        .refresh(&ClientCredentials::new("c", Some(CLIENT_SECRET)), REFRESH)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("OAuth client was rejected"),
        "{err}"
    );

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_string(format!("oops {REFRESH}")))
        .mount(&server)
        .await;
    let err = client(&server, OAuthSettings::gmail())
        .refresh(&ClientCredentials::new("c", None), REFRESH)
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::OAuth(_)), "{err:?}");
    assert!(err.to_string().contains("HTTP 503"), "{err}");
    assert_no_secrets(&err.to_string());

    // Успешный статус без access-токена и не-JSON.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(REFRESH))
        .mount(&server)
        .await;
    let err = client(&server, OAuthSettings::gmail())
        .refresh(&ClientCredentials::new("c", None), REFRESH)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("invalid response"), "{err}");
    assert_no_secrets(&err.to_string());
}

#[tokio::test]
async fn network_error() {
    // Порт, на котором никто не слушает.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let settings = OAuthSettings::gmail().with_endpoints(
        "https://a.example.test",
        &format!("http://127.0.0.1:{port}/token"),
    );
    let err = TokenClient::new(settings)
        .unwrap()
        .refresh(&ClientCredentials::new("c", Some(CLIENT_SECRET)), REFRESH)
        .await
        .unwrap_err();
    assert!(matches!(err, MailError::Connection(_)), "{err:?}");
    assert_no_secrets(&err.to_string());
}

#[test]
fn token_url_must_be_https() {
    let settings =
        OAuthSettings::gmail().with_endpoints("https://a.example.test", "http://example.com/token");
    let err = TokenClient::new(settings).unwrap_err();
    assert!(matches!(err, MailError::Config(_)), "{err:?}");
}
