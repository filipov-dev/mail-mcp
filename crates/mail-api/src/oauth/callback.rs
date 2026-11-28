//! Локальный приёмник возврата браузера (redirect URI на `127.0.0.1`, RFC 8252, раздел 7.3).
//!
//! Это не HTTP-сервер: читается только строка запроса `GET /?code=…&state=…` и заголовки,
//! ответ — простая HTML-страница, после чего соединение закрывается. Запросы, которые не
//! похожи на возврат провайдера (`/favicon.ico`, без `code` и `error`), получают 404 или
//! 400, и приёмник ждёт дальше.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::MailError;

/// Предел размера запроса браузера (строка запроса и заголовки).
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Сколько ждать запрос от одного соединения: медленное соединение не держит приёмник.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Код авторизации из возврата браузера; в `Debug` не показывается.
pub struct AuthorizationCode(Zeroizing<String>);

impl AuthorizationCode {
    pub fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AuthorizationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizationCode([redacted])")
    }
}

/// Приёмник на `127.0.0.1`.
#[derive(Debug)]
pub struct CallbackListener {
    listener: TcpListener,
    port: u16,
}

/// Что делать с очередным запросом.
enum Outcome {
    /// Не возврат провайдера: ждать дальше.
    Ignore,
    Done(Result<AuthorizationCode, MailError>),
}

impl CallbackListener {
    /// Слушать `127.0.0.1:<port>`; `0` — случайный свободный порт.
    pub async fn bind(port: u16) -> Result<Self, MailError> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|err| {
                MailError::Connection(format!(
                    "failed to listen on 127.0.0.1:{port} for the OAuth redirect: {err}"
                ))
            })?;
        let port = listener
            .local_addr()
            .map_err(|err| MailError::Connection(format!("failed to get the local port: {err}")))?
            .port();
        Ok(Self { listener, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Redirect URI на `127.0.0.1`. Провайдеру, который требует `localhost`
    /// ([`super::RedirectHost::Localhost`]), адрес даёт `OAuthLogin::redirect_uri`: приёмник
    /// тот же, браузер приходит на него с `Host: localhost:<порт>`, а заголовок `Host`
    /// приёмник не сверяет.
    pub fn redirect_uri(&self) -> String {
        super::RedirectHost::Loopback.redirect_uri(self.port)
    }

    /// Ждёт возврата браузера с кодом авторизации и проверяет `state`.
    pub async fn wait_for_code(
        &self,
        expected_state: &str,
        timeout: Duration,
    ) -> Result<AuthorizationCode, MailError> {
        let deadline = Instant::now() + timeout;
        loop {
            let accepted = tokio::time::timeout_at(deadline, self.listener.accept()).await;
            let stream = match accepted {
                Err(_) => {
                    return Err(MailError::Timeout(format!(
                        "the browser did not return from the sign-in within {} s; start the \
                         sign-in again",
                        timeout.as_secs()
                    )));
                }
                Ok(Err(err)) => {
                    return Err(MailError::Connection(format!(
                        "failed to accept the OAuth redirect: {err}"
                    )));
                }
                Ok(Ok((stream, _))) => stream,
            };
            let read_deadline = deadline.min(Instant::now() + READ_TIMEOUT);
            if let Outcome::Done(result) = handle(stream, expected_state, read_deadline).await {
                return result;
            }
        }
    }
}

async fn handle(mut stream: TcpStream, expected_state: &str, deadline: Instant) -> Outcome {
    let request = match tokio::time::timeout_at(deadline, read_request(&mut stream)).await {
        Ok(Some(request)) => request,
        // Пустое, слишком большое или медленное соединение — не возврат провайдера.
        _ => return Outcome::Ignore,
    };
    let (status, page, outcome) = evaluate(&request, expected_state);
    respond(&mut stream, status, &page).await;
    outcome
}

/// Читает запрос до конца заголовков; `None` — соединение закрылось или запрос слишком
/// большой.
async fn read_request(stream: &mut TcpStream) -> Option<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut chunk = Zeroizing::new([0u8; 1024]);
    loop {
        let n = stream.read(&mut chunk[..]).await.ok()?;
        if n == 0 {
            return (!buf.is_empty()).then_some(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(buf);
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return None;
        }
    }
}

/// Разбирает запрос: HTTP-статус и страница для браузера и решение.
fn evaluate(request: &[u8], expected_state: &str) -> (&'static str, String, Outcome) {
    let line_end = request
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(request.len());
    let Ok(line) = std::str::from_utf8(&request[..line_end]) else {
        return bad_request();
    };
    let mut parts = line.split(' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return bad_request();
    };
    if method != "GET" {
        return (
            "405 Method Not Allowed",
            page("Not found", ""),
            Outcome::Ignore,
        );
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/" {
        return ("404 Not Found", page("Not found", ""), Outcome::Ignore);
    }

    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut description = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "code" => code = Some(Zeroizing::new(value.into_owned())),
            "state" => state = Some(Zeroizing::new(value.into_owned())),
            "error" => error = Some(value.into_owned()),
            "error_description" => description = Some(value.into_owned()),
            _ => {}
        }
    }
    if code.is_none() && error.is_none() {
        return bad_request();
    }

    if state.as_deref().map(String::as_str) != Some(expected_state) {
        return (
            "400 Bad Request",
            page(
                "Sign-in failed",
                "This response does not belong to the current sign-in. Start the sign-in again \
                 in mail-mcp.",
            ),
            Outcome::Done(Err(MailError::OAuth(
                "the browser returned a response of another sign-in (state mismatch); start the \
                 sign-in again"
                    .into(),
            ))),
        );
    }

    if let Some(error) = error {
        let code = sanitize(&error, 64);
        let description = description
            .map(|d| sanitize(&d, 200))
            .filter(|d| !d.is_empty())
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        let message = if code == "access_denied" {
            format!("access was denied or the sign-in was cancelled ({code}{description})")
        } else {
            format!("the provider refused the sign-in ({code}{description})")
        };
        return (
            "200 OK",
            page(
                "Sign-in failed",
                &format!(
                    "The provider refused the sign-in ({}). You can close this window and return \
                     to mail-mcp.",
                    html_escape(&code)
                ),
            ),
            Outcome::Done(Err(MailError::OAuth(message))),
        );
    }

    match code {
        Some(code) if !code.is_empty() => (
            "200 OK",
            page(
                "Signed in",
                "Signed in. You can close this window and return to mail-mcp.",
            ),
            Outcome::Done(Ok(AuthorizationCode(code))),
        ),
        _ => (
            "400 Bad Request",
            page(
                "Sign-in failed",
                "The provider returned no authorization code.",
            ),
            Outcome::Done(Err(MailError::OAuth(
                "the provider returned no authorization code".into(),
            ))),
        ),
    }
}

fn bad_request() -> (&'static str, String, Outcome) {
    ("400 Bad Request", page("Bad request", ""), Outcome::Ignore)
}

/// Страница для браузера. Скрипт убирает код из адресной строки и истории.
fn page(title: &str, text: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>mail-mcp: {title}</title>\
         </head><body style=\"font-family:sans-serif;margin:3em\"><h1>{title}</h1><p>{text}</p>\
         <script>history.replaceState(null,\"\",\"/\")</script></body></html>"
    )
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Браузер мог закрыть соединение: ответ ему уже не нужен.
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Значение от провайдера для текста ошибки: печатный ASCII, без управляющих символов.
fn sanitize(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(limit)
        .collect::<String>()
        .trim()
        .to_string()
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
