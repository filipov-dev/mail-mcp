//! Контракт запуска `mail-mcp serve` (на него опираются smoke-проверки CI): сервер отвечает
//! на `initialize` и `tools/list` без профиля, учётных данных и сети, в stdout — только
//! JSON-RPC, после EOF на stdin процесс выходит с кодом 0.
//!
//! Профиль — с уникальным именем и в пустом временном каталоге конфигурации: записей в
//! системном хранилище для него нет, их отсутствие и проверяется.

use std::process::Stdio;
use std::time::Duration;

use rmcp::ServiceExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

const TIMEOUT: Duration = Duration::from_secs(30);

fn serve(config_dir: &std::path::Path) -> Child {
    command(config_dir, &[]).spawn().unwrap()
}

/// `serve` с дополнительными аргументами.
fn command(config_dir: &std::path::Path, extra: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mail-mcp"));
    command
        .args(["serve", "--profile", "ci-serve-contract"])
        .args(extra)
        .env("MAIL_MCP_CONFIG_DIR", config_dir)
        .env_remove("RUST_LOG")
        .env_remove("MAIL_MCP_PROFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

fn write_profile(config_dir: &std::path::Path, settings: &str) {
    std::fs::write(
        config_dir.join("profiles.toml"),
        format!(
            "[profiles.ci-serve-contract]\nhost = \"imap.example.com\"\nusername = \"me\"\n\
             {settings}\n"
        ),
    )
    .unwrap();
}

fn line(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&value).unwrap();
    bytes.push(b'\n');
    bytes
}

#[tokio::test]
async fn answers_initialize_without_profile_and_keeps_stdout_clean() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = serve(dir.path());
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "serve-contract-test", "version": "0"}
        }}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ];
    for request in requests {
        stdin.write_all(&line(request)).await.unwrap();
    }
    stdin.flush().await.unwrap();

    // Ответы на оба запроса, затем EOF на stdin: сервер должен выйти сам.
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    tokio::time::timeout(TIMEOUT, async {
        while out.iter().filter(|b| **b == b'\n').count() < 2 {
            let n = stdout.read(&mut buf).await.unwrap();
            assert!(n > 0, "stdout closed early");
            out.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap();
    drop(stdin);
    let status = tokio::time::timeout(TIMEOUT, child.wait())
        .await
        .unwrap()
        .unwrap();
    stdout.read_to_end(&mut out).await.unwrap();
    let mut err = String::new();
    stderr.read_to_string(&mut err).await.unwrap();
    assert!(status.success(), "exit {status:?}, stderr: {err}");

    let text = String::from_utf8(out).unwrap();
    let messages: Vec<Value> = text
        .lines()
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON-RPC: {line:?}: {e}"))
        })
        .collect();
    assert!(messages.iter().all(|m| m["jsonrpc"] == "2.0"), "{text}");
    let init = messages.iter().find(|m| m["id"] == 1).unwrap();
    assert!(init["result"]["serverInfo"].is_object(), "{init}");
    assert!(messages.iter().any(|m| m["id"] == 2), "{text}");
    // Предупреждения — в stderr: профиля нет, политика не одобрена.
    assert!(err.contains("does not exist"), "{err}");
    assert!(err.contains("mail-mcp ui"), "{err}");
}

/// То же через MCP-клиент `rmcp`: список инструментов не пуст и все только читают.
#[tokio::test]
async fn lists_read_only_tools() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = serve(dir.path());
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let client = tokio::time::timeout(TIMEOUT, ().serve((stdout, stdin)))
        .await
        .unwrap()
        .unwrap();
    let tools = client.list_all_tools().await.unwrap();
    assert!(!tools.is_empty());
    for tool in &tools {
        let annotations = tool.annotations.as_ref().unwrap();
        assert_eq!(annotations.read_only_hint, Some(true), "{}", tool.name);
        assert_ne!(annotations.destructive_hint, Some(true), "{}", tool.name);
    }
    client.cancel().await.unwrap();
    let status = tokio::time::timeout(TIMEOUT, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

/// Подключившийся агент без выданных прав: вместо инструментов почты — один
/// `access_status`, который объясняет, где владелец выдаёт права. На Windows детекции
/// нет и ворота не ставятся.
#[cfg(unix)]
#[tokio::test]
async fn ungranted_agent_gets_only_access_status() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = serve(dir.path());
    let stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let client = tokio::time::timeout(TIMEOUT, ().serve((stdout, stdin)))
        .await
        .unwrap()
        .unwrap();
    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<_> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    assert_eq!(names, ["access_status"], "{names:?}");
    let result = client
        .call_tool(rmcp::model::CallToolRequestParams::new(
            "access_status".to_owned(),
        ))
        .await
        .unwrap();
    assert!(!result.is_error.unwrap_or_default());
    let text = result
        .content
        .first()
        .and_then(|block| block.as_text().map(|text| text.text.clone()))
        .unwrap_or_default();
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["profile"], "ci-serve-contract");
    assert_eq!(value["granted"], false);
    let message = value["message"].as_str().unwrap();
    assert!(message.contains("mail-mcp ui"), "{message}");
    assert!(message.contains("restart"), "{message}");
    // Подключение записано в список агентов.
    let agents = std::fs::read_to_string(dir.path().join("agents.toml")).unwrap();
    assert!(agents.contains("[agents."), "{agents}");
    client.cancel().await.unwrap();
}

/// Прежняя регистрация с удалёнными параметрами: вместо инструментов почты сервер сообщает,
/// что нужно открыть `mail-mcp ui`, и выходит с кодом 2.
#[tokio::test]
async fn removed_options_start_only_a_notice() {
    let dir = tempfile::tempdir().unwrap();
    for extra in [&["--allow-path", "/tmp"][..], &["--log-level=debug"]] {
        let mut child = command(dir.path(), extra).spawn().unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let client = tokio::time::timeout(TIMEOUT, ().serve((stdout, stdin)))
            .await
            .unwrap()
            .unwrap();
        let tools = client.list_all_tools().await.unwrap();
        let names: Vec<_> = tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(names, ["setup_required"]);
        client.cancel().await.unwrap();
        let output = tokio::time::timeout(TIMEOUT, child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(err.contains(&format!("`{}`", extra.join(" "))), "{err}");
        assert!(err.contains("mail-mcp ui"), "{err}");
        // До профиля и хранилища дело не доходит.
        assert!(!err.contains("does not exist"), "{err}");
    }
    let output = command(dir.path(), &["--allow-write"])
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn log_level_comes_from_the_profile() {
    let dir = tempfile::tempdir().unwrap();
    // Срок журнала вне допустимого: сервер его не чистит и каталог данных не трогает.
    let start = |log_level: &str| {
        write_profile(
            dir.path(),
            &format!("journal_retention_days = 0\nlog_level = \"{log_level}\""),
        );
        command(dir.path(), &[])
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .output()
    };
    let output = start("info").await.unwrap();
    let err = String::from_utf8(output.stderr).unwrap();
    // Уровень `info` работает: видно стартовое сообщение, несмотря на `RUST_LOG=error`.
    // В тестах агенту права не выданы, поэтому сервер стартует с одними воротами.
    assert!(err.contains("starting"), "{err}");
    assert!(err.contains("the agent"), "{err}");

    let output = start("=[").await.unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(err.contains("invalid `log_level` `=[`"), "{err}");
    assert!(err.contains("mail-mcp ui"), "{err}");
}

#[tokio::test]
async fn help_and_version_need_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_mail-mcp"))
        .arg("--version")
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("mail-mcp {}", env!("CARGO_PKG_VERSION"))
    );
    for command in ["serve", "call", "connect", "ui"] {
        let output = Command::new(env!("CARGO_BIN_EXE_mail-mcp"))
            .args([command, "--help"])
            .env("MAIL_MCP_CONFIG_DIR", dir.path())
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "{command} --help");
    }
}

#[tokio::test]
async fn ui_without_a_terminal_is_a_clear_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_mail-mcp"))
        .arg("ui")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(err.contains("interactive terminal"), "{err}");
}
