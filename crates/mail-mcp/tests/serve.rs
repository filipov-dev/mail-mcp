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
    Command::new(env!("CARGO_BIN_EXE_mail-mcp"))
        .args(["serve", "--profile", "ci-serve-contract"])
        .env("MAIL_MCP_CONFIG_DIR", config_dir)
        .env_remove("RUST_LOG")
        .env_remove("MAIL_MCP_PROFILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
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
