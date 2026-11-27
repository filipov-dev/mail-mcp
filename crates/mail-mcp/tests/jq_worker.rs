//! Скрытая подкоманда `jq-worker`: один фильтр, JSON в stdin и stdout, без профиля и сети.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn evaluates_one_filter() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mail-mcp"))
        .arg("jq-worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"filter": ".subject", "input": {"subject": "Hello"}, "max_output_bytes": 1000}"#,
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Hello"), "{text}");
}
