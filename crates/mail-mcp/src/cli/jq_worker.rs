//! Скрытая подкоманда `mail-mcp jq-worker`: выполняет один фильтр `jq` для `serve` и `call`.
//!
//! Сервер запускает её дочерним процессом с пустым окружением (`mail_mcp_core::jq`):
//! бесконечная рекурсия или зацикливание фильтра завершают только этот процесс. Запрос —
//! JSON в stdin, ответ — JSON в stdout. Профили, хранилище и сеть здесь не используются.

use std::path::Path;

use anyhow::Context;
use mail_mcp_core::jq::JqRunner;

/// Имя подкоманды; сервер передаёт его в `JqRunner::subprocess`.
pub const SUBCOMMAND: &str = "jq-worker";

pub fn run() -> anyhow::Result<()> {
    mail_mcp_core::jq::run_worker(std::io::stdin().lock(), std::io::stdout().lock())
        .context("jq worker failed")
}

/// Фильтры `jq` — в дочернем процессе бинарника `executable`; без пути — в потоке сервера.
pub fn runner(executable: Option<&Path>) -> JqRunner {
    match executable {
        Some(path) => JqRunner::subprocess(path, [SUBCOMMAND]),
        None => {
            tracing::warn!("cannot determine the path of mail-mcp: jq filters run in the server");
            JqRunner::in_process()
        }
    }
}

/// Исполнитель фильтров для сервера: текущий бинарник.
pub fn current_runner() -> JqRunner {
    runner(std::env::current_exe().ok().as_deref())
}
