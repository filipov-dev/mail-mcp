//! `mail-mcp serve` — MCP-сервер профиля через stdio.
//!
//! stdout занят протоколом MCP; логи, предупреждения и ошибки запуска — только в stderr. При
//! старте сервер не ходит в сеть и не читает секретов: ящик подключается при первом вызове
//! инструмента ([`crate::setup`]). Политику и ящик меняет только `mail-mcp ui`; флаги
//! `serve` права только сужают (`--allow-path`).

use std::path::PathBuf;

use anyhow::{Context, anyhow};
use clap::Args;
use mcp_kit::approval;
use rmcp::ServiceExt;
use rmcp::transport::stdio;
use tracing::Level;
use tracing_subscriber::filter::{EnvFilter, FilterFn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{Layer as _, Registry};

use crate::approved::BIN;
use crate::profiles::ProfileRepo;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV, Setup, Sources};

/// Уровень логов в stderr, если не задан ни `--log-level`, ни `RUST_LOG`.
const DEFAULT_LOG_LEVEL: &str = "warn";

/// Цели логов, которые никогда не пишутся подробнее `warn`, что бы ни просил `RUST_LOG`:
/// `async-imap` и `imap-proto` на уровне trace пишут команды IMAP целиком (с `LOGIN` и
/// паролем) и тексты писем, `rmcp` на debug и trace — сообщения JSON-RPC с письмами.
const QUIET_TARGETS: [&str; 3] = ["async_imap", "imap_proto", "rmcp"];

const SERVE_HELP: &str = "\
The server only reads mail. Which messages the agent sees is decided by the mail policy of the \
profile (mode and allow rules), set only in `mail-mcp ui`; without an approved policy no \
messages are visible. Policy changes take effect without restarting the server.

The mailbox settings and credentials (app password or OAuth) are set only in `mail-mcp ui` and \
read from the system keychain on the first tool call that needs the mailbox; the server starts \
without them and tools then return an error with a hint.

Local files: attachments are saved only to the working directory (unless it is the filesystem \
root or the home directory), the system temp directory, and the extra directories of the \
profile (allow_path, approved on macOS). --allow-path only narrows those directories. Existing \
files are never overwritten.

Logs go to stderr only (stdout carries the MCP protocol). The level comes from --log-level, \
otherwise from RUST_LOG, otherwise `warn`; IMAP and MCP protocol logs never go above `warn`, so \
passwords and message texts are not logged.";

#[derive(Debug, Clone, Args)]
#[command(after_help = SERVE_HELP)]
pub struct ServeArgs {
    /// Profile (one mailbox).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    /// Limit the extra directories of the profile to this one (must be inside one of them).
    /// Repeatable.
    #[arg(long, value_name = "DIR")]
    pub allow_path: Vec<PathBuf>,
    /// Log level or filter for stderr, like `info` or `mail_mcp=debug`.
    #[arg(long, value_name = "FILTER")]
    pub log_level: Option<String>,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    init_logging(args.log_level.as_deref())?;
    let setup = load_setup(&args.profile, &args.allow_path)?;
    tracing::info!(profile = %args.profile, "starting the mail MCP server");
    let running = setup
        .server()
        .serve(stdio())
        .await
        .context("MCP initialization over stdio failed")?;
    running.waiting().await.context("MCP server task failed")?;
    Ok(())
}

/// Собирает сервер профиля с системными хранилищами и печатает предупреждения в stderr.
pub fn load_setup(profile: &str, allow_path: &[PathBuf]) -> anyhow::Result<Setup> {
    let repo = ProfileRepo::open_default()?;
    let approvals = approval::platform_store(BIN);
    let setup = Setup::load(
        profile,
        allow_path,
        &repo,
        approvals.as_deref(),
        &Sources::system(),
    )?;
    for warning in &setup.warnings {
        eprintln!("{BIN}: {warning}");
    }
    Ok(setup)
}

/// Логи — только в stderr: stdout занят протоколом MCP.
pub fn init_logging(level: Option<&str>) -> anyhow::Result<()> {
    let subscriber = subscriber(level, std::io::stderr)?;
    // Повторная инициализация (тесты) не ошибка: остаётся первый подписчик.
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(())
}

/// Подписчик логов с фильтром: уровень из `level`, иначе `RUST_LOG`, иначе `warn`; цели
/// [`QUIET_TARGETS`] (и их подмодули) — не подробнее `warn` в любом случае.
///
/// Мост из `log` в `tracing` не включён (у `tracing-subscriber` нет возможности
/// `tracing-log`), поэтому записи `async-imap` через `log` никуда не попадают; ограничение
/// целей — вторая линия защиты на случай, если мост появится.
fn subscriber<W>(
    level: Option<&str>,
    writer: W,
) -> anyhow::Result<impl tracing::Subscriber + Send + Sync + 'static>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let mut filter = match level {
        Some(level) => EnvFilter::try_new(level)
            .map_err(|err| anyhow!("invalid --log-level `{level}`: {err}"))?,
        None => {
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_LEVEL))
        }
    };
    for target in QUIET_TARGETS {
        let directive = format!("{target}=warn")
            .parse()
            .map_err(|err| anyhow!("invalid log directive for {target}: {err}"))?;
        filter = filter.add_directive(directive);
    }
    // Директива перекрывает только ту же цель: `async_imap::client=trace` её обошёл бы.
    let quiet = FilterFn::new(|meta| {
        *meta.level() <= Level::WARN || !QUIET_TARGETS.iter().any(|t| is_target(meta.target(), t))
    });
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .with_filter(filter)
        .with_filter(quiet);
    Ok(Registry::default().with(layer))
}

/// `target` — это `prefix` или его подмодуль (`prefix::...`).
fn is_target(target: &str, prefix: &str) -> bool {
    target
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use clap::Parser;

    use super::*;

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(flatten)]
        serve: ServeArgs,
    }

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'w> MakeWriter<'w> for Buffer {
        type Writer = Buffer;
        fn make_writer(&'w self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn parses_flags() {
        let args =
            Wrapper::try_parse_from(["serve", "--profile", "work", "--allow-path", "/tmp/a"])
                .unwrap()
                .serve;
        assert_eq!(args.profile, "work");
        assert_eq!(args.allow_path, [PathBuf::from("/tmp/a")]);
        // Флагов, которые расширяют доступ или меняют политику, нет.
        for flag in [
            "--allow-write",
            "--allow-destructive",
            "--mode",
            "--http",
            "--password",
        ] {
            assert!(Wrapper::try_parse_from(["serve", flag]).is_err(), "{flag}");
        }
    }

    #[test]
    fn imap_and_mcp_protocol_logs_stay_quiet_even_at_trace() {
        let buffer = Buffer::default();
        let subscriber = subscriber(
            Some("trace,async_imap=trace,async_imap::client=trace,imap_proto=trace,rmcp=trace"),
            buffer.clone(),
        )
        .unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!(target: "async_imap", "A1 LOGIN me secret-password");
            tracing::debug!(target: "async_imap::client", "BODY[] message text");
            tracing::trace!(target: "imap_proto::parser", "message text");
            tracing::debug!(target: "rmcp::service", "tool result with message text");
            tracing::warn!(target: "async_imap", "visible warning");
            tracing::trace!(target: "mail_mcp", "own trace");
        });
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(!text.contains("secret-password"), "{text}");
        assert!(!text.contains("message text"), "{text}");
        assert!(text.contains("visible warning"), "{text}");
        assert!(text.contains("own trace"), "{text}");
    }

    #[test]
    fn log_records_are_not_bridged() {
        // Логгер `log` никто не ставит: записи `async-imap` через `log` отбрасываются.
        init_logging(Some("trace")).unwrap();
        assert_eq!(log::max_level(), log::LevelFilter::Off);
    }

    #[test]
    fn invalid_log_level_is_an_error() {
        assert!(subscriber(Some("=["), std::io::sink).is_err());
    }

    #[test]
    fn quiet_targets_match_submodules_only() {
        assert!(is_target("async_imap", "async_imap"));
        assert!(is_target("async_imap::client", "async_imap"));
        assert!(!is_target("async_imap_other", "async_imap"));
    }
}
