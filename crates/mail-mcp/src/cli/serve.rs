//! `mail-mcp serve` — MCP-сервер профиля через stdio.
//!
//! stdout занят протоколом MCP; логи, предупреждения и ошибки запуска — только в stderr. При
//! старте сервер не ходит в сеть и не читает пароль и токены: ящик подключается при первом
//! вызове инструмента. Из системного хранилища при старте читаются одобренные значения и
//! ключ подписи `id` писем (нет — создаётся), см. [`crate::setup`]. Всё, кроме имени
//! профиля, настраивается только в `mail-mcp ui`.

use anyhow::{Context, anyhow, bail};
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
#[cfg(unix)]
use crate::gate::GateServer;
use crate::profiles::ProfileRepo;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV, Setup, Sources};

/// Уровень логов в stderr, если его нет ни в профиле, ни в `RUST_LOG`.
pub const DEFAULT_LOG_LEVEL: &str = "warn";

/// Цели логов, которые никогда не пишутся подробнее `warn`, что бы ни просил `RUST_LOG`:
/// `async-imap` и `imap-proto` на уровне trace пишут команды IMAP целиком (с `LOGIN` и
/// паролем) и тексты писем, `rmcp` на debug и trace — сообщения JSON-RPC с письмами.
const QUIET_TARGETS: [&str; 3] = ["async_imap", "imap_proto", "rmcp"];

const SERVE_HELP: &str = "\
All settings are in the profile and change only in `mail-mcp ui`.

The server only reads mail. Which messages the agent sees is decided by the mail policy of the \
profile (mode and allow rules); without an approved policy no messages are visible. Policy changes take effect without restarting the server.

Access is granted per MCP client: the client that starts the server is detected (macOS and \
Linux), and until the owner grants it access in `mail-mcp ui` (the Agents tab), the server \
answers with a single tool, `access_status`. The connection is recorded in the agent list of \
the profile. `mail-mcp call` runs in your terminal and is not affected.

The mailbox settings and credentials (app password or OAuth) are read from the system keychain; \
the credentials are read on the first tool call that needs the mailbox. The server starts \
without them and tools then return an error with a hint.

Local files: attachments are saved only to the working directory (unless it is the filesystem \
root or the home directory), the system temp directory, and the extra directories of the \
profile (on macOS, only the ones approved there). Existing files are never overwritten.

Logs go to stderr only (stdout carries the MCP protocol). The level comes from the profile, \
otherwise from RUST_LOG, otherwise `warn`; IMAP and MCP protocol logs never go above `warn`, so \
passwords and message texts are not logged.";

#[derive(Debug, Clone, Args)]
#[command(after_help = SERVE_HELP)]
pub struct ServeArgs {
    /// Profile (one mailbox).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    // Доступ определяется до сборки сервера: от связки агента зависят группы правил.
    let access = resolve_access(&args.profile);
    #[cfg_attr(windows, allow(unused_variables))]
    let groups = match &access {
        #[cfg(unix)]
        Access::Gate(_) => vec![crate::groups::DEFAULT_GROUP.to_owned()],
        Access::Allowed(groups) => groups.clone(),
    };
    let setup = load_setup(&args.profile, &groups)?;
    match access {
        Access::Allowed(groups) => {
            tracing::info!(
                profile = %args.profile,
                groups = %groups.join(", "),
                "starting the mail MCP server"
            );
        }
        // Ворота доступа: агент без связки получает только `access_status` и не увидит
        // ни одного инструмента ящика.
        #[cfg(unix)]
        Access::Gate(gate) => {
            tracing::info!(
                profile = %args.profile,
                agent = %gate.agent_key(),
                "starting without mailbox tools: the agent has no access yet"
            );
            let running = gate
                .serve(stdio())
                .await
                .context("MCP initialization over stdio failed")?;
            running.waiting().await.context("MCP server task failed")?;
            return Ok(());
        }
    }
    let running = setup
        .server()
        .serve(stdio())
        .await
        .context("MCP initialization over stdio failed")?;
    running.waiting().await.context("MCP server task failed")?;
    Ok(())
}

/// Доступ агента: ворота или группы правил его связки. На Windows детекции нет —
/// ворота не ставятся, письма режет политика (docs/security.md).
enum Access {
    /// Имена групп правил связки агента (правила объединяются).
    Allowed(Vec<String>),
    /// Ворота: агент без связки (детекция есть только на unix).
    #[cfg(unix)]
    Gate(GateServer),
}

#[cfg(windows)]
fn resolve_access(_profile: &str) -> Access {
    Access::Allowed(vec![crate::groups::DEFAULT_GROUP.to_owned()])
}

/// Определяет агента, записывает подключение в список агентов и решает: ворота или
/// группы его связки. Хранилище связок не читается — ворота (сбой не открывает доступ).
#[cfg(unix)]
fn resolve_access(profile: &str) -> Access {
    let agent = crate::agent::detect();
    let bound = match crate::agents::bound_groups(profile, &agent.key) {
        Ok(bound) => bound,
        Err(err) => {
            // Логи ещё не включены: предупреждение только в stderr.
            let warning = crate::agents::load_agents_warning(profile, &err);
            eprintln!("{BIN}: {warning}");
            Vec::new()
        }
    };
    record_agent(&agent);
    if bound.is_empty() {
        let warning = format!(
            "the agent `{}` is not bound to a group for profile `{profile}`; the server \
             starts with `access_status` only, the owner grants access in `{BIN} ui` (the \
             Agents tab)",
            agent.key
        );
        eprintln!("{BIN}: {warning}");
        Access::Gate(GateServer::new(
            BIN,
            mail_mcp_core::server::SERVER_NAME,
            env!("CARGO_PKG_VERSION"),
            profile,
            agent,
        ))
    } else {
        Access::Allowed(bound)
    }
}

/// Пишет подключение в `agents.toml`, чтобы владелец увидел агента в TUI. Человеческий
/// контекст (запуск из терминала) не пишется; сбой записи — предупреждение, не ошибка
/// запуска.
#[cfg(unix)]
fn record_agent(agent: &crate::agent::Identity) {
    if !agent.known && crate::agent::human_context(agent) {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|span| span.as_secs())
        .unwrap_or(0);
    match crate::agents::open_default().and_then(|registry| registry.record(agent, now)) {
        Ok(true) => tracing::info!(agent = %agent.key, "new agent recorded in agents.toml"),
        Ok(false) => {}
        Err(err) => tracing::warn!("failed to record the agent: {err:#}"),
    }
}

/// Включает логи с уровнем из профиля, собирает сервер профиля с системными хранилищами и
/// печатает предупреждения в stderr. Общая часть `serve` и `call`; `groups` — имена групп
/// правил ([`crate::groups::DEFAULT_GROUP`] у `call`, группы связки агента у `serve`).
pub fn load_setup(profile: &str, groups: &[String]) -> anyhow::Result<Setup> {
    let repo = ProfileRepo::open_default()?;
    // Профиля нет или файл не читается — логи по умолчанию; об этом предупредит `Setup::load`.
    let saved = repo.get(profile).ok().flatten();
    init_logging(saved.as_ref().and_then(|saved| saved.log_level.as_deref()))
        .with_context(|| format!("profile `{profile}` is invalid; fix it in `{BIN} ui`"))?;
    let approvals = approval::platform_store(BIN);
    let setup = Setup::load(
        profile,
        groups,
        &repo,
        approvals.as_deref(),
        &Sources::system(),
    )?;
    for warning in &setup.warnings {
        eprintln!("{BIN}: {warning}");
    }
    Ok(setup)
}

/// Логи — только в stderr: stdout занят протоколом MCP. `level` — `log_level` профиля; без
/// него — `RUST_LOG`, иначе [`DEFAULT_LOG_LEVEL`].
pub fn init_logging(level: Option<&str>) -> anyhow::Result<()> {
    let subscriber = subscriber(level, std::io::stderr)?;
    // Повторная инициализация (тесты) не ошибка: остаётся первый подписчик.
    let _ = tracing::subscriber::set_global_default(subscriber);
    Ok(())
}

/// Проверяет `log_level` профиля так же, как запуск сервера.
pub fn check_log_filter(filter: &str) -> anyhow::Result<()> {
    parse_log_filter(filter).map(drop)
}

fn parse_log_filter(filter: &str) -> anyhow::Result<EnvFilter> {
    // Пустой фильтр выключил бы и предупреждения.
    if filter.trim().is_empty() {
        bail!("`log_level` is empty");
    }
    EnvFilter::try_new(filter).map_err(|err| anyhow!("invalid `log_level` `{filter}`: {err}"))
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
        Some(level) => parse_log_filter(level)?,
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
    fn only_the_profile_is_an_option() {
        let args = Wrapper::try_parse_from(["serve", "--profile", "work"])
            .unwrap()
            .serve;
        assert_eq!(args.profile, "work");
        for flag in [
            "--allow-path",
            "--log-level",
            "--allow-write",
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
        for filter in ["=[", "", " "] {
            assert!(subscriber(Some(filter), std::io::sink).is_err());
            let err = check_log_filter(filter).unwrap_err().to_string();
            assert!(err.contains("log_level"), "{err}");
        }
        check_log_filter("info").unwrap();
        check_log_filter("mail_mcp=debug,warn").unwrap();
    }

    #[test]
    fn quiet_targets_match_submodules_only() {
        assert!(is_target("async_imap", "async_imap"));
        assert!(is_target("async_imap::client", "async_imap"));
        assert!(!is_target("async_imap_other", "async_imap"));
    }
}
