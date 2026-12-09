//! Бинарник `mail-mcp`: CLI и stdio-транспорт MCP-сервера чтения почты.
//!
//! Все настройки (ящик, учётные данные, режим и правила, каталоги, логи) меняются только в
//! TUI (`mail-mcp ui`). `main` только разбирает аргументы и вызывает модуль подкоманды из
//! [`cli`]; на удалённые флаги отвечает [`mcp_kit::removed`].

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mcp_kit::removed::{self, Parsed};

// Часть API одобренных значений и профилей нужна только TUI.
#[allow(dead_code)]
mod approved;
// Опознание агентов и права на профиль: `serve` (ворота) и TUI (вкладка Agents).
// На Windows детекции нет: часть модуля агентов не используется.
#[cfg_attr(windows, allow(dead_code))]
mod agent;
#[cfg_attr(windows, allow(dead_code))]
mod agents;
mod cache;
mod cli;
mod clients;
// Группы правил доступа: манифест и хранилище (связки агент×профиль — в `agents`).
#[allow(dead_code)]
mod groups;
// Ворота доступа: на Windows детекции нет, доступ режет политика.
#[cfg(unix)]
mod gate;
mod keys;
// Миграция доступа 0.4 → 0.5: группа default из политики профиля.
#[allow(dead_code)]
mod migrate;
#[allow(dead_code)]
mod profiles;
mod setup;
mod tui;
// `CaptureUi` — для действий из TUI.
#[allow(dead_code)]
mod ui;

/// MCP server and CLI for reading mail over IMAP with access rules.
///
/// The server only reads mail. The mailbox, its credentials, the mail policy (which
/// messages the agent sees) and all other settings are set only in `mail-mcp ui`.
#[derive(Debug, Parser)]
#[command(name = "mail-mcp", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the MCP server over stdio for a profile (one mailbox).
    Serve(cli::serve::ServeArgs),
    /// Call a tool of the server from the terminal, with the policy of the profile.
    Call(cli::call::CallCommand),
    /// Register the server of a profile in an MCP client (Claude Code, Codex).
    Connect(cli::connect::ConnectArgs),
    /// Set up profiles, credentials, the mail policy and all other settings in an
    /// interactive terminal UI.
    Ui(cli::ui::UiArgs),
    /// Internal: evaluate one `jq` filter for the server (JSON on stdin and stdout).
    #[command(name = "jq-worker", hide = true)]
    JqWorker,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    let cli = match removed::parse::<Cli>(approved::BIN) {
        Parsed::Cli(cli) => cli,
        Parsed::Removed(removed) => return Ok(removed.report().await),
    };
    match cli.command {
        Command::Serve(args) => cli::serve::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::Call(args) => cli::call::run(args).await,
        Command::Connect(args) => cli::connect::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::Ui(args) => cli::ui::run(args).await.map(|()| ExitCode::SUCCESS),
        Command::JqWorker => cli::jq_worker::run().map(|()| ExitCode::SUCCESS),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn has_no_commands_that_change_settings() {
        let names: Vec<String> = Cli::command()
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
            .map(|command| command.get_name().to_owned())
            .collect();
        assert_eq!(names, ["serve", "call", "connect", "ui"]);
    }

    /// Вкладка Clients говорит о записи то же, что будет при запуске `serve`.
    #[test]
    fn registration_findings_match_the_start_of_serve() {
        use mcp_kit::registrations::{self, Finding};

        let registration = |args: &[&str]| {
            let json = serde_json::json!({
                "mcpServers": { "mail": { "command": "/usr/local/bin/mail-mcp", "args": args } }
            });
            registrations::claude_json(&json.to_string(), &clients::IDENTITY)
                .unwrap()
                .remove(0)
        };
        let start = |args: &[&str]| {
            let args: Vec<_> = std::iter::once("mail-mcp")
                .chain(args.iter().copied())
                .map(Into::into)
                .collect();
            removed::parse_from::<Cli>(approved::BIN, &args, false)
        };

        for args in [
            &["serve"][..],
            &["serve", "--profile", "work"],
            &["serve", "--profile=work"],
        ] {
            assert!(registrations::check(&registration(args)).is_empty());
            assert!(matches!(start(args), Ok(Parsed::Cli(_))), "{args:?}");
        }
        for args in [
            &["serve", "--profile", "work", "--allow-path", "/tmp/mail"][..],
            &["serve", "--log-level=debug"],
            &["serve", "--allow-write", "--unknown"],
        ] {
            let registration = registration(args);
            let findings = registrations::check(&registration);
            let [Finding::RemovedFlags(flags)] = findings.as_slice() else {
                panic!("{args:?}: {findings:?}");
            };
            let Ok(Parsed::Removed(removed)) = start(args) else {
                panic!("{args:?}");
            };
            assert_eq!(removed.place(), removed::Place::Client);
            let message = removed.message();
            assert!(message.contains(&removed::describe(flags)), "{message}");
            assert!(message.contains("mail-mcp ui"), "{message}");
        }
        for args in [&["serve", "--unknown"][..], &["serve", "extra"]] {
            assert!(matches!(
                registrations::check(&registration(args)).as_slice(),
                [Finding::UnknownArgs(_)]
            ));
            assert!(start(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn removed_options_of_other_commands_point_to_the_ui() {
        for args in [
            &["mail-mcp", "call", "--allow-path", "/tmp"][..],
            &["mail-mcp", "connect", "codex", "--allow-path", "/tmp"],
        ] {
            let args: Vec<_> = args.iter().map(Into::into).collect();
            let Ok(Parsed::Removed(removed)) =
                removed::parse_from::<Cli>(approved::BIN, &args, false)
            else {
                panic!("{args:?}");
            };
            assert_eq!(removed.place(), removed::Place::Console);
            assert!(removed.message().contains("mail-mcp ui"));
        }
    }
}
