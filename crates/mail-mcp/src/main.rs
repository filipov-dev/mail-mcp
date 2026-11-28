//! Бинарник `mail-mcp`: CLI и stdio-транспорт MCP-сервера чтения почты.
//!
//! Настройки (ящик, учётные данные, режим и правила) меняются только в TUI (`mail-mcp ui`).
//! `main` только разбирает аргументы и вызывает модуль подкоманды из [`cli`].

use std::process::ExitCode;

use clap::{Parser, Subcommand};

// Часть API одобренных значений и профилей нужна только TUI.
#[allow(dead_code)]
mod approved;
mod cache;
mod cli;
mod clients;
mod keys;
#[allow(dead_code)]
mod profiles;
mod setup;
mod tui;
// `CaptureUi` — для действий из TUI.
#[allow(dead_code)]
mod ui;

/// MCP server and CLI for reading mail over IMAP with access rules.
///
/// The server only reads mail. The mailbox, its credentials and the mail policy (which
/// messages the agent sees) are set only in `mail-mcp ui`.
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
    /// Set up profiles, credentials and the mail policy in an interactive terminal UI.
    Ui(cli::ui::UiArgs),
    /// Internal: evaluate one `jq` filter for the server (JSON on stdin and stdout).
    #[command(name = "jq-worker", hide = true)]
    JqWorker,
}

#[tokio::main]
async fn main() -> anyhow::Result<ExitCode> {
    match Cli::parse().command {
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
}
