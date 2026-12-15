//! `mail-mcp call` — вызов инструментов сервера из консоли.
//!
//! Сервер собирается тем же кодом, что в `serve` ([`crate::setup`]): та же политика профиля
//! (читается при каждом вызове), тот же журнал выдачи, те же каталоги и логи. Вызов идёт
//! через MCP-клиент в этом же процессе ([`mcp_kit::call`]), поэтому проверка аргументов и
//! ответы те же, что у агента.

use std::process::ExitCode;

use anyhow::anyhow;
use clap::Args;
use mcp_kit::call::{self, CallArgs, Session, TerminalIo};

use crate::cli::serve::load_setup;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV, Setup};

const CALL_HELP: &str = "\
Without TOOL, lists the tools of the server. With TOOL and --schema, prints the input schema \
of the tool. Otherwise calls the tool and prints its result; the exit code is 1 when the tool \
returns an error.

Arguments: `name=value` takes the type from the tool's schema (numbers, booleans, JSON arrays \
and objects; a comma-separated list for an array of strings), `name:=JSON` is always JSON, and \
--args takes all arguments as one JSON object (`-` reads it from stdin).

The same mail policy as `serve` applies: only messages allowed by the approved policy of the \
profile are visible, and every message returned is written to the journal. All settings are in \
the profile and change only in `mail-mcp ui`.";

#[derive(Debug, Clone, Args)]
#[command(after_help = CALL_HELP)]
pub struct CallCommand {
    /// Profile (one mailbox).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    #[command(flatten)]
    pub call: CallArgs,
}

pub async fn run(args: CallCommand) -> anyhow::Result<ExitCode> {
    // `call` — руки владельца: правила группы по умолчанию плюс отметки профиля.
    let setup = load_setup(&args.profile, &[crate::groups::DEFAULT_GROUP.to_owned()])?;
    let outcome = call_with(setup, &args.call, &mut TerminalIo::default()).await?;
    Ok(ExitCode::from(outcome.exit_code()))
}

/// Собирает сервер из `setup` и выполняет `call`. Отдельно от [`run`] для тестов.
pub async fn call_with(
    setup: Setup,
    args: &CallArgs,
    io: &mut dyn call::CallIo,
) -> anyhow::Result<call::CallOutcome> {
    let session = Session::start(setup.server())
        .await
        .map_err(|err| anyhow!(err))?;
    let outcome = call::run(&session, args, io).await;
    session.close().await;
    outcome.map_err(|err| anyhow!(err))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::Arc;

    use clap::Parser;
    use mail_api::credentials::MemoryCredentialStore;
    use mail_api::imap::ImapOptions;
    use mail_mcp_core::policy::Policy;

    use super::*;
    use crate::approved::LoadedValue;
    use crate::profiles::ProfileRepo;
    use crate::setup::Sources;

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(flatten)]
        call: CallCommand,
    }

    fn parse(args: &[&str]) -> CallCommand {
        let mut argv = vec!["call"];
        argv.extend_from_slice(args);
        Wrapper::try_parse_from(argv).unwrap().call
    }

    #[derive(Default)]
    struct BufferIo {
        out: Vec<u8>,
    }

    impl call::CallIo for BufferIo {
        fn out(&mut self) -> &mut dyn Write {
            &mut self.out
        }
        fn read_stdin(&mut self) -> io::Result<String> {
            Ok(String::new())
        }
        fn confirm(&mut self, _question: &str) -> io::Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn parses_flags_and_tool_arguments() {
        let args = parse(&["--profile", "work", "get_message", "id=INBOX/1/2"]);
        assert_eq!(args.profile, "work");
        assert_eq!(args.call.tool.as_deref(), Some("get_message"));
        assert_eq!(args.call.params, ["id=INBOX/1/2"]);
        assert_eq!(parse(&[]).profile, "default");
        for flag in ["--allow-path", "--allow-write", "--log-level"] {
            assert!(
                Wrapper::try_parse_from(["call", flag, "x"]).is_err(),
                "{flag}"
            );
        }
    }

    #[tokio::test]
    async fn lists_tools_without_mailbox_and_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let repo = ProfileRepo::new(dir.path().join("config"), dir.path().join("data"));
        let sources = Sources {
            credentials: Arc::new(MemoryCredentialStore::default()),
            marks: Arc::new(|_: &str| Ok(Vec::new())),
            policy: Arc::new(|_: &str| LoadedValue {
                value: Policy::default(),
                warning: None,
            }),
            account: Arc::new(|_: &str| Ok(None)),
            header_cache: Arc::new(|_: &str| Ok(false)),
            imap: ImapOptions::default(),
            jq: mail_mcp_core::jq::JqRunner::in_process(),
        };
        let setup = Setup::load("work", &["default".to_owned()], &repo, None, &sources).unwrap();
        let mut io = BufferIo::default();
        let args = parse(&["--profile", "work"]);
        let outcome = call_with(setup, &args.call, &mut io).await.unwrap();
        assert_eq!(outcome.exit_code(), 0);
        let list = String::from_utf8(io.out).unwrap();
        assert!(list.contains("search_messages"), "{list}");
    }
}
