//! `mail-mcp connect` — регистрация сервера профиля в MCP-клиенте.
//!
//! В конфигурацию клиента попадает только `<абсолютный путь> serve --profile <имя>`: ни
//! учётных данных, ни настроек. Профиль команда не создаёт и не меняет: всё настраивается в
//! `mail-mcp ui`. Перед записью команда показывает, что меняется; чужие записи с тем же
//! именем заменяются только после явного ответа в терминале.

use std::path::PathBuf;

use anyhow::Context;
use clap::Args;
use mcp_kit::registrations::{self, ConfigPaths};

use crate::clients::claude::{self, CommandRunner, SystemRunner};
use crate::clients::{
    ClientKind, EXE_STEM, IDENTITY, Scope, ServerSpec, codex, default_server_name,
};
use crate::profiles::ProfileRepo;
use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV};
use crate::ui::{TerminalUi, Ui};

const CONNECT_HELP: &str = "\
The client config gets only the command `mail-mcp serve --profile <profile>`: no password, \
token or settings. The server name is `mail` for the profile `default` and `mail-<profile>` \
for others unless --name is given.

connect does not create or change the profile. The mailbox, its credentials, the mail policy \
and all other settings change only in `mail-mcp ui`; until you set up the mailbox and the \
policy there, the server starts, but no messages are visible to the agent.

An existing entry with the same name that runs mail-mcp is replaced after confirmation (or \
with --yes). An entry with the same name that runs another server is replaced only after an \
explicit answer in the terminal, never with --yes.";

#[derive(Debug, Clone, Args)]
#[command(after_help = CONNECT_HELP)]
pub struct ConnectArgs {
    /// MCP client to register the server in.
    #[arg(value_enum)]
    pub client: ClientKind,
    /// Profile (one mailbox).
    #[arg(long, env = PROFILE_ENV, default_value = DEFAULT_PROFILE)]
    pub profile: String,
    /// MCP server name in the client config [default: mail, or mail-<profile>].
    #[arg(long)]
    pub name: Option<String>,
    /// Where to register the server in the client. Codex supports only `user`.
    #[arg(long, value_enum, default_value_t = Scope::User)]
    pub scope: Scope,
    /// Do not ask for confirmation before changing the client config.
    ///
    /// An entry with the same name that does not run mail-mcp is never replaced with --yes.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

pub async fn run(args: ConnectArgs) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("cannot determine the path of mail-mcp")?;
    let codex_home = codex::default_codex_home()?;
    let mut paths = ConfigPaths::discover(std::env::current_dir().ok().as_deref());
    paths.codex_config = Some(codex::config_path(&codex_home));
    let mut env = ConnectEnv {
        repo: &ProfileRepo::open_default()?,
        runner: &mut SystemRunner,
        ui: &mut TerminalUi,
        exe,
        codex_home,
        paths,
    };
    connect(&mut env, &args)
}

/// Зависимости `connect`; в тестах — временные каталоги и подставной `claude`.
pub struct ConnectEnv<'a> {
    pub repo: &'a ProfileRepo,
    pub runner: &'a mut dyn CommandRunner,
    pub ui: &'a mut dyn Ui,
    pub exe: PathBuf,
    pub codex_home: PathBuf,
    /// Где искать прежние регистрации (`mcp_kit::registrations`).
    pub paths: ConfigPaths,
}

pub fn connect(env: &mut ConnectEnv<'_>, args: &ConnectArgs) -> anyhow::Result<()> {
    let client = args.client;
    let profile = args.profile.as_str();
    mail_api::credentials::validate_profile_name(profile)?;
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| default_server_name(profile));
    let spec = ServerSpec::new(&name, &env.exe, profile)?;
    match client {
        ClientKind::ClaudeCode => claude::ensure_available(env.runner)?,
        ClientKind::Codex => codex::ensure_scope(args.scope)?,
    }

    if env.repo.get(profile)?.is_none() {
        env.ui.say(&format!(
            "Profile `{profile}` is not set up yet. Until you set up the mailbox and the mail \
             policy with `{EXE_STEM} ui`, the server starts, but no messages are visible."
        ));
    }
    report_other_registrations(env.ui, &env.paths, client, profile, &name);

    let registered = match client {
        ClientKind::ClaudeCode => {
            claude::register(env.runner, env.ui, args.scope, &spec, args.yes)?
        }
        ClientKind::Codex => codex::register(env.ui, &env.codex_home, &spec, args.yes)?,
    };
    if registered {
        env.ui.say(&format!(
            "Done: {} now runs `{}` as MCP server `{}`. Restart the client to pick it up. The \
             settings of the profile change only in `{EXE_STEM} ui`.",
            client.display_name(),
            spec.display(),
            spec.name
        ));
    } else {
        env.ui.say(&format!(
            "{} config was not changed. Re-run `{EXE_STEM} connect {}` to register later.",
            client.display_name(),
            client.name()
        ));
    }
    Ok(())
}

/// Сообщает о других записях этого профиля в том же клиенте (под другими именами): после
/// регистрации агент увидел бы один ящик дважды.
fn report_other_registrations(
    ui: &mut dyn Ui,
    paths: &ConfigPaths,
    client: ClientKind,
    profile: &str,
    name: &str,
) {
    let found = registrations::find(paths, &IDENTITY);
    let others: Vec<String> = found
        .registrations
        .iter()
        .filter(|r| r.client == client.registrations_client())
        .filter(|r| r.serve.profile == profile && r.name != name)
        .map(|r| format!("`{}` ({})", r.name, r.scope))
        .collect();
    if !others.is_empty() {
        ui.say(&format!(
            "{} already runs profile `{profile}` as {}. Remove the extra entries to avoid \
             duplicate tools.",
            client.display_name(),
            others.join(", ")
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use clap::Parser;

    use super::*;
    use crate::clients::TEST_EXE;
    use crate::clients::claude::testing::FakeRunner;
    use crate::ui::testing::ScriptedUi;

    #[derive(Debug, Parser)]
    struct Wrapper {
        #[command(flatten)]
        connect: ConnectArgs,
    }

    fn parse(args: &[&str]) -> ConnectArgs {
        let mut argv = vec!["connect"];
        argv.extend_from_slice(args);
        Wrapper::try_parse_from(argv).unwrap().connect
    }

    struct Fixture {
        dir: tempfile::TempDir,
        repo: ProfileRepo,
        runner: FakeRunner,
        ui: ScriptedUi,
    }

    impl Fixture {
        fn new(answers: &[&str]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                repo: ProfileRepo::new(dir.path().join("config"), dir.path().join("data")),
                runner: FakeRunner::default(),
                ui: ScriptedUi::answering(answers),
                dir,
            }
        }

        fn codex_home(&self) -> PathBuf {
            self.dir.path().join("codex")
        }

        fn connect(&mut self, args: &ConnectArgs) -> anyhow::Result<()> {
            let codex_home = self.codex_home();
            let paths = ConfigPaths {
                claude_json: Some(self.dir.path().join(".claude.json")),
                project_mcp_json: None,
                codex_config: Some(codex::config_path(&codex_home)),
            };
            let mut env = ConnectEnv {
                repo: &self.repo,
                runner: &mut self.runner,
                ui: &mut self.ui,
                exe: PathBuf::from(TEST_EXE),
                codex_home,
                paths,
            };
            connect(&mut env, args)
        }
    }

    #[test]
    fn parses_flags() {
        let args = parse(&["codex", "--profile", "work", "--name", "inbox", "--yes"]);
        assert_eq!(args.client, ClientKind::Codex);
        assert_eq!(args.profile, "work");
        assert_eq!(args.name.as_deref(), Some("inbox"));
        assert!(args.yes);
        let args = parse(&["claude-code", "--scope", "project"]);
        assert_eq!(args.profile, "default");
        assert_eq!(args.scope, Scope::Project);
        // Ни настроек, ни учётных данных.
        for flag in ["--allow-write", "--allow-path", "--password", "--token"] {
            assert!(
                Wrapper::try_parse_from(["connect", "codex", flag, "x"]).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn registers_in_codex_without_flags() {
        let mut fixture = Fixture::new(&["y"]);
        fixture
            .connect(&parse(&["codex", "--profile", "work"]))
            .unwrap();
        let text = fs::read_to_string(codex::config_path(&fixture.codex_home())).unwrap();
        assert!(text.contains("[mcp_servers.mail-work]"), "{text}");
        assert!(
            text.contains(r#"args = ["serve", "--profile", "work"]"#),
            "{text}"
        );
        let out = fixture.ui.text();
        assert!(out.contains("not set up yet"), "{out}");
        assert!(out.contains("Done: Codex"), "{out}");
        assert!(out.contains("only in `mail-mcp ui`"), "{out}");
    }

    /// Своя запись с удалёнными флагами заменяется без вопроса о чужой записи; профиль не
    /// меняется.
    #[test]
    fn replaces_an_old_entry_with_removed_options() {
        let mut fixture = Fixture::new(&[]);
        let home = fixture.codex_home();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            codex::config_path(&home),
            format!(
                "[mcp_servers.mail-work]\ncommand = \"{}\"\nargs = [\"serve\", \"--profile\", \
                 \"work\", \"--log-level\", \"debug\"]\n",
                TEST_EXE.replace('\\', "\\\\")
            ),
        )
        .unwrap();
        fs::create_dir_all(fixture.repo.path().parent().unwrap()).unwrap();
        let profiles = "[profiles.work]\nhost = \"h\"\nusername = \"u\"\nlog_level = \"info\"\n";
        fs::write(fixture.repo.path(), profiles).unwrap();
        fixture
            .connect(&parse(&["codex", "--profile", "work", "--yes"]))
            .unwrap();
        let text = fs::read_to_string(codex::config_path(&home)).unwrap();
        assert!(
            text.contains(r#"args = ["serve", "--profile", "work"]"#),
            "{text}"
        );
        assert_eq!(fs::read_to_string(fixture.repo.path()).unwrap(), profiles);
    }

    #[test]
    fn registers_in_claude_code() {
        let mut fixture = Fixture::new(&[]);
        fixture.connect(&parse(&["claude-code", "--yes"])).unwrap();
        assert_eq!(
            fixture.runner.calls,
            [
                vec!["--version".to_owned()],
                claude::add_args(
                    Scope::User,
                    &ServerSpec::new("mail", Path::new(TEST_EXE), "default").unwrap()
                )
            ]
        );
    }

    #[test]
    fn declined_registration_changes_nothing() {
        let mut fixture = Fixture::new(&["n"]);
        fixture.connect(&parse(&["codex"])).unwrap();
        assert!(!codex::config_path(&fixture.codex_home()).exists());
        assert!(fixture.ui.text().contains("was not changed"));
    }

    #[test]
    fn codex_supports_only_the_user_scope() {
        let mut fixture = Fixture::new(&[]);
        let err = fixture
            .connect(&parse(&["codex", "--scope", "project"]))
            .unwrap_err();
        assert!(err.to_string().contains("--scope user"), "{err}");
        assert!(
            fixture
                .connect(&parse(&["codex", "--profile", "a b"]))
                .is_err()
        );
    }

    #[test]
    fn reports_the_same_profile_under_another_name() {
        let mut fixture = Fixture::new(&["y"]);
        let home = fixture.codex_home();
        fs::create_dir_all(&home).unwrap();
        fs::write(
            codex::config_path(&home),
            format!(
                "[mcp_servers.old-mail]\ncommand = \"{}\"\nargs = [\"serve\", \"--profile\", \"work\"]\n",
                TEST_EXE.replace('\\', "\\\\")
            ),
        )
        .unwrap();
        fixture
            .connect(&parse(&["codex", "--profile", "work"]))
            .unwrap();
        let out = fixture.ui.text();
        assert!(out.contains("`old-mail`"), "{out}");
    }
}
