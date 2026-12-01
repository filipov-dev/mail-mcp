//! Исправление регистрации из TUI (вкладка Clients): запись получает те же команду и
//! аргументы, что записал бы `connect`, остальное в ней не меняется.

use std::path::Path;

use mcp_kit::registrations::{self, Client, Registration};
use mcp_kit::removed;

use super::claude::{self, CommandRunner};
use super::{EXE_STEM, Scope, ServerSpec, codex, shell_join};
use crate::setup::PROFILE_ENV;
use crate::ui::CaptureUi;

/// Где запущен `ui`: от этого зависит, какие записи можно исправить.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    /// Абсолютный путь к этому бинарнику.
    pub exe: &'a Path,
    /// Рабочий каталог: записи проекта исправляются только из его каталога.
    pub cwd: Option<&'a Path>,
}

/// Чем заменить команду записи. `Err` — исправить можно только вручную, и как.
pub fn plan(registration: &Registration, place: Place<'_>) -> Result<ServerSpec, String> {
    if !registration.is_stdio_serve() {
        return Err(format!(
            "it is not a stdio `serve` command: remove it from the client and use \
             `{EXE_STEM} connect`"
        ));
    }
    let profile = &registration.serve.profile;
    let by_hand = |why: String| {
        format!(
            "{why}: in its config, set the arguments to `{}`",
            shell_join(registration.repaired_args().iter().map(String::as_str))
        )
    };
    let spec = ServerSpec::new(&registration.name, place.exe, profile)
        .map_err(|err| by_hand(format!("{err:#}")))?;
    if registration.client == Client::Codex {
        return Ok(spec);
    }
    // Значения переменных не читаются (там могут быть чужие секреты), а `claude mcp add`
    // записал бы запись без них. Профиль и так станет явным аргументом.
    let env: Vec<&str> = registration
        .env_names
        .iter()
        .map(String::as_str)
        .filter(|name| *name != PROFILE_ENV)
        .collect();
    if !env.is_empty() {
        return Err(by_hand(format!(
            "it has environment variables ({}) that `claude mcp add` would drop",
            env.join(", ")
        )));
    }
    match &registration.scope {
        registrations::Scope::User => Ok(spec),
        registrations::Scope::Project(dir) if Some(dir.as_path()) == place.cwd => Ok(spec),
        registrations::Scope::Project(dir) => Err(format!(
            "it belongs to another project: in {}, run `{EXE_STEM} connect claude-code --scope \
             project --name {} --profile {profile}`",
            dir.display(),
            registration.name
        )),
        registrations::Scope::Local(dir) => Err(format!(
            "it has the local scope: in {}, run `claude mcp remove --scope local {name}` and \
             `claude mcp add --scope local {name} -- {}`",
            dir.display(),
            spec.display(),
            name = registration.name
        )),
    }
}

/// Исправляет запись по [`plan`]. Возвращает сообщение для владельца: что теперь запускает
/// клиент и какие удалённые параметры ушли из записи.
pub fn repair(
    runner: &mut dyn CommandRunner,
    codex_home: &Path,
    registration: &Registration,
    place: Place<'_>,
) -> Result<String, String> {
    let spec = plan(registration, place)?;
    let result = match registration.client {
        Client::Codex => codex::repair(codex_home, &spec),
        Client::ClaudeCode => {
            let scope = match registration.scope {
                registrations::Scope::Project(_) => Scope::Project,
                _ => Scope::User,
            };
            // Своя запись заменяется без вопроса: владелец уже подтвердил её в TUI.
            claude::ensure_available(runner)
                .and_then(|()| {
                    claude::register(runner, &mut CaptureUi::default(), scope, &spec, true)
                })
                .map(drop)
        }
    };
    result.map_err(|err| format!("{err:#}"))?;
    let mut message = format!(
        "{} now runs `{}` as `{}`. Restart the client to pick it up.",
        registration.client.display_name(),
        spec.display(),
        spec.name
    );
    let removed = &registration.serve.removed;
    if !removed.is_empty() {
        message.push_str(&format!(
            " Removed from the entry: {}. The profile may not have these settings: check the \
             directories and the log level of profile `{}` on tab 1 (Mailbox).",
            removed::describe(removed),
            registration.serve.profile
        ));
    }
    Ok(message)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::clients::claude::testing::{FakeRunner, exists, get_output};
    use crate::clients::{IDENTITY, TEST_EXE};

    const PLACE: fn(Option<&Path>) -> Place<'_> = |cwd| Place {
        exe: Path::new(TEST_EXE),
        cwd,
    };

    fn claude_entry(env: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "command": "/old/mail-mcp",
            "args": ["serve", "--allow-path", "/tmp/mail", "--profile", "work"],
            "env": env,
        })
    }

    fn user_entry(env: serde_json::Value) -> Registration {
        let json = serde_json::json!({ "mcpServers": { "mail-work": claude_entry(env) } });
        registrations::claude_json(&json.to_string(), &IDENTITY)
            .unwrap()
            .remove(0)
    }

    #[test]
    fn codex_entry_keeps_everything_but_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = codex::config_path(dir.path());
        let before = "model = \"gpt-5\"\n\n[mcp_servers.mail-work] # ours\n\
             command = \"/old/mail-mcp\"\nargs = [\"serve\", \"--log-level\", \"debug\"]\n\
             startup_timeout_sec = 30\n\n[mcp_servers.mail-work.env]\n\
             MAIL_MCP_PROFILE = \"work\"\nHTTPS_PROXY = \"http://proxy.example.com\"\n";
        fs::write(&path, before).unwrap();
        let registration = registrations::codex_toml(before, &IDENTITY)
            .unwrap()
            .remove(0);
        assert!(!registrations::check(&registration).is_empty());

        let mut runner = FakeRunner::default();
        let message = repair(&mut runner, dir.path(), &registration, PLACE(None)).unwrap();
        assert!(runner.calls.is_empty());
        assert!(message.contains("`--log-level debug`"), "{message}");
        assert!(message.contains("tab 1"), "{message}");

        let after = fs::read_to_string(&path).unwrap();
        for kept in [
            "model = \"gpt-5\"",
            "[mcp_servers.mail-work] # ours",
            "startup_timeout_sec = 30",
            "HTTPS_PROXY = \"http://proxy.example.com\"",
        ] {
            assert!(after.contains(kept), "{kept}: {after}");
        }
        let repaired = registrations::codex_toml(&after, &IDENTITY)
            .unwrap()
            .remove(0);
        assert_eq!(repaired.args, registration.repaired_args());
        assert_eq!(repaired.args, ["serve", "--profile", "work"]);
        assert_eq!(repaired.command, PathBuf::from(TEST_EXE));
        assert_eq!(repaired.env_names, registration.env_names);
        assert!(registrations::check(&repaired).is_empty());
    }

    #[test]
    fn codex_entry_that_changed_meanwhile_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = codex::config_path(dir.path());
        let entry = "[mcp_servers.mail]\ncommand = \"/old/mail-mcp\"\nargs = [\"serve\"]\n";
        let registration = registrations::codex_toml(entry, &IDENTITY)
            .unwrap()
            .remove(0);
        for now in ["", "[mcp_servers.mail]\ncommand = \"node\"\n"] {
            fs::write(&path, now).unwrap();
            let mut runner = FakeRunner::default();
            repair(&mut runner, dir.path(), &registration, PLACE(None)).unwrap_err();
            assert_eq!(fs::read_to_string(&path).unwrap(), now);
        }
    }

    #[test]
    fn claude_user_entry_is_replaced() {
        let registration = user_entry(serde_json::json!({ "MAIL_MCP_PROFILE": "other" }));
        let mut runner = FakeRunner::default();
        runner
            .results
            .extend([Default::default(), exists(), get_output("/old/mail-mcp")]);
        runner.results[0].success = true;
        let message = repair(
            &mut runner,
            Path::new("/unused"),
            &registration,
            PLACE(None),
        )
        .unwrap();
        assert!(message.contains("`--allow-path /tmp/mail`"), "{message}");
        let spec = ServerSpec::new("mail-work", Path::new(TEST_EXE), "work").unwrap();
        assert_eq!(spec.args, registration.repaired_args());
        assert_eq!(
            runner.calls,
            [
                vec!["--version".to_owned()],
                claude::add_args(Scope::User, &spec),
                claude::get_args("mail-work"),
                claude::remove_args(Scope::User, "mail-work"),
                claude::add_args(Scope::User, &spec),
            ]
        );
    }

    #[test]
    fn entries_that_need_the_owner_have_instructions() {
        let manual = |registration: &Registration| {
            let mut runner = FakeRunner::default();
            let err = repair(
                &mut runner,
                Path::new("/unused"),
                registration,
                PLACE(Some(Path::new("/here"))),
            )
            .unwrap_err();
            assert!(runner.calls.is_empty(), "{:?}", runner.calls);
            err
        };
        // Переменные, которые потерял бы `claude mcp add`.
        let err = manual(&user_entry(serde_json::json!({ "HTTPS_PROXY": "secret" })));
        assert!(err.contains("HTTPS_PROXY"), "{err}");
        assert!(!err.contains("secret"), "{err}");
        assert!(err.contains("`serve --profile work`"), "{err}");

        // Запись одного проекта (local).
        let json = serde_json::json!({ "projects": { "/there": { "mcpServers": {
            "mail-work": claude_entry(serde_json::json!({}))
        } } } });
        let local = registrations::claude_json(&json.to_string(), &IDENTITY)
            .unwrap()
            .remove(0);
        let err = manual(&local);
        assert!(err.contains("--scope local"), "{err}");
        assert!(err.contains("serve --profile work"), "{err}");
        assert!(!err.contains("allow-path"), "{err}");

        // `.mcp.json`: только из каталога своего проекта.
        let json = serde_json::json!({ "mcpServers": {
            "mail-work": claude_entry(serde_json::json!({}))
        } });
        let project = |dir: &str| {
            registrations::project_mcp_json(&json.to_string(), Path::new(dir), &IDENTITY)
                .unwrap()
                .remove(0)
        };
        let err = manual(&project("/there"));
        assert!(err.contains("connect claude-code --scope project"), "{err}");
        assert!(plan(&project("/here"), PLACE(Some(Path::new("/here")))).is_ok());

        // Не `serve`: такую запись программа не заменяет.
        let mut other = user_entry(serde_json::json!({}));
        other.serve.subcommand = Some("call".into());
        assert!(manual(&other).contains("not a stdio"));
    }
}
