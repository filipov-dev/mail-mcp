//! Регистрация MCP-сервера в клиентах (Claude Code, Codex).
//!
//! Пишет `connect`; читает (для TUI и подсказок `connect`) `mcp_kit::registrations`.

pub mod claude;
pub mod codex;

use std::path::Path;

use anyhow::{Context, bail};
use clap::ValueEnum;
use mcp_kit::registrations::ServerIdentity;

use crate::setup::{DEFAULT_PROFILE, PROFILE_ENV};

/// Абсолютный путь к бинарнику для тестов. В Windows путь без буквы диска не абсолютный.
#[cfg(test)]
pub(crate) const TEST_EXE: &str = if cfg!(windows) {
    r"C:\tools\mail-mcp.exe"
} else {
    "/usr/local/bin/mail-mcp"
};

/// Имя сервера в конфигурации MCP-клиентов для профиля `default`.
pub const DEFAULT_SERVER_NAME: &str = "mail";

/// Имя исполняемого файла `mail-mcp` без расширения: по нему узнаём свои записи.
pub const EXE_STEM: &str = "mail-mcp";

/// Как `mcp_kit::registrations` узнаёт записи этого бинарника.
pub const IDENTITY: ServerIdentity<'static> = ServerIdentity {
    exe_stem: EXE_STEM,
    default_profile: DEFAULT_PROFILE,
    profile_env: PROFILE_ENV,
};

/// Максимальная длина имени сервера.
const MAX_SERVER_NAME_LEN: usize = 64;

/// Поддерживаемые MCP-клиенты.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ClientKind {
    /// Claude Code (`claude mcp add`).
    ClaudeCode,
    /// OpenAI Codex (`$CODEX_HOME/config.toml`).
    Codex,
}

impl ClientKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
        }
    }

    /// Тот же клиент в терминах `mcp_kit::registrations`.
    pub fn registrations_client(self) -> mcp_kit::registrations::Client {
        match self {
            Self::ClaudeCode => mcp_kit::registrations::Client::ClaudeCode,
            Self::Codex => mcp_kit::registrations::Client::Codex,
        }
    }
}

/// Область конфигурации клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Scope {
    /// Available in all projects of the current user.
    #[default]
    User,
    /// Shared with the project (Claude Code: `.mcp.json` in the current directory).
    Project,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

/// Имя сервера по умолчанию: `mail` для профиля `default`, `mail-<профиль>` для остальных.
pub fn default_server_name(profile: &str) -> String {
    if profile == DEFAULT_PROFILE {
        DEFAULT_SERVER_NAME.to_owned()
    } else {
        format!("{DEFAULT_SERVER_NAME}-{profile}")
    }
}

/// Проверяет имя сервера в конфигурации клиента: оно становится ключом TOML Codex и
/// аргументом `claude mcp add`, поэтому допускаются только `[A-Za-z0-9_-]`, без `-` в начале.
pub fn validate_server_name(name: &str) -> anyhow::Result<()> {
    let valid_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if name.is_empty() || name.len() > MAX_SERVER_NAME_LEN || !valid_chars || name.starts_with('-')
    {
        bail!(
            "invalid server name `{name}`: use 1-{MAX_SERVER_NAME_LEN} characters from A-Z, a-z, 0-9, `_`, `-`, not starting with `-`"
        );
    }
    Ok(())
}

/// Команда запуска сервера, которую получает MCP-клиент: `<exe> serve --profile <p>`. Ни
/// учётных данных, ни флагов доступа и политики в ней нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSpec {
    /// Имя сервера в конфигурации клиента.
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
}

impl ServerSpec {
    /// `exe` — абсолютный путь к бинарнику. Путь не канонизируется: при установке через
    /// Homebrew symlink в `bin/` переживает обновление версии, а путь в `Cellar` — нет.
    pub fn new(name: &str, exe: &Path, profile: &str) -> anyhow::Result<Self> {
        validate_server_name(name)?;
        if !exe.is_absolute() {
            bail!("executable path `{}` is not absolute", exe.display());
        }
        let command = exe
            .to_str()
            .with_context(|| format!("executable path `{}` is not valid UTF-8", exe.display()))?
            .to_owned();
        Ok(Self {
            name: name.to_owned(),
            command,
            args: vec![
                "serve".to_owned(),
                "--profile".to_owned(),
                profile.to_owned(),
            ],
        })
    }

    /// Команда целиком для показа пользователю.
    pub fn display(&self) -> String {
        shell_join(
            std::iter::once(self.command.as_str()).chain(self.args.iter().map(String::as_str)),
        )
    }
}

/// Запускает ли команда `command` бинарник `mail-mcp` (по имени файла, с `.exe` или без).
pub fn is_own_command(command: &str) -> bool {
    // Разделители обеих систем: конфиг мог быть записан на другой ОС.
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    // Имя с `.exe` — путь Windows, где регистр в именах файлов не различается.
    // Без `.exe` имя сравнивается точно.
    match file.len().checked_sub(".exe".len()) {
        Some(split)
            if file.is_char_boundary(split) && file[split..].eq_ignore_ascii_case(".exe") =>
        {
            file[..split].eq_ignore_ascii_case(EXE_STEM)
        }
        _ => file == EXE_STEM,
    }
}

/// Склеивает аргументы в строку для показа, экранируя их как в POSIX shell.
pub fn shell_join<'a>(args: impl IntoIterator<Item = &'a str>) -> String {
    args.into_iter()
        .map(shell_quote)
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '/' | ',' | ':' | '=' | '@' | '+')
        });
    if safe {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn server_spec_args() {
        let exe = PathBuf::from(TEST_EXE);
        let spec = ServerSpec::new("mail", &exe, "default").unwrap();
        assert_eq!(spec.name, "mail");
        assert_eq!(spec.command, TEST_EXE);
        // Ни флагов доступа, ни политики: только профиль.
        assert_eq!(spec.args, ["serve", "--profile", "default"]);
    }

    #[test]
    fn default_names() {
        assert_eq!(default_server_name("default"), "mail");
        assert_eq!(default_server_name("work"), "mail-work");
        validate_server_name(&default_server_name("work_2")).unwrap();
    }

    #[test]
    fn server_spec_requires_absolute_path_and_valid_name() {
        assert!(ServerSpec::new("mail", Path::new("mail-mcp"), "x").is_err());
        let exe = PathBuf::from(TEST_EXE);
        for bad in ["", "-x", "a b", "a.b", "a/b", "почта", &"x".repeat(65)] {
            assert!(ServerSpec::new(bad, &exe, "x").is_err(), "{bad}");
        }
    }

    #[test]
    fn recognizes_own_command() {
        assert!(is_own_command("/opt/homebrew/bin/mail-mcp"));
        assert!(is_own_command(r"C:\tools\mail-mcp.exe"));
        assert!(is_own_command(r"C:\Tools\MAIL-MCP.EXE"));
        assert!(is_own_command("C:/tools/Mail-Mcp.Exe"));
        assert!(is_own_command("mail-mcp"));
        assert!(!is_own_command(r"C:\tools\mail-mcp-old.exe"));
        assert!(!is_own_command(r"C:\tools\mail-mcp.exe.bak"));
        assert!(!is_own_command("/usr/local/bin/Mail-MCP"));
        assert!(!is_own_command(".exe"));
        assert!(!is_own_command("/usr/bin/node"));
    }

    #[test]
    fn shell_join_quotes_unsafe_args() {
        assert_eq!(
            shell_join(["/My Apps/bin", "it's", "plain-arg"]),
            r"'/My Apps/bin' 'it'\''s' plain-arg"
        );
    }
}
