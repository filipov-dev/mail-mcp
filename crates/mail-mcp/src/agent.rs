//! Определение агента, который запустил `serve`: подъём по цепочке родительских
//! процессов до `launchd`/`init` и поиск известного MCP-клиента.
//!
//! Родитель `serve` — сам клиент (Claude Code запускает сервер как ребёнок), но между
//! ними могут быть обёртки (`node`, `npx`), поэтому обход продолжается, пока
//! какой-нибудь предок не опознается по argv. Ничего не опознано — агент неизвестен:
//! ключ строится из имени ближайшего родителя (`unknown-zsh`), и запись в списке
//! агентов позволит выдать ему права вручную.
//!
//! Детекция — самоотчёт процесса, не аутентификация: процесс может назваться как угодно.
//! На Windows обхода нет: `serve` работает без ворот доступа, почту по-прежнему режет
//! политика выдачи (см. `docs/security.md`).

use std::path::PathBuf;

/// Имя процесса-предка, выше которого человеческий контекст: терминал или шелл. Запуск
/// `serve` из терминала (владельцем, для проверки) в список агентов не пишется.
const HUMAN_CONTEXTS: [&str; 10] = [
    "sh", "bash", "zsh", "fish", "dash", "ksh", "tmux", "screen", "login", "sshd",
];

/// Известные MCP-клиенты: точное совпадение имени бинарника (argv, без расширения).
const KNOWN_AGENTS: [&str; 13] = [
    "claude",
    "codex",
    "cursor",
    "cursor-agent",
    "windsurf",
    "zed",
    "gemini",
    "opencode",
    "crush",
    "aider",
    "goose",
    "droid",
    "copilot",
];

/// Пути в argv, по которым клиент опознается, даже если сам бинарник называется иначе
/// (`node`): пакет в `node_modules`.
const KNOWN_PACKAGES: [(&str, &str); 3] = [
    ("@anthropic-ai/claude-code", "claude"),
    ("@openai/codex", "codex"),
    ("@google/gemini-cli", "gemini"),
];

/// Сколько предков проверять: `launchd`/`init` — предел и без этого.
const MAX_HOPS: usize = 16;

/// Кто запустил сервер.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Ключ в списках агентов и в правах: `claude` или `unknown-zsh`.
    pub key: String,
    /// Путь исполняемого файла опознанного агента (иначе ближайшего родителя).
    pub exe: Option<PathBuf>,
    /// Опознан известный клиент ([`KNOWN_AGENTS`]).
    pub known: bool,
    /// Имена процессов цепочки, от родителя вверх. Не больше [`MAX_HOPS`].
    pub chain: Vec<String>,
}

impl Identity {
    fn unknown(parent: Option<(String, Option<PathBuf>)>, chain: Vec<String>) -> Self {
        let (name, exe) = parent.unwrap_or_else(|| ("unknown".into(), None));
        Self {
            key: unknown_key(&name),
            exe,
            known: false,
            chain,
        }
    }
}

/// Ключ неизвестного агента: имя ближайшего родителя с префиксом.
fn unknown_key(parent_name: &str) -> String {
    format!("unknown-{parent_name}")
}

/// Опознаёт агента по argv процесса: имя из [`KNOWN_AGENTS`] или [`KNOWN_PACKAGES`]
/// (путь пакета в `node_modules`) и токен argv, по которому опознался (это и есть
/// путь агента).
fn known_agent(argv: &[String]) -> Option<(String, String)> {
    for package in KNOWN_PACKAGES.iter() {
        for token in argv {
            if token.contains(package.0) {
                return Some((package.1.to_owned(), token.clone()));
            }
        }
    }
    for token in argv {
        let name = stem(token);
        if KNOWN_AGENTS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(&name))
        {
            // CLI Cursor называется `cursor-agent`: ключ один у обоих бинарников.
            let name = name.to_ascii_lowercase();
            let key = if name == "cursor-agent" {
                "cursor".to_owned()
            } else {
                name
            };
            return Some((key, token.clone()));
        }
    }
    None
}

/// Имя бинарника argv-элемента: последний элемент пути без расширения, строчными.
fn stem(token: &str) -> String {
    let name = token.rsplit(['/', '\\']).next().unwrap_or(token);
    match name.rfind('.') {
        // `.exe`, `.cmd`, `.js`: у опознания по точному имени расширение не участвует.
        Some(index) if index > 0 => name[..index].to_owned(),
        _ => name.to_owned(),
    }
}

/// Запуск из терминала или шелла: запись в список агентов не пишется. Для `serve`.
/// Ближайший родитель — `chain[0]`; `zsh` и его login-вариант `-zsh` — одно и то же.
#[cfg(unix)]
pub(crate) fn human_context(identity: &Identity) -> bool {
    identity.chain.first().is_some_and(|name| {
        let name = name.trim_start_matches('-');
        HUMAN_CONTEXTS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
    })
}

/// Определяет агента для текущего процесса. На Windows детекции нет.
#[cfg(unix)]
pub fn detect() -> Identity {
    match own_parent() {
        Some(root) => walk(root, process_of),
        None => Identity::unknown(None, Vec::new()),
    }
}

#[cfg(windows)]
pub fn detect() -> Identity {
    Identity::unknown(None, Vec::new())
}

/// pid родителя текущего процесса. Linux — `/proc/self/stat`; macOS — `ps` (`unsafe`
/// в репозитории запрещён, `libc::getppid` — внешняя функция).
#[cfg(target_os = "linux")]
fn own_parent() -> Option<u32> {
    stat_ppid(&std::fs::read_to_string("/proc/self/stat").ok()?)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn own_parent() -> Option<u32> {
    let output = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()?
        .trim()
        .parse()
        .ok()
}

/// Обход цепочки от `root`: `read(pid)` — pid родителя и argv процесса; сбой чтения —
/// стоп. Тестируется подменой `read`.
#[cfg(unix)]
fn walk(root: u32, read: impl Fn(u32) -> Option<(u32, Vec<String>)>) -> Identity {
    let mut chain = Vec::new();
    // Путь ближайшего родителя: у `unknown-…` он и есть exe записи.
    let mut direct_exe = None;
    let mut pid = root;
    for _ in 0..MAX_HOPS {
        if pid <= 1 {
            break;
        }
        let Some((ppid, argv)) = read(pid) else {
            break;
        };
        let name = argv
            .first()
            .map(|token| stem(token))
            .unwrap_or_else(|| format!("pid{pid}"));
        chain.push(name.clone());
        if let Some((key, path)) = known_agent(&argv) {
            return Identity {
                key,
                exe: Some(PathBuf::from(path)),
                known: true,
                chain,
            };
        }
        if direct_exe.is_none() {
            direct_exe = argv.first().map(PathBuf::from);
        }
        pid = ppid;
    }
    // Login-shell `-zsh` и обычный `zsh` — один и тот же родитель.
    let parent = chain
        .first()
        .map(|name| (name.trim_start_matches('-').to_owned(), direct_exe));
    Identity::unknown(parent, chain)
}

/// Родитель и argv процесса. Linux — `/proc`; остальные unix (macOS) — `ps`: `unsafe` в
/// репозитории запрещён, а argv из `ps` приходит склеенным пробелами — для опознания по
/// именам этого достаточно.
#[cfg(target_os = "linux")]
fn process_of(pid: u32) -> Option<(u32, Vec<String>)> {
    let base = std::path::Path::new("/proc").join(pid.to_string());
    let ppid = stat_ppid(&std::fs::read_to_string(base.join("stat")).ok()?)?;
    // Ядра потоки с пустым cmdline не читаются как процессы пользователя.
    let argv = std::fs::read(base.join("cmdline"))
        .ok()?
        .split(|byte| *byte == 0)
        .filter(|token| !token.is_empty())
        .map(|token| String::from_utf8_lossy(token).into_owned())
        .collect::<Vec<_>>();
    if argv.is_empty() {
        return None;
    }
    Some((ppid, argv))
}

/// ppid из `/proc/<pid>/stat`: `pid (comm) state ppid ...`, comm может содержать
/// пробелы, поэтому всё после последней `)`.
#[cfg(target_os = "linux")]
fn stat_ppid(text: &str) -> Option<u32> {
    let rest = text.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_of(pid: u32) -> Option<(u32, Vec<String>)> {
    let output = std::process::Command::new("ps")
        .args(["-o", "ppid=", "-o", "command=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&output.stdout);
    let line = line.lines().next()?;
    let (ppid_text, command) = line.trim_start().split_once(char::is_whitespace)?;
    let ppid: u32 = ppid_text.parse().ok()?;
    let argv = command
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if argv.is_empty() {
        return None;
    }
    Some((ppid, argv))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::path::Path;

    use super::*;

    fn argv(tokens: &[&str]) -> Vec<String> {
        tokens.iter().map(|token| (*token).to_owned()).collect()
    }

    /// Цепочка из карты `pid → (ppid, argv)`. Обход читает `/proc` и `ps` — только unix.
    #[cfg(unix)]
    fn tree<'a>(
        map: &'a [(u32, u32, &'a [&'a str])],
    ) -> impl Fn(u32) -> Option<(u32, Vec<String>)> + 'a {
        let map: Vec<(u32, u32, Vec<String>)> = map
            .iter()
            .map(|(pid, ppid, tokens)| (*pid, *ppid, argv(tokens)))
            .collect();
        move |pid| {
            map.iter()
                .find(|(known, _, _)| *known == pid)
                .map(|(_, ppid, argv)| (*ppid, argv.clone()))
        }
    }

    #[test]
    fn recognizes_clients_by_binary_name() {
        for (tokens, expected) in [
            (&["/opt/homebrew/bin/claude", "mcp", "serve"][..], "claude"),
            (&["node", "/usr/local/bin/codex", "proto"][..], "codex"),
            (&["cursor-agent", "mcp"][..], "cursor"),
            (&["/usr/local/bin/cursor", "mcp"][..], "cursor"),
            (
                &["/Applications/Zed.app/Contents/MacOS/Zed", "mcp"][..],
                "zed",
            ),
            (&["CLAUDE.EXE"][..], "claude"),
        ] {
            assert_eq!(
                known_agent(&argv(tokens)).map(|(key, _)| key).as_deref(),
                Some(expected),
                "{tokens:?}"
            );
        }
    }

    #[test]
    fn recognizes_clients_by_package_path() {
        assert_eq!(
            known_agent(&argv(&[
                "node",
                "/Users/me/.claude/local/node_modules/@anthropic-ai/claude-code/cli.js",
                "serve",
            ]))
            .map(|(key, _)| key)
            .as_deref(),
            Some("claude")
        );
        assert_eq!(
            known_agent(&argv(&[
                "node",
                "/x/node_modules/@openai/codex/bin/codex.js"
            ]))
            .map(|(key, _)| key)
            .as_deref(),
            Some("codex")
        );
    }

    #[test]
    fn ordinary_names_do_not_match() {
        // Подстроки известных имён (`example`, `vampire`) не опознаются: только точное
        // имя бинарника.
        assert_eq!(known_agent(&argv(&["sh", "-c", "echo example.com"])), None);
        assert_eq!(known_agent(&argv(&["vampire", "serve"])), None);
        assert_eq!(known_agent(&argv(&["/usr/bin/node", "cli.js"])), None);
    }

    /// Обход читает `/proc` и `sysctl`: цепочка тестируется только на unix.
    #[cfg(unix)]
    #[test]
    fn walks_up_past_wrappers_to_the_client() {
        // serve ← node (claude через node_modules): агент — claude.
        // Обход начинается с родителя `serve` (pid 10).
        let read = tree(&[(10, 1, &["node", "/x/@anthropic-ai/claude-code/cli.js"])]);
        let identity = walk(10, read);
        assert_eq!(identity.key, "claude");
        assert!(identity.known);
        assert_eq!(identity.chain, ["node"]);
        // Путь агента — совпавший токен argv, а не `argv[0]` обёртки (`node`).
        assert_eq!(
            identity.exe.as_deref(),
            Some(Path::new("/x/@anthropic-ai/claude-code/cli.js"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn stops_at_pid_1_as_unknown() {
        // serve ← zsh ← iTerm2 ← launchd: агент неизвестен, ключ от ближайшего родителя.
        let read = tree(&[
            (10, 5, &["-zsh", "-l"]),
            (5, 1, &["/Applications/iTerm.app/Contents/MacOS/iTerm2"]),
        ]);
        let identity = walk(10, read);
        assert!(!identity.known);
        // Login-shell `-zsh` — тот же ключ, что обычный `zsh`.
        assert_eq!(identity.key, "unknown-zsh");
        // Цепочка хранит настоящие имена; в ключе логин-дефис ушел.
        assert_eq!(identity.chain, ["-zsh", "iTerm2"]);
        assert_eq!(identity.exe.as_deref(), Some(Path::new("-zsh")));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_ancestor_stops_the_walk() {
        // Второй предок не читается: агент неизвестен по первому.
        let read = tree(&[(10, 1, &["bun", "x", "y"])]);
        let identity = walk(10, read);
        assert_eq!(identity.key, "unknown-bun");
        assert_eq!(identity.chain, ["bun"]);
    }

    #[cfg(unix)]
    #[test]
    fn unknown_key_and_human_context() {
        assert_eq!(unknown_key("zsh"), "unknown-zsh");
        assert_eq!(unknown_key("-bash"), "unknown--bash");
        let human = |chain: &[&str]| {
            human_context(&Identity {
                key: "unknown-x".into(),
                exe: None,
                known: false,
                chain: argv(chain),
            })
        };
        assert!(human(&["zsh"]));
        assert!(human(&["-zsh", "iterm2"]));
        assert!(human(&["BASH"]));
        assert!(!human(&["node", "zsh"]));
        assert!(!human(&["claude"]));
        assert!(!human(&[]));
    }

    #[test]
    fn stems_strip_path_and_extension() {
        assert_eq!(stem("/a/b/claude.exe"), "claude");
        assert_eq!(stem("C:\\x\\codex.cmd"), "codex");
        assert_eq!(stem("-zsh"), "-zsh");
        // Скрытый файл: точка в начале имени не отрезается.
        assert_eq!(stem("/a/.zshrc"), ".zshrc");
    }
}
