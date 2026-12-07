//! Агенты профиля: кто подключался (`agents.toml`) и кому выданы права (системное
//! хранилище, как у политики — [`crate::approved`]).
//!
//! Список агентов — то, что видно владельцу в TUI: `serve` при старте дописывает туда
//! опознанного агента или неизвестного (ключ `unknown-…`), чтобы его можно было настроить.
//! Права — одобренное значение `mail-mcp.agents` (учётная запись — имя профиля): какие
//! агенты допущены к ящику профиля. По умолчанию допущенных нет; выдача на macOS — после
//! подтверждения владельца (Touch ID или пароль), как расширение политики. Запуск с правом,
//! вписанным в файл в обход TUI, ничего не даёт: источник прав — хранилище, а не `agents.toml`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};
use mcp_kit::approval::policy::{
    Approvable, KeyringPolicyStore, PolicyStore, platform_policy_store, read_policy,
    save_policy_with as kit_save,
};
use mcp_kit::approval::{ApprovalError, ApproveOutcome, Presence};
use serde::{Deserialize, Serialize};

use crate::agent::Identity;
use crate::approved::BIN;

/// Имя файла со списком агентов в каталоге конфигурации, рядом с `profiles.toml`.
pub const AGENTS_FILE: &str = "agents.toml";

/// Вид одобренного значения: какие агенты допущены к профилю (`mail-mcp.agents`).
pub const AGENTS_KIND: &str = "agents";

/// Одно подключение агента. Поля с умолчаниями: запись от новой версии читается и старой.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecord {
    /// Путь исполняемого файла опознанного агента, иначе ближайшего родителя.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<PathBuf>,
    /// Имена процессов цепочки, от родителя вверх ([`crate::agent::Identity::chain`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
    /// Опознан известный клиент; у `unknown-…` — `false`.
    #[serde(default)]
    pub known: bool,
    /// Первый запуск: unix-время в секундах.
    #[serde(default)]
    pub first_seen: u64,
    /// Последний запуск: unix-время в секундах.
    #[serde(default)]
    pub last_seen: u64,
}

/// Содержимое `agents.toml`. Без `deny_unknown_fields`: поле от новой версии теряется при
/// перезаписи, но не ломает старую.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct AgentsDocument {
    agents: BTreeMap<String, AgentRecord>,
}

/// Файл списка агентов в каталоге конфигурации.
#[derive(Debug, Clone)]
pub struct AgentRegistry {
    path: PathBuf,
}

impl AgentRegistry {
    /// Файл списка в каталоге `dir`.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self {
            path: dir.as_ref().join(AGENTS_FILE),
        }
    }

    /// Каталог конфигурации пользователя.
    pub fn open_default() -> anyhow::Result<Self> {
        Ok(Self::in_dir(crate::profiles::config_dir()?))
    }

    fn read(&self) -> anyhow::Result<AgentsDocument> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AgentsDocument::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", self.path.display()));
            }
        };
        toml::from_str(&text).with_context(|| format!("failed to parse {}", self.path.display()))
    }

    fn write(&self, document: &AgentsDocument) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            crate::profiles::create_private_dir(parent)?;
        }
        let text = toml::to_string_pretty(document).context("failed to serialize agents")?;
        let mut file = tempfile::Builder::new()
            .prefix(".agents.toml.")
            .suffix(".tmp")
            .tempfile_in(
                self.path
                    .parent()
                    .ok_or_else(|| anyhow!("{} has no parent directory", self.path.display()))?,
            )
            .with_context(|| format!("failed to create a file in {}", self.path.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|()| file.as_file().sync_all())
            .with_context(|| format!("failed to write {}", self.path.display()))?;
        file.persist(&self.path)
            .map_err(|err| err.error)
            .with_context(|| format!("failed to write {}", self.path.display()))?;
        Ok(())
    }

    /// Все записи по ключу агента. Сбой файла — ошибка: TUI покажет её, `serve` —
    /// предупредит и запишет только права.
    pub fn list(&self) -> anyhow::Result<BTreeMap<String, AgentRecord>> {
        Ok(self.read()?.agents)
    }

    /// Записывает подключение агента: новую запись или обновление `last_seen` и путей
    /// существующей (`first_seen` сохраняется). Возвращает `true`, если запись новая.
    pub fn record(&self, identity: &Identity, now: u64) -> anyhow::Result<bool> {
        let mut document = self.read()?;
        let added = !document.agents.contains_key(&identity.key);
        let entry = document
            .agents
            .entry(identity.key.clone())
            .or_insert_with(|| AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: identity.known,
                first_seen: now,
                last_seen: now,
            });
        entry.exe = identity.exe.clone();
        entry.chain = identity.chain.clone();
        entry.known = identity.known;
        entry.last_seen = now;
        self.write(&document)?;
        Ok(added)
    }

    /// Удаляет запись агента (TUI); `true`, если она была.
    pub fn forget(&self, key: &str) -> anyhow::Result<bool> {
        let mut document = self.read()?;
        let removed = document.agents.remove(key).is_some();
        if removed {
            self.write(&document)?;
        }
        Ok(removed)
    }
}

/// Допущенные к профилю агенты. Минимальное значение — никого; любой новый агент —
/// расширение.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedAgents(pub Vec<String>);

impl Approvable for ApprovedAgents {
    fn minimal() -> Self {
        Self(Vec::new())
    }

    fn widens(&self, previous: &Self) -> bool {
        self.0.iter().any(|agent| !previous.0.contains(agent))
    }

    fn summary(&self) -> String {
        match self.0.len() {
            0 => "no agents to read this mailbox".into(),
            1 => format!("the agent {} to read this mailbox", self.0[0]),
            2 => format!(
                "the agents {} and {} to read this mailbox",
                self.0[0], self.0[1]
            ),
            _ => format!(
                "the agents {} and {} more to read this mailbox",
                self.0[..2].join(", "),
                self.0.len() - 2
            ),
        }
    }
}

/// Допущенные агенты профиля; пустой список, если записи нет. Ошибка — хранилище
/// недоступно или запись не разбирается: ворота доступа закрываются (`serve` предупредит).
pub fn load_agents(profile: &str) -> anyhow::Result<Vec<String>> {
    let store = platform_policy_store(BIN, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    load_agents_with(&store, profile)
}

/// [`load_agents`] из явного хранилища.
pub fn load_agents_with(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<Vec<String>> {
    let value = read_policy::<ApprovedAgents>(store, profile).map_err(|err| {
        anyhow!(
            "cannot read the approved agents of profile `{profile}` from the system keychain: \
             {err}"
        )
    })?;
    Ok(value.map(|agents| agents.0).unwrap_or_default())
}

/// Выдаёт права агентам; расширение — после подтверждения владельца, отзыв — без запроса.
pub fn save_agents(profile: &str, agents: Vec<String>) -> anyhow::Result<crate::approved::Saved> {
    let store = platform_policy_store(BIN, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    let presence = mcp_kit::approval::platform_presence();
    save_agents_with(&store, presence.as_deref(), profile, agents)
}

/// [`save_agents`] с явными хранилищем и подтверждением (`None` — платформа без него).
pub fn save_agents_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    agents: Vec<String>,
) -> anyhow::Result<crate::approved::Saved> {
    let mut agents = agents;
    agents.sort();
    agents.dedup();
    for agent in &agents {
        if agent.is_empty() || agent.chars().any(char::is_whitespace) {
            bail!("invalid agent key `{agent}`");
        }
    }
    let target = format!("{BIN} profile \"{profile}\"");
    match kit_save(store, presence, profile, &target, &ApprovedAgents(agents)) {
        Ok(ApproveOutcome::SavedAfterPrompt) => Ok(crate::approved::Saved::AfterPrompt),
        Ok(ApproveOutcome::SavedWithoutPrompt | ApproveOutcome::Removed) => {
            Ok(crate::approved::Saved::WithoutPrompt)
        }
        Err(ApprovalError::Denied(reason)) => Err(anyhow!(
            "the owner did not approve the new agents of profile `{profile}` ({reason}); the \
             previous agents stay in effect"
        )),
        Err(err) => Err(anyhow!(err))
            .with_context(|| format!("failed to save the agents of profile `{profile}`")),
    }
}

/// Предупреждение для stderr при недоступном хранилище прав агентов (без него ворота
/// доступа закрыты). Отдельная функция, чтобы текст был один у `serve` и TUI.
pub fn load_agents_warning(profile: &str, err: &anyhow::Error) -> String {
    format!(
        "cannot read the approved agents of profile `{profile}` ({err:#}); no agent is granted \
         access until the keychain works"
    )
}

/// Хранилище прав агентов для удаления профиля ([`crate::approved::forget`]).
pub fn forget_store() -> anyhow::Result<KeyringPolicyStore> {
    platform_policy_store(BIN, AGENTS_KIND).map_err(|err| anyhow!(err))
}

/// Прочитанное для TUI: записи списка агентов с признаком допуска к профилю.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEntry {
    pub key: String,
    pub record: AgentRecord,
    pub granted: bool,
}

/// Список агентов профиля для TUI: записи `agents.toml` плюс допущенные без записи.
pub fn entries(
    registry: &AgentRegistry,
    store: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<Vec<AgentEntry>> {
    let granted = load_agents_with(store, profile)?;
    let mut agents = registry.list()?;
    for key in &granted {
        agents.entry(key.clone()).or_insert_with(|| AgentRecord {
            exe: None,
            chain: Vec::new(),
            known: true,
            first_seen: 0,
            last_seen: 0,
        });
    }
    Ok(agents
        .into_iter()
        .map(|(key, record)| AgentEntry {
            granted: granted.contains(&key),
            key,
            record,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use mcp_kit::approval::testing::{FakePresence, MemoryPolicyStore};

    use super::*;

    fn registry(dir: &Path) -> AgentRegistry {
        AgentRegistry::in_dir(dir)
    }

    fn identity(key: &str, chain: &[&str]) -> Identity {
        Identity {
            key: key.into(),
            exe: Some(PathBuf::from(format!("/usr/bin/{key}"))),
            known: !key.starts_with("unknown-"),
            chain: chain.iter().map(|token| (*token).to_owned()).collect(),
        }
    }

    #[test]
    fn record_adds_and_updates() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        assert!(registry.list().unwrap().is_empty());

        assert!(
            registry
                .record(&identity("claude", &["node"]), 100)
                .unwrap()
        );
        assert!(
            !registry
                .record(&identity("claude", &["node"]), 200)
                .unwrap()
        );
        let agents = registry.list().unwrap();
        let claude = &agents["claude"];
        assert_eq!(claude.first_seen, 100);
        assert_eq!(claude.last_seen, 200);
        assert!(claude.known);
        assert_eq!(claude.chain, ["node"]);

        assert!(
            registry
                .record(&identity("unknown-zsh", &["zsh"]), 300)
                .unwrap()
        );
        assert!(!registry.list().unwrap()["unknown-zsh"].known);
    }

    #[test]
    fn forget_removes_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        registry.record(&identity("claude", &[]), 1).unwrap();
        assert!(registry.forget("claude").unwrap());
        assert!(!registry.forget("claude").unwrap());
        assert!(registry.list().unwrap().is_empty());
    }

    #[test]
    fn unknown_fields_are_kept_out_and_do_not_break_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AGENTS_FILE);
        std::fs::write(
            &path,
            "[agents.claude]\nknown = true\nfirst_seen = 1\nlast_seen = 2\nfuture_field = 3\n",
        )
        .unwrap();
        let registry = registry(dir.path());
        let agents = registry.list().unwrap();
        assert_eq!(agents["claude"].last_seen, 2);
    }

    #[test]
    fn grants_need_approval_to_add_and_not_to_remove() {
        let store = MemoryPolicyStore::default();
        assert_eq!(
            load_agents_with(&store, "work").unwrap(),
            Vec::<String>::new()
        );

        let allow = FakePresence::new(true);
        assert_eq!(
            save_agents_with(&store, Some(&allow), "work", vec!["claude".into()]).unwrap(),
            crate::approved::Saved::AfterPrompt
        );
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow the agent claude to read this mailbox for mail-mcp profile \"work\""
        );
        assert_eq!(
            load_agents_with(&store, "work").unwrap(),
            ["claude".to_owned()]
        );

        // Тот же список — без запроса; добавление — с запросом; отказ сохраняет прежних.
        let deny = FakePresence::new(false);
        assert_eq!(
            save_agents_with(&store, Some(&deny), "work", vec!["claude".into()]).unwrap(),
            crate::approved::Saved::WithoutPrompt
        );
        assert!(save_agents_with(&store, Some(&deny), "work", vec!["codex".into()]).is_err());
        assert_eq!(
            load_agents_with(&store, "work").unwrap(),
            ["claude".to_owned()]
        );

        // Отзыв — сужение, без запроса.
        assert_eq!(
            save_agents_with(&store, Some(&deny), "work", Vec::new()).unwrap(),
            crate::approved::Saved::WithoutPrompt
        );
        assert_eq!(
            load_agents_with(&store, "work").unwrap(),
            Vec::<String>::new()
        );
        // Единственный запрос — отклонённое добавление codex.
        assert_eq!(deny.asked.get(), 1);
    }

    #[test]
    fn grants_are_sorted_and_deduplicated() {
        let store = MemoryPolicyStore::default();
        save_agents_with(
            &store,
            None,
            "work",
            vec!["codex".into(), "claude".into(), "codex".into()],
        )
        .unwrap();
        assert_eq!(
            load_agents_with(&store, "work").unwrap(),
            ["claude".to_owned(), "codex".to_owned()]
        );
        assert!(save_agents_with(&store, None, "work", vec!["a b".into()]).is_err());
    }

    #[test]
    fn broken_grant_record_is_an_error() {
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), "not json".into());
        assert!(load_agents_with(&store, "work").is_err());
    }

    #[test]
    fn entries_merge_the_registry_and_the_grants() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        registry.record(&identity("claude", &["node"]), 1).unwrap();
        registry
            .record(&identity("unknown-bun", &["bun"]), 2)
            .unwrap();
        let store = MemoryPolicyStore::default();
        save_agents_with(&store, None, "work", vec!["codex".into(), "claude".into()]).unwrap();

        let entries = entries(&registry, &store, "work").unwrap();
        let granted: Vec<&str> = entries
            .iter()
            .filter(|entry| entry.granted)
            .map(|entry| entry.key.as_str())
            .collect();
        assert_eq!(granted, ["claude", "codex"]);
        // Допущенный без записи появился в списке; запись `unknown-bun` — тоже.
        let codex = entries.iter().find(|entry| entry.key == "codex").unwrap();
        assert_eq!(codex.record.first_seen, 0);
        assert!(entries.iter().any(|entry| entry.key == "unknown-bun"));
    }

    #[test]
    fn widening_summary_lists_the_agents() {
        let one = ApprovedAgents(vec!["claude".into()]);
        assert_eq!(one.summary(), "the agent claude to read this mailbox");
        let two = ApprovedAgents(vec!["claude".into(), "codex".into()]);
        assert_eq!(
            two.summary(),
            "the agents claude and codex to read this mailbox"
        );
        let many = ApprovedAgents(vec!["a".into(), "b".into(), "c".into()]);
        assert_eq!(
            many.summary(),
            "the agents a, b and 1 more to read this mailbox"
        );
        assert_eq!(
            ApprovedAgents::minimal().summary(),
            "no agents to read this mailbox"
        );
    }
}
