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
    Approvable, KeyringPolicyStore, PolicyStore, platform_policy_store,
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

/// Связка агента с профилем: какие группы правил действуют для этого агента. Правила всех
/// групп объединяются (или): письмо видно, если оно подходит под правило любой из групп
/// или под ручную отметку профиля.
///
/// Пишется как `{"agent":…,"groups":[…]}`; читаются и прежние форматы — `{agent, group}`
/// (0.5.1, одна группа) и массив имён агентов (0.4, группа default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Binding {
    /// Ключ агента (как в `agents.toml`): `claude`, `unknown-zsh`.
    pub agent: String,
    /// Имена групп правил ([`crate::groups`]); отсортированы и без повторов.
    pub groups: Vec<String>,
}

/// Связка из хранилища в любом из прежних форматов.
#[derive(Deserialize)]
#[serde(untagged)]
enum BindingRaw {
    /// 0.6: агент и группы.
    Multi { agent: String, groups: Vec<String> },
    /// 0.5.1: агент и одна группа.
    Single { agent: String, group: String },
}

/// Приводит связку к текущему виду: группы сортируются, повторы убираются.
fn normalized(agent: String, mut groups: Vec<String>) -> Binding {
    groups.sort();
    groups.dedup();
    Binding { agent, groups }
}

/// Связки агентов профиля. Минимальное значение — никого; новый агент или новая группа у
/// существующего — расширение.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ApprovedBindings(pub Vec<Binding>);

/// Читает связки в любом из прежних форматов (см. [`Binding`]): значение — массив
/// (текущий и 0.4), а не строка-обёртка.
impl<'de> Deserialize<'de> for ApprovedBindings {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let raw = serde_json::to_string(&value).map_err(serde::de::Error::custom)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl ApprovedBindings {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).context("invalid JSON")?;
        match value {
            // Формат 0.4: массив имён агентов строками, у всех группа default.
            serde_json::Value::Array(items) if items.iter().all(serde_json::Value::is_string) => {
                let agents: Vec<String> = serde_json::from_value(serde_json::Value::Array(items))
                    .context("old agents format")?;
                Ok(Self(
                    agents
                        .into_iter()
                        .map(|agent| Binding {
                            agent,
                            groups: vec![crate::groups::DEFAULT_GROUP.to_owned()],
                        })
                        .collect(),
                ))
            }
            // Форматы 0.5 и новее: массив связок объектами.
            serde_json::Value::Array(bindings) => {
                let bindings: Vec<BindingRaw> =
                    serde_json::from_value(serde_json::Value::Array(bindings))
                        .context("invalid bindings")?;
                Ok(Self(
                    bindings
                        .into_iter()
                        .map(|raw| match raw {
                            BindingRaw::Multi { agent, groups } => normalized(agent, groups),
                            BindingRaw::Single { agent, group } => normalized(agent, vec![group]),
                        })
                        .collect(),
                ))
            }
            other => bail!("expected an array, got {other}"),
        }
    }

    fn binding(&self, agent: &str) -> Option<&Binding> {
        self.0.iter().find(|binding| binding.agent == agent)
    }
}

impl Approvable for ApprovedBindings {
    fn minimal() -> Self {
        Self(Vec::new())
    }

    fn widens(&self, previous: &Self) -> bool {
        self.0
            .iter()
            .any(|binding| match previous.binding(&binding.agent) {
                // Новый агент — расширение.
                None => true,
                // Новая группа у существующего тоже: группа может быть шире прежних.
                Some(old) => binding
                    .groups
                    .iter()
                    .any(|group| !old.groups.contains(group)),
            })
    }

    fn summary(&self) -> String {
        match self.0.len() {
            0 => "no agents to read this mailbox".into(),
            1 => binding_summary(&self.0[0]),
            2 => format!(
                "{} and {}",
                binding_summary(&self.0[0]),
                binding_summary(&self.0[1])
            ),
            _ => format!(
                "{} and {} more",
                binding_summary(&self.0[0]),
                self.0.len() - 1
            ),
        }
    }
}

fn binding_summary(binding: &Binding) -> String {
    let groups = match binding.groups.len() {
        0 => "no group".to_owned(),
        1 => format!("the group `{}`", binding.groups[0]),
        _ => {
            let list: Vec<String> = binding
                .groups
                .iter()
                .map(|group| format!("`{group}`"))
                .collect();
            format!("the groups {}", list.join(" and "))
        }
    };
    format!(
        "the agent {} to read this mailbox by {}",
        binding.agent, groups
    )
}

/// [`load_bindings`] из явного хранилища.
pub fn load_bindings_with(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<Vec<Binding>> {
    let raw = store.load(profile).map_err(|err| {
        anyhow!(
            "cannot read the approved agents of profile `{profile}` from the system keychain: \
             {err}"
        )
    })?;
    match raw {
        None => Ok(Vec::new()),
        Some(raw) => ApprovedBindings::parse(&raw)
            .map(|bindings| bindings.0)
            .with_context(|| {
                format!("the approved agents of profile `{profile}` cannot be parsed")
            }),
    }
}

/// Группы агента `key` на профиле; пустой список — связки нет, доступа нет.
pub fn bound_groups(profile: &str, key: &str) -> anyhow::Result<Vec<String>> {
    let store = platform_policy_store(BIN, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    bound_groups_with(&store, profile, key)
}

/// [`bound_groups`] из явного хранилища.
pub fn bound_groups_with(
    store: &dyn PolicyStore,
    profile: &str,
    key: &str,
) -> anyhow::Result<Vec<String>> {
    Ok(load_bindings_with(store, profile)?
        .into_iter()
        .find(|binding| binding.agent == key)
        .map(|binding| binding.groups)
        .unwrap_or_default())
}

/// Сохраняет связки; расширение — после подтверждения владельца, отзыв — без запроса.
pub fn save_bindings(
    profile: &str,
    bindings: Vec<Binding>,
) -> anyhow::Result<crate::approved::Saved> {
    let store = platform_policy_store(BIN, AGENTS_KIND).map_err(|err| anyhow!(err))?;
    let presence = mcp_kit::approval::platform_presence();
    save_bindings_with(&store, presence.as_deref(), profile, bindings)
}

/// [`save_bindings`] с явными хранилищем и подтверждением (`None` — платформа без него).
pub fn save_bindings_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    bindings: Vec<Binding>,
) -> anyhow::Result<crate::approved::Saved> {
    for binding in &bindings {
        validate_agent_key(&binding.agent)?;
        for group in &binding.groups {
            crate::groups::validate_group_name(group)?;
        }
    }
    // Связки одного агента сливаются: у агента один набор групп, а не две связки.
    let mut merged: Vec<Binding> = Vec::new();
    for binding in bindings {
        match merged
            .iter_mut()
            .find(|existing| existing.agent == binding.agent)
        {
            Some(existing) => existing.groups.extend(binding.groups),
            None => merged.push(binding),
        }
    }
    let mut bindings = merged;
    for binding in &mut bindings {
        let groups = std::mem::take(&mut binding.groups);
        *binding = normalized(binding.agent.clone(), groups);
    }
    bindings.sort_by(|a, b| a.agent.cmp(&b.agent));
    let target = format!("{BIN} profile \"{profile}\"");
    match kit_save(
        store,
        presence,
        profile,
        &target,
        &ApprovedBindings(bindings),
    ) {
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

/// Перезаписывает связки без одобрения: для миграции 0.4 → 0.5, где набор агентов уже
/// одобрен в старом формате, а меняется только форма записи.
pub fn rewrite_bindings_raw(
    store: &dyn PolicyStore,
    profile: &str,
    bindings: &[Binding],
) -> anyhow::Result<()> {
    for binding in bindings {
        validate_agent_key(&binding.agent)?;
        for group in &binding.groups {
            crate::groups::validate_group_name(group)?;
        }
    }
    let value = ApprovedBindings(bindings.to_vec());
    let raw = serde_json::to_string(&value).context("failed to serialize bindings")?;
    store
        .save(profile, &raw)
        .with_context(|| format!("failed to save the bindings of profile `{profile}`"))
}

fn validate_agent_key(agent: &str) -> anyhow::Result<()> {
    if agent.is_empty() || agent.chars().any(char::is_whitespace) {
        bail!("invalid agent key `{agent}`");
    }
    Ok(())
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

/// Прочитанное для TUI: записи списка агентов со связкой к профилю.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentEntry {
    pub key: String,
    pub record: AgentRecord,
    /// Группы правил агента на этом профиле; пусто — доступа нет.
    pub groups: Vec<String>,
}

/// Список агентов профиля для TUI: записи `agents.toml` плюс связанные без записи.
pub fn entries(
    registry: &AgentRegistry,
    store: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<Vec<AgentEntry>> {
    let bindings = load_bindings_with(store, profile)?;
    let mut agents = registry.list()?;
    for binding in &bindings {
        agents
            .entry(binding.agent.clone())
            .or_insert_with(|| AgentRecord {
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
            groups: bindings
                .iter()
                .find(|binding| binding.agent == key)
                .map(|binding| binding.groups.clone())
                .unwrap_or_default(),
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

    fn binding(agent: &str, groups: &[&str]) -> Binding {
        Binding {
            agent: agent.into(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    #[test]
    fn bindings_need_approval_to_add_and_not_to_remove() {
        let store = MemoryPolicyStore::default();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            Vec::<Binding>::new()
        );

        let allow = FakePresence::new(true);
        assert_eq!(
            save_bindings_with(
                &store,
                Some(&allow),
                "work",
                vec![binding("claude", &["default"])]
            )
            .unwrap(),
            crate::approved::Saved::AfterPrompt
        );
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow the agent claude to read this mailbox by the group `default` for mail-mcp \
             profile \"work\""
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &["default"])]
        );

        // Те же связки — без запроса; новый агент — с запросом; отказ сохраняет прежних.
        let deny = FakePresence::new(false);
        assert_eq!(
            save_bindings_with(
                &store,
                Some(&deny),
                "work",
                vec![binding("claude", &["default"])]
            )
            .unwrap(),
            crate::approved::Saved::WithoutPrompt
        );
        assert!(
            save_bindings_with(
                &store,
                Some(&deny),
                "work",
                vec![binding("codex", &["default"])]
            )
            .is_err()
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &["default"])]
        );

        // Отзыв — сужение, без запроса.
        assert_eq!(
            save_bindings_with(&store, Some(&deny), "work", Vec::new()).unwrap(),
            crate::approved::Saved::WithoutPrompt
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            Vec::<Binding>::new()
        );
        // Единственный запрос — отклонённое добавление codex.
        assert_eq!(deny.asked.get(), 1);
    }

    #[test]
    fn a_new_group_is_a_widening_and_removal_is_not() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(&store, None, "work", vec![binding("claude", &["strict"])]).unwrap();

        // Новая группа может расширить доступ: запрос владельцу.
        let allow = FakePresence::new(true);
        assert_eq!(
            save_bindings_with(
                &store,
                Some(&allow),
                "work",
                vec![binding("claude", &["strict", "wide"])]
            )
            .unwrap(),
            crate::approved::Saved::AfterPrompt
        );
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("claude", &["strict", "wide"])]
        );

        // Сужение набора групп — без запроса.
        let deny = FakePresence::new(false);
        assert_eq!(
            save_bindings_with(
                &store,
                Some(&deny),
                "work",
                vec![binding("claude", &["strict"])]
            )
            .unwrap(),
            crate::approved::Saved::WithoutPrompt
        );
    }

    #[test]
    fn bindings_are_sorted_deduplicated_and_validated() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            None,
            "work",
            vec![
                binding("codex", &["default"]),
                binding("claude", &["default"]),
                binding("codex", &["default", "news"]),
            ],
        )
        .unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &["default"]),
                // Группы связки отсортированы, повторы убраны.
                binding("codex", &["default", "news"]),
            ]
        );
        assert!(
            save_bindings_with(&store, None, "work", vec![binding("a b", &["default"])]).is_err()
        );
        assert!(
            save_bindings_with(&store, None, "work", vec![binding("claude", &["a b"])]).is_err()
        );
    }

    #[test]
    fn bound_groups_find_the_agent() {
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            None,
            "work",
            vec![
                binding("claude", &["news", "all"]),
                binding("codex", &["all"]),
            ],
        )
        .unwrap();
        assert_eq!(
            bound_groups_with(&store, "work", "claude").unwrap(),
            ["all", "news"]
        );
        assert_eq!(bound_groups_with(&store, "work", "codex").unwrap(), ["all"]);
        assert!(bound_groups_with(&store, "work", "zed").unwrap().is_empty());
        assert!(
            bound_groups_with(&store, "empty", "claude")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn old_agent_list_is_read_as_default_bindings() {
        // Формат 0.4: голый массив имён.
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude","codex"]"#.into());
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &["default"]),
                binding("codex", &["default"])
            ]
        );
        // Формат 0.5.1: связка с одной группой.
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"[{"agent":"zed","group":"news"}]"#.into());
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [binding("zed", &["news"])]
        );
        // Новая запись пишется как агент и группы.
        save_bindings_with(
            &store,
            None,
            "work",
            vec![binding("claude", &["news", "all"])],
        )
        .unwrap();
        let raw = store.items.borrow().get("work").cloned().unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value[0]["agent"], "claude");
        assert_eq!(value[0]["groups"], serde_json::json!(["all", "news"]));
    }

    #[test]
    fn raw_rewrite_changes_only_the_shape() {
        // Миграция 0.4 → 0.5: те же агенты, без одобрения — форма записи, не права.
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude","codex"]"#.into());
        rewrite_bindings_raw(
            &store,
            "work",
            &[
                binding("claude", &["default"]),
                binding("codex", &["default"]),
            ],
        )
        .unwrap();
        assert_eq!(
            load_bindings_with(&store, "work").unwrap(),
            [
                binding("claude", &["default"]),
                binding("codex", &["default"])
            ]
        );
        assert!(rewrite_bindings_raw(&store, "work", &[binding("a b", &["default"])]).is_err());
    }

    #[test]
    fn broken_grant_record_is_an_error() {
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), "not json".into());
        assert!(load_bindings_with(&store, "work").is_err());
    }

    #[test]
    fn entries_merge_the_registry_and_the_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let registry = registry(dir.path());
        registry.record(&identity("claude", &["node"]), 1).unwrap();
        registry
            .record(&identity("unknown-bun", &["bun"]), 2)
            .unwrap();
        let store = MemoryPolicyStore::default();
        save_bindings_with(
            &store,
            None,
            "work",
            vec![
                binding("codex", &["news"]),
                binding("claude", &["default", "work"]),
            ],
        )
        .unwrap();

        let entries = entries(&registry, &store, "work").unwrap();
        let bound: Vec<(&str, Vec<&str>)> = entries
            .iter()
            .filter(|entry| !entry.groups.is_empty())
            .map(|entry| {
                (
                    entry.key.as_str(),
                    entry.groups.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            bound,
            [("claude", vec!["default", "work"]), ("codex", vec!["news"])]
        );
        // Связанный без записи появился в списке; запись `unknown-bun` — тоже.
        let codex = entries.iter().find(|entry| entry.key == "codex").unwrap();
        assert_eq!(codex.record.first_seen, 0);
        assert!(entries.iter().any(|entry| entry.key == "unknown-bun"));
        let unknown = entries
            .iter()
            .find(|entry| entry.key == "unknown-bun")
            .unwrap();
        assert!(unknown.groups.is_empty());
    }

    #[test]
    fn widening_summary_lists_the_bindings() {
        let one = ApprovedBindings(vec![binding("claude", &["news"])]);
        assert_eq!(
            one.summary(),
            "the agent claude to read this mailbox by the group `news`"
        );
        let two = ApprovedBindings(vec![
            binding("claude", &["news"]),
            binding("codex", &["all", "work"]),
        ]);
        assert_eq!(
            two.summary(),
            "the agent claude to read this mailbox by the group `news` and the agent codex to \
             read this mailbox by the groups `all` and `work`"
        );
        let many = ApprovedBindings(vec![
            binding("a", &["g"]),
            binding("b", &["g"]),
            binding("c", &["g"]),
        ]);
        assert!(many.summary().contains("and 2 more"), "{}", many.summary());
        assert_eq!(
            ApprovedBindings::minimal().summary(),
            "no agents to read this mailbox"
        );
    }
}
