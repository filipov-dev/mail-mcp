//! Группы прав доступа: именованные наборы правил выдачи, которые связывают агентов с
//! профилями многие-ко-многим.
//!
//! Профиль — учётка, агент — тот, кто подключился (см. [`crate::agent`] и
//! [`crate::agents`]), группа — правила. Связка (агент × профиль) указывает на группу, и
//! итоговая политика агента — правила группы плюс отметки профиля.
//!
//! Правила группы хранятся в системном хранилище (`mail-mcp.group`, ключ — имя группы,
//! [`crate::approved`]); `groups.toml` рядом с `profiles.toml` — только реестр имён: по
//! ключу хранилище не перечисляется. Правка содержимого — TUI; правка файла прав не даёт.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, anyhow, bail};

use crate::approved::BIN;

/// Имя файла-реестра групп в каталоге конфигурации.
pub const GROUPS_FILE: &str = "groups.toml";

/// Вид одобренного значения: правила группы (`mail-mcp.group`).
pub const GROUP_KIND: &str = "group";

/// Группа по умолчанию: в неё мигрируют правила профиля из 0.4, её получают связки без
/// явного выбора и `mail-mcp call`.
pub const DEFAULT_GROUP: &str = "default";

/// Имя группы: латиница, цифры, `-`, `_`, точка; 1–64 символа. Ключ в хранилище и в
/// `groups.toml`.
pub fn validate_group_name(name: &str) -> anyhow::Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
        })
        && !name.starts_with('.')
        && !name.ends_with('.');
    if !valid {
        bail!(
            "invalid group name `{name}`: expected 1-64 characters, letters, digits, `-`, `_` \
             and dots"
        );
    }
    Ok(())
}

/// Одна запись реестра.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GroupRecord {
    /// Когда группа создана: unix-время в секундах.
    #[serde(default)]
    pub created: u64,
}

/// Содержимое `groups.toml`. Без `deny_unknown_fields`: поле от новой версии теряется
/// при перезаписи, но не ломает старую.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct GroupsDocument {
    groups: BTreeMap<String, GroupRecord>,
}

/// Файл-реестр групп в каталоге конфигурации.
#[derive(Debug, Clone)]
pub struct GroupRegistry {
    path: PathBuf,
}

impl GroupRegistry {
    /// Реестр в каталоге `dir`.
    pub fn in_dir(dir: impl AsRef<Path>) -> Self {
        Self {
            path: dir.as_ref().join(GROUPS_FILE),
        }
    }

    /// Каталог конфигурации пользователя.
    pub fn open_default() -> anyhow::Result<Self> {
        Ok(Self::in_dir(crate::profiles::config_dir()?))
    }

    fn read(&self) -> anyhow::Result<GroupsDocument> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(GroupsDocument::default());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", self.path.display()));
            }
        };
        toml::from_str(&text).with_context(|| format!("failed to parse {}", self.path.display()))
    }

    fn write(&self, document: &GroupsDocument) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            crate::profiles::create_private_dir(parent)?;
        }
        let text = toml::to_string_pretty(document).context("failed to serialize groups")?;
        let mut file = tempfile::Builder::new()
            .prefix(".groups.toml.")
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

    /// Все группы по имени.
    pub fn list(&self) -> anyhow::Result<BTreeMap<String, GroupRecord>> {
        Ok(self.read()?.groups)
    }

    /// Добавляет группу в реестр; `true`, если она новая.
    pub fn add(&self, name: &str, now: u64) -> anyhow::Result<bool> {
        validate_group_name(name)?;
        let mut document = self.read()?;
        let added = !document.groups.contains_key(name);
        if added {
            document
                .groups
                .insert(name.to_owned(), GroupRecord { created: now });
            self.write(&document)?;
        }
        Ok(added)
    }

    /// Удаляет группу из реестра; `true`, если она была. Правила в хранилище не трогает:
    /// их удаляет TUI после проверки ссылок.
    pub fn forget(&self, name: &str) -> anyhow::Result<bool> {
        validate_group_name(name)?;
        let mut document = self.read()?;
        let removed = document.groups.remove(name).is_some();
        if removed {
            self.write(&document)?;
        }
        Ok(removed)
    }

    /// Есть ли группа в реестре.
    pub fn contains(&self, name: &str) -> anyhow::Result<bool> {
        validate_group_name(name)?;
        Ok(self.read()?.groups.contains_key(name))
    }
}

/// Хранилище правил групп ([`GROUP_KIND`]) для чтения и записи TUI и миграции.
pub fn policy_store() -> anyhow::Result<mcp_kit::approval::policy::KeyringPolicyStore> {
    mcp_kit::approval::policy::platform_policy_store(BIN, GROUP_KIND).map_err(|err| anyhow!(err))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_are_checked() {
        for name in ["default", "news-2026", "work_email", "v1.0"] {
            validate_group_name(name).unwrap();
        }
        for name in ["", "с пробелом", ".hidden", "trailing.", "x/y"] {
            assert!(validate_group_name(name).is_err(), "{name}");
        }
        assert!(validate_group_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn registry_adds_lists_and_forgets() {
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());
        assert!(registry.list().unwrap().is_empty());

        assert!(registry.add("default", 100).unwrap());
        assert!(!registry.add("default", 200).unwrap());
        assert!(registry.contains("default").unwrap());
        assert!(!registry.contains("other").unwrap());
        let groups = registry.list().unwrap();
        assert_eq!(groups["default"].created, 100);

        assert!(registry.forget("default").unwrap());
        assert!(!registry.forget("default").unwrap());
        assert!(registry.list().unwrap().is_empty());
    }

    #[test]
    fn unknown_fields_do_not_break_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(GROUPS_FILE);
        std::fs::write(
            &path,
            "[groups.default]\ncreated = 1\nfuture = true\n[groups.other]\ncreated = 2\n",
        )
        .unwrap();
        let groups = GroupRegistry::in_dir(dir.path()).list().unwrap();
        assert_eq!(groups["default"].created, 1);
        assert_eq!(groups["other"].created, 2);
    }

    #[test]
    fn invalid_name_is_rejected_by_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());
        assert!(registry.add("a b", 1).is_err());
        assert!(registry.forget("../x").is_err());
    }
}
