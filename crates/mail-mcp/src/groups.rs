//! Группы правил доступа ([`mcp_kit::access::groups`]): именованные наборы правил выдачи,
//! которые связывают агентов с профилями многие-ко-многим.
//!
//! Реестр имён (`groups.toml`) и хранилище содержимого (`mail-mcp.group`) — общие с
//! семейством (mcp-kit); здесь только ре-экспорт и хранилище с нашим именем сервиса.

pub use mcp_kit::access::groups::{DEFAULT_GROUP, GroupRegistry, validate_group_name};

/// Имя бинарника для сервиса хранилища (`mail-mcp.group`).
pub(crate) const BIN: &str = crate::approved::BIN;

/// Реестр групп в каталоге конфигурации пользователя.
pub fn open_default() -> anyhow::Result<GroupRegistry> {
    Ok(GroupRegistry::in_dir(crate::profiles::config_dir()?))
}

/// Хранилище правил групп ([`GROUP_KIND`]) для чтения и записи TUI и миграции.
pub fn policy_store() -> anyhow::Result<mcp_kit::approval::policy::KeyringPolicyStore> {
    mcp_kit::access::groups::policy_store(BIN)
}
