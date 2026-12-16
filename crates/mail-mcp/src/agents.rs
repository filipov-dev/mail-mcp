//! Агенты профиля ([`mcp_kit::access::registry`], [`mcp_kit::access::bindings`]): кто
//! подключался (`agents.toml`) и кому владелец выдал права — связками `{agent, groups}`
//! (`mail-mcp.agents`): группы агента перечисляют группы правил, и правила всех его групп
//! объединяются.
//!
//! Логика общая с семейством и живёт в mcp-kit вместе с тестами; здесь ре-экспорт под
//! прежними путями `crate::agents` и обёртки с нашим именем сервиса (`mail-mcp.agents`).

use crate::approved::BIN;

pub use mcp_kit::access::bindings::{
    AgentEntry, Binding, entries, load_bindings_with, rewrite_bindings_raw,
};
/// Нужен только тестам TUI (записи конструируются вручную).
#[cfg(test)]
pub use mcp_kit::access::registry::AgentRecord;
pub use mcp_kit::access::registry::AgentRegistry;

/// Реестр агентов в каталоге конфигурации пользователя.
pub fn open_default() -> anyhow::Result<AgentRegistry> {
    Ok(AgentRegistry::in_dir(crate::profiles::config_dir()?))
}

/// Группы агента `key` на профиле; пустой список — связки нет, доступа нет.
pub fn bound_groups(profile: &str, key: &str) -> anyhow::Result<Vec<String>> {
    mcp_kit::access::bindings::bound_groups(BIN, profile, key)
}

/// Сохраняет связки; расширение — после подтверждения владельца, отзыв — без запроса.
pub fn save_bindings(
    profile: &str,
    bindings: Vec<Binding>,
) -> anyhow::Result<crate::approved::Saved> {
    let store = forget_store()?;
    let presence = mcp_kit::approval::platform_presence();
    save_bindings_with(&store, presence.as_deref(), profile, bindings)
}

/// [`save_bindings`] с явными хранилищем и подтверждением (`None` — платформа без него).
/// Возвращает, был ли запрос владельцу: kit-функция расширенные связки спрашивает сама,
/// поэтому признак запроса считается той же проверкой расширения заранее.
pub fn save_bindings_with(
    store: &dyn mcp_kit::approval::policy::PolicyStore,
    presence: Option<&dyn mcp_kit::approval::Presence>,
    profile: &str,
    bindings: Vec<Binding>,
) -> anyhow::Result<crate::approved::Saved> {
    let previous = load_bindings_with(store, profile)?;
    let prompted = mcp_kit::approval::policy::Approvable::widens(
        &mcp_kit::access::bindings::ApprovedBindings(bindings.clone()),
        &mcp_kit::access::bindings::ApprovedBindings(previous),
    );
    mcp_kit::access::bindings::save_bindings_with(store, BIN, presence, profile, bindings)?;
    Ok(if prompted {
        crate::approved::Saved::AfterPrompt
    } else {
        crate::approved::Saved::WithoutPrompt
    })
}

/// Предупреждение для stderr при недоступном хранилище связок (без него ворота доступа
/// закрыты). Отдельная функция, чтобы текст был один у `serve` и TUI.
pub fn load_agents_warning(profile: &str, err: &anyhow::Error) -> String {
    mcp_kit::access::bindings::load_bindings_warning(profile, err)
}

/// Хранилище прав агентов для удаления профиля ([`crate::approved::forget`]).
pub fn forget_store() -> anyhow::Result<mcp_kit::approval::policy::KeyringPolicyStore> {
    mcp_kit::access::bindings::forget_store(BIN)
}
