//! Одобренные владельцем настройки профиля в системном хранилище (через `mcp_kit::approval`).
//!
//! Режим и правила (`policy`), настройки ящика (`account`: сервер, порт, логин, способ
//! входа) и включение кэша заголовков (`cache`) хранятся как одобренные значения:
//! изменение, которое расширяет выдачу писем, меняет, куда сервер отправляет пароль или
//! токен, или включает кэш с заголовками скрытых писем, на macOS требует Touch ID или пароля
//! владельца. `profiles.toml` для сервера не источник правды о ящике и кэше.
//!
//! Записи — сервисы `mail-mcp.policy`, `mail-mcp.account` и `mail-mcp.cache` системного
//! хранилища, учётная
//! запись — имя профиля, значение — JSON. Функции без суффикса работают с системным
//! хранилищем и подтверждением этой платформы; варианты `*_with` принимают хранилище и
//! подтверждение явно (тесты: `mcp_kit::approval::testing`).

use anyhow::{Context, anyhow, bail};
use mail_api::account::{AccountConfig, AuthMethod, IMAPS_PORT, Provider};
use mail_mcp_core::policy::{self, Mark, Mode, Policy};
use mcp_kit::approval::policy::{
    Approvable, KeyringPolicyStore, PolicyStore, load_policy_with as kit_load,
    platform_policy_store, read_policy, save_policy_with as kit_save,
};
use mcp_kit::approval::{
    self, ApprovalError, ApprovalStore, ApproveOutcome, Presence, platform_presence,
};
use serde::{Deserialize, Serialize};

/// Имя бинарника для служб системного хранилища (`mail-mcp.policy`, `mail-mcp.account`).
pub const BIN: &str = "mail-mcp";
/// Вид одобренного значения: режим и правила.
pub const POLICY_KIND: &str = "policy";
/// Вид одобренного значения: настройки ящика.
pub const ACCOUNT_KIND: &str = "account";
/// Вид одобренного значения: включён ли кэш заголовков.
pub const CACHE_KIND: &str = "cache";

/// Чем кончилось сохранение.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// Не шире одобренного: сохранено без запроса.
    WithoutPrompt,
    /// Шире: владелец подтвердил.
    AfterPrompt,
}

/// Значение и предупреждение для stderr или TUI, если одобренного значения нет или оно не
/// читается (тогда `value` — минимальное).
#[derive(Debug, Clone)]
pub struct LoadedValue<T> {
    pub value: T,
    pub warning: Option<String>,
}

/// Политика в виде, который понимает `mcp_kit::approval::policy`: свой тип нужен из-за
/// правила сирот (`Approvable` и `Policy` объявлены в других крейтах). В хранилище — тот же
/// JSON, что у [`Policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedPolicy(pub Policy);

impl Approvable for ApprovedPolicy {
    fn minimal() -> Self {
        Self(Policy::default())
    }

    fn widens(&self, previous: &Self) -> bool {
        policy::widens(&previous.0, &self.0)
    }

    fn summary(&self) -> String {
        match self.0.mode {
            Mode::All => "reading all mail".to_owned(),
            Mode::Rules => {
                let rules = self.0.rules.iter().filter(|rule| rule.enabled).count();
                let noun = if rules == 1 { "rule" } else { "rules" };
                let marked: usize = self.0.marks.iter().map(|m| m.message_count()).sum();
                match marked {
                    0 => format!("reading mail by {rules} {noun}"),
                    1 => format!("reading mail by {rules} {noun} and 1 marked message"),
                    n => format!("reading mail by {rules} {noun} and {n} marked messages"),
                }
            }
        }
    }
}

/// Настройки ящика для одобрения. Минимальное значение — пустой ящик (без сервера и
/// логина): ему нельзя отправить ни пароль, ни токен.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedAccount(pub AccountConfig);

impl ApprovedAccount {
    fn is_empty(&self) -> bool {
        self.0.host.trim().is_empty() && self.0.username.trim().is_empty()
    }
}

impl Approvable for ApprovedAccount {
    fn minimal() -> Self {
        Self(AccountConfig {
            provider: Provider::Custom,
            host: String::new(),
            port: IMAPS_PORT,
            username: String::new(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: Vec::new(),
        })
    }

    /// Любое изменение настроек ящика — расширение: от сервера, порта, логина, способа входа
    /// и OAuth-клиента зависит, кому уйдёт пароль или токен, а от `authserv_ids` — каким
    /// заголовкам подписи верит политика. Только пустой ящик (удаление) не расширяет.
    fn widens(&self, previous: &Self) -> bool {
        !self.is_empty() && self != previous
    }

    fn summary(&self) -> String {
        format!(
            "signing in to the mailbox {} on {}:{}",
            self.0.username, self.0.host, self.0.port
        )
    }
}

/// Включён ли кэш заголовков писем ([`crate::cache`]). Минимальное значение — выключен;
/// включение — расширение: в кэше заголовки и тех писем, что скрыты от агента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedCache(pub bool);

impl Approvable for ApprovedCache {
    fn minimal() -> Self {
        Self(false)
    }

    fn widens(&self, previous: &Self) -> bool {
        self.0 && !previous.0
    }

    fn summary(&self) -> String {
        if self.0 {
            "a local cache of message headers, including messages hidden from the agent,".into()
        } else {
            "no header cache".into()
        }
    }
}

/// Одобренная политика профиля; без неё — `Policy::default()` (по правилам, правил нет).
pub fn load_policy(profile: &str) -> LoadedValue<Policy> {
    match platform_policy_store(BIN, POLICY_KIND) {
        Ok(store) => load_policy_with(&store, profile),
        Err(err) => LoadedValue {
            value: Policy::default(),
            warning: Some(format!(
                "cannot read the approved policy of profile `{profile}` ({err}); no messages \
                 are visible to the agent"
            )),
        },
    }
}

/// [`load_policy`] из явного хранилища.
pub fn load_policy_with(store: &dyn PolicyStore, profile: &str) -> LoadedValue<Policy> {
    let loaded = kit_load::<ApprovedPolicy>(store, profile);
    let warning = loaded.warning(BIN, POLICY_KIND, profile).map(|warning| {
        format!("{warning}; with the minimal policy no messages are visible to the agent")
    });
    LoadedValue {
        value: loaded.value.0,
        warning,
    }
}

/// Сохраняет политику; расширение — после подтверждения владельца. Отказ — ошибка.
pub fn save_policy(profile: &str, policy: &Policy) -> anyhow::Result<Saved> {
    let store = platform_policy_store(BIN, POLICY_KIND).map_err(|err| anyhow!(err))?;
    let presence = platform_presence();
    save_policy_with(&store, presence.as_deref(), profile, policy)
}

/// [`save_policy`] с явными хранилищем и подтверждением (`None` — платформа без него).
/// Политика с ошибками заполнения ([`Policy::validate`]) не сохраняется.
pub fn save_policy_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    policy: &Policy,
) -> anyhow::Result<Saved> {
    let problems = policy.validate();
    if !problems.is_empty() {
        let list: Vec<String> = problems.iter().map(ToString::to_string).collect();
        bail!("the policy is not saved: {}", list.join("; "));
    }
    let value = ApprovedPolicy(policy.clone());
    save(store, presence, profile, &value, "policy")
}

/// Одобренные настройки ящика; `Ok(None)`, если ящик не настроен (записи нет или в ней
/// пустой ящик). Ошибка — хранилище недоступно или запись не разбирается.
pub fn load_account(profile: &str) -> anyhow::Result<Option<AccountConfig>> {
    let store = platform_policy_store(BIN, ACCOUNT_KIND).map_err(|err| anyhow!(err))?;
    load_account_with(&store, profile)
}

/// [`load_account`] из явного хранилища.
pub fn load_account_with(
    store: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<Option<AccountConfig>> {
    let value = read_policy::<ApprovedAccount>(store, profile).map_err(|err| {
        anyhow!(
            "cannot read the approved mailbox settings of profile `{profile}` from the system \
             keychain: {err}"
        )
    })?;
    Ok(value
        .filter(|account| !account.is_empty())
        .map(|account| account.0))
}

/// Сохраняет настройки ящика; любое изменение — после подтверждения владельца.
pub fn save_account(profile: &str, account: &AccountConfig) -> anyhow::Result<Saved> {
    let store = platform_policy_store(BIN, ACCOUNT_KIND).map_err(|err| anyhow!(err))?;
    let presence = platform_presence();
    save_account_with(&store, presence.as_deref(), profile, account)
}

/// [`save_account`] с явными хранилищем и подтверждением.
pub fn save_account_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    account: &AccountConfig,
) -> anyhow::Result<Saved> {
    save(
        store,
        presence,
        profile,
        &ApprovedAccount(account.clone()),
        "mailbox settings",
    )
}

fn save<T: Approvable>(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    value: &T,
    what: &str,
) -> anyhow::Result<Saved> {
    mail_api::credentials::validate_profile_name(profile)?;
    save_keyed(
        store,
        presence,
        profile,
        value,
        what,
        &format!("{BIN} profile \"{profile}\""),
        &format!("profile `{profile}`"),
    )
}

/// Сохраняет значение по произвольному ключу (ключ группы правил) с готовым текстом
/// запроса. Профиль не проверяется: ключом может быть имя группы.
fn save_keyed<T: Approvable>(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    key: &str,
    value: &T,
    what: &str,
    target: &str,
    where_text: &str,
) -> anyhow::Result<Saved> {
    match kit_save(store, presence, key, target, value) {
        Ok(ApproveOutcome::SavedAfterPrompt) => Ok(Saved::AfterPrompt),
        Ok(ApproveOutcome::SavedWithoutPrompt | ApproveOutcome::Removed) => {
            Ok(Saved::WithoutPrompt)
        }
        Err(ApprovalError::Denied(reason)) => Err(anyhow!(
            "the owner did not approve the new {what} of {where_text} ({reason}); the previous \
             {what} stay in effect"
        )),
        Err(err) => {
            Err(anyhow!(err)).with_context(|| format!("failed to save the {what} of {where_text}"))
        }
    }
}

/// Одобрен ли кэш заголовков профиля. Нет записи — выключен; ошибка — хранилище недоступно
/// или запись не разбирается (тогда кэш тоже не используется).
pub fn load_header_cache(profile: &str) -> anyhow::Result<bool> {
    let store = platform_policy_store(BIN, CACHE_KIND).map_err(|err| anyhow!(err))?;
    load_header_cache_with(&store, profile)
}

/// [`load_header_cache`] из явного хранилища.
pub fn load_header_cache_with(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<bool> {
    let value = read_policy::<ApprovedCache>(store, profile).map_err(|err| {
        anyhow!("cannot read whether the header cache of profile `{profile}` is approved: {err}")
    })?;
    Ok(value.is_some_and(|cache| cache.0))
}

/// Включает или выключает кэш заголовков; включение — после подтверждения владельца,
/// выключение — без запроса.
pub fn save_header_cache(profile: &str, enabled: bool) -> anyhow::Result<Saved> {
    let store = platform_policy_store(BIN, CACHE_KIND).map_err(|err| anyhow!(err))?;
    let presence = platform_presence();
    save_header_cache_with(&store, presence.as_deref(), profile, enabled)
}

/// [`save_header_cache`] с явными хранилищем и подтверждением.
pub fn save_header_cache_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    enabled: bool,
) -> anyhow::Result<Saved> {
    save(
        store,
        presence,
        profile,
        &ApprovedCache(enabled),
        "header cache setting",
    )
}

/// Правила группы (`mail-mcp.group`, ключ — имя группы). Отметки в группе не живут:
/// они принадлежат профилю ([`save_marks`]), в группу попадают только режим и правила.
///
/// Требует [`crate::groups::validate_group_name`].
pub fn save_group_policy(name: &str, policy: &Policy) -> anyhow::Result<Saved> {
    let store = crate::groups::policy_store()?;
    let presence = platform_presence();
    save_group_policy_with(&store, presence.as_deref(), name, policy)
}

/// [`save_group_policy`] с явными хранилищем и подтверждением (`None` — платформа без
/// него).
pub fn save_group_policy_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    name: &str,
    policy: &Policy,
) -> anyhow::Result<Saved> {
    crate::groups::validate_group_name(name)?;
    if !policy.marks.is_empty() {
        bail!("a group holds only the mode and rules; marks live on the profile");
    }
    save_keyed(
        store,
        presence,
        name,
        &ApprovedPolicy(policy.clone()),
        "rules",
        &format!("{BIN} group \"{name}\""),
        &format!("group `{name}`"),
    )
}

/// Правила группы в виде [`LoadedValue`]: нет правил — минимальные (не видно ничего) с
/// предупреждением; не читаются — тоже минимальные с предупреждением. Для `serve`.
pub fn load_group_policy_loaded(name: &str) -> LoadedValue<Policy> {
    match load_group_policy(name) {
        Ok(Some(policy)) => LoadedValue {
            value: policy,
            warning: None,
        },
        Ok(None) => LoadedValue {
            value: Policy::default(),
            warning: Some(format!(
                "no approved rules for group `{name}`; no messages are visible to the agent"
            )),
        },
        Err(err) => LoadedValue {
            value: Policy::default(),
            warning: Some(format!(
                "cannot read the approved rules of group `{name}` ({err:#}); no messages are \
                 visible to the agent"
            )),
        },
    }
}

/// Правила группы; `Ok(None)` — группы с правилами ещё нет (манифест может быть, а
/// правил нет: владелец ещё не сохранил их). Ошибка — хранилище недоступно или запись
/// не разбирается: сервер считает группу минимальной.
pub fn load_group_policy(name: &str) -> anyhow::Result<Option<Policy>> {
    let store = crate::groups::policy_store()?;
    load_group_policy_with(&store, name)
}

/// [`load_group_policy`] из явного хранилища.
pub fn load_group_policy_with(
    store: &dyn PolicyStore,
    name: &str,
) -> anyhow::Result<Option<Policy>> {
    crate::groups::validate_group_name(name)?;
    let value = read_policy::<ApprovedPolicy>(store, name).map_err(|err| {
        anyhow!("cannot read the approved rules of group `{name}` from the system keychain: {err}")
    })?;
    Ok(value.map(|policy| policy.0))
}

/// Ручные отметки профиля (`mail-mcp.marks`, ключ — имя профиля): разрешают конкретные
/// письма агенту вне правил группы. Минимальное значение — никаких отметок.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovedMarks(pub Vec<Mark>);

impl Approvable for ApprovedMarks {
    fn minimal() -> Self {
        Self(Vec::new())
    }

    /// Новая отметка — расширение: письмо становится видно агенту. Правка и удаление —
    /// нет.
    fn widens(&self, previous: &Self) -> bool {
        self.0.iter().any(|mark| {
            !previous
                .0
                .iter()
                .any(|old| old.id == mark.id && old.messages == mark.messages)
        })
    }

    fn summary(&self) -> String {
        let messages: usize = self.0.iter().map(|mark| mark.message_count()).sum();
        match messages {
            0 => "no manually marked messages".into(),
            1 => "1 manually marked message to be readable".into(),
            n => format!("{n} manually marked messages to be readable"),
        }
    }
}

/// Вид одобренного значения: отметки профиля (`mail-mcp.marks`).
pub const MARKS_KIND: &str = "marks";

pub fn marks_store() -> anyhow::Result<KeyringPolicyStore> {
    platform_policy_store(BIN, MARKS_KIND).map_err(|err| anyhow!(err))
}

/// Одобренные отметки профиля; пустой список, если записи нет.
pub fn load_marks(profile: &str) -> anyhow::Result<Vec<Mark>> {
    let store = marks_store()?;
    load_marks_with(&store, profile)
}

/// [`load_marks`] из явного хранилища.
pub fn load_marks_with(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<Vec<Mark>> {
    let value = read_policy::<ApprovedMarks>(store, profile).map_err(|err| {
        anyhow!(
            "cannot read the marked messages of profile `{profile}` from the system keychain: {err}"
        )
    })?;
    Ok(value.map(|marks| marks.0).unwrap_or_default())
}

/// Сохраняет отметки профиля; новая отметка — после подтверждения владельца.
pub fn save_marks(profile: &str, marks: Vec<Mark>) -> anyhow::Result<Saved> {
    let store = marks_store()?;
    let presence = platform_presence();
    save_marks_with(&store, presence.as_deref(), profile, marks)
}

/// [`save_marks`] с явными хранилищем и подтверждением.
pub fn save_marks_with(
    store: &dyn PolicyStore,
    presence: Option<&dyn Presence>,
    profile: &str,
    marks: Vec<Mark>,
) -> anyhow::Result<Saved> {
    save(
        store,
        presence,
        profile,
        &ApprovedMarks(marks),
        "marked messages",
    )
}

/// Хранилище отметок профиля для миграции (перезапись без одобрения: содержимое уже
/// было одобрено в составе старой политики).
pub fn rewrite_marks_raw(
    store: &dyn PolicyStore,
    profile: &str,
    marks: &[Mark],
) -> anyhow::Result<()> {
    let value = ApprovedMarks(marks.to_vec());
    let raw = serde_json::to_string(&value).context("failed to serialize marks")?;
    store
        .save(profile, &raw)
        .with_context(|| format!("failed to save the marks of profile `{profile}`"))
}

/// Копирует все одобренные значения профиля `old` в `new` и удаляет старые записи.
/// Одобрение владельца не запрашивается: состав уже одобрен под старым именем, меняется
/// только ключ записи. При сбое часть записей может остаться под старым именем — повтор
/// безопасен (копирование поверх себя).
pub fn copy_approvals(old: &str, new: &str) -> anyhow::Result<()> {
    let policy = platform_policy_store(BIN, POLICY_KIND)?;
    let account = platform_policy_store(BIN, ACCOUNT_KIND)?;
    let cache = platform_policy_store(BIN, CACHE_KIND)?;
    let agents = crate::agents::forget_store()?;
    let marks = marks_store()?;
    copy_approvals_with(
        approval::platform_store(BIN).as_deref(),
        [&policy, &account, &cache, &agents, &marks],
        old,
        new,
    )
}

/// [`copy_approvals`] с явными хранилищами (для тестов): прав (`mail-mcp.access`),
/// затем политика, настройки ящика, кэш, связки агентов и отметки.
pub fn copy_approvals_with(
    access: Option<&dyn approval::ApprovalStore>,
    stores: [&dyn PolicyStore; 5],
    old: &str,
    new: &str,
) -> anyhow::Result<()> {
    for store in stores {
        copy_value(store, old, new)?;
    }
    if let Some(store) = access
        && let Some(grants) = store
            .load(old)
            .map_err(|err| anyhow!("cannot read the approved directories of `{old}`: {err}"))?
    {
        store
            .save(new, &grants)
            .map_err(|err| anyhow!("cannot save the approved directories of `{new}`: {err}"))?;
        store
            .remove(old)
            .map_err(|err| anyhow!("cannot remove the approved directories of `{old}`: {err}"))?;
    }
    Ok(())
}

/// Значение ключа `old` в хранилище переносится на ключ `new`.
fn copy_value(store: &dyn PolicyStore, old: &str, new: &str) -> anyhow::Result<()> {
    let Some(raw) = store.load(old).map_err(|err| {
        anyhow!("cannot read the approved value of `{old}` from the system keychain: {err}")
    })?
    else {
        return Ok(());
    };
    store.save(new, &raw).with_context(|| {
        format!("failed to save the approved value of `{new}` in the system keychain")
    })?;
    store.remove(old).with_context(|| {
        format!("failed to remove the approved value of `{old}` from the system keychain")
    })?;
    Ok(())
}

/// Удаляет профиль вместе со всеми одобрениями: на macOS — прав (`mail-mcp.access`, каталоги
/// `allow_path`), везде — политики, настроек ящика, кэша и прав агентов. Одобрения
/// удаляются первыми, даже если их нет: иначе новый профиль с тем же именем получил бы их
/// без запроса. Если какое-то удалить не удалось, `remove` (секреты и настройки профиля) не
/// вызывается.
pub fn forget<T>(profile: &str, remove: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let policy = platform_policy_store(BIN, POLICY_KIND)?;
    let account = platform_policy_store(BIN, ACCOUNT_KIND)?;
    let cache = platform_policy_store(BIN, CACHE_KIND)?;
    let agents = crate::agents::forget_store()?;
    let marks = marks_store()?;
    forget_with(
        approval::platform_store(BIN).as_deref(),
        &[&policy, &account, &cache, &agents, &marks],
        profile,
        remove,
    )
}

/// [`forget`] с явными хранилищами прав (`None` — платформа без их одобрения) и значений.
pub fn forget_with<T>(
    access: Option<&dyn ApprovalStore>,
    values: &[&dyn PolicyStore],
    profile: &str,
    remove: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    mail_api::credentials::validate_profile_name(profile)?;
    approval::forget_with(access, profile, || {
        for store in values {
            store.remove(profile)?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .with_context(|| format!("failed to remove the approvals of profile `{profile}`"))?;
    remove()
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::policy::{Condition, Field, Op, Rule};
    use mcp_kit::ProfileAccess;
    use mcp_kit::approval::testing::{FakePresence, MemoryPolicyStore, MemoryStore};

    use super::*;

    #[test]
    fn copy_approvals_moves_every_value() {
        let policy = MemoryPolicyStore::default();
        let account = MemoryPolicyStore::default();
        let cache = MemoryPolicyStore::default();
        let agents = MemoryPolicyStore::default();
        let marks = MemoryPolicyStore::default();
        for store in [&policy, &account, &cache, &agents, &marks] {
            store.save("old", r#"{"x":1}"#).unwrap();
        }
        let approvals = MemoryStore::default();
        approvals.items.borrow_mut().insert(
            "old".into(),
            mcp_kit::ProfileAccess::new(mcp_kit::AccessLevel::Read, Vec::new()),
        );

        copy_approvals_with(
            Some(&approvals),
            [&policy, &account, &cache, &agents, &marks],
            "old",
            "new",
        )
        .unwrap();
        for (name, store) in [
            ("policy", &policy),
            ("account", &account),
            ("cache", &cache),
            ("agents", &agents),
            ("marks", &marks),
        ] {
            assert_eq!(
                store.load("new").unwrap().as_deref(),
                Some(r#"{"x":1}"#),
                "{name}"
            );
            assert_eq!(store.load("old").unwrap(), None, "{name}");
        }
        assert!(approvals.items.borrow().contains_key("new"));
        assert!(!approvals.items.borrow().contains_key("old"));
        // Повтор безопасен: записей под старым именем нет.
        copy_approvals_with(
            Some(&approvals),
            [&policy, &account, &cache, &agents, &marks],
            "old",
            "new",
        )
        .unwrap();
        assert_eq!(policy.load("new").unwrap().as_deref(), Some(r#"{"x":1}"#));
    }

    fn rule(id: &str, sender: &str) -> Rule {
        Rule {
            id: id.into(),
            name: format!("rule {id}"),
            enabled: true,
            conditions: vec![Condition {
                field: Field::Sender,
                op: Op::Matches,
                values: vec![sender.into()],
                require_verified: false,
                include_subfolders: false,
            }],
        }
    }

    fn rules(list: &[Rule]) -> Policy {
        Policy {
            rules: list.to_vec(),
            ..Policy::default()
        }
    }

    fn all() -> Policy {
        Policy {
            mode: Mode::All,
            ..Policy::default()
        }
    }

    fn account(host: &str) -> AccountConfig {
        AccountConfig {
            provider: Provider::Custom,
            host: host.into(),
            port: IMAPS_PORT,
            username: "me@example.com".into(),
            auth: AuthMethod::AppPassword,
            oauth_client_id: None,
            oauth_tenant: None,
            authserv_ids: vec![],
        }
    }

    #[test]
    fn missing_policy_is_minimal_with_a_warning() {
        let store = MemoryPolicyStore::default();
        let loaded = load_policy_with(&store, "work");
        assert_eq!(loaded.value, Policy::default());
        let warning = loaded.warning.unwrap();
        assert!(warning.contains("mail-mcp ui"), "{warning}");

        let broken = MemoryPolicyStore {
            broken: true,
            ..Default::default()
        };
        let loaded = load_policy_with(&broken, "work");
        assert_eq!(loaded.value, Policy::default());
        assert!(loaded.warning.is_some());
    }

    #[test]
    fn malformed_policy_is_minimal() {
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), r#"{"mode": "everything"}"#.into());
        let loaded = load_policy_with(&store, "work");
        assert_eq!(loaded.value, Policy::default());
        assert!(loaded.warning.is_some());
    }

    #[test]
    fn widening_the_policy_asks_the_owner() {
        let store = MemoryPolicyStore::default();
        let allow = FakePresence::new(true);
        let one = rules(&[rule("a", "a@example.com")]);
        let saved = save_policy_with(&store, Some(&allow), "work", &one).unwrap();
        assert_eq!(saved, Saved::AfterPrompt);
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow reading mail by 1 rule for mail-mcp profile \"work\""
        );
        let loaded = load_policy_with(&store, "work");
        assert!(loaded.warning.is_none());
        assert_eq!(loaded.value, one);

        assert_eq!(
            save_policy_with(&store, Some(&allow), "work", &all()).unwrap(),
            Saved::AfterPrompt
        );
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow reading all mail for mail-mcp profile \"work\""
        );
        assert_eq!(allow.asked.get(), 2);
    }

    #[test]
    fn a_denied_widening_keeps_the_previous_policy() {
        let store = MemoryPolicyStore::default();
        let before = rules(&[rule("a", "a@example.com")]);
        save_policy_with(&store, Some(&FakePresence::new(true)), "work", &before).unwrap();

        let deny = FakePresence::new(false);
        let wider = rules(&[rule("a", "a@example.com"), rule("b", "b@example.com")]);
        let err = save_policy_with(&store, Some(&deny), "work", &wider).unwrap_err();
        assert!(err.to_string().contains("did not approve"), "{err}");
        assert_eq!(load_policy_with(&store, "work").value, before);
        let err = save_policy_with(&store, Some(&deny), "work", &all()).unwrap_err();
        assert!(err.to_string().contains("previous policy"), "{err}");
        assert_eq!(load_policy_with(&store, "work").value, before);
    }

    #[test]
    fn a_new_mark_asks_the_owner_and_removing_it_does_not() {
        use mail_mcp_core::policy::{Mark, MarkKind, MarkedMessage};
        let store = MemoryPolicyStore::default();
        let mut marked = Policy::default();
        marked.marks.push(Mark {
            id: "mark-1".into(),
            kind: MarkKind::Message,
            label: "Plan".into(),
            thread_root: None,
            messages: vec![MarkedMessage {
                message_id: "a@example.com".into(),
                folder: "INBOX".into(),
                uid_validity: 1,
                uid: 1,
            }],
            follow_replies: false,
            created: 0,
        });
        let allow = FakePresence::new(true);
        assert_eq!(
            save_policy_with(&store, Some(&allow), "work", &marked).unwrap(),
            Saved::AfterPrompt
        );
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow reading mail by 0 rules and 1 marked message for mail-mcp profile \"work\""
        );
        assert_eq!(load_policy_with(&store, "work").value, marked);
        let deny = FakePresence::new(false);
        assert_eq!(
            save_policy_with(&store, Some(&deny), "work", &Policy::default()).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(deny.asked.get(), 0);
        assert!(save_policy_with(&store, Some(&deny), "work", &marked).is_err());
        assert_eq!(load_policy_with(&store, "work").value, Policy::default());
    }

    #[test]
    fn narrowing_the_policy_needs_no_prompt() {
        let store = MemoryPolicyStore::default();
        save_policy_with(&store, Some(&FakePresence::new(true)), "work", &all()).unwrap();
        let deny = FakePresence::new(false);
        let narrower = rules(&[rule("a", "a@example.com")]);
        assert_eq!(
            save_policy_with(&store, Some(&deny), "work", &narrower).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(
            save_policy_with(&store, Some(&deny), "work", &Policy::default()).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(deny.asked.get(), 0);
        assert_eq!(load_policy_with(&store, "work").value, Policy::default());
    }

    #[test]
    fn without_presence_the_policy_is_saved_as_is() {
        let store = MemoryPolicyStore::default();
        assert_eq!(
            save_policy_with(&store, None, "work", &all()).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(load_policy_with(&store, "work").value, all());
    }

    #[test]
    fn invalid_policies_are_not_saved() {
        let store = MemoryPolicyStore::default();
        let mut empty = rule("a", "");
        empty.conditions[0].values.clear();
        let err = save_policy_with(&store, None, "work", &rules(&[empty])).unwrap_err();
        assert!(err.to_string().contains("not saved"), "{err}");
        assert!(store.items.borrow().is_empty());
        assert!(save_policy_with(&store, None, "a b", &all()).is_err());
    }

    #[test]
    fn stored_json_is_the_policy_itself() {
        let store = MemoryPolicyStore::default();
        save_policy_with(&store, None, "work", &all()).unwrap();
        let json = store.items.borrow().get("work").cloned().unwrap();
        let parsed: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, all());
    }

    #[test]
    fn account_changes_ask_the_owner() {
        let store = MemoryPolicyStore::default();
        assert_eq!(load_account_with(&store, "work").unwrap(), None);

        let allow = FakePresence::new(true);
        let first = account("imap.example.com");
        assert_eq!(
            save_account_with(&store, Some(&allow), "work", &first).unwrap(),
            Saved::AfterPrompt
        );
        assert_eq!(
            allow.reason.borrow().as_str(),
            "allow signing in to the mailbox me@example.com on imap.example.com:993 for \
             mail-mcp profile \"work\""
        );
        assert_eq!(
            load_account_with(&store, "work").unwrap(),
            Some(first.clone())
        );

        // То же значение — без запроса; любое отличие — с запросом.
        let deny = FakePresence::new(false);
        assert_eq!(
            save_account_with(&store, Some(&deny), "work", &first).unwrap(),
            Saved::WithoutPrompt
        );
        assert!(
            save_account_with(&store, Some(&deny), "work", &account("imap.example.org")).is_err()
        );
        let other = AccountConfig {
            authserv_ids: vec!["mx.example.net".into()],
            ..first.clone()
        };
        let err = save_account_with(&store, Some(&deny), "work", &other).unwrap_err();
        assert!(err.to_string().contains("mailbox settings"), "{err}");
        // Арендатор Microsoft решает, какой каталог выдаст токен: тоже расширение.
        let tenant = AccountConfig {
            provider: Provider::Outlook,
            oauth_tenant: Some("contoso.onmicrosoft.com".into()),
            ..first.clone()
        };
        assert!(save_account_with(&store, Some(&deny), "work", &tenant).is_err());
        assert_eq!(deny.asked.get(), 3);
        assert_eq!(load_account_with(&store, "work").unwrap(), Some(first));

        // Пустой ящик — не расширение и читается как «не настроен».
        let empty = ApprovedAccount::minimal().0;
        assert_eq!(
            save_account_with(&store, Some(&deny), "work", &empty).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(load_account_with(&store, "work").unwrap(), None);
    }

    #[test]
    fn unreadable_account_is_an_error() {
        let broken = MemoryPolicyStore {
            broken: true,
            ..Default::default()
        };
        assert!(load_account_with(&broken, "work").is_err());
        let store = MemoryPolicyStore::default();
        store
            .items
            .borrow_mut()
            .insert("work".into(), "not json".into());
        assert!(load_account_with(&store, "work").is_err());
    }

    #[test]
    fn header_cache_needs_approval_to_turn_on() {
        let store = MemoryPolicyStore::default();
        assert!(!load_header_cache_with(&store, "work").unwrap());
        let deny = FakePresence::new(false);
        assert!(save_header_cache_with(&store, Some(&deny), "work", true).is_err());
        assert!(!load_header_cache_with(&store, "work").unwrap());
        let allow = FakePresence::new(true);
        assert_eq!(
            save_header_cache_with(&store, Some(&allow), "work", true).unwrap(),
            Saved::AfterPrompt
        );
        assert!(load_header_cache_with(&store, "work").unwrap());
        // Повторное включение и выключение — без запроса.
        assert_eq!(
            save_header_cache_with(&store, Some(&deny), "work", true).unwrap(),
            Saved::WithoutPrompt
        );
        assert_eq!(
            save_header_cache_with(&store, Some(&deny), "work", false).unwrap(),
            Saved::WithoutPrompt
        );
        assert!(!load_header_cache_with(&store, "work").unwrap());
        // Запись, вписанная в обход TUI и не разбираемая, — ошибка, кэш не используется.
        store.items.borrow_mut().insert("work".into(), "yes".into());
        assert!(load_header_cache_with(&store, "work").is_err());
    }

    #[test]
    fn forget_removes_every_approval_of_the_profile_first() {
        let access = MemoryStore::default();
        let policy = MemoryPolicyStore::default();
        let accounts = MemoryPolicyStore::default();
        access.save("work", &ProfileAccess::read_only()).unwrap();
        access.save("home", &ProfileAccess::read_only()).unwrap();
        save_policy_with(&policy, None, "work", &all()).unwrap();
        save_policy_with(&policy, None, "home", &all()).unwrap();
        save_account_with(&accounts, None, "work", &account("imap.example.com")).unwrap();
        let forget = |profile: &str| {
            forget_with(Some(&access), &[&policy, &accounts], profile, || {
                // К удалению секретов и настроек одобрений уже нет.
                assert_eq!(access.load("work").unwrap(), None);
                assert_eq!(load_policy_with(&policy, "work").value, Policy::default());
                assert_eq!(load_account_with(&accounts, "work").unwrap(), None);
                Ok(())
            })
        };
        forget("work").unwrap();
        assert!(access.load("home").unwrap().is_some());
        assert_eq!(load_policy_with(&policy, "home").value, all());
        // Повторное удаление — не ошибка.
        forget("work").unwrap();
        assert!(forget("../x").is_err());
        // Платформа без одобрения прав: значения удаляются так же.
        forget_with(None, &[&policy], "home", || Ok(())).unwrap();
        assert_eq!(load_policy_with(&policy, "home").value, Policy::default());
    }
}
