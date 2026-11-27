//! Одобренные владельцем настройки профиля в системном хранилище (через `mcp_kit::approval`).
//!
//! Режим и правила (`policy`) и настройки ящика (`account`: сервер, порт, логин, способ
//! входа) хранятся как одобренные значения: изменение, которое расширяет выдачу писем или
//! меняет, куда сервер отправляет пароль или токен, на macOS требует Touch ID или пароля
//! владельца. `profiles.toml` для сервера не источник правды о ящике.
//!
//! Записи — сервисы `mail-mcp.policy` и `mail-mcp.account` системного хранилища, учётная
//! запись — имя профиля, значение — JSON. Функции без суффикса работают с системным
//! хранилищем и подтверждением этой платформы; варианты `*_with` принимают хранилище и
//! подтверждение явно (тесты: `mcp_kit::approval::testing`).

use anyhow::{Context, anyhow, bail};
use mail_api::account::{AccountConfig, AuthMethod, IMAPS_PORT, Provider};
use mail_mcp_core::policy::{self, Mode, Policy};
use mcp_kit::approval::policy::{
    Approvable, PolicyStore, load_policy_with as kit_load, platform_policy_store, read_policy,
    save_policy_with as kit_save,
};
use mcp_kit::approval::{ApprovalError, ApproveOutcome, Presence, platform_presence};
use serde::{Deserialize, Serialize};

/// Имя бинарника для служб системного хранилища (`mail-mcp.policy`, `mail-mcp.account`).
pub const BIN: &str = "mail-mcp";
/// Вид одобренного значения: режим и правила.
pub const POLICY_KIND: &str = "policy";
/// Вид одобренного значения: настройки ящика.
pub const ACCOUNT_KIND: &str = "account";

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
                format!("reading mail by {rules} {noun}")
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
    let target = format!("{BIN} profile \"{profile}\"");
    match kit_save(store, presence, profile, &target, value) {
        Ok(ApproveOutcome::SavedAfterPrompt) => Ok(Saved::AfterPrompt),
        Ok(ApproveOutcome::SavedWithoutPrompt | ApproveOutcome::Removed) => {
            Ok(Saved::WithoutPrompt)
        }
        Err(ApprovalError::Denied(reason)) => Err(anyhow!(
            "the owner did not approve the new {what} of profile `{profile}` ({reason}); the \
             previous {what} stay in effect"
        )),
        Err(err) => Err(anyhow!(err))
            .with_context(|| format!("failed to save the {what} of profile `{profile}`")),
    }
}

/// Удаляет одобренные политику и настройки ящика профиля (при удалении профиля), а на
/// macOS — и одобренные права (`mail-mcp.access`, каталоги `allow_path`).
pub fn remove(profile: &str) -> anyhow::Result<()> {
    let policy = platform_policy_store(BIN, POLICY_KIND).map_err(|err| anyhow!(err))?;
    let account = platform_policy_store(BIN, ACCOUNT_KIND).map_err(|err| anyhow!(err))?;
    remove_with(&policy, &account, profile)?;
    if let Some(access) = mcp_kit::approval::platform_store(BIN) {
        access.remove(profile).map_err(|err| {
            anyhow!("failed to remove the approved access of profile `{profile}`: {err}")
        })?;
    }
    Ok(())
}

/// [`remove`] для явных хранилищ политики и ящика. Отсутствие записей — не ошибка.
pub fn remove_with(
    policy: &dyn PolicyStore,
    account: &dyn PolicyStore,
    profile: &str,
) -> anyhow::Result<()> {
    mail_api::credentials::validate_profile_name(profile)?;
    policy.remove(profile).map_err(|err| {
        anyhow!("failed to remove the approved policy of profile `{profile}`: {err}")
    })?;
    account.remove(profile).map_err(|err| {
        anyhow!("failed to remove the approved mailbox settings of profile `{profile}`: {err}")
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::policy::{Condition, Field, Op, Rule};
    use mcp_kit::approval::testing::{FakePresence, MemoryPolicyStore};

    use super::*;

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
        assert_eq!(deny.asked.get(), 2);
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
    fn remove_deletes_both_values() {
        let policy = MemoryPolicyStore::default();
        let accounts = MemoryPolicyStore::default();
        save_policy_with(&policy, None, "work", &all()).unwrap();
        save_policy_with(&policy, None, "home", &all()).unwrap();
        save_account_with(&accounts, None, "work", &account("imap.example.com")).unwrap();
        remove_with(&policy, &accounts, "work").unwrap();
        assert_eq!(load_policy_with(&policy, "work").value, Policy::default());
        assert_eq!(load_policy_with(&policy, "home").value, all());
        assert_eq!(load_account_with(&accounts, "work").unwrap(), None);
        // Повторное удаление — не ошибка.
        remove_with(&policy, &accounts, "work").unwrap();
        assert!(remove_with(&policy, &accounts, "../x").is_err());
    }
}
