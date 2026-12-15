//! Миграция доступа 0.4 → 0.5: правила профиля становятся группой [`DEFAULT_GROUP`],
//! выданные агенты — связками с ней.
//!
//! В 0.4 права агентов жили списком имён (`mail-mcp.agents` — голый массив), а правила
//! и отметки — одной политикой профиля (`mail-mcp.policy`). В 0.5 связка указывает на
//! группу правил, а отметки живут отдельно. Миграция запускается TUI (владелец рядом:
//! создание группы может попросить Touch ID) и идемпотентна: формат связок 0.5 и пустой
//! реестр считаются сделанной работой.

use anyhow::{Context, anyhow};

/// Хранилища, затронутые миграцией: связки, старая политика профиля, правила групп,
/// отметки профиля.
pub struct Stores<'a> {
    pub agents_store: &'a dyn PolicyStore,
    pub policy_store: &'a dyn PolicyStore,
    pub group_store: &'a dyn PolicyStore,
    pub marks_store: &'a dyn PolicyStore,
}
use mcp_kit::approval::Presence;
use mcp_kit::approval::policy::{PolicyStore, read_policy};

use crate::agents::Binding;
use crate::approved::{self, Saved};
use crate::groups::{self, GroupRegistry};

/// Чем кончилась миграция профиля.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Связки уже в формате 0.5 (или их не было вовсе).
    Done,
    /// Профиль был пуст: ни агентов, ни правил.
    Nothing,
    /// Связки переписаны, группа создана; `Saved` — было ли одобрение владельцем.
    Migrated(Saved),
}

/// Нужно ли мигрировать: связки в старом формате — массив имён агентов строками
/// (в 0.5 связки тоже массив, но объектами).
pub fn is_needed(store: &dyn PolicyStore, profile: &str) -> anyhow::Result<bool> {
    let raw = store.load(profile).map_err(|err| {
        anyhow!("cannot read the agents of profile `{profile}` from the system keychain: {err}")
    })?;
    let Some(raw) = raw else {
        return Ok(false);
    };
    Ok(old_agents(&raw).is_some())
}

/// Старый список имён, если `raw` — массив строк (формат 0.4).
fn old_agents(raw: &str) -> Option<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let serde_json::Value::Array(items) = &value else {
        return None;
    };
    if !items.iter().all(serde_json::Value::is_string) {
        return None;
    }
    serde_json::from_value(value.clone()).ok()
}

/// Переносит профиль в модель 0.5. Идемпотентен; сбой оставляет прежние права.
///
/// Старая политика профиля (`mail-mcp.policy`) не удаляется: после миграции её никто не
/// читает, а при откате на 0.4 она снова действует.
pub fn run(
    stores: &Stores<'_>,
    registry: &GroupRegistry,
    presence: Option<&dyn Presence>,
    profile: &str,
    now: u64,
) -> anyhow::Result<Outcome> {
    let Stores {
        agents_store,
        policy_store,
        group_store,
        marks_store,
    } = *stores;
    let raw = agents_store.load(profile).map_err(|err| {
        anyhow!("cannot read the agents of profile `{profile}` from the system keychain: {err}")
    })?;
    let Some(raw) = raw else {
        return Ok(Outcome::Nothing);
    };
    let Some(agents) = old_agents(&raw) else {
        // Формат 0.5; мусор разберёт `load_bindings_with`.
        return Ok(Outcome::Done);
    };

    // Правила и отметки старой политики расходятся: правила — в группу, отметки — на
    // профиль. Политики может не быть: тогда группа остаётся пустой (не видно ничего),
    // владелец наполнит её в TUI.
    let old = read_policy::<approved::ApprovedPolicy>(policy_store, profile)
        .map_err(|err| anyhow!("cannot read the policy of profile `{profile}`: {err}"))?
        .map(|policy| policy.0);
    // Группа появляется и без старой политики: пустой группе правила сохранит владелец.
    registry.add(groups::DEFAULT_GROUP, now)?;
    let saved = match &old {
        Some(policy) => approved::save_group_policy_with(
            group_store,
            presence,
            groups::DEFAULT_GROUP,
            &mail_mcp_core::policy::Policy {
                mode: policy.mode,
                rules: policy.rules.clone(),
                ..mail_mcp_core::policy::Policy::default()
            },
        )?,
        None => Saved::WithoutPrompt,
    };
    if let Some(policy) = &old {
        approved::rewrite_marks_raw(marks_store, profile, &policy.marks)?;
    }

    let bindings: Vec<Binding> = agents
        .into_iter()
        .map(|agent| Binding {
            agent,
            groups: vec![groups::DEFAULT_GROUP.to_owned()],
        })
        .collect();
    crate::agents::rewrite_bindings_raw(agents_store, profile, &bindings)
        .context("the bindings were not rewritten")?;
    Ok(Outcome::Migrated(saved))
}

#[cfg(test)]
mod tests {
    use mail_mcp_core::policy::{Mode, Rule};
    use mcp_kit::approval::testing::{FakePresence, MemoryPolicyStore};

    use super::*;

    fn rule(id: &str, sender: &str) -> Rule {
        Rule {
            id: id.into(),
            name: format!("rule {id}"),
            enabled: true,
            conditions: vec![mail_mcp_core::policy::Condition {
                field: mail_mcp_core::policy::Field::Sender,
                op: mail_mcp_core::policy::Op::Matches,
                values: vec![sender.into()],
                require_verified: false,
                include_subfolders: false,
            }],
        }
    }

    #[test]
    fn migrates_policy_and_agents_to_a_group() {
        let agents = MemoryPolicyStore::default();
        let policy = MemoryPolicyStore::default();
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());

        // 0.4: старый формат связок и политика профиля с правилом и отметкой нет.
        agents
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude","codex"]"#.into());
        policy
            .items
            .borrow_mut()
            .insert(
                "work".into(),
                r#"{"mode":"rules","rules":[{"id":"a","name":"A","enabled":true,"conditions":[{"field":"sender","op":"matches","values":["@example.com"],"require_verified":false,"include_subfolders":false}]}]}"#
                    .into(),
            );

        assert!(is_needed(&agents, "work").unwrap());
        let group = MemoryPolicyStore::default();
        let marks = MemoryPolicyStore::default();
        let stores = Stores {
            agents_store: &agents,
            policy_store: &policy,
            group_store: &group,
            marks_store: &marks,
        };
        let outcome = run(
            &stores,
            &registry,
            Some(&FakePresence::new(true)),
            "work",
            100,
        )
        .unwrap();
        let Outcome::Migrated(saved) = outcome else {
            panic!("{outcome:?}");
        };
        // Создание группы — с одобрением владельца.
        assert_eq!(saved, Saved::AfterPrompt);

        // Связки в новом формате, у всех группа default.
        let bindings = crate::agents::load_bindings_with(&agents, "work").unwrap();
        assert_eq!(
            bindings,
            vec![
                Binding {
                    agent: "claude".into(),
                    groups: vec!["default".into()]
                },
                Binding {
                    agent: "codex".into(),
                    groups: vec!["default".into()]
                },
            ]
        );
        // Правила группы — из старой политики, отметок в группе нет.
        let saved_group = approved::load_group_policy_with(&group, "default")
            .unwrap()
            .unwrap();
        assert_eq!(saved_group.mode, Mode::Rules);
        assert_eq!(saved_group.rules.len(), 1);
        assert_eq!(saved_group.rules[0].id, "a");
        assert_eq!(
            saved_group.rules[0].conditions,
            rule("a", "@example.com").conditions
        );
        assert!(saved_group.marks.is_empty());
        // Отметки переехали на профиль (в тестовой политике их не было).
        assert_eq!(
            approved::load_marks_with(&marks, "work").unwrap(),
            Vec::new()
        );
        assert!(registry.contains("default").unwrap());
        // Миграция идемпотентна.
        assert_eq!(
            run(&stores, &registry, None, "work", 200).unwrap(),
            Outcome::Done
        );
        assert!(!is_needed(&agents, "work").unwrap());
    }

    #[test]
    fn a_profile_without_policy_still_binds_to_an_empty_group() {
        let agents = MemoryPolicyStore::default();
        let policy = MemoryPolicyStore::default();
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());
        agents
            .items
            .borrow_mut()
            .insert("work".into(), r#"["claude"]"#.into());

        let group = MemoryPolicyStore::default();
        let marks = MemoryPolicyStore::default();
        let stores = Stores {
            agents_store: &agents,
            policy_store: &policy,
            group_store: &group,
            marks_store: &marks,
        };
        let outcome = run(&stores, &registry, None, "work", 5).unwrap();
        assert!(matches!(outcome, Outcome::Migrated(Saved::WithoutPrompt)));
        assert_eq!(
            crate::agents::load_bindings_with(&agents, "work").unwrap(),
            vec![Binding {
                agent: "claude".into(),
                groups: vec!["default".into()]
            }]
        );
        // Правил у группы нет: агенту не видно ничего, пока владелец не сохранит правила.
        assert_eq!(
            approved::load_group_policy_with(&group, "default").unwrap(),
            None
        );
        assert!(registry.contains("default").unwrap());
    }

    #[test]
    fn nothing_to_migrate_without_agents() {
        let agents = MemoryPolicyStore::default();
        let policy = MemoryPolicyStore::default();
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());
        let stores = Stores {
            agents_store: &agents,
            policy_store: &policy,
            group_store: &MemoryPolicyStore::default(),
            marks_store: &MemoryPolicyStore::default(),
        };
        assert_eq!(
            run(&stores, &registry, None, "work", 1).unwrap(),
            Outcome::Nothing
        );
        assert!(!is_needed(&agents, "work").unwrap());
        assert!(!registry.contains("default").unwrap());
    }

    #[test]
    fn new_format_is_already_done() {
        let agents = MemoryPolicyStore::default();
        let policy = MemoryPolicyStore::default();
        let dir = tempfile::tempdir().unwrap();
        let registry = GroupRegistry::in_dir(dir.path());
        crate::agents::rewrite_bindings_raw(
            &agents,
            "work",
            &[Binding {
                agent: "claude".into(),
                groups: vec!["news".into()],
            }],
        )
        .unwrap();
        let stores = Stores {
            agents_store: &agents,
            policy_store: &policy,
            group_store: &MemoryPolicyStore::default(),
            marks_store: &MemoryPolicyStore::default(),
        };
        assert_eq!(
            run(&stores, &registry, None, "work", 1).unwrap(),
            Outcome::Done
        );
        assert!(!registry.contains("default").unwrap());
    }
}
