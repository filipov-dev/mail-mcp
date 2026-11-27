//! Откуда сервер берёт политику профиля.
//!
//! Политика хранится только в системном хранилище и меняется только в TUI (с одобрением
//! владельца при расширении). Сервер читает её при каждом вызове инструмента; если её нет
//! или она не читается — действует минимальная политика ([`crate::policy::Policy::default`]).

use crate::policy::Policy;

/// Источник текущей политики.
pub trait PolicySource: Send + Sync {
    /// Текущая одобренная политика; при любой ошибке — `Policy::default()`.
    fn current(&self) -> Policy;
}

/// Политика, заданная в коде (тесты, `call` в тестах).
#[derive(Debug, Clone, Default)]
pub struct FixedPolicy(pub Policy);

impl PolicySource for FixedPolicy {
    fn current(&self) -> Policy {
        self.0.clone()
    }
}
