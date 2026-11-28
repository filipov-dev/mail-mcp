//! Покрытие значений условий для проверки расширения политики ([`super::widens`]).

use super::matching::{Compiled, contains_phrase};

/// Каждое значение `narrow` покрыто каким-то значением `wide`: всё, что совпадает со
/// значением `narrow`, совпадает и с покрывающим значением `wide`.
///
/// - Адрес и домен — [`super::matching::AddressPattern::covers`].
/// - Папка — то же имя (`INBOX` без учёта регистра). Вложенность папок здесь не
///   учитывается: разделитель ящика при сохранении политики неизвестен.
/// - Тема и текст — фраза `narrow` содержит фразу `wide` целыми словами подряд (письмо с
///   темой, где есть `счёт за март`, содержит и `счёт`).
/// - Регулярное выражение — то же выражение (строка в строку): разные выражения считаются
///   непокрытыми, даже если совпадают с одним и тем же.
pub(super) fn values_covered(narrow: &Compiled, wide: &Compiled) -> bool {
    match (narrow, wide) {
        (Compiled::Address(narrow), Compiled::Address(wide)) => {
            narrow.iter().all(|n| wide.iter().any(|w| w.covers(n)))
        }
        (Compiled::Folder(narrow), Compiled::Folder(wide)) => {
            narrow.iter().all(|n| wide.contains(n))
        }
        (Compiled::Subject(narrow), Compiled::Subject(wide))
        | (Compiled::Text(narrow), Compiled::Text(wide)) => narrow
            .iter()
            .all(|n| wide.iter().any(|w| contains_phrase(n, w))),
        (Compiled::Regex(narrow), Compiled::Regex(wide)) => narrow
            .iter()
            .all(|n| wide.iter().any(|w| w.source == n.source)),
        _ => false,
    }
}
