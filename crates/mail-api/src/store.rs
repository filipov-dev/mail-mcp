//! Трейт чтения ящика — контракт между IMAP-клиентом и ядром.
//!
//! Ядро решает, какие письма видит агент, по заголовкам ([`MailStore::headers`]) и только
//! для разрешённых скачивает письмо целиком ([`MailStore::raw_message`]). Тесты ядра
//! подставляют свою реализацию без сети.

use async_trait::async_trait;

use crate::MailError;
use crate::message::{Folder, MessageHeaders, MessageRef, RawMessage};

/// Условия поиска на сервере (IMAP `SEARCH`). Сервер ищет по подстроке и без учёта
/// границ слов, поэтому результат — только кандидаты: точную проверку делает ядро.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSearch {
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    /// Текст в заголовках и теле.
    pub text: Option<String>,
    /// Не раньше этой даты (секунды Unix, сравнивается по дню).
    pub since: Option<i64>,
    /// Раньше этой даты (секунды Unix, сравнивается по дню).
    pub before: Option<i64>,
    /// Поиск по заголовку: имя и подстрока значения (`HEADER Message-ID <...>`).
    pub header: Vec<(String, String)>,
    /// Цепочка Gmail (`X-GM-THRID`).
    pub gmail_thread_id: Option<String>,
    /// Предварительный отбор (через И с остальными условиями), например по правилам
    /// политики. `None` — без отбора.
    pub filter: Option<SearchExpr>,
}

/// Выражение отбора для IMAP `SEARCH`: И, ИЛИ, НЕ над ключами поиска.
///
/// Ключи ищут подстроку без учёта регистра так, как это делает сервер, поэтому результат —
/// только кандидаты. Тот, кто строит выражение, отвечает за то, чтобы оно не теряло нужные
/// письма (находить лишние можно).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchExpr {
    /// Все подвыражения; пустой список — все письма.
    And(Vec<SearchExpr>),
    /// Хотя бы одно подвыражение; пустой список — ни одного письма.
    Or(Vec<SearchExpr>),
    Not(Box<SearchExpr>),
    /// `FROM`: заголовок `From` содержит строку.
    From(String),
    /// `TO`.
    To(String),
    /// `CC`.
    Cc(String),
    /// `SUBJECT`.
    Subject(String),
    /// `HEADER <имя> <строка>`.
    Header(String, String),
    /// `UID <набор>`: письма с этими UID при текущем `UIDVALIDITY` папки. Если `UIDVALIDITY`
    /// уже другой, под набор попадут другие письма — лишние отсеет тот, кто строил выражение.
    /// Пустой набор — ни одного письма.
    Uids(Vec<u32>),
    /// Только для ящика с метками (Gmail, `X-GM-EXT-1`): там — вложенное выражение, в
    /// остальных ящиках — ни одного письма. Так условие по папке, которое может выполниться
    /// через метку письма, не теряет писем в Gmail и не расширяет отбор в других ящиках.
    IfLabels(Box<SearchExpr>),
}

/// Сколько UID набора [`SearchExpr::Uids`] считаются за один ключ в [`SearchExpr::keys`].
const UIDS_PER_KEY: usize = 20;

/// Выражение после подстановки возможностей ящика ([`SearchExpr::resolve`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// Ни одного письма: запрашивать сервер не нужно.
    Nothing,
    /// Все письма: отбора нет.
    All,
    /// Выражение без [`SearchExpr::IfLabels`], пустых И и ИЛИ.
    Expr(SearchExpr),
}

impl SearchExpr {
    /// Упрощает выражение для ящика: с метками (`labels`) или без, убирает пустые И и ИЛИ.
    pub fn resolve(&self, labels: bool) -> Resolved {
        match self {
            Self::And(items) => {
                let mut kept = Vec::new();
                for item in items {
                    match item.resolve(labels) {
                        Resolved::Nothing => return Resolved::Nothing,
                        Resolved::All => {}
                        // Вложенное И — в то же И.
                        Resolved::Expr(Self::And(inner)) => kept.extend(inner),
                        Resolved::Expr(expr) => kept.push(expr),
                    }
                }
                match kept.len() {
                    0 => Resolved::All,
                    1 => Resolved::Expr(kept.remove(0)),
                    _ => Resolved::Expr(Self::And(kept)),
                }
            }
            Self::Or(items) => {
                let mut kept = Vec::new();
                for item in items {
                    match item.resolve(labels) {
                        Resolved::All => return Resolved::All,
                        Resolved::Nothing => {}
                        Resolved::Expr(expr) => {
                            // Вложенное ИЛИ — в то же ИЛИ, повторы — один раз.
                            let parts = match expr {
                                Self::Or(inner) => inner,
                                expr => vec![expr],
                            };
                            for part in parts {
                                if !kept.contains(&part) {
                                    kept.push(part);
                                }
                            }
                        }
                    }
                }
                match kept.len() {
                    0 => Resolved::Nothing,
                    1 => Resolved::Expr(kept.remove(0)),
                    _ => Resolved::Expr(Self::Or(kept)),
                }
            }
            Self::Not(inner) => match inner.resolve(labels) {
                Resolved::Nothing => Resolved::All,
                Resolved::All => Resolved::Nothing,
                Resolved::Expr(expr) => Resolved::Expr(Self::Not(Box::new(expr))),
            },
            Self::IfLabels(inner) => {
                if labels {
                    inner.resolve(labels)
                } else {
                    Resolved::Nothing
                }
            }
            Self::Uids(uids) if uids.is_empty() => Resolved::Nothing,
            leaf => Resolved::Expr(leaf.clone()),
        }
    }

    /// Число ключей поиска в выражении (для предела длины команды).
    pub fn keys(&self) -> usize {
        match self {
            Self::And(items) | Self::Or(items) => items.iter().map(Self::keys).sum(),
            Self::Not(inner) | Self::IfLabels(inner) => inner.keys(),
            // Длинный набор UID — длинная команда: считается как несколько ключей.
            Self::Uids(uids) => 1 + uids.len() / UIDS_PER_KEY,
            _ => 1,
        }
    }
}

/// UID писем папки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderUids {
    pub uid_validity: u32,
    /// По возрастанию: последние — самые новые.
    pub uids: Vec<u32>,
}

/// Изменяемая часть заголовков письма: метки и цепочка Gmail. Остальное у письма с тем же
/// UID и `UIDVALIDITY` не меняется (RFC 3501), поэтому кэш может хранить заголовки, но
/// метки должен перечитывать: от них зависят правила по папке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageLabels {
    pub uid: u32,
    pub labels: Vec<String>,
    pub thread_id: Option<String>,
}

/// Чтение почтового ящика. Реализация не меняет ящик.
#[async_trait]
pub trait MailStore: Send + Sync {
    /// Папки ящика.
    async fn folders(&self) -> Result<Vec<Folder>, MailError>;

    /// UID писем папки, подходящих под условия (`ServerSearch::default()` — все письма).
    async fn uids(&self, folder: &str, search: &ServerSearch) -> Result<FolderUids, MailError>;

    /// Заголовки писем по UID. Если `UIDVALIDITY` папки уже другой — пустой список.
    /// Порядок результата — как в `uids`; отсутствующие письма пропускаются.
    async fn headers(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageHeaders>, MailError>;

    /// Письмо целиком, не больше `max_bytes` (`BODY.PEEK[]`, письмо не помечается
    /// прочитанным). `None` — письма нет или `UIDVALIDITY` другой.
    async fn raw_message(
        &self,
        id: &MessageRef,
        max_bytes: usize,
    ) -> Result<Option<RawMessage>, MailError>;

    /// Метки и цепочка Gmail писем по UID (в ящике без меток — пустые): заодно проверка,
    /// что письма ещё есть. Правила те же, что у [`MailStore::headers`]: другой
    /// `UIDVALIDITY` — пустой список, отсутствующие письма пропускаются.
    ///
    /// По умолчанию — через [`MailStore::headers`]; IMAP-клиент запрашивает только метки, без
    /// заголовков.
    async fn labels(
        &self,
        folder: &str,
        uid_validity: u32,
        uids: &[u32],
    ) -> Result<Vec<MessageLabels>, MailError> {
        Ok(self
            .headers(folder, uid_validity, uids)
            .await?
            .into_iter()
            .map(|headers| MessageLabels {
                uid: headers.id.uid,
                labels: headers.labels,
                thread_id: headers.thread_id,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(v: &str) -> SearchExpr {
        SearchExpr::From(v.into())
    }

    #[test]
    fn resolve_simplifies() {
        use SearchExpr::{And, IfLabels, Not, Or};
        assert_eq!(And(vec![]).resolve(false), Resolved::All);
        assert_eq!(Or(vec![]).resolve(false), Resolved::Nothing);
        assert_eq!(Not(Box::new(Or(vec![]))).resolve(false), Resolved::All);
        let labelled = IfLabels(Box::new(from("a")));
        assert_eq!(labelled.resolve(false), Resolved::Nothing);
        assert_eq!(labelled.resolve(true), Resolved::Expr(from("a")));
        assert_eq!(
            Or(vec![
                labelled.clone(),
                from("b"),
                Or(vec![from("b"), from("c")])
            ])
            .resolve(false),
            Resolved::Expr(Or(vec![from("b"), from("c")]))
        );
        assert_eq!(
            Or(vec![from("b"), IfLabels(Box::new(And(vec![])))]).resolve(true),
            Resolved::All
        );
        assert_eq!(
            And(vec![from("a"), And(vec![from("b"), And(vec![])])]).resolve(false),
            Resolved::Expr(And(vec![from("a"), from("b")]))
        );
        assert_eq!(
            And(vec![from("a"), labelled]).resolve(false),
            Resolved::Nothing
        );
        assert_eq!(Or(vec![from("a"), from("b")]).keys(), 2);
        assert_eq!(SearchExpr::Uids(vec![]).resolve(true), Resolved::Nothing);
        assert_eq!(
            Or(vec![from("a"), SearchExpr::Uids(vec![])]).resolve(false),
            Resolved::Expr(from("a"))
        );
        assert_eq!(SearchExpr::Uids((1..=45).collect()).keys(), 3);
    }
}
