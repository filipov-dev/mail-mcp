//! Проверка подписи отправителя по `Authentication-Results` своего провайдера (DKIM, DMARC).
//!
//! Сам сервер подписи не проверяет: это уже сделал почтовый провайдер при приёме письма и
//! записал результат в заголовок `Authentication-Results` (RFC 8601). Такой заголовок может
//! вписать и отправитель, поэтому доверять можно только заголовку своего провайдера: его
//! узнают по `authserv-id` (первое слово значения) и по положению — провайдер добавляет
//! свой заголовок последним, то есть выше всех чужих.
//!
//! Правило выбора ([`trusted_results`]):
//! - берётся верхний заголовок с доверенным `authserv-id` (чужие выше него пропускаются);
//! - ниже него в блок попадают только идущие подряд доверенные заголовки, совпавшие с ещё
//!   не использованной записью списка: каждая запись даёт не больше одного заголовка, и
//!   подделка с тем же `authserv-id` под настоящим заголовком игнорируется;
//! - блок кончается на первом чужом или повторном заголовке и на любом `Received` между
//!   заголовками блока ([`HeaderFields::authentication_results_received_above`]): всё ниже
//!   `Received` вписано до этого сервера. Заголовок провайдера может стоять и ниже
//!   нескольких `Received` (так у Gmail) — важно лишь, чтобы `Received` не разделял блок;
//! - у некоторых `authserv-id` свои методы ([`allowed_methods`]): iCloud пишет каждую
//!   проверку отдельным заголовком, и `dkim` принимается только от
//!   `dkim-verifier.icloud.com`, `dmarc` — только от `dmarc.icloud.com`. Остальные имена —
//!   их единственный заголовок со всеми методами.
//!
//! Для Gmail и Яндекса (одна запись, один заголовок) это ровно «верхний доверенный
//! заголовок».
//!
//! Ограничение, которое правило не закрывает: если провайдер почему-то не добавил свой
//! заголовок (внутренняя доставка, сбой проверки, письмо попало в ящик в обход приёмного
//! сервера), верхним доверенным станет заголовок, который вписал отправитель с тем же
//! `authserv-id`, и его результат будет принят. По одному письму это не отличить от
//! настоящего; защита — только в том, что провайдеры добавляют свой заголовок всегда и
//! (по RFC 8601, раздел 5) должны удалять чужие с собственным `authserv-id`.

use crate::account::{AccountConfig, Provider};
use crate::message::HeaderFields;

/// Разобранный заголовок `Authentication-Results`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResults {
    /// `authserv-id`: кто проверял (обычно имя сервера провайдера), в нижнем регистре.
    pub authserv_id: String,
    pub results: Vec<MethodResult>,
}

/// Результат одного метода (`dkim=pass header.d=example.com`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodResult {
    /// Метод (`dkim`, `dmarc`, `spf`, `arc`…), в нижнем регистре, без версии.
    pub method: String,
    /// Результат (`pass`, `fail`, `none`…), в нижнем регистре.
    pub result: String,
    /// `reason=…`, если есть.
    pub reason: Option<String>,
    pub properties: Vec<Property>,
}

/// Свойство результата (`header.d=example.com`): тип и имя — в нижнем регистре, значение
/// как в заголовке, без кавычек.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    pub ptype: String,
    pub name: String,
    pub value: String,
}

impl MethodResult {
    /// Значение свойства `ptype.name` (без учёта регистра имени).
    pub fn property(&self, ptype: &str, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|p| p.ptype.eq_ignore_ascii_case(ptype) && p.name.eq_ignore_ascii_case(name))
            .map(|p| p.value.as_str())
    }

    fn is(&self, method: &str, result: &str) -> bool {
        self.method == method && self.result == result
    }
}

/// `authserv-id` провайдера по умолчанию; запись `*.suffix` — любое имя в домене `suffix`
/// (но не сам `suffix`).
///
/// Откуда значения и насколько им можно верить:
/// - Gmail — `mx.google.com`: так подписаны все входящие письма Gmail и Google Workspace
///   (видно в «Показать оригинал»), значение стабильно много лет. Надёжно.
/// - Яндекс — `*.yandex.net`: заголовок пишет принимающий сервер, и в `authserv-id` стоит
///   его имя: раньше `mxfrontNN.mail.yandex.net`, сейчас длинные имена вида
///   `mail-nwsmtp-mxfront-…yp-c.yandex.net` (по опубликованным примерам заголовков, а не по
///   документации). Имя сервера меняется от письма к письму, поэтому только шаблон.
///   Надёжность средняя; DMARC Яндекс в заголовок не пишет (так сказано в его справке),
///   поэтому для Яндекса работает только проверка по DKIM.
/// - iCloud — отдельные заголовки на каждую проверку: `dmarc.icloud.com`,
///   `dkim-verifier.icloud.com`, `spf.icloud.com` (по опубликованным примерам заголовков,
///   документации Apple нет). Перечислены точные имена, а не `*.icloud.com`: так каждое имя
///   даёт в блок не больше одного заголовка. `arc.icloud.com` и `bimi.icloud.com` не
///   доверенные: их результаты подписи отправителя не касаются, а лишний доверенный
///   `authserv-id` — лишнее место для подделки. Методы каждого имени ограничены
///   ([`allowed_methods`]). Надёжность средняя.
/// - Outlook.com и Microsoft 365 — пусто. Exchange Online пишет заголовок без
///   `authserv-id` (вопреки RFC 8601): значение начинается сразу с результатов,
///   `spf=pass (sender IP is …) smtp.mailfrom=…; dkim=pass (signature was verified)
///   header.d=…;dmarc=pass action=none header.from=…;compauth=pass reason=100`
///   (<https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo>).
///   Узнать заголовок провайдера по имени нельзя, а признак «первое слово — `spf`» есть у
///   любого вписанного отправителем заголовка, поэтому подпись отправителя для Microsoft
///   не подтверждается. Если перед ящиком стоит свой шлюз, который пишет заголовок со своим
///   `authserv-id`, его задают в профиле.
/// - Свой сервер — пусто: без явного списка в профиле подпись не считается проверенной.
///
/// Если значения провайдера разойдутся с настоящими, проверка вернёт «не подтверждено» (а
/// не ложное «подтверждено»); точные значения можно задать в профиле (`authserv_ids`).
pub fn default_authserv_ids(provider: Provider) -> &'static [&'static str] {
    match provider {
        Provider::Gmail => &["mx.google.com"],
        Provider::Yandex => &["*.yandex.net"],
        Provider::Icloud => &[
            "dmarc.icloud.com",
            "dkim-verifier.icloud.com",
            "spf.icloud.com",
        ],
        Provider::Outlook | Provider::Custom => &[],
    }
}

/// Доверенные `authserv-id` ящика: из профиля, а если там пусто — значения провайдера.
pub fn trusted_authserv_ids(account: &AccountConfig) -> Vec<String> {
    if account.authserv_ids.is_empty() {
        default_authserv_ids(account.provider)
            .iter()
            .map(|id| (*id).to_string())
            .collect()
    } else {
        account.authserv_ids.clone()
    }
}

/// Подходит ли `authserv-id` под запись списка доверенных: точное совпадение или шаблон
/// `*.suffix` (имя кончается на `.suffix` и перед ним есть хотя бы одна метка). Регистр не
/// важен. Запись `*` и пустая запись ничему не соответствуют.
pub fn authserv_id_matches(pattern: &str, id: &str) -> bool {
    let pattern = pattern.trim().trim_end_matches('.');
    let id = id.trim().trim_end_matches('.');
    if pattern.is_empty() || id.is_empty() {
        return false;
    }
    match pattern.strip_prefix("*.") {
        Some(suffix) if !suffix.is_empty() && !suffix.contains('*') => {
            id.len() > suffix.len() + 1
                && id
                    .get(id.len() - suffix.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
                && id.as_bytes().get(id.len() - suffix.len() - 1) == Some(&b'.')
        }
        Some(_) => false,
        None => !pattern.contains('*') && pattern.eq_ignore_ascii_case(id),
    }
}

/// Какие методы принимаются от этого `authserv-id`: `None` — все. iCloud пишет каждую
/// проверку отдельным заголовком, поэтому от его имён принимается только свой метод, а от
/// прочих имён в `icloud.com` — ничего (даже если они в списке профиля): иначе заголовок
/// `bimi.icloud.com; dkim=pass …`, вписанный отправителем, подтвердил бы подпись.
pub fn allowed_methods(authserv_id: &str) -> Option<&'static [&'static str]> {
    let id = authserv_id
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match id.as_str() {
        "dmarc.icloud.com" => Some(&["dmarc"]),
        "dkim-verifier.icloud.com" => Some(&["dkim"]),
        "spf.icloud.com" => Some(&["spf"]),
        _ if authserv_id_matches("*.icloud.com", &id) || id == "icloud.com" => Some(&[]),
        _ => None,
    }
}

/// Результаты своего провайдера: блок доверенных заголовков (правило — в описании модуля),
/// с результатами только разрешённых методов ([`allowed_methods`]). Пусто, если доверенных
/// заголовков нет.
pub fn trusted_results(fields: &HeaderFields, trusted: &[String]) -> Vec<AuthResults> {
    let entry_of = |id: &str| {
        trusted
            .iter()
            .position(|pattern| authserv_id_matches(pattern, id))
    };
    // Позиции относительно `Received`; если их нет (старые данные), блок — один заголовок.
    let positions = &fields.authentication_results_received_above;
    let positions = (positions.len() == fields.authentication_results.len()).then_some(positions);
    let mut block: Vec<AuthResults> = Vec::new();
    let mut block_position: Option<usize> = None;
    let mut used: Vec<usize> = Vec::new();
    for (index, value) in fields.authentication_results.iter().enumerate() {
        let position = positions.and_then(|positions| positions.get(index).copied());
        let parsed = parse_authentication_results(value);
        let entry = parsed.as_ref().and_then(|ar| entry_of(&ar.authserv_id));
        let started = !block.is_empty();
        // Продолжение блока: тот же уровень относительно `Received` и новая запись списка.
        let continues = !started
            || (position.is_some()
                && position == block_position
                && entry.is_some_and(|entry| !used.contains(&entry)));
        match (parsed, entry) {
            (Some(mut ar), Some(entry)) if continues => {
                if let Some(methods) = allowed_methods(&ar.authserv_id) {
                    ar.results
                        .retain(|result| methods.contains(&result.method.as_str()));
                }
                used.push(entry);
                block_position = position;
                block.push(ar);
            }
            // Повтор записи, чужой заголовок или `Received` после начала блока — блок кончился.
            _ if started => break,
            // Чужие заголовки выше своего (внутренние проверки) пропускаем.
            _ => {}
        }
    }
    block
}

/// Подтверждён ли отправитель письма подписью своего домена.
///
/// Да, если в `From` ровно один адрес и в результатах своего провайдера
/// ([`trusted_results`]) есть:
/// - `dmarc=pass` с `header.from`, равным домену `From` (без учёта регистра), или
/// - `dkim=pass`, где домен подписи (`header.d`, а если его нет — домен из `header.i`) равен
///   домену `From` или его родительскому домену (выравнивание relaxed; родитель — не короче
///   двух меток, чтобы `d=com` ничего не подтверждал).
///
/// Нет данных, несколько адресов в `From`, чужие или подделанные заголовки — `false`.
pub fn sender_verified(fields: &HeaderFields, trusted: &[String]) -> bool {
    let [from] = fields.from.as_slice() else {
        return false;
    };
    let Some(from_domain) = address_domain(&from.address) else {
        return false;
    };
    trusted_results(fields, trusted)
        .iter()
        .flat_map(|ar| &ar.results)
        .any(|result| {
            if result.is("dmarc", "pass") {
                return result
                    .property("header", "from")
                    .and_then(normalize_domain)
                    .is_some_and(|domain| domain == from_domain);
            }
            if result.is("dkim", "pass") {
                return dkim_domain(result).is_some_and(|domain| aligned(&from_domain, &domain));
            }
            false
        })
}

/// [`sender_verified`] с доверенными `authserv-id` ящика ([`trusted_authserv_ids`]).
pub fn account_sender_verified(fields: &HeaderFields, account: &AccountConfig) -> bool {
    sender_verified(fields, &trusted_authserv_ids(account))
}

fn dkim_domain(result: &MethodResult) -> Option<String> {
    if let Some(d) = result.property("header", "d") {
        return normalize_domain(d);
    }
    // Gmail и Яндекс пишут только `header.i=@домен`; домен из `i` — сам `d` или его
    // поддомен, так что сравнение по нему не мягче, чем по `d`.
    let i = result.property("header", "i")?;
    let domain = i.rsplit_once('@').map_or(i, |(_, domain)| domain);
    normalize_domain(domain)
}

/// `signing` равен `from` или его родительский домен (не короче двух меток).
fn aligned(from: &str, signing: &str) -> bool {
    if from == signing {
        return true;
    }
    signing.contains('.')
        && from.len() > signing.len() + 1
        && from.ends_with(signing)
        && from.as_bytes().get(from.len() - signing.len() - 1) == Some(&b'.')
}

fn address_domain(address: &str) -> Option<String> {
    let (local, domain) = address.trim().rsplit_once('@')?;
    if local.is_empty() {
        return None;
    }
    normalize_domain(domain)
}

/// Домен в нижнем регистре, без точки в конце и скобок; `None`, если это не похоже на
/// доменное имя.
fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('>')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let valid = !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.contains("..")
        && domain
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '.' || c == '_');
    valid.then_some(domain)
}

/// Лексема значения `Authentication-Results`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Quoted(String),
    Equals,
    Semicolon,
}

/// Лексемы: комментарии `(…)` (с вложенностью и `\`) выброшены, кавычки сняты.
fn tokenize(value: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = value.chars().peekable();
    let mut word = String::new();
    let flush = |word: &mut String, tokens: &mut Vec<Token>| {
        if !word.is_empty() {
            tokens.push(Token::Word(std::mem::take(word)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '(' => {
                flush(&mut word, &mut tokens);
                let mut depth = 1usize;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            chars.next();
                        }
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            '"' => {
                flush(&mut word, &mut tokens);
                let mut quoted = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(next) = chars.next() {
                                quoted.push(next);
                            }
                        }
                        '"' => break,
                        _ => quoted.push(c),
                    }
                }
                tokens.push(Token::Quoted(quoted));
            }
            '=' => {
                flush(&mut word, &mut tokens);
                tokens.push(Token::Equals);
            }
            ';' => {
                flush(&mut word, &mut tokens);
                tokens.push(Token::Semicolon);
            }
            c if c.is_whitespace() => flush(&mut word, &mut tokens),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut tokens);
    tokens
}

/// Разбирает значение `Authentication-Results` (RFC 8601). `None`, если нет даже
/// `authserv-id`. Нераспознанные куски результатов пропускаются, а не портят весь разбор.
pub fn parse_authentication_results(value: &str) -> Option<AuthResults> {
    let tokens = tokenize(value);
    let mut segments = tokens.split(|token| *token == Token::Semicolon);
    // Первый сегмент: authserv-id и, может быть, версия.
    let authserv_id = match segments.next()?.first()? {
        Token::Word(word) | Token::Quoted(word) => word.trim().to_ascii_lowercase(),
        _ => return None,
    };
    if authserv_id.is_empty() {
        return None;
    }
    let results = segments.filter_map(parse_resinfo).collect();
    Some(AuthResults {
        authserv_id,
        results,
    })
}

/// `method[/version]=result [reason=value] *(ptype.property=value)`.
fn parse_resinfo(tokens: &[Token]) -> Option<MethodResult> {
    let mut pairs = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        match (
            tokens.get(index),
            tokens.get(index + 1),
            tokens.get(index + 2),
        ) {
            (
                Some(Token::Word(key)),
                Some(Token::Equals),
                Some(Token::Word(v) | Token::Quoted(v)),
            ) => {
                pairs.push((key.as_str(), v.as_str()));
                index += 3;
            }
            _ => index += 1,
        }
    }
    let mut pairs = pairs.into_iter();
    let (method, result) = pairs.next()?;
    let method = method
        .split_once('/')
        .map_or(method, |(name, _version)| name)
        .to_ascii_lowercase();
    if method.is_empty() || method.contains('.') {
        return None;
    }
    let mut out = MethodResult {
        method,
        result: result.to_ascii_lowercase(),
        reason: None,
        properties: Vec::new(),
    };
    for (key, value) in pairs {
        if key.eq_ignore_ascii_case("reason") {
            out.reason = Some(value.to_string());
        } else if let Some((ptype, name)) = key.split_once('.') {
            out.properties.push(Property {
                ptype: ptype.to_ascii_lowercase(),
                name: name.to_ascii_lowercase(),
                value: value.to_string(),
            });
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gmail_header() {
        let ar = parse_authentication_results(
            "mx.google.com; dkim=pass header.i=@example.com header.s=sel1 header.b=AbCd; \
             spf=pass (google.com: domain of bounce@example.com designates 192.0.2.1 as \
             permitted sender) smtp.mailfrom=bounce@example.com; dmarc=pass (p=REJECT \
             sp=REJECT dis=NONE) header.from=example.com",
        )
        .expect("parsed");
        assert_eq!(ar.authserv_id, "mx.google.com");
        assert_eq!(ar.results.len(), 3);
        let dkim = &ar.results[0];
        assert_eq!(
            (dkim.method.as_str(), dkim.result.as_str()),
            ("dkim", "pass")
        );
        assert_eq!(dkim.property("header", "i"), Some("@example.com"));
        assert_eq!(dkim.property("header", "s"), Some("sel1"));
        let spf = &ar.results[1];
        assert_eq!(spf.property("smtp", "mailfrom"), Some("bounce@example.com"));
        let dmarc = &ar.results[2];
        assert_eq!(dmarc.property("header", "from"), Some("example.com"));
    }

    #[test]
    fn parses_quotes_comments_versions_and_reasons() {
        let ar = parse_authentication_results(
            "\"Example.ORG\" 1; (top (nested \\) comment)) DKIM/1 = Fail reason=\"bad; sig\" \
             header.d = \"example.com\" (c); spf=none; garbage; none",
        )
        .expect("parsed");
        assert_eq!(ar.authserv_id, "example.org");
        assert_eq!(ar.results.len(), 2, "{:?}", ar.results);
        let dkim = &ar.results[0];
        assert_eq!(dkim.method, "dkim");
        assert_eq!(dkim.result, "fail");
        assert_eq!(dkim.reason.as_deref(), Some("bad; sig"));
        assert_eq!(dkim.property("HEADER", "D"), Some("example.com"));
        assert_eq!(ar.results[1].method, "spf");
    }

    #[test]
    fn rejects_empty_values() {
        assert_eq!(parse_authentication_results(""), None);
        assert_eq!(parse_authentication_results("; dkim=pass"), None);
        assert_eq!(parse_authentication_results("(only comment)"), None);
        let none = parse_authentication_results("example.org; none").expect("parsed");
        assert!(none.results.is_empty());
    }

    #[test]
    fn unterminated_quotes_and_comments_do_not_panic() {
        for value in [
            "a; dkim=\"pass",
            "a; (dkim=pass",
            "a; dkim=pass \\",
            "\"",
            "(",
            "=;=;",
        ] {
            let _ = parse_authentication_results(value);
        }
    }

    #[test]
    fn patterns() {
        assert!(authserv_id_matches("mx.google.com", "MX.Google.com"));
        assert!(authserv_id_matches("mx.google.com", "mx.google.com."));
        assert!(!authserv_id_matches(
            "mx.google.com",
            "mx.google.com.evil.org"
        ));
        assert!(authserv_id_matches(
            "*.yandex.net",
            "mxfront1o.mail.yandex.net"
        ));
        assert!(authserv_id_matches("*.yandex.net", "A.YANDEX.NET"));
        assert!(!authserv_id_matches("*.yandex.net", "yandex.net"));
        assert!(!authserv_id_matches("*.yandex.net", "evilyandex.net"));
        assert!(!authserv_id_matches("*.yandex.net", "yandex.net.evil.org"));
        assert!(!authserv_id_matches("*", "anything"));
        assert!(!authserv_id_matches("*.", "anything."));
        assert!(!authserv_id_matches("", ""));
        assert!(!authserv_id_matches("a*.example.com", "ab.example.com"));
    }

    #[test]
    fn alignment() {
        assert!(aligned("example.com", "example.com"));
        assert!(aligned("mail.example.com", "example.com"));
        assert!(!aligned("example.com", "mail.example.com"));
        assert!(!aligned("badexample.com", "example.com"));
        assert!(!aligned("example.com", "com"));
    }
}
