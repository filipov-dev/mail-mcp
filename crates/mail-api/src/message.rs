//! Идентификаторы и заголовки писем — контракт между IMAP-клиентом, разбором писем и ядром.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

/// Ссылка на письмо: папка, `UIDVALIDITY` и UID.
///
/// Если `UIDVALIDITY` папки сменился, ссылка перестаёт находить письмо, а не находит другое.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MessageRef {
    /// Имя папки на сервере (уже декодированное из modified UTF-7).
    pub folder: String,
    pub uid_validity: u32,
    pub uid: u32,
}

impl MessageRef {
    /// Непрозрачный идентификатор для агента.
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(format!(
            "{}:{}:{}",
            self.uid_validity, self.uid, self.folder
        ))
    }

    /// Обратное к [`MessageRef::encode`]; `None` для любой порчи.
    pub fn decode(id: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(id).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let mut parts = text.splitn(3, ':');
        let uid_validity = parts.next()?.parse().ok()?;
        let uid = parts.next()?.parse().ok()?;
        let folder = parts.next()?.to_string();
        if folder.is_empty() {
            return None;
        }
        Some(Self {
            folder,
            uid_validity,
            uid,
        })
    }
}

/// Адрес из заголовка.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Адрес как в письме; сравнение — без учёта регистра.
    pub address: String,
}

/// Разобранные поля заголовка письма, нужные правилам, поиску и выдаче.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderFields {
    /// `Message-ID` без угловых скобок.
    pub message_id: Option<String>,
    /// `Date`, секунды Unix.
    pub date: Option<i64>,
    pub from: Vec<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    /// Адреса из `Delivered-To` (и `X-Original-To`), сверху вниз.
    pub delivered_to: Vec<String>,
    /// Тема, декодированная (RFC 2047).
    pub subject: Option<String>,
    /// `In-Reply-To` и `References` без угловых скобок.
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    /// Значения `Authentication-Results` как есть, сверху вниз (верхний добавил последний
    /// сервер — свой провайдер).
    pub authentication_results: Vec<String>,
    /// Для каждого значения [`HeaderFields::authentication_results`] (тот же порядок) —
    /// сколько заголовков `Received` выше него. По этому числу проверка подписи
    /// ([`crate::authres`]) видит, не разделяет ли `Received` заголовки провайдера (ниже
    /// `Received` — заголовки, вписанные до этого сервера, в том числе отправителем). Длина не
    /// совпадает с `authentication_results` (старые данные) — блок провайдера сужается до
    /// одного верхнего заголовка.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authentication_results_received_above: Vec<usize>,
}

/// Заголовки письма в ящике.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageHeaders {
    pub id: MessageRef,
    /// Размер письма на сервере (`RFC822.SIZE`).
    pub size: Option<u32>,
    /// Метки Gmail (`X-GM-LABELS`), для других серверов пусто.
    #[serde(default)]
    pub labels: Vec<String>,
    /// Цепочка Gmail (`X-GM-THRID`).
    #[serde(default)]
    pub thread_id: Option<String>,
    pub fields: HeaderFields,
}

/// Папка ящика.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// Имя, декодированное из modified UTF-7.
    pub name: String,
    /// Разделитель уровней (`/` или `.`), если сервер его сообщил.
    pub delimiter: Option<String>,
    /// Специальная папка (RFC 6154): `\Sent`, `\Trash`, `\All`…
    pub special_use: Option<String>,
    /// Можно ли открыть папку (`\Noselect` — нельзя).
    pub selectable: bool,
}

/// Письмо целиком, как на сервере.
#[derive(Debug, Clone)]
pub struct RawMessage {
    pub bytes: Vec<u8>,
    /// Письмо больше лимита и обрезано.
    pub truncated: bool,
    pub size: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_ref_round_trip() {
        let id = MessageRef {
            folder: "Работа/a:b".into(),
            uid_validity: 7,
            uid: 42,
        };
        assert_eq!(MessageRef::decode(&id.encode()), Some(id));
        assert_eq!(MessageRef::decode("garbage!"), None);
        assert_eq!(MessageRef::decode(&URL_SAFE_NO_PAD.encode("1:2:")), None);
    }
}
