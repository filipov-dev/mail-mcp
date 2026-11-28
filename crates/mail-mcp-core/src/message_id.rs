//! Идентификатор письма для агента (`id` в ответах инструментов): подписанный и
//! непрозрачный.
//!
//! Внутри — папка, `UIDVALIDITY` и UID письма ([`MessageRef`]), но принимается только
//! идентификатор с верной подписью: агент не может перебирать UID и по времени ответа
//! (скачивание письма для проверки текста правилом) отличать скрытые письма от
//! несуществующих. Неподписанный или испорченный идентификатор отклоняется без обращения к
//! ящику — так же, как несуществующее письмо.
//!
//! `base64url(версия (1) || UIDVALIDITY (4) || UID (4) || папка (UTF-8) || HMAC-SHA256[..16])`
//!
//! Подпись — HMAC-SHA256 ключом профиля. Ключ живёт дольше процесса (агент передаёт `id`
//! между вызовами `mail-mcp call`, а это разные процессы): его хранит транспорт (в системном
//! хранилище) и передаёт в [`crate::server::ServerConfig::message_ids`].

use std::fmt;
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use mail_api::message::MessageRef;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const VERSION: u8 = 1;
const TAG_LEN: usize = 16;
/// Версия, `UIDVALIDITY` и UID.
const HEAD_LEN: usize = 9;

/// Подпись идентификаторов писем одним ключом.
#[derive(Clone)]
pub struct MessageIds {
    key: Arc<[u8; 32]>,
}

impl fmt::Debug for MessageIds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageIds(..)")
    }
}

impl Default for MessageIds {
    /// Ключ процесса ([`MessageIds::process`]).
    fn default() -> Self {
        Self::process()
    }
}

impl MessageIds {
    /// Подпись ключом `key` (32 случайных байта).
    pub fn new(key: [u8; 32]) -> Self {
        Self { key: Arc::new(key) }
    }

    /// Случайный ключ, один на процесс: идентификаторы действуют только до его завершения.
    /// Для случая, когда постоянный ключ недоступен.
    pub fn process() -> Self {
        static KEY: OnceLock<[u8; 32]> = OnceLock::new();
        Self::new(*KEY.get_or_init(|| {
            let mut key = [0u8; 32];
            rand::fill(&mut key[..]);
            key
        }))
    }

    fn tag(&self, body: &[u8]) -> [u8; 32] {
        // Ключ любой длины годится для HMAC: ошибки здесь не бывает.
        let mut mac = match <HmacSha256 as Mac>::new_from_slice(self.key.as_slice()) {
            Ok(mac) => mac,
            Err(_) => return [0u8; 32],
        };
        mac.update(b"mail-mcp message id");
        mac.update(body);
        mac.finalize().into_bytes().into()
    }

    /// Идентификатор письма для агента.
    pub fn encode(&self, message: &MessageRef) -> String {
        let mut body = Vec::with_capacity(HEAD_LEN + message.folder.len() + TAG_LEN);
        body.push(VERSION);
        body.extend_from_slice(&message.uid_validity.to_be_bytes());
        body.extend_from_slice(&message.uid.to_be_bytes());
        body.extend_from_slice(message.folder.as_bytes());
        let tag = self.tag(&body);
        body.extend_from_slice(&tag[..TAG_LEN]);
        URL_SAFE_NO_PAD.encode(body)
    }

    /// Письмо по идентификатору; `None` — подпись неверна, идентификатор испорчен или
    /// подписан другим ключом.
    pub fn decode(&self, id: &str) -> Option<MessageRef> {
        let bytes = URL_SAFE_NO_PAD.decode(id.trim()).ok()?;
        if bytes.len() <= HEAD_LEN + TAG_LEN {
            return None;
        }
        let (body, tag) = bytes.split_at(bytes.len() - TAG_LEN);
        let expected = self.tag(body);
        // Сравнение без раннего выхода.
        let diff = expected[..TAG_LEN]
            .iter()
            .zip(tag)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 || body.first() != Some(&VERSION) {
            return None;
        }
        let word = |range: std::ops::Range<usize>| -> Option<u32> {
            Some(u32::from_be_bytes(body.get(range)?.try_into().ok()?))
        };
        let folder = String::from_utf8(body.get(HEAD_LEN..)?.to_vec()).ok()?;
        Some(MessageRef {
            folder,
            uid_validity: word(1..5)?,
            uid: word(5..9)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(folder: &str, uid: u32) -> MessageRef {
        MessageRef {
            folder: folder.into(),
            uid_validity: 7,
            uid,
        }
    }

    #[test]
    fn round_trip_and_forgery() {
        let ids = MessageIds::new([1; 32]);
        for folder in ["INBOX", "Работа/Счета", "a:b"] {
            let id = ids.encode(&message(folder, 42));
            assert_eq!(ids.decode(&id), Some(message(folder, 42)));
        }
        let id = ids.encode(&message("INBOX", 42));
        // Другой ключ, любая порча, открытый формат прежних версий — не принимаются.
        assert_eq!(MessageIds::new([2; 32]).decode(&id), None);
        let bytes = URL_SAFE_NO_PAD.decode(&id).unwrap();
        for i in 0..bytes.len() {
            let mut broken = bytes.clone();
            broken[i] ^= 1;
            assert_eq!(ids.decode(&URL_SAFE_NO_PAD.encode(&broken)), None, "{i}");
        }
        assert_eq!(ids.decode(&message("INBOX", 42).encode()), None);
        assert_eq!(ids.decode(""), None);
        assert_eq!(ids.decode("garbage"), None);
        assert_eq!(format!("{ids:?}"), "MessageIds(..)");
        // Ключ процесса один на процесс.
        let process = MessageIds::process().encode(&message("INBOX", 1));
        assert!(MessageIds::default().decode(&process).is_some());
    }
}
