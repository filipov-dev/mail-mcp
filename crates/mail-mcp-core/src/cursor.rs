//! Непрозрачный курсор постраничного поиска.
//!
//! В курсоре — `UIDVALIDITY` папки, UID, с которого продолжать, и отпечаток условий поиска.
//! UID может принадлежать скрытому письму (после предела просмотра), поэтому агент не должен
//! ни прочитать его, ни подделать курсор с другим UID и по ответам сосчитать скрытые письма.
//! Курсор зашифрован и подписан ключом, случайным для процесса:
//!
//! `nonce (12) || payload XOR HMAC(key, "enc" || nonce)[..16] || HMAC(key, "mac" || nonce || ct)[..16]`
//!
//! Подделанный или испорченный курсор (и курсор от прошлого запуска сервера) не принимается.

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const NONCE_LEN: usize = 12;
const PAYLOAD_LEN: usize = 16;
const TAG_LEN: usize = 16;

/// Позиция постраничной выдачи: следующая страница — письма с UID меньше `uid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub uid_validity: u32,
    pub uid: u32,
    /// Отпечаток условий поиска.
    pub query: u64,
}

fn key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        rand::fill(&mut key[..]);
        key
    })
}

fn mac(parts: &[&[u8]]) -> [u8; 32] {
    // Ключ любой длины годится для HMAC: ошибки здесь не бывает.
    let mut mac = match HmacSha256::new_from_slice(key()) {
        Ok(mac) => mac,
        Err(_) => return [0u8; 32],
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

impl Cursor {
    pub fn encode(&self) -> String {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[..4].copy_from_slice(&self.uid_validity.to_be_bytes());
        payload[4..8].copy_from_slice(&self.uid.to_be_bytes());
        payload[8..].copy_from_slice(&self.query.to_be_bytes());
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce[..]);
        let stream = mac(&[b"enc", &nonce]);
        for (byte, k) in payload.iter_mut().zip(stream) {
            *byte ^= k;
        }
        let tag = mac(&[b"mac", &nonce, &payload]);
        let mut out = Vec::with_capacity(NONCE_LEN + PAYLOAD_LEN + TAG_LEN);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&tag[..TAG_LEN]);
        URL_SAFE_NO_PAD.encode(out)
    }

    /// `None` — курсор испорчен, подделан или выдан другим процессом.
    pub fn decode(text: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(text.trim()).ok()?;
        if bytes.len() != NONCE_LEN + PAYLOAD_LEN + TAG_LEN {
            return None;
        }
        let (nonce, rest) = bytes.split_at(NONCE_LEN);
        let (cipher, tag) = rest.split_at(PAYLOAD_LEN);
        let expected = mac(&[b"mac", nonce, cipher]);
        // Сравнение без раннего выхода.
        let diff = expected[..TAG_LEN]
            .iter()
            .zip(tag)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return None;
        }
        let stream = mac(&[b"enc", nonce]);
        let mut payload = [0u8; PAYLOAD_LEN];
        for ((out, c), k) in payload.iter_mut().zip(cipher).zip(stream) {
            *out = c ^ k;
        }
        let word = |range: std::ops::Range<usize>| -> Option<[u8; 4]> {
            payload.get(range)?.try_into().ok()
        };
        Some(Self {
            uid_validity: u32::from_be_bytes(word(0..4)?),
            uid: u32::from_be_bytes(word(4..8)?),
            query: u64::from_be_bytes(payload.get(8..16)?.try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let cursor = Cursor {
            uid_validity: 7,
            uid: 42,
            query: 0xdead_beef,
        };
        let text = cursor.encode();
        assert_eq!(Cursor::decode(&text), Some(cursor));
        // Два кодирования одного курсора различаются (случайный nonce).
        assert_ne!(text, cursor.encode());

        let mut bytes = URL_SAFE_NO_PAD.decode(&text).unwrap();
        for i in 0..bytes.len() {
            bytes[i] ^= 1;
            assert_eq!(Cursor::decode(&URL_SAFE_NO_PAD.encode(&bytes)), None, "{i}");
            bytes[i] ^= 1;
        }
        assert_eq!(Cursor::decode("garbage"), None);
        assert_eq!(Cursor::decode(""), None);
    }
}
