//! PKCE (RFC 7636) с методом `S256` и случайные значения `state`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::MailError;

/// Пара `code_verifier` / `code_challenge`.
pub struct Pkce {
    verifier: Zeroizing<String>,
    challenge: String,
}

impl Pkce {
    /// Новый verifier из 32 случайных байт: 43 символа base64url без выравнивания.
    pub fn generate() -> Self {
        let verifier = random_token(32);
        let challenge = challenge_of(&verifier);
        Self {
            verifier,
            challenge,
        }
    }

    /// Пара для заданного verifier (RFC 7636, раздел 4.1: 43–128 символов
    /// `[A-Za-z0-9-._~]`).
    pub fn from_verifier(verifier: &str) -> Result<Self, MailError> {
        let valid_len = (43..=128).contains(&verifier.len());
        let valid_chars = verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
        if !valid_len || !valid_chars {
            return Err(MailError::Config(
                "invalid PKCE code verifier: expected 43-128 characters of [A-Za-z0-9-._~]".into(),
            ));
        }
        Ok(Self {
            verifier: Zeroizing::new(verifier.to_string()),
            challenge: challenge_of(verifier),
        })
    }

    /// `code_verifier` (секрет до обмена кода).
    pub fn verifier(&self) -> &str {
        &self.verifier
    }

    /// `code_challenge` = base64url(SHA-256(verifier)).
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Метод `code_challenge_method`.
    pub fn method(&self) -> &'static str {
        "S256"
    }
}

impl std::fmt::Debug for Pkce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkce")
            .field("challenge", &self.challenge)
            .finish_non_exhaustive()
    }
}

fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Случайная строка base64url из `bytes` случайных байт.
pub(super) fn random_token(bytes: usize) -> Zeroizing<String> {
    let mut buf = Zeroizing::new(vec![0u8; bytes]);
    rand::fill(&mut buf[..]);
    Zeroizing::new(URL_SAFE_NO_PAD.encode(&buf[..]))
}
