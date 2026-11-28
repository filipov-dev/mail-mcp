//! Случайные 32-байтные ключи профиля в системном хранилище (`mail_api::credentials`):
//! ключ кэша заголовков и ключ подписи идентификаторов писем. В хранилище — base64. Ключ
//! не попадает в логи и тексты ошибок.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{KeyInit, OsRng};
use mail_api::credentials::{CredentialStore, SecretKind};
use zeroize::Zeroizing;

/// 32 байта ключа.
pub type Key = Zeroizing<[u8; 32]>;

/// Новый случайный ключ (генератор ОС).
pub fn generate() -> Key {
    Zeroizing::new(XChaCha20Poly1305::generate_key(&mut OsRng).into())
}

fn to_text(key: &Key) -> Zeroizing<String> {
    Zeroizing::new(STANDARD.encode(key.as_slice()))
}

fn from_text(text: &str) -> Option<Key> {
    let bytes = Zeroizing::new(STANDARD.decode(text.trim()).ok()?);
    let key: [u8; 32] = bytes.as_slice().try_into().ok()?;
    Some(Zeroizing::new(key))
}

/// Ключ вида `kind` профиля; нет записи — `Ok(None)`. Запись, которая не разбирается как
/// ключ, — ошибка (значение в текст не попадает).
pub fn load(
    store: &dyn CredentialStore,
    profile: &str,
    kind: SecretKind,
) -> anyhow::Result<Option<Key>> {
    let Some(text) = store.get(profile, kind)? else {
        return Ok(None);
    };
    from_text(&text).map(Some).ok_or_else(|| {
        anyhow::anyhow!(
            "the {} of profile `{profile}` in the system keychain is damaged",
            kind.description()
        )
    })
}

/// Ключ профиля; нет или испорчен — создаётся новый. Второе значение — ключ новый.
pub fn load_or_create(
    store: &dyn CredentialStore,
    profile: &str,
    kind: SecretKind,
) -> anyhow::Result<(Key, bool)> {
    match load(store, profile, kind) {
        Ok(Some(key)) => return Ok((key, false)),
        Ok(None) => {}
        Err(err) => tracing::warn!("{err:#}; creating a new one"),
    }
    let key = generate();
    store.set(profile, kind, &to_text(&key))?;
    // Другой процесс мог записать свой ключ в то же время: берём тот, что в хранилище.
    Ok((load(store, profile, kind)?.unwrap_or(key), true))
}

#[cfg(test)]
mod tests {
    use mail_api::credentials::MemoryCredentialStore;

    use super::*;

    #[test]
    fn create_load_and_replace_damaged() {
        let store = MemoryCredentialStore::default();
        let kind = SecretKind::MessageIdKey;
        assert!(load(&store, "work", kind).unwrap().is_none());
        let (first, created) = load_or_create(&store, "work", kind).unwrap();
        assert!(created);
        let text = store.get("work", kind).unwrap().unwrap();
        assert_eq!(STANDARD.decode(text.as_str()).unwrap().len(), 32);
        let (again, created) = load_or_create(&store, "work", kind).unwrap();
        assert!(!created);
        assert_eq!(*again, *first);
        store.set("work", kind, "not a key").unwrap();
        let err = load(&store, "work", kind).unwrap_err().to_string();
        assert!(!err.contains("not a key"), "{err}");
        let (fresh, created) = load_or_create(&store, "work", kind).unwrap();
        assert!(created);
        assert_ne!(*fresh, *first);
        assert_ne!(*generate(), *generate());
    }
}
