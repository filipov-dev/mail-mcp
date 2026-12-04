//! Криптография TLS: rustls с провайдером ring.
//!
//! reqwest собран с `rustls-no-provider` и берёт провайдер процесса
//! (`CryptoProvider::get_default`); без установленного провайдера он паникует при создании
//! клиента. Поэтому провайдер ставится явно перед первым TLS-клиентом — IMAP и OAuth.

/// Поставить ring провайдером rustls для процесса. Повторный вызов ничего не меняет: если
/// провайдер уже стоит, он остаётся.
pub fn install_crypto_provider() {
    // Ошибка значит, что провайдер процесса уже выбран, — это не сбой.
    // rustls 0.23.48 пометил ring устаревшим (нет постквантовых алгоритмов). Провайдер
    // остаётся прежним: aws-lc-rs не собирается статически под musl без cmake (Cargo.toml).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    #[test]
    fn provider_is_installed_once_and_kept() {
        super::install_crypto_provider();
        super::install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }
}
