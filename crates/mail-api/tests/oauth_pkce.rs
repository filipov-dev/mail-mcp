//! PKCE и настройки провайдеров.

use mail_api::account::Provider;
use mail_api::oauth::{OAuthSettings, Pkce};

#[test]
fn rfc7636_vector() {
    // RFC 7636, приложение B.
    let pkce = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk").unwrap();
    assert_eq!(
        pkce.challenge(),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    assert_eq!(pkce.method(), "S256");
}

#[test]
fn generated_verifier_is_valid_and_random() {
    let a = Pkce::generate();
    let b = Pkce::generate();
    assert_eq!(a.verifier().len(), 43);
    assert!(
        a.verifier()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );
    assert_ne!(a.verifier(), b.verifier());
    let again = Pkce::from_verifier(a.verifier()).unwrap();
    assert_eq!(again.challenge(), a.challenge());
    assert!(!format!("{a:?}").contains(a.verifier()));
}

#[test]
fn invalid_verifiers() {
    for bad in ["short", &"a".repeat(129), &format!("{}+", "a".repeat(43))] {
        assert!(Pkce::from_verifier(bad).is_err(), "{bad}");
    }
    assert!(Pkce::from_verifier(&"a".repeat(128)).is_ok());
}

#[test]
fn provider_settings() {
    let gmail = OAuthSettings::for_provider(Provider::Gmail).unwrap();
    assert_eq!(
        gmail.authorize_url,
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    assert_eq!(gmail.token_url, "https://oauth2.googleapis.com/token");
    assert_eq!(gmail.scope, "https://mail.google.com/");
    assert!(
        gmail
            .authorize_params
            .contains(&("access_type".into(), "offline".into()))
    );
    assert!(
        gmail
            .authorize_params
            .contains(&("prompt".into(), "consent".into()))
    );

    let yandex = OAuthSettings::for_provider(Provider::Yandex).unwrap();
    assert_eq!(yandex.authorize_url, "https://oauth.yandex.ru/authorize");
    assert_eq!(yandex.token_url, "https://oauth.yandex.ru/token");
    assert_eq!(yandex.scope, "mail:imap_ro");

    assert!(OAuthSettings::for_provider(Provider::Icloud).is_none());
    assert!(OAuthSettings::for_provider(Provider::Custom).is_none());
    assert!(OAuthSettings::for_provider(Provider::Outlook).is_some());
    for provider in [
        Provider::Gmail,
        Provider::Yandex,
        Provider::Outlook,
        Provider::Icloud,
        Provider::Custom,
    ] {
        assert_eq!(
            provider.supports_oauth(),
            OAuthSettings::for_provider(provider).is_some()
        );
    }
}
