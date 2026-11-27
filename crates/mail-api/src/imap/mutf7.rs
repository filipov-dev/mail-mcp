//! Modified UTF-7 для имён папок IMAP (RFC 3501, раздел 5.1.3).
//!
//! Печатные символы ASCII идут как есть (`&` — как `&-`), остальное — UTF-16BE в base64 с
//! алфавитом, где `,` вместо `/`, без выравнивания `=`, между `&` и `-`.

use base64::Engine as _;
use base64::alphabet::IMAP_MUTF7;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const ENGINE: GeneralPurpose = GeneralPurpose::new(
    &IMAP_MUTF7,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

fn is_direct(c: char) -> bool {
    matches!(c, '\u{20}'..='\u{7e}')
}

/// Имя папки в modified UTF-7 для команд IMAP.
pub fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|unit| unit.to_be_bytes()).collect();
        out.push('&');
        out.push_str(&ENGINE.encode(bytes));
        out.push('-');
        pending.clear();
    };
    for c in name.chars() {
        if is_direct(c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut units = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut units));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Имя папки из modified UTF-7; `None`, если строка закодирована неверно (тогда имя
/// показывается как пришло от сервера).
pub fn decode(wire: &str) -> Option<String> {
    let mut out = String::with_capacity(wire.len());
    let mut rest = wire;
    while let Some(c) = rest.chars().next() {
        if c != '&' {
            if !is_direct(c) {
                return None;
            }
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let end = rest.find('-')?;
        let encoded = &rest[1..end];
        rest = &rest[end + 1..];
        if encoded.is_empty() {
            out.push('&');
            continue;
        }
        let bytes = ENGINE.decode(encoded).ok()?;
        let (pairs, odd) = bytes.as_chunks::<2>();
        if !odd.is_empty() {
            return None;
        }
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
        let text = String::from_utf16(&units).ok()?;
        // Печатный ASCII внутри base64 — неканоничная запись.
        if text.chars().any(is_direct) {
            return None;
        }
        out.push_str(&text);
    }
    Some(out)
}

/// Имя от сервера для показа: декодированное или, если декодировать нельзя, как есть.
pub fn decode_or_raw(wire: &str) -> String {
    decode(wire).unwrap_or_else(|| wire.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_and_ampersand() {
        assert_eq!(encode("INBOX"), "INBOX");
        assert_eq!(encode("Tom & Jerry"), "Tom &- Jerry");
        assert_eq!(decode("Tom &- Jerry").as_deref(), Some("Tom & Jerry"));
        assert_eq!(encode("&"), "&-");
        assert_eq!(decode("&-&-").as_deref(), Some("&&"));
    }

    #[test]
    fn cyrillic() {
        assert_eq!(encode("Работа"), "&BCAEMAQxBD4EQgQw-");
        assert_eq!(decode("&BCAEMAQxBD4EQgQw-").as_deref(), Some("Работа"));
        assert_eq!(encode("Отправленные"), "&BB4EQgQ,BEAEMAQyBDsENQQ9BD0ESwQ1-");
        assert_eq!(
            decode("&BB4EQgQ,BEAEMAQyBDsENQQ9BD0ESwQ1-").as_deref(),
            Some("Отправленные")
        );
        assert_eq!(
            decode("INBOX/&BCAEMAQxBD4EQgQw-/2024").as_deref(),
            Some("INBOX/Работа/2024")
        );
    }

    #[test]
    fn rfc_example_and_round_trip() {
        // Пример из RFC 3501: "~peter/mail/台北/日本語".
        assert_eq!(
            decode("~peter/mail/&U,BTFw-/&ZeVnLIqe-").as_deref(),
            Some("~peter/mail/台北/日本語")
        );
        for name in [
            "Входящие & Co",
            "a&b/Ц",
            "😀 emoji",
            "[Gmail]/Вся почта",
            "",
        ] {
            assert_eq!(decode(&encode(name)).as_deref(), Some(name), "{name}");
        }
    }

    #[test]
    fn invalid() {
        assert_eq!(decode("&BCAE"), None, "no terminating dash");
        assert_eq!(decode("&BC-"), None, "odd byte count");
        assert_eq!(decode("Работа"), None, "raw 8-bit");
        assert_eq!(decode("&AGEAYgBj-"), None, "ASCII inside base64");
        assert_eq!(decode_or_raw("Работа"), "Работа");
    }
}
