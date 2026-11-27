//! Разбор синтетических писем (`tests/fixtures/*.eml` — выдуманные, не из настоящих ящиков).

use mail_api::message::{Address, HeaderFields};
use mail_api::parse::{
    TRUNCATION_MARK, extract_attachment, group_threads, parse_header_fields, parse_message,
    thread_key,
};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|err| panic!("{path}: {err}"))
}

fn header_block(raw: &[u8]) -> &[u8] {
    // Git может хранить фикстуры с LF вместо CRLF: ищем оба варианта пустой строки.
    let crlf = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4);
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|pos| pos + 2);
    let end = crlf.into_iter().chain(lf).min().unwrap_or(raw.len());
    assert!(end < raw.len(), "no header block end");
    &raw[..end]
}

#[test]
fn koi8r_subject_and_body() {
    let message = parse_message(&fixture("koi8r_plain.eml"), 10_000);
    assert_eq!(message.fields.subject.as_deref(), Some("Отчёт за квартал"));
    assert_eq!(
        message.fields.from,
        vec![Address {
            name: Some("Иван Петров".into()),
            address: "ivan@example.org".into()
        }]
    );
    assert_eq!(
        message.text,
        "Добрый день!\nОтчёт во вложении не нужен, всё в тексте."
    );
    assert!(!message.text_truncated);
    assert!(!message.html_only);
    assert!(message.attachments.is_empty());
    assert_eq!(
        message.fields.message_id.as_deref(),
        Some("koi8.1@example.org")
    );
    // Tue, 03 Nov 2026 10:15:00 +0300 = 07:15:00 UTC.
    assert_eq!(message.fields.date, Some(1_793_690_100));
}

#[test]
fn cp1251_quoted_printable() {
    let message = parse_message(&fixture("cp1251_qp.eml"), 10_000);
    assert_eq!(message.fields.subject.as_deref(), Some("Счёт оплачен"));
    assert_eq!(message.text, "Счёт № 42 оплачен.\nСпасибо!");
}

#[test]
fn alternative_prefers_plain_text() {
    let message = parse_message(&fixture("alternative.eml"), 10_000);
    assert_eq!(message.fields.subject.as_deref(), Some("Новости"));
    assert_eq!(message.text, "Текст письма для простого клиента.");
    assert!(!message.html_only);
    assert!(message.attachments.is_empty());
}

#[test]
fn html_only_message_is_converted() {
    let message = parse_message(&fixture("html_only.eml"), 10_000);
    assert!(message.html_only);
    let text = &message.text;
    assert!(text.contains("Акция"), "{text}");
    assert!(text.contains("Скидка 10% до пятницы."), "{text}");
    assert!(
        text.contains("Перейти в магазин <https://shop.example.com/sale>"),
        "{text}"
    );
    for hidden in ["steal", "color", "pixel", "track.example.com"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
}

#[test]
fn mixed_with_attachments() {
    let raw = fixture("mixed_attachment.eml");
    let message = parse_message(&raw, 10_000);
    assert_eq!(message.text, "См. вложения.");
    assert_eq!(message.attachments.len(), 2, "{:?}", message.attachments);

    let pdf = &message.attachments[0];
    assert_eq!(pdf.index, 0);
    assert_eq!(pdf.filename.as_deref(), Some("Договор.pdf"));
    assert_eq!(pdf.content_type, "application/pdf");
    assert!(!pdf.is_message);
    let content = b"%PDF-1.4\r\n%synthetic test file\r\n";
    let extracted = extract_attachment(&raw, 0).expect("attachment 0");
    assert_eq!(extracted.info, *pdf);
    // Генератор фикстур переводит строки в CRLF и внутри base64-содержимого: это не важно,
    // важно, что байты декодированы.
    assert!(
        extracted.bytes == content || extracted.bytes == b"%PDF-1.4\n%synthetic test file\n",
        "{:?}",
        String::from_utf8_lossy(&extracted.bytes)
    );
    assert_eq!(pdf.size, extracted.bytes.len() as u64);

    let logo = &message.attachments[1];
    assert_eq!(logo.filename.as_deref(), Some("logo.png"));
    assert_eq!(logo.content_type, "image/png");
    let logo_bytes = extract_attachment(&raw, 1).expect("attachment 1").bytes;
    assert!(logo_bytes.starts_with(b"\x89PNG"));

    assert!(extract_attachment(&raw, 2).is_none());
}

#[test]
fn forwarded_message_is_one_attachment() {
    let raw = fixture("forwarded.eml");
    let message = parse_message(&raw, 10_000);
    assert_eq!(message.text, "Посмотри письмо ниже.");
    assert_eq!(message.attachments.len(), 1, "{:?}", message.attachments);
    let forwarded = &message.attachments[0];
    assert!(forwarded.is_message);
    assert_eq!(forwarded.content_type, "message/rfc822");

    let inner = extract_attachment(&raw, 0).expect("forwarded");
    let inner = parse_message(&inner.bytes, 10_000);
    assert_eq!(inner.fields.subject.as_deref(), Some("Question"));
    assert_eq!(
        inner.fields.message_id.as_deref(),
        Some("orig.1@example.org")
    );
    assert_eq!(inner.text, "Когда будет готово?");
    // Поля внешнего письма не смешиваются с вложенным.
    assert_eq!(
        message.fields.message_id.as_deref(),
        Some("fwd.1@example.com")
    );
}

fn check_header_fields(fields: &HeaderFields) {
    assert_eq!(fields.subject.as_deref(), Some("Привет, мир"));
    assert_eq!(
        fields.from,
        vec![Address {
            name: Some("Sender, Jr.".into()),
            address: "sender@example.com".into()
        }]
    );
    let to: Vec<&str> = fields.to.iter().map(|a| a.address.as_str()).collect();
    assert_eq!(
        to,
        ["alice@example.net", "bob@example.net", "carol@example.net"]
    );
    assert!(fields.cc.is_empty());
    assert_eq!(
        fields.delivered_to,
        ["user@example.net", "alias@example.net", "alias@example.net"]
    );
    assert_eq!(fields.message_id.as_deref(), Some("msg.3@example.com"));
    assert_eq!(fields.in_reply_to, ["msg.2@example.com"]);
    assert_eq!(
        fields.references,
        ["msg.1@example.com", "msg.2@example.com"]
    );
    // Thu, 05 Nov 2026 12:00:00 +0100 = 11:00:00 UTC.
    assert_eq!(fields.date, Some(1_793_876_400));
    assert_eq!(
        fields.authentication_results,
        [
            "mx.google.com; dkim=pass header.i=@example.com header.s=sel1 header.b=AbCd; \
             spf=pass (google.com: domain of bounce@example.com designates 192.0.2.1 as \
             permitted sender) smtp.mailfrom=bounce@example.com; dmarc=pass (p=REJECT \
             sp=REJECT dis=NONE) header.from=example.com",
            "relay.example.org; spf=none",
        ]
    );
}

#[test]
fn header_fields_from_whole_message_and_header_block() {
    let raw = fixture("headers.eml");
    check_header_fields(&parse_header_fields(&raw));
    check_header_fields(&parse_header_fields(header_block(&raw)));
    check_header_fields(&parse_message(&raw, 100).fields);
}

#[test]
fn header_block_without_blank_line() {
    let fields = parse_header_fields(b"Subject: hi\r\nMessage-ID: <a@b>\r\n");
    assert_eq!(fields.subject.as_deref(), Some("hi"));
    assert_eq!(fields.message_id.as_deref(), Some("a@b"));
}

#[test]
fn multibyte_charset_subject() {
    // «日本» в iso-2022-jp (нужна функция `full_encoding` у mail-parser).
    let fields = parse_header_fields(b"Subject: =?iso-2022-jp?B?GyRCRnxLXBsoQg==?=\r\n\r\n");
    assert_eq!(fields.subject.as_deref(), Some("日本"));
}

#[test]
fn text_is_truncated_by_chars() {
    let raw = "Subject: long\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nабвгдеёжзи\r\n";
    let message = parse_message(raw.as_bytes(), 4);
    assert!(message.text_truncated);
    assert_eq!(message.text, format!("абвг{TRUNCATION_MARK}"));

    let message = parse_message(raw.as_bytes(), 10);
    assert!(!message.text_truncated);
    assert_eq!(message.text, "абвгдеёжзи");

    let html = "Content-Type: text/html; charset=utf-8\r\n\r\n<p>абвгдеёжзи</p>";
    let message = parse_message(html.as_bytes(), 3);
    assert!(message.text_truncated && message.html_only);
    assert_eq!(message.text, format!("абв{TRUNCATION_MARK}"));
}

#[test]
fn threads() {
    let root = parse_header_fields(b"Message-ID: <r@x>\r\n\r\n");
    let reply = parse_header_fields(b"Message-ID: <a@x>\r\nIn-Reply-To: <r@x>\r\n\r\n");
    let reply2 = parse_header_fields(
        b"Message-ID: <b@x>\r\nIn-Reply-To: <a@x>\r\nReferences: <r@x> <a@x>\r\n\r\n",
    );
    // Ответ без References на письмо из середины: ключ другой, но группа общая.
    let late = parse_header_fields(b"Message-ID: <c@x>\r\nIn-Reply-To: <b@x>\r\n\r\n");
    let other = parse_header_fields(b"Message-ID: <z@y>\r\n\r\n");
    let empty = parse_header_fields(b"Subject: none\r\n\r\n");

    assert_eq!(thread_key(&root).as_deref(), Some("r@x"));
    assert_eq!(thread_key(&reply).as_deref(), Some("r@x"));
    assert_eq!(thread_key(&reply2).as_deref(), Some("r@x"));
    assert_eq!(thread_key(&late).as_deref(), Some("b@x"));
    assert_eq!(thread_key(&empty), None);

    let all = [&late, &other, &root, &reply2, &empty, &reply];
    assert_eq!(
        group_threads(all.iter().copied()),
        vec![vec![0, 2, 3, 5], vec![1], vec![4]]
    );
}

#[test]
fn broken_messages_do_not_panic() {
    let samples: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\r\n\r\n".to_vec(),
        b"garbage without headers".to_vec(),
        vec![0xff; 1024],
        b"Content-Type: multipart/mixed; boundary=\"x\"\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\ncut".to_vec(),
        b"Content-Type: multipart/mixed\r\n\r\nno boundary".to_vec(),
        b"Content-Type: text/plain; charset=unknown-cs\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64***".to_vec(),
        b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=ZZ=\r\n=".to_vec(),
        b"From: <<<@@@>>>\r\nTo: ,,,;;;:\r\nDate: not a date\r\nReferences: <<>>\r\nSubject: =?bad?X?zz?=\r\n\r\n".to_vec(),
        b"Content-Type: message/rfc822\r\n\r\n".to_vec(),
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n"
            .bytes()
            .chain(b"--b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n".repeat(200))
            .collect(),
    ];
    for raw in &samples {
        let _ = parse_header_fields(raw);
        let message = parse_message(raw, 50);
        for index in 0..message.attachments.len() + 2 {
            let _ = extract_attachment(raw, index);
        }
    }
    // Битые байты: заголовки — не UTF-8.
    let fields = parse_header_fields(b"Authentication-Results: mx\xff; dkim=pass\r\n\r\n");
    assert_eq!(fields.authentication_results.len(), 1);
}

#[test]
fn truncation_on_whitespace_boundary_is_reported() {
    let raw = b"From: a@example.com\r\nSubject: t\r\nContent-Type: text/plain\r\n\r\nReply from Alice\r\n";
    let parsed = mail_api::parse::parse_message(raw, 5);
    assert!(parsed.text_truncated);
    assert!(parsed.text.starts_with("Reply"));
    assert!(parsed.text.ends_with(mail_api::parse::TRUNCATION_MARK));

    // Хвостовые пробелы после текста, уместившегося ровно в лимит, — не обрезка.
    let raw =
        b"From: a@example.com\r\nSubject: t\r\nContent-Type: text/plain\r\n\r\nReply   \r\n\r\n";
    let parsed = mail_api::parse::parse_message(raw, 5);
    assert!(!parsed.text_truncated);
    assert_eq!(parsed.text, "Reply");
}
