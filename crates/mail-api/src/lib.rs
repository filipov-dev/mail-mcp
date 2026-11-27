//! Клиент почты mail-mcp: IMAP поверх TLS, вход по паролю приложения и через OAuth (XOAUTH2),
//! разбор писем (MIME, кодировки, текст из HTML) и учётные данные в системном хранилище.
//!
//! Контракт с ядром (`mail-mcp-core`) — типы [`message`], трейт [`store::MailStore`] и
//! трейт [`auth::ImapAuth`]. Клиент только читает почту: письма не помечаются прочитанными,
//! не перемещаются и не удаляются.

pub mod account;
pub mod auth;
pub mod authres;
pub mod credentials;
pub mod error;
pub mod imap;
pub mod message;
pub mod oauth;
pub mod parse;
pub mod store;
pub mod tls;

pub use error::MailError;
