//! TUI `mail-mcp ui`: единственное место, где меняются настройки mail-mcp.
//!
//! Экраны: профили (слева), справа вкладки Mailbox (ящик и учётные данные), Rules (режим и
//! правила выдачи писем, предпросмотр по черновику правил), Journal (журнал выдачи), Clients (регистрации в MCP-клиентах).
//!
//! Устроен как TUI `mcp_kit::tui` (тот же вид и клавиши), но со своим циклом: адаптер
//! mcp-kit знает только права профиля, ключ и инструменты, а здесь нужны ящик, политика и
//! журнал. Общие части mcp-kit используются напрямую: одобрение (через `approved`) и поиск
//! регистраций (`mcp_kit::registrations`).
//!
//! Состояние и клавиши — в [`app`], отрисовка — в [`view`], сервисная часть — за трейтом
//! [`backend::Backend`], поэтому тесты не трогают терминал, хранилище, Touch ID и сеть.

mod app;
mod backend;
mod input;
mod journal;
mod mailbox;
mod preview;
mod rules;
mod view;

use std::io::{self, IsTerminal};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::bail;
use mail_api::account::AccountConfig;
use mail_api::credentials::{CredentialStore, KeyringCredentialStore, validate_profile_name};
use mail_api::oauth::{DEFAULT_LOGIN_TIMEOUT, OAuthLogin, OAuthSettings};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

use app::{App, Command, Prompt, busy_message, saved_message};
use backend::{Backend, SystemBackend};

/// Запускает TUI. `profile` — профиль, который выбрать при старте (если его нет — он
/// появится в списке как новый). Нужен терминал: без него — ошибка.
pub async fn run(profile: Option<String>) -> anyhow::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("`{} ui` needs an interactive terminal", backend::BIN);
    }
    if let Some(name) = &profile {
        validate_profile_name(name)?;
    }
    let backend = SystemBackend::open()?;
    let mut app = App::new();
    reload(&backend, &mut app, profile.as_deref()).await;
    let mut terminal = ratatui::init();
    let result = event_loop(&backend, &mut app, &mut terminal).await;
    ratatui::restore();
    result
}

async fn event_loop(
    backend: &SystemBackend,
    app: &mut App,
    terminal: &mut ratatui::DefaultTerminal,
) -> anyhow::Result<()> {
    loop {
        terminal.draw(|frame| view::draw(frame, app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let command = app.handle_key(key);
        match command {
            Command::Quit => return Ok(()),
            Command::None => {}
            Command::SignIn { profile, account } => {
                sign_in(app, terminal, &profile, &account).await?;
            }
            command => {
                // Долгие вызовы (сеть, Touch ID): сначала показать, что идёт работа.
                app.set_status(busy_message(&command));
                terminal.draw(|frame| view::draw(frame, app))?;
                execute(backend, app, command).await;
            }
        }
    }
}

/// Перечитывает профили и регистрации, затем выбранный профиль.
async fn reload<B: Backend>(backend: &B, app: &mut App, prefer: Option<&str>) {
    app.registrations = backend.registrations();
    if let Some(name) = app.set_profiles(backend.profile_names(), prefer) {
        load_profile(backend, app, &name);
    }
}

fn load_profile<B: Backend>(backend: &B, app: &mut App, name: &str) {
    app.set_detail(name, backend.load(name));
    let filter = app
        .detail
        .as_ref()
        .map(|d| d.journal.filter())
        .unwrap_or_default();
    app.set_journal(name, backend.journal(name, &filter));
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Выполняет команду (кроме входа через браузер: ему нужен терминал). Отдельно от цикла
/// событий, чтобы проверять тестами.
async fn execute<B: Backend>(backend: &B, app: &mut App, command: Command) {
    match command {
        Command::None | Command::Quit => {}
        Command::SignIn { .. } => app.set_status("browser sign-in needs the terminal"),
        Command::Reload => {
            reload(backend, app, None).await;
            app.set_status("reloaded");
        }
        Command::LoadProfile(name) => load_profile(backend, app, &name),
        Command::DeleteProfile(name) => match backend.delete_profile(&name) {
            Ok(()) => {
                if let Some(next) = app.profile_deleted(&name) {
                    load_profile(backend, app, &next);
                }
                app.set_status(format!("profile `{name}` deleted"));
            }
            Err(err) => app.set_status(format!("not deleted: {err}")),
        },
        Command::SaveMailbox { profile, data } => match backend.save_mailbox(&profile, &data) {
            Ok(saved) => {
                app.mailbox_saved(&profile, data);
                app.set_status(saved_message("mailbox", saved));
            }
            Err(err) => app.set_status(format!("not saved: {err}")),
        },
        Command::SetSecret {
            profile,
            kind,
            value,
        } => {
            let result = backend.set_secret(&profile, kind, &value);
            // Значение больше не нужно: освобождается (и затирается) сразу.
            drop(value);
            match result {
                Ok(()) => {
                    app.secret_saved(&profile, kind);
                    app.set_status(format!(
                        "{} saved to the system keychain",
                        kind.description()
                    ));
                }
                Err(err) => app.set_status(format!("not saved: {err}")),
            }
        }
        Command::RemoveCredentials(profile) => match backend.remove_credentials(&profile) {
            Ok(()) => {
                app.credentials_removed(&profile);
                app.set_status("credentials removed from the system keychain");
            }
            Err(err) => app.set_status(format!("not removed: {err}")),
        },
        Command::CheckConnection { profile, account } => {
            let result = backend.check_connection(&profile, &account).await;
            app.set_status(match &result {
                Ok(check) => check.summary.clone(),
                Err(err) => format!("connection failed: {err}"),
            });
            app.set_check(&profile, result.map(|c| (c.summary, c.folders)));
        }
        Command::SavePolicy { profile, policy } => match backend.save_policy(&profile, &policy) {
            Ok(saved) => {
                app.policy_saved(&profile);
                app.set_status(saved_message("rules", saved));
            }
            // Отказ владельца или ошибка хранилища: действует прежняя политика.
            Err(err) => app.set_status(format!("not saved, the previous rules apply: {err}")),
        },
        Command::LoadJournal { profile, filter } => {
            app.set_journal(&profile, backend.journal(&profile, &filter));
            app.set_status("journal loaded");
        }
        Command::SaveRetention { profile, days } => match backend.save_retention(&profile, days) {
            Ok(()) => {
                app.retention_saved(&profile, days);
                app.set_status(format!("the journal keeps {days} days"));
            }
            Err(err) => app.set_status(format!("not saved: {err}")),
        },
        Command::Preview {
            profile,
            account,
            folder,
        } => {
            // Только заголовки, тексты не скачиваются; журнал выдачи не пишется: это экран
            // владельца, агенту ничего не выдаётся.
            let result = backend
                .preview(&profile, &account, &folder, preview::PREVIEW_LIMIT)
                .await;
            app.set_status(match &result {
                Ok(data) => format!(
                    "{} latest message(s) of `{}`",
                    data.messages.len(),
                    data.folder
                ),
                Err(err) => format!("preview failed: {err}"),
            });
            app.set_preview(&profile, &folder, result);
        }
        Command::SaveDirs { profile, dirs } => match backend.save_dirs(&profile, &dirs) {
            Ok((saved, prompted)) => {
                app.dirs_saved(&profile, saved);
                app.set_status(if prompted {
                    "directories saved and approved"
                } else {
                    "directories saved"
                });
            }
            // Отказ владельца: прежние каталоги и одобрение не меняются.
            Err(err) => app.set_status(format!("not saved: {err}")),
        },
        Command::PruneJournal { profile, days } => {
            let before = now() - i64::from(days) * 86_400;
            let message = match backend.prune_journal(&profile, before) {
                Ok(count) => format!("{count} journal entries deleted"),
                Err(err) => format!("not pruned: {err}"),
            };
            let filter = app
                .detail
                .as_ref()
                .map(|d| d.journal.filter())
                .unwrap_or_default();
            app.set_journal(&profile, backend.journal(&profile, &filter));
            app.set_status(message);
        }
    }
}

/// Вход через OAuth: приёмник на 127.0.0.1, браузер, ожидание возврата (Esc — отмена) и
/// запись refresh-токена в системное хранилище. Токены на экран не выводятся.
async fn sign_in(
    app: &mut App,
    terminal: &mut ratatui::DefaultTerminal,
    profile: &str,
    account: &AccountConfig,
) -> anyhow::Result<()> {
    // Вход — только с одобренными настройками: от OAuth-клиента и логина зависит, кому
    // достанется токен.
    let account = &match backend::approved_account(profile, account) {
        Ok(account) => account,
        Err(err) => {
            app.set_status(format!("sign-in not started: {err}"));
            return Ok(());
        }
    };
    let Some(settings) = OAuthSettings::for_provider(account.provider) else {
        app.set_status("OAuth sign-in is not available for this provider");
        return Ok(());
    };
    let client_id = account.oauth_client_id.as_deref().unwrap_or_default();
    // Яндекс сверяет Redirect URI вместе с портом: приёмник на постоянном порту
    // (`mailbox::YANDEX_REDIRECT_PORT`); Gmail — на случайном.
    let port = mailbox::oauth_redirect_port(account.provider);
    let login = match OAuthLogin::start_on_port(settings, client_id, port).await {
        Ok(login) => login.with_login_hint(&account.username),
        Err(err) if port != 0 && matches!(err, mail_api::MailError::Connection(_)) => {
            app.set_status(format!(
                "sign-in failed: port {port} is busy ({err}); the Redirect URI of the Yandex \
                 app is {}, so close the program that uses the port and try again",
                mailbox::YANDEX_REDIRECT_URI
            ));
            return Ok(());
        }
        Err(err) => {
            app.set_status(format!("sign-in failed: {err}"));
            return Ok(());
        }
    };
    let url = login.authorization_url();
    let opened = open_browser(&url).is_ok();
    app.prompt = Some(Prompt::OAuth {
        url,
        redirect_uri: login.redirect_uri(),
        opened,
    });
    app.set_status("waiting for the browser…");
    let store: Arc<dyn CredentialStore> = Arc::new(KeyringCredentialStore);
    let finish = login.finish_and_store(store, profile, DEFAULT_LOGIN_TIMEOUT);
    tokio::pin!(finish);
    let outcome = loop {
        terminal.draw(|frame| view::draw(frame, app))?;
        tokio::select! {
            result = &mut finish => break Some(result),
            () = tokio::time::sleep(Duration::from_millis(200)) => {
                if cancel_requested()? {
                    break None;
                }
            }
        }
    };
    app.prompt = None;
    match outcome {
        None => app.set_status("sign-in cancelled"),
        Some(Ok(_tokens)) => {
            app.secret_saved(
                profile,
                mail_api::credentials::SecretKind::OAuthRefreshToken,
            );
            app.set_status("signed in: the refresh token is stored in the system keychain");
        }
        Some(Err(err)) => app.set_status(format!("sign-in failed: {err}")),
    }
    Ok(())
}

/// Нажал ли пользователь Esc (или Ctrl+C), пока идёт вход. Остальные клавиши — мимо.
fn cancel_requested() -> io::Result<bool> {
    while event::poll(Duration::ZERO)? {
        if let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
            && (key.code == KeyCode::Esc
                || (key.code == KeyCode::Char('c')
                    && key.modifiers.contains(KeyModifiers::CONTROL)))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Открывает адрес в браузере по умолчанию. Ошибка — адрес остаётся на экране.
fn open_browser(url: &str) -> io::Result<()> {
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        // `cmd /c start` портит адреса с `&`; обработчик URL из url.dll — нет.
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    let mut child = command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Дождаться в фоне, чтобы не оставить зомби-процесс (xdg-open может ждать браузер).
    std::thread::spawn(move || child.wait());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use mail_api::credentials::SecretKind;
    use mail_mcp_core::journal::{JournalEntry, JournalFilter};
    use mail_mcp_core::policy::Policy;
    use mcp_kit::registrations::Found;

    use super::app::tests::{account, data};
    use super::app::{Focus, Tab};
    use super::backend::{CheckResult, ProfileData};
    use super::input::SecretText;
    use super::preview::PreviewData;
    use super::*;
    use crate::approved::Saved;
    use crate::profiles::Profile;

    /// Поддельный сервис: профили в памяти, журнал вызовов, без хранилища и сети.
    #[derive(Default)]
    struct Fake {
        names: RefCell<Vec<String>>,
        calls: RefCell<Vec<String>>,
        refuse_policy: bool,
    }

    impl Fake {
        fn call(&self, call: impl Into<String>) {
            self.calls.borrow_mut().push(call.into());
        }
    }

    impl Backend for Fake {
        fn profile_names(&self) -> Result<Vec<String>, String> {
            Ok(self.names.borrow().clone())
        }
        fn load(&self, profile: &str) -> ProfileData {
            self.call(format!("load {profile}"));
            let saved = self.names.borrow().iter().any(|n| n == profile);
            data(saved.then(account))
        }
        fn save_mailbox(&self, profile: &str, _: &Profile) -> Result<Saved, String> {
            self.call(format!("save_mailbox {profile}"));
            self.names.borrow_mut().push(profile.into());
            Ok(Saved::AfterPrompt)
        }
        fn set_secret(
            &self,
            profile: &str,
            kind: SecretKind,
            _: &SecretText,
        ) -> Result<(), String> {
            self.call(format!("set_secret {profile} {kind:?}"));
            Ok(())
        }
        fn remove_credentials(&self, profile: &str) -> Result<(), String> {
            self.call(format!("remove_credentials {profile}"));
            Ok(())
        }
        fn delete_profile(&self, profile: &str) -> Result<(), String> {
            self.call(format!("delete {profile}"));
            self.names.borrow_mut().retain(|n| n != profile);
            Ok(())
        }
        fn save_policy(&self, profile: &str, _: &Policy) -> Result<Saved, String> {
            self.call(format!("save_policy {profile}"));
            if self.refuse_policy {
                Err("the owner did not approve".into())
            } else {
                Ok(Saved::WithoutPrompt)
            }
        }
        fn journal(&self, profile: &str, _: &JournalFilter) -> Result<Vec<JournalEntry>, String> {
            self.call(format!("journal {profile}"));
            Ok(Vec::new())
        }
        fn prune_journal(&self, profile: &str, _: i64) -> Result<usize, String> {
            self.call(format!("prune {profile}"));
            Ok(3)
        }
        fn save_dirs(
            &self,
            profile: &str,
            dirs: &[std::path::PathBuf],
        ) -> Result<(Vec<std::path::PathBuf>, bool), String> {
            self.call(format!("save_dirs {profile} {}", dirs.len()));
            if self.refuse_policy {
                return Err("the owner did not approve".into());
            }
            Ok((dirs.to_vec(), true))
        }
        fn save_retention(&self, profile: &str, days: u32) -> Result<(), String> {
            self.call(format!("retention {profile} {days}"));
            Ok(())
        }
        fn registrations(&self) -> Found {
            Found::default()
        }
        async fn check_connection(
            &self,
            profile: &str,
            _: &AccountConfig,
        ) -> Result<CheckResult, String> {
            self.call(format!("check {profile}"));
            Ok(CheckResult {
                summary: "signed in".into(),
                folders: vec!["INBOX".into()],
            })
        }
        async fn preview(
            &self,
            profile: &str,
            _: &AccountConfig,
            folder: &str,
            limit: usize,
        ) -> Result<PreviewData, String> {
            self.call(format!("preview {profile} {folder} {limit}"));
            Ok(super::preview::tests::data())
        }
    }

    #[tokio::test]
    async fn create_save_and_delete_profile() {
        let fake = Fake::default();
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        assert!(app.detail.is_none());
        let command = {
            app.prompt = None;
            app.handle_key(event::KeyEvent::from(KeyCode::Char('n')));
            for c in "work".chars() {
                app.handle_key(event::KeyEvent::from(KeyCode::Char(c)));
            }
            app.handle_key(event::KeyEvent::from(KeyCode::Enter))
        };
        execute(&fake, &mut app, command).await;
        assert!(app.detail.as_ref().is_some_and(|d| d.file.is_none()));
        let detail = app.detail.as_mut().unwrap();
        detail
            .mailbox
            .set_text(mailbox::Row::Username, "user@example.com");
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('s')));
        execute(&fake, &mut app, command).await;
        assert_eq!(app.status, "mailbox saved and approved");
        assert!(app.profiles[0].saved);
        app.focus = Focus::Profiles;
        app.handle_key(event::KeyEvent::from(KeyCode::Char('D')));
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('y')));
        execute(&fake, &mut app, command).await;
        assert!(app.profiles.is_empty());
        assert_eq!(
            *fake.calls.borrow(),
            [
                "load work",
                "journal work",
                "save_mailbox work",
                "delete work"
            ]
        );
    }

    #[tokio::test]
    async fn refused_policy_keeps_the_draft() {
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            refuse_policy: true,
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.tab = Tab::Rules;
        app.focus = Focus::Details;
        app.handle_key(event::KeyEvent::from(KeyCode::Enter));
        app.handle_key(event::KeyEvent::from(KeyCode::Char('y')));
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('s')));
        execute(&fake, &mut app, command).await;
        assert!(app.status.contains("did not approve"), "{}", app.status);
        assert!(app.is_dirty());
    }

    #[tokio::test]
    async fn check_connection_loads_folders_and_prune_reloads_journal() {
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.focus = Focus::Details;
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('c')));
        execute(&fake, &mut app, command).await;
        assert_eq!(
            app.detail.as_ref().and_then(|d| d.folders.clone()),
            Some(vec!["INBOX".to_owned()])
        );
        app.tab = Tab::Journal;
        app.handle_key(event::KeyEvent::from(KeyCode::Char('p')));
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('y')));
        execute(&fake, &mut app, command).await;
        assert_eq!(app.status, "3 journal entries deleted");
        assert!(fake.calls.borrow().iter().any(|c| c == "check work"));
    }

    #[tokio::test]
    async fn preview_follows_the_unsaved_draft() {
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.tab = Tab::Rules;
        app.focus = Focus::Details;
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('v')));
        execute(&fake, &mut app, command).await;
        assert!(matches!(app.prompt, Some(Prompt::Preview)));
        assert!(
            fake.calls
                .borrow()
                .iter()
                .any(|c| c == "preview work INBOX 50")
        );
        let allowed = |app: &App| -> Vec<bool> {
            app.preview_rows()
                .and_then(Result::ok)
                .unwrap_or_default()
                .iter()
                .map(|r| r.decision.allowed)
                .collect()
        };
        assert_eq!(allowed(&app), [false, false, false]);
        // Несохранённое правило сразу меняет предпросмотр; письма не перезагружаются.
        app.handle_key(event::KeyEvent::from(KeyCode::Esc));
        app.detail
            .as_mut()
            .unwrap()
            .policy
            .draft
            .rules
            .push(super::preview::tests::verified_rule());
        assert_eq!(allowed(&app), [true, false, false]);
        assert_eq!(
            app.handle_key(event::KeyEvent::from(KeyCode::Char('v'))),
            Command::None
        );
        assert!(matches!(app.prompt, Some(Prompt::Preview)));
        // Другая папка — новая загрузка.
        app.handle_key(event::KeyEvent::from(KeyCode::Char('f')));
        app.handle_key(event::KeyEvent::new(
            KeyCode::Char('u'),
            KeyModifiers::CONTROL,
        ));
        for c in "Archive".chars() {
            app.handle_key(event::KeyEvent::from(KeyCode::Char(c)));
        }
        let Command::Preview { folder, .. } = app.handle_key(event::KeyEvent::from(KeyCode::Enter))
        else {
            panic!("{}", app.status);
        };
        assert_eq!(folder, "Archive");
    }

    #[tokio::test]
    async fn refused_directories_are_not_saved() {
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            refuse_policy: true,
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        let dir = std::env::temp_dir();
        app.detail
            .as_mut()
            .unwrap()
            .mailbox
            .set_dir(None, &dir.to_string_lossy())
            .unwrap();
        let command = Command::SaveDirs {
            profile: "work".into(),
            dirs: vec![dir],
        };
        execute(&fake, &mut app, command.clone()).await;
        assert!(app.status.starts_with("not saved"), "{}", app.status);
        assert!(app.is_dirty());
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            ..Fake::default()
        };
        execute(&fake, &mut app, command).await;
        assert_eq!(app.status, "directories saved and approved");
        assert!(!app.is_dirty());
    }
}
