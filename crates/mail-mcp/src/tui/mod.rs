//! TUI `mail-mcp ui`: единственное место, где меняются настройки mail-mcp.
//!
//! Экраны: профили (слева), справа вкладки Mailbox (ящик и учётные данные), Rules (режим и
//! правила выдачи писем, предпросмотр по черновику правил, ручные отметки писем — [`marks`],
//! экспорт и импорт правил — [`transfer`]), Journal (журнал выдачи), Clients (регистрации в
//! MCP-клиентах и их исправление).
//!
//! Устроен как TUI `mcp_kit::tui` (тот же вид и клавиши), но со своим циклом: адаптер
//! mcp-kit знает только права профиля, ключ и инструменты, а здесь нужны ящик, политика и
//! журнал. Общие части mcp-kit используются напрямую: одобрение (через `approved`) и поиск
//! регистраций (`mcp_kit::registrations`).
//!
//! Состояние и клавиши — в [`app`], отрисовка — в [`view`], сервисная часть — за трейтом
//! [`backend::Backend`], поэтому тесты не трогают терминал, хранилище, Touch ID и сеть.

mod agents;
mod app;
mod backend;
mod input;
mod journal;
mod mailbox;
mod marks;
mod preview;
mod rules;
mod transfer;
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

use crate::approved::Saved;
use app::{App, Command, Prompt, Tab, busy_message, saved_message};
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
    app.clients = backend.registrations();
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
    app.set_agents(name, backend.agents(name));
    app.set_groups(backend.groups());
    if app.tab == Tab::Groups {
        let group = app.groups.selected_name().unwrap_or_default();
        app.set_group_editor(name, backend.load_group(name, &group));
    }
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
        Command::SaveGroupPolicy {
            profile,
            group,
            policy,
        } => {
            match backend.save_group_policy(&profile, &group, &policy) {
                Ok((rules_saved, marks_saved)) => {
                    app.policy_saved(&profile);
                    let saved = if matches!(rules_saved, Saved::AfterPrompt)
                        || matches!(marks_saved, Saved::AfterPrompt)
                    {
                        Saved::AfterPrompt
                    } else {
                        Saved::WithoutPrompt
                    };
                    app.set_status(format!(
                        "{}: restart the MCP client to apply",
                        saved_message("rules", saved)
                    ));
                }
                // Отказ владельца или ошибка хранилища: действуют прежние правила.
                Err(err) => app.set_status(format!("not saved, the previous rules apply: {err}")),
            }
        }
        Command::LoadJournal { profile, filter } => {
            app.set_journal(&profile, backend.journal(&profile, &filter));
            app.set_status("journal loaded");
        }
        Command::MigrateAccess { profile } => {
            let status = backend.migrate_access(&profile);
            // Группы и черновик группы перечитываются в любом случае; на вкладке Agents —
            // ещё и агенты.
            app.set_groups(backend.groups());
            if app.tab == Tab::Groups {
                let group = app.groups.selected_name().unwrap_or_default();
                app.set_group_editor(&profile, backend.load_group(&profile, &group));
            } else if app.tab == Tab::Agents {
                app.set_agents(&profile, backend.agents(&profile));
            }
            app.set_status(status.unwrap_or_else(|err| err));
        }
        Command::AddGroup { name } => match backend.add_group(&name) {
            Ok(()) => {
                app.set_groups(backend.groups());
                if let Some(index) = app
                    .groups
                    .names
                    .as_ref()
                    .and_then(|names| names.as_ref().ok())
                    .and_then(|names| names.iter().position(|tab| tab.name == name))
                {
                    app.groups.selected = index;
                }
                if let Some(profile) = app.current_name().map(str::to_owned) {
                    app.set_group_editor(&profile, backend.load_group(&profile, &name));
                }
                app.set_status(format!("group `{name}` created: save its rules with s"));
            }
            Err(err) => app.set_status(format!("not added: {err}")),
        },
        Command::DeleteGroup { name } => match backend.delete_group(&name) {
            Ok(()) => {
                app.set_groups(backend.groups());
                if let Some(profile) = app.current_name().map(str::to_owned) {
                    let group = app.groups.selected_name().unwrap_or_default();
                    app.set_group_editor(&profile, backend.load_group(&profile, &group));
                }
                app.set_status(format!("group `{name}` deleted"));
            }
            Err(err) => app.set_status(format!("not deleted: {err}")),
        },
        Command::SaveAgents { profile, bindings } => {
            match backend.save_agent_grants(&profile, &bindings) {
                Ok(saved) => app.set_status(format!(
                    "{}: restart the MCP client to apply",
                    saved_message("agent access", saved)
                )),
                // Отказ владельца: прежние права действуют.
                Err(err) => app.set_status(format!("not saved, the previous agents apply: {err}")),
            }
            // Связанные группы попали в манифест — полоса групп обновляется тоже.
            app.set_groups(backend.groups());
            app.set_agents(&profile, backend.agents(&profile));
        }
        Command::RenameProfile { old, new } => match backend.rename_profile(&old, &new) {
            Ok(note) => {
                app.profile_renamed(&old, &new);
                app.set_status(format!("profile `{old}` renamed to `{new}`{note}"));
            }
            Err(err) => app.set_status(format!("not renamed: {err}")),
        },
        Command::ForgetAgent { profile, key } => match backend.forget_agent(&key) {
            Ok(true) => {
                app.set_agents(&profile, backend.agents(&profile));
                app.set_status(format!(
                    "agent `{key}` removed from the list; its access, if any, stays until you \
                     revoke it"
                ));
            }
            Ok(false) => app.set_status(format!("no agent `{key}` in the list")),
            Err(err) => app.set_status(format!("not removed: {err}")),
        },
        Command::SaveRetention { profile, days } => match backend.save_retention(&profile, days) {
            Ok(()) => {
                app.retention_saved(&profile, days);
                app.set_status(format!("the journal keeps {days} days"));
            }
            Err(err) => app.set_status(format!("not saved: {err}")),
        },
        Command::SaveLogLevel { profile, level } => {
            match backend.save_log_level(&profile, level.as_deref()) {
                Ok(()) => {
                    app.log_level_saved(&profile, level);
                    app.set_status("log level saved: restart the MCP client to use it");
                }
                Err(err) => app.set_status(format!("not saved: {err}")),
            }
        }
        Command::RepairRegistration(registration) => {
            let (status, message) = match backend.repair_registration(&registration) {
                Ok(message) => ("registered again", message),
                Err(err) => ("not registered", format!("Not registered again: {err}")),
            };
            app.client_message = Some(message);
            app.clients = backend.registrations();
            app.set_status(status);
        }
        Command::SaveHeaderCache { profile, enabled } => {
            match backend.save_header_cache(&profile, enabled) {
                Ok(()) => {
                    app.header_cache_saved(&profile, enabled);
                    app.set_status(if enabled {
                        "header cache on: servers started from now keep message headers on disk"
                    } else {
                        "header cache off and erased (restart running servers)"
                    });
                }
                Err(err) => app.set_status(format!("not saved: {err}")),
            }
        }
        Command::EraseHeaderCache(profile) => match backend.erase_header_cache(&profile) {
            Ok(()) => app.set_status("header cache erased"),
            Err(err) => app.set_status(format!("not erased: {err}")),
        },
        Command::Preview {
            profile,
            account,
            folder,
            policy,
        } => {
            // Заголовки, а тексты — только писем, которые нужны правилам с условием на текст;
            // журнал выдачи не пишется: это экран владельца, агенту ничего не выдаётся.
            let result = backend
                .preview(&profile, &account, &folder, preview::PREVIEW_LIMIT, &policy)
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
        Command::MarkThread {
            profile,
            account,
            message,
        } => {
            // Только заголовки; журнал выдачи не пишется: агенту ничего не выдаётся.
            let result = backend.thread_messages(&profile, &account, &message).await;
            app.set_status("");
            marks::thread_loaded(app, &profile, &message, result);
        }
        Command::ExportRules {
            path,
            rules,
            unsaved,
        } => app.set_status(match transfer::export(&path, &rules) {
            Ok(count) if unsaved => format!(
                "{count} saved rule(s) exported to {} (unsaved changes are not exported)",
                path.display()
            ),
            Ok(count) => format!("{count} rule(s) exported to {}", path.display()),
            Err(err) => format!("not exported: {err}"),
        }),
        Command::ImportRules { profile, path } => {
            let result = transfer::read(&path);
            transfer::opened(app, &profile, path, result);
        }
        Command::SaveDirs { profile, dirs } => match backend.save_dirs(&profile, &dirs) {
            Ok((saved, prompted)) => {
                app.dirs_saved(&profile, saved);
                app.set_status(if prompted {
                    "directories saved and approved: restart the MCP client to use them"
                } else {
                    "directories saved: restart the MCP client to use them"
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
    let settings = match OAuthSettings::for_account(account) {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            app.set_status("OAuth sign-in is not available for this provider");
            return Ok(());
        }
        Err(err) => {
            app.set_status(format!("sign-in not started: {err}"));
            return Ok(());
        }
    };
    let client_id = account.oauth_client_id.as_deref().unwrap_or_default();
    // Яндекс сверяет Redirect URI вместе с портом: приёмник на постоянном порту
    // (`mailbox::YANDEX_REDIRECT_PORT`); Gmail и Microsoft — на случайном.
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
    use mail_api::message::MessageHeaders;
    use mail_mcp_core::journal::{JournalEntry, JournalFilter};
    use mail_mcp_core::policy::Policy;
    use mcp_kit::registrations::{self, Registration};

    use super::app::tests::{account, data};
    use super::app::{Focus, Tab};
    use super::backend::{CheckResult, ClientEntry, Clients, ProfileData};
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
        /// Письма предпросмотра (`None` — `preview::tests::data`).
        preview: Option<PreviewData>,
        /// Что сервер находит по цепочке.
        thread: Vec<MessageHeaders>,
        clients: Clients,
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
        fn rename_profile(&self, old: &str, new: &str) -> Result<String, String> {
            self.call(format!("rename {old} {new}"));
            Ok("; 1 registration(s) updated".into())
        }
        fn save_group_policy(
            &self,
            profile: &str,
            group: &str,
            _: &Policy,
        ) -> Result<(Saved, Saved), String> {
            self.call(format!("save_group_policy {profile} {group}"));
            if self.refuse_policy {
                Err("the owner did not approve".into())
            } else {
                Ok((Saved::WithoutPrompt, Saved::WithoutPrompt))
            }
        }
        fn load_group(&self, _profile: &str, _group: &str) -> Result<Option<Policy>, String> {
            Ok(Some(Policy::default()))
        }
        fn groups(&self) -> Result<Vec<super::app::GroupTab>, String> {
            Ok(vec![super::app::GroupTab {
                name: "default".to_owned(),
                saved: true,
                referenced: false,
            }])
        }
        fn add_group(&self, name: &str) -> Result<(), String> {
            self.call(format!("add_group {name}"));
            Ok(())
        }
        fn delete_group(&self, name: &str) -> Result<(), String> {
            self.call(format!("delete_group {name}"));
            Ok(())
        }
        fn migrate_access(&self, profile: &str) -> Result<String, String> {
            self.call(format!("migrate {profile}"));
            Ok("migrated".into())
        }
        fn journal(&self, profile: &str, _: &JournalFilter) -> Result<Vec<JournalEntry>, String> {
            self.call(format!("journal {profile}"));
            Ok(Vec::new())
        }
        fn agents(&self, profile: &str) -> Result<Vec<crate::agents::AgentEntry>, String> {
            self.call(format!("agents {profile}"));
            Ok(Vec::new())
        }
        fn save_agent_grants(
            &self,
            profile: &str,
            bindings: &[crate::agents::Binding],
        ) -> Result<Saved, String> {
            self.call(format!("save_agents {profile} {bindings:?}"));
            Ok(Saved::WithoutPrompt)
        }
        fn forget_agent(&self, key: &str) -> Result<bool, String> {
            self.call(format!("forget_agent {key}"));
            Ok(true)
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
        fn save_header_cache(&self, profile: &str, enabled: bool) -> Result<(), String> {
            self.call(format!("header_cache {profile} {enabled}"));
            Ok(())
        }
        fn erase_header_cache(&self, profile: &str) -> Result<(), String> {
            self.call(format!("erase_cache {profile}"));
            Ok(())
        }
        fn save_log_level(&self, profile: &str, level: Option<&str>) -> Result<(), String> {
            self.call(format!("log_level {profile} {level:?}"));
            Ok(())
        }
        fn registrations(&self) -> Clients {
            self.clients.clone()
        }
        fn repair_registration(&self, registration: &Registration) -> Result<String, String> {
            self.call(format!("repair {}", registration.name));
            Ok(format!("{} repaired", registration.name))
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
            policy: &Policy,
        ) -> Result<PreviewData, String> {
            self.call(format!(
                "preview {profile} {folder} {limit} rules={}",
                policy.rules.len()
            ));
            Ok(self
                .preview
                .clone()
                .unwrap_or_else(super::preview::tests::data))
        }
        async fn thread_messages(
            &self,
            profile: &str,
            _: &AccountConfig,
            original: &MessageHeaders,
        ) -> Result<Vec<MessageHeaders>, String> {
            self.call(format!("thread {profile} {}", original.id.uid));
            Ok(self.thread.clone())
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
                "agents work",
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
        app.tab = Tab::Groups;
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
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        let command = app.handle_key(event::KeyEvent::from(KeyCode::Char('v')));
        execute(&fake, &mut app, command).await;
        assert!(matches!(app.prompt, Some(Prompt::Preview)));
        assert!(
            fake.calls
                .borrow()
                .iter()
                .any(|c| c == "preview work INBOX 50 rules=0")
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
        let Command::Preview { folder, policy, .. } =
            app.handle_key(event::KeyEvent::from(KeyCode::Enter))
        else {
            panic!("{}", app.status);
        };
        assert_eq!(folder, "Archive");
        // Загрузка получает черновик: по нему решается, чьи тексты нужны правилам.
        assert_eq!(policy.rules.len(), 1);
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
        assert!(
            app.status.starts_with("directories saved and approved"),
            "{}",
            app.status
        );
        assert!(!app.is_dirty());
    }

    /// Регистрации Claude Code: имя и аргументы.
    fn clients(entries: &[(&str, &[&str])]) -> Clients {
        let servers: serde_json::Map<_, _> = entries
            .iter()
            .map(|(name, args)| {
                let entry = serde_json::json!({ "command": "/bin/mail-mcp", "args": args });
                ((*name).to_owned(), entry)
            })
            .collect();
        let json = serde_json::json!({ "mcpServers": servers }).to_string();
        Clients {
            entries: registrations::claude_json(&json, &crate::clients::IDENTITY)
                .unwrap()
                .into_iter()
                .map(|registration| ClientEntry {
                    repair: if registration.name == "by-hand" {
                        Err("edit it by hand".into())
                    } else {
                        Ok("/bin/mail-mcp serve".into())
                    },
                    registration,
                })
                .collect(),
            problems: Vec::new(),
        }
    }

    #[tokio::test]
    async fn old_registrations_are_shown_and_repaired_after_confirmation() {
        let fake = Fake {
            names: RefCell::new(vec!["home".into(), "work".into()]),
            clients: clients(&[
                ("a-current", &["serve", "--profile", "work"]),
                (
                    "b-old",
                    &["serve", "--profile", "work", "--log-level", "debug"],
                ),
                (
                    "by-hand",
                    &["serve", "--profile", "gone", "--allow-path=/x"],
                ),
                ("c-home", &["serve", "--profile", "home", "--allow-write"]),
            ]),
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, Some("work")).await;
        app.tab = Tab::Agents;
        app.focus = Focus::Details;
        // Записи профиля и запись несуществующего профиля, но не соседнего.
        let names: Vec<_> = app
            .client_entries()
            .iter()
            .map(|entry| entry.registration.name.clone())
            .collect();
        assert_eq!(names, ["a-current", "b-old", "by-hand"]);

        // f выбирает следующую проблемную запись по кругу; у `a-current` проблем нет.
        press(&mut app, KeyCode::Char('f'));
        let Some(Prompt::Confirm { lines, .. }) = &app.prompt else {
            panic!("{:?} {}", app.prompt, app.status);
        };
        let text = lines.join("\n");
        assert!(text.contains("`b-old` in Claude Code"), "{text}");
        assert!(text.contains("`--log-level debug`"), "{text}");
        assert_eq!(press(&mut app, KeyCode::Char('n')), Command::None);
        assert!(!fake.calls.borrow().iter().any(|c| c.starts_with("repair")));

        // Следующая проблемная — запись Claude Code с переменными окружения: её нельзя
        // исправить без потерь, подтверждения нет.
        press(&mut app, KeyCode::Char('f'));
        assert!(app.prompt.is_none());
        assert!(app.status.contains("by hand"), "{}", app.status);

        // Черновики профиля при исправлении не теряются.
        app.detail
            .as_mut()
            .unwrap()
            .mailbox
            .set_text(mailbox::Row::Username, "new@example.com");
        press(&mut app, KeyCode::Char('f'));
        let command = press(&mut app, KeyCode::Char('y'));
        execute(&fake, &mut app, command).await;
        assert!(fake.calls.borrow().iter().any(|c| c == "repair b-old"));
        assert_eq!(app.client_message.as_deref(), Some("b-old repaired"));
        assert!(app.is_dirty());
    }

    #[tokio::test]
    async fn log_level_is_checked_saved_and_reset() {
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.focus = Focus::Details;
        // Строка уровня логов — последняя.
        for _ in 0..30 {
            press(&mut app, KeyCode::Down);
        }
        press(&mut app, KeyCode::Enter);
        assert_eq!(type_text(&mut app, "=["), Command::None);
        assert!(app.status.starts_with("not saved"), "{}", app.status);

        for (text, level) in [("debug", Some("debug")), (" ", None)] {
            press(&mut app, KeyCode::Enter);
            let command = type_text(&mut app, text);
            execute(&fake, &mut app, command).await;
            assert!(app.status.contains("restart"), "{}", app.status);
            assert_eq!(app.detail.as_ref().and_then(|d| d.log_level()), level);
        }
        let calls = fake.calls.borrow();
        assert!(calls.iter().any(|c| c == "log_level work Some(\"debug\")"));
        assert!(calls.iter().any(|c| c == "log_level work None"));
    }

    fn press(app: &mut App, code: KeyCode) -> Command {
        app.handle_key(event::KeyEvent::from(code))
    }

    fn type_text(app: &mut App, text: &str) -> Command {
        app.handle_key(event::KeyEvent::new(
            KeyCode::Char('u'),
            KeyModifiers::CONTROL,
        ));
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
        press(app, KeyCode::Enter)
    }

    fn preview_of(messages: &[&MessageHeaders]) -> PreviewData {
        PreviewData {
            folder: "INBOX".into(),
            delimiter: Some("/".into()),
            messages: messages
                .iter()
                .map(|headers| super::preview::PreviewMessage {
                    headers: (*headers).clone(),
                    sender_verified: false,
                    text: None,
                })
                .collect(),
        }
    }

    fn visible(app: &App) -> Vec<bool> {
        app.preview_rows()
            .and_then(Result::ok)
            .unwrap_or_default()
            .iter()
            .map(|r| r.decision.allowed)
            .collect()
    }

    #[tokio::test]
    async fn marks_are_made_in_the_preview_and_saved_with_the_rules() {
        use super::marks::tests::mail;
        use mail_mcp_core::policy::MarkKind;

        let plan = mail("INBOX", 1, "a@example.com", "Plan", &[]);
        let reply = mail("INBOX", 2, "b@example.com", "Re: Plan", &["a@example.com"]);
        let other = mail("INBOX", 3, "c@example.com", "Other", &[]);
        let sent = mail("Sent", 4, "s@example.com", "Re: Plan", &["a@example.com"]);
        let fake = Fake {
            names: RefCell::new(vec!["work".into()]),
            preview: Some(preview_of(&[&reply, &plan, &other])),
            thread: vec![plan.clone(), sent, other],
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        let command = press(&mut app, KeyCode::Char('v'));
        execute(&fake, &mut app, command).await;
        assert_eq!(visible(&app), [false, false, false]);

        // Письмо: подтверждение, затем снова предпросмотр — письмо видно по отметке.
        assert_eq!(press(&mut app, KeyCode::Char('m')), Command::None);
        let Some(Prompt::Confirm { lines, .. }) = &app.prompt else {
            panic!("{:?}", app.prompt);
        };
        assert!(lines.iter().any(|l| l.contains("UIDVALIDITY")), "{lines:?}");
        press(&mut app, KeyCode::Char('y'));
        assert!(matches!(app.prompt, Some(Prompt::Preview)));
        assert_eq!(visible(&app), [true, false, false]);
        let rows = app.preview_rows().unwrap().unwrap();
        assert_eq!(rows[0].reason(), "marked: Re: Plan");
        press(&mut app, KeyCode::Char('m'));
        assert!(app.status.contains("already marked"), "{}", app.status);
        // Снятие — без подтверждения.
        press(&mut app, KeyCode::Char('x'));
        assert_eq!(visible(&app), [false, false, false]);
        assert!(!app.is_dirty());

        // Цепочка: письма ищутся на сервере, владелец видит список.
        press(&mut app, KeyCode::Down);
        let command = press(&mut app, KeyCode::Char('t'));
        assert!(matches!(command, Command::MarkThread { .. }), "{command:?}");
        execute(&fake, &mut app, command).await;
        let Some(Prompt::Confirm { lines, .. }) = &app.prompt else {
            panic!("{:?} {}", app.prompt, app.status);
        };
        assert!(
            lines[0].contains("2 message(s) in INBOX, Sent"),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("Other")), "{lines:?}");
        // Отказ — назад в предпросмотр, без отметки.
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(app.prompt, Some(Prompt::Preview)));
        assert!(!app.is_dirty());
        let command = press(&mut app, KeyCode::Char('t'));
        execute(&fake, &mut app, command).await;
        press(&mut app, KeyCode::Char('y'));
        // Ответ из INBOX в цепочку не попал: на сервере его не нашли.
        assert_eq!(visible(&app), [false, true, false]);
        press(&mut app, KeyCode::Esc);

        let Command::SaveGroupPolicy { policy, .. } = press(&mut app, KeyCode::Char('s')) else {
            panic!("{}", app.status);
        };
        assert_eq!(policy.marks.len(), 1);
        assert_eq!(policy.marks[0].kind, MarkKind::Thread);
        assert_eq!(
            policy.marks[0].thread_root.as_deref(),
            Some("a@example.com")
        );
        execute(
            &fake,
            &mut app,
            Command::SaveGroupPolicy {
                profile: "work".into(),
                group: "default".into(),
                policy,
            },
        )
        .await;
        assert!(!app.is_dirty());
        assert!(app.status.contains("rules saved"), "{}", app.status);

        // Список отметок: новые ответы — после предупреждения, удаление — сразу.
        press(&mut app, KeyCode::Char('M'));
        assert!(matches!(app.prompt, Some(Prompt::Marks { selected: 0 })));
        press(&mut app, KeyCode::Char('r'));
        let Some(Prompt::Confirm { lines, .. }) = &app.prompt else {
            panic!("{:?}", app.prompt);
        };
        assert!(lines.iter().any(|l| l.contains("Anyone can")), "{lines:?}");
        press(&mut app, KeyCode::Char('y'));
        assert!(matches!(app.prompt, Some(Prompt::Marks { .. })));
        let draft = &app.detail.as_ref().unwrap().policy.draft;
        assert!(draft.marks[0].follow_replies);
        assert!(!draft.warnings().is_empty());
        press(&mut app, KeyCode::Char('d'));
        assert!(app.detail.as_ref().unwrap().policy.draft.marks.is_empty());
        press(&mut app, KeyCode::Esc);
        assert!(app.prompt.is_none());
        assert!(app.is_dirty());
    }

    #[tokio::test]
    async fn rules_move_between_profiles_through_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let path_text = path.to_string_lossy().into_owned();
        let fake = Fake {
            names: RefCell::new(vec!["home".into(), "work".into()]),
            ..Fake::default()
        };
        let mut app = App::new();
        reload(&fake, &mut app, None).await;
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        // Экспорт — только сохранённых правил.
        press(&mut app, KeyCode::Char('e'));
        assert!(app.status.contains("no saved rules"), "{}", app.status);
        let mut saved = Policy::default();
        saved.rules.push(super::preview::tests::verified_rule());
        saved.mode = mail_mcp_core::policy::Mode::All;
        app.detail.as_mut().unwrap().policy = super::rules::PolicyEditor::new(saved, None);
        press(&mut app, KeyCode::Char('e'));
        let command = type_text(&mut app, &path_text);
        assert!(
            matches!(command, Command::ExportRules { .. }),
            "{command:?}"
        );
        execute(&fake, &mut app, command.clone()).await;
        assert!(
            app.status.starts_with("1 rule(s) exported"),
            "{}",
            app.status
        );
        // Существующий файл не перезаписывается.
        execute(&fake, &mut app, command).await;
        assert!(app.status.contains("already exists"), "{}", app.status);

        // Другой профиль: импорт с разницей, затем обычное сохранение.
        app.focus = Focus::Profiles;
        let command = press(&mut app, KeyCode::Down);
        execute(&fake, &mut app, command).await;
        assert_eq!(app.current_name(), Some("work"));
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        press(&mut app, KeyCode::Char('i'));
        let command = type_text(&mut app, &path_text);
        execute(&fake, &mut app, command).await;
        assert!(
            matches!(app.prompt, Some(Prompt::Import(_))),
            "{}",
            app.status
        );
        // Отмена ничего не меняет.
        press(&mut app, KeyCode::Esc);
        assert!(!app.is_dirty());
        press(&mut app, KeyCode::Char('i'));
        let command = type_text(&mut app, &path_text);
        execute(&fake, &mut app, command).await;
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(press(&mut app, KeyCode::Enter), Command::None);
        assert!(app.prompt.is_none());
        let draft = &app.detail.as_ref().unwrap().policy.draft;
        assert_eq!(draft.rules, [super::preview::tests::verified_rule()]);
        // «Можно всё» из исходного профиля не переносится.
        assert_eq!(draft.mode, mail_mcp_core::policy::Mode::Rules);
        let Command::SaveGroupPolicy {
            profile,
            group: _,
            policy,
        } = press(&mut app, KeyCode::Char('s'))
        else {
            panic!("{}", app.status);
        };
        assert_eq!(profile, "work");
        assert_eq!(policy.rules.len(), 1);
        // Файл не из mail-mcp — понятная ошибка.
        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, r#"{"format":1,"mode":"all","rules":[]}"#).unwrap();
        press(&mut app, KeyCode::Char('i'));
        let command = type_text(&mut app, &broken.to_string_lossy());
        execute(&fake, &mut app, command).await;
        assert!(app.prompt.is_none());
        assert!(app.status.contains("not imported"), "{}", app.status);
    }
}
