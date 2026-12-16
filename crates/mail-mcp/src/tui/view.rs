//! Отрисовка TUI. Секреты не показываются: о пароле и токенах — только «stored / not set».

use mail_api::account::AuthMethod;
use mail_mcp_core::policy::{Condition, Field, Mode, regex_error};
use mcp_kit::registrations::{self, Finding};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};

use super::agents;
use super::app::{App, Detail, Focus, Prompt, Tab};
use super::backend::BIN;
use super::journal;
use super::mailbox::{Row, auth_title, provider_title};
use super::preview::condition_matches;
use super::rules::{
    self, CondRow, View, condition_summary, field_hint, field_title, flag_title, flag_value,
    op_title, rule_summary,
};
use crate::cli::serve::DEFAULT_LOG_LEVEL;

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let [header, body, hints, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    frame.render_widget(
        Line::from(vec![
            Span::from(format!(" {BIN} ")).bold(),
            Span::from("— mailboxes and what the agent may read").dim(),
        ]),
        header,
    );
    let [left, right] =
        Layout::horizontal([Constraint::Length(26), Constraint::Min(30)]).areas(body);
    draw_profiles(frame, app, left);
    draw_details(frame, app, right);
    frame.render_widget(Line::from(format!(" {}", key_hints(app))).dim(), hints);
    draw_footer(frame, app, footer);
    match &app.prompt {
        Some(Prompt::Confirm { lines, .. }) => draw_confirm(frame, lines),
        Some(Prompt::PickFolder { selected, .. }) => draw_folders(frame, app, *selected),
        Some(Prompt::OAuth {
            url,
            redirect_uri,
            opened,
        }) => draw_oauth(frame, url, redirect_uri, *opened),
        Some(Prompt::Preview) => draw_preview(frame, app),
        Some(Prompt::Marks { selected }) => super::marks::draw(frame, app, *selected),
        Some(Prompt::Import(view)) => super::transfer::draw(frame, app, view),
        Some(Prompt::Input { .. }) | None => {}
    }
}

fn focused(app: &App, focus: Focus) -> Style {
    if app.focus == focus && app.prompt.is_none() {
        Style::new().bold()
    } else {
        Style::new().dim()
    }
}

fn selected_style(app: &App) -> Style {
    if app.focus == Focus::Details {
        Style::new().add_modifier(Modifier::REVERSED)
    } else {
        Style::new()
    }
}

/// Подсказка по клавишам для текущего места.
fn key_hints(app: &App) -> &'static str {
    match (&app.prompt, app.focus, app.tab) {
        (Some(Prompt::Input { .. }), ..) => "Enter accept · Esc cancel · Ctrl+U clear",
        (Some(Prompt::Confirm { .. }), ..) => "y yes · n no",
        (Some(Prompt::PickFolder { .. }), ..) => "↑↓ folder · Enter add · Esc close",
        (Some(Prompt::OAuth { .. }), ..) => "Esc cancel the sign-in",
        (Some(Prompt::Preview), ..) => {
            "↑↓ message · m mark message · t mark thread · x unmark · f folder · g reload · Esc \
             close"
        }
        (Some(Prompt::Marks { .. }), ..) => {
            "↑↓ mark · d remove · r new replies on/off · Esc close (save the rules with s)"
        }
        (Some(Prompt::Import(_)), ..) => {
            "a add · r replace · ↑↓ scroll · Enter apply to the draft · Esc cancel"
        }
        (None, Focus::Profiles, _) => {
            "↑↓ profile · → open · n new · R rename · D delete · Tab/1-5 tab · F5 reload · q quit"
        }
        (None, Focus::Details, Tab::Mailbox) => {
            "↑↓ row · Enter change/run · s save mailbox · c check · d remove directory · ← profiles"
        }
        (None, Focus::Details, Tab::Groups) => match app.detail.as_ref().map(|d| d.policy.view) {
            Some(View::Rule { .. }) => {
                "↑↓ · Enter edit/open · a add condition · d delete · Space on/off · s save · Esc back"
            }
            Some(View::Condition { .. }) => {
                "↑↓ · Enter change/edit · a add value · d delete value · l pick folder · s save · \
                 Esc back"
            }
            _ => {
                "↑↓ · Enter mode/open rule · a add · Space on/off · d delete · s save · u revert · \
                 v preview · M marks · e export · i import · [ ] group · n new group · D delete \
                 group"
            }
        },
        (None, Focus::Details, Tab::Journal) => {
            "↑↓ · t tool · f sender · x clear · g refresh · r retention · p prune · c cache on/off \
             · e erase cache · ← back"
        }
        (None, Focus::Details, Tab::Agents)
            if app
                .detail
                .as_ref()
                .is_some_and(|d| d.agents.groups.is_some()) =>
        {
            "↑↓ group · Space check/uncheck · s save · Esc back to the agent list"
        }
        (None, Focus::Details, Tab::Agents) => {
            "↑↓ agent · Enter/Space groups · f repair registration · x remove record · g \
             refresh · ← back"
        }
    }
}

fn draw_profiles(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Profiles ")
        .border_style(focused(app, Focus::Profiles));
    if let Some(err) = &app.load_error {
        frame.render_widget(
            Paragraph::new(err.as_str())
                .wrap(Wrap { trim: true })
                .block(block),
            area,
        );
        return;
    }
    let items: Vec<ListItem<'_>> = app
        .profiles
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let mut spans = vec![Span::from(item.name.clone())];
            if !item.saved {
                spans.push(Span::from(" (new)").yellow());
            }
            if index == app.selected && app.is_dirty() {
                spans.push(Span::from(" *").yellow().bold());
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.selected));
    frame.render_stateful_widget(
        List::new(items)
            .block(block)
            .highlight_symbol("› ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        area,
        &mut state,
    );
}

fn draw_details(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(focused(app, Focus::Details));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [tabs_area, content] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    frame.render_widget(
        Tabs::new(
            Tab::ALL
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{} {}", i + 1, t.title())),
        )
        .select(app.tab.index())
        .highlight_style(Style::new().bold().reversed()),
        tabs_area,
    );
    let Some(detail) = &app.detail else {
        let text = if app.profiles.is_empty() {
            "No profiles yet. Press n to create one: one profile is one mailbox."
        } else {
            "Loading…"
        };
        frame.render_widget(Paragraph::new(text), content);
        return;
    };
    match app.tab {
        Tab::Mailbox => draw_mailbox(frame, app, detail, content),
        Tab::Groups => draw_groups(frame, app, detail, content),
        Tab::Journal => draw_journal(frame, app, detail, content),
        Tab::Agents => draw_agents(frame, app, detail, content),
    }
}

fn stored(present: bool) -> Span<'static> {
    if present {
        Span::from("stored in the system keychain").green()
    } else {
        Span::from("not set").yellow()
    }
}

fn draw_mailbox(frame: &mut Frame<'_>, app: &App, detail: &Detail, area: Rect) {
    let form = &detail.mailbox;
    let rows = form.rows();
    let current = form.current_row();
    let mut lines: Vec<Line<'_>> = Vec::new();
    for row in &rows {
        let value: Vec<Span<'_>> = match row {
            Row::Provider => vec![Span::from(provider_title(form.provider))],
            Row::Auth => vec![Span::from(auth_title(form.auth))],
            row if row.is_text() => {
                let text = form.text(*row);
                if text.is_empty() {
                    vec![Span::from("(empty)").dim()]
                } else {
                    vec![Span::from(text.to_owned())]
                }
            }
            Row::Save => vec![if form.saved.is_none() && form.unapproved.is_some() {
                // Настройки из `profiles.toml` без одобрения: по ним TUI не подключается.
                Span::from("not approved: save to approve").yellow()
            } else if form.saved.is_none() {
                Span::from("not saved yet").yellow()
            } else if form.is_dirty() {
                Span::from("unsaved changes").yellow()
            } else {
                Span::from("saved").green()
            }],
            Row::SetPassword => vec![stored(form.credentials.app_password)],
            Row::SetClientSecret => vec![
                stored(form.credentials.client_secret),
                Span::from(" (optional for some providers)").dim(),
            ],
            Row::SignIn => vec![if form.credentials.refresh_token {
                Span::from("signed in (refresh token stored)").green()
            } else {
                Span::from("not signed in").yellow()
            }],
            Row::Dir(index) => vec![Span::from(
                form.dir(*index)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            )],
            Row::AddDir if form.dirs.is_empty() => {
                vec![Span::from("none: only the working and temporary directories").dim()]
            }
            Row::SaveDirs => vec![if form.dirs_dirty() {
                Span::from("unsaved changes").yellow()
            } else if form.dirs_note.is_some() {
                Span::from("not approved on this Mac").yellow()
            } else {
                Span::from("saved").green()
            }],
            Row::LogLevel => vec![match detail.log_level() {
                Some(level) => Span::from(level.to_owned()),
                None => {
                    Span::from(format!("default: RUST_LOG, otherwise {DEFAULT_LOG_LEVEL}")).dim()
                }
            }],
            Row::Check => match &form.check {
                None => vec![Span::from("not checked").dim()],
                Some(Ok(summary)) => vec![Span::from(summary.clone()).green()],
                Some(Err(err)) => vec![Span::from(err.clone()).red()],
            },
            _ => Vec::new(),
        };
        let label = Span::from(format!(" {:<30}", row.label()));
        let label = if *row == current {
            label.style(selected_style(app))
        } else {
            label
        };
        let mut spans = vec![label, Span::from(" ")];
        spans.extend(value);
        lines.push(Line::from(spans));
    }
    if let Some(note) = &form.dirs_note {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(" ! {note}")).yellow());
    }
    if let Some(err) = &form.credentials.error {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(" keychain: {err}")).red());
    }
    if !detail.notes.is_empty() {
        lines.push(Line::from(""));
        for note in &detail.notes {
            lines.push(Line::from(format!(" ! {note}")).yellow());
        }
    }
    lines.push(Line::from(""));
    for hint in form.hints() {
        lines.push(Line::from(format!(" {hint}")).dim());
    }
    if form.auth == AuthMethod::AppPassword {
        lines.push(
            Line::from(
                " The password is typed hidden and goes straight to the system keychain; it is \
                 never shown again.",
            )
            .dim(),
        );
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn mode_line(mode: Mode) -> Line<'static> {
    match mode {
        Mode::Rules => Line::from(vec![
            Span::from(" Mode: ").bold(),
            Span::from("By rules").green().bold(),
            Span::from(" — the agent sees only messages that match an enabled rule"),
        ]),
        Mode::All => Line::from(vec![
            Span::from(" Mode: ").bold(),
            Span::from("Allow all").red().bold(),
            Span::from(" — the agent sees EVERY message; rules are kept but not used"),
        ]),
    }
}

fn draw_groups(frame: &mut Frame<'_>, app: &App, detail: &Detail, area: Rect) {
    let editor = &detail.policy;
    let problems = editor.draft.validate();
    let warnings = editor.draft.warnings();
    let check_height = (problems.len() + warnings.len()).clamp(1, 8) as u16 + 2;
    let [groups_strip, main, checks] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(check_height),
    ])
    .areas(area);
    // Полоса групп: счётчик показывает, какая группа открыта и сколько их всего;
    // переключение `[` / `]`. Список — манифест и все группы из связок.
    match &app.groups.names {
        Some(Ok(names)) if !names.is_empty() => {
            let head = Span::from(format!(
                " Group {}/{}:",
                app.groups.selected + 1,
                names.len()
            ))
            .bold();
            let mut spans = vec![head];
            for (index, tab) in names.iter().enumerate() {
                let mut span = if index == app.groups.selected {
                    Span::from(format!(" {} ", tab.name)).bold().reversed()
                } else {
                    Span::from(format!(" {} ", tab.name))
                };
                if !tab.saved {
                    // Группа создана (или только из связки), но правила ещё не сохранены.
                    span = span.style(Style::new().dim());
                }
                spans.push(span);
                if tab.referenced {
                    // На группу есть связка агента: `+` — как допуск на вкладке Agents.
                    spans.push(Span::from("+").green());
                }
                spans.push(Span::from("·").dim());
            }
            // Последний разделитель убираем.
            spans.pop();
            let mut line = Line::from(spans);
            if names.iter().any(|tab| tab.referenced) {
                line.spans.push(Span::from("  (+ bound to agents)").dim());
            }
            frame.render_widget(Paragraph::new(line), groups_strip);
        }
        Some(Ok(_)) => frame.render_widget(
            Paragraph::new(" no groups yet: press n to create one").dim(),
            groups_strip,
        ),
        Some(Err(err)) => {
            frame.render_widget(Paragraph::new(format!(" {err}")).red(), groups_strip)
        }
        None => frame.render_widget(Paragraph::new(" Loading…").dim(), groups_strip),
    }
    let lines = match editor.view {
        View::List { selected } => rules_list_lines(app, editor, selected),
        View::Rule { rule, selected } => rule_lines(app, editor, rule, selected),
        View::Condition {
            rule,
            condition,
            selected,
        } => condition_lines(app, editor, rule, condition, selected),
    };
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), main);

    let mut check_lines: Vec<Line<'_>> = Vec::new();
    for problem in &problems {
        check_lines.push(Line::from(format!(" ✗ {problem}")).red());
    }
    for warning in &warnings {
        check_lines.push(Line::from(format!(" ! {warning}")).yellow());
    }
    if check_lines.is_empty() {
        check_lines.push(Line::from(" no problems").green());
    }
    let title = if editor.is_dirty() {
        " Check · unsaved changes (s save, u revert) "
    } else {
        " Check · saved "
    };
    frame.render_widget(
        Paragraph::new(check_lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::TOP).title(title)),
        checks,
    );
}

fn row_style(app: &App, selected: bool) -> Style {
    if selected {
        selected_style(app)
    } else {
        Style::new()
    }
}

fn rules_list_lines<'a>(
    app: &App,
    editor: &'a rules::PolicyEditor,
    selected: usize,
) -> Vec<Line<'a>> {
    let mut lines = vec![
        mode_line(editor.draft.mode).patch_style(row_style(app, selected == 0)),
        Line::from(
            " A message is visible if it matches ANY enabled rule (rules: OR). A rule matches \
             when ALL its conditions hold (AND); a condition holds when ANY of its values \
             matches (OR).",
        )
        .dim(),
    ];
    if let Some(warning) = &editor.load_warning {
        lines.push(Line::from(format!(" ! {warning}")).yellow());
    }
    lines.push(Line::from(""));
    if editor.draft.rules.is_empty() && editor.draft.marks.is_empty() {
        lines.push(Line::from(" No rules: no message is visible. Press a to add one.").dim());
    }
    for (index, rule) in editor.draft.rules.iter().enumerate() {
        if index > 0 {
            lines.push(Line::from("   OR").cyan());
        }
        let check = if rule.enabled { "[x]" } else { "[ ]" };
        let head = Span::from(format!(" {check} {}", rule.name))
            .bold()
            .style(row_style(app, selected == index + 1));
        let mut spans = vec![head, Span::from("  ")];
        let summary = Span::from(rule_summary(rule));
        spans.push(if rule.enabled { summary } else { summary.dim() });
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    lines.push(super::marks::rules_line(&editor.draft.marks));
    lines
}

fn rule_lines<'a>(
    app: &App,
    editor: &'a rules::PolicyEditor,
    rule: usize,
    selected: usize,
) -> Vec<Line<'a>> {
    let Some(r) = editor.rule(rule) else {
        return Vec::new();
    };
    let mut lines = vec![
        Line::from(vec![
            Span::from(" Rules › ").dim(),
            Span::from(r.name.clone()).bold(),
            Span::from(if r.enabled {
                "  [enabled]"
            } else {
                "  [disabled]"
            }),
        ]),
        Line::from(" The rule matches when ALL conditions hold (AND).").dim(),
        Line::from(""),
        Line::from(vec![
            Span::from(format!(" Name: {}", r.name)).style(row_style(app, selected == 0)),
        ]),
        Line::from(""),
    ];
    for (index, condition) in r.conditions.iter().enumerate() {
        if index > 0 {
            lines.push(Line::from("   AND").cyan());
        }
        lines.push(
            Line::from(format!(" {}. {}", index + 1, condition_summary(condition)))
                .style(row_style(app, selected == index + 1)),
        );
    }
    lines.push(
        Line::from(" + add condition").style(row_style(app, selected == r.conditions.len() + 1)),
    );
    lines
}

fn condition_lines<'a>(
    app: &App,
    editor: &'a rules::PolicyEditor,
    rule: usize,
    condition: usize,
    selected: usize,
) -> Vec<Line<'a>> {
    let (Some(r), Some(c)) = (editor.rule(rule), editor.condition(rule, condition)) else {
        return Vec::new();
    };
    let mut lines = vec![
        Line::from(vec![
            Span::from(" Rules › ").dim(),
            Span::from(r.name.clone()).bold(),
            Span::from(format!(" › condition {}", condition + 1)).dim(),
        ]),
        Line::from(" The condition holds when ANY of the values matches (OR).").dim(),
        Line::from(""),
    ];
    for (index, row) in editor.condition_rows(rule, condition).iter().enumerate() {
        let style = row_style(app, index == selected);
        let line = match row {
            CondRow::Field => Line::from(vec![
                Span::from(format!(" Field: {}", field_title(c.field))).style(style),
                Span::from(format!("   {}", field_hint(c.field, c.op))).dim(),
            ]),
            CondRow::Check => {
                Line::from(format!(" Check: {}", op_title(c.field, c.op))).style(style)
            }
            CondRow::Flag => {
                let mark = if flag_value(c) { "[x]" } else { "[ ]" };
                Line::from(format!(
                    " {mark} {}",
                    flag_title(c.field).unwrap_or_default()
                ))
                .style(style)
            }
            CondRow::Value(value) => {
                let prefix = if *value == 0 {
                    " Values:   "
                } else {
                    "       OR "
                };
                let text = c.values.get(*value).map(String::as_str).unwrap_or("");
                let mut spans = vec![
                    Span::from(prefix).cyan(),
                    Span::from(format!("\"{text}\"")).style(style),
                ];
                // Ошибка выражения — сразу у значения: в панели Check только номер значения.
                if c.op.is_regex()
                    && let Some(error) = regex_error(text)
                {
                    spans.push(Span::from(format!("  ✗ {error}")).red());
                }
                Line::from(spans)
            }
            CondRow::AddValue => {
                let text = if c.values.is_empty() {
                    " Values: (none) + add value"
                } else {
                    " + add value"
                };
                Line::from(text).style(style)
            }
        };
        lines.push(line);
        // Подпись (DKIM/DMARC) подтверждает домен отправителя, а не адрес.
        if *row == CondRow::Flag && c.field == mail_mcp_core::policy::Field::Sender {
            lines.push(
                Line::from(
                    "     A signature confirms only the sender's DOMAIN, not the address: \
                     boss@corp.example with this flag lets in any signed mail from corp.example.",
                )
                .dim(),
            );
        }
    }
    lines.extend(condition_preview_lines(app, c));
    if c.field == mail_mcp_core::policy::Field::Folder {
        lines.push(Line::from(""));
        lines.push(
            Line::from(
                match &app.detail.as_ref().and_then(|d| d.folders.as_ref()) {
                    Some(folders) => {
                        format!(" l: pick one of {} folders of the mailbox", folders.len())
                    }
                    None => {
                        " Check the connection (Mailbox tab) to pick folders from a list.".into()
                    }
                },
            )
            .dim(),
        );
    }
    lines
}

/// Совпадения условия на письмах загруженного предпросмотра (`v`): видно, что ловит
/// выражение или слово, до сохранения.
fn condition_preview_lines(app: &App, c: &Condition) -> Vec<Line<'static>> {
    let Some(data) = app
        .detail
        .as_ref()
        .and_then(|d| d.preview.as_ref())
        .and_then(|p| p.result.as_ref().ok())
    else {
        return vec![
            Line::from(""),
            Line::from(" v: load the preview to see which messages this condition matches.").dim(),
        ];
    };
    let found = condition_matches(c, data);
    let scope = if c.field == Field::Text {
        format!(
            "{} of {} loaded messages with a downloaded text",
            found.holds, found.with_text
        )
    } else {
        format!("{} of {} loaded messages", found.holds, found.total)
    };
    let mut lines = vec![
        Line::from(""),
        Line::from(format!(" Preview of `{}`: holds for {scope}", data.folder)).dim(),
    ];
    for subject in found.examples {
        lines.push(Line::from(format!("   · {subject}")).dim());
    }
    if c.field == Field::Text {
        lines.push(
            Line::from(
                " Texts are downloaded only for messages that a text rule needs; g in the \
                 preview reloads them for the current rules.",
            )
            .dim(),
        );
    }
    lines
}

fn draw_journal(frame: &mut Frame<'_>, app: &App, detail: &Detail, area: Rect) {
    let view = &detail.journal;
    let [head, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(area);
    let retention = detail
        .retention_days()
        .map_or("-".to_owned(), |d| format!("{d} days"));
    let cache = match detail.header_cache() {
        _ if detail.header_cache_unapproved() => "not approved, c to approve",
        Some(true) => "on",
        Some(false) => "off",
        None => "-",
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::from(" Filter: ").bold(),
                Span::from(view.filter_summary()),
                Span::from(format!("   Retention: {retention}")),
                Span::from(format!("   Header cache: {cache}")),
            ]),
            Line::from(" Messages given to the agent, newest first. Times are UTC.").dim(),
        ]),
        head,
    );
    match &view.entries {
        None => frame.render_widget(Paragraph::new(" Loading…"), list),
        Some(Err(err)) => frame.render_widget(Paragraph::new(format!(" {err}")).red(), list),
        Some(Ok(entries)) if entries.is_empty() => frame.render_widget(
            Paragraph::new(" No entries: the agent has not been given any messages.").dim(),
            list,
        ),
        Some(Ok(entries)) => {
            let items: Vec<ListItem<'_>> = entries
                .iter()
                .map(|e| ListItem::new(journal::entry_line(e)))
                .collect();
            let mut state = ListState::default().with_selected(Some(view.selected));
            frame.render_stateful_widget(
                List::new(items).highlight_style(selected_style(app)),
                list,
                &mut state,
            );
        }
    }
}

/// Вкладка Agents: кто подключался и кому выданы права (галочками групп).
fn draw_agents(frame: &mut Frame<'_>, app: &App, detail: &Detail, area: Rect) {
    let view = &detail.agents;
    // Галочки: заголовок-рамка плюс строка на группу; закрытые — заголовок и подсказка.
    let checks_height = match &view.groups {
        Some(checklist) => checklist.names.len() as u16 + 1,
        None => 2,
    };
    let [head, list, checks, regs, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(4),
        Constraint::Length(checks_height),
        Constraint::Min(6),
        Constraint::Length(3),
    ])
    .areas(area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::from(" Profile: ").bold(),
                Span::from(format!("`{}`", detail.name)),
                Span::from(format!("   {}", view.summary())),
            ]),
            Line::from(" MCP clients that connected as this profile. + is granted access.").dim(),
        ]),
        head,
    );
    match &view.entries {
        None => frame.render_widget(Paragraph::new(" Loading…"), list),
        Some(Err(err)) => frame.render_widget(Paragraph::new(format!(" {err}")).red(), list),
        Some(Ok(entries)) if entries.is_empty() => frame.render_widget(
            Paragraph::new(
                " No agents yet. They appear here when an MCP client starts \
                 `mail-mcp serve` for this profile.",
            )
            .dim(),
            list,
        ),
        Some(Ok(entries)) => {
            let items: Vec<ListItem<'_>> = entries
                .iter()
                .map(|entry| {
                    let mut line = ListItem::new(agents::entry_line(entry));
                    if entry.groups.is_empty() {
                        line = line.dim();
                    } else {
                        line = line.green();
                    }
                    line
                })
                .collect();
            let mut state = ListState::default().with_selected(Some(view.selected));
            frame.render_stateful_widget(
                List::new(items).highlight_style(selected_style(app)),
                list,
                &mut state,
            );
        }
    }
    // Галочки групп выбранного агента: Enter или Space открывают, Space отмечает.
    let checks_title = match &view.groups {
        Some(checklist) => {
            let unsaved = detail
                .agents
                .selected_entry()
                .map(|entry| entry.groups != checklist.checked_names())
                .unwrap_or(false);
            let state = if unsaved {
                " · unsaved (s save, Esc discard)"
            } else {
                ""
            };
            format!(" Groups of `{}`{state} ", checklist.agent)
        }
        None => " Groups of the selected agent ".to_owned(),
    };
    let mut checks_lines: Vec<Line<'_>> = Vec::new();
    match &view.groups {
        Some(checklist) => {
            for index in 0..checklist.names.len() {
                let selected = index == checklist.cursor;
                checks_lines.push(
                    Line::from(agents::check_line(checklist, index))
                        .style(row_style(app, selected)),
                );
            }
        }
        None => checks_lines
            .push(Line::from(" Enter or Space: check the groups this agent may use").dim()),
    }
    frame.render_widget(
        Paragraph::new(checks_lines)
            .block(Block::default().borders(Borders::TOP).title(checks_title)),
        checks,
    );
    // Регистрации этого профиля (и сироты): чем клиент запускает сервер, что чинит f.
    let mut regs_lines = vec![Line::from(
        Span::from(" Registrations of this profile ").bold(),
    )];
    regs_lines.extend(client_lines(app, detail));
    frame.render_widget(Paragraph::new(regs_lines).wrap(Wrap { trim: false }), regs);
    frame.render_widget(
        Paragraph::new(agents::footer(&detail.name))
            .wrap(Wrap { trim: true })
            .yellow(),
        footer,
    );
}

/// Строки регистраций этого профиля (и сирот): чем клиент запускает сервер, что чинит f.
fn client_lines<'a>(app: &'a App, detail: &'a Detail) -> Vec<Line<'a>> {
    let entries = app.client_entries();
    let selected = app.client_selected.min(entries.len().saturating_sub(1));
    let mut lines: Vec<Line<'_>> = Vec::new();
    if let Some(message) = &app.client_message {
        lines.push(Line::from(format!(" {message}")).bold());
        lines.push(Line::from(""));
    }
    if entries.is_empty() {
        lines.push(Line::from(format!(
            " Not registered in Claude Code or Codex. Register: {BIN} connect \
             claude-code --profile {} (or codex)",
            detail.name
        )));
    }
    for (index, entry) in entries.iter().enumerate() {
        let r = &entry.registration;
        let mut head = vec![
            Span::from(format!(" {} ", r.client.display_name()))
                .bold()
                .style(row_style(app, index == selected)),
            Span::from(format!("`{}` ({})", r.name, r.scope)),
        ];
        if r.serve.profile != detail.name {
            head.push(
                Span::from(format!("  profile `{}` does not exist", r.serve.profile)).yellow(),
            );
        }
        if !r.enabled {
            head.push(Span::from("  disabled").yellow());
        }
        lines.push(Line::from(head));
        // Тот же вывод, что сделает `serve` при запуске этой записи.
        let findings = registrations::check(r);
        for finding in &findings {
            let line = Line::from(format!("   {finding}"));
            lines.push(match finding {
                Finding::RemovedFlags(_) | Finding::UnknownArgs(_) => line.red(),
                Finding::NotServe => line.dim(),
            });
        }
        match &entry.repair {
            Err(manual) if !findings.is_empty() => {
                lines.push(Line::from(format!("   By hand only: {manual}")).yellow());
            }
            _ => {}
        }
    }
    for problem in &app.clients.problems {
        lines.push(Line::from(format!(" ! {problem}")).yellow());
    }
    lines.push(Line::from(""));
    lines.push(
        Line::from(format!(
            " A registration runs only `{BIN} serve --profile <name>`: all settings are in the \
             profile. `{BIN} connect` adds registrations, f repairs the selected one."
        ))
        .dim(),
    );
    lines
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, area: Rect) {
    let line = match &app.prompt {
        Some(Prompt::Input { input, .. }) => Line::from(vec![
            Span::from(format!(" {}: ", input.label)).bold(),
            Span::from(input.display()),
            Span::from("▏"),
        ]),
        _ => Line::from(format!(" {}", app.status)),
    };
    frame.render_widget(line, area);
}

/// Прямоугольник по центру экрана.
fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let height = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn draw_confirm(frame: &mut Frame<'_>, lines: &[String]) {
    let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(20) as u16 + 4;
    let width = width.clamp(30, frame.area().width.saturating_sub(2).max(30));
    // Высота с запасом на перенос длинных строк: вопрос «y/n» — в последней.
    let inner = usize::from(width - 2);
    let height: usize = lines.iter().map(|l| l.chars().count() / inner + 1).sum();
    let popup = centered(frame.area(), width, height as u16 + 2);
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(
            lines
                .iter()
                .map(|l| Line::from(l.clone()))
                .collect::<Vec<_>>(),
        )
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm ")
                .border_style(Style::new().yellow()),
        ),
        popup,
    );
}

fn draw_folders(frame: &mut Frame<'_>, app: &App, selected: usize) {
    let folders = app
        .detail
        .as_ref()
        .and_then(|d| d.folders.as_deref())
        .unwrap_or_default();
    let area = frame.area();
    let popup = centered(area, 50, area.height.saturating_sub(4));
    frame.render_widget(Clear, popup);
    let items: Vec<ListItem<'_>> = folders.iter().map(|f| ListItem::new(f.as_str())).collect();
    let mut state = ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(
        List::new(items)
            .block(Block::default().borders(Borders::ALL).title(" Folders "))
            .highlight_symbol("› ")
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        popup,
        &mut state,
    );
}

/// Предпросмотр: последние письма папки и решение по черновику политики.
fn draw_preview(frame: &mut Frame<'_>, app: &App) {
    let (Some(detail), Some(rows)) = (app.detail.as_ref(), app.preview_rows()) else {
        return;
    };
    let folder = detail.preview.as_ref().map_or("", |p| p.folder.as_str());
    let basis = if detail.policy.is_dirty() {
        "by the UNSAVED rules"
    } else {
        "by the saved rules"
    };
    let area = frame.area();
    let popup = Rect {
        x: area.x + 2,
        y: area.y + 1,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(3),
    };
    frame.render_widget(Clear, popup);
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" Preview · {folder} · {basis} "));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    let [head, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    let rows = match rows {
        Ok(rows) => rows,
        Err(err) => {
            frame.render_widget(Paragraph::new(format!(" {err}")).red(), inner);
            return;
        }
    };
    let visible = rows.iter().filter(|r| r.decision.allowed).count();
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(format!(
                " {visible} of {} latest messages are visible to the agent.",
                rows.len()
            ))
            .bold(),
            Line::from(
                " Headers; texts only of messages that a text rule needs, kept in memory. \
                 Times are UTC.",
            )
            .dim(),
        ]),
        head,
    );
    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|row| {
            let mark = if row.decision.allowed {
                Span::from(" visible ").green().bold()
            } else {
                Span::from(" hidden  ").dim()
            };
            let text = format!(
                "{}  {:<28} {}  [{}]",
                row.date,
                row.from,
                row.subject,
                row.reason()
            );
            let text = if row.decision.allowed {
                Span::from(text)
            } else {
                Span::from(text).dim()
            };
            ListItem::new(Line::from(vec![mark, text]))
        })
        .collect();
    let selected = detail.preview.as_ref().map_or(0, |p| p.selected);
    let mut state = ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(
        List::new(items).highlight_style(Style::new().add_modifier(Modifier::REVERSED)),
        list,
        &mut state,
    );
}

fn draw_oauth(frame: &mut Frame<'_>, url: &str, redirect_uri: &str, opened: bool) {
    let area = frame.area();
    let popup = centered(area, area.width.saturating_sub(4), 14);
    frame.render_widget(Clear, popup);
    let lines = vec![
        Line::from(if opened {
            " The browser is open. Sign in and allow access; this window closes by itself."
        } else {
            " Open this address in a browser, sign in and allow access:"
        }),
        Line::from(""),
        Line::from(format!(" {url}")),
        Line::from(""),
        Line::from(format!(" The browser returns to {redirect_uri}")).dim(),
        Line::from(" Waiting up to 5 minutes. Esc cancels.").dim(),
    ];
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Sign in with the browser "),
        ),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::*;
    use crate::tui::app::tests::{account, data};

    fn render(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(140, 32)).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn app() -> App {
        let mut app = App::new();
        app.set_profiles(Ok(vec!["work".into()]), None);
        app.set_detail("work", data(Some(account())));
        app
    }

    #[test]
    fn renders_without_profiles() {
        let mut app = App::new();
        app.set_profiles(Ok(vec![]), None);
        assert!(render(&app).contains("Press n to create one"));
    }

    #[test]
    fn renders_mailbox_without_secret_values() {
        let mut app = app();
        app.focus = Focus::Details;
        let detail = app.detail.as_mut().unwrap();
        detail.mailbox.selected = detail
            .mailbox
            .rows()
            .iter()
            .position(|r| *r == Row::SetPassword)
            .unwrap();
        press(&mut app, KeyCode::Enter);
        for c in "s3cret-pass".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let screen = render(&app);
        assert!(screen.contains("imap.yandex.ru"), "{screen}");
        assert!(screen.contains("user@example.com"), "{screen}");
        assert!(screen.contains("App password"), "{screen}");
        assert!(screen.contains("not set"), "{screen}");
        assert!(screen.contains("•••••••••••"), "{screen}");
        assert!(!screen.contains("s3cret"), "{screen}");
    }

    #[test]
    fn renders_rules_with_and_or_and_checks() {
        let mut app = app();
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        for code in [
            KeyCode::Char('a'),
            KeyCode::Char('a'),
            KeyCode::Char('a'),
            KeyCode::Char('x'),
            KeyCode::Char('@'),
            KeyCode::Char('e'),
            KeyCode::Char('.'),
            KeyCode::Char('o'),
            KeyCode::Char('r'),
            KeyCode::Char('g'),
            KeyCode::Enter,
            KeyCode::Char('a'),
            KeyCode::Char('@'),
            KeyCode::Char('f'),
            KeyCode::Char('.'),
            KeyCode::Char('o'),
            KeyCode::Char('r'),
            KeyCode::Char('g'),
            KeyCode::Enter,
        ] {
            press(&mut app, code);
        }
        let screen = render(&app);
        assert!(screen.contains("condition 1"), "{screen}");
        assert!(screen.contains("OR \"@f.org\""), "{screen}");
        assert!(screen.contains("Verified sender only"), "{screen}");
        assert!(screen.contains("anyone writing the message"), "{screen}");
        assert!(screen.contains("unsaved changes"), "{screen}");

        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Esc);
        let screen = render(&app);
        assert!(screen.contains("AND"), "{screen}");
        assert!(
            screen.contains("Sender matches \"x@e.org\" OR \"@f.org\""),
            "{screen}"
        );

        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Esc);
        let screen = render(&app);
        assert!(screen.contains("By rules"), "{screen}");
        assert!(screen.contains("   OR"), "{screen}");
        assert!(screen.contains("[x] Rule 1"), "{screen}");
        assert!(screen.contains("rule 1 (rule-1), condition 2"), "{screen}");
    }

    #[test]
    fn renders_allow_all_warning() {
        let mut app = app();
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        press(&mut app, KeyCode::Enter);
        let screen = render(&app);
        assert!(screen.contains("EVERY message"), "{screen}");
        press(&mut app, KeyCode::Char('y'));
        let screen = render(&app);
        assert!(screen.contains("Allow all"), "{screen}");
        assert!(screen.contains("every message is available"), "{screen}");
    }

    #[test]
    fn renders_oauth_window_and_clients() {
        let mut app = app();
        app.prompt = Some(Prompt::OAuth {
            url: "https://oauth.example.com/authorize?client_id=x".into(),
            redirect_uri: "http://127.0.0.1:5555/".into(),
            opened: false,
        });
        let screen = render(&app);
        assert!(
            screen.contains("https://oauth.example.com/authorize"),
            "{screen}"
        );
        app.prompt = None;
        app.tab = Tab::Agents;
        assert!(render(&app).contains("mail-mcp connect claude-code --profile work"));

        // Прежняя запись: то же, что скажет `serve`, и как исправить вручную.
        let json = r#"{"mcpServers": {"mail": {"command": "mail-mcp",
            "args": ["serve", "--profile", "gone", "--log-level", "debug"]}}}"#;
        app.clients.entries = registrations::claude_json(json, &crate::clients::IDENTITY)
            .unwrap()
            .into_iter()
            .map(|registration| crate::tui::backend::ClientEntry {
                registration,
                repair: Err("edit the config".into()),
            })
            .collect();
        app.client_message = Some("Claude Code now runs something".into());
        let screen = render(&app);
        for text in [
            "profile `gone` does not exist",
            "runs without its tools",
            "`--log-level debug`",
            "By hand only: edit the config",
            "Claude Code now runs something",
        ] {
            assert!(screen.contains(text), "{text}: {screen}");
        }
    }

    /// Полоса групп показывает счётчик и все группы — включая группы из связок, которых
    /// нет в манифесте (`default` прежних версий); у агента видны галочки групп.
    #[test]
    fn renders_group_strip_and_agent_checkboxes() {
        let mut app = app();
        app.focus = Focus::Details;
        app.set_groups(Ok(vec![
            crate::tui::app::GroupTab {
                name: "Stripe".into(),
                saved: true,
                referenced: false,
            },
            crate::tui::app::GroupTab {
                name: "default".into(),
                saved: false,
                referenced: true,
            },
        ]));
        app.tab = Tab::Groups;
        let screen = render(&app);
        assert!(screen.contains("Group 1/2:"), "{screen}");
        assert!(screen.contains("Stripe"), "{screen}");
        // `default` из связки виден, даже если записи в манифесте нет.
        assert!(screen.contains("default"), "{screen}");
        assert!(screen.contains("+ bound to agents"), "{screen}");

        // Вкладка Agents: галочки групп выбранного агента.
        let entry = crate::agents::AgentEntry {
            key: "claude".into(),
            record: crate::agents::AgentRecord {
                exe: None,
                chain: Vec::new(),
                known: true,
                first_seen: 1,
                last_seen: 1,
            },
            groups: vec!["default".into()],
        };
        app.set_agents("work", Ok(vec![entry]));
        app.tab = Tab::Agents;
        let screen = render(&app);
        assert!(screen.contains("Groups of the selected agent"), "{screen}");
        assert!(
            screen.contains("Enter or Space: check the groups"),
            "{screen}"
        );
        press(&mut app, KeyCode::Enter);
        let screen = render(&app);
        assert!(screen.contains("Groups of `claude`"), "{screen}");
        assert!(screen.contains("[x] default"), "{screen}");
        assert!(screen.contains("[ ] Stripe"), "{screen}");
    }

    /// Вопрос «y/n» виден, даже если строки длиннее экрана.
    #[test]
    fn long_confirmations_keep_the_question_visible() {
        let mut app = app();
        app.prompt = Some(Prompt::Confirm {
            lines: vec!["word ".repeat(60), "(y/n)".into()],
            action: crate::tui::app::ConfirmAction::DiscardAndQuit,
        });
        assert!(render(&app).contains("(y/n)"));
    }

    #[test]
    fn renders_preview_by_the_draft() {
        let mut app = app();
        app.set_preview("work", "INBOX", Ok(crate::tui::preview::tests::data()));
        let screen = render(&app);
        assert!(screen.contains("0 of 3 latest messages"), "{screen}");
        assert!(screen.contains("by the saved rules"), "{screen}");
        app.detail
            .as_mut()
            .unwrap()
            .policy
            .draft
            .rules
            .push(crate::tui::preview::tests::verified_rule());
        let screen = render(&app);
        assert!(screen.contains("1 of 3 latest messages"), "{screen}");
        assert!(screen.contains("by the UNSAVED rules"), "{screen}");
        let line = |subject: &str| {
            screen
                .lines()
                .find(|l| l.contains(subject))
                .unwrap_or_default()
                .to_owned()
        };
        assert!(line("Report").contains("visible"), "{screen}");
        assert!(line("Report").contains("[rule: Boss]"), "{screen}");
        assert!(line("Spoofed").contains("hidden"), "{screen}");
        assert!(line("Spoofed").contains("[no rule matches]"), "{screen}");
    }

    #[test]
    fn renders_marks_and_import() {
        use mail_mcp_core::policy::marks::message_mark;

        let mut app = app();
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        assert!(render(&app).contains("No marked messages"));
        let headers = crate::tui::marks::tests::mail("INBOX", 1, "a@example.com", "Plan", &[]);
        let mark = message_mark("mark-1".into(), &headers, 0).unwrap();
        app.detail.as_mut().unwrap().policy.draft.marks.push(mark);
        let screen = render(&app);
        assert!(screen.contains("1 message(s) marked by hand"), "{screen}");
        app.prompt = Some(Prompt::Marks { selected: 0 });
        let screen = render(&app);
        assert!(
            screen.contains("[message] \"Plan\"  1 message(s) in INBOX"),
            "{screen}"
        );
        assert!(screen.contains("r new replies"), "{screen}");
        app.prompt = Some(Prompt::Import(Box::new(crate::tui::transfer::ImportView {
            profile: "work".into(),
            path: "rules.json".into(),
            rules: vec![crate::tui::preview::tests::verified_rule()],
            replace: false,
            scroll: 0,
        })));
        let screen = render(&app);
        assert!(screen.contains("Import rules · rules.json"), "{screen}");
        assert!(screen.contains("+ Boss: Sender matches"), "{screen}");
        assert!(screen.contains("asks for Touch ID"), "{screen}");
    }

    #[test]
    fn verified_sender_flag_explains_domain_only() {
        let mut app = app();
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Char('a'));
        let screen = render(&app);
        assert!(
            screen.contains("confirms only the sender's DOMAIN"),
            "{screen}"
        );
    }

    #[test]
    fn unapproved_mailbox_is_not_shown_as_saved() {
        let mut app = App::new();
        app.set_profiles(Ok(vec!["work".into()]), None);
        let mut loaded = data(None);
        loaded.file = Some(crate::profiles::Profile::new(account()));
        loaded.unapproved_account = Some(account());
        app.set_detail("work", loaded);
        let screen = render(&app);
        assert!(screen.contains("not approved: save to approve"), "{screen}");
        assert!(screen.contains("user@example.com"), "{screen}");
    }

    #[test]
    fn condition_editor_shows_regex_errors_and_matches() {
        let mut app = app();
        app.tab = Tab::Groups;
        app.focus = Focus::Details;
        let detail = app.detail.as_mut().unwrap();
        let mut rule = crate::tui::preview::tests::verified_rule();
        rule.conditions.push(mail_mcp_core::policy::Condition {
            field: Field::Subject,
            op: mail_mcp_core::policy::Op::MatchesRegex,
            values: vec!["(unclosed".into(), "^(report|weekly)$".into()],
            require_verified: false,
            include_subfolders: false,
        });
        detail.policy.draft.rules.push(rule);
        detail.policy.view = View::Condition {
            rule: 0,
            condition: 1,
            selected: 0,
        };
        let screen = render(&app);
        assert!(screen.contains("Check: matches regex"), "{screen}");
        assert!(
            screen.contains("✗ invalid regular expression: unclosed group"),
            "{screen}"
        );
        assert!(
            screen.contains("the regular expression is not valid"),
            "{screen}"
        );
        assert!(screen.contains("v: load the preview"), "{screen}");

        app.set_preview("work", "INBOX", Ok(crate::tui::preview::tests::data()));
        app.prompt = None;
        let screen = render(&app);
        assert!(
            screen.contains("Preview of `INBOX`: holds for 2 of 3 loaded messages"),
            "{screen}"
        );
        assert!(screen.contains("· Weekly"), "{screen}");
    }
}
