//! Строка ввода внизу экрана и скрытое значение (пароль приложения, секрет клиента OAuth).

use std::fmt;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::Zeroizing;

/// Скрытое значение: не показывается в `Debug` и затирается в памяти при освобождении.
#[derive(Clone, Default)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[hidden]")
    }
}

impl PartialEq for SecretText {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

/// Чем кончилась клавиша в строке ввода.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputOutcome {
    /// Ввод продолжается.
    Editing,
    /// Enter: значение принято.
    Submit,
    /// Esc: ввод отменён.
    Cancel,
}

/// Однострочный ввод. Скрытый ввод (`secret`) хранит значение в [`SecretText`] и на экране
/// показывается точками; в остальном поведение одинаковое.
#[derive(Debug, Clone, PartialEq)]
pub struct TextInput {
    pub label: String,
    value: SecretText,
    pub secret: bool,
}

impl TextInput {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: SecretText::new(value),
            secret: false,
        }
    }

    /// Скрытый ввод, всегда пустой в начале: прежнее значение в TUI не читается.
    pub fn secret(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: SecretText::default(),
            secret: true,
        }
    }

    /// Обычное значение (для скрытого ввода не используется: см. [`TextInput::take_secret`]).
    pub fn value(&self) -> &str {
        self.value.as_str()
    }

    /// Значение скрытого ввода; строка ввода после этого пуста.
    pub fn take_secret(&mut self) -> SecretText {
        std::mem::take(&mut self.value)
    }

    /// Текст для экрана: скрытое значение — точками.
    pub fn display(&self) -> String {
        if self.secret {
            "•".repeat(self.value.as_str().chars().count())
        } else {
            self.value.as_str().to_owned()
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> InputOutcome {
        match key.code {
            KeyCode::Enter => InputOutcome::Submit,
            KeyCode::Esc => InputOutcome::Cancel,
            KeyCode::Backspace => {
                self.edit(|text| {
                    text.pop();
                });
                InputOutcome::Editing
            }
            // Ctrl+U — очистить строку, как в терминале.
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.edit(String::clear);
                InputOutcome::Editing
            }
            KeyCode::Char(c)
                if !c.is_control()
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.edit(|text| text.push(c));
                InputOutcome::Editing
            }
            _ => InputOutcome::Editing,
        }
    }

    /// Правка без лишних копий: значение остаётся в затираемом буфере.
    fn edit(&mut self, change: impl FnOnce(&mut String)) {
        change(&mut self.value.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn type_text(input: &mut TextInput, text: &str) {
        for c in text.chars() {
            assert_eq!(
                input.handle_key(key(KeyCode::Char(c))),
                InputOutcome::Editing
            );
        }
    }

    #[test]
    fn edits_and_submits() {
        let mut input = TextInput::new("name", "ab");
        type_text(&mut input, "cd");
        input.handle_key(key(KeyCode::Backspace));
        assert_eq!(input.value(), "abc");
        assert_eq!(input.handle_key(key(KeyCode::Enter)), InputOutcome::Submit);
        input.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(input.value(), "");
        assert_eq!(input.handle_key(key(KeyCode::Esc)), InputOutcome::Cancel);
    }

    #[test]
    fn secret_input_is_hidden() {
        let mut input = TextInput::secret("password");
        type_text(&mut input, "pa55");
        assert_eq!(input.display(), "••••");
        assert!(!format!("{input:?}").contains("pa55"));
        let secret = input.take_secret();
        assert_eq!(secret.as_str(), "pa55");
        assert_eq!(format!("{secret:?}"), "[hidden]");
        assert_eq!(input.display(), "");
    }
}
