//! Ввод и вывод интерактивных команд (`connect`): трейт, чтобы сценарии проверялись тестами
//! без терминала. Учётные данные здесь не вводятся: это делает только TUI.

use std::io::{self, BufRead, Write};

pub trait Ui {
    /// Выводит строку пользователю.
    fn say(&mut self, line: &str);
    /// Вопрос «да/нет»; пустой ответ — `default`. EOF на stdin считается отказом.
    fn confirm(&mut self, question: &str, default: bool) -> io::Result<bool>;
}

/// Разбирает ответ на вопрос «да/нет». `None` — ответ не распознан.
pub fn parse_yes_no(answer: &str, default: bool) -> Option<bool> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "" => Some(default),
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// Терминал: вывод в stdout, ответы — строкой из stdin.
#[derive(Debug, Default)]
pub struct TerminalUi;

impl Ui for TerminalUi {
    fn say(&mut self, line: &str) {
        println!("{line}");
    }

    fn confirm(&mut self, question: &str, default: bool) -> io::Result<bool> {
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        loop {
            print!("{question} {hint} ");
            io::stdout().flush()?;
            let mut answer = String::new();
            // EOF (stdin не терминал) — отказ, а не ответ по умолчанию.
            if io::stdin().lock().read_line(&mut answer)? == 0 {
                println!();
                return Ok(false);
            }
            match parse_yes_no(&answer, default) {
                Some(value) => return Ok(value),
                None => println!("Please answer y or n."),
            }
        }
    }
}

/// Вывод в память без вопросов: для действий из TUI, где терминал занят интерфейсом.
/// Вопрос «да/нет» — отказ.
#[derive(Debug, Default)]
pub struct CaptureUi {
    pub lines: Vec<String>,
}

impl Ui for CaptureUi {
    fn say(&mut self, line: &str) {
        self.lines.push(line.to_owned());
    }

    fn confirm(&mut self, _question: &str, _default: bool) -> io::Result<bool> {
        Ok(false)
    }
}

#[cfg(test)]
pub mod testing {
    use std::collections::VecDeque;

    use super::*;

    /// Заранее заданные ответы; весь вывод и вопросы сохраняются.
    #[derive(Debug, Default)]
    pub struct ScriptedUi {
        /// Ответы на вопросы «да/нет» (`y`, `n`, пусто), по порядку.
        pub answers: VecDeque<String>,
        pub output: Vec<String>,
        pub questions: Vec<String>,
    }

    impl ScriptedUi {
        pub fn answering(values: &[&str]) -> Self {
            Self {
                answers: values.iter().map(|value| (*value).to_owned()).collect(),
                ..Default::default()
            }
        }

        pub fn text(&self) -> String {
            self.output.join("\n")
        }
    }

    impl Ui for ScriptedUi {
        fn say(&mut self, line: &str) {
            self.output.push(line.to_owned());
        }

        fn confirm(&mut self, question: &str, default: bool) -> io::Result<bool> {
            self.questions.push(question.to_owned());
            let answer = self.answers.pop_front().ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "no answer scripted")
            })?;
            parse_yes_no(&answer, default).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "unexpected yes/no answer")
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yes_no_answers() {
        assert_eq!(parse_yes_no("", true), Some(true));
        assert_eq!(parse_yes_no(" ", false), Some(false));
        assert_eq!(parse_yes_no("Y", false), Some(true));
        assert_eq!(parse_yes_no("No", true), Some(false));
        assert_eq!(parse_yes_no("maybe", true), None);
        let mut ui = CaptureUi::default();
        ui.say("hello");
        assert!(!ui.confirm("ok?", true).unwrap());
        assert_eq!(ui.lines, ["hello"]);
    }
}
