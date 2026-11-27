//! Куда `save_attachment` может записать вложение.
//!
//! Разрешённые каталоги приходят из [`crate::server::ServerConfig::allowed_dirs`] (рабочий,
//! временный и `allow_path` профиля). Каталоги и путь канонизируются (`canonicalize`), поэтому
//! выход через `..` и символические ссылки обнаруживается по реальному пути. Существующий
//! файл (и символическая ссылка) не перезаписывается: файл создаётся с `create_new`, то есть
//! атомарно проверяется и отсутствие файла.
//!
//! Имя файла из письма (`AttachmentInfo::filename`) не доверенное: из него берётся только
//! последний компонент без разделителей, управляющих символов и ведущих точек.

use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::ToolError;

/// Максимальная длина имени файла, взятого из письма, в символах.
const MAX_FILE_NAME_CHARS: usize = 120;

/// Разрешённые каталоги для записи вложений.
#[derive(Debug, Clone)]
pub struct SaveDirs {
    /// Канонические пути без дубликатов.
    roots: Vec<PathBuf>,
    /// Каталог для относительных путей.
    base_dir: Option<PathBuf>,
}

impl SaveDirs {
    /// Недоступные каталоги пропускаются с предупреждением в stderr.
    pub fn new(dirs: &[PathBuf], base_dir: Option<PathBuf>) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();
        for dir in dirs {
            match dir.canonicalize() {
                Ok(canonical) if canonical.is_dir() => {
                    if !roots.contains(&canonical) {
                        roots.push(canonical);
                    }
                }
                Ok(_) => tracing::warn!(dir = %dir.display(), "разрешённый путь не каталог"),
                Err(err) => {
                    tracing::warn!(dir = %dir.display(), %err, "разрешённый каталог недоступен")
                }
            }
        }
        Self { roots, base_dir }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Список каталогов для сообщений и инструкций.
    pub fn describe(&self) -> String {
        if self.roots.is_empty() {
            return "none".to_owned();
        }
        self.roots
            .iter()
            .map(|root| display_path(root))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Путь нового файла для вложения.
    ///
    /// `save_to` — путь файла или существующего каталога; в каталог файл кладётся под
    /// очищенным именем из письма (или `attachment-<номер>`). Каталог должен лежать внутри
    /// разрешённого, файла с таким именем быть не должно. Возвращает путь вида
    /// `<канонический каталог>/<имя файла>`.
    pub fn target(
        &self,
        save_to: &str,
        attachment_name: Option<&str>,
        index: usize,
    ) -> Result<PathBuf, ToolError> {
        let absolute = self.absolute(save_to)?;
        let (dir, file_name) = if absolute.is_dir() {
            (absolute, safe_file_name(attachment_name, index))
        } else {
            let file_name = match absolute.components().next_back() {
                Some(Component::Normal(name)) => name.to_string_lossy().into_owned(),
                _ => {
                    return Err(ToolError::new(format!(
                        "`{save_to}` must end with a file name or be an existing directory"
                    )));
                }
            };
            let parent = absolute
                .parent()
                .ok_or_else(|| ToolError::new(format!("`{save_to}` has no parent directory")))?
                .to_path_buf();
            (parent, file_name)
        };
        let dir = dir.canonicalize().map_err(|err| io_error(save_to, &err))?;
        if !self.roots.iter().any(|root| dir.starts_with(root)) {
            return Err(ToolError::new(format!(
                "`{save_to}` is outside the allowed directories ({}); the user can allow more \
                 directories in the profile settings",
                self.describe()
            )));
        }
        let target = dir.join(&file_name);
        if target.symlink_metadata().is_ok() {
            return Err(ToolError::new(format!(
                "`{}` already exists; choose a new file name (existing files are never \
                 overwritten)",
                display_path(&target)
            )));
        }
        Ok(target)
    }

    fn absolute(&self, path: &str) -> Result<PathBuf, ToolError> {
        if path.trim().is_empty() {
            return Err(ToolError::new("argument `save_to` is empty"));
        }
        if self.roots.is_empty() {
            return Err(ToolError::new(
                "saving attachments is not available: no allowed directories are configured",
            ));
        }
        // На Windows канонические корни — verbatim-пути (`\\?\C:\…`), в которых `/` не
        // разделитель; Windows и так принимает `/`, смысл пути не меняется.
        #[cfg(windows)]
        let path = &path.replace('/', "\\");
        let path = Path::new(path);
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        match &self.base_dir {
            Some(base) => Ok(base.join(path)),
            None => Err(ToolError::new(format!(
                "`{}` is not an absolute path",
                path.display()
            ))),
        }
    }
}

/// Записывает новый файл; существующий файл не перезаписывается.
pub async fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let shown = display_path(path);
    let mut file = options.open(path).await.map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            ToolError::new(format!(
                "`{shown}` already exists; choose a new file name (existing files are never \
                 overwritten)"
            ))
        } else {
            io_error(&shown, &err)
        }
    })?;
    use tokio::io::AsyncWriteExt as _;
    let written = async {
        file.write_all(bytes).await?;
        file.flush().await
    }
    .await;
    if let Err(err) = written {
        drop(file);
        // Недописанный файл удаляем: он создан этим вызовом.
        let _ = tokio::fs::remove_file(path).await;
        return Err(io_error(&shown, &err));
    }
    Ok(())
}

/// Безопасное имя файла из имени вложения: последний компонент пути без управляющих
/// символов, разделителей и символов, запрещённых в Windows; без ведущих точек и пробелов.
/// Пустое или зарезервированное имя заменяется на `attachment-<номер>`.
pub fn safe_file_name(name: Option<&str>, index: usize) -> String {
    let fallback = || format!("attachment-{index}");
    let Some(name) = name else {
        return fallback();
    };
    // Последний компонент по обоим разделителям.
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = last
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .take(MAX_FILE_NAME_CHARS)
        .collect();
    let cleaned = cleaned
        .trim_start_matches(['.', ' '])
        .trim_end_matches(['.', ' '])
        .to_owned();
    if cleaned.is_empty() || is_reserved_windows_name(&cleaned) {
        return fallback();
    }
    cleaned
}

/// Имена устройств Windows (`CON`, `NUL`, `COM1`…), в том числе с расширением.
fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes().get(3).is_some_and(|b| b.is_ascii_digit()))
}

fn io_error(path: &str, err: &io::Error) -> ToolError {
    let reason = match err.kind() {
        io::ErrorKind::NotFound => "does not exist".to_owned(),
        io::ErrorKind::PermissionDenied => "is not accessible (permission denied)".to_owned(),
        _ => format!("is not accessible: {err}"),
    };
    ToolError::new(format!("`{path}` {reason}"))
}

/// Путь для сообщений: без verbatim-префикса Windows (`\\?\`).
pub fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = text.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_sanitized() {
        assert_eq!(safe_file_name(Some("report.pdf"), 0), "report.pdf");
        assert_eq!(safe_file_name(Some("../../etc/passwd"), 1), "passwd");
        assert_eq!(safe_file_name(Some("..\\..\\x.exe"), 1), "x.exe");
        assert_eq!(safe_file_name(Some(".."), 2), "attachment-2");
        assert_eq!(safe_file_name(Some(".bashrc"), 3), "bashrc");
        assert_eq!(safe_file_name(Some("a\u{0}b\nc.txt"), 0), "a_b_c.txt");
        assert_eq!(safe_file_name(Some("C:evil.txt"), 0), "C_evil.txt");
        assert_eq!(safe_file_name(Some("CON.txt"), 4), "attachment-4");
        assert_eq!(safe_file_name(Some("com1"), 4), "attachment-4");
        assert_eq!(safe_file_name(Some("Отчёт.docx"), 0), "Отчёт.docx");
        assert_eq!(safe_file_name(None, 5), "attachment-5");
        assert_eq!(safe_file_name(Some("dir/"), 6), "attachment-6");
        assert!(safe_file_name(Some(&"a".repeat(1000)), 0).chars().count() <= MAX_FILE_NAME_CHARS);
    }
}
