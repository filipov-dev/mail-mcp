//! Журнал выдачи в файле JSON Lines: одна запись — одна строка, файл на профиль.
//!
//! Внутри процесса запись и чистка идут под одной блокировкой. Несколько процессов (сервер и
//! `call`) могут дописывать один файл: каждая запись — одна короткая строка, записанная
//! одним вызовом в режиме добавления, поэтому строки не перемешиваются. Чистка переписывает
//! файл через временный файл и переименование; дописанное другим процессом во время чистки
//! переносится в новый файл (см. [`FileJournal::prune`]).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use super::{Journal, JournalEntry, JournalError, JournalFilter};

/// Журнал выдачи в файле JSON Lines. Путь задаёт вызывающий (один файл на профиль); каталог
/// и файл создаются при первой записи, файл — с правами 0600 на unix.
#[derive(Debug)]
pub struct FileJournal {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileJournal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    /// Путь файла журнала.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        // Блокировка ничего не защищает, кроме очерёдности: после паники в другом потоке
        // файл остаётся согласованным (строки дописываются целиком).
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn error(&self, action: &str, err: impl std::fmt::Display) -> JournalError {
        JournalError(format!("{action} {}: {err}", self.path.display()))
    }

    fn create_parent(&self) -> Result<(), JournalError> {
        let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(());
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .map_err(|e| self.error("cannot create the directory of", e))
    }

    /// Открыть файл для дописывания (создать с правами 0600).
    fn open_append(&self) -> Result<File, JournalError> {
        self.create_parent()?;
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&self.path)
            .map_err(|e| self.error("cannot open", e))?;
        restrict_permissions(&file).map_err(|e| self.error("cannot set permissions of", e))?;
        Ok(file)
    }

    /// Все разобранные записи в порядке файла; битые строки пропускаются.
    fn read_entries(&self) -> Result<Vec<JournalEntry>, JournalError> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(self.error("cannot open", e)),
        };
        let mut entries = Vec::new();
        for line in BufReader::new(file).split(b'\n') {
            let line = line.map_err(|e| self.error("cannot read", e))?;
            if let Some(entry) = parse_line(&line) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

/// Запись из строки; `None` для пустой или битой строки.
fn parse_line(line: &[u8]) -> Option<JournalEntry> {
    let line = line.trim_ascii();
    if line.is_empty() {
        return None;
    }
    serde_json::from_slice(line).ok()
}

/// Оставить права только владельцу, если файл был создан с другими (например, раньше).
fn restrict_permissions(file: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = file.metadata()?.permissions();
        if permissions.mode() & 0o077 != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

/// Заканчивается ли файл переводом строки (пустой — тоже да).
fn ends_with_newline(file: &mut File) -> std::io::Result<bool> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::Start(len - 1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

fn matches(entry: &JournalEntry, filter: &JournalFilter) -> bool {
    if filter.since.is_some_and(|since| entry.time < since) {
        return false;
    }
    if filter.tool.as_ref().is_some_and(|tool| entry.tool != *tool) {
        return false;
    }
    if let Some(sender) = filter.sender.as_deref() {
        let sender = sender.trim().to_lowercase();
        let from = entry
            .message
            .as_ref()
            .and_then(|m| m.from.as_deref())
            .map(str::to_lowercase);
        if !from.is_some_and(|from| from.contains(&sender)) {
            return false;
        }
    }
    true
}

impl Journal for FileJournal {
    fn record(&self, entry: &JournalEntry) -> Result<(), JournalError> {
        let mut line =
            serde_json::to_vec(entry).map_err(|e| self.error("cannot encode an entry for", e))?;
        line.push(b'\n');
        let _guard = self.guard();
        let mut file = self.open_append()?;
        // Если прошлая запись оборвалась на середине строки, новая начинается с новой
        // строки: иначе битой стала бы и она. Другой процесс, дописывающий файл в тот же
        // момент, может показать размер раньше данных — тогда появится лишняя пустая
        // строка; при чтении она пропускается.
        if !ends_with_newline(&mut file).map_err(|e| self.error("cannot read", e))? {
            line.insert(0, b'\n');
        }
        file.write_all(&line)
            .map_err(|e| self.error("cannot write", e))?;
        file.sync_data().map_err(|e| self.error("cannot sync", e))
    }

    fn list(&self, filter: &JournalFilter) -> Result<Vec<JournalEntry>, JournalError> {
        let entries = {
            let _guard = self.guard();
            self.read_entries()?
        };
        // Новые первыми; при равном времени — позже записанные первыми.
        let mut entries: Vec<_> = entries
            .into_iter()
            .rev()
            .filter(|e| matches(e, filter))
            .collect();
        entries.sort_by_key(|e| std::cmp::Reverse(e.time));
        if let Some(limit) = filter.limit {
            entries.truncate(limit);
        }
        Ok(entries)
    }

    /// Переписать файл без записей старше `before` (временный файл рядом, `fsync`,
    /// переименование). Битые строки при этом выбрасываются и в число удалённых не входят.
    ///
    /// Если другой процесс дописал строки, пока шла чистка, они переносятся в новый файл
    /// перед переименованием. Узкое окно между последней проверкой и переименованием
    /// остаётся: чистка — редкая ручная операция.
    fn prune(&self, before: i64) -> Result<usize, JournalError> {
        let _guard = self.guard();
        let mut source = match File::open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(self.error("cannot open", e)),
        };
        let mut content = Vec::new();
        source
            .read_to_end(&mut content)
            .map_err(|e| self.error("cannot read", e))?;

        let tmp_path = tmp_path(&self.path);
        let result = (|| {
            // Незаконченная последняя строка (её могут как раз дописывать) разбирается
            // вместе с тем, что допишут дальше.
            let complete = content
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |i| i + 1);
            let mut rest = content.split_off(complete);
            let mut kept = Vec::with_capacity(content.len());
            let mut removed = keep_since(&content, before, &mut kept);
            let mut tmp = create_new_private(&tmp_path)
                .map_err(|e| self.error("cannot create a temporary file for", e))?;
            tmp.write_all(&kept)
                .map_err(|e| self.error("cannot write a temporary file for", e))?;
            // Дописанное другими процессами, пока шла чистка.
            source
                .read_to_end(&mut rest)
                .map_err(|e| self.error("cannot read", e))?;
            kept.clear();
            removed += keep_since(&rest, before, &mut kept);
            tmp.write_all(&kept)
                .map_err(|e| self.error("cannot write a temporary file for", e))?;
            tmp.sync_all()
                .map_err(|e| self.error("cannot sync a temporary file for", e))?;
            fs::rename(&tmp_path, &self.path).map_err(|e| self.error("cannot replace", e))?;
            sync_parent(&self.path);
            Ok(removed)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }
}

/// Дописать в `kept` строки записей не старше `before`; число отброшенных старых записей.
/// Битые строки отбрасываются и не считаются.
fn keep_since(content: &[u8], before: i64, kept: &mut Vec<u8>) -> usize {
    let mut removed = 0;
    for line in content.split(|b| *b == b'\n') {
        match parse_line(line) {
            Some(entry) if entry.time < before => removed += 1,
            Some(_) => {
                kept.extend_from_slice(line.trim_ascii());
                kept.push(b'\n');
            }
            None => {}
        }
    }
    removed
}

/// Временный файл рядом с журналом (то же устройство — переименование атомарно).
fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{}.tmp", std::process::id()));
    path.with_file_name(name)
}

/// Создать новый файл с правами 0600; существующий (остаток прошлой чистки) заменяется.
fn create_new_private(path: &Path) -> std::io::Result<File> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// `fsync` каталога после переименования (на unix); ошибка не мешает: файл уже заменён.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}
