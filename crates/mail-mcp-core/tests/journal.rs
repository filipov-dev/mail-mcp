//! Журнал выдачи в файле: запись, отбор, чистка, права файла, битые строки.

use std::fs;
use std::io::Write;
use std::sync::Arc;

use mail_mcp_core::journal::{FileJournal, Journal, JournalEntry, JournalFilter, JournalMessage};
use mail_mcp_core::policy::{Mode, Reason};

fn entry(time: i64, tool: &str, from: Option<&str>) -> JournalEntry {
    JournalEntry {
        time,
        profile: "work".into(),
        tool: tool.into(),
        mode: Mode::Rules,
        message: from.map(|from| JournalMessage {
            message_id: Some(format!("id-{time}@example.com")),
            folder: "INBOX".into(),
            from: Some(from.into()),
            subject: Some("Счёт за март".into()),
            reason: Reason::Rule {
                id: "r1".into(),
                name: "Бухгалтерия".into(),
            },
        }),
        query: None,
        count: None,
    }
}

fn search(time: i64, count: usize) -> JournalEntry {
    JournalEntry {
        time,
        profile: "work".into(),
        tool: "search_messages".into(),
        mode: Mode::All,
        message: None,
        query: Some("from:boss".into()),
        count: Some(count),
    }
}

fn times(entries: &[JournalEntry]) -> Vec<i64> {
    entries.iter().map(|e| e.time).collect()
}

fn all() -> JournalFilter {
    JournalFilter::default()
}

#[test]
fn record_creates_directory_and_lists_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal").join("work.jsonl");
    let journal = FileJournal::new(&path);
    assert_eq!(journal.path(), path);
    assert_eq!(journal.list(&all()).unwrap(), vec![]);

    let first = entry(100, "get_message", Some("Boss <boss@example.com>"));
    journal.record(&first).unwrap();
    journal.record(&search(300, 2)).unwrap();
    journal
        .record(&entry(200, "get_message", Some("a@example.org")))
        .unwrap();

    let entries = journal.list(&all()).unwrap();
    assert_eq!(times(&entries), vec![300, 200, 100]);
    assert_eq!(entries[2], first);
    assert_eq!(entries[0].count, Some(2));

    // JSON Lines: одна запись — одна строка.
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 3);
    assert!(text.ends_with('\n'));
    for line in text.lines() {
        let _: JournalEntry = serde_json::from_str(line).unwrap();
    }
}

#[test]
fn equal_times_keep_reverse_write_order() {
    let dir = tempfile::tempdir().unwrap();
    let journal = FileJournal::new(dir.path().join("j.jsonl"));
    journal.record(&entry(5, "a", None)).unwrap();
    journal.record(&entry(5, "b", None)).unwrap();
    journal.record(&entry(5, "c", None)).unwrap();
    let tools: Vec<_> = journal
        .list(&all())
        .unwrap()
        .into_iter()
        .map(|e| e.tool)
        .collect();
    assert_eq!(tools, vec!["c", "b", "a"]);
}

#[test]
fn filters() {
    let dir = tempfile::tempdir().unwrap();
    let journal = FileJournal::new(dir.path().join("j.jsonl"));
    journal
        .record(&entry(10, "get_message", Some("Boss <Boss@Example.com>")))
        .unwrap();
    journal
        .record(&entry(20, "get_message", Some("other@example.org")))
        .unwrap();
    journal.record(&search(30, 5)).unwrap();
    journal
        .record(&entry(40, "call", Some("boss@example.com")))
        .unwrap();

    let since = JournalFilter {
        since: Some(20),
        ..all()
    };
    assert_eq!(times(&journal.list(&since).unwrap()), vec![40, 30, 20]);

    let tool = JournalFilter {
        tool: Some("get_message".into()),
        ..all()
    };
    assert_eq!(times(&journal.list(&tool).unwrap()), vec![20, 10]);

    // Подстрока отправителя без учёта регистра; записи без письма не подходят.
    let sender = JournalFilter {
        sender: Some("BOSS@example".into()),
        ..all()
    };
    assert_eq!(times(&journal.list(&sender).unwrap()), vec![40, 10]);

    let limit = JournalFilter {
        limit: Some(2),
        ..all()
    };
    assert_eq!(times(&journal.list(&limit).unwrap()), vec![40, 30]);

    let combined = JournalFilter {
        since: Some(5),
        tool: Some("get_message".into()),
        sender: Some("boss".into()),
        limit: Some(1),
    };
    assert_eq!(times(&journal.list(&combined).unwrap()), vec![10]);

    let none = JournalFilter {
        limit: Some(0),
        ..all()
    };
    assert_eq!(journal.list(&none).unwrap(), vec![]);
}

#[test]
fn broken_lines_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.jsonl");
    let journal = FileJournal::new(&path);
    journal.record(&entry(1, "get_message", None)).unwrap();
    {
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"not json\n\n{\"time\": \"x\"}\n   \n\xff\xfe\n")
            .unwrap();
        // Оборванная запись без перевода строки.
        file.write_all(b"{\"time\": 3, \"prof").unwrap();
    }
    // Новая запись начинается с новой строки и не портится.
    journal.record(&entry(2, "get_message", None)).unwrap();
    assert_eq!(times(&journal.list(&all()).unwrap()), vec![2, 1]);
}

#[test]
fn prune_removes_old_entries() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.jsonl");
    let journal = FileJournal::new(&path);
    assert_eq!(journal.prune(100).unwrap(), 0);
    assert!(!path.exists());

    for time in [10, 50, 100, 150] {
        journal
            .record(&entry(time, "get_message", Some("a@example.com")))
            .unwrap();
    }
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"garbage\n")
        .unwrap();

    assert_eq!(journal.prune(100).unwrap(), 2);
    assert_eq!(times(&journal.list(&all()).unwrap()), vec![150, 100]);
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(!text.contains("garbage"));
    // Временных файлов не осталось.
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("j.jsonl")]);

    assert_eq!(journal.prune(100).unwrap(), 0);
    assert_eq!(journal.prune(1000).unwrap(), 2);
    assert_eq!(journal.list(&all()).unwrap(), vec![]);
    // Запись после полной чистки.
    journal.record(&entry(2000, "call", None)).unwrap();
    assert_eq!(times(&journal.list(&all()).unwrap()), vec![2000]);
}

#[test]
fn prune_keeps_unfinished_last_line_if_it_parses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.jsonl");
    let journal = FileJournal::new(&path);
    journal.record(&entry(1, "a", None)).unwrap();
    let mut line = serde_json::to_vec(&entry(500, "b", None)).unwrap();
    // Последняя строка без перевода строки.
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&line)
        .unwrap();
    assert_eq!(journal.prune(10).unwrap(), 1);
    assert_eq!(times(&journal.list(&all()).unwrap()), vec![500]);
    line.push(b'\n');
    assert_eq!(fs::read(&path).unwrap(), line);
}

#[cfg(unix)]
#[test]
fn file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new").join("j.jsonl");
    let journal = FileJournal::new(&path);
    journal.record(&entry(1, "a", None)).unwrap();
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().unwrap()), 0o700);

    // После чистки права те же.
    journal.record(&entry(5, "a", None)).unwrap();
    journal.prune(3).unwrap();
    assert_eq!(mode(&path), 0o600);

    // Файл, созданный раньше с широкими правами, сужается при записи.
    let old = dir.path().join("old.jsonl");
    fs::write(&old, b"").unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
    FileJournal::new(&old).record(&entry(1, "a", None)).unwrap();
    assert_eq!(mode(&old), 0o600);
}

#[test]
fn record_fails_when_path_is_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let journal = FileJournal::new(dir.path());
    let err = journal.record(&entry(1, "a", None)).unwrap_err();
    assert!(err.to_string().starts_with("journal error: "), "{err}");
}

#[test]
fn concurrent_writers_do_not_mix_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("j.jsonl");
    let shared = Arc::new(FileJournal::new(&path));
    // Второй экземпляр на тот же файл — как другой процесс (своя блокировка).
    let other = Arc::new(FileJournal::new(&path));
    let mut threads = Vec::new();
    for t in 0..8 {
        let journal = if t % 2 == 0 {
            Arc::clone(&shared)
        } else {
            Arc::clone(&other)
        };
        threads.push(std::thread::spawn(move || {
            for i in 0..50 {
                let time = t * 1000 + i;
                journal
                    .record(&entry(time, "get_message", Some("a@example.com")))
                    .unwrap();
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(shared.list(&all()).unwrap().len(), 400);
    // Строки не перемешиваются. Параллельный писатель может увидеть размер файла раньше
    // данных и начать запись с лишнего перевода строки: пустые строки читатель пропускает.
    let text = fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().filter(|l| !l.is_empty()).count(), 400);
}

#[test]
fn journal_is_object_safe_and_shared() {
    let dir = tempfile::tempdir().unwrap();
    let journal: Arc<dyn Journal> = Arc::new(FileJournal::new(dir.path().join("j.jsonl")));
    journal.record(&search(1, 0)).unwrap();
    assert_eq!(journal.list(&all()).unwrap().len(), 1);
}
