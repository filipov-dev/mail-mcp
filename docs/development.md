# Разработка

## Структура

| Крейт | Назначение |
| --- | --- |
| `crates/mail-api` | Почтовый клиент: IMAP (только чтение, `BODY.PEEK`), OAuth 2.0 и XOAUTH2, разбор писем (MIME, заголовки, вложения, результаты проверки DKIM и DMARC от провайдера), учётные данные в системном хранилище. |
| `crates/mail-mcp-core` | Политика выдачи писем (режимы «По правилам» и «Можно всё», разрешающие правила), журнал выдачи писем агенту, MCP-инструменты, политика локальных файлов. Не зависит от транспорта. |
| `crates/mail-mcp` | Бинарник `mail-mcp`: CLI (`serve`, `call`, `connect`, `ui`), регистрация в MCP-клиентах, TUI и stdio-транспорт. |

## Сборка и проверки

Нужен Rust не старше `rust-version` из корневого `Cargo.toml`; `rust-toolchain.toml` выбирает стабильный канал с `rustfmt` и `clippy`. Для криптографии TLS и встроенной SQLite нужен C-компилятор; системные библиотеки D-Bus и OpenSSL не нужны.

```bash
cargo build --release
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Тесты не обращаются к настоящим почтовым серверам и провайдерам OAuth:

- IMAP — поддельный сервер, который поднимается в тестах крейта `mail-api` на loopback и отвечает заранее заданными письмами;
- OAuth (выдача и обновление токенов) — `wiremock`;
- вместо системного хранилища — реализация в памяти, вместо терминала и `claude` — подставные объекты.

Настоящих адресов, паролей, токенов и писем в тестах нет: тестовые письма собираются в коде тестов или лежат в fixtures с вымышленными адресами (`example.com`, `example.org`).

Запустить CLI из исходников:

```bash
cargo run -p mail-mcp -- --help
cargo run -p mail-mcp -- serve --help
cargo run -p mail-mcp -- ui
```

## Статическая сборка под Linux

Релизные Linux-бинарники статические (musl): без `PT_INTERP` и `DT_NEEDED`, без зависимости от glibc, `libdbus` и OpenSSL. Secret Service работает через `zbus` на чистом Rust.

```bash
scripts/release/musl-build.sh x86_64 out/     # или aarch64
```

Скрипт запускается на Linux (например, в контейнере `rust:<версия>-bookworm`): ставит тулчейн и target через `rustup`, Zig и `cargo-zigbuild`; Zig служит C-компилятором и линкером, поэтому любую из двух архитектур можно собрать на любом Linux-хосте. Нужен `readelf` (binutils). После сборки он проверяет архитектуру ELF и отсутствие динамических зависимостей и кладёт бинарник в `out/mail-mcp`.

Проверка бинарника в «голом» образе (Alpine, Debian slim):

```bash
scripts/ci/musl-smoke.sh out/mail-mcp
```

Скрипт запускает `--version` и справку подкоманд, затем `serve --profile smoke` без профиля, без учётных данных и без Secret Service и проверяет MCP `initialize` и `tools/list` через stdio: список не пуст, все инструменты только читают, в stdout только JSON-RPC. К почтовым серверам он не обращается.

Скрипты оболочки проверяются `bash -n` (или `sh -n` для POSIX) и `shellcheck`.

## Windows

Сборка — нативная, целевая платформа `x86_64-pc-windows-msvc`: нужны Visual Studio Build Tools с компонентом «Разработка классических приложений на C++» и `rustup`. Релизный бинарник собирается со статическим CRT, чтобы на машине пользователя не требовался Visual C++ Redistributable:

```powershell
$env:RUSTFLAGS = '-C target-feature=+crt-static'
cargo build --release --locked --target x86_64-pc-windows-msvc -p mail-mcp
cargo clippy --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings
cargo test --locked --target x86_64-pc-windows-msvc
```

Те же шаги на раннере — `scripts/ci/windows-build.ps1` (без флагов — релизная сборка, `-Check` — тесты), проверка бинарника — `scripts/ci/windows-smoke.ps1 <exe>` (запуск, справка, MCP `initialize` и `tools/list`), упаковка и загрузка в релиз — `scripts/release/windows-package.ps1` и `scripts/release/windows-upload.ps1`. Скрипты PowerShell хранятся в UTF-8 с BOM: без BOM Windows PowerShell 5.1 читает их в кодировке ANSI.

Ветки кода для Windows (`cfg(windows)`: Credential Manager, запуск `claude.cmd`, пути `\\?\`) компилируются только там. С macOS и Linux `cargo check --target x86_64-pc-windows-msvc` без Windows SDK не проходит: C-код `ring` требует заголовков Windows. Clippy можно прогнать для `x86_64-pc-windows-gnu`, взяв Zig как C-компилятор (обёртка убирает флаг `--target=…`, который cc передаёт в формате Rust):

```bash
rustup target add x86_64-pc-windows-gnu
cat > /tmp/zcc <<'SH'
#!/bin/sh
for a; do shift; case "$a" in --target=*) ;; *) set -- "$@" "$a";; esac; done
exec zig cc -target x86_64-windows-gnu "$@"
SH
chmod +x /tmp/zcc
CC_x86_64_pc_windows_gnu=/tmp/zcc AR_x86_64_pc_windows_gnu="zig ar" \
  cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings
```

Тесты так не запускаются; их запускает `windows-build.ps1 -Check` на Windows. В CI clippy для Windows идёт именно так, на Linux-раннере: `scripts/ci/windows-clippy.sh` (ставит Zig и цель `x86_64-pc-windows-gnu`).
