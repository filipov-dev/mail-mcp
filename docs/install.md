# Установка и обновление

`mail-mcp` — один бинарник: и MCP-сервер (`serve`), и CLI (`ui`, `connect`, `call`). Готовые сборки есть для macOS, Linux и Windows.

## Платформы

| Платформа | Сборка | Хранилище учётных данных | Одобрение расширения правил |
| --- | --- | --- | --- |
| macOS, Apple silicon и Intel | универсальный бинарник, подписан Developer ID и нотаризован | Keychain | Touch ID или пароль macOS |
| Linux x86_64 | статический бинарник (musl), без зависимостей | Secret Service | нет |
| Linux aarch64 | статический бинарник (musl), без зависимостей | Secret Service | нет |
| Windows x86_64 | `mail-mcp.exe` без зависимостей (CRT встроен), не подписан | Credential Manager | нет |

Linux-бинарник собран статически: ему не нужны glibc определённой версии, `libdbus-1`, OpenSSL и другие системные библиотеки. Для TLS-подключения к почтовому серверу и провайдеру OAuth нужны корневые сертификаты системы (пакет `ca-certificates`).

В Linux пароль приложения, токены и правила хранятся через Secret Service (GNOME Keyring, KDE Wallet, KeePassXC и т. п.): провайдер должен быть запущен в сессии D-Bus пользователя. Запасного файлового хранилища нет: без Secret Service сервер запускается, но ящик и правила недоступны, и агенту не видно ни одного письма.

## Установочный скрипт

Одна команда для Linux (x86_64, aarch64) и macOS, Homebrew не нужен:

```bash
curl -fsSL https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install | tar -xzO | sh
```

Адрес — архив ветки `install` публичного репозитория: в ней лежит только `install.sh` со списком релизов (адреса архивов и их SHA-256), его обновляет релизный конвейер. `tar -xzO` печатает скрипт, `sh` выполняет.

Что делает скрипт:

- определяет ОС и архитектуру и выбирает архив релиза (`linux-x86_64`, `linux-aarch64` или `macos-universal`);
- скачивает архив и `SHA256SUMS` релиза и сверяет сумму архива; при расхождении ничего не устанавливает;
- кладёт бинарник в `~/.local/bin/mail-mcp` без `sudo`; замена атомарная, уже запущенный сервер продолжает работать со старой копией;
- если каталога нет в `PATH`, подсказывает, как его добавить.

Повторный запуск обновляет бинарник до последней версии. Путь не меняется, поэтому `connect` повторять не нужно.

Параметры передаются через `sh -s --`:

```bash
# Конкретная версия
curl -fsSL https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install | tar -xzO | sh -s -- --version v0.1.0

# Другой каталог: бинарник попадёт в /opt/mail/bin
curl -fsSL https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install | tar -xzO | sh -s -- --prefix /opt/mail
```

| Параметр | Что делает |
| --- | --- |
| `--version vX.Y.Z` | Версия вместо последней. Список — `--list`. |
| `--prefix DIR` | Установить в `DIR/bin` (по умолчанию `~/.local`). |
| `--bin-dir DIR` | Установить ровно в `DIR` (важнее `--prefix`). |
| `--force` | Переустановить, даже если эта версия уже стоит. |
| `--list` | Показать доступные версии и выйти. |

Нужны `sh`, `tar`, `curl` или `wget`, `sha256sum` или `shasum`. Чтобы прочитать скрипт перед запуском, сохраните его в файл: `curl -fsSL https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install | tar -xzO > install.sh`.

## Homebrew

```bash
brew tap filipov-dev/tap https://git.sourcecraft.dev/filipov-dev/homebrew-tap.git
brew install filipov-dev/tap/mail-mcp
mail-mcp --version
```

- Tap размещён на SourceCraft, а не на GitHub, поэтому `brew tap` нужен полный адрес репозитория. Сами архивы формула скачивает со страницы релизов на GitHub.
- Формулу устанавливайте по полному имени `filipov-dev/tap/mail-mcp`: так Homebrew фиксирует, что вы доверяете формуле из стороннего tap.
- В Linux формула ставит статический бинарник, зависимостей у неё нет.

Обновление и удаление:

```bash
brew update && brew upgrade filipov-dev/tap/mail-mcp
brew uninstall filipov-dev/tap/mail-mcp
```

При установке через Homebrew (macOS и Linux) в конфигурацию клиента записывается ссылка `…/bin/mail-mcp`, а если её нет — `…/opt/mail-mcp/bin/mail-mcp`. После `brew upgrade` она ведёт на новую версию, и подключать клиентов заново не нужно: достаточно перезапустить их.

Прежние версии в Linux записывали путь внутри `Cellar` с номером версии, и после обновления он перестаёт работать. Если такой путь уже есть в записи, один раз повторите `connect` с теми же `--name`, `--profile` и `--scope`. Клавиша `f` в `mail-mcp ui` меняет путь, только если исправляет в записи другую ошибку. Если замена записи Claude Code удалила бы её переменные окружения, `connect` ничего не меняет и показывает команду, которую нужно вписать вручную.

## Готовый архив

Архивы и файл `SHA256SUMS` публикуются на [странице релизов](https://github.com/filipov-dev/mail-mcp/releases). Имя архива: `mail-mcp-<тег>-<платформа>.tar.gz`, например `mail-mcp-v0.1.0-linux-x86_64.tar.gz`. Внутри — каталог с бинарником `mail-mcp`, `README.md` и лицензиями. Архив для Windows — `.zip`, его установка описана в разделе [Windows](#windows).

Проверьте контрольную сумму (из каталога, куда скачаны архив и `SHA256SUMS`):

```bash
# Linux
grep linux-x86_64 SHA256SUMS | sha256sum -c -

# macOS
grep macos-universal SHA256SUMS | shasum -a 256 -c -
```

Распакуйте и установите бинарник в каталог из `PATH`:

```bash
tar -xzf mail-mcp-v0.1.0-linux-x86_64.tar.gz
sudo install -m 0755 mail-mcp-v0.1.0-linux-x86_64/mail-mcp /usr/local/bin/
mail-mcp --version
```

Чтобы обновиться, замените бинарник новым по тому же пути: конфигурацию клиентов трогать не нужно.

На macOS проверить подпись можно так (в выводе второй команды — строка `Authority=Developer ID Application: …`):

```bash
codesign --verify --strict --verbose=2 /usr/local/bin/mail-mcp
codesign -dv --verbose=2 /usr/local/bin/mail-mcp
```

## Windows

Для Windows есть только архив `mail-mcp-<тег>-windows-x86_64.zip` на [странице релизов](https://github.com/filipov-dev/mail-mcp/releases): установочного скрипта и Homebrew нет. Внутри — каталог с `mail-mcp.exe`, `README.md` и лицензиями. Бинарнику не нужен Visual C++ Redistributable и другие библиотеки. Учётные данные и правила хранятся в Windows Credential Manager (общие учётные данные с `dev.filipov.mail-mcp`, `mail-mcp.policy` и `mail-mcp.account` в имени, а если вы включали кэш заголовков — ещё с `mail-mcp.cache`).

Скачайте архив и `SHA256SUMS` в один каталог и выполните в PowerShell из него (тег замените на нужный):

```powershell
$tag = 'v0.1.0'
$zip = "mail-mcp-$tag-windows-x86_64.zip"

# Контрольная сумма: значение должно совпасть со строкой windows-x86_64 в SHA256SUMS
(Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
Select-String -SimpleMatch $zip SHA256SUMS

# Распаковка и установка в профиль пользователя (права администратора не нужны)
Unblock-File $zip
Expand-Archive $zip -DestinationPath "$env:TEMP\mail-mcp" -Force
$dir = "$env:LOCALAPPDATA\Programs\mail-mcp"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item "$env:TEMP\mail-mcp\mail-mcp-$tag-windows-x86_64\mail-mcp.exe" $dir -Force
```

Добавьте каталог в `PATH` пользователя (один раз) и откройте новое окно терминала:

```powershell
$dir = "$env:LOCALAPPDATA\Programs\mail-mcp"
$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($path -split ';') -notcontains $dir) {
  [Environment]::SetEnvironmentVariable('Path', "$path;$dir", 'User')
}
```

```powershell
mail-mcp --version
```

Бинарник не подписан сертификатом подписи кода. Если открыть его из Проводника или из браузера, SmartScreen может показать «Система Windows защитила ваш компьютер»: проверьте контрольную сумму и нажмите «Подробнее» → «Выполнить в любом случае». `Unblock-File` снимает отметку «загружено из интернета» с архива, и распакованный бинарник её не получает. В Windows 11 со включённым Smart App Control неподписанные программы блокируются без возможности запуска — используйте другую машину или соберите бинарник из исходников.

Чтобы обновиться, замените `mail-mcp.exe` новым по тому же пути. Пока MCP-клиент держит сервер запущенным, файл занят — закройте клиент или сначала переименуйте старый файл (`Rename-Item mail-mcp.exe mail-mcp.old.exe`; переименовать запущенный файл Windows разрешает) и удалите его после перезапуска клиента.

Профили лежат в `%APPDATA%\mail-mcp\profiles.toml`, журнал выдачи — в `%APPDATA%\mail-mcp\journal\`. TUI (`mail-mcp ui`) работает в Windows Terminal и PowerShell; вход через OAuth открывает браузер по умолчанию.

## Из исходников

Нужен Rust 1.88 или новее (`rustup` подхватит канал из `rust-toolchain.toml`) и C-компилятор: он собирает криптографию TLS и встроенную SQLite (кэш заголовков). Системные библиотеки D-Bus и OpenSSL не нужны.

```bash
cargo build --release
```

Бинарник: `target/release/mail-mcp` (в Windows — `target\release\mail-mcp.exe`). Скопируйте его в каталог из `PATH` или установите сразу:

```bash
cargo install --path crates/mail-mcp
```

В Windows нужны Visual Studio Build Tools с компонентом «Разработка классических приложений на C++». Релизный архив собирается так: `cargo build --release --target x86_64-pc-windows-msvc` с `RUSTFLAGS=-C target-feature=+crt-static` — тогда бинарнику не нужен Visual C++ Redistributable.

На macOS собранный локально бинарник не подписан Developer ID: после пересборки Keychain может снова спросить разрешение на доступ к записям `mail-mcp`. Статическая сборка под Linux — в [Разработке](development.md#статическая-сборка-под-linux).

## Проверка

```bash
mail-mcp --version
mail-mcp call                # список инструментов; ящик и сеть не нужны
```

После настройки профиля в `mail-mcp ui`:

```bash
mail-mcp call list_mailboxes  # папки, в которых могут быть разрешённые письма
```

## Удаление

1. Отключите сервер в клиентах: `claude mcp remove --scope user mail` (или `mail-<профиль>`), таблица `[mcp_servers.mail]` в `~/.codex/config.toml` или запись в конфигурации другого клиента. Какие регистрации есть, показывает вкладка `4 Clients` в `mail-mcp ui`.
2. Удалите профили в `mail-mcp ui` (`D` в списке профилей): вместе с профилем удаляются все его секреты и одобрения (настройки ящика, правила, каталоги, кэш) и кэш заголовков. Журнал выдачи при этом остаётся.
3. Отзовите пароль приложения или доступ OAuth-приложения у почтового провайдера ([Почтовые провайдеры](providers.md)).
4. Удалите бинарник (`brew uninstall filipov-dev/tap/mail-mcp` или файл из `PATH`) и каталоги `~/.config/mail-mcp` (профили) и `~/.local/share/mail-mcp` (журнал выдачи и кэш заголовков); в Linux — с учётом `XDG_CONFIG_HOME` и `XDG_DATA_HOME`, в Windows — `%APPDATA%\mail-mcp`.
