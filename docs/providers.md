# Почтовые провайдеры и вход

Один профиль `mail-mcp` — один почтовый ящик. Ящик настраивается на вкладке `1 Mailbox` в `mail-mcp ui` ([TUI](cli.md#вкладка-1-mailbox)): провайдер, сервер IMAP, логин и способ входа. Учётные данные вводятся там же и сразу уходят в системное хранилище; в файлах и в конфигурации клиента их нет.

| Провайдер | Сервер IMAP | Пароль приложения | OAuth (вход через браузер) | Доверенные `authserv-id` по умолчанию |
| --- | --- | --- | --- | --- |
| Yandex | `imap.yandex.ru:993` | да | да, право только на чтение `mail:imap_ro` | `*.yandex.net` |
| Gmail | `imap.gmail.com:993` | да (нужна двухэтапная аутентификация) | да, полный доступ к ящику (другого Google не даёт) | `mx.google.com` |
| Outlook и Microsoft 365 (`Outlook / Microsoft 365`) | `outlook.office365.com:993` | нет: Microsoft отключил вход в IMAP по паролю | да, полный доступ к ящику (`IMAP.AccessAsUser.All`), без секрета клиента | нет: Microsoft пишет заголовок без `authserv-id` ([ниже](#подпись-отправителя-1)) |
| iCloud | `imap.mail.me.com:993` | да (пароль для приложений) | нет | `dmarc.icloud.com`, `dkim-verifier.icloud.com`, `spf.icloud.com` |
| Свой сервер (`Other`) | задаётся вручную | да (или обычный пароль ящика) | нет | нет: задайте сами |

Общее для всех:

- Подключение — только IMAP поверх TLS (обычно порт 993), сертификат сервера проверяется. Вход без TLS и `STARTTLS` на порту 143 не поддерживаются.
- Сервер только читает: папки открываются на чтение (`EXAMINE`), письма скачиваются без отметки «прочитано» (`BODY.PEEK`). Пароль приложения у большинства провайдеров даёт полный доступ к ящику, но сервер им пользуется только для чтения.
- Пароль приложения вводится скрытым вводом (`[ Set app password ]`) и больше нигде не показывается. Его можно заменить тем же действием или удалить (`[ Remove stored credentials ]`).
- После сохранения ящика проверьте подключение (`c` или `[ Check connection ]`): TUI войдёт в ящик и покажет число папок; список папок потом можно выбирать в правилах (`l`).
- Смена сервера, порта, логина, способа входа, OAuth-клиента, арендатора Microsoft или доверенных `authserv-id` на macOS подтверждается Touch ID или паролем ([Безопасность](security.md#одобрение-на-macos)).

## Яндекс

### Пароль приложения

1. В настройках Яндекс Почты включите доступ по IMAP: «Все настройки» → «Почтовые программы» → «С сервера imap.yandex.ru по протоколу IMAP» и способ авторизации «Пароли приложений и OAuth-токены».
2. В Яндекс ID откройте «Безопасность» → «Пароли приложений», создайте пароль для приложения «Почта».
3. В `mail-mcp ui`: Provider `Yandex`, Login — адрес ящика (`user@yandex.ru`), Sign-in `App password`, сохраните ящик (`s`), затем `[ Set app password ]` и вставьте пароль.

### OAuth

Вход через OAuth не даёт серверу пароль: в хранилище лежит только refresh-токен с правом читать почту по IMAP. Его можно отозвать в Яндекс ID, не меняя пароль.

1. Зарегистрируйте своё приложение на <https://oauth.yandex.ru/client/new>:
   - платформа — веб-сервисы, Redirect URI — ровно `http://127.0.0.1:8765`: Яндекс сверяет адрес возврата вместе с портом, поэтому TUI принимает ответ браузера всегда на порту 8765 (подсказка под формой показывает этот же адрес);
   - доступ к данным — «Яндекс Почта»: «Доступ на чтение писем в почтовом ящике» (`mail:imap_ro`). Право `mail:imap_full` не нужно: Яндекс выдаёт токену только права, выбранные при регистрации, а сервер просит только чтение.
2. В `mail-mcp ui`: Provider `Yandex`, Login — адрес ящика, Sign-in `OAuth (browser)`, OAuth client ID — ClientID приложения. Сохраните ящик (`s`).
3. `[ Set OAuth client secret ]` — Client secret приложения (если Яндекс его выдал).
4. `[ Sign in with browser ]`: TUI откроет браузер, войдите в нужный аккаунт и разрешите доступ. Окно закроется само, refresh-токен сохранится в системное хранилище. Ожидание — до 5 минут, `Esc` отменяет вход. Если браузер не открылся, адрес входа показан на экране. Если порт 8765 занят другой программой, вход не начнётся и TUI скажет об этом: закройте её и повторите.

### Подпись отправителя

Яндекс записывает результат проверки DKIM в заголовок `Authentication-Results` с именем принимающего сервера (`…yandex.net`), поэтому по умолчанию доверие — шаблону `*.yandex.net`. Результат DMARC Яндекс в этот заголовок не пишет: для Яндекса «подтверждённый отправитель» означает прошедшую подпись DKIM домена отправителя (или его родительского домена).

## Gmail

### Пароль приложения

1. Включите двухэтапную аутентификацию в аккаунте Google: без неё пароли приложений недоступны. В аккаунтах Google Workspace их может запретить администратор.
2. Аккаунт Google → «Безопасность» → «Пароли приложений»: создайте пароль (16 символов).
3. В `mail-mcp ui`: Provider `Gmail`, Login — адрес (`user@gmail.com`), Sign-in `App password`, сохраните ящик, `[ Set app password ]`.

### OAuth

Gmail не даёт по IMAP доступа только на чтение: XOAUTH2 работает только с правом полного доступа к почте (`https://mail.google.com/`). Сервер по-прежнему только читает, но токен сам по себе позволяет больше — храните его как пароль (он и хранится только в системном хранилище).

1. В [Google Cloud Console](https://console.cloud.google.com/) создайте проект и включите Gmail API («APIs & Services» → «Library» → «Gmail API»).
2. Настройте экран согласия («OAuth consent screen» / «Google Auth Platform»): тип External (или Internal для Workspace), добавьте свой адрес в тестовые пользователи, область — `https://mail.google.com/`.
3. Создайте OAuth-клиент типа **Desktop app** («Credentials» → «Create credentials» → «OAuth client ID»). Redirect URI указывать не нужно: для Desktop app Google разрешает возврат на `http://127.0.0.1` с любым портом.
4. **Статус публикации.** Пока приложение в статусе Testing, Google выдаёт refresh-токен на 7 дней: потом вход придётся повторять. Чтобы токен не истекал, переведите приложение в статус In production («Publish app»). Проверку Google для личного использования проходить не обязательно: при входе Google покажет предупреждение о непроверенном приложении — это ваше собственное приложение, продолжите через «Дополнительные настройки» → «Перейти на страницу».
5. В `mail-mcp ui`: Provider `Gmail`, Login — адрес, Sign-in `OAuth (browser)`, OAuth client ID — Client ID, сохраните ящик (`s`), `[ Set OAuth client secret ]` — Client secret, затем `[ Sign in with browser ]`.

Отозвать доступ: аккаунт Google → «Безопасность» → «Сторонние приложения и сервисы» (или удалите OAuth-клиент в Cloud Console).

### Метки и цепочки

В Gmail папки IMAP — это метки: письмо с несколькими метками видно в нескольких папках, а все письма — в `[Gmail]/All Mail` (`\All`). Условие по папке учитывает и метки письма ([Правила](rules.md#папка)). Цепочки `get_thread` строит по идентификатору цепочки Gmail.

Подпись отправителя: Gmail пишет результаты DKIM и DMARC в `Authentication-Results` с `authserv-id` `mx.google.com` — так подписаны все входящие письма Gmail и Google Workspace.

## Outlook и Microsoft 365

Один провайдер для личных аккаунтов Microsoft (`@outlook.com`, `@hotmail.com`, `@live.com`) и рабочих и учебных ящиков Microsoft 365 (Exchange Online): сервер IMAP — `outlook.office365.com:993`, вход — только через OAuth. Вход в IMAP по паролю Microsoft отключил в Microsoft 365 и для большинства аккаунтов Outlook.com.

Как у Gmail, области IMAP только на чтение у Microsoft нет: токен даёт полный доступ к ящику (`https://outlook.office.com/IMAP.AccessAsUser.All`). Сервер по-прежнему только читает, но храните токен как пароль. Секрета клиента нет: приложение регистрируется как публичный клиент (настольное приложение), а вход защищают PKCE и `state`. Refresh-токен Microsoft выдаёт новый при каждом обновлении, сервер сразу сохраняет его в системное хранилище.

### Регистрация приложения в Microsoft Entra

1. На <https://portal.azure.com> (или <https://entra.microsoft.com>) откройте Microsoft Entra ID → «App registrations» → «New registration». Нужен аккаунт с доступом к каталогу Microsoft Entra, в котором регистрируются приложения; это не обязательно тот ящик, в который потом входит `mail-mcp`.
2. **Supported account types** — кто сможет входить:
   - личные аккаунты Outlook.com — «Accounts in any organizational directory (Any Microsoft Entra ID tenant - Multitenant) and personal Microsoft accounts» или «Personal Microsoft accounts only»;
   - ящики своей организации в Microsoft 365 — «Accounts in this organizational directory only (Single tenant)»: тогда в `mail-mcp` нужен арендатор организации (шаг 6).
3. **Redirect URI** — платформа «Public client/native (mobile & desktop)» и адрес ровно `http://localhost`. Если платформу не выбрали при регистрации: «Authentication» → «Add a platform» → «Mobile and desktop applications» → «Custom redirect URIs» → `http://localhost`. Не добавляйте его в платформу «Web»: там Microsoft требует секрет клиента. Порт указывать не нужно: для адресов `localhost` Microsoft порт не сверяет, и TUI принимает ответ браузера на случайном порту.
4. **API permissions** → «Add a permission» → «Microsoft Graph» → «Delegated permissions»: `IMAP.AccessAsUser.All` и `offline_access` (без `offline_access` Microsoft не выдаёт refresh-токен). То же разрешение IMAP есть в «APIs my organization uses» → «Office 365 Exchange Online» → «Delegated permissions» → `IMAP.AccessAsUser.All`. Если в организации пользователи не могут сами разрешать доступ приложениям, администратор нажимает «Grant admin consent».
5. Скопируйте «Application (client) ID» со страницы «Overview». Секрет клиента («Certificates & secrets») не создавайте: он не используется.
6. В `mail-mcp ui`: Provider `Outlook / Microsoft 365`, Login — адрес ящика (он же логин XOAUTH2), Sign-in `OAuth (browser)`, OAuth client ID — Application (client) ID. `Microsoft tenant`:
   - пусто — `common`: личные аккаунты и аккаунты любой организации, если приложение зарегистрировано для них (типы с «Multitenant»);
   - `consumers` — только личные аккаунты (для типа «Personal Microsoft accounts only»);
   - `organizations` — только рабочие и учебные аккаунты;
   - «Directory (tenant) ID» со страницы «Overview» или домен организации (`contoso.onmicrosoft.com`) — для приложения «Single tenant».
7. Сохраните ящик (`s`) и нажмите `[ Sign in with browser ]`: TUI откроет браузер, войдите в нужный аккаунт и разрешите доступ. Браузер вернётся на `http://localhost:<порт>`, refresh-токен сохранится в системное хранилище.

В Microsoft 365 протокол IMAP для ящика может быть выключен администратором (Microsoft 365 admin center → пользователь → «Mail» → «Manage email apps» → IMAP).

Частые ошибки входа (код `AADSTS…` TUI показывает в тексте ошибки):

- `AADSTS50011` — адрес возврата не совпал: проверьте, что `http://localhost` добавлен в платформу «Mobile and desktop applications».
- `AADSTS50194` — приложение «Single tenant», а арендатор не задан (`common`): укажите арендатора организации в `Microsoft tenant`.
- `AADSTS7000218` — Microsoft ждёт секрет клиента: адрес возврата добавлен в платформу «Web»; перенесите его в «Mobile and desktop applications».
- `AADSTS65001` — доступ к приложению не разрешён: нужен «Grant admin consent» администратора организации.

Отозвать доступ: удалите регистрацию приложения в Microsoft Entra; для личного аккаунта — также в настройках аккаунта Microsoft (account.microsoft.com), в списке приложений, которым разрешён доступ к данным.

### Подпись отправителя

Exchange Online пишет результаты SPF, DKIM и DMARC в `Authentication-Results`, но без `authserv-id`, вопреки RFC 8601: значение начинается сразу с результатов (`spf=pass (sender IP is …) smtp.mailfrom=…; dkim=pass … header.d=…; dmarc=pass action=none header.from=…; compauth=pass …`). По такому заголовку нельзя узнать, что его добавил Microsoft, а не отправитель, поэтому значения по умолчанию нет, и «Verified sender only» для ящиков Outlook и Microsoft 365 не срабатывает ни для одного письма. Для правил таких ящиков опирайтесь на папку ([Правила](rules.md#папка)). Если перед ящиком Microsoft 365 стоит свой почтовый шлюз, который пишет `Authentication-Results` со своим `authserv-id`, укажите его в `Trusted authserv-id`, как для своего сервера ([ниже](#свой-сервер)).

## iCloud

1. Включите двухфакторную аутентификацию Apple ID (обычно уже включена).
2. На <https://account.apple.com>: «Вход и безопасность» → «Пароли для приложений», создайте пароль.
3. В `mail-mcp ui`: Provider `iCloud`, Login — адрес iCloud (`user@icloud.com`; если вход не проходит, попробуйте только часть до `@`), Sign-in `App password` (OAuth для iCloud нет), сохраните ящик, `[ Set app password ]`.

iCloud пишет результаты разных проверок отдельными заголовками `Authentication-Results`, и от каждого имени принимается только своя проверка: `dmarc` — от `dmarc.icloud.com`, `dkim` — от `dkim-verifier.icloud.com`, `spf` — от `spf.icloud.com`. Результаты других имён в `icloud.com` не принимаются, даже если указать их в `Trusted authserv-id`.

## Свой сервер

Provider `Other (custom server)`: задайте сервер IMAP, порт (TLS, обычно 993), логин и пароль (пароль приложения, если сервер их поддерживает, иначе пароль ящика).

**Доверенные `authserv-id`.** Для своего сервера значений по умолчанию нет: пока вы их не задали, ни один отправитель не считается подтверждённым, и условие «Verified sender only» не выполняется ни для одного письма. Чтобы узнать значение, откройте исходный текст письма, пришедшего снаружи, и найдите верхний заголовок `Authentication-Results`: его первое слово (до `;`) — `authserv-id` вашего принимающего сервера, например `mx.example.net`. Укажите его в строке `Trusted authserv-id` (несколько — через запятую, допускается шаблон `*.example.net`) и сохраните ящик.

Это же поле переопределяет значения по умолчанию у Яндекса и Gmail: если провайдер поменяет имена своих серверов, проверка будет отвечать «не подтверждено» (а не ложное «подтверждено»), пока вы не укажете новое имя. Новые имена в `icloud.com` так не включить: их результаты не принимаются.

Как сервер решает, подтверждён ли отправитель, — в [Безопасности](security.md#подтверждённый-отправитель).
