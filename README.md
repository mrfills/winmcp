# Windows Server Diagnostics MCP

MCP-сервер для Windows Server 2022 Standard. Работает на встроенном Windows PowerShell 5.1 через Streamable HTTP или stdio. Python, Node.js и сторонние модули PowerShell для запуска сервера не требуются.

## Подключение Codex к Windows Server по HTTP

Codex на рабочем компьютере обращается к Windows Server по адресу вида https://rds01.example.internal:8765/mcp/. Запросы выполняются на сервере под учётной записью процесса MCP. Вызов с target=local проверяет этот Windows Server.

### Обновление существующей установки

1. Остановите только процесс или задание WinMCP. Сохраните резервную копию его скриптов и локального `winmcp.config.json`, если он есть.
2. Замените все пять файлов `.ps1` из корня репозитория одновременно. Не перезаписывайте локальный конфиг и не переносите файл токена в папку проекта.
3. Запустите WinMCP снова. Если вы уже используете stdio, менять клиентский конфиг не нужно. Для перехода на HTTP настройте сервер и клиент по шагам ниже.

### Установка на Windows Server

1. Скопируйте файлы Start-WindowsDiagnosticsMcp.ps1, McpHttpTransport.ps1, Collect-WindowsDiagnostics.ps1, Read-WindowsInventory.ps1 и IncidentAnalysis.ps1 в C:\WinMCP. Для диагностики одного сервера JSON-конфигурация не нужна. Если требуется чтение файловых журналов, укажите их каталоги в winmcp.config.json.
2. Выберите служебную учётную запись Windows с правами чтения. В PowerShell администратора на Windows Server зарезервируйте URL и настройте входящее правило брандмауэра. Подставьте свои значения.

- **`$serverUrl`**: URL самого Windows Server. Укажите DNS-имя сервера, указанное в его TLS-сертификате. Этот же URL указывается при запуске MCP и в настройках Codex.
- **`$allowedClientIp`**: IP-адрес источника, которому сервер разрешит подключаться к порту 8765. При прямом подключении это IP рабочего компьютера, на котором запущен Codex. При подключении через VPN или NAT это адрес источника, который видит Windows Server.
- **`$account`**: учётная запись Windows, под которой на сервере запускается процесс MCP.

На Windows Server запускается MCP, а Codex работает на вашем рабочем компьютере.

~~~powershell
$serverUrl = 'https://rds01.example.internal:8765/mcp/'
$account = 'EXAMPLE\WinMcpSvc'
$allowedClientIp = '192.0.2.25'

netsh.exe http add urlacl "url=$serverUrl" "user=$account" listen=yes

New-NetFirewallRule -Name 'WinMcp-HTTP' -DisplayName 'WinMCP Streamable HTTP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8765 -RemoteAddress $allowedClientIp -Profile Domain,Private
~~~

Используйте то же имя хоста, порт и завершающий слеш в резервировании Windows, в команде запуска и в Codex. Если правило для этого порта уже настроено, сверяйте его область с вашим сегментом управления. Для подключения с другого компьютера используйте HTTPS в сети управления или через VPN. Не открывайте порт в интернет. Установите в `LocalMachine\My` серверный сертификат с закрытым ключом и DNS-именем из URL. Убедитесь, что Codex доверяет этому сертификату. Перед запуском проверьте привязку и, если её ещё нет, создайте её из PowerShell администратора:

~~~powershell
$binding = 'rds01.example.internal:8765'
netsh.exe http show sslcert "hostnameport=$binding"
# Только если этого сопоставления ещё нет:
$thumbprint = 'ОТПЕЧАТОК_СЕРТИФИКАТА_БЕЗ_ПРОБЕЛОВ'
$appId = '{' + [guid]::NewGuid().ToString() + '}'
netsh.exe http add sslcert "hostnameport=$binding" "certhash=$thumbprint" "appid=$appId" certstorename=MY
~~~

Обычный HTTP оставьте для проверки на `localhost`: он не шифрует токен и данные. [Резервирование URL и привязка TLS в Windows](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-http)

3. Создайте токен в новой защищённой папке. Следующий пример выдаёт чтение служебной записи и полный доступ SYSTEM и локальным администраторам. Доставьте токен на компьютер с Codex через принятый у вас канал передачи секретов.

~~~powershell
$tokenDir = 'C:\ProgramData\WinMCP-Secrets'
New-Item -ItemType Directory -Path $tokenDir -ErrorAction Stop | Out-Null
icacls.exe $tokenDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "$($account):(OI)(CI)RX"
if ($LASTEXITCODE -ne 0) { throw 'Failed to set token directory permissions.' }

$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$token = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
Set-Content -LiteralPath (Join-Path $tokenDir 'bearer-token.txt') -Value $token -Encoding Ascii -NoNewline
~~~

4. Запустите сервер под выбранной учётной записью. Для постоянной работы используйте эту же команду как действие задания планировщика с запуском при старте Windows от имени служебной записи.

~~~powershell
powershell.exe -NoLogo -NoProfile -NonInteractive -File "C:\WinMCP\Start-WindowsDiagnosticsMcp.ps1" -Transport http -ListenUrl "https://rds01.example.internal:8765/mcp/" -TokenFile "C:\ProgramData\WinMCP-Secrets\bearer-token.txt"
~~~

Вместо файла процесс MCP может взять токен из переменной среды WINMCP_BEARER_TOKEN. Состояние журнала Security и чужих RDP-сеансов доступно в пределах прав служебной записи. MCP-операции остаются в режиме чтения.

### Настройка Codex

Добавьте в .codex\config.toml в домашней папке пользователя Codex следующий блок. На рабочем компьютере задайте переменную среды WINMCP_BEARER_TOKEN с тем же токеном и полностью перезапустите Codex, чтобы новый процесс получил переменную. На Windows можно сохранить её для текущего пользователя через PowerShell.

~~~powershell
$secret = Read-Host 'Введите токен WinMCP' -AsSecureString
$token = [Net.NetworkCredential]::new('', $secret).Password
[Environment]::SetEnvironmentVariable('WINMCP_BEARER_TOKEN', $token, 'User')
Remove-Variable secret, token
~~~

~~~toml
[mcp_servers.windows-server-diagnostics]
url = "https://rds01.example.internal:8765/mcp/"
bearer_token_env_var = "WINMCP_BEARER_TOKEN"
startup_timeout_sec = 20
tool_timeout_sec = 90
~~~

В Codex Desktop тот же адрес относится к типу Streamable HTTP. Через CLI сервер можно зарегистрировать командой codex mcp add windows-server-diagnostics --url URL --bearer-token-env-var WINMCP_BEARER_TOKEN. После запуска попросите Codex вызвать diagnose_rdp с target=local. [Настройка MCP в Codex](https://learn.chatgpt.com/docs/extend/mcp#configure-with-configtoml)

Для ручной проверки с компьютера Codex выполните:

~~~powershell
$url = 'https://rds01.example.internal:8765/mcp/'
$token = [Environment]::GetEnvironmentVariable('WINMCP_BEARER_TOKEN', 'User')
if (-not $token) { throw 'Не задан WINMCP_BEARER_TOKEN для текущего пользователя' }
$headers = @{
    Authorization = 'Bearer ' + $token
    Accept = 'application/json, text/event-stream'
}
$body = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"winmcp-check","version":"1"}}}'
Invoke-RestMethod -Uri $url -Method Post -ContentType 'application/json' -Headers $headers -Body $body |
    Select-Object -ExpandProperty result
~~~

Ожидается ответ с `protocolVersion` и `serverInfo`. Если соединение не устанавливается, проверьте DNS, доверие к сертификату и правило брандмауэра. Ответ `401` означает, что токен не передан или не совпадает; `404` означает, что нужно проверить точный путь `/mcp/`. После авторизации `GET` возвращает `405`: транспорт отвечает JSON на `POST` и не держит отдельный SSE-поток. [Спецификация Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#streamable-http)

## Подключение по stdio

Расположите файлы .ps1 из корня проекта в одной папке. Режим stdio используется по умолчанию; MCP-клиент запускает процесс и передаёт запросы через stdin.

~~~powershell
powershell.exe -NoLogo -NoProfile -NonInteractive -File "C:\WinMCP\Start-WindowsDiagnosticsMcp.ps1"
~~~

Для MCP-клиента с конфигурацией в формате JSON используйте такую запись.

~~~json
{
  "mcpServers": {
    "windows-server-diagnostics": {
      "command": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "args": ["-NoLogo", "-NoProfile", "-NonInteractive", "-File", "C:\\WinMCP\\Start-WindowsDiagnosticsMcp.ps1"]
    }
  }
}
~~~

Конфигурация по умолчанию ищется в файле winmcp.config.json рядом с главным скриптом. Для другого пути передайте -ConfigPath после имени скрипта. Без конфигурации доступен локальный хост и каталог TSS по умолчанию. При действующей политике выполнения используйте скрипты, одобренные правилами вашей организации.

Для удалённых проверок скопируйте winmcp.config.example.json в winmcp.config.json и подставьте свои DNS-имена и пути. Аргумент target принимает local либо один из заданных псевдонимов. Удалённые проверки используют существующий WinRM и Kerberos от имени Windows-учётной записи MCP-процесса. Пути log_roots и tss_root интерпретируются на целевом хосте. Для локального сервера с другими путями задайте отдельные псевдонимы каталогов.

Управляющий агент обнаруживает инструменты через tools/list и вызывает их через tools/call. Сервер обрабатывает по одному запросу, включая удалённые запросы. Доступ определяется ACL Windows, WinRM, правами на журналы, WMI, GPO и SQL Server. Для просмотра некоторых источников нужна специально делегированная учётная запись. Полученные журналы, аргументы процессов и политики могут содержать чувствительные данные.

## Диагностика и анализ

- **diagnose_rdp** читает TermService, действующие настройки RDP/NLA, TCP-слушатель, встроенные правила брандмауэра и события RDS. Для разбора чёрного экрана и обрыва передайте incident_at.
- **diagnose_active_directory** проверяет роль хоста, DNS DC Locator и на контроллере домена службы AD DS, входящую репликацию, SYSVOL/NETLOGON и журналы AD/DFSR. Для метаданных репликации используется модуль ActiveDirectory роли AD DS или RSAT.
- **diagnose_dns** читает настройки резолверов, проверяет DNS-записи и события DNS. Аргумент resolver принимает IP. Для доменных хостов запрос по умолчанию проверяет SRV-запись поиска контроллера домена.
- **diagnose_sql_server** показывает службы экземпляров, связанные TCP-слушатели и события SQL. Аргумент instance выбирает экземпляр. При database_check=true фиксированный SELECT из sys.databases выполняется по локальному shared memory от имени текущей учётной записи. Видимость баз зависит от прав SQL, а протокол shared memory должен быть включён.
- **diagnose_1c** показывает службы агента, процессы ragent/rmngr/rphost/ras, их фактические порты и сбои процессов в Windows Application. Технологический журнал 1С читается через настроенный файловый каталог.
- **correlate_events** принимает events и/или diagnostics из ранее собранных отчётов, удаляет дубликаты и группирует события в окнах UTC. Время следует передавать с Z или явным смещением. Для событий без timestamp нужно сначала получить дату из исходного журнала.
- **find_root_cause** принимает те же данные и возвращает гипотезы с опорными событиями и проверками. При incident_at учитываются события и снимки состояния в пределах lookback_minutes до указанного времени. Без incident_at отсчёт идёт от последней записи или снимка.

### Уже существует заблокированный сеанс

Вызовите diagnose_rdp на сервере, пока сообщение о заблокированном сеансе ещё открыто. Проверка rdp.session_state показывает текущий ID сеанса, учётную запись, состояние подключения и отдельный признак locked, unlocked или unknown, прочитанный через Windows Terminal Services API. Поле unknown означает, что Windows не предоставила этот признак. Проверка rdp.session_policy показывает наблюдаемые значения политики одного сеанса на пользователя, блокировки при бездействии и лимитов RDS.

Поле lock_history содержит отдельную историю событий 4800 и 4801 из Security. По умолчанию читаются последние 180 минут до конца заданного окна. Параметр lock_history_minutes меняет глубину, а session_id ограничивает чтение указанным сеансом. Сопоставляйте ID и учётную запись текущего сеанса с записью аудита и временем события. Для истории необходим включённый аудит и доступ к Security. Текущий признак блокировки сам по себе не указывает её причину. [Состояние сеанса Windows](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ns-wtsapi32-wtsinfoex_level1_w), [Аудит блокировки и разблокировки](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-other-logonlogoff-events)

## Журналы Windows и файлы

- **list_event_logs** выдаёт каталог зарегистрированных каналов, включая Security, Forwarded Events, аналитические и отладочные каналы. Для каждой страницы можно получить свойства доступных каналов. Состояние включения видно в IsEnabled.
- **list_event_providers** перечисляет зарегистрированных поставщиков событий. Аргумент name возвращает определения из манифеста выбранного поставщика.
- **query_events** читает имеющиеся записи одного канала или файла .evtx, .evt, .etl из заданного log_roots. Доступны интервал UTC, ID и уровни событий. details принимает metadata, message или xml. Для длинной записи повторите запрос с её record_id, теми же границами UTC и значением next_detail_offset. Для следующей страницы используйте next_record_id в before_record_id при порядке newest либо в after_record_id при порядке oldest. Сохраните границы start_utc и end_utc предыдущего ответа. Старые форматы и некоторые ETW-записи могут не предоставлять идентификатор для такой пагинации. Direct-каналы и ETL читаются от старых записей к новым.
- **list_log_files** и **read_log_file** перечисляют каталоги и читают файлы порциями в пределах настроенного log_roots. Для текстовых файлов поддерживаются utf8, utf16le и windows-1251. Для точных границ и двоичных данных используйте base64. При ротации журнала сверяйте размер и дату изменения между вызовами.
- **collect_tss_diagnostics** перечисляет уже имеющиеся отчёты Microsoft TSS. Каталог по умолчанию C:\MS_DATA. Он доступен для чтения через псевдоним tss, если этот псевдоним не переопределён настройкой log_roots. Сам пакет Microsoft TSS нужен на этапе внешнего сбора, который выполняется отдельно.

Подключение не активирует выключенные каналы, ETW-сеансы или дополнительные уровни журналирования. Для аналитических каналов, которые Windows блокирует во время активного сбора, можно прочитать ранее сохранённый архив. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1), [Microsoft TSS](https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-tss/introduction-to-troubleshootingscript-toolset-tss)

## Службы, автозапуск и политики

- **list_services** перечисляет службы Windows или системные драйверы с параметрами запуска. При точном name возвращает также вывод sc qtriggerinfo.
- **list_scheduled_tasks** показывает задания, действия и определения триггеров, в том числе запускаемых по событиям, времени, входу и при старте системы.
- **inventory_startup** имеет разделы processes, registry, folders, profiles, wmi_filters, wmi_consumers, wmi_bindings и boot. Проверяются стандартные точки запуска приложения и ОС, в том числе Run/RunOnce, Winlogon, BootExecute и постоянные WMI-подписки. Читаются уже загруженные пользовательские кусты.
- **read_policies** читает компьютерный и пользовательский RSoP, классы компьютерного RSoP, настройки из реестра, PolicyManager, аудит, учётные политики, AppLocker и действующие правила брандмауэра. Разделы domain_gpos и gpo_report получают определения GPO, если на хосте доступен модуль GroupPolicy и есть доступ к домену. AppLocker здесь отражает политику из Group Policy. [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult), [Get-AppLockerPolicy](https://learn.microsoft.com/en-us/powershell/module/applocker/get-applockerpolicy?view=windowsserver2022-ps)

Для списков продолжайте чтение с next_offset. Настройки сторонних приложений, отдельные журналы поставщиков и загруженные ими модули могут потребовать своих файловых каталогов или дополнительных режимов диагностики. Сервер предоставляет только предопределённые операции чтения, запуск произвольных команд через MCP отсутствует.

## Проверка

Файл tests\Test-WindowsDiagnosticsMcp.ps1 запускается во встроенном Windows PowerShell 5.1. Он проверяет stdio, вызовы диагностических инструментов, анализ и чтение временного файла. Параметр -Live дополнительно читает локальный System, каталог каналов и поставщиков, службы, задания и политики. Файл tests\Test-WindowsDiagnosticsHttp.ps1 проверяет авторизацию, согласование протокола, список инструментов и вызов по HTTP на временном порту localhost.

Запускайте из корня проекта:

~~~powershell
powershell.exe -NoProfile -File .\tests\Test-WindowsDiagnosticsMcp.ps1
powershell.exe -NoProfile -File .\tests\Test-WindowsDiagnosticsHttp.ps1
~~~
