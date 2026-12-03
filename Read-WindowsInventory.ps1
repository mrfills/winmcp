param([hashtable]$Request)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$native = Join-Path $env:SystemRoot 'System32'

function New-Page($Items) {
    $page = @($Items | Select-Object -Skip $Request.offset -First ($Request.limit + 1))
    @{
        offset = $Request.offset
        next_offset = if ($page.Count -gt $Request.limit) { $Request.offset + $Request.limit };
        items = @($page | Select-Object -First $Request.limit)
    }
}

function New-TextPage([string]$Text) {
    $length = [Math]::Min(20000, [Math]::Max(0, $Text.Length - $Request.offset))
    $textPage = if ($length) { $Text.Substring($Request.offset, $length) } else { '' }
    @{
        offset = $Request.offset; text = $textPage
        next_offset = if ($Request.offset + $length -lt $Text.Length) { $Request.offset + $length }
    }
}

function Get-EventDetail($Record) {
    $detail = if ($Request.details -eq 'xml') { $Record.ToXml() } else { $Record.FormatDescription() }
    if ($null -eq $detail) { return @{ text = $null; next_offset = $null } }
    $offset = $Request.detail_offset
    $length = [Math]::Min(16000, [Math]::Max(0, $detail.Length - $offset))
    if ($length -and $offset + $length -lt $detail.Length -and [char]::IsHighSurrogate($detail[$offset + $length - 1])) { $length-- }
    @{
        text = if ($length) { $detail.Substring($offset, $length) } else { '' };
        next_offset = if ($offset + $length -lt $detail.Length) { $offset + $length }
    }
}

function Read-NativeText($Executable, $Options) {
    $ErrorActionPreference = 'Continue'
    $lines = @(& (Join-Path $native $Executable) @Options 2>&1 | ForEach-Object { [string]$_ })
    $exitCode = $LASTEXITCODE
    $page = New-TextPage ($lines -join [Environment]::NewLine)
    $page.exit_code = $exitCode
    $page.status = if ($exitCode -eq 0) { 'ok' } else { 'unavailable' }
    $page
}

function Resolve-LogPath([string]$Root, [string]$RelativePath) {
    if (-not $Root) { throw 'This log root is not configured.' }
    $fullRoot = [IO.Path]::GetFullPath($Root)
    $drive = [IO.Path]::GetPathRoot($fullRoot)
    $segments = $fullRoot.Substring($drive.Length).Split('\', [StringSplitOptions]::RemoveEmptyEntries)
    if ($RelativePath) {
        $relativeSegments = $RelativePath.Replace('/', '\').Split('\')
        foreach ($segment in $relativeSegments) {
            if (-not $segment -or $segment -match '[<>:"|?*\x00-\x1F]|[. ]$') {
                throw 'Use a relative path below the configured log root.'
            }
        }
        $segments += $relativeSegments
    }
    $path = $drive
    foreach ($segment in $segments) {
        $path = Join-Path $path $segment
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A filesystem junction or symbolic link was encountered in the log path.'
        }
    }
    Get-Item -LiteralPath $path -Force
}

function Read-EventPage {
    $pathType = [System.Diagnostics.Eventing.Reader.PathType]::LogName
    $source = $Request.channel
    $oldest = $Request.order -eq 'oldest'
    if ($Request.file) {
        $file = Resolve-LogPath $Request.root_path $Request.file
        if ($file.PSIsContainer -or $file.Extension -notin @('.evtx', '.evt', '.etl')) {
            throw 'Use an EVTX, EVT or ETL event log file.'
        }
        $pathType = [System.Diagnostics.Eventing.Reader.PathType]::FilePath
        $source = $file.FullName
        if ($file.Extension -in @('.etl', '.evt')) { $oldest = $true }
    }
    else {
        $log = Get-WinEvent -ListLog $source
        if ($log.LogType -in @('Analytical', 'Analytic', 'Debug')) { $oldest = $true }
    }

    $end = if ($Request.end_utc) { [DateTimeOffset]::Parse($Request.end_utc).UtcDateTime } else { [DateTime]::UtcNow }
    $start = if ($Request.start_utc) { [DateTimeOffset]::Parse($Request.start_utc).UtcDateTime } else { $end.AddMinutes(-$Request.minutes) }
    if ($start -gt $end) { throw 'The start of the event window must precede its end.' }
    $filters = @("TimeCreated[@SystemTime >= '$($start.ToString('o'))' and @SystemTime <= '$($end.ToString('o'))']")
    if ($Request.event_ids.Count) {
        $ids = @($Request.event_ids | ForEach-Object { 'EventID=' + $_ }) -join ' or '
        $filters += '(' + $ids + ')'
    }
    if ($Request.levels.Count) {
        $levels = @($Request.levels | ForEach-Object { 'Level=' + $_ }) -join ' or '
        $filters += '(' + $levels + ')'
    }
    if ($null -ne $Request.before_record_id) { $filters += 'EventRecordID < ' + $Request.before_record_id }
    if ($null -ne $Request.after_record_id) { $filters += 'EventRecordID > ' + $Request.after_record_id }
    if ($null -ne $Request.record_id) { $filters += 'EventRecordID = ' + $Request.record_id }
    $query = '*[System[' + ($filters -join ' and ') + ']]'
    $definition = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($source, $pathType, $query)
    $definition.ReverseDirection = -not $oldest
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($definition)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $hasMore = $false
    try {
        while ($record = $reader.ReadEvent()) {
            try {
                if ($rows.Count -ge $Request.limit) { $hasMore = $true; break }
                $row = @{
                    host = $record.MachineName; channel = $record.LogName; provider = $record.ProviderName
                    timestamp = if ($null -ne $record.TimeCreated) { $record.TimeCreated.ToUniversalTime().ToString('o') };
                    event_id = $record.Id; record_id = $record.RecordId; level = $record.Level
                    component = 'windows'
                }
                if ($Request.details -ne 'metadata') {
                    try {
                        $detail = Get-EventDetail $record
                        $row[$Request.details] = $detail.text
                        $row.next_detail_offset = $detail.next_offset
                    }
                    catch { $row.detail_error = $_.FullyQualifiedErrorId }
                }
                $rows.Add($row)
            }
            finally { $record.Dispose() }
        }
    }
    finally { $reader.Dispose() }
    @{
        events = $rows.ToArray(); has_more = $hasMore
        order = if ($oldest) { 'oldest' } else { 'newest' }
        next_record_id = if ($hasMore -and $rows.Count) { $rows[$rows.Count - 1].record_id };
        start_utc = $start.ToString('o'); end_utc = $end.ToString('o')
    }
}

function Get-TaskRows {
    $tasks = @(Get-ScheduledTask | Where-Object {
        (-not $Request.name -or $_.TaskName -eq $Request.name) -and
        (-not $Request.task_path -or $_.TaskPath -eq $Request.task_path)
    } | Sort-Object TaskPath, TaskName)
    $page = New-Page $tasks
    $page.items = @(foreach ($task in $page.items) {
        $row = @{
            name = $task.TaskName; path = $task.TaskPath; state = [string]$task.State
            user = $task.Principal.UserId; group = $task.Principal.GroupId
            triggers = @(foreach ($trigger in $task.Triggers) {
                $fields = @{ type = $trigger.CimClass.CimClassName }
                foreach ($property in $trigger.CimInstanceProperties) {
                    $fields[$property.Name] = if ($property.Value -is [Microsoft.Management.Infrastructure.CimInstance]) {
                        $nested = @{}
                        foreach ($nestedProperty in $property.Value.CimInstanceProperties) {
                            $nested[$nestedProperty.Name] = $nestedProperty.Value
                        }
                        $nested
                    }
                    else { $property.Value }
                }
                $fields
            })
            actions = @($task.Actions | Select-Object Execute, Arguments, WorkingDirectory, ClassId, Data)
        }
        if ($Request.name) {
            try {
                $info = $task | Get-ScheduledTaskInfo
                $row.last_run = $info.LastRunTime
                $row.next_run = $info.NextRunTime
                $row.last_result = $info.LastTaskResult
            }
            catch { $row.info_error = $_.FullyQualifiedErrorId }
        }
        $row
    })
    $page
}

function Get-LoadedUserSids {
    Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | ForEach-Object PSChildName |
        Where-Object { $_ -match '^S-\d(?:-\d+)+$' }
}

function Read-RegistryValues($Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $key = Get-Item -LiteralPath $Path
    try {
        foreach ($name in $key.GetValueNames() | Sort-Object) {
            [PSCustomObject]@{
                path = $key.Name; name = $name; kind = [string]$key.GetValueKind($name)
                value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        }
    }
    finally { $key.Close() }
}

function Get-StartupRegistryRows {
    $roots = @('Registry::HKEY_LOCAL_MACHINE\SOFTWARE', 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node')
    $roots += @(Get-LoadedUserSids | ForEach-Object { 'Registry::HKEY_USERS\' + $_ + '\Software' })
    $paths = @(
        'Microsoft\Windows\CurrentVersion\Run', 'Microsoft\Windows\CurrentVersion\RunOnce',
        'Microsoft\Windows\CurrentVersion\RunOnceEx', 'Microsoft\Windows\CurrentVersion\RunServices',
        'Microsoft\Windows\CurrentVersion\RunServicesOnce', 'Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'Microsoft\Windows NT\CurrentVersion\Winlogon', 'Microsoft\Windows NT\CurrentVersion\Windows',
        'Microsoft\Windows NT\CurrentVersion\IniFileMapping\win.ini',
        'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Boot',
        'Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Logon',
        'Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
    )
    foreach ($root in $roots) {
        foreach ($suffix in $paths) {
            $path = Join-Path $root $suffix
            Read-RegistryValues $path
            if ($suffix -match '(?:RunOnceEx|Boot|Logon|Image File Execution Options|SilentProcessExit)$' -and
                (Test-Path -LiteralPath $path)) {
                Get-ChildItem -LiteralPath $path | ForEach-Object { Read-RegistryValues $_.PSPath }
            }
        }
    }
    Read-RegistryValues 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager'
    Read-RegistryValues 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa'
    Read-RegistryValues 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    Read-RegistryValues 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
    $printMonitors = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Print\Monitors'
    if (Test-Path -LiteralPath $printMonitors) {
        Get-ChildItem -LiteralPath $printMonitors | ForEach-Object { Read-RegistryValues $_.PSPath }
    }
}

function Get-StartupFolders {
    $paths = @([Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup'))
    foreach ($sid in Get-LoadedUserSids) {
        $key = 'Registry::HKEY_USERS\' + $sid + '\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders'
        $paths += (Get-ItemProperty -LiteralPath $key -Name Startup -ErrorAction SilentlyContinue).Startup
    }
    foreach ($path in ($paths | Where-Object { $_ -and $_ -match '^[A-Za-z]:\\' } | Sort-Object -Unique)) {
        if (Test-Path -LiteralPath $path -PathType Container) {
            Get-ChildItem -LiteralPath $path -Force | Select-Object Name, FullName, Attributes, LastWriteTimeUtc
        }
    }
}

function Read-PolicyRegistry($Root) {
    $key = $Root
    if ($Request.key) {
        $parts = $Request.key.Split('\')
        if (@($parts | Where-Object { -not $_ -or $_ -match '[:*?\[\]\x00-\x1F/]|^[.]{1,2}$' }).Count) {
            throw 'Specify a registry subkey relative to the policy root.'
        }
        $key += '\' + $Request.key
    }
    $page = @{ path = $key; exists = (Test-Path -LiteralPath $key); items = @(); next_offset = $null; offset = $Request.offset }
    if ($page.exists) {
        $entries = @(Read-RegistryValues $key | Select-Object @{n='entry_type'; e={'value'}}, name, kind, value)
        $entries += @(Get-ChildItem -LiteralPath $key | Sort-Object PSChildName | ForEach-Object {
            @{ entry_type = 'subkey'; name = $_.PSChildName }
        })
        $entriesPage = New-Page $entries
        $page.items = $entriesPage.items
        $page.next_offset = $entriesPage.next_offset
    }
    $page
}

function Read-PolicyData {
    switch ($Request.section) {
        'computer_rsop' { Read-NativeText 'gpresult.exe' @('/scope', 'computer', '/z') }
        'user_rsop' {
            $options = @('/scope', 'user', '/z')
            if ($Request.account) { $options += @('/user', $Request.account) }
            Read-NativeText 'gpresult.exe' $options
        }
        'computer_rsop_classes' {
            if ($Request.class_name) {
                $instances = @(Get-CimInstance -Namespace 'root/RSOP/Computer' -ClassName $Request.class_name | ForEach-Object {
                    $entry = @{}
                    foreach ($field in $_.CimInstanceProperties) {
                        $entry[$field.Name] = if ($field.Value -is [Microsoft.Management.Infrastructure.CimInstance]) {
                            [string]$field.Value
                        }
                        else { $field.Value }
                    }
                    $entry
                })
                New-Page $instances
            }
            else {
                New-Page @(Get-CimClass -Namespace 'root/RSOP/Computer' -ClassName 'RSOP_*' |
                    ForEach-Object CimClassName | Sort-Object)
            }
        }
        'computer_registry' { Read-PolicyRegistry 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies' }
        'computer_policy_current_version' { Read-PolicyRegistry 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies' }
        'user_registry' {
            if ($Request.sid) { Read-PolicyRegistry ('Registry::HKEY_USERS\' + $Request.sid + '\Software\Policies') }
            else { New-Page @(Get-LoadedUserSids | Sort-Object) }
        }
        'policy_manager' { Read-PolicyRegistry 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\PolicyManager' }
        'audit' { Read-NativeText 'auditpol.exe' @('/get', '/category:*', '/r') }
        'account' { Read-NativeText 'net.exe' @('accounts') }
        'applocker' { New-TextPage (Get-AppLockerPolicy -Effective -Xml) }
        'firewall' {
            New-Page @(Get-NetFirewallRule -PolicyStore ActiveStore | Sort-Object Name |
                Select-Object Name, DisplayName, Enabled, Profile, Direction, Action, PolicyStoreSource, PolicyStoreSourceType)
        }
        'domain_gpos' {
            New-Page @(Get-GPO -All | Sort-Object DisplayName, Id |
                Select-Object DisplayName, Id, DomainName, GpoStatus, CreationTime, ModificationTime)
        }
        'gpo_report' {
            if (-not $Request.gpo_id) { throw 'Supply the GPO identifier.' }
            New-TextPage (Get-GPOReport -Guid ([Guid]$Request.gpo_id) -ReportType Xml)
        }
    }
}

switch ($Request.operation) {
    'list_event_logs' {
        $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
        $channels = @($session.GetLogNames() | Sort-Object)
        $result = New-Page $channels
        $result.items = @(foreach ($channel in $result.items) {
            try {
                Get-WinEvent -ListLog $channel | Select-Object LogName, LogType, IsEnabled, RecordCount,
                    LogFilePath, LogMode, MaximumSizeInBytes, OwningProviderName, ProviderNames
            }
            catch { @{ LogName = $channel; metadata_error = $_.FullyQualifiedErrorId } }
        })
        $result.total = $channels.Count
    }
    'list_event_providers' {
        if ($Request.name) {
            $provider = Get-WinEvent -ListProvider $Request.name
            $definitions = @($provider.Events | Sort-Object Id, Version | Select-Object Id, Version,
                @{n='level'; e={$_.Level.Name}}, @{n='channel'; e={$_.LogLink.LogName}},
                @{n='task'; e={$_.Task.Name}}, @{n='opcode'; e={$_.Opcode.Name}})
            $result = New-Page $definitions
            $result.provider = $provider.Name
            $result.channels = @($provider.LogLinks | ForEach-Object LogName)
        }
        else {
            $session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
            $providers = @($session.GetProviderNames() | Sort-Object)
            $result = New-Page $providers
            $result.total = $providers.Count
        }
    }
    'query_events' { $result = Read-EventPage }
    'list_services' {
        $class = if ($Request.kind -eq 'driver') { 'Win32_SystemDriver' } else { 'Win32_Service' }
        $services = @(Get-CimInstance -ClassName $class -OperationTimeoutSec 10 | Where-Object {
            (-not $Request.name -or $_.Name -eq $Request.name) -and
            (-not $Request.state -or $_.State -eq $Request.state) -and
            (-not $Request.start_mode -or $_.StartMode -eq $Request.start_mode)
        } | Sort-Object Name | Select-Object Name, DisplayName, State, StartMode, DelayedAutoStart,
            ProcessId, StartName, PathName, ServiceType, ExitCode)
        $result = New-Page $services
        if ($Request.name -and $services.Count) {
            $result.trigger_info = Read-NativeText 'sc.exe' @('qtriggerinfo', $services[0].Name)
        }
    }
    'list_scheduled_tasks' { $result = Get-TaskRows }
    'inventory_startup' {
        $result = switch ($Request.section) {
            'boot' { Read-NativeText 'bcdedit.exe' @('/enum', 'all') }
            'registry' { New-Page @(Get-StartupRegistryRows | Sort-Object path, name) }
            'folders' { New-Page @(Get-StartupFolders | Sort-Object FullName) }
            'profiles' { New-Page @(Get-LoadedUserSids | Sort-Object) }
            'wmi_filters' {
                New-Page @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter |
                    Sort-Object Name | Select-Object Name, EventNamespace, QueryLanguage, Query)
            }
            'wmi_consumers' {
                New-Page @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer |
                    Sort-Object Name | Select-Object Name, @{n='type'; e={$_.CimClass.CimClassName}},
                        ExecutablePath, CommandLineTemplate, ScriptFileName, ScriptingEngine, ScriptText)
            }
            'wmi_bindings' {
                New-Page @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding |
                    ForEach-Object { @{ consumer = [string]$_.Consumer; filter = [string]$_.Filter } })
            }
            'processes' {
                New-Page @(Get-CimInstance -ClassName Win32_Process -OperationTimeoutSec 10 |
                    Sort-Object ProcessId | Select-Object Name, ProcessId, ParentProcessId,
                        CreationDate, ExecutablePath, CommandLine, WorkingSetSize)
            }
        }
    }
    'read_policies' { $result = Read-PolicyData }
    { $_ -in @('list_log_files', 'collect_tss_diagnostics') } {
        if ($Request.operation -eq 'collect_tss_diagnostics' -and -not (Test-Path -LiteralPath $Request.root_path)) {
            $result = @{ status = 'no_existing_collection'; items = @(); root = $Request.root_path }
            break
        }
        $directory = Resolve-LogPath $Request.root_path $Request.path
        if (-not $directory.PSIsContainer) { throw 'Specify a log directory.' }
        $result = New-Page @(Get-ChildItem -LiteralPath $directory.FullName -Force | Sort-Object Name |
            Select-Object Name, PSIsContainer, Length, LastWriteTimeUtc,
                @{ n='reparse_point'; e={[bool]($_.Attributes -band [IO.FileAttributes]::ReparsePoint)} })
        $result.path = $Request.path
    }
    'read_log_file' {
        $file = Resolve-LogPath $Request.root_path $Request.path
        if ($file.PSIsContainer) { throw 'Specify a log file.' }
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
        try {
            $size = $stream.Length
            $stream.Position = $Request.offset
            $buffer = New-Object byte[] $Request.max_bytes
            $readCount = 0
            while ($readCount -lt $buffer.Length) {
                $count = $stream.Read($buffer, $readCount, $buffer.Length - $readCount)
                if ($count -eq 0) { break }
                $readCount += $count
            }
            $encoding = switch ($Request.encoding) {
                'utf8' { [Text.Encoding]::UTF8 }
                'utf16le' { [Text.Encoding]::Unicode }
                'windows-1251' { [Text.Encoding]::GetEncoding(1251) }
            }
            $content = if ($encoding) { $encoding.GetString($buffer, 0, $readCount) }
                else { [Convert]::ToBase64String($buffer, 0, $readCount) }
            $result = @{
                path = $Request.path; size = $size; offset = $Request.offset; bytes_read = $readCount
                encoding = $Request.encoding; content = $content; modified_utc = $file.LastWriteTimeUtc.ToString('o')
                next_offset = if ($readCount -gt 0 -and $stream.Position -lt $size) { $stream.Position }
            }
        }
        finally { $stream.Dispose() }
    }
}

$result.target = $Request.target
$result | ConvertTo-Json -Compress -Depth 20
