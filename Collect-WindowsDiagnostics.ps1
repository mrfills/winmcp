param([hashtable]$Request)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$checks = New-Object 'System.Collections.Generic.List[object]'
$events = New-Object 'System.Collections.Generic.List[object]'
$state = @{}
$windowEnd = [DateTime]::UtcNow
$windowStart = $windowEnd.AddMinutes(-$Request.minutes)
$incidentAt = $null
if ($Request.incident_at) {
    $incidentAt = [DateTimeOffset]::Parse($Request.incident_at).UtcDateTime
    $windowStart = $incidentAt.AddSeconds(-$Request.before_seconds)
    $windowEnd = $incidentAt.AddSeconds($Request.after_seconds)
}
$network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
$machine = $network.HostName
if ($network.DomainName) { $machine += '.' + $network.DomainName }

function Add-Check($Code, $Status, $Summary, $Data = @{}) {
    $checks.Add(@{ code = $Code; status = $Status; summary = $Summary; data = $Data })
}

function Invoke-Probe($Code, [scriptblock]$Probe) {
    try { & $Probe }
    catch {
        Add-Check $Code 'unavailable' 'The check could not be completed.' @{
            category = [string]$_.CategoryInfo.Category
            error_id = $_.FullyQualifiedErrorId
        }
    }
}

function Read-Events($Channel, $Provider = @(), $Ids = @(), $Levels = @(), [switch]$OneC,
    [string]$XPath, [scriptblock]$SelectRecord, [switch]$RdpDetails,
    $Destination = $events, [string]$CheckCode = ('event_log:' + $Channel), [int]$MaxRecords = $Request.max_events) {
    $filter = @{ LogName = $Channel; StartTime = $windowStart; EndTime = $windowEnd }
    if ($Provider.Count) { $filter.ProviderName = [string[]]$Provider }
    if ($Ids.Count) { $filter.Id = [int[]]$Ids }
    if ($Levels.Count) { $filter.Level = [int[]]$Levels }
    $limit = $MaxRecords + 1
    if ($OneC -or $SelectRecord) { $limit = 501 }
    $code = $CheckCode
    try {
        $sample = if ($XPath) {
            @(Get-WinEvent -LogName $Channel -FilterXPath $XPath -MaxEvents $limit)
        }
        else { @(Get-WinEvent -FilterHashtable $filter -MaxEvents $limit) }
        $sample = @($sample)
        $matched = $sample
        if ($OneC) {
            $matched = @($sample | Where-Object {
                $_.Properties.Count -gt 0 -and
                [string]$_.Properties[0].Value -match '^(ragent|rmngr|rphost|ras)\.exe$'
            })
        }
        if ($SelectRecord) { $matched = @($matched | Where-Object -FilterScript $SelectRecord) }
        foreach ($record in ($matched | Select-Object -First $MaxRecords)) {
            if (-not $record.TimeCreated) { continue }
            $eventRow = @{
                timestamp = $record.TimeCreated.ToUniversalTime().ToString('o')
                host = $machine; channel = $record.LogName; provider = $record.ProviderName
                event_id = $record.Id; record_id = $record.RecordId; level = $record.Level
                component = $Request.profile
            }
            if ($RdpDetails) {
                try { $eventRow.data = Get-RdpEventDetails $record }
                catch { $eventRow.data = @{ detail_error = $_.FullyQualifiedErrorId } }
            }
            $Destination.Add($eventRow)
        }
        $sampleLimited = $sample.Count -eq $limit -or $matched.Count -gt $MaxRecords
        $status = if ($sampleLimited) { 'warning' } else { 'ok' }
        Add-Check $code $status 'Event log queried.' @{
            matched = $matched.Count; sample_limited = $sampleLimited
        }
    }
    catch {
        if (($_.FullyQualifiedErrorId -split ',')[0] -eq 'NoMatchingEventsFound') {
            Add-Check $code 'ok' 'No matching events in the requested window.' @{ matched = 0 }
        }
        else {
            Add-Check $code 'unavailable' 'The event log could not be read.' @{
                category = [string]$_.CategoryInfo.Category
                error_id = $_.FullyQualifiedErrorId
            }
        }
    }
}

function Get-RdpEventDetails($Record) {
    $details = @{}
    $values = @($Record.Properties | ForEach-Object { $_.Value })
    if ($Record.ActivityId -and $Record.ActivityId -ne [Guid]::Empty) {
        $details.activity_id = [string]$Record.ActivityId
    }
    switch ($Record.ProviderName) {
        'Microsoft-Windows-TerminalServices-LocalSessionManager' {
            $stages = @{
                21 = 'session_logon'; 22 = 'shell_start_notification'; 23 = 'session_logoff'
                24 = 'session_disconnected'; 25 = 'session_reconnected'
                39 = 'disconnected_by_session'; 40 = 'disconnect_reason'
            }
            if ($stages.ContainsKey([int]$Record.Id)) { $details.stage = $stages[[int]$Record.Id] }
            if ($Record.Id -in @(21, 22, 23, 24, 25) -and $values.Count -ge 2) {
                $details.account = [string]$values[0]
                $details.session_id = [int]$values[1]
                if ($values.Count -ge 3) { $details.source_address = [string]$values[2] }
            }
            if ($Record.Id -in @(39, 40) -and $values.Count -ge 2) {
                $details.session_id = [int]$values[0]
                if ($Record.Id -eq 39) { $details.source_session_id = [int]$values[1] }
                else { $details.reason_code = [long]$values[1] }
            }
        }
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager' {
            if ($Record.Id -eq 1149 -and $values.Count -ge 3) {
                $details.stage = 'rdp_authentication'
                $details.account = if ($values[1]) { "$($values[1])\$($values[0])" } else { [string]$values[0] }
                $details.source_address = [string]$values[2]
            }
        }
        'Microsoft-Windows-TerminalServices-ClientActiveXCore' {
            if ($Record.Id -eq 1026 -and $values.Count -ge 2) {
                $details.stage = 'client_disconnect'
                $details.reason_code = $values[1]
            }
        }
        'Microsoft-Windows-Security-Auditing' {
            $audit = @{}
            ([xml]$Record.ToXml()).Event.EventData.Data | ForEach-Object { $audit[[string]$_.Name] = $_.'#text' }
            if ($Record.Id -in @(4800, 4801)) {
                $details.stage = if ($Record.Id -eq 4800) { 'session_locked' } else { 'session_unlocked' }
                $details.account = if ($audit.TargetDomainName) { $audit.TargetDomainName + '\' + $audit.TargetUserName } else { $audit.TargetUserName }
                if ($audit.SessionId -match '^\d+$') { $details.session_id = [long]$audit.SessionId }
                $details.logon_id = $audit.TargetLogonId
                return $details
            }
            $details.stage = if ($Record.Id -eq 4624) { 'remote_interactive_logon' } else { 'remote_interactive_logon_failed' }
            $details.account = if ($audit.TargetDomainName) { $audit.TargetDomainName + '\' + $audit.TargetUserName } else { $audit.TargetUserName }
            $details.source_address = $audit.IpAddress
            $details.logon_type = $audit.LogonType
            $details.logon_id = $audit.TargetLogonId
            $details.status = $audit.Status
            $details.sub_status = $audit.SubStatus
        }
        { $_ -in @('Application Error', 'Application Hang') } {
            $details.app_name = [string]$values[0]
        }
    }
    if ($Record.LogName -ne 'Security') {
        try {
            $message = $Record.FormatDescription()
            if ($message) {
                $details.message_excerpt = $message.Substring(0, [Math]::Min(800, $message.Length))
            }
        }
        catch { $details.message_error = $_.FullyQualifiedErrorId }
    }
    $details
}

function Get-WtsNativeType {
    $domain = [AppDomain]::CurrentDomain
    $existing = $domain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'WinMcp.WtsReader' } |
        Select-Object -First 1
    if ($existing) {
        $nativeType = $existing.GetType('WinMcp.WtsReader')
        if ($nativeType) { return $nativeType }
    }
    $assembly = $domain.DefineDynamicAssembly([Reflection.AssemblyName]::new('WinMcp.WtsReader'),
        [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module = $assembly.DefineDynamicModule('WinMcp.WtsReader')
    $builder = $module.DefineType('WinMcp.WtsReader', [Reflection.TypeAttributes]'Public, Abstract, Sealed')
    $library = Join-Path ([Environment]::SystemDirectory) 'wtsapi32.dll'
    $pointerRef = [IntPtr].MakeByRefType()
    $intRef = [int].MakeByRefType()
    $signatures = @(
        @{ name = 'WTSEnumerateSessionsW'; result = [int]; parameters = @([IntPtr], [int], [int], $pointerRef, $intRef) }
        @{ name = 'WTSQuerySessionInformationW'; result = [int]; parameters = @([IntPtr], [int], [int], $pointerRef, $intRef) }
        @{ name = 'WTSFreeMemory'; result = [void]; parameters = @([IntPtr]) }
    )
    foreach ($signature in $signatures) {
        $method = $builder.DefinePInvokeMethod($signature.name, $library,
            [Reflection.MethodAttributes]'Public, Static, PinvokeImpl', [Reflection.CallingConventions]::Standard,
            $signature.result, [type[]]$signature.parameters,
            [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
        $method.SetImplementationFlags($method.GetMethodImplementationFlags() -bor [Reflection.MethodImplAttributes]::PreserveSig)
    }
    $builder.CreateType()
}

function Get-RdpWtsSessions {
    $native = Get-WtsNativeType
    $sessions = [IntPtr]::Zero
    $count = 0
    if (-not $native::WTSEnumerateSessionsW([IntPtr]::Zero, 0, 1, [ref]$sessions, [ref]$count)) {
        throw 'Windows did not provide the WTS session list to the current identity.'
    }
    $states = @('active', 'connected', 'connect_query', 'shadow', 'disconnected', 'idle', 'listen', 'reset', 'down', 'init')
    $pointerSize = [IntPtr]::Size
    try {
        for ($index = 0; $index -lt $count; $index++) {
            # WTS_SESSION_INFOW: DWORD, aligned pointer, then the connection state enum.
            $entry = [IntPtr]::Add($sessions, 3 * $pointerSize * $index)
            $id = [Runtime.InteropServices.Marshal]::ReadInt32($entry)
            if ($id -le 0 -or ($null -ne $Request.session_id -and $id -ne $Request.session_id)) { continue }
            $connection = [Runtime.InteropServices.Marshal]::ReadInt32($entry, 2 * $pointerSize)
            if ($connection -eq 6) { continue }
            $stationPtr = [Runtime.InteropServices.Marshal]::ReadIntPtr($entry, $pointerSize)
            $row = @{
                session_id = $id; station = [Runtime.InteropServices.Marshal]::PtrToStringUni($stationPtr)
                connection_state = if ($connection -ge 0 -and $connection -lt $states.Count) { $states[$connection] } else { 'unknown' };
                lock_state = 'unknown'; account = $null
            }
            $info = [IntPtr]::Zero
            $length = 0
            # WTSSessionInfoEx is class 25. Its level-1 union begins at offset 8 in WTSINFOEXW.
            if ($native::WTSQuerySessionInformationW([IntPtr]::Zero, $id, 25, [ref]$info, [ref]$length)) {
                try {
                    if ($length -ge 164 -and [Runtime.InteropServices.Marshal]::ReadInt32($info) -eq 1 -and
                        [Runtime.InteropServices.Marshal]::ReadInt32($info, 8) -eq $id) {
                        $flags = [Runtime.InteropServices.Marshal]::ReadInt32($info, 16)
                        $currentState = [Runtime.InteropServices.Marshal]::ReadInt32($info, 12)
                        if ($currentState -ge 0 -and $currentState -lt $states.Count) {
                            $row.connection_state = $states[$currentState]
                        }
                        if ($flags -eq 0) { $row.lock_state = 'locked' }
                        if ($flags -eq 1) { $row.lock_state = 'unlocked' }
                        $unicodeUser = [Runtime.InteropServices.Marshal]::PtrToStringUni([IntPtr]::Add($info, 86), 21).Split([char]0)[0]
                        $unicodeDomain = [Runtime.InteropServices.Marshal]::PtrToStringUni([IntPtr]::Add($info, 128), 18).Split([char]0)[0]
                        if ($unicodeUser) {
                            $row.account = if ($unicodeDomain) { $unicodeDomain + '\' + $unicodeUser } else { $unicodeUser }
                        }
                    }
                }
                finally { $native::WTSFreeMemory($info) }
            }
            $row
        }
    }
    finally { $native::WTSFreeMemory($sessions) }
}

function Read-RdpSessionLocks {
    Invoke-Probe 'rdp.session_state' {
        $rows = @(Get-RdpWtsSessions | Select-Object -First 101)
        $unknown = @($rows | Where-Object { $_.lock_state -eq 'unknown' }).Count
        $status = if ($unknown -or $rows.Count -gt 100) { 'warning' } else { 'ok' }
        Add-Check 'rdp.session_state' $status 'Current connection and lock state are separate WTS properties.' @{
            sessions = @($rows | Select-Object -First 100)
            unknown_lock_states = $unknown; truncated = $rows.Count -gt 100
        }
    }
    $end = $windowEnd.ToString('o')
    $historyMinutes = if ($Request.lock_history_minutes) { $Request.lock_history_minutes } else { 180 }
    $start = $windowEnd.AddMinutes(-$historyMinutes).ToString('o')
    $xpath = "*[System[(EventID=4800 or EventID=4801) and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']]]"
    if ($null -ne $Request.session_id) { $xpath += " and *[EventData[Data[@Name='SessionId']='$($Request.session_id)']]" }
    $history = New-Object 'System.Collections.Generic.List[object]'
    Read-Events 'Security' -XPath $xpath -RdpDetails -Destination $history -CheckCode 'rdp.lock_history' -MaxRecords 80
    $state.lock_history = @{
        start_utc = $start; end_utc = $end
        events = @($history | Sort-Object -Property { $_.timestamp }, { $_.record_id })
    }
}

function Read-RdpIncidentSources {
    Read-Events 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' @() @(1149) -RdpDetails
    Read-Events 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' @() @(21, 22, 23, 24, 25, 39, 40) -RdpDetails
    Read-Events 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational' @() @() @() -RdpDetails
    Read-Events 'Microsoft-Windows-Winlogon/Operational' @() @() @(1, 2, 3) -RdpDetails
    Read-Events 'Microsoft-Windows-User Profile Service/Operational' @() @() @(1, 2, 3) -RdpDetails
    Read-Events 'Microsoft-Windows-GroupPolicy/Operational' @() @() @(1, 2, 3) -RdpDetails
    Read-Events 'Application' @('Microsoft-Windows-User Profiles Service') @() @(1, 2, 3) -RdpDetails
    Read-Events 'Application' @('Application Error', 'Application Hang') @(1000, 1002) -RdpDetails -SelectRecord {
        $_.Properties.Count -gt 0 -and
        [string]$_.Properties[0].Value -match '^(explorer|userinit|dwm|winlogon|sihost|rdpshell|rdpinit)\.exe$'
    }
    $start = $windowStart.ToString('o')
    $end = $windowEnd.ToString('o')
    $systemProviders = @('Microsoft-Windows-Winlogon', 'Winlogon', 'Microsoft-Windows-Resource-Exhaustion-Detector',
        'Microsoft-Windows-Kernel-Power', 'Display', 'disk', 'Ntfs', 'Schannel')
    $providerConditions = ($systemProviders | ForEach-Object { "Provider[@Name='$_']" }) -join ' or '
    $systemXPath = "*[System[($providerConditions) and (Level=1 or Level=2 or Level=3) and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']]]"
    Read-Events 'System' -XPath $systemXPath -RdpDetails

    if (Get-Service -Name 'frxsvc' -ErrorAction SilentlyContinue) {
        Read-Events 'Microsoft-FSLogix-Apps/Operational' @() @() @(1, 2, 3) -RdpDetails
        Read-Events 'Microsoft-FSLogix-Apps/Admin' @() @() @(1, 2, 3) -RdpDetails
    }
    $securityXPath = "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$end']]] and " +
        "*[EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='12']]"
    Read-Events 'Security' -XPath $securityXPath -RdpDetails

    Invoke-Probe 'rdp.session_snapshot' {
        $ErrorActionPreference = 'Continue'
        $sessionLines = @(& (Join-Path $env:SystemRoot 'System32\quser.exe') 2>&1 | Select-Object -First 60 |
            ForEach-Object { [string]$_ })
        $exitCode = $LASTEXITCODE
        $status = if ($exitCode -eq 0) { 'ok' } else { 'unavailable' }
        Add-Check 'rdp.session_snapshot' $status 'Current session list from quser.' @{
            exit_code = $exitCode; lines = $sessionLines
        }
    }
    Invoke-Probe 'rdp.process_snapshot' {
        $processes = @(Get-Process | Where-Object {
            $_.Name -in @('explorer', 'userinit', 'dwm', 'winlogon', 'sihost', 'rdpshell', 'rdpinit', 'frxsvc') -and
            ($null -eq $Request.session_id -or $_.SessionId -eq $Request.session_id)
        } | Sort-Object SessionId, Name | Select-Object -First 60 Name, Id, SessionId)
        Add-Check 'rdp.process_snapshot' 'ok' 'Current desktop-related processes grouped by Windows session ID.' @{
            processes = $processes
        }
    }
}

function Get-RdpSessionTimeline($Rows) {
    $sessionEvents = @($Rows | Where-Object {
        $_.provider -eq 'Microsoft-Windows-TerminalServices-LocalSessionManager' -and
        $_.channel -eq 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -and
        $null -ne $_.data.session_id -and
        ($null -eq $Request.session_id -or $_.data.session_id -eq $Request.session_id)
    })
    foreach ($group in ($sessionEvents | Group-Object -Property { $_.data.session_id })) {
        $remote = @($group.Group | Where-Object {
            $_.data.source_address -and $_.data.source_address -notin @('LOCAL', '-', '127.0.0.1', '::1')
        })
        if (-not $remote.Count -and $null -eq $Request.session_id) { continue }
        @{
            session_id = [int]$group.Name
            remote_address_observed = [bool]$remote.Count
            stages = @($group.Group | Sort-Object -Property { $_.timestamp }, { $_.record_id } | ForEach-Object {
                @{
                    timestamp = $_.timestamp; event_id = $_.event_id; record_id = $_.record_id
                    stage = $_.data.stage; account = $_.data.account; source_address = $_.data.source_address
                    reason_code = $_.data.reason_code; source_session_id = $_.data.source_session_id
                }
            })
        }
    }
}

function Get-Services([string]$Filter) {
    Get-CimInstance -ClassName Win32_Service -Filter $Filter -OperationTimeoutSec 8
}

function Get-TcpListeners {
    try { Get-NetTCPConnection -State Listen }
    catch {
        if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'CmdletizationQuery_NotFound_State') { throw }
    }
}

function Show-Services($Services) {
    foreach ($service in $Services) {
        if (-not $service) { continue }
        @{
            name = $service.Name; state = $service.State
            start_mode = $service.StartMode; pid = $service.ProcessId
        }
    }
}

function Show-Listeners($Listeners) {
    foreach ($listener in ($Listeners | Select-Object -First 50)) {
        @{ address = $listener.LocalAddress; port = $listener.LocalPort; pid = $listener.OwningProcess }
    }
}

function Resolve-DnsProbe($Name, $RecordType, $Resolver, $Code) {
    if (-not $Name) {
        Add-Check $Code 'not_applicable' 'Specify a DNS name to test, or run on a domain-joined host.'
        return
    }
    $options = @{
        Name = $Name.TrimEnd('.') + '.'; Type = $RecordType; DnsOnly = $true
        NoHostsFile = $true; QuickTimeout = $true
    }
    if ($Resolver) { $options.Server = $Resolver }
    $data = @{ name = $options.Name; type = $RecordType; resolver = $Resolver }
    try {
        $data.answers = @(Resolve-DnsName @options | Where-Object {
            $_.Section -eq 'Answer' -and
            ($_.Type -eq $RecordType -or ($RecordType -eq 'A_AAAA' -and $_.Type -in @('A', 'AAAA')))
        } | Select-Object -First 25 Name, @{ n='type'; e={[string]$_.Type} }, IPAddress, NameHost,
            NameTarget, Port, Priority, Weight, PrimaryServer, NameExchange, Preference, Strings)
        $status = if ($data.answers.Count) { 'ok' } else { 'warning' }
        Add-Check $Code $status 'DNS query completed.' $data
    }
    catch {
        $data.error_id = $_.FullyQualifiedErrorId
        $dnsFailure = $_.FullyQualifiedErrorId -match '^(DNS_ERROR_|ERROR_TIMEOUT|WSAETIMEDOUT)'
        $status = if ($dnsFailure) { 'warning' } else { 'unavailable' }
        Add-Check $Code $status 'The DNS query did not return usable answers.' $data
    }
}

function Read-SqlDatabases($Service) {
    $endpoint = 'lpc:localhost'
    if ($Service.Name.StartsWith('MSSQL$', [StringComparison]::OrdinalIgnoreCase)) {
        $endpoint += '\' + $Service.Name.Substring(6)
    }
    $settings = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $settings.DataSource = $endpoint
    $settings.InitialCatalog = 'master'
    $settings.IntegratedSecurity = $true
    $settings.ConnectTimeout = 5
    $settings.Pooling = $false
    $connection = [System.Data.SqlClient.SqlConnection]::new($settings.ConnectionString)
    $data = @{ instance = $Service.Name; protocol = 'shared_memory'; databases = @() }
    try {
        $connection.Open()
        $command = $connection.CreateCommand()
        try {
            $command.CommandTimeout = 5
            $command.CommandText = 'SELECT TOP (51) name, state_desc, log_reuse_wait_desc FROM sys.databases ORDER BY CASE WHEN state = 0 THEN 1 ELSE 0 END, database_id;'
            $reader = $command.ExecuteReader()
            try {
                $rows = @(while ($reader.Read()) {
                    @{
                        name = $reader.GetValue(0); state = $reader.GetValue(1)
                        log_reuse_wait = $reader.GetValue(2)
                    }
                })
            }
            finally { $reader.Dispose() }
        }
        finally { $command.Dispose() }
        $data.databases = @($rows | Select-Object -First 50)
        $data.truncated = $rows.Count -gt 50
        $status = if (@($rows | Where-Object state -ne 'ONLINE').Count) { 'warning' } else { 'ok' }
        Add-Check 'sql.database_state' $status 'Database states visible to the current Windows identity.' $data
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [System.Data.SqlClient.SqlException]) { $data.sql_error = $cause.Number }
        Add-Check 'sql.database_state' 'unavailable' 'The local SQL query could not be completed.' $data
    }
    finally { $connection.Dispose() }
}

switch ($Request.profile) {
    'rdp' {
        if ($Request.side -eq 'client') {
            Read-Events 'Microsoft-Windows-TerminalServices-RDPClient/Operational' @() @() @() -RdpDetails
            break
        }
        Invoke-Probe 'rdp.service' {
            $service = Get-Services "Name='TermService'"
            $state.term_service = $service
            $status = if ($service.State -eq 'Running') { 'ok' } else { 'warning' }
            Add-Check 'rdp.service' $status 'Remote Desktop Services state.' @{ services = @(Show-Services $service) }
        }
        Invoke-Probe 'rdp.config' {
            $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            $local = Get-ItemProperty -LiteralPath $base
            $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            $policy = if (Test-Path -LiteralPath $policyPath) { Get-ItemProperty -LiteralPath $policyPath }
            $settings = Get-ItemProperty -LiteralPath (Join-Path $base 'WinStations\RDP-Tcp')
            $denied = $local.fDenyTSConnections
            if ($null -ne $policy.fDenyTSConnections) { $denied = $policy.fDenyTSConnections }
            $nla = $settings.UserAuthentication
            if ($null -ne $policy.UserAuthentication) { $nla = $policy.UserAuthentication }
            $status = if ($denied -eq 1) { 'warning' } else { 'ok' }
            Add-Check 'rdp.config' $status 'Effective RDP settings from local configuration and policy.' @{
                connections_denied = $denied; tcp_port = $settings.PortNumber; nla_required = $nla
            }
            Invoke-Probe 'rdp.listener' {
                $listeners = @(Get-TcpListeners | Where-Object LocalPort -eq $settings.PortNumber)
                $termPid = $state.term_service.ProcessId
                $status = if (-not $listeners.Count) { 'warning' } else { 'ok' }
                if ($listeners.Count -and $termPid -gt 0 -and
                    $termPid -notin $listeners.OwningProcess) { $status = 'warning' }
                Add-Check 'rdp.listener' $status 'Local TCP listeners on the configured RDP port.' @{
                    port = $settings.PortNumber; termservice_pid = $termPid
                    listeners = @(Show-Listeners $listeners)
                }
            }
        }
        Invoke-Probe 'rdp.firewall' {
            $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name 'RemoteDesktop*' -ErrorAction SilentlyContinue -ErrorVariable firewallErrors)
            $errors = @($firewallErrors | Where-Object FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*')
            if ($errors.Count) { throw $errors[0] }
            $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled, DefaultInboundAction)
            Add-Check 'rdp.firewall' 'ok' 'Firewall profiles and built-in Remote Desktop rules.' @{
                profiles = $profiles
                rules = @($rules | Select-Object -First 30 Name, Enabled, Profile, Direction, Action)
            }
        }
        Invoke-Probe 'rdp.session_policy' {
            $serverPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            $listener = Get-ItemProperty -LiteralPath (Join-Path $serverPath 'WinStations\RDP-Tcp')
            $serverSettings = Get-ItemProperty -LiteralPath $serverPath
            $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            $computerPolicy = if (Test-Path -LiteralPath $policyPath) { Get-ItemProperty -LiteralPath $policyPath }
            $systemPolicyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
            $systemPolicy = if (Test-Path -LiteralPath $systemPolicyPath) { Get-ItemProperty -LiteralPath $systemPolicyPath }
            Add-Check 'rdp.session_policy' 'ok' 'Host configuration and machine policy values for RDP session reuse and time limits.' @{
                local_single_session_per_user = $serverSettings.fSingleSessionPerUser
                policy_single_session_per_user = $computerPolicy.fSingleSessionPerUser
                machine_inactivity_lock_seconds = $systemPolicy.InactivityTimeoutSecs
                listener_limits_ms = @{
                    active = $listener.MaxConnectionTime; idle = $listener.MaxIdleTime
                    disconnected = $listener.MaxDisconnectionTime
                }
                policy_limits_ms = @{
                    active = $computerPolicy.MaxConnectionTime; idle = $computerPolicy.MaxIdleTime
                    disconnected = $computerPolicy.MaxDisconnectionTime
                }
            }
        }
        Read-RdpSessionLocks
        if ($incidentAt) { Read-RdpIncidentSources }
        else {
            Read-Events 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
            Read-Events 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        }
    }
    'ad' {
        Invoke-Probe 'ad.role' {
            $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 8
            $state.system = $system
            $dc = $system.DomainRole -in @(4, 5)
            $state.is_dc = $dc
            $status = if ($dc) { 'ok' } else { 'not_applicable' }
            Add-Check 'ad.role' $status 'Domain role of the inspected host.' @{
                is_domain_controller = $dc; domain = $system.Domain
                domain_joined = $system.PartOfDomain
            }
        }
        if ($state.system.PartOfDomain) {
            Resolve-DnsProbe ('_ldap._tcp.dc._msdcs.' + $state.system.Domain) 'SRV' $null 'ad.dc_locator'
        }
        if ($state.is_dc) {
            Invoke-Probe 'ad.services' {
                $services = @(Get-Services "Name='NTDS' OR Name='ADWS' OR Name='KDC' OR Name='Netlogon' OR Name='DFSR' OR Name='W32Time'")
                $essential = @('NTDS', 'KDC', 'Netlogon')
                $running = @($services | Where-Object State -eq 'Running' | ForEach-Object Name)
                $status = if (@($essential | Where-Object { $_ -notin $running }).Count) { 'warning' } else { 'ok' }
                Add-Check 'ad.services' $status 'AD DS and supporting service states.' @{ services = @(Show-Services $services) }
            }
            Invoke-Probe 'ad.replication' {
                $partners = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -Scope Server -PartnerType Inbound -Server localhost)
                $failed = @($partners | Where-Object { $_.LastReplicationResult -ne 0 -or $_.ConsecutiveReplicationFailures -gt 0 })
                $status = if ($failed.Count) { 'warning' } else { 'ok' }
                Add-Check 'ad.replication' $status 'Inbound replication partner metadata.' @{
                    partner_count = $partners.Count; failed_count = $failed.Count
                    failures = @($failed | Select-Object -First 25 Partner, Partition, LastReplicationAttempt,
                        LastReplicationSuccess, LastReplicationResult, ConsecutiveReplicationFailures)
                }
            }
            Invoke-Probe 'ad.shares' {
                $shares = @(Get-SmbShare | Where-Object Name -in @('SYSVOL', 'NETLOGON') | ForEach-Object Name)
                $status = if ($shares.Count -eq 2) { 'ok' } else { 'warning' }
                Add-Check 'ad.shares' $status 'Domain controller shares.' @{ present = $shares }
            }
            Read-Events 'Directory Service' @() @() @(1, 2, 3)
            Read-Events 'DFS Replication' @() @() @(1, 2, 3)
        }
    }
    'dns' {
        Invoke-Probe 'dns.service' {
            $dnsService = Get-Services "Name='DNS'"
            $state.has_dns_service = [bool]$dnsService
            $status = if (-not $dnsService) { 'not_applicable' } elseif ($dnsService.State -ne 'Running') { 'warning' } else { 'ok' }
            Add-Check 'dns.service' $status 'Local Windows DNS Server service.' @{ services = @(Show-Services $dnsService) }
        }
        Invoke-Probe 'dns.resolvers' {
            $resolvers = @(Get-DnsClientServerAddress | Where-Object ServerAddresses |
                Select-Object -First 30 InterfaceAlias, InterfaceIndex, AddressFamily, ServerAddresses)
            Add-Check 'dns.resolvers' 'ok' 'Configured DNS resolver addresses.' @{ interfaces = $resolvers }
        }
        $name = $Request.name
        $recordType = $Request.record_type
        if (-not $name -and $network.DomainName) {
            $name = '_ldap._tcp.dc._msdcs.' + $network.DomainName
            $recordType = 'SRV'
        }
        Resolve-DnsProbe $name $recordType $Request.resolver 'dns.lookup'
        Read-Events 'System' @('Microsoft-Windows-DNS-Client') @(1014)
        if ($state.has_dns_service) { Read-Events 'DNS Server' @() @() @(1, 2, 3) }
    }
    'sql' {
        Invoke-Probe 'sql.services' {
            $instances = @(Get-Services ('Name=''MSSQLSERVER'' OR Name LIKE ''MSSQL$%'''))
            if ($Request.instance) {
                $serviceName = if ($Request.instance -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $Request.instance }
                $instances = @($instances | Where-Object Name -eq $serviceName)
            }
            $state.instances = $instances
            $status = if (-not $instances.Count) { 'not_applicable' } elseif (@($instances | Where-Object State -ne 'Running').Count) { 'warning' } else { 'ok' }
            Add-Check 'sql.services' $status 'SQL Server database engine service states.' @{
                services = @(Show-Services ($instances | Select-Object -First 20)); count = $instances.Count
            }
        }
        $instances = $state.instances
        if ($instances.Count) {
            Invoke-Probe 'sql.listeners' {
                $pids = @($instances | Where-Object ProcessId -gt 0 | ForEach-Object ProcessId)
                $listeners = @(Get-TcpListeners | Where-Object { $_.OwningProcess -in $pids })
                Add-Check 'sql.listeners' 'ok' 'Local TCP listeners owned by SQL Server engine processes.' @{
                    listeners = @(Show-Listeners $listeners); count = $listeners.Count
                }
            }
            foreach ($instance in ($instances | Select-Object -First 8)) {
                Read-Events 'Application' @($instance.Name) @() @(1, 2, 3)
            }
            if ($instances.Count -gt 8) {
                Add-Check 'sql.event_scope' 'warning' 'Application events are limited to eight instances. Specify one instance for its own event window.'
            }
            if ($Request.database_check) {
                foreach ($instance in ($instances | Where-Object State -eq 'Running' | Select-Object -First 4)) {
                    Read-SqlDatabases $instance
                }
                if (@($instances | Where-Object State -eq 'Running').Count -gt 4) {
                    Add-Check 'sql.database_scope' 'warning' 'Database queries are limited to four running instances. Specify one instance to inspect it directly.'
                }
            }
        }
    }
    '1c' {
        Invoke-Probe '1c.services' {
            $services = @(Get-Services "PathName LIKE '%ragent.exe%' OR PathName LIKE '%ras.exe%'" | Where-Object {
                $_.PathName -match '^(?:"[^"]*[\\/](?:ragent|ras)\.exe"|[^"]*?[\\/](?:ragent|ras)\.exe)(?:\s|$)'
            })
            $agents = @($services | Where-Object PathName -match '[\\/]ragent\.exe(?:"|\s|$)')
            $status = if (-not $agents.Count) { 'not_applicable' } elseif (@($agents | Where-Object State -ne 'Running').Count) { 'warning' } else { 'ok' }
            Add-Check '1c.services' $status '1C server agent and administration service states.' @{
                services = @(Show-Services ($services | Select-Object -First 30)); count = $services.Count
            }
        }
        Invoke-Probe '1c.processes' {
            $processes = @(Get-Process | Where-Object ProcessName -in @('ragent', 'rmngr', 'rphost', 'ras'))
            $state.processes = $processes
            $status = if ($processes.Count) { 'ok' } else { 'not_applicable' }
            Add-Check '1c.processes' $status '1C cluster processes.' @{
                processes = @($processes | Select-Object -First 50 ProcessName, Id, WorkingSet64)
                count = $processes.Count
            }
        }
        $processes = $state.processes
        if ($processes.Count) {
            Invoke-Probe '1c.listeners' {
                $listeners = @(Get-TcpListeners | Where-Object { $_.OwningProcess -in $processes.Id })
                Add-Check '1c.listeners' 'ok' 'Local TCP listeners owned by 1C processes.' @{
                    listeners = @(Show-Listeners $listeners); count = $listeners.Count
                }
            }
        }
        Read-Events 'Application' @('Application Error') @(1000) -OneC
    }
}

$eventOrder = @({ $_.timestamp }, { $_.channel }, { $_.record_id })
$sorted = @($events | Sort-Object -Property $eventOrder -Descending)
$selectedEvents = @($sorted | Select-Object -First $Request.max_events)
if ($incidentAt -and $sorted.Count -gt $Request.max_events) {
    $nearest = @($sorted | Sort-Object -Property {
        [Math]::Abs(([DateTimeOffset]::Parse($_.timestamp).UtcDateTime - $incidentAt).TotalSeconds)
    })
    $requested = @($nearest | Where-Object {
        $null -ne $Request.session_id -and $_.data.session_id -eq $Request.session_id
    })
    $perSource = @($nearest | Group-Object -Property { $_.channel + '|' + $_.provider } |
        ForEach-Object { $_.Group[0] })
    $seen = @{}
    $selectedEvents = @($requested + $perSource + $nearest | Where-Object {
        $key = $_.channel + '|' + $_.record_id + '|' + $_.timestamp
        if (-not $seen.ContainsKey($key)) { $seen[$key] = $true; $true }
    } | Select-Object -First $Request.max_events | Sort-Object -Property $eventOrder -Descending)
}
$report = @{
    profile = $Request.profile; target = $Request.target; host = $machine
    collected_at = [DateTime]::UtcNow.ToString('o')
    window_start = $windowStart.ToString('o'); window_end = $windowEnd.ToString('o')
    checks = $checks.ToArray()
    events = $selectedEvents
    events_truncated = ($sorted.Count -gt $Request.max_events -or
        @($checks | Where-Object { ($_.data.sample_limited -and $_.code -like 'event_log:*') -or
            $_.code -eq 'sql.event_scope' }).Count -gt 0)
}
if ($state.lock_history) { $report.lock_history = $state.lock_history }
if ($incidentAt) {
    $report.incident = @{
        at = $incidentAt.ToString('o'); side = $Request.side
        requested_session_id = $Request.session_id
        session_timeline = @(Get-RdpSessionTimeline $selectedEvents)
    }
}
$report | ConvertTo-Json -Compress -Depth 12
