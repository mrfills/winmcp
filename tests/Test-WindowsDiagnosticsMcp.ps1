#Requires -Version 5.1
param([switch]$Live)

$ErrorActionPreference = 'Stop'
$serverFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-WindowsDiagnosticsMcp.ps1'
$workspace = Join-Path ([IO.Path]::GetTempPath()) ('winmcp-test-' + [Guid]::NewGuid().ToString('N'))
$configFile = Join-Path $workspace 'config.json'
$sampleFile = Join-Path $workspace 'sample.log'
$utf8 = [Text.UTF8Encoding]::new($false)
$null = [IO.Directory]::CreateDirectory($workspace)
$process = $null

function Assert-True($Condition, $Message) {
    if (-not $Condition) { throw $Message }
}

function Send-Message([string]$Method, $Parameters, [switch]$Notification) {
    $request = @{ jsonrpc = '2.0'; method = $Method; params = $Parameters }
    if (-not $Notification) {
        $script:requestId++
        $request.id = $script:requestId
    }
    $process.StandardInput.WriteLine((ConvertTo-Json -InputObject $request -Depth 24 -Compress))
    $process.StandardInput.Flush()
    if ($Notification) { return }
    $read = $process.StandardOutput.ReadLineAsync()
    Assert-True ($read.Wait(70000)) "No response to $Method."
    Assert-True $read.Result "The MCP process closed during $Method."
    $response = $read.Result | ConvertFrom-Json
    Assert-True ($response.id -eq $request.id) "Mismatched response ID for $Method."
    $response
}

function Invoke-Tool($Name, $Arguments = @{}) {
    Send-Message 'tools/call' @{ name = $Name; arguments = $Arguments }
}

function Read-Success($Response) {
    if ($Response.error -or $Response.result.isError -or -not $Response.result.structuredContent) {
        throw ("Expected success: " + ($Response | ConvertTo-Json -Depth 8 -Compress))
    }
    $Response.result.structuredContent
}

function Test-RdpSessionTimeline {
    function Get-WinEvent {
        param($FilterHashtable, $LogName, $FilterXPath, $MaxEvents)
        if ($LogName -eq 'Security' -and $FilterXPath -match 'EventID=4800') {
            $lockRecord = [PSCustomObject]@{
                TimeCreated = ([DateTimeOffset]'2026-12-03T06:59:00Z').UtcDateTime
                LogName = 'Security'; ProviderName = 'Microsoft-Windows-Security-Auditing'
                Id = 4800; RecordId = 13; Level = 0; Properties = @()
            }
            $lockRecord | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
                '<Event><EventData><Data Name="TargetUserName">user1</Data><Data Name="TargetDomainName">EXAMPLE</Data><Data Name="SessionId">3</Data><Data Name="TargetLogonId">0x123</Data></EventData></Event>'
            }
            return $lockRecord
        }
        if ($FilterHashtable.LogName -notlike '*LocalSessionManager/Operational') { return }
        $items = @(
            @{ id = 24; record = 17; seconds = 30; fields = @('EXAMPLE\user1', 3, '192.0.2.4') }
            @{ id = 22; record = 16; seconds = 25; fields = @('EXAMPLE\local', 7, 'LOCAL') }
            @{ id = 40; record = 15; seconds = 29; fields = @(3, 5) }
            @{ id = 21; record = 14; seconds = 1; fields = @('EXAMPLE\user1', 3, '192.0.2.4') }
        )
        foreach ($item in $items) {
            $eventRecord = [PSCustomObject]@{
                TimeCreated = ([DateTimeOffset]'2026-12-03T08:00:00Z').UtcDateTime.AddSeconds($item.seconds)
                LogName = $FilterHashtable.LogName; ProviderName = 'Microsoft-Windows-TerminalServices-LocalSessionManager'
                Id = $item.id; RecordId = $item.record; Level = 4
                Properties = @($item.fields | ForEach-Object { [PSCustomObject]@{ Value = $_ } })
            }
            $eventRecord | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { 'Fixture RDP event' }
            $eventRecord
        }
    }
    $collector = Join-Path (Split-Path -Parent $PSScriptRoot) 'Collect-WindowsDiagnostics.ps1'
    $result = & $collector @{
        target = 'local'; profile = 'rdp'; side = 'server'; minutes = 5; max_events = 10
        incident_at = '2026-12-03T08:00:00Z'; before_seconds = 120; after_seconds = 120
    } | ConvertFrom-Json
    $sessions = $result.incident.session_timeline
    Assert-True ($sessions.Count -eq 1 -and $sessions[0].session_id -eq 3) 'A local session was included in the remote timeline.'
    Assert-True (($sessions[0].stages.event_id -join ',') -eq '21,40,24' -and
        $sessions[0].stages[1].reason_code -eq 5) 'The timeline lost the raw disconnect code or sorted the stages incorrectly.'
    $lock = $result.lock_history.events[0]
    Assert-True ($lock.event_id -eq 4800 -and $lock.data.stage -eq 'session_locked' -and
        $lock.data.session_id -eq 3 -and $lock.data.account -eq 'EXAMPLE\user1' -and
        $lock.data.logon_id -eq '0x123' -and $lock.timestamp -match '^2026-12-03T06:59:00' -and
        $result.lock_history.start_utc -match '^2026-12-03T05:02:00') 'Lock audit history lost its identity, time or extended window.'
    Assert-True (4800 -notin $result.events.event_id) 'Lock history displaced the primary incident events.'
}

try {
    [IO.File]::WriteAllText($sampleFile, '0123456789', $utf8)
    $configuration = @{ log_roots = @{ fixture = $workspace }; tss_root = $workspace }
    [IO.File]::WriteAllText($configFile, ($configuration | ConvertTo-Json), $utf8)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -ConfigPath "{1}"' -f $serverFile, $configFile
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = $utf8
    $start.StandardErrorEncoding = $utf8
    $process = [Diagnostics.Process]::Start($start)
    $stderr = $process.StandardError.ReadToEndAsync()
    $script:requestId = 0
    $hello = Send-Message 'initialize' @{
        protocolVersion = '2025-11-25'; clientInfo = @{ name = 'smoke'; version = '1' }; capabilities = @{}
    }
    Assert-True ($hello.result.protocolVersion -eq '2025-11-25') 'MCP protocol was not negotiated.'
    Send-Message 'notifications/initialized' @{} -Notification
    $available = (Send-Message 'tools/list' @{}).result.tools
    Assert-True ($available.Count -eq 17) 'The expected MCP tools were not registered.'
    Assert-True (-not @($available | Where-Object { -not $_.annotations.readOnlyHint }).Count) 'A tool was not marked read-only.'

    $first = @{
        timestamp = '2026-12-03T11:00:00+03:00'; host = 'DC01.'
        channel = 'Directory Service'; provider = 'NTDS Replication'; event_id = 2042; record_id = 10
    }
    $duplicate = $first.Clone()
    $duplicate.host = 'dc01'
    $duplicate.timestamp = '2026-12-03T08:00:00Z'
    $third = @{
        timestamp = '2026-12-03T08:02:00Z'; host = 'dns01'
        channel = 'DNS Server'; provider = 'Microsoft-Windows-DNS-Server-Service'; event_id = 4013; record_id = 10
    }
    $match = Read-Success (Invoke-Tool 'correlate_events' @{ events = @($first, $duplicate, $third) })
    Assert-True ($match.event_count -eq 2 -and $match.windows.Count -eq 1 -and $match.windows[0].hosts.Count -eq 2) 'Correlation or deduplication failed.'
    $rawMatch = (Invoke-Tool 'correlate_events' @{ events = @($first) }).result.content[0].text
    Assert-True ($rawMatch -match '2026-12-03T08:00:00\.0000000\+00:00') 'Correlation did not serialize UTC.'

    $report = @{
        host = 'dc01'; target = 'local'; collected_at = '2026-12-03T08:03:00Z'
        checks = @(@{ code = 'ad.replication'; status = 'warning'; data = @{ failed_count = 1 } })
        events = @($first)
    }
    $cause = Read-Success (Invoke-Tool 'find_root_cause' @{ diagnostics = @($report); events = @($third) })
    Assert-True ($cause.candidates[0].cause -eq 'ad_replication' -and $cause.candidates[0].evidence_count -eq 2) 'Root cause evidence was not combined.'
    $noCause = Read-Success (Invoke-Tool 'find_root_cause')
    Assert-True ($noCause.status -eq 'insufficient_evidence') 'Empty evidence produced a hypothesis.'
    Assert-True ((Invoke-Tool 'query_events' @{ channel = '*'; limit = 2 }).error.code -eq -32602) 'Invalid channel was accepted.'
    Assert-True ((Invoke-Tool 'collect_tss_diagnostics' @{ execute = $true }).error.code -eq -32602) 'An invalid collection command was accepted.'
    Assert-True ((Invoke-Tool 'diagnose_rdp' @{ target = 'unknown' }).result.isError) 'An unconfigured host was accepted.'

    $files = Read-Success (Invoke-Tool 'list_log_files' @{ root = 'fixture'; limit = 1 })
    Assert-True ($files.items.Count -eq 1 -and $files.next_offset -eq 1) 'File inventory pagination failed.'
    $file = Read-Success (Invoke-Tool 'read_log_file' @{ root = 'fixture'; path = 'sample.log'; offset = 2; max_bytes = 4; encoding = 'utf8' })
    Assert-True ($file.content -ceq '2345' -and $file.next_offset -eq 6) 'Bounded file read failed.'
    Assert-True ((Invoke-Tool 'read_log_file' @{ root = 'fixture'; path = '..\sample.log' }).result.isError) 'Path traversal was accepted.'
    $tss = Read-Success (Invoke-Tool 'collect_tss_diagnostics')
    Assert-True ($tss.items.name -contains 'sample.log') 'Existing TSS artifacts could not be listed.'

    foreach ($name in @('diagnose_rdp', 'diagnose_active_directory', 'diagnose_dns', 'diagnose_sql_server', 'diagnose_1c')) {
        $probe = Read-Success (Invoke-Tool $name @{ minutes = 5; max_events = 2 })
        Assert-True ($probe.checks.Count -gt 0 -and $probe.host -and $probe.events.Count -le 2) "$name returned an incomplete report."
    }

    $rdpIncident = '2026-12-03T11:00:00+03:00'
    $incident = Read-Success (Invoke-Tool 'diagnose_rdp' @{
        incident_at = $rdpIncident; before_seconds = 90; after_seconds = 45; max_events = 5
    })
    Assert-True ($incident.incident.side -eq 'server' -and
        $incident.window_start -match '^2026-12-03T07:58:30' -and
        $incident.window_end -match '^2026-12-03T08:00:45') 'Server incident window was not honored.'
    Assert-True ($incident.checks.code -contains 'event_log:Security' -and
        $incident.checks.code -contains 'event_log:Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational') 'Incident sources were omitted.'
    $client = Read-Success (Invoke-Tool 'diagnose_rdp' @{ side = 'client'; incident_at = $rdpIncident })
    Assert-True ($client.checks.Count -eq 1 -and $client.checks[0].code -like '*RDPClient/Operational') 'The client profile did not query the RDP client channel.'

    $desktopFailure = @{
        timestamp = '2026-02-14T08:00:30Z'; host = 'rdp01'; channel = 'Application'
        provider = 'Application Error'; component = 'rdp'; event_id = 1000; record_id = 12
        data = @{ app_name = 'explorer.exe' }
    }
    $history = @{
        target = 'local'; host = 'rdp01'; collected_at = '2026-12-03T08:00:00Z'
        incident = @{ at = '2026-02-14T08:00:00Z' }; window_end = '2026-02-14T08:02:00Z'
        checks = @(); events = @($desktopFailure)
    }
    $rdpCause = Read-Success (Invoke-Tool 'find_root_cause' @{ diagnostics = @($history) })
    Assert-True ($rdpCause.candidates[0].cause -eq 'rdp_shell_failure' -and
        $rdpCause.candidates[0].evidence[0].application -eq 'explorer.exe') 'Historical incident evidence was not ranked.'
    $desktopFailure.data.app_name = 'notepad.exe'
    $unrelated = Read-Success (Invoke-Tool 'find_root_cause' @{ diagnostics = @($history) })
    Assert-True ($unrelated.status -eq 'insufficient_evidence') 'An unrelated crash was attributed to the RDP desktop.'
    Test-RdpSessionTimeline

    if ($Live) {
        $catalog = Read-Success (Invoke-Tool 'list_event_logs' @{ limit = 2 })
        Assert-True ($catalog.total -gt 2 -and $catalog.items.Count -eq 2 -and $catalog.next_offset -eq 2) 'Event channel discovery failed.'
        $publishers = Read-Success (Invoke-Tool 'list_event_providers' @{ limit = 2 })
        Assert-True ($publishers.total -gt 2 -and $publishers.items.Count -eq 2) 'Event provider discovery failed.'
        $manifest = Read-Success (Invoke-Tool 'list_event_providers' @{ name = 'Microsoft-Windows-Eventlog'; limit = 2 })
        Assert-True ($manifest.items.Count -gt 0 -and $manifest.provider -eq 'Microsoft-Windows-Eventlog') 'Manifest event definitions could not be read.'
        $events = Read-Success (Invoke-Tool 'query_events' @{
            channel = 'System'; minutes = 10080; limit = 1; details = 'xml'
        })
        Assert-True ($events.events[0].xml -match '<Event') 'No System event XML was returned.'
        $record = Read-Success (Invoke-Tool 'query_events' @{
            channel = 'System'; start_utc = $events.start_utc; end_utc = $events.end_utc
            record_id = $events.events[0].record_id; event_ids = @($events.events[0].event_id)
            limit = 1; details = 'xml'; detail_offset = 1
        })
        Assert-True ($record.events[0].xml -ceq $events.events[0].xml.Substring(1)) 'Event filtering or XML offset failed.'
        if ($events.has_more) {
            $next = Read-Success (Invoke-Tool 'query_events' @{
                channel = 'System'; start_utc = $events.start_utc; end_utc = $events.end_utc
                before_record_id = $events.next_record_id; limit = 1
            })
            Assert-True ($next.events[0].record_id -lt $events.events[0].record_id) 'Record cursor did not advance.'
        }
        $service = Read-Success (Invoke-Tool 'list_services' @{ name = 'EventLog' })
        Assert-True ($service.items.Count -eq 1 -and $service.trigger_info.exit_code -eq 0) 'Service or SCM trigger query failed.'
        $null = Read-Success (Invoke-Tool 'list_scheduled_tasks' @{ limit = 2 })
        $null = Read-Success (Invoke-Tool 'read_policies' @{ section = 'computer_registry'; limit = 2 })
        $null = Read-Success (Invoke-Tool 'inventory_startup' @{ section = 'processes'; limit = 2 })
        $liveIncident = Read-Success (Invoke-Tool 'diagnose_rdp' @{
            incident_at = [DateTime]::UtcNow.ToString('o'); before_seconds = 120; after_seconds = 0
        })
        $eventChecks = @($liveIncident.checks | Where-Object { $_.code -in @('event_log:System', 'event_log:Security') })
        Assert-True ($eventChecks.Count -eq 2 -and
            -not @($eventChecks | Where-Object { $_.data.error_id -match 'InvalidQuery|EventLogInvalidData' }).Count) 'An incident event query was invalid.'
        $currentSession = [Diagnostics.Process]::GetCurrentProcess().SessionId
        if ($currentSession -gt 0) {
            $wts = $liveIncident.checks | Where-Object code -eq 'rdp.session_state'
            $ownSession = $wts.data.sessions | Where-Object session_id -eq $currentSession
            Assert-True ($ownSession.lock_state -in @('locked', 'unlocked') -and
                ($ownSession.account -split '\\')[-1] -ieq $env:USERNAME) 'WTS did not report the current session and account.'
        }
    }

    $process.StandardInput.Close()
    Assert-True ($process.WaitForExit(5000) -and $process.ExitCode -eq 0) 'MCP process did not shut down cleanly.'
    Assert-True (-not $stderr.Result) 'Unexpected output on stderr.'
    Write-Output 'Windows PowerShell 5.1 MCP smoke tests passed.'
}
finally {
    if ($process) {
        if (-not $process.HasExited) { $process.Kill() }
        $process.Dispose()
    }
    if ([IO.File]::Exists($sampleFile)) { [IO.File]::Delete($sampleFile) }
    if ([IO.File]::Exists($configFile)) { [IO.File]::Delete($configFile) }
    [IO.Directory]::Delete($workspace)
}
