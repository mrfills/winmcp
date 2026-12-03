function ConvertTo-UtcInstant($Value) {
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTime] -and $Value.Kind -ne [DateTimeKind]::Unspecified) {
        return ([DateTimeOffset]$Value).ToUniversalTime()
    }
    $instant = [DateTimeOffset]::MinValue
    $valid = $Value -is [string] -and
        $Value -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$' -and
        [DateTimeOffset]::TryParse($Value, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$instant)
    if (-not $valid) { throw 'A timestamp must be ISO 8601 with Z or a numeric UTC offset.' }
    $instant.ToUniversalTime()
}

function Get-NormalizedEvents($Records, $Reports) {
    $seen = @{}
    foreach ($record in $Records) {
        $time = ConvertTo-UtcInstant $record.timestamp
        $machine = $record.host.TrimEnd('.').ToLowerInvariant()
        $key = ConvertTo-Json -Compress -InputObject @($time.Ticks, $machine,
            $record.channel.ToLowerInvariant(), $record.provider.ToLowerInvariant(),
            $record.event_id, $record.record_id)
        if (-not $seen.ContainsKey($key)) {
            $seen[$key] = @{ key = $key; at = $time; event = @{
                timestamp = $time.ToString('o'); host = $machine; channel = $record.channel
                provider = $record.provider; event_id = $record.event_id
                record_id = $record.record_id; level = $record.level
                component = if ($record.component) { $record.component } else { 'windows' }
            } }
            if ($record.data) { $seen[$key].event.data = $record.data }
        }
    }
    foreach ($report in $Reports) {
        foreach ($item in (Get-NormalizedEvents $report.events @())) {
            $seen[$item.key] = $item
        }
    }
    $seen.Values | Sort-Object -Property @{ Expression = { $_.at } }, @{ Expression = { $_.key } }
}

function Format-CorrelationWindow($Items) {
    $records = @($Items | ForEach-Object { $_.event })
    @{
        start = $records[0].timestamp; end = $records[-1].timestamp
        event_count = $records.Count
        hosts = @($records | ForEach-Object { $_.host } | Sort-Object -Unique)
        components = @($records | ForEach-Object { $_.component } | Sort-Object -Unique)
        events = $records
    }
}

function Get-EventCorrelation($Arguments) {
    $timeline = @(Get-NormalizedEvents $Arguments.events $Arguments.diagnostics)
    $windows = New-Object 'System.Collections.Generic.List[object]'
    $group = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in $timeline) {
        if ($group.Count -and ($item.at - $group[0].at).TotalSeconds -gt $Arguments.window_seconds) {
            $windows.Add((Format-CorrelationWindow $group.ToArray()))
            $group.Clear()
        }
        $group.Add($item)
    }
    if ($group.Count) { $windows.Add((Format-CorrelationWindow $group.ToArray())) }
    @{
        event_count = $timeline.Count
        window_seconds = $Arguments.window_seconds
        windows = $windows.ToArray()
        incomplete_sources = @($Arguments.diagnostics | Where-Object {
            $_.events_truncated -or @($_.checks | Where-Object {
                $_.code -like 'event_log:*' -and $_.status -eq 'unavailable'
            }).Count
        } | ForEach-Object { $_.target } | Sort-Object -Unique)
        interpretation = 'Windows group events by UTC time. Correlation alone does not establish causation.'
    }
}

$checkCauses = @{
    'rdp.config' = 'rdp_disabled'; 'rdp.service' = 'rdp_service'; 'rdp.listener' = 'rdp_listener'
    'ad.dc_locator' = 'dns_resolution'; 'dns.lookup' = 'dns_resolution'; 'dns.service' = 'dns_service'
    'ad.services' = 'ad_services'; 'ad.replication' = 'ad_replication'; 'ad.shares' = 'ad_shares'
    'sql.services' = 'sql_service'; 'sql.database_state' = 'sql_database'
    '1c.services' = 'one_c_agent'
}

$causeDetails = @{
    rdp_disabled = @('RDP access denied by the host configuration.', 'Compare the effective Group Policy with the intended role of the host.')
    rdp_service = @('The Remote Desktop Services service is not running.', 'Compare TermService state with the incident time and review its service events.')
    rdp_listener = @('The expected RDP TCP listener is missing or belongs to another process.', 'Compare the listener PID with TermService and inspect the effective firewall for the client path.')
    rdp_profile_load = @('Windows reported a profile load failure or a temporary profile.', 'Match the profile event to the affected user and session. Check the FSLogix profile log if the role uses FSLogix.')
    rdp_shell_failure = @('A process involved in loading or rendering the desktop crashed or hung.', 'Match the application event and its time to the affected RDP session and review the faulting module.')
    rdp_winlogon_terminated = @('Windows Logon reported an unexpected termination.', 'Match the Winlogon event to the session and inspect the adjacent application and Group Policy events.')
    rdp_transport_error = @('The RDP server reported a transport error.', 'Compare the RdpCoreTS timestamp and activity with the affected client RDPClient log and the server session events.')
    dns_resolution = @('DNS resolution failed or returned no expected records.', 'Repeat the affected query from the affected client against its configured resolver.')
    dns_service = @('The local Windows DNS Server service is stopped.', 'Check the service startup and the DNS Server log around the incident.')
    dns_ad_sync = @('AD-integrated DNS zones are waiting for initial directory synchronization.', 'Check inbound AD replication and DNS server reachability on the affected domain controller.')
    ad_services = @('One or more essential AD DS services are unavailable.', 'Review NTDS, KDC and Netlogon events on the affected controller.')
    ad_replication = @('Inbound Active Directory replication is failing.', 'Check the affected naming context, replication partner and replication error code.')
    ad_shares = @('A required domain controller share is missing.', 'Check SYSVOL and NETLOGON publication and the DFS Replication log.')
    sql_service = @('A SQL Server engine service is stopped.', 'Compare the affected instance with the expected active instance and review its SQL error log.')
    sql_database = @('A visible SQL Server database is outside the ONLINE state.', 'Verify the expected database state and check the instance error log.')
    sql_auth = @('SQL Server rejected authentication.', 'Read the state associated with error 18456 in the affected instance SQL error log.')
    sql_log = @('A SQL Server database transaction log is full.', 'Check log_reuse_wait_desc and the affected database log disk capacity.')
    sql_io = @('SQL Server reported a database I/O error or retry.', 'Identify the affected database and correlate storage and SQL error logs for the same time.')
    one_c_agent = @('A 1C server agent service is stopped.', 'Check the expected ragent instance and its technological log for the incident interval.')
    one_c_crash = @('A 1C cluster process crashed.', 'Match the process and crash time to the 1C technological log and the cluster role.')
}

function Get-EventCause($Event) {
    if ($Event.channel -eq 'Application' -and $Event.provider -eq 'Microsoft-Windows-User Profiles Service' -and
        $Event.event_id -in @(1500, 1502, 1505, 1508, 1509, 1511)) { return 'rdp_profile_load' }
    if ($Event.channel -eq 'Application' -and $Event.provider -in @('Application Error', 'Application Hang') -and
        $Event.event_id -in @(1000, 1002) -and
        $Event.data.app_name -match '^(explorer|userinit|dwm|winlogon|sihost|rdpshell|rdpinit)\.exe$') {
        return 'rdp_shell_failure'
    }
    if ($Event.channel -eq 'System' -and $Event.provider -in @('Microsoft-Windows-Winlogon', 'Winlogon') -and
        $Event.event_id -eq 4005) { return 'rdp_winlogon_terminated' }
    if ($Event.channel -eq 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational' -and
        $Event.provider -eq 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS' -and $Event.level -in @(1, 2)) {
        return 'rdp_transport_error'
    }
    if ($Event.channel -eq 'Directory Service' -and
        $Event.provider -match '^(?:NTDS\b|Microsoft-Windows-ActiveDirectory_DomainService$)' -and
        $Event.event_id -in @(1311, 1925, 1988, 2042, 2087)) { return 'ad_replication' }
    if ($Event.channel -eq 'DNS Server' -and $Event.event_id -eq 4013 -and
        $Event.provider -in @('Microsoft-Windows-DNS-Server-Service', 'DNS-Server-Service', 'DNS')) { return 'dns_ad_sync' }
    if ($Event.channel -eq 'System' -and $Event.provider -eq 'Microsoft-Windows-DNS-Client' -and $Event.event_id -eq 1014) {
        return 'dns_resolution'
    }
    if ($Event.channel -eq 'Application' -and $Event.provider -match '^MSSQL(?:SERVER$|\$[^\\]+$)') {
        switch ($Event.event_id) {
            18456 { return 'sql_auth' }
            9002 { return 'sql_log' }
            { $_ -in @(823, 824, 825) } { return 'sql_io' }
        }
    }
    if ($Event.channel -eq 'Application' -and $Event.provider -eq 'Application Error' -and
        $Event.event_id -eq 1000 -and $Event.component -eq '1c') { return 'one_c_crash' }
}

function Add-CauseEvidence($Candidates, $Cause, $Machine, $Evidence, $Strength) {
    $key = $Cause + '|' + $Machine.TrimEnd('.').ToLowerInvariant()
    if (-not $Candidates.ContainsKey($key)) {
        $Candidates[$key] = @{
            cause = $Cause; host = $Machine.TrimEnd('.').ToLowerInvariant()
            hypothesis = $causeDetails[$Cause][0]; verify = $causeDetails[$Cause][1]
            evidence = New-Object 'System.Collections.Generic.List[object]'
            evidence_count = 0; strength = 0; kinds = @{}; signatures = @{}
        }
    }
    $candidate = $Candidates[$key]
    $candidate.evidence_count++
    $candidate.kinds[$Evidence.kind] = $true
    $candidate.signatures[$Evidence.signature] = $true
    $candidate.strength = [Math]::Max($candidate.strength, $Strength)
    if ($candidate.evidence.Count -lt 12) { $candidate.evidence.Add($Evidence) }
}

function Find-IncidentCause($Arguments) {
    $timeline = @(Get-NormalizedEvents $Arguments.events $Arguments.diagnostics)
    $snapshots = @(foreach ($report in $Arguments.diagnostics) {
        @{ report = $report; at = (ConvertTo-UtcInstant $report.collected_at) }
    })
    $anchor = $null
    if ($Arguments.incident_at) { $anchor = ConvertTo-UtcInstant $Arguments.incident_at }
    else {
        $times = @($timeline | ForEach-Object { $_.at }) + @(foreach ($snapshot in $snapshots) {
            if ($snapshot.report.incident.at -and $snapshot.report.window_end) {
                ConvertTo-UtcInstant $snapshot.report.window_end
            }
            else { $snapshot.at }
        })
        $anchor = @($times | Sort-Object -Descending | Select-Object -First 1)[0]
    }
    if ($null -eq $anchor) {
        return @{ status = 'insufficient_evidence'; candidates = @(); event_count = 0 }
    }
    $start = $anchor.AddMinutes(-$Arguments.lookback_minutes)
    $candidates = @{}
    $recent = @($timeline | Where-Object { $_.at -ge $start -and $_.at -le $anchor })
    $recentSnapshots = @($snapshots | Where-Object { $_.at -ge $start -and $_.at -le $anchor } |
        Sort-Object -Property @{ Expression = { $_.at }; Descending = $true })
    $seenChecks = @{}
    foreach ($snapshot in $recentSnapshots) {
        $report = $snapshot.report
        foreach ($check in $report.checks) {
            $cause = $checkCauses[$check.code]
            if (-not $cause) { continue }
            $key = $report.host.TrimEnd('.') + '|' + $check.code + '|' + $check.data.instance
            if ($seenChecks.ContainsKey($key)) { continue }
            $seenChecks[$key] = $true
            if ($check.status -notin @('warning', 'error')) { continue }
            Add-CauseEvidence $candidates $cause $report.host @{
                kind = 'check'; signature = $check.code; code = $check.code; status = $check.status
                timestamp = $snapshot.at.ToString('o'); target = $report.target
            } 2
        }
    }
    foreach ($item in @($recent | Sort-Object -Property @{ Expression = { $_.at }; Descending = $true })) {
        $record = $item.event
        $cause = Get-EventCause $record
        if (-not $cause) { continue }
        Add-CauseEvidence $candidates $cause $record.host @{
            kind = 'event'; signature = $record.provider + ':' + $record.event_id
            channel = $record.channel; provider = $record.provider; event_id = $record.event_id
            record_id = $record.record_id; timestamp = $record.timestamp
            application = $record.data.app_name; activity_id = $record.data.activity_id
        } 1
    }
    $ranked = @(foreach ($candidate in $candidates.Values) {
        $score = 2 * $candidate.strength + [Math]::Min(3, $candidate.signatures.Count) + $candidate.kinds.Count
        @{
            cause = $candidate.cause; host = $candidate.host
            hypothesis = $candidate.hypothesis; verify = $candidate.verify
            support = if ($candidate.kinds.Count -gt 1 -or $candidate.strength -eq 2) { 'moderate' } else { 'limited' }
            score = $score; evidence_count = $candidate.evidence_count; evidence = $candidate.evidence.ToArray()
        }
    })
    $ordered = @($ranked | Sort-Object -Property @{ Expression = { $_.score }; Descending = $true },
        @{ Expression = { $_.cause } }, @{ Expression = { $_.host } } | Select-Object -First 15)
    @{
        status = if ($ordered.Count) { 'hypotheses' } else { 'insufficient_evidence' }
        window_start = $start.ToString('o'); window_end = $anchor.ToString('o')
        event_count = $recent.Count; snapshot_count = $recentSnapshots.Count
        candidates = $ordered
    }
}
