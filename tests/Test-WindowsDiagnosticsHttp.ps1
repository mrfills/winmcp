#Requires -Version 5.1

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
$serverFile = Join-Path (Split-Path -Parent $PSScriptRoot) 'Start-WindowsDiagnosticsMcp.ps1'
$portProbe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $portProbe.Start()
    $serverUrl = 'http://localhost:' + $portProbe.LocalEndpoint.Port + '/mcp/'
}
finally { $portProbe.Stop() }

$token = [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N')
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $windowsPowerShell
$start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}" -Transport http -ListenUrl {1}' -f $serverFile, $serverUrl
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardError = $true
$start.EnvironmentVariables['WINMCP_BEARER_TOKEN'] = $token
$process = $null
$handler = [Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$client = [Net.Http.HttpClient]::new($handler)
$client.Timeout = [TimeSpan]::FromSeconds(20)

function Assert-True($Condition, $Message) {
    if (-not $Condition) { throw $Message }
}

function Send-HttpMessage($Message, [string]$Bearer = $token, [string]$Origin, [string]$Version = '2025-11-25',
    [string]$Method = 'POST', [string]$ContentType = 'application/json', [string]$Url = $serverUrl) {
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), $Url)
    try {
        $request.Headers.Accept.ParseAdd('application/json, text/event-stream')
        if ($Bearer) { $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Bearer) }
        if ($Origin) { $null = $request.Headers.TryAddWithoutValidation('Origin', $Origin) }
        if ($Version) { $null = $request.Headers.TryAddWithoutValidation('MCP-Protocol-Version', $Version) }
        if ($Method -eq 'POST') {
            $json = if ($Message -is [string]) { $Message } else { ConvertTo-Json -InputObject $Message -Depth 12 -Compress }
            $request.Content = [Net.Http.StringContent]::new($json, [Text.Encoding]::UTF8, $ContentType)
        }
        $response = $client.SendAsync($request).GetAwaiter().GetResult()
        try {
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            @{
                status = [int]$response.StatusCode; body = $body
                json = if ($body -and $response.Content.Headers.ContentType.MediaType -eq 'application/json') {
                    ConvertFrom-Json -InputObject $body
                };
                auth_challenge = [string]$response.Headers.WwwAuthenticate
                has_session = $response.Headers.Contains('Mcp-Session-Id')
            }
        }
        finally { $response.Dispose() }
    }
    finally { $request.Dispose() }
}

try {
    $process = [Diagnostics.Process]::Start($start)
    $startup = $process.StandardError.ReadLineAsync()
    Assert-True ($startup.Wait(12000)) 'Timed out starting the Windows HTTP listener.'
    Assert-True ($startup.Result -eq ('MCP listening on ' + $serverUrl)) ("Unexpected startup response: " + $startup.Result)

    $initialize = @{
        jsonrpc = '2.0'; id = 1; method = 'initialize'
        params = @{ protocolVersion = '2025-11-25'; clientInfo = @{ name = 'http-smoke'; version = '1' }; capabilities = @{} }
    }
    $missing = Send-HttpMessage $initialize -Bearer ''
    Assert-True ($missing.status -eq 401 -and $missing.auth_challenge -like 'Bearer*') (
        'Missing bearer token was not challenged: ' + $missing.status + ', ' + $missing.auth_challenge)
    Assert-True ((Send-HttpMessage $initialize -Bearer ('a' * $token.Length)).status -eq 401) 'Wrong bearer token was accepted.'
    Assert-True ((Send-HttpMessage $initialize -Origin 'https://other.example').status -eq 403) 'Cross-origin request was accepted.'
    Assert-True ((Send-HttpMessage $initialize -Url ($serverUrl + 'wrong')).status -eq 404) 'The listener accepted an unrelated path.'
    Assert-True ((Send-HttpMessage $initialize -Method GET).status -eq 405) 'Non-streaming GET did not return 405.'
    Assert-True ((Send-HttpMessage $initialize -Method DELETE).status -eq 405) 'The server unexpectedly allowed DELETE.'
    Assert-True ((Send-HttpMessage $initialize -Version 'invalid').status -eq 400) 'Unsupported MCP version was accepted.'
    Assert-True ((Send-HttpMessage $initialize -ContentType 'text/plain').status -eq 415) 'Unsupported request media type was accepted.'
    Assert-True ((Send-HttpMessage '{').status -eq 400) 'Malformed JSON was accepted.'
    Assert-True ((Send-HttpMessage '[]').status -eq 400) 'JSON-RPC batching was accepted.'
    Assert-True ((Send-HttpMessage (' ' * (4MB + 1))).status -eq 413) 'Oversized HTTP request was accepted.'

    $hello = Send-HttpMessage $initialize -Version ''
    Assert-True ($hello.status -eq 200 -and $hello.json.result.protocolVersion -eq '2025-11-25' -and -not $hello.has_session) 'Version negotiation or stateless transport failed.'
    $notification = Send-HttpMessage @{ jsonrpc = '2.0'; method = 'notifications/initialized' }
    Assert-True ($notification.status -eq 202 -and -not $notification.body) 'Notification did not return an empty 202 response.'
    $tools = Send-HttpMessage @{ jsonrpc = '2.0'; id = 2; method = 'tools/list' }
    Assert-True ($tools.json.result.tools.Count -eq 17 -and $tools.json.result.tools.name -contains 'diagnose_rdp') 'The expected HTTP MCP tools were not listed.'
    $call = @{
        jsonrpc = '2.0'; id = 'test-call'; method = 'tools/call'
        params = @{ name = 'correlate_events'; arguments = @{ events = @() } }
    }
    $result = Send-HttpMessage $call
    Assert-True ($result.status -eq 200 -and $result.json.id -ceq 'test-call' -and
        $result.json.result.structuredContent.event_count -eq 0) 'The HTTP tool result was incorrect.'
    $legacy = Send-HttpMessage $call -Version ''
    Assert-True ($legacy.status -eq 200 -and $legacy.json.result.content.Count -eq 1 -and
        -not $legacy.json.result.PSObject.Properties['structuredContent']) 'The implicit 2025-03-26 response format was incorrect.'
    Write-Output 'Authenticated Streamable HTTP MCP tests passed on Windows PowerShell 5.1.'
}
finally {
    $client.Dispose()
    if ($process) {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $diagnostics = $process.StandardError.ReadToEnd()
        if ($diagnostics) { [Console]::Error.WriteLine($diagnostics.TrimEnd()) }
        $process.Dispose()
    }
}
