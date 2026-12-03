function Write-McpHttpResponse($Context, [int]$Status, $Message) {
    $response = $Context.Response
    $response.StatusCode = $Status
    $response.Headers['Cache-Control'] = 'no-store'
    if ($null -eq $Message) {
        $response.ContentLength64 = 0
        return
    }
    $json = ConvertTo-Json -InputObject $Message -Depth 32 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $response.ContentType = 'application/json; charset=utf-8'
    $response.ContentLength64 = $bytes.Length
    $response.OutputStream.Write($bytes, 0, $bytes.Length)
}

function Test-McpBearer([string]$Header, [byte[]]$ExpectedHash, [Security.Cryptography.HashAlgorithm]$Hasher) {
    if ($Header -notmatch '^Bearer ([A-Za-z0-9_-]{32,256})$') { return $false }
    $actual = $Hasher.ComputeHash([Text.Encoding]::ASCII.GetBytes($Matches[1]))
    $difference = 0
    for ($index = 0; $index -lt $ExpectedHash.Length; $index++) {
        $difference = $difference -bor ($ExpectedHash[$index] -bxor $actual[$index])
    }
    $difference -eq 0
}

function Read-McpHttpBody($Request, [int]$MaximumBytes) {
    $stream = [IO.MemoryStream]::new()
    try {
        $buffer = New-Object byte[] 8192
        while (($read = $Request.InputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($stream.Length + $read -gt $MaximumBytes) { throw [IO.InvalidDataException]::new() }
            $stream.Write($buffer, 0, $read)
        }
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        $utf8.GetString($stream.ToArray())
    }
    finally { $stream.Dispose() }
}

function Invoke-McpHttpRequest($Context, [uri]$Endpoint, [byte[]]$TokenHash,
    [Security.Cryptography.HashAlgorithm]$Hasher, [string[]]$Versions) {
    $request = $Context.Request
    $requestHost = $request.Headers['Host']
    $validHosts = @($Endpoint.Authority, ($Endpoint.Host + ':' + $Endpoint.Port))
    $origin = $request.Headers['Origin']
    if ($requestHost -notin $validHosts -or ($Endpoint.IsLoopback -and -not $request.IsLocal) -or
        ($null -ne $origin -and $origin -ine $Endpoint.GetLeftPart([UriPartial]::Authority))) {
        Write-McpHttpResponse $Context 403 $null
        return
    }
    if ($request.Url.AbsolutePath -cne $Endpoint.AbsolutePath) {
        Write-McpHttpResponse $Context 404 $null
        return
    }
    if (-not (Test-McpBearer $request.Headers['Authorization'] $TokenHash $Hasher)) {
        $Context.Response.AddHeader('WWW-Authenticate', 'Bearer realm="Windows Diagnostics MCP"')
        Write-McpHttpResponse $Context 401 $null
        return
    }
    $version = $request.Headers['MCP-Protocol-Version']
    if ($version -and $version -notin $Versions) {
        Write-McpHttpResponse $Context 400 (New-McpError $null -32600 'Unsupported MCP-Protocol-Version.')
        return
    }
    if ($request.HttpMethod -cne 'POST') {
        $Context.Response.Headers['Allow'] = 'POST'
        Write-McpHttpResponse $Context 405 $null
        return
    }
    if ((([string]$request.ContentType -split ';', 2)[0]).Trim() -ine 'application/json') {
        Write-McpHttpResponse $Context 415 $null
        return
    }
    if ($request.AcceptTypes -and -not @($request.AcceptTypes | Where-Object {
        ($_ -split ';', 2)[0].Trim() -in @('application/json', 'application/*', '*/*')
    }).Count) {
        Write-McpHttpResponse $Context 406 $null
        return
    }
    $maximumBytes = 4MB
    if ($request.ContentLength64 -gt $maximumBytes) {
        Write-McpHttpResponse $Context 413 $null
        return
    }
    try { $inputText = Read-McpHttpBody $request $maximumBytes }
    catch [IO.InvalidDataException] { Write-McpHttpResponse $Context 413 $null; return }
    catch [Text.DecoderFallbackException] {
        Write-McpHttpResponse $Context 400 (New-McpError $null -32700 'The request body must be valid UTF-8.')
        return
    }
    if (-not $version) { $version = '2025-03-26' }
    $reply = Invoke-McpMessage $inputText @{ version = $version; ready = $true; stateless = $true } $Versions
    if ($null -eq $reply) {
        Write-McpHttpResponse $Context 202 $null
        return
    }
    $status = if ($reply.error.code -in @(-32700, -32600)) { 400 } else { 200 }
    Write-McpHttpResponse $Context $status $reply
}

function Start-McpHttpListener([string]$Address, [string]$TokenPath, [string[]]$Versions) {
    $endpoint = $null
    if (-not [uri]::TryCreate($Address, [UriKind]::Absolute, [ref]$endpoint) -or
        $endpoint.Scheme -notin @('http', 'https') -or
        $endpoint.HostNameType -eq [UriHostNameType]::Unknown -or
        $endpoint.UserInfo -or $endpoint.Query -or $endpoint.Fragment -or
        -not $Address.EndsWith('/') -or $endpoint.AbsolutePath -notmatch '^/(?:[A-Za-z0-9._~-]+/)*$') {
        throw 'ListenUrl must be an HTTP or HTTPS URL with an explicit hostname and a trailing slash, such as http://localhost:8765/mcp/.'
    }
    $token = if ($TokenPath) { (Get-Content -LiteralPath $TokenPath -Raw -Encoding UTF8).Trim() }
        else { $env:WINMCP_BEARER_TOKEN }
    if (-not $token -or $token -cnotmatch '^[A-Za-z0-9_-]{32,256}$') {
        throw 'Set WINMCP_BEARER_TOKEN or use -TokenFile with a randomly generated base64url bearer token of 32 to 256 characters.'
    }

    $hasher = [Security.Cryptography.SHA256]::Create()
    $listener = [Net.HttpListener]::new()
    try {
        $tokenHash = $hasher.ComputeHash([Text.Encoding]::ASCII.GetBytes($token))
        $token = $null
        $listener.Prefixes.Add($endpoint.AbsoluteUri)
        $listener.IgnoreWriteExceptions = $true
        $listener.Start()
        [Console]::Error.WriteLine("MCP listening on $($endpoint.AbsoluteUri)")
        while ($listener.IsListening) {
            $context = $listener.GetContext()
            try { Invoke-McpHttpRequest $context $endpoint $tokenHash $hasher $Versions }
            catch {
                [Console]::Error.WriteLine('HTTP MCP request failed: ' + $_.FullyQualifiedErrorId + [Environment]::NewLine + $_.ScriptStackTrace)
                try { Write-McpHttpResponse $context 500 $null }
                catch { $context.Response.Abort() }
            }
            finally { $context.Response.Close() }
        }
    }
    finally {
        $listener.Close()
        $hasher.Dispose()
    }
}
