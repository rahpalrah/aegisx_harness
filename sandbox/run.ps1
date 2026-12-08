[CmdletBinding()]
param([ValidateRange(1024, 65535)] [int] $Port = 18349)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$composeArgs = @('compose', '-p', 'aegisx-level3', '-f', 'compose.yaml', '-f', 'compose.sandbox.yaml')
$oldPort = $env:AEGISX_PORT
$oldKey = $env:AEGISX_API_KEY
Push-Location $root
try {
    $env:AEGISX_PORT = "$Port"
    $env:AEGISX_API_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
    if ($LASTEXITCODE -ne 0) { throw 'Could not generate a sandbox key' }

    & docker @composeArgs up --build --wait
    if ($LASTEXITCODE -ne 0) { throw 'The sandbox API failed to start' }
    & docker @composeArgs exec -d api python -m sandbox.itsm
    if ($LASTEXITCODE -ne 0) { throw 'The MCP fixture failed to start' }

    $ready = $false
    for ($attempt = 0; $attempt -lt 15; $attempt++) {
        $mcpStatus = & docker @composeArgs exec -T api python -c "import socket; s=socket.socket(); s.settimeout(1); print(s.connect_ex(('127.0.0.1', 8761))); s.close()"
        if ($LASTEXITCODE -eq 0 -and $mcpStatus -eq '0') { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) { throw 'The MCP fixture did not start listening' }
    python sandbox/agent.py
    if ($LASTEXITCODE -ne 0) { throw 'The Level 3 end-to-end check failed' }
} finally {
    & docker @composeArgs stop
    $env:AEGISX_PORT = $oldPort
    $env:AEGISX_API_KEY = $oldKey
    Pop-Location
}
