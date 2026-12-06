param(
    [Parameter(Mandatory, Position=0)]
    [ValidateSet('start', 'stop', 'status', 'logs', 'add-case-index', 'export-index', 'smoke-test')]
    [string]$Action,
    [Parameter(Position=1)][string]$Name,
    [Parameter(Position=2)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'

function Invoke-Compose {
    & wsl.exe -d Ubuntu --cd $PSScriptRoot -- docker compose @args
    if ($LASTEXITCODE -ne 0) { throw "docker compose failed ($LASTEXITCODE)" }
}

switch ($Action) {
    'start' {
        Invoke-Compose up -d
        # A foreground WSL client keeps the distro alive while the lab is open.
        $waiter = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" |
            Where-Object { $_.CommandLine -like '*-d Ubuntu -- docker wait dfir-splunk*' }
        if (-not $waiter) {
            Start-Process wsl.exe -WindowStyle Hidden -ArgumentList '-d Ubuntu -- docker wait dfir-splunk'
        }
        Invoke-Compose up -d --wait --wait-timeout 420
    }
    'stop'   { Invoke-Compose stop }
    'status' { Invoke-Compose ps -a }
    'logs'   { Invoke-Compose logs --tail 100 splunk }
    default {
        $cliArgs = @((Join-Path $PSScriptRoot 'splunk_lab.py'), $Action)
        if ($Action -in 'add-case-index', 'export-index') {
            if (-not $Name) { throw "$Action requires an index name or case ID" }
            $cliArgs += $Name
        }
        if ($Action -eq 'export-index') {
            if (-not $OutputPath) { throw 'export-index requires an output path (.jsonl or .jsonl.gz)' }
            $cliArgs += $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
        }
        if (Get-Command py.exe -ErrorAction SilentlyContinue) { & py.exe -3 @cliArgs }
        else { & python.exe @cliArgs }
        exit $LASTEXITCODE
    }
}
