param(
    [int]$Port = 8001,
    [switch]$OpenBrowser
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Python venv not found: $PythonExe"
}

$existing = Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($existing) {
    $proc = Get-Process -Id $existing.OwningProcess -ErrorAction SilentlyContinue
    Write-Host "Port $Port is already in use by PID $($existing.OwningProcess) ($($proc.ProcessName))." -ForegroundColor Yellow
    Write-Host "Stop that process first if you want to start the portal in this interactive desktop session." -ForegroundColor Yellow
    exit 1
}

Set-Location $RepoRoot
Write-Host "Starting DFIR Platform Portal on http://127.0.0.1:$Port (Interactive Desktop)" -ForegroundColor Green
if ($OpenBrowser) {
    Start-Process "http://127.0.0.1:$Port"
}
& $PythonExe -m uvicorn portal.backend.main:app --host 127.0.0.1 --port $Port
