param(
    [int]$Port = 8001,
    [switch]$OpenBrowser,
    [switch]$SkipSplunkCheck
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    throw "Python venv not found: $PythonExe"
}

# If an older portal uvicorn (for example, from a background non-interactive session)
# is holding the port, replace it cleanly so the portal runs on this interactive desktop.
$listeners = Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($listeners) {
    $pids = $listeners | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($pidItem in $pids) {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $pidItem" -ErrorAction SilentlyContinue
        $cmd = if ($cim) { [string]$cim.CommandLine } else { "" }
        if ($cmd -like "*portal.backend.main:app*") {
            Write-Host "Stopping existing DFIR Portal process (PID $pidItem)..." -ForegroundColor Yellow
            Stop-Process -Id $pidItem -Force -ErrorAction SilentlyContinue
        } else {
            Write-Host "Port $Port is in use by another process (PID $pidItem): $cmd" -ForegroundColor Red
            exit 1
        }
    }
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 250
        $still = Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        if (-not $still) { break }
    }
}

# Ensure dfir-splunk in WSL2 Ubuntu Docker is running (best-effort, non-fatal).
if (-not $SkipSplunkCheck) {
    try {
        $state = & wsl.exe -d Ubuntu -- docker inspect -f "{{.State.Running}}" dfir-splunk 2>$null
        if ($LASTEXITCODE -eq 0 -and ($state -join "").Trim() -ne "true") {
            Write-Host "Starting dfir-splunk container in WSL2..." -ForegroundColor Cyan
            & wsl.exe -d Ubuntu -- docker start dfir-splunk | Out-Null
        }
    } catch {
        Write-Host "Splunk auto-check skipped: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

Set-Location $RepoRoot
Write-Host "============================================================" -ForegroundColor Green
Write-Host " DFIR Platform Portal (Interactive Desktop Mode)" -ForegroundColor Green
Write-Host " URL: http://127.0.0.1:$Port" -ForegroundColor Green
Write-Host " VMware GUI launch from portal buttons is enabled." -ForegroundColor Green
Write-Host " Keep this window open while using the portal (Ctrl+C to stop)." -ForegroundColor Gray
Write-Host "============================================================" -ForegroundColor Green

if ($OpenBrowser) {
    Start-Job -ArgumentList $Port -ScriptBlock {
        param($p)
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            try {
                $r = Invoke-WebRequest -Uri "http://127.0.0.1:$p/api/health" -UseBasicParsing -TimeoutSec 2
                if ($r.StatusCode -eq 200) {
                    Start-Process "http://127.0.0.1:$p"
                    break
                }
            } catch {}
        }
    } | Out-Null
}

& $PythonExe -m uvicorn portal.backend.main:app --host 127.0.0.1 --port $Port
