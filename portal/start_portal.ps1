[CmdletBinding(DefaultParameterSetName='Development')]
param(
    [Parameter(ParameterSetName='Backend')][switch]$BackendOnly,
    [Parameter(ParameterSetName='Built')][switch]$Production
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$python = Join-Path $repo '.venv\Scripts\python.exe'
$frontend = Join-Path $PSScriptRoot 'frontend'
$vite = $null
if (-not (Test-Path -LiteralPath $python)) { throw "Python environment missing: $python" }
if ($Production -and -not (Test-Path -LiteralPath (Join-Path $frontend 'dist\index.html'))) {
    throw 'Build the frontend first: cd portal/frontend; npm run build'
}

Push-Location -LiteralPath $repo
try {
    if (-not ($BackendOnly -or $Production)) {
        if (-not (Test-Path -LiteralPath (Join-Path $frontend 'node_modules\vite\bin\vite.js'))) {
            throw 'Install the frontend dependencies first: cd portal/frontend; npm ci'
        }
        $node = (Get-Command node -CommandType Application).Source
        $probe = $null
        $vite = Start-Process -FilePath $node -WorkingDirectory $frontend -WindowStyle Hidden -PassThru -ArgumentList @(
            'node_modules/vite/bin/vite.js', '--host', '127.0.0.1', '--port', '3000', '--strictPort'
        )
        for ($attempt = 0; $attempt -lt 50; $attempt++) {
            if ($vite.HasExited) { throw "Vite exited with code $($vite.ExitCode). Check port 3000." }
            try {
                $probe = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:3000' -TimeoutSec 1
                if ($probe.StatusCode -eq 200) { break }
            } catch { Start-Sleep -Milliseconds 100 }
        }
        if (-not $probe -or $vite.HasExited) { throw 'Vite did not start on port 3000.' }
        Write-Host 'Workbench: http://127.0.0.1:3000'
    }
    Write-Host 'Backend: http://127.0.0.1:8001'
    & $python -m uvicorn portal.backend.main:app --host 127.0.0.1 --port 8001
    if ($LASTEXITCODE -ne 0) { throw "Backend exited with code $LASTEXITCODE." }
}
finally {
    if ($null -ne $vite -and -not $vite.HasExited) { $vite.Kill(); $vite.WaitForExit() }
    Pop-Location
}
