# Stage 2 Cross-Host Telemetry Activity on ir01-wkstn01 targeting ir01-srvfile01 over isolated VMnet8
$ErrorActionPreference = 'Stop'

$srvIp = $env:DFIR_NODE_SRV_IP
if (-not $srvIp) { throw 'DFIR_NODE_SRV_IP not set in topology environment' }

$baseUrl = "http://${srvIp}:18080"
$stageDir = 'C:\Users\Public\staging'
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

# 1. Legitimate-looking health check followed by unauthorized admin endpoint probe (403)
Invoke-WebRequest -Uri "$baseUrl/healthz" -UserAgent 'CorpHealthCheck/1.0' -UseBasicParsing -TimeoutSec 15 | Out-Null
Start-Sleep -Seconds 1

try {
    Invoke-WebRequest -Uri "$baseUrl/admin/export-config" -UserAgent 'FinanceSync-Client/2.4' -UseBasicParsing -TimeoutSec 15 | Out-Null
} catch {
    # Expected HTTP 403 Forbidden recorded in ir01-srvfile01 access.log and PCAP
}
Start-Sleep -Seconds 2

# 2. Unauthorized export pull of confidential Q4 payroll CSV into C:\Users\Public\staging
$csvPath = Join-Path $stageDir 'q4_2026_payroll_confidential.csv'
$exportResp = Invoke-WebRequest -Uri "$baseUrl/api/v1/export?ledger=q4_2026_payroll_confidential" `
    -UserAgent 'FinanceSync-Client/2.4' -UseBasicParsing -TimeoutSec 20
[System.IO.File]::WriteAllText($csvPath, $exportResp.Content, (New-Object System.Text.UTF8Encoding($false)))
Start-Sleep -Seconds 2

# 3. Unauthorized staging archive creation (contrasting with authorized CHG-2026-4102 on ir01-srvfile01)
$pkgZip = Join-Path $stageDir 'q4_payroll_pkg.zip'
Compress-Archive -Path $csvPath -DestinationPath $pkgZip -Force
Start-Sleep -Seconds 2

# 4. Exfiltration-style HTTP POST upload of the staged archive over VMnet8 (captured in PCAP + access.log)
$zipBytes = [System.IO.File]::ReadAllBytes($pkgZip)
$upResp = Invoke-WebRequest -Uri "$baseUrl/drop/upload?pkg=q4_payroll_pkg.zip" `
    -Method Post -Body $zipBytes -ContentType 'application/octet-stream' `
    -UserAgent 'FinanceSync-Client/2.4' -UseBasicParsing -TimeoutSec 20
if ($upResp.StatusCode -ne 201) { throw "Unexpected upload response: $($upResp.StatusCode)" }

# 5. Start a benign persistent local telemetry heartbeat loop so Volatility 3 captures a live resident process matching the HKCU Run key
$workerScript = Join-Path $stageDir 'finance_sync_worker.ps1'
@(
    '$log = ''C:\Users\Public\staging\sync_heartbeat.log'''
    'for ($i = 0; $i -lt 20; $i++) {'
    '    Add-Content -LiteralPath $log -Value ("[" + (Get-Date).ToUniversalTime().ToString("o") + "] FinanceSyncWorker active") -Encoding UTF8'
    '    Start-Sleep -Seconds 60'
    '}'
) | Set-Content -LiteralPath $workerScript -Encoding UTF8
Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -ArgumentList @('-NoProfile', '-WindowStyle', 'Hidden', '-ExecutionPolicy', 'RemoteSigned', '-File', $workerScript) `
    -WindowStyle Hidden
Start-Sleep -Seconds 2

Write-Output "IR01_CROSS_HOST_ACTIVITY_OK target=$srvIp bytes=$($zipBytes.Length)"
