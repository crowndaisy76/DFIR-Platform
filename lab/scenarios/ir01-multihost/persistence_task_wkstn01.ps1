# Act 3b: Register scenario-aligned daily scheduled task persistence on ir01-wkstn01 (T1053.005)
$ErrorActionPreference = 'Stop'

$taskName = 'FinanceLedgerSync'
$taskCmd = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File C:\Users\Public\staging\finance_sync_worker.ps1'

& C:\Windows\System32\schtasks.exe /Create /SC DAILY /TN $taskName /TR $taskCmd /ST 23:55 /F | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "schtasks /Create failed with exit code $LASTEXITCODE"
}

$taskXml = Join-Path 'C:\Windows\System32\Tasks' $taskName
if (-not (Test-Path -LiteralPath $taskXml)) {
    throw "Scheduled task XML not found at $taskXml"
}

Write-Output "IR01_SCHEDULED_TASK_OK name=$taskName"
