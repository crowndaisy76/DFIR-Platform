$ErrorActionPreference = 'Stop'

$workDir = 'C:\ProgramData\RuntimeBroker'
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

# Stage benign service script and daily SYSTEM task (mirrors AA22-320A T1053.005 persistence artifact)
$svcScript = Join-Path $workDir 'RuntimeBrokerSvc.ps1'
@'
$cfgPath = 'C:\ProgramData\RuntimeBroker\broker.cfg'
$stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
Add-Content -Path 'C:\ProgramData\RuntimeBroker\broker.log' -Value "$stamp host=$env:COMPUTERNAME state=idle"
'@ | Set-Content -Path $svcScript -Encoding UTF8

@(
    'service_name=RuntimeBrokerService'
    'mode=background'
    'interval_sec=300'
) | Set-Content -Path (Join-Path $workDir 'broker.cfg') -Encoding UTF8

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -File `"$svcScript`""
$trigger = New-ScheduledTaskTrigger -Daily -At '03:30'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'RuntimeBrokerService' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

Write-Output 'RuntimeBrokerService task registered'
