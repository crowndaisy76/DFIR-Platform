$ErrorActionPreference = 'Stop'

$workDir = 'C:\ProgramData\RuntimeBroker'
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

# Stage benign configuration artifacts corresponding to AA22-320A T1090 (reverse proxy config) and T1496 (worker config)
@(
    'version: "2"'
    'region: us'
    'tunnels:'
    '  edge_rdp:'
    '    proto: tcp'
    '    addr: 3389'
    '    bind_tls: true'
    '    remote_endpoint: "tcp://192.168.213.1:4443"'
) | Set-Content -Path (Join-Path $workDir 'edge-tunnel.yml') -Encoding UTF8

@(
    '{'
    '  "autosave": false,'
    '  "cpu": { "enabled": false, "max-threads-hint": 1 },'
    '  "pools": ['
    '    {'
    '      "url": "192.168.213.1:3333",'
    '      "user": "edge-worker-node01",'
    '      "tls": false'
    '    }'
    '  ]'
    '}'
) | Set-Content -Path (Join-Path $workDir 'worker-pool.json') -Encoding UTF8

# Register daily SYSTEM task on srv-int01 as well
$workerScript = Join-Path $workDir 'rb_worker_svc.ps1'
@'
param(
    [string]$Config = 'C:\ProgramData\RuntimeBroker\worker-pool.json',
    [string]$TunnelConfig = 'C:\ProgramData\RuntimeBroker\edge-tunnel.yml'
)
$log = 'C:\ProgramData\RuntimeBroker\worker.log'
for ($i = 0; $i -lt 360; $i++) {
    $utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -Path $log -Value "$utc worker=active config=$Config tunnel=$TunnelConfig"
    Start-Sleep -Seconds 30
}
'@ | Set-Content -Path $workerScript -Encoding UTF8

$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -File `"$workerScript`" -Config C:\ProgramData\RuntimeBroker\worker-pool.json -TunnelConfig C:\ProgramData\RuntimeBroker\edge-tunnel.yml"
$trigger = New-ScheduledTaskTrigger -Daily -At '03:45'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'RuntimeBrokerWorker' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

# Keep benign low-CPU resident worker alive in RAM via detached WMI launch so caller returns immediately
$workerCmd = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -WindowStyle Hidden -File `"$workerScript`" -Config C:\ProgramData\RuntimeBroker\worker-pool.json -TunnelConfig C:\ProgramData\RuntimeBroker\edge-tunnel.yml"
$wmiRes = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = $workerCmd
    CurrentDirectory = $workDir
}
if ($wmiRes.ReturnValue -ne 0) {
    throw "Failed to launch resident worker via Win32_Process.Create (ReturnValue=$($wmiRes.ReturnValue))"
}

Write-Output "Resident worker active (PID=$($wmiRes.ProcessId))"
