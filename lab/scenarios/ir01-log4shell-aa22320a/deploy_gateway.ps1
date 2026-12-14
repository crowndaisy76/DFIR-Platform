$ErrorActionPreference = 'Stop'

$bundleZip = 'C:\Windows\Temp\corpgateway_bundle.zip'
$installDir = 'C:\CorpGateway'
$logsDir = Join-Path $installDir 'logs'
$scriptsDir = Join-Path $installDir 'scripts'

if (-not (Test-Path $bundleZip)) {
    throw "Missing staged CorpGateway bundle: $bundleZip"
}

if (Test-Path $installDir) {
    Remove-Item -Recurse -Force $installDir
}
New-Item -ItemType Directory -Force -Path $installDir | Out-Null

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory($bundleZip, $installDir)
Remove-Item -Force $bundleZip

New-Item -ItemType Directory -Force -Path $logsDir, $scriptsDir | Out-Null

# Open isolated internal firewall port 8080 for CorpGatewayPortal
$ruleName = 'CorpGateway Edge HTTP 8080'
if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow | Out-Null
}

# Allow internal administrative RDP client connections without interactive self-signed cert dialogs
$tscKey = 'HKCU:\Software\Microsoft\Terminal Server Client'
if (-not (Test-Path $tscKey)) {
    New-Item -Path $tscKey -Force | Out-Null
}
Set-ItemProperty -Path $tscKey -Name 'AuthenticationLevelOverride' -Type DWord -Value 0

# Create approved baseline maintenance task (CHG-2026-1208)
$probeScript = Join-Path $scriptsDir 'health_probe.ps1'
@'
# Change Ticket: CHG-2026-1208 - Routine CorpGateway HTTP health check
try {
    $resp = Invoke-WebRequest -Uri 'http://127.0.0.1:8080/api/v1/health' -UseBasicParsing -TimeoutSec 5 -Headers @{ 'User-Agent' = 'CorpOps-HealthProbe/1.2' }
    Add-Content -Path 'C:\CorpGateway\logs\ops_health_probe.log' -Value ("{0} srv-edge01 corpgateway-ops: ticket=CHG-2026-1208 status={1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $resp.StatusCode)
} catch {
    Add-Content -Path 'C:\CorpGateway\logs\ops_health_probe.log' -Value ("{0} srv-edge01 corpgateway-ops: ticket=CHG-2026-1208 status=unreachable" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))
}
'@ | Set-Content -Path $probeScript -Encoding UTF8

& schtasks.exe /Create /TN 'CorpGatewayHealthCheck' /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File `"$probeScript`"" /SC DAILY /ST 01:00 /RU SYSTEM /F | Out-Null

# Launch CorpGatewayPortal (Apache Log4j 2.14.1) fully detached via WMI so caller returns immediately
$javaCmd = 'C:\CorpGateway\jdk8\bin\java.exe -Xms128m -Xmx512m -Dlog4j.configurationFile=C:/CorpGateway/conf/log4j2.xml -cp "C:\CorpGateway\app\CorpGatewayPortal.jar;C:\CorpGateway\lib\*" CorpGatewayPortal 8080'
$wmiRes = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine = $javaCmd
    CurrentDirectory = $installDir
}
if ($wmiRes.ReturnValue -ne 0) {
    throw "Failed to launch CorpGatewayPortal via Win32_Process.Create (ReturnValue=$($wmiRes.ReturnValue))"
}
$javaPid = $wmiRes.ProcessId

$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try {
        $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8080/api/v1/health' -UseBasicParsing -TimeoutSec 3 -Headers @{ 'User-Agent' = 'CorpOps-Bootstrap/1.0' }
        if ($r.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
    }
}
if (-not $ready) {
    throw 'CorpGatewayPortal did not return HTTP 200 on port 8080 within 30s'
}

Invoke-WebRequest -Uri 'http://127.0.0.1:8080/portal/login' -UseBasicParsing -TimeoutSec 5 -Headers @{ 'User-Agent' = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/120.0'; 'X-Api-Version' = '1.4.2' } | Out-Null
Invoke-WebRequest -Uri 'http://127.0.0.1:8080/api/v1/status?node=srv-edge01' -UseBasicParsing -TimeoutSec 5 -Headers @{ 'User-Agent' = 'CorpOps-HealthProbe/1.2' } | Out-Null
& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $probeScript

Write-Output "CorpGatewayPortal ready (PID=$javaPid, Port=8080)"
