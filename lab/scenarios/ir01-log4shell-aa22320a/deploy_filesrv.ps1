$ErrorActionPreference = 'Stop'

# Enable internal Remote Desktop administration on srv-int01
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 0
Enable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
if (-not (Get-NetFirewallRule -DisplayName 'Internal RDP 3389' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'Internal RDP 3389' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow | Out-Null
}

# Seed realistic internal operations directory and approved backup maintenance task (CHG-2026-1209)
$opsDir = 'C:\CorpData\Operations'
$finDir = 'C:\CorpData\Finance'
$scriptsDir = 'C:\CorpData\Scripts'
New-Item -ItemType Directory -Force -Path $opsDir, $finDir, $scriptsDir | Out-Null

@(
    'hostname,zone,owner,patch_cycle'
    'srv-edge01,dmz-internal,infra-ops,monthly'
    'srv-int01,corp-core,infra-ops,monthly'
) | Set-Content -Path (Join-Path $opsDir 'server_inventory.csv') -Encoding UTF8

@(
    'ticket_id,owner,window_utc,description'
    'CHG-2026-1208,infra-ops,01:00Z,CorpGateway edge health probe task'
    'CHG-2026-1209,infra-ops,02:00Z,Internal operations share verification task'
) | Set-Content -Path (Join-Path $opsDir 'approved_changes.csv') -Encoding UTF8

$verifyScript = Join-Path $scriptsDir 'verify_shares.ps1'
@'
# Change Ticket: CHG-2026-1209 - Internal folder inventory verification
$count = (Get-ChildItem -Path 'C:\CorpData' -Recurse -File -ErrorAction SilentlyContinue | Measure-Object).Count
Add-Content -Path 'C:\CorpData\Operations\verify_shares.log' -Value ("{0} srv-int01 corp-ops: ticket=CHG-2026-1209 files={1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ'), $count)
'@ | Set-Content -Path $verifyScript -Encoding UTF8

& schtasks.exe /Create /TN 'InternalShareVerify' /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File `"$verifyScript`"" /SC DAILY /ST 02:00 /RU SYSTEM /F | Out-Null
& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $verifyScript

Write-Output 'Internal server srv-int01 ready (RDP 3389 enabled)'
