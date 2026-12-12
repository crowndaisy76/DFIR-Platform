# Runs inside the new guest. The startup task confirms the reboot required by Tools.
[CmdletBinding()]
param([switch]$AfterReboot, [switch]$InstallMonitoring)
$ErrorActionPreference = 'Stop'
$work = 'C:\ProgramData\DFIR'
$tools = Join-Path $env:ProgramFiles 'VMware\VMware Tools\vmtoolsd.exe'
$task = 'DFIR-FinishBaseInstall'
$monitorTask = 'DFIR-InstallMonitoring'
$manifest = Join-Path $work 'monitor-files.json'
if (!$AfterReboot -and !$InstallMonitoring) {
    # OOBE may briefly sign in a setup account before the actual administrator.
    $admin = Get-LocalUser -Name 'dfiradmin' -ErrorAction SilentlyContinue
    if (!$admin -or !(Test-Path "Registry::HKEY_USERS\$($admin.SID.Value)")) { return }
    New-Item -Type Directory -Path $work -Force | Out-Null
    & icacls.exe $work /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot protect the guest setup directory' }
    if ($PSCommandPath -ne "$work\initialize_guest.ps1") {
        Copy-Item -LiteralPath $PSCommandPath -Destination "$work\initialize_guest.ps1" -Force
    }
    $seed = Join-Path $PSScriptRoot 'monitor-files.json'
    if ($seed -ne $manifest -and (Test-Path -LiteralPath $seed)) { Copy-Item -LiteralPath $seed -Destination $manifest }
}
Start-Transcript -Path "$work\setup.log" -Append | Out-Null
try {
    if ($InstallMonitoring) {
        (Get-Service VMTools).WaitForStatus('Running', [TimeSpan]::FromMinutes(3))
        $dvd = Get-CimInstance Win32_LogicalDisk -Filter "VolumeName='DFIRMON'" | Select-Object -First 1
        if ($dvd) {
            $root = $dvd.DeviceID + '\'
            $expected = Get-Content -LiteralPath $manifest -Raw | ConvertFrom-Json
            $files = @(Get-ChildItem -LiteralPath $root -File -Force)
            if ($files.Count -ne $expected.Count) { throw 'Unexpected monitoring media contents' }
            foreach ($item in $expected) {
                if ((Get-FileHash -LiteralPath (Join-Path $root $item.name)).Hash -ne $item.sha256) { throw "Unexpected file: $($item.name)" }
            }
            & (Join-Path $root 'provision_monitored.ps1')
            $serviceNames = @('Sysmon64')
            if (Test-Path -LiteralPath (Join-Path $root 'forwarder.msi')) { $serviceNames += 'SplunkForwarder' }
            $states = foreach ($serviceName in $serviceNames) {
                $service = Get-Service -Name $serviceName
                if ($service.Status -ne 'Running') { throw "$serviceName is $($service.Status)" }
                "$serviceName=$($service.Status)"
            }
            $summary = $states -join ','
            Write-Output $summary
            & $tools --cmd "info-set guestinfo.dfir.services $summary"
            if ($LASTEXITCODE) { throw 'Cannot report service states' }
        }
        Unregister-ScheduledTask -TaskName $monitorTask -Confirm:$false
        Remove-Item -LiteralPath $manifest
        if ($dvd) {
            & $tools --cmd 'info-set guestinfo.dfir.phase monitored-ready'
            if ($LASTEXITCODE) { throw 'Cannot report monitoring status' }
        }
        return
    }
    if ($AfterReboot) {
        (Get-Service VMTools).WaitForStatus('Running', [TimeSpan]::FromMinutes(3))
        Start-Service -Name WinRM
        (Get-Service WinRM).WaitForStatus('Running',[TimeSpan]::FromMinutes(2))
        if ((Get-TimeZone).Id -ne 'UTC') { throw 'Unexpected time zone' }
        if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections -ne 0) { throw 'RDP is disabled' }
        if (Get-Service -Name Sysmon64,SplunkForwarder -ErrorAction SilentlyContinue) { throw 'Unexpected agent in unmonitored base' }
        if (Test-Path -LiteralPath $manifest) {
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $work\initialize_guest.ps1 -InstallMonitoring"
            Register-ScheduledTask -TaskName $monitorTask -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
        }
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
        & $tools --cmd 'info-set guestinfo.dfir.phase base-ready'
        if ($LASTEXITCODE) { throw 'VMware Tools failed to report readiness' }
        return
    }

    Set-TimeZone -Id UTC
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
    Enable-NetFirewallRule -Name 'RemoteDesktop-UserMode-In-TCP'
    Enable-PSRemoting -Force -SkipNetworkProfileCheck
    Set-Service WinRM -StartupType Automatic
    # The audit subcategory GUID works on both Korean and English installations.
    & auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
    if ($LASTEXITCODE) { throw 'Cannot enable process creation auditing' }
    $logging = @{
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' = 'ProcessCreationIncludeCmdLine_Enabled'
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' = 'EnableScriptBlockLogging'
    }
    foreach ($key in $logging.Keys) {
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -Path $key -Name $logging[$key] -PropertyType DWord -Value 1 -Force | Out-Null
    }
    $media = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 5' |
        Where-Object { $_.VolumeName -like 'VMware Tools*' } | Select-Object -First 1
    if (!$media) { throw 'VMware Tools DVD missing' }
    $setup = Join-Path ($media.DeviceID + '\') 'setup64.exe'
    if (!(Test-Path -LiteralPath $setup)) { $setup = Join-Path ($media.DeviceID + '\') 'setup.exe' }
    $installer = Start-Process -FilePath $setup -ArgumentList '/S /v"/qn REBOOT=ReallySuppress ADDLOCAL=ALL"' -Wait -PassThru
    if ($installer.ExitCode -notin 0,3010) { throw "VMware Tools setup exit $($installer.ExitCode)" }
    # Ensure Windows console / PowerShell supports QuickEdit and Ctrl+V paste out of the box
    foreach ($consoleKey in @('HKCU:\Console', 'Registry::HKEY_USERS\.DEFAULT\Console')) {
        New-Item -Path $consoleKey -Force | Out-Null
        New-ItemProperty -Path $consoleKey -Name 'ForceV2' -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $consoleKey -Name 'QuickEdit' -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $consoleKey -Name 'CtrlKeyShortcutsDisabled' -PropertyType DWord -Value 0 -Force | Out-Null
    }

    $login = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $login AutoAdminLogon '0'
    foreach ($field in 'DefaultPassword','AutoLogonCount') {
        Remove-ItemProperty -Path $login -Name $field -ErrorAction SilentlyContinue
    }
    foreach ($xml in 'C:\Windows\Panther\unattend.xml','C:\Windows\Panther\Unattend\unattend.xml','C:\Windows\System32\Sysprep\unattend.xml') {
        if (Test-Path -LiteralPath $xml) { Remove-Item -LiteralPath $xml -Force }
    }
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $work\initialize_guest.ps1 -AfterReboot"
    Register-ScheduledTask -TaskName $task -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
    Unregister-ScheduledTask -TaskName 'DFIR-InitializeBase' -Confirm:$false -ErrorAction SilentlyContinue
    & shutdown.exe /r /t 5
} catch {
    "Failure: $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)" |
        Out-File -LiteralPath "$work\setup-error.log" -Encoding utf8 -Append
    if (Test-Path -LiteralPath $tools) { & $tools --cmd 'info-set guestinfo.dfir.phase setup-error' | Out-Null }
    throw
} finally {
    Stop-Transcript | Out-Null
}
