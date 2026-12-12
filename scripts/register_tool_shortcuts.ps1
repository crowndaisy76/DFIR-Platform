<#
.SYNOPSIS
    Register D:\Tools GUI forensic tools in Windows Start Menu (for instant Win-key search)
    and register verified CLI forensic tool directories in the current user's PATH.
#>
$ErrorActionPreference = "Stop"

# 1. Windows Start Menu shortcuts (%APPDATA%\Microsoft\Windows\Start Menu\Programs\DFIR Tools)
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\DFIR Tools"
if (Test-Path $startMenuDir) {
    Remove-Item -Recurse -Force $startMenuDir
}
New-Item -ItemType Directory -Force -Path $startMenuDir | Out-Null

$shortcuts = @(
    @{ Name = "RegistryExplorer"; Target = "D:\Tools\ZimmermanTools\net\RegistryExplorer\RegistryExplorer.exe" },
    @{ Name = "TimelineExplorer"; Target = "D:\Tools\ZimmermanTools\net\TimelineExplorer\TimelineExplorer.exe" },
    @{ Name = "MFTExplorer"; Target = "D:\Tools\ZimmermanTools\net\MFTExplorer\MFTExplorer.exe" },
    @{ Name = "JumpListExplorer"; Target = "D:\Tools\ZimmermanTools\net\JumpListExplorer\JumpListExplorer.exe" },
    @{ Name = "ShellBagsExplorer"; Target = "D:\Tools\ZimmermanTools\net\ShellBagsExplorer\ShellBagsExplorer.exe" },
    @{ Name = "SDBExplorer"; Target = "D:\Tools\ZimmermanTools\net\SDBExplorer\SDBExplorer.exe" },
    @{ Name = "EZViewer"; Target = "D:\Tools\ZimmermanTools\net\EZViewer\EZViewer.exe" },
    @{ Name = "Hasher (Eric Zimmerman)"; Target = "D:\Tools\ZimmermanTools\net\Hasher\Hasher.exe" },
    @{ Name = "Arsenal Image Mounter"; Target = "D:\Tools\Arsenal-Image-Mounter\ArsenalImageMounter.exe" },
    @{ Name = "Autoruns64"; Target = "D:\Tools\SysinternalsSuite\Autoruns64.exe" },
    @{ Name = "Process Explorer (procexp64)"; Target = "D:\Tools\SysinternalsSuite\procexp64.exe" },
    @{ Name = "Process Monitor (Procmon64)"; Target = "D:\Tools\SysinternalsSuite\Procmon64.exe" },
    @{ Name = "TCPView64"; Target = "D:\Tools\SysinternalsSuite\tcpview64.exe" },
    @{ Name = "CyberChef (Offline)"; Target = "D:\Tools\CyberChef\CyberChef_v11.4.0.html" },
    @{ Name = "DCode"; Target = "D:\Tools\DCode\DCode.exe" },
    @{ Name = "Detect It Easy (DIE)"; Target = "D:\Tools\DIE\die.exe" },
    @{ Name = "Ghidra"; Target = "D:\Tools\ghidra_11.4.3_PUBLIC\ghidraRun.bat" },
    @{ Name = "IDA Pro 9.1"; Target = "D:\Tools\IDA-Pro-9.1\ida.exe" },
    @{ Name = "JADX GUI"; Target = "D:\Tools\jadx-gui\jadx-gui-1.5.6.exe" },
    @{ Name = "REGA"; Target = "D:\Tools\REGA\REGA.exe" },
    @{ Name = "NTFS Log Tracker"; Target = "D:\Tools\NTFS Log Tracker\NTFS Log Tracker v1.4.exe" },
    @{ Name = "BlueBell Decoder"; Target = "D:\Tools\BlueBell_Decoder\BlueBell_Decoder 1.52.exe" },
    @{ Name = "BrowsingHistoryView"; Target = "D:\Tools\NirSoft\browsinghistoryview-x64\BrowsingHistoryView.exe" },
    @{ Name = "ChromeHistoryView"; Target = "D:\Tools\NirSoft\chromehistoryview\ChromeHistoryView.exe" },
    @{ Name = "ChromeCacheView"; Target = "D:\Tools\NirSoft\chromecacheview\ChromeCacheView.exe" },
    @{ Name = "ESEDatabaseView"; Target = "D:\Tools\NirSoft\esedatabaseview\ESEDatabaseView.exe" },
    @{ Name = "USBDeview"; Target = "D:\Tools\NirSoft\usbdeview\USBDeview.exe" },
    @{ Name = "WinPrefetchView"; Target = "D:\Tools\NirSoft\winprefetchview-x64\WinPrefetchView.exe" },
    @{ Name = "FTK Imager"; Target = "C:\Program Files\AccessData\FTK Imager\FTK Imager.exe" },
    @{ Name = "HxD"; Target = "C:\Program Files\HxD\HxD.exe" },
    @{ Name = "Autopsy"; Target = "C:\Program Files\Autopsy-4.23.1\bin\autopsy64.exe" },
    @{ Name = "DB Browser for SQLite"; Target = "C:\Program Files\DB Browser for SQLite\DB Browser for SQLite.exe" },
    @{ Name = "Wireshark"; Target = "C:\Program Files\Wireshark\Wireshark.exe" }
)

$wsh = New-Object -ComObject WScript.Shell
$created = 0
$skipped = 0
foreach ($item in $shortcuts) {
    if (-not (Test-Path $item.Target)) {
        Write-Host "SKIP (missing): $($item.Name) -> $($item.Target)"
        $skipped++
        continue
    }
    $lnkPath = Join-Path $startMenuDir ($item.Name + ".lnk")
    $sc = $wsh.CreateShortcut($lnkPath)
    $sc.TargetPath = $item.Target
    $sc.WorkingDirectory = Split-Path -Parent $item.Target
    $sc.Description = "DFIR Platform Tool - $($item.Name)"
    $sc.Save()
    $created++
}

# Dedicated shortcut for launching the DFIR Portal in the user's interactive Windows desktop
$portalScript = Join-Path $PSScriptRoot "start_portal.ps1"
if (Test-Path $portalScript) {
    $portalLnk = Join-Path $startMenuDir "DFIR Portal.lnk"
    $psc = $wsh.CreateShortcut($portalLnk)
    $psc.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $psc.Arguments = "-NoExit -ExecutionPolicy Bypass -File `"$portalScript`" -OpenBrowser"
    $psc.WorkingDirectory = Split-Path -Parent $PSScriptRoot
    $psc.Description = "Start DFIR Platform Portal (Interactive Desktop with VMware GUI support)"
    $psc.Save()
    $created++
}

Write-Host "Start Menu shortcuts created: $created (skipped: $skipped) -> $startMenuDir"

# 2. Register verified CLI tool directories in User PATH (deduplicated, safe)
$cliDirs = @(
    "D:\Tools\ZimmermanTools\net",
    "D:\Tools\ZimmermanTools\net\EvtxeCmd",
    "D:\Tools\ZimmermanTools\net\RECmd",
    "D:\Tools\ZimmermanTools\net\SQLECmd",
    "D:\Tools\Hayabusa",
    "D:\Tools\Chainsaw",
    "D:\Tools\sleuthkit\bin",
    "D:\Tools\yara",
    "D:\Tools\capa",
    "D:\Tools\floss",
    "D:\Tools\exiftool",
    "D:\Tools\sqlite3",
    "D:\Tools\7zip\x64",
    "D:\Tools\volatility3",
    "D:\Tools\KAPE",
    "D:\Tools\SysinternalsSuite",
    "C:\Program Files\Wireshark"
)

$currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$existing = @()
if ($currentUserPath) {
    $existing = $currentUserPath -split ";" | Where-Object { $_.Trim() -ne "" }
}
# Remove stale retired folders if they were in User PATH
$stale = @("D:\Tools\PECmd", "D:\Tools\RegistryExplorer", "D:\Tools\LinkParser")
$cleaned = @()
foreach ($entry in $existing) {
    $norm = $entry.TrimEnd("\")
    if ($stale -contains $norm) { continue }
    if ($cleaned -notcontains $entry) { $cleaned += $entry }
}

$added = 0
foreach ($dir in $cliDirs) {
    if (-not (Test-Path $dir)) {
        Write-Host "PATH SKIP (missing): $dir"
        continue
    }
    $already = $cleaned | Where-Object { $_.TrimEnd("\").ToLowerInvariant() -eq $dir.ToLowerInvariant() }
    if (-not $already) {
        $cleaned += $dir
        $added++
    }
}

$newUserPath = ($cleaned -join ";")
[Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
Write-Host "User PATH updated: +$added dirs added (total User PATH entries: $($cleaned.Count))"

# Broadcast WM_SETTINGCHANGE so Explorer / Start Menu / new terminals pick up PATH immediately
$sig = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
    uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
try {
    $win32 = Add-Type -MemberDefinition $sig -Name "Win32EnvNotify" -Namespace "DFIR" -PassThru -ErrorAction SilentlyContinue
    if ($win32) {
        [UIntPtr]$res = [UIntPtr]::Zero
        $null = $win32::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$res)
        Write-Host "Broadcasted WM_SETTINGCHANGE."
    }
} catch {
    Write-Host "WM_SETTINGCHANGE note: $($_.Exception.Message)"
}
