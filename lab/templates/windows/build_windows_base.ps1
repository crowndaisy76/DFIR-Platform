#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Win10_1903','Win10_22H2','Win11_25H2','WinServer2022')]
    [string]$Profile = 'Win10_22H2',
    [ValidatePattern('^[A-Za-z][A-Za-z0-9-]{0,62}$')][string]$Name,
    [Alias('AdminPassword')][Security.SecureString]$Password,
    [ValidateSet('BusinessKO','RetailEN')][string]$Media1903 = 'BusinessKO',
    [ValidateRange(1,4)][int]$ServerIndex = 2,
    [ValidateSet(40,64)][int]$DiskGiB = 40,
    [switch]$Monitored,
    [string]$SysmonBinary = 'D:\Tools\SysinternalsSuite\Sysmon64.exe',
    [string]$SysmonConfig = 'D:\DFIR-Platform\base-templates\_provisioning\sysmonconfig.xml',
    [string]$SplunkMsi,
    [string]$PreparedBootIso,
    [ValidateRange(15,240)][int]$TimeoutMinutes = 100,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
$kit = 'C:\Program Files\VMware\VMware Workstation'
$warm = 'D:\DFIR-Platform\base-templates'
$hotRoot = 'C:\dfir-hot'
$tpl = $PSScriptRoot
$isoRoot = 'D:\DFIR-Platform\iso'
$legacy = 'D:\VM Images\Windows10-1903-18362.329'
$genericPro = 'VK7JG-NPHTM-C97JM-9MPGT-3V66T'
$key = ''
$locale = 'en-US'
$index = 1
$guest = 'windows9-64'
switch ($Profile) {
    'Win10_1903' {
        $family = 'win10'; $defaultName = 'win10-1903'
        if ($Media1903 -eq 'BusinessKO') {
            $iso = Join-Path $legacy 'ko_windows_10_business_editions_version_1903_x64_dvd_f2f1c827.iso'
            $locale = 'ko-KR'; $index = 2; $key = 'NPPR9-FWDCX-D2C8J-H872K-2YT43'
        } else {
            $iso = Join-Path $legacy '10.0.18362.1.19H1_RELEASE.190318-1202_AMD64FRE_CLIENT-MULTISKU_RETAIL_EN-US-CCSA_X64FRE_EN-US_DV5.iso'
            $index = 3; $key = $genericPro
        }
    }
    'Win10_22H2' {
        $family = 'win10'; $defaultName = 'win10-22h2'
        $iso = Join-Path $isoRoot 'Win10_22H2_Enterprise_Eval_x64_EN.iso'
    }
    'Win11_25H2' {
        $family = 'win11'; $defaultName = 'win11-25h2'; $guest = 'windows11-64'
        $iso = 'D:\VM Images\Windows11\Win11_25H2_Korean_x64_v2.iso'
        $locale = 'ko-KR'; $index = 3; $key = $genericPro
    }
    'WinServer2022' {
        $family = 'winserver2022'; $defaultName = 'ws2022'; $guest = 'windows2019srvNext-64'
        $iso = Join-Path $isoRoot 'WinServer2022_Eval_x64_EN.iso'
        $index = $ServerIndex
    }
}
if (!$Name) { $Name = $defaultName }
$computerName = $Name
if ($computerName.Length -gt 15) { $computerName = $computerName.Substring(0,15).TrimEnd('-') }
if ($Name -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$|-$') { throw 'Invalid VM name' }
if ($SplunkMsi -and !$Monitored) { throw 'SplunkMsi requires Monitored' }
$active = Join-Path "$hotRoot\active-vms" $Name
$vm = Join-Path $active "$Name.vmx"
$destination = Join-Path $warm $Name
$toolsIso = Join-Path $kit 'windows.iso'
$xmlFile = Join-Path $tpl "autounattend-$family.xml"
if ($Monitored -and !$PSBoundParameters.ContainsKey('SysmonBinary') -and !(Test-Path -LiteralPath $SysmonBinary -PathType Leaf)) {
    $repo = [IO.Path]::GetFullPath((Join-Path $tpl '..\..\..'))
    $python = Join-Path $repo '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $python) {
        $query = "import sys,yaml; t=yaml.safe_load(open(sys.argv[1],encoding='utf-8'))['tooling']['forensics']; print(t.get('sysmon64_exe') or t.get('sysmon64') or '')"
        $configured = & $python -c $query (Join-Path $repo 'config\storage.yaml')
        if ($LASTEXITCODE -eq 0 -and $configured -and (Test-Path -LiteralPath $configured -PathType Leaf)) { $SysmonBinary = $configured }
    }
}
$required = @($iso,$toolsIso,$xmlFile,"$tpl\stage_guest.cmd","$tpl\initialize_guest.ps1","$tpl\new_boot_media.ps1","$kit\vmrun.exe","$kit\mkisofs.exe","$kit\vmware-vdiskmanager.exe")
if ($Monitored) { $required += @($SysmonBinary,$SysmonConfig,"$tpl\provision_monitored.ps1") }
if ($SplunkMsi) { $required += $SplunkMsi }
if ($PreparedBootIso) { $required += $PreparedBootIso }
foreach ($file in $required) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
}
if ($PreparedBootIso -and (Get-Item -LiteralPath $PreparedBootIso).Length -ne (Get-Item -LiteralPath $iso).Length) {
    throw 'Prepared boot DVD size differs from the selected installation ISO'
}
if ((Test-Path -LiteralPath $active) -or (Test-Path -LiteralPath $destination)) { throw 'VM name already in use' }

function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Failed: $([IO.Path]::GetFileName($Exe)), exit $LASTEXITCODE" }
}
function Invoke-VM([string[]]$Command) { Invoke-Tool "$kit\vmrun.exe" (@('-T','ws') + $Command) }
function Assert-HotSpace([long]$ReserveBytes = 0) {
    $bytes = (Get-ChildItem -LiteralPath $hotRoot -Recurse -File -Force -ErrorAction Stop | Measure-Object Length -Sum).Sum
    if (($bytes + $ReserveBytes) -ge 28GB -or (Get-PSDrive C).Free -lt (2GB + $ReserveBytes)) { throw 'Hot storage safety margin reached (30 GiB limit)' }
}
function Remove-OwnedTree([string]$Path, [string]$Parent) {
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ([IO.Path]::GetDirectoryName($full) -ne $Parent -or $full -ne $Path) { throw "Unexpected cleanup path $full" }
    $node = Get-Item -LiteralPath $full
    while ($node) {
        if ($node.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Redirected path $node" }
        $node = $node.Parent
    }
    if (Get-ChildItem -LiteralPath $full -Recurse -Force -Attributes ReparsePoint) { throw 'Unexpected link in build folder' }
    Remove-Item -LiteralPath $full -Recurse -Force
}
function New-Answer([string]$Value) {
    [xml]$answer = Get-Content -LiteralPath $xmlFile -Raw
    foreach ($node in $answer.SelectNodes('//*[not(*)]')) {
        switch ($node.InnerText) {
            '@@PASSWORD@@' { $node.InnerText = $Value }
            '@@LOCALE@@'   { $node.InnerText = $locale }
            '@@HOST@@'     { $node.InnerText = $computerName }
            '@@INDEX@@'    { $node.InnerText = [string]$index }
            '@@KEY@@'      { $node.InnerText = $key }
        }
    }
    if (!$key) {
        $productKey = $answer.SelectSingleNode("//*[local-name()='UserData']/*[local-name()='ProductKey']")
        if ($productKey) { $null = $productKey.ParentNode.RemoveChild($productKey) }
    }
    if ($answer.OuterXml -match '@@(LOCALE|HOST|INDEX|KEY|BOOTSTRAP)@@') { throw 'Unrendered answer' }
    return $answer
}
function New-Dvd([string]$Folder, [string]$Label, [string]$Target) {
    Invoke-Tool "$kit\mkisofs.exe" @('-quiet','-J','-R','-iso-level','3','-V',$Label,'-o',$Target,$Folder)
    if ((Get-Item -LiteralPath $Target).Length -lt 32768) { throw 'Invalid helper ISO' }
}
function Wait-Guest([string]$ExpectedPhase) {
    $until = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
    do {
        Assert-HotSpace
        $state = & "$kit\vmrun.exe" -T ws readVariable $vm guestVar dfir.phase 2>$null
        if ($LASTEXITCODE -eq 0) {
            if ($state -contains $ExpectedPhase) { return }
            if ($state -contains 'setup-error') { throw 'Guest setup failed. See the guest setup.log.' }
        }
        Start-Sleep -Seconds 8
    } while ([DateTime]::UtcNow -lt $until)
    throw "Timeout waiting for guest. See $active\vmware.log and C:\ProgramData\DFIR\setup.log inside the guest."
}
function Set-Dvds([string[]]$Images) {
    # Called only with a powered-off guest. Preserve VMware's generated identity and disk chain.
    $on = @(Invoke-VM @('list'))
    if ($on -contains $vm) { throw 'Cannot edit media while running' }
    $lines = @(Get-Content -LiteralPath $vm -Encoding UTF8 | Where-Object { $_ -notmatch '^sata0:[123]\.' })
    for ($i=0; $i -lt $Images.Count; $i++) {
        $port = 'sata0:' + ($i+1)
        $lines += "$port.present = ""TRUE""", "$port.deviceType = ""cdrom-image""", "$port.fileName = ""$($Images[$i])""", "$port.startConnected = ""TRUE"""
    }
    [IO.File]::WriteAllLines($vm,[string[]]$lines,(New-Object Text.UTF8Encoding($false)))
}
function Save-Snapshot([string]$Label) {
    Invoke-VM @('stop',$vm,'soft')
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    while (@(Invoke-VM @('list')) -contains $vm) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Shutdown incomplete' }
        Start-Sleep -Seconds 2
    }
    Set-Dvds @()
    Invoke-VM @('snapshot',$vm,$Label)
    if (@(Invoke-VM @('listSnapshots',$vm)) -notcontains $Label) { throw "Missing snapshot $Label" }
}
$vmText = @"
.encoding = "UTF-8"
config.version = "8"
virtualHW.version = "21"
displayName = "$Name"
guestOS = "$guest"
firmware = "efi"
uefi.secureBoot.enabled = "TRUE"
bios.bootOrder = "hdd,cdrom"
numvcpus = "2"
memsize = "4096"
pciBridge0.present = "TRUE"
pciBridge4.present = "TRUE"
pciBridge4.virtualDev = "pcieRootPort"
pciBridge4.functions = "8"
sata0.present = "TRUE"
sata0:0.present = "TRUE"
sata0:0.fileName = "system.vmdk"
ethernet0.present = "TRUE"
ethernet0.connectionType = "nat"
ethernet0.virtualDev = "e1000e"
ethernet0.addressType = "generated"
floppy0.present = "FALSE"
vmci0.present = "TRUE"
isolation.tools.copy.disable = "FALSE"
isolation.tools.paste.disable = "FALSE"
isolation.tools.dnd.disable = "FALSE"
uuid.action = "keep"
"@
$plan = [ordered]@{profile=$Profile; name=$Name; iso=$iso; image_index=$index; locale=$locale; disk_gib=$DiskGiB; memory_mib=4096; vcpus=2; network='NAT (VMnet8)'; vmx=$vm; archive=$destination; monitored=[bool]$Monitored}
if ($DryRun) {
    $preview = New-Answer 'DryRun<&>Only!'
    if (!$preview.DocumentElement -or $preview.OuterXml -match '@@[A-Z]+@@') { throw 'Invalid answer template' }
    [pscustomobject]$plan
    return
}
Assert-HotSpace
if (!$Password -and $env:DFIR_VM_ADMIN_PASSWORD) {
    $Password = ConvertTo-SecureString $env:DFIR_VM_ADMIN_PASSWORD -AsPlainText -Force
}
if (!$Password) { $Password = Read-Host 'New dfiradmin password' -AsSecureString }
$plain = ([PSCredential]::new('dfiradmin',$Password)).GetNetworkCredential().Password
if ($plain.Length -lt 12 -or $plain -match '[\r\n]' -or $plain -eq 'dfiradmin') { throw 'Use a complex password of at least 12 characters' }
$null = New-Item -ItemType Directory -Path $active
$mediaDir = Join-Path $active 'build-media'
$null = New-Item -ItemType Directory -Path $mediaDir
$owned = $true
$bootIso = if ($PreparedBootIso) { (Resolve-Path -LiteralPath $PreparedBootIso).ProviderPath } else { Join-Path $warm ($Name+'-'+[guid]::NewGuid().ToString('N')+'.boot.iso') }
try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-Tool 'icacls.exe' @($mediaDir,'/inheritance:r','/grant:r',("*{0}:(OI)(CI)F" -f $me),'*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F')
    $src = Join-Path $mediaDir 'answer'
    $null = New-Item -ItemType Directory -Path $src
    (New-Answer $plain).Save("$src\Autounattend.xml")
    $plain = $null
    Copy-Item -LiteralPath "$tpl\initialize_guest.ps1" -Destination $src
    Copy-Item -LiteralPath "$tpl\stage_guest.cmd" -Destination $src
    if ($Monitored) {
        $monitorSrc = Join-Path $mediaDir 'monitor'
        $null = New-Item -ItemType Directory -Path $monitorSrc
        Copy-Item -LiteralPath $SysmonBinary -Destination "$monitorSrc\Sysmon64.exe"
        Copy-Item -LiteralPath $SysmonConfig -Destination "$monitorSrc\sysmonconfig.xml"
        Copy-Item -LiteralPath "$tpl\provision_monitored.ps1" -Destination $monitorSrc
        if ($SplunkMsi) { Copy-Item -LiteralPath $SplunkMsi -Destination "$monitorSrc\forwarder.msi" }
        $manifest = foreach ($file in Get-ChildItem -LiteralPath $monitorSrc -File) {
            [ordered]@{name=$file.Name; sha256=(Get-FileHash -LiteralPath $file.FullName).Hash}
        }
        $manifest | ConvertTo-Json | Set-Content -LiteralPath "$src\monitor-files.json" -Encoding ASCII
        $monitorDvd = Join-Path $mediaDir 'monitor.iso'
        New-Dvd $monitorSrc 'DFIRMON' $monitorDvd
        Remove-OwnedTree $monitorSrc $mediaDir
    }
    $dvd = Join-Path $mediaDir 'autounattend.iso'
    New-Dvd $src 'DFIRSETUP' $dvd
    Remove-OwnedTree $src $mediaDir
    Invoke-Tool "$kit\vmware-vdiskmanager.exe" @('-c','-s',"${DiskGiB}GB",'-a','lsilogic','-t','0',"$active\system.vmdk")
    [IO.File]::WriteAllText($vm,$vmText,[Text.UTF8Encoding]::new($false))
    if (!$PreparedBootIso) { & "$tpl\new_boot_media.ps1" -Source $iso -Target $bootIso }
    Set-Dvds @($bootIso,$dvd,$toolsIso)
    Assert-HotSpace 4GB
    Invoke-VM @('start',$vm,'nogui')
    Wait-Guest 'base-ready'
    Save-Snapshot 'clean-unmonitored'
    Remove-Item -LiteralPath $dvd -Force
    if ($Monitored) {
        Set-Dvds @($monitorDvd)
        Assert-HotSpace 4GB
        Invoke-VM @('start',$vm,'nogui')
        Wait-Guest 'monitored-ready'
        $states = @(Invoke-VM @('readVariable',$vm,'guestVar','dfir.services')) -join ''
        $expected = if ($SplunkMsi) { 'Sysmon64=Running,SplunkForwarder=Running' } else { 'Sysmon64=Running' }
        if ($states.Trim() -ne $expected) { throw "Unexpected monitored service states: $states" }
        $plan['monitored_services'] = $states.Trim()
        Save-Snapshot 'clean-monitored'
    }
    Remove-OwnedTree $mediaDir $active
    Assert-HotSpace
    # Copy to a unique sibling first. Only publish after comparing every file.
    $incoming = Join-Path $warm ($Name+'-'+[guid]::NewGuid().ToString('N')+'.incoming')
    $null = New-Item -ItemType Directory -Path $incoming
    & robocopy.exe $active $incoming /E /COPY:DAT /R:2 /W:2 /NFL /NDL /NJH /NJS | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Archive copy failed: $incoming" }
    foreach ($file in Get-ChildItem -LiteralPath $active -Recurse -Force -File) {
        $copy = Join-Path $incoming $file.FullName.Substring($active.Length+1)
        if (!(Test-Path -LiteralPath $copy) -or (Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath $copy).Hash) { throw "Archive mismatch: $copy" }
    }
    [IO.Directory]::Move($incoming,$destination)
    $saved = @(Invoke-VM @('listSnapshots',(Join-Path $destination "$Name.vmx")))
    if ($saved -notcontains 'clean-unmonitored' -or ($Monitored -and $saved -notcontains 'clean-monitored')) { throw 'Archived snapshot missing' }
    Remove-OwnedTree $active "$hotRoot\active-vms"
    $owned = $false
    [pscustomobject]$plan
} catch {
    if ($owned -and (Test-Path -LiteralPath $vm)) {
        $on = & "$kit\vmrun.exe" -T ws list
        if ($LASTEXITCODE -eq 0 -and $on -contains $vm) {
            $toolsState = & "$kit\vmrun.exe" -T ws checkToolsState $vm
            if ($toolsState -contains 'running') { & "$kit\vmrun.exe" -T ws stop $vm soft }
            if (@(& "$kit\vmrun.exe" -T ws list) -contains $vm) { & "$kit\vmrun.exe" -T ws stop $vm hard }
        }
    }
    if (Test-Path -LiteralPath $mediaDir) { Remove-OwnedTree $mediaDir $active }
    throw
} finally {
    $plain = $null
    if (!$PreparedBootIso -and (Test-Path -LiteralPath $bootIso)) { Remove-Item -LiteralPath $bootIso -Force }
}
