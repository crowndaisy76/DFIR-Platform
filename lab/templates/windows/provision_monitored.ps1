# Run elevated inside a guest. Media contains Sysmon64.exe, sysmonconfig.xml
# and, optionally, one official x64 Universal Forwarder MSI.
[CmdletBinding()]
param(
    [string]$AssetDirectory = $PSScriptRoot,
    [string]$Receiver = '10.10.10.1:9997'
)
$ErrorActionPreference = 'Stop'
if ($Receiver -notmatch '^[a-zA-Z0-9.-]+:[0-9]{1,5}$' -or [int]($Receiver.Split(':')[-1]) -notin (1..65535)) { throw 'Invalid receiving host:port' }
$exe = Join-Path $AssetDirectory 'Sysmon64.exe'
$config = Join-Path $AssetDirectory 'sysmonconfig.xml'
if ((Get-AuthenticodeSignature -FilePath $exe).Status -ne 'Valid') { throw 'Sysmon signature validation failed' }
if (([xml](Get-Content -LiteralPath $config -Raw)).DocumentElement.Name -ne 'Sysmon') { throw 'Invalid Sysmon configuration' }
& auditpol.exe /set '/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable
if ($LASTEXITCODE) { throw 'Cannot enable process auditing' }
$policy = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $policy -Force | Out-Null
New-ItemProperty $policy ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $policy -Force | Out-Null
New-ItemProperty $policy EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null
$mode = if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { '-c' } else { '-i' }
& $exe -accepteula $mode $config
if ($LASTEXITCODE) { throw "Sysmon exit $LASTEXITCODE" }
(Get-Service Sysmon64).WaitForStatus('Running', [TimeSpan]::FromSeconds(45))

$packages = @(Get-ChildItem -LiteralPath $AssetDirectory -Filter '*.msi')
if (!$packages.Count) { return }
if ($packages.Count -ne 1) { throw 'Select one Universal Forwarder MSI' }
$msi = $packages[0].FullName
if ((Get-AuthenticodeSignature -FilePath $msi).Status -ne 'Valid') { throw 'Invalid MSI signature' }
$argsLine = "/i `"$msi`" /qn /norestart AGREETOLICENSE=Yes GENRANDOMPASSWORD=1 RECEIVING_INDEXER=$Receiver WINEVENTLOG_SEC_ENABLE=1"
$install = Start-Process msiexec.exe -ArgumentList $argsLine -Wait -PassThru
if ($install.ExitCode -notin 0,3010) { throw "Forwarder MSI exit $($install.ExitCode)" }
$local = Join-Path $env:ProgramFiles 'SplunkUniversalForwarder\etc\apps\dfir_inputs\local'
New-Item -ItemType Directory -Force -Path $local | Out-Null
@'
[WinEventLog://Security]
disabled = 0
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
'@ | Set-Content -LiteralPath (Join-Path $local 'inputs.conf') -Encoding ASCII
Restart-Service SplunkForwarder
(Get-Service SplunkForwarder).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
