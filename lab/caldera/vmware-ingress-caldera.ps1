#Requires -RunAsAdministrator
# Forward isolated VMnet8 (10.10.10.1) Caldera C2/agent ports (8888, 7010, 7012) to WSL2 localhost.
$ErrorActionPreference = 'Stop'
$alias = 'VMware Network Adapter VMnet8'
$address = '10.10.10.1'
$peers = '10.10.10.0/24'
$ports = @(8888, 7010, 7012)

$null = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $alias -IPAddress $address
$table = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp' -ErrorAction SilentlyContinue
foreach ($port in $ports) {
    $entry = "$address/$port"
    $target = if ($table) { $table.PSObject.Properties[$entry] }
    if ($target -and $target.Value -ne "127.0.0.1/$port") { throw "Another portproxy owns $entry" }
    if (-not $target) {
        & netsh interface portproxy add v4tov4 "listenaddress=$address" "listenport=$port" "connectaddress=127.0.0.1" "connectport=$port"
        if ($LASTEXITCODE -ne 0) { throw "portproxy failed for $entry" }
    }
}
$ruleName = 'DFIR-Caldera-VMnet8'
$rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
if ($rule) {
    $rule | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol TCP -LocalPort $ports
} else {
    New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Group 'DFIR Caldera' -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -LocalAddress $address -LocalPort $ports -RemoteAddress $peers -InterfaceAlias $alias | Out-Null
}
& netsh interface portproxy show v4tov4
