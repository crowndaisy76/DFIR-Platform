#Requires -RunAsAdministrator
# NAT mode only. Keep WSL's dynamic IP out of the portproxy table by using the
# WSL localhost listener as the back end. Restrict inbound peers by interface AND subnet.
$ErrorActionPreference = 'Stop'
$adapters = @(
    @{ Alias='VMware Network Adapter VMnet8'; Address='10.10.10.1'; Peers='10.10.10.0/24'; Ports=@(9997,8088,5140) },
    @{ Alias='VMware Network Adapter VMnet1'; Address='192.168.213.1'; Peers='192.168.213.0/24'; Ports=@(9997) }
)
foreach ($adapter in $adapters) {
    $null = Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $adapter.Alias -IPAddress $adapter.Address
    foreach ($port in $adapter.Ports) {
        $entry = "$($adapter.Address)/$port"
        $table = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp' -ErrorAction SilentlyContinue
        $target = if ($table) { $table.PSObject.Properties[$entry] }
        if ($target -and $target.Value -ne "127.0.0.1/$port") { throw "Another portproxy owns $entry" }
        if (-not $target) {
            & netsh interface portproxy add v4tov4 "listenaddress=$($adapter.Address)" "listenport=$port" "connectaddress=127.0.0.1" "connectport=$port"
            if ($LASTEXITCODE -ne 0) { throw "portproxy failed for $entry" }
        }
    }
    $ruleName = 'DFIR-Splunk-' + ($adapter.Alias -split ' ')[-1]
    $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    if ($rule) {
        $rule | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol TCP -LocalPort $adapter.Ports
    } else {
        New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Group 'DFIR Splunk' -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -LocalAddress $adapter.Address -LocalPort $adapter.Ports -RemoteAddress $adapter.Peers -InterfaceAlias $adapter.Alias | Out-Null
    }
}
& netsh interface portproxy show v4tov4
