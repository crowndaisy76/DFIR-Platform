# Stage 0.5: Provision Internal Finance Portal HTTP Service (port 18080) & Finance Share on ir01-srvfile01
$ErrorActionPreference = 'Stop'

$appDir = 'C:\CorpWebApp'
$logDir = Join-Path $appDir 'logs'
$uploadDir = Join-Path $appDir 'uploads'
$shareDir = 'C:\CorpShares\Finance'
New-Item -ItemType Directory -Force -Path $logDir, $uploadDir, $shareDir | Out-Null

@(
    'emp_id,full_name,department,q4_bonus_krw,bank_acct_masked'
    'EMP-1001,Minji Park,Finance Operations,14500000,110-***-8841'
    'EMP-1002,Junho Kim,IT Infrastructure,16200000,110-***-2294'
    'EMP-1003,Sooyoung Han,Platform Engineering,18400000,302-***-5510'
    'EMP-1004,Donghyun Lee,Executive Board,42000000,100-***-9012'
    'EMP-1005,Jiwon Choi,Legal Compliance,15800000,356-***-7731'
) | Set-Content -LiteralPath (Join-Path $shareDir 'q4_payroll_master.csv') -Encoding UTF8

New-NetFirewallRule -DisplayName 'IR01-FinancePortal-18080' -Direction Inbound -Protocol TCP -LocalPort 18080 -Action Allow -ErrorAction SilentlyContinue | Out-Null

$serverScript = @'
$ErrorActionPreference = 'Continue'
$logFile = 'C:\CorpWebApp\logs\access.log'
$uploadDir = 'C:\CorpWebApp\uploads'
$payrollFile = 'C:\CorpShares\Finance\q4_payroll_master.csv'

$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add('http://+:18080/')
$listener.Start()

for ($i = 0; $i -lt 50; $i++) {
    $ctx = $listener.GetContext()
    $req = $ctx.Request
    $resp = $ctx.Response
    $path = $req.RawUrl
    $method = $req.HttpMethod
    $ua = if ($req.UserAgent) { $req.UserAgent } else { '-' }
    $src = $req.RemoteEndPoint.Address.IPAddressToString

    $status = 200
    $ctype = 'application/json; charset=utf-8'
    $body = '{"service":"corp-finance-portal","status":"healthy"}'

    if ($path -like '/admin*') {
        $status = 403
        $body = '{"error":"forbidden","message":"Admin export config restricted to console"}'
    } elseif ($path -like '/api/v1/export*') {
        $status = 200
        $ctype = 'text/csv; charset=utf-8'
        $body = if (Test-Path -LiteralPath $payrollFile) {
            Get-Content -LiteralPath $payrollFile -Raw -Encoding UTF8
        } else {
            "emp_id,status`nNONE,empty`n"
        }
    } elseif ($method -eq 'POST' -and $path -like '/drop/upload*') {
        $ms = New-Object System.IO.MemoryStream
        $req.InputStream.CopyTo($ms)
        $bytes = $ms.ToArray()
        $ms.Dispose()
        $dropFile = Join-Path $uploadDir ('received_' + $i + '.bin')
        [System.IO.File]::WriteAllBytes($dropFile, $bytes)
        $status = 201
        $body = ('{"status":"stored","bytes":' + $bytes.Length + '}')
    } elseif ($path -ne '/healthz') {
        $status = 404
        $body = '{"error":"not_found"}'
    }

    $buf = [System.Text.Encoding]::UTF8.GetBytes($body)
    $resp.StatusCode = $status
    $resp.ContentType = $ctype
    $resp.ContentLength64 = $buf.Length
    $resp.OutputStream.Write($buf, 0, $buf.Length)
    $resp.OutputStream.Close()

    $ts = (Get-Date).ToUniversalTime().ToString('dd/MMM/yyyy:HH:mm:ss +0000', [System.Globalization.CultureInfo]::InvariantCulture)
    $line = '{0} - - [{1}] "{2} {3} HTTP/1.1" {4} {5} "-" "{6}"' -f $src, $ts, $method, $path, $status, $buf.Length, $ua
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
}
$listener.Stop()
'@

$srvPath = Join-Path $appDir 'finance_portal_service.ps1'
Set-Content -LiteralPath $srvPath -Value $serverScript -Encoding UTF8

Start-Process -FilePath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', $srvPath) `
    -WindowStyle Hidden

Start-Sleep -Seconds 2
$check = Invoke-WebRequest -Uri 'http://127.0.0.1:18080/healthz' -UseBasicParsing -TimeoutSec 10
if ($check.StatusCode -ne 200) { throw 'Finance portal failed self-check' }
Write-Output 'IR01_SRVFILE01_SETUP_OK'
