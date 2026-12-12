# Stage 0.5: Provision Finance Analyst Workstation environment on ir01-wkstn01
$ErrorActionPreference = 'Stop'

$appDir = 'C:\CorpApps\FinanceLedger'
$docDir = 'C:\Users\dfiradmin\Documents\Finance_Q4'
New-Item -ItemType Directory -Force -Path $appDir, $docDir | Out-Null

@(
    'vendor_id,vendor_name,billing_contact,settlement_day'
    'VND-101,Hanbit Cloud Systems,billing@hanbitcloud.local,15'
    'VND-102,Seorabeol Logistics,ap@seorabeol.local,25'
    'VND-103,Namsan Security Audit,finance@namsanaudit.local,28'
) | Set-Content -LiteralPath (Join-Path $appDir 'vendor_contacts.csv') -Encoding UTF8

@(
    'Q4 2026 Finance Closing Schedule'
    '- Routine ledger reconciliation runs on SRV-FILE01 (port 18080 internal finance portal).'
    '- Approved daily archive ticket on SRV-FILE01: CHG-2026-4102 (C:\Backups\daily\finance_daily_backup.zip).'
    '- Approved workstation document check ticket: CHG-BASE-101 (CorpWork directory).'
    '- Unauthorized exports to C:\Users\Public\staging or /drop/upload are strictly prohibited.'
) | Set-Content -LiteralPath (Join-Path $docDir 'audit_schedule.txt') -Encoding UTF8

Write-Output 'IR01_WKSTN01_SETUP_OK'
